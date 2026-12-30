# Packet ordering and data types

What a consumer of wireseq's rows may rely on: which orders exist, the sort key
that defines each, what identifies a capture, a packet and a stream, and what
the stored types do to a sort. It describes the workspace and its Parquet
exports as they are. It adds no API, changes no schema, and does not make any
export sort.

An order here is **logical**: a sort key over rows. The **physical** order is
where rows sit in a table or file. Wireseq gives you the key columns for every
order below, and guarantees a physical row order in one place only: a `Query`
result, which ends in `ORDER BY frame_number`.

## Identity

| Thing | Key | Notes |
| --- | --- | --- |
| Capture | one workspace file, or a `capture_id` you assign | `pkts`, `streams` and their exports have no capture column |
| Packet | `(capture_id, frame_number)` | Unique by convention, not by constraint; a `NULL` or repeated `frame_number` is an invalid row, and [an order check can miss it](#example-the-four-orders-and-checking-a-file) |
| Stream | `(capture_id, protocol, stream_id)` | `protocol` is lowercase `'tcp'` or `'udp'` |

**Assign `capture_id` before rows from two captures meet.** Every capture
numbers its frames from 1 and its streams from 0, so without it the first TCP
stream of one capture merges with the first of another. Do not use the workspace
fingerprint (`meta.cache_keys.pcap_fingerprint`) for this. It includes the
file's mtime, so a copy of a capture can get a different one, and it samples only
the ends of the file ([its blind spot](workspace.md#the-fingerprints-blind-spot)).
Use a name you control, or a SHA-256 of the whole file if equal bytes must mean
equal identity.

**A stream index is tshark's, not a five-tuple.** TCP and UDP number theirs
independently, so index 0 usually exists in both. An index is comparable only
within one capture as dissected by one tshark version with one set of
preferences. A display filter does not renumber frames or streams.

**Not every packet has exactly one stream.** ARP has none, so both stream
columns are `NULL`; grouping without `IS NOT NULL` collects all such packets into
one false stream. A tunnelled packet can have several: TCP inside VXLAN carries a
`udp.stream` and a `tcp.stream`. Order streams over a membership relation, with
one row per packet and stream, as the example below does.

## The orders

| Order | Total sort key | What it says |
| --- | --- | --- |
| Capture order | `capture_id, frame_number` | The order in which the file holds the packets |
| Event time | `frame_time NULLS LAST, capture_id, frame_number` | The order of the timestamps, ties broken by capture order |
| Stream-major | `capture_id, protocol, stream_id, frame_number` | Each stream contiguous, in capture order inside it |
| Interleaved per-key | none: `frame_number` ascends within each `(capture_id, protocol, stream_id)` | Streams mixed together, each one's own rows in order |

With one capture, drop `capture_id`; event time is then
`(frame_time, frame_number)`.

- **Capture order is not event time.** A clock can step back, and merged or
  multi-interface captures can hold packets out of time order. Neither order is
  more correct; choose the one the question is about.
- **`frame_time` alone is not a sort key.** Equal timestamps are ordinary, and
  leaving out the tiebreak lets each run order them differently.
- **The first two keys are total over packets.** Over a membership relation a
  packet can have two rows, so append `protocol, stream_id` to them.
- **Event time across captures is only as good as the clocks.** The key gives a
  deterministic order, not evidence of which packet happened first.
- **Frame numbers may have gaps.** A filtered materialization keeps the original
  numbers. Test for "ascending", never for "previous + 1", and do not read a gap
  as packet loss.
- **Capture order satisfies interleaved per-key.** A stream-major sort does too.
  Event time does not, once a clock regression falls inside a stream.
- **Stream rollups mix two orders.** `first_frame`, `last_frame` and the
  endpoints follow frame numbers, while `first_time` and `last_time` are the
  minimum and maximum time. After a clock regression `first_time` need not be
  `first_frame`'s time.

## When `assume_sorted` is justified

`assume_sorted` stands for any option by which a consumer skips sorting because
the caller promises sorted input. Wireseq has no such option and never sets one
for you. A wrong promise usually gives a wrong answer rather than an error.

The promise names a sort key, and it is justified only when **both** hold:

1. The key is the one the consumer needs. Rows in capture order do not support a
   promise of event time.
2. Either the statement that produced exactly these rows ended in `ORDER BY` that
   key, and nothing since has reordered them, or this artifact has been validated
   in the order the consumer will read it.

| Input | `assume_sorted` |
| --- | --- |
| `Query` iteration or `Query.arrow()`, for capture order | Justified: the statement ends in `ORDER BY frame_number` |
| The same result, for interleaved per-key | Justified, for a consumer that keeps state per key |
| The same result, for event time or stream-major | Sort, or validate |
| A sorted file, read whole and in file order | Justified once validated |
| An `export_parquet()` file | Sort, or validate: the export has no `ORDER BY` |
| `SELECT ... FROM pkts` without `ORDER BY` | Sort |
| Several files together, even if each is sorted | Sort: concatenation is not a merge |
| Rows after a join, repartition, shuffle or parallel read | Sort, or validate afterwards |

An unsorted export usually *looks* sorted, because materialization appends in
frame order. That is an observation about one file, not a guarantee. On duckdb
2.0.1, updating one row's list column moved that row to the end of the table
([measured below](#reproduce)).

## Data types that affect a sort or a key

| Value | Stored as | In Parquet | What to watch |
| --- | --- | --- | --- |
| `frame_number` | `BIGINT` | `int64` | |
| `frame_time` | `TIMESTAMP`, naive UTC | `timestamp[us]`, no zone | Truncated to microseconds |
| `pkts.tcp_stream`, `pkts.udp_stream`, `frame.len` | `UINTEGER` | `uint32` | Unsigned: widen before subtracting |
| `streams.stream_id` | `BIGINT` | `int64` | The same index, signed: cast one side where a join needs equal types |
| `sum()` of an integer column | `HUGEINT` | `double` | Cast to `BIGINT` before writing it |
| IPv4 address | `UINTEGER` | `uint32` | Numeric order is address order |
| IPv6 address | `UHUGEINT` | decimal `string` | Text order is not address order: cast first |
| MAC address | `BLOB` | `binary` | Byte order |

**Timestamps.** Captures may carry nanoseconds. The digits below a microsecond
are dropped, not rounded, so packets 800 ns apart can tie. Truncation never
swaps two packets, so `(frame_time, frame_number)` agrees with the original times
except inside one microsecond, where it falls back to capture order. The lost
digits cannot be recovered from a workspace.

**Unsigned lengths.** Subtracting a larger `frame_len` from a smaller one is an
out-of-range error in DuckDB, and other tools may wrap around instead. Write
`CAST(frame_len AS BIGINT)` first. `frame.len` is the length on the wire, link
header included, not payload.

**NULL.** An absent scalar is `NULL` and an absent multi-value field is `[]`,
never `NULL`. `NULL` is not zero: stream 0 and port 0 are real values. Spell out
`NULLS LAST`, because engines differ in their default. `frame_time` can be `NULL`
only if tshark reported no time, and such a packet still has its frame number.

**Repeated fields.** A multi-value column keeps occurrences in the order tshark
printed them, so with a tunnel the first is the outer header. Two columns' lists
are not aligned: occurrence 2 of one need not belong with occurrence 2 of
another. A field declared scalar that occurs twice fails materialization with
`ValueError`; declare it multi-value, as in
`FieldRef("ip.src", "FT_IPv4", True)`, and choose an occurrence explicitly.

**Addresses.** IPv4 and IPv6 integers overlap (`0.0.0.1` and `::1` are both 1),
so a key that mixes them needs an address-family column.

## Example: the four orders, and checking a file

Two synthetic captures share frame numbers and stream indexes. Capture `a` has a
tie (frames 1 and 2), a clock regression (frame 4), a packet in no stream (5) and
one in two streams (7). Capture `b` is filtered, so frame 2 is missing.

`out_of_order` is the order check this page asks for. It reads one Parquet file in
physical order and counts the rows that do not come strictly after the previous
one under a key. Zero means that order holds and no two rows share the **whole**
key.

That does not make packets unique. Two rows that repeat a frame number at
different times have different event-time keys, so they pass. `invalid_packets`
checks identity separately, over `(capture_id, frame_number)`. Run it on the
packet rows, before expanding them into stream memberships: the expansion repeats
a packet that is in two streams and drops one that is in none.

<!-- The ci: marker below opts the fence into tests/test_ordering_docs.py, which
     typechecks it, executes it and compares what it prints with the text block
     after it. -->
<!-- ci:exec -->
```python
import tempfile
from pathlib import Path

import duckdb

# capture_id, frame_number, second, tcp_stream, udp_stream
PACKETS = [
    ("a", 1, 10.0, 0, None),
    ("a", 2, 10.0, 1, None),
    ("a", 3, 11.0, None, 0),
    ("a", 4, 9.5, 0, None),
    ("a", 5, 12.0, None, None),
    ("a", 6, 12.0, 1, None),
    ("a", 7, 13.0, 2, 1),
    ("b", 1, 10.5, 0, None),
    ("b", 3, 11.5, 0, None),
]

STREAM = "capture_id, protocol, stream_id"
# Appended wherever a packet can have two rows, so that every key stays total.
MEMBER = "protocol, stream_id"
ORDERS = {
    "capture": "capture_id, frame_number",
    "event time": "frame_time, capture_id, frame_number",
    "stream-major": f"{STREAM}, frame_number",
}

con = duckdb.connect()
con.execute(
    "CREATE TABLE packets (capture_id VARCHAR, frame_number BIGINT, frame_time TIMESTAMP,"
    " tcp_stream UINTEGER, udp_stream UINTEGER)"
)
con.executemany(
    "INSERT INTO packets VALUES (?, ?, make_timestamp((? * 1e6)::BIGINT), ?, ?)", PACKETS
)

# One row per packet and stream: frame 5 has none, frame 7 has two.
con.execute("""
    CREATE VIEW members AS
    SELECT capture_id, 'tcp' AS protocol, tcp_stream AS stream_id, frame_number, frame_time
    FROM packets WHERE tcp_stream IS NOT NULL
    UNION ALL
    SELECT capture_id, 'udp', udp_stream, frame_number, frame_time
    FROM packets WHERE udp_stream IS NOT NULL
""")


def out_of_order(path: Path, key: str, per: str = "") -> int:
    """Rows of one Parquet file not strictly after the previous row under key."""
    partition = f"PARTITION BY {per} " if per else ""
    row = con.execute(
        f"""
        SELECT count(*) FILTER (WHERE previous >= current OR frame_number IS NULL)
        FROM (
            SELECT frame_number, row({key}) AS current,
                   lag(row({key})) OVER ({partition}ORDER BY file_row_number) AS previous
            FROM read_parquet(?, file_row_number = true)
        )
        """,
        [str(path)],
    ).fetchone()
    assert row is not None
    return int(row[0])


def invalid_packets(path: Path) -> int:
    """Rows of one packet-level Parquet file with a NULL or already used identity."""
    row = con.execute(
        """
        SELECT count(*) - count(DISTINCT row(capture_id, frame_number))
                          FILTER (WHERE capture_id IS NOT NULL AND frame_number IS NOT NULL)
        FROM read_parquet(?)
        """,
        [str(path)],
    ).fetchone()
    assert row is not None
    return int(row[0])


for name in ("capture", "event time"):
    rows = con.execute(f"SELECT capture_id, frame_number FROM packets ORDER BY {ORDERS[name]}")
    print(f"{name:13}", *(f"{capture}{frame}" for capture, frame in rows.fetchall()))
rows = con.execute(f"SELECT {STREAM}, frame_number FROM members ORDER BY {ORDERS['stream-major']}")
print(f"{'stream-major':13}", *(f"{c}/{p}{s}:{f}" for c, p, s, f in rows.fetchall()))

# Write the same rows in several physical orders, then ask which orders each holds.
LAYOUTS = {**ORDERS, "shuffled": "md5(concat(frame_number, capture_id))"}
print()
print(f"{'rows out of order':18}", *(f"{name:>13}" for name in (*ORDERS, "per stream")))
with tempfile.TemporaryDirectory() as directory:
    for layout, sort in LAYOUTS.items():
        path = Path(directory) / f"{layout}.parquet"
        con.execute(f"COPY (SELECT * FROM members ORDER BY {sort}, {MEMBER}) TO '{path}'")
        counts = [out_of_order(path, f"{key}, {MEMBER}") for key in ORDERS.values()]
        counts.append(out_of_order(path, "frame_number", per=STREAM))
        print(f"{layout:18}", *(f"{count:13}" for count in counts))

    # Repeat frame a3 at a later time: event time still holds, packet identity does not.
    again = (
        "SELECT * REPLACE (frame_time + INTERVAL 5 SECOND AS frame_time) FROM packets"
        " WHERE capture_id = 'a' AND frame_number = 3"
    )
    sources = {"packets": "FROM packets", "a3 repeated": f"FROM packets UNION ALL {again}"}
    print()
    print(f"{'packet rows':18}", f"{'event time':>13}", f"{'identity':>13}")
    for name, source in sources.items():
        path = Path(directory) / "packets.parquet"
        con.execute(f"COPY (SELECT * FROM ({source}) ORDER BY {ORDERS['event time']}) TO '{path}'")
        counts = [out_of_order(path, ORDERS["event time"]), invalid_packets(path)]
        print(f"{name:18}", *(f"{count:13}" for count in counts))
```

```text
capture       a1 a2 a3 a4 a5 a6 a7 b1 b3
event time    a4 a1 a2 b1 a3 b3 a5 a6 a7
stream-major  a/tcp0:1 a/tcp0:4 a/tcp1:2 a/tcp1:6 a/tcp2:7 a/udp0:3 a/udp1:7 b/tcp0:1 b/tcp0:3

rows out of order        capture    event time  stream-major    per stream
capture                        0             2             1             0
event time                     3             0             3             1
stream-major                   2             3             0             0
shuffled                       5             3             4             3

packet rows           event time      identity
packets                        0             0
a3 repeated                    0             1
```

In the first table, read a row as "a file laid out this way" and a column as "the
promise". Only the zeros justify one. The capture-order file supports a per-stream
promise but not a stream-major one, and the event-time file breaks the per-stream
promise because frame 4's clock stepped back.

The second table counts invalid rows in packet-level files sorted by event time.
Repeating frame `a3` leaves that order intact, and only the identity check sees
it.

The order count is a check on one file read in file order. It says nothing about a
reader that splits the file across workers, and nothing about the next export.

## Example: sorting an export

When a consumer needs a sorted file, sort the export into a second one. This
keeps the export's type rewrites, which a hand-written `COPY` from `pkts` would
have to repeat. It needs TShark and `capture.pcap`.

<!-- ci:run -->
```python
import duckdb

from wireseq.fields import FieldRef
from wireseq.proto import TCP
from wireseq.workspace import Workspace

FRAME_LEN: FieldRef[int] = FieldRef("frame.len", "FT_UINT32", False)

with Workspace("ordering.duckdb", mode="rw") as ws:
    ws.materialize("capture.pcap", [FRAME_LEN, TCP.stream])
    ws.export_parquet("pkts", "pkts.parquet")

with duckdb.connect() as con:
    con.execute("""
        COPY (
            SELECT 'site-a' AS capture_id, * FROM 'pkts.parquet'
            ORDER BY frame_time NULLS LAST, frame_number
        ) TO 'by_time.parquet' (FORMAT PARQUET)
    """)
    for row in con.execute("SELECT capture_id, frame_number FROM 'by_time.parquet'").fetchall():
        print(*row)
```

## Reproduce

Run from a checkout. Every input is synthetic: `tests/fixtures/ordering.pcap` is
generated by `tests/fixtures/make_fixtures.py` from fixed bytes and private
addresses, and the unit tests use hand-written rows.

```bash
uv sync
uv run pytest tests/test_ordering_docs.py -m "not integration" -v
uv run pytest tests/test_ordering_docs.py tests/integration/test_ordering_integration.py -m integration -v
```

The first `pytest` command needs no tshark. The second needs TShark 4.6.0 or
newer (`TSHARK=/path/to/tshark` selects one).

The row that moves when a list column is updated:

```bash
uv run python -c "
import duckdb
con = duckdb.connect()
con.execute('CREATE TABLE t AS SELECT range + 1 AS frame_number, [0] AS ports FROM range(6)')
con.execute('UPDATE t SET ports = [7] WHERE frame_number = 2')
print(con.execute('SELECT frame_number FROM t').fetchall())"
```

Observed on 2026-12-24 with CPython 3.13.18 on Linux. The tshark rows were
measured with TShark 4.6.10, and the two DuckDB rows at the end with duckdb
2.0.1:

| Observation | Result |
| --- | --- |
| Frame numbers in `ordering.pcap`, as tshark prints them | 1 to 7 in order, although frame 4 is 1.5 s earlier than frame 3 |
| The same with `-Y "tcp.stream == 1"` | 2 and 6, still in stream 1 |
| Frames 1 and 2, 800 ns apart | Equal `frame_time` |
| TCP inside VXLAN (frame 7) | `tcp.stream` 2, `udp.stream` 1, `ip.src` twice, outer first |
| The list-column update above | `1, 3, 4, 5, 6, 2`; an `INTEGER` column in its place keeps `1` to `6` |
| `54::UINTEGER - 60::UINTEGER` | `Out of Range Error` |

## Limitations

- **Uniqueness is not enforced.** `pkts` has no primary key, and neither sorting
  nor an order check finds every repeated frame number. Check
  `(capture_id, frame_number)` itself, as `invalid_packets` does.
- **Only DuckDB's reader was tested.** Whether another engine returns one file's
  rows in file order is that engine's contract, not this one's.
- **The Parquet file does not record its sort key.** Wireseq writes no sort
  metadata, so a consumer has to be told the key or validate it.
- **Validation is not free.** It reads the key columns of the whole file and
  sorts by row position. Sorting instead is often the simpler choice.
- **Clock quality is out of scope.** Nothing here corrects a regression or aligns
  the clocks of two captures.

## Where the rules live

| Rule | Checked in |
| --- | --- |
| The examples above and their printed output | `tests/test_ordering_docs.py` |
| Ties, regression, gaps, reused stream indexes, shuffled exports, types | `tests/test_ordering_docs.py` |
| The same through a live tshark | `tests/integration/test_ordering_integration.py` |
| `Query` ends in `ORDER BY frame_number` | `tests/test_workspace_query.py` |
| Column types and NULL encoding | `tests/test_workspace_types.py` |
| Parquet type rewrites | `tests/test_workspace_export.py` |
