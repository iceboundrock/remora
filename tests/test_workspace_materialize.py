"""Unit tests for the #31 streaming materialize pipeline (fake runner, real DuckDB)."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, cast

import pytest

if TYPE_CHECKING:
    from duckdb import DuckDBPyConnection

duckdb = pytest.importorskip("duckdb")

from datetime import UTC, datetime  # noqa: E402
from ipaddress import IPv4Address, IPv6Address  # noqa: E402
from uuid import UUID  # noqa: E402

from wireseq.compile.dfilter import UnsupportedExprError, compile_dfilter  # noqa: E402
from wireseq.fields import FieldRef  # noqa: E402
from wireseq.reader.fields_reader import OCC_SEP, UNIT_SEP  # noqa: E402
from wireseq.reader.process import TsharkError, TsharkNotFoundError  # noqa: E402
from wireseq.values import FTYPE_TABLE, convert  # noqa: E402
from wireseq.workspace import (  # noqa: E402
    ColumnNameCollisionError,
    MaterializeResult,
    SchemaVersionError,
    Workspace,
    WorkspaceError,
    WorkspaceModeError,
    detect_tshark_version,
    materialize_into,
)
from wireseq.workspace.schema import SCHEMA_VERSION, read_cache_key, read_fields  # noqa: E402
from wireseq.workspace.types import column_spec  # noqa: E402
from workspace_doubles import (  # noqa: E402
    FRAME_NUMBER,
    FRAME_TIME_T,
    IP_SRC,
    IPV6_ADDR,
    ROWS,
    TCP_PORT,
    FakeRunner,
    SpyCon,
    count,
    line,
    make_pcap,
    pkts_column_type,
    pkts_columns,
    reading,
)


def materialized(tmp_path: Path, **kwargs: Any) -> tuple[Path, FakeRunner, MaterializeResult]:
    """Open a fresh rw workspace, materialize ROWS (or kwargs overrides), return handles."""
    runner = FakeRunner(
        kwargs.pop("lines", ROWS),
        fail_after=kwargs.pop("fail_after", None),
        fail_with=kwargs.pop("fail_with", None),
    )
    kwargs.setdefault("fields", [IP_SRC, TCP_PORT])
    pcap = make_pcap(tmp_path)
    ws_path = tmp_path / "ws.duckdb"
    with Workspace(ws_path, mode="rw") as ws, ws.write() as con:
        result = materialize_into(
            con,
            pcap=pcap,
            tshark="tshark",
            tshark_version="4.6.7",
            runner=runner,
            **kwargs,
        )
    return ws_path, runner, result


def assert_untouched(ws_path: Path) -> None:
    """The workspace holds nothing but the empty skeleton."""
    with reading(ws_path) as con:
        assert pkts_columns(con) == ["frame_number", "frame_time"]
        assert count(con, "main.pkts") == 0
        assert count(con, "meta.fields") == 0
        assert count(con, "meta.cache_keys") == 0


class TestMaterializeInto:
    """The pipeline's observable behaviour, driven through a fake tshark runner."""

    def test_rows_and_types_land(self, tmp_path: Path) -> None:
        ws_path, _runner, result = materialized(tmp_path)
        assert result.row_count == 3
        with reading(ws_path) as con:
            assert count(con, "main.pkts") == 3
            rows = con.execute(
                "SELECT ip_src, tcp_port FROM main.pkts ORDER BY frame_number"
            ).fetchall()
            assert rows == [
                (int(IPv4Address("10.0.0.1")), [51234, 443]),
                (int(IPv4Address("10.0.0.2")), [443, 51234]),
                (None, []),
            ]
            assert pkts_column_type(con, "ip_src") == "UINTEGER"
            assert pkts_column_type(con, "tcp_port") == "USMALLINT[]"
            times = con.execute("SELECT frame_time FROM main.pkts ORDER BY frame_number").fetchall()
            assert times[0][0] == datetime(2021, 3, 1, 11, 11, 11, 500000)
            assert times[2][0] == datetime(2021, 3, 1, 11, 11, 13)

    def test_registry_and_cache_key_written(self, tmp_path: Path) -> None:
        ws_path, runner, result = materialized(tmp_path)
        assert result.row_count == 3
        assert result.dfilter is None
        with reading(ws_path) as con:
            records = read_fields(con)
            assert [record.abbrev for record in records] == ["ip.src", "tcp.port"]
            assert [record.column_name for record in records] == ["ip_src", "tcp_port"]
            assert [record.column_type for record in records] == ["UINTEGER", "USMALLINT[]"]
            assert [record.multi for record in records] == [False, True]
            assert all(record.materialized_at == result.cache_key.created_at for record in records)
            # read_fields orders by abbrev, result.fields keeps request order,
            # so compare by a key rather than relying on this request happening
            # to be abbrev-sorted already.
            assert records == tuple(sorted(result.fields, key=lambda record: record.abbrev))
            stored = read_cache_key(con, result.cache_key.key)
            assert stored == result.cache_key
            # The key covers the *full effective* argv, verbatim: the exact
            # command line that ran, separator options included, since a
            # different -E would dissect the same bytes into different
            # columns. Asserted against what the runner was handed rather
            # than rebuilt here, which would only restate fields_argv.
            assert stored is not None
            assert runner.argv is not None
            assert stored.argv == tuple(runner.argv)
            for option in (f"separator={UNIT_SEP}", f"aggregator={OCC_SEP}", "occurrence=a"):
                assert option in stored.argv

    def test_filter_lands_in_argv_as_dash_y(self, tmp_path: Path) -> None:
        expected = compile_dfilter(TCP_PORT == 443)
        ws_path, runner, result = materialized(tmp_path, filter=TCP_PORT == 443)
        assert result.dfilter == expected
        argv = runner.argv
        assert argv is not None
        assert argv[argv.index("-Y") + 1] == expected
        assert argv[argv.index("-r") + 1] == str(tmp_path / "cap.pcap")
        projected = [argv[i + 1] for i, arg in enumerate(argv) if arg == "-e"]
        assert projected == ["frame.number", "frame.time_epoch", "ip.src", "tcp.port"]
        with reading(ws_path) as con:
            stored = read_cache_key(con, result.cache_key.key)
            assert stored is not None
            assert stored.dfilter == expected

    def test_unpushable_filter_refused_untouched(self, tmp_path: Path) -> None:
        # SIM300: the field ref must be on the left; that is what builds an Expr.
        unpushable = FRAME_TIME_T == datetime(2021, 3, 1, tzinfo=UTC)  # noqa: SIM300
        runner = FakeRunner(ROWS)
        pcap = make_pcap(tmp_path)
        ws_path = tmp_path / "ws.duckdb"
        with (
            Workspace(ws_path, mode="rw") as ws,
            pytest.raises(UnsupportedExprError),
            ws.write() as con,
        ):
            materialize_into(
                con,
                pcap=pcap,
                fields=[IP_SRC, TCP_PORT],
                filter=unpushable,
                tshark="tshark",
                tshark_version="4.6.7",
                runner=runner,
            )
        assert runner.argv is None
        assert_untouched(ws_path)

    def test_midstream_failure_rolls_back_everything(self, tmp_path: Path) -> None:
        with pytest.raises(RuntimeError, match="mid-stream failure"):
            materialized(tmp_path, fail_after=2, batch_size=1)
        assert_untouched(tmp_path / "ws.duckdb")

    def test_scalar_multi_occurrence_rolls_back(self, tmp_path: Path) -> None:
        bad = [line("1", "1614597071.5", ("10.0.0.1", "10.0.0.2"), "443")]
        with pytest.raises(ValueError, match="declared scalar but occurred 2 times"):
            materialized(tmp_path, lines=bad)
        assert_untouched(tmp_path / "ws.duckdb")

    def test_batching_is_bounded_and_streaming(self, tmp_path: Path) -> None:
        lines = [line(str(n), f"16145970{70 + n}.0", "10.0.0.1", "443") for n in range(1, 11)]
        runner = FakeRunner(lines)
        pcap = make_pcap(tmp_path)
        ws_path = tmp_path / "ws.duckdb"
        with Workspace(ws_path, mode="rw") as ws, ws.write() as con:
            spy = SpyCon(con, runner)
            result = materialize_into(
                cast("DuckDBPyConnection", spy),
                pcap=pcap,
                fields=[IP_SRC, TCP_PORT],
                tshark="tshark",
                tshark_version="4.6.7",
                runner=runner,
                batch_size=4,
            )
            recorded = spy.batches("INSERT INTO main.pkts")
        assert result.row_count == 10
        assert result.batch_count == 3
        assert [size for size, _ in recorded] == [4, 4, 2]
        assert recorded[0][1] == 4
        with reading(ws_path) as con:
            assert count(con, "main.pkts") == 10

    def test_large_input_bounded_by_batch_size(self, tmp_path: Path) -> None:
        # #31's acceptance criterion: a synthetic large input is written with
        # at most one batch resident. The lines come from a generator, so the
        # only way 10_000 of them can be resident is if the pipeline pulls
        # them all before flushing — which is exactly what the residency
        # assertion below rules out. fields=[] keeps the row two skeleton
        # columns wide, so this measures streaming, not DuckDB throughput.
        total = 10_000
        batch_size = 1000
        runner = FakeRunner(line(str(n), f"1614597071.{n % 10}") for n in range(1, total + 1))
        pcap = make_pcap(tmp_path)
        ws_path = tmp_path / "ws.duckdb"
        with Workspace(ws_path, mode="rw") as ws, ws.write() as con:
            spy = SpyCon(con, runner)
            result = materialize_into(
                cast("DuckDBPyConnection", spy),
                pcap=pcap,
                fields=[],
                tshark="tshark",
                tshark_version="4.6.7",
                runner=runner,
                batch_size=batch_size,
            )
            recorded = spy.batches("INSERT INTO main.pkts")
        assert result.row_count == total
        assert result.batch_count == total // batch_size
        flushed = 0
        for size, pulled in recorded:
            assert size <= batch_size
            # pulled counts lines taken from the generator so far; flushed
            # counts the rows already written. The difference is how much of
            # the input is still held in memory at this flush.
            assert pulled - flushed <= batch_size
            flushed += size
        assert flushed == total
        with reading(ws_path) as con:
            assert count(con, "main.pkts") == total

    def test_ipv6_multi_mixed_magnitude_binds(self, tmp_path: Path) -> None:
        lines = [line("1", "1614597071.5", ("::", "ff02::1:2"))]
        ws_path, _runner, result = materialized(tmp_path, lines=lines, fields=[IPV6_ADDR])
        assert result.row_count == 1
        with reading(ws_path) as con:
            row = con.execute("SELECT ipv6_addr FROM main.pkts").fetchone()
            assert row is not None
            assert row[0] == [0, int(IPv6Address("ff02::1:2"))]
            assert pkts_column_type(con, "ipv6_addr") == "UHUGEINT[]"

    def test_skeleton_field_requests_are_satisfied_by_row_key(self, tmp_path: Path) -> None:
        lines = [line("1", "1614597071.5", "10.0.0.1")]
        ws_path, runner, result = materialized(tmp_path, lines=lines, fields=[FRAME_NUMBER, IP_SRC])
        assert result.cache_key.fields == ("frame.number", "ip.src")
        argv = runner.argv
        assert argv is not None
        projected = [argv[i + 1] for i, arg in enumerate(argv) if arg == "-e"]
        assert projected == ["frame.number", "frame.time_epoch", "ip.src"]
        with reading(ws_path) as con:
            assert [record.abbrev for record in read_fields(con)] == ["ip.src"]
            assert pkts_columns(con) == ["frame_number", "frame_time", "ip_src"]
            row = con.execute("SELECT frame_number FROM main.pkts").fetchone()
            assert row is not None
            assert row[0] == 1

    def test_collision_refused(self, tmp_path: Path) -> None:
        runner = FakeRunner(ROWS)
        pcap = make_pcap(tmp_path)
        ws_path = tmp_path / "ws.duckdb"
        with (
            Workspace(ws_path, mode="rw") as ws,
            pytest.raises(ColumnNameCollisionError, match="tcp_port"),
            ws.write() as con,
        ):
            materialize_into(
                con,
                pcap=pcap,
                fields=[TCP_PORT, FieldRef("tcp_port", "FT_UINT16", False)],
                tshark="tshark",
                tshark_version="4.6.7",
                runner=runner,
            )
        assert runner.argv is None
        assert_untouched(ws_path)

    def test_zero_row_first_run_still_records_its_key(self, tmp_path: Path) -> None:
        # A run can legitimately write nothing but a cache key: fields=() plus a
        # filter matching no packet leaves no rows and no registry entries. The
        # key is what tells #32's decision that this workspace is materialized
        # at all, so it must be recorded even then.
        ws_path, _runner, first = materialized(
            tmp_path, lines=[], fields=[], filter=TCP_PORT == 443
        )
        assert first.row_count == 0
        assert first.fields == ()
        with reading(ws_path) as con:
            assert count(con, "meta.cache_keys") == 1
            assert read_cache_key(con, first.cache_key.key) == first.cache_key

    def test_tshark_error_propagates_and_rolls_back(self, tmp_path: Path) -> None:
        # A nonzero tshark exit reaches this pipeline as TsharkError from the
        # line iterator at end of stream, inside the caller's transaction.
        with pytest.raises(TsharkError, match="exited with code 2"):
            materialized(
                tmp_path,
                fail_after=len(ROWS),
                fail_with=TsharkError("tshark exited with code 2"),
                batch_size=1,
            )
        assert_untouched(tmp_path / "ws.duckdb")

    def test_field_claiming_skeleton_column_refused(self, tmp_path: Path) -> None:
        # A hostile abbrev whose column name is the row key's. find_collisions
        # cannot see it (it collides with no other abbrev), so add_field_column
        # is what refuses — and that runs before tshark would be built.
        hostile: FieldRef[int] = FieldRef("frame_number", "FT_UINT16", False)
        runner = FakeRunner(ROWS)
        pcap = make_pcap(tmp_path)
        ws_path = tmp_path / "ws.duckdb"
        with (
            Workspace(ws_path, mode="rw") as ws,
            pytest.raises(WorkspaceError, match="already the pkts row key"),
            ws.write() as con,
        ):
            materialize_into(
                con,
                pcap=pcap,
                fields=[hostile],
                tshark="tshark",
                tshark_version="4.6.7",
                runner=runner,
            )
        assert runner.argv is None
        assert_untouched(ws_path)

    def test_empty_capture(self, tmp_path: Path) -> None:
        ws_path, _runner, result = materialized(tmp_path, lines=[])
        assert result.row_count == 0
        assert result.batch_count == 0
        with reading(ws_path) as con:
            assert count(con, "main.pkts") == 0
            assert [record.abbrev for record in read_fields(con)] == ["ip.src", "tcp.port"]
            assert read_cache_key(con, result.cache_key.key) == result.cache_key

    def test_batch_size_validated(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="batch_size must be at least 1"):
            materialized(tmp_path, batch_size=0)
        assert_untouched(tmp_path / "ws.duckdb")


#: Raw tshark text at the edges of each column type, where a bulk bind could go
#: wrong: range ends, both sides of a sign boundary, and text that looks like a
#: literal. Integer ftypes derive theirs from the column width below.
EDGE_TEXTS: dict[str, tuple[str, ...]] = {
    "FT_IPv4": ("0.0.0.0", "127.255.255.255", "128.0.0.0", "255.255.255.255"),
    "FT_IPv6": (
        "::",
        "::1",
        "::8000:0:0:0",
        "7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "8000::",
        "fe80::1",
        "ff02::1",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ),
    "FT_ETHER": ("00:00:00:00:00:00", "5c:78:30:30:00:27", "ff:ff:ff:ff:ff:ff"),
    "FT_EUI64": ("00:00:00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff:ff:ff"),
    "FT_BYTES": ("00", "5c7830", "ff002722"),
    "FT_GUID": (
        "00000000-0000-0000-0000-000000000000",
        "7fffffff-ffff-ffff-ffff-ffffffffffff",
        "80000000-0000-0000-0000-000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
    ),
    "FT_BOOLEAN": ("1", "0", "True", "False"),
    "FT_ABSOLUTE_TIME": ("0.000000000", "1614597071.123456789", "-1.500000000"),
    "FT_RELATIVE_TIME": ("0.0", "-0.000001", "-1.500000", "2678400.5", "9999999999.0"),
    "FT_DOUBLE": ("0", "-0.0", "0.1", "1e308", "5e-324", "nan", "inf", "-inf"),
}
EDGE_TEXTS["FT_FLOAT"] = EDGE_TEXTS["FT_DOUBLE"]
STR_EDGE_TEXTS = ("a", "NULL", "[1, 2]", "{'a': 1}", 'it\'s "q"', "日本", " lead ", "1", "\x00")
INT_EDGES: dict[str, tuple[int, int]] = {
    f"{'U' if low == 0 else ''}{name}": (low, high)
    for name, bits in (("TINYINT", 8), ("SMALLINT", 16), ("INTEGER", 32), ("BIGINT", 64))
    for low, high in ((0, 2**bits - 1), (-(2 ** (bits - 1)), 2 ** (bits - 1) - 1))
}


def edge_texts(ftype: str) -> tuple[str, ...]:
    """Edge values for one ftype, as the raw text tshark would print."""
    if ftype in EDGE_TEXTS:
        return EDGE_TEXTS[ftype]
    if FTYPE_TABLE[ftype].py_type is str:
        return STR_EDGE_TEXTS
    low, high = INT_EDGES[column_spec("x.value", ftype).sql_type]
    return tuple(str(value) for value in (low, low + 1, high // 2, high // 2 + 1, high))


class TestEveryFtypeIsStoredExactly:
    """Bulk writes store what tshark printed, for every ftype in the table (#194).

    One batch is one bound list per column, so a value's neighbours in the
    batch can influence how DuckDB infers the list's type. Each case therefore
    runs with values alone in a batch, a few together, and all together.
    """

    @pytest.mark.parametrize("batch_size", [1, 3, 1024])
    @pytest.mark.parametrize("path", ["fresh", "backfill"])
    @pytest.mark.parametrize("multi", [False, True], ids=["scalar", "multi"])
    @pytest.mark.parametrize("ftype", sorted(FTYPE_TABLE))
    def test_values_read_back(
        self, tmp_path: Path, ftype: str, multi: bool, path: str, batch_size: int
    ) -> None:
        texts = edge_texts(ftype)
        # Absent first and last, so a batch can start with, end with or hold
        # nothing but an absent value.
        raws: list[tuple[str, ...]] = [(), *((text,) for text in texts), ()]
        if multi:
            raws += [texts, tuple(reversed(texts)), ()]
        ref: FieldRef[Any] = FieldRef("x.value", ftype, multi)
        numbers = [str(number) for number in range(1, len(raws) + 1)]
        frames = [line(number, f"1614597071.{number}") for number in numbers]
        # Each run's lines, matching the projection it asks tshark for: a fresh
        # run gets the whole row, a backfill the row key and the new field.
        runs: list[tuple[list[FieldRef[Any]], list[str]]]
        if path == "fresh":
            runs = [([ref], [line(f, raw) for f, raw in zip(frames, raws, strict=True)])]
        else:
            runs = [
                ([], frames),
                ([ref], [line(n, raw) for n, raw in zip(numbers, raws, strict=True)]),
            ]
        pcap = make_pcap(tmp_path)
        ws_path = tmp_path / "ws.duckdb"
        for fields, lines in runs:
            with Workspace(ws_path, mode="rw") as ws, ws.write() as con:
                result = materialize_into(
                    con,
                    pcap=pcap,
                    fields=fields,
                    tshark="tshark",
                    tshark_version="4.6.7",
                    runner=FakeRunner(lines),
                    batch_size=batch_size,
                )
        assert result.outcome == ("materialized" if path == "fresh" else "backfilled")
        assert result.row_count == len(raws)
        assert result.batch_count == -(-len(raws) // batch_size)

        spec = column_spec("x.value", ftype, multi)
        with reading(ws_path) as con:
            stored = [
                row[0]
                for row in con.execute(
                    "SELECT x_value FROM main.pkts ORDER BY frame_number"
                ).fetchall()
            ]
        # An absent multi-value field is [], never NULL; decode would hide that.
        assert [value for value, raw in zip(stored, raws, strict=True) if not raw] == [
            [] if multi else None for raw in raws if not raw
        ]
        expected = [
            tuple(convert(ftype, text) for text in raw)
            if multi
            else (convert(ftype, raw[0]) if raw else None)
            for raw in raws
        ]
        # repr, because nan != nan and -0.0 == 0.0.
        assert [repr(spec.decode(value)) for value in stored] == [repr(v) for v in expected]


class TestDetectTsharkVersion:
    """Version probing, which the Workspace method falls back to."""

    def test_missing_binary_raises(self, tmp_path: Path) -> None:
        with pytest.raises(TsharkNotFoundError, match="not found or not runnable"):
            detect_tshark_version(str(tmp_path / "no-such-tshark"))

    def test_unrunnable_binary_raises_too(self, tmp_path: Path) -> None:
        # A directory is an OSError other than FileNotFoundError; "pointed at
        # something that is not a runnable tshark" is one problem either way.
        with pytest.raises(TsharkNotFoundError, match="not found or not runnable"):
            detect_tshark_version(str(tmp_path))


class TestWorkspaceMethod:
    """``Workspace.materialize``: one transaction, one lock, promptly released."""

    def test_old_tshark_rejected(self, tmp_path: Path) -> None:
        ws_path = tmp_path / "ws.duckdb"
        runner = FakeRunner(ROWS)
        with (
            Workspace(ws_path, mode="rw") as ws,
            pytest.raises(TsharkError, match=r"4\.6\.0.*4\.5\.99"),
        ):
            ws.materialize(make_pcap(tmp_path), [IP_SRC], tshark_version="4.5.99", runner=runner)
        assert runner.argv is None
        assert_untouched(ws_path)

    def test_detected_old_tshark_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ws_path = tmp_path / "ws.duckdb"
        runner = FakeRunner(ROWS)
        monkeypatch.setattr(
            "wireseq.workspace.workspace.detect_tshark_version", lambda tshark: "4.4.19"
        )
        with (
            Workspace(ws_path, mode="rw") as ws,
            pytest.raises(TsharkError, match=r"4\.6\.0.*4\.4\.19"),
        ):
            ws.materialize(make_pcap(tmp_path), [IP_SRC], runner=runner)
        assert runner.argv is None
        assert_untouched(ws_path)

    @pytest.mark.parametrize("version", ["", "unknown", "v4.6.0"])
    def test_unreadable_explicit_version_rejected(self, tmp_path: Path, version: str) -> None:
        # Accepted, it would be stored as a cache-key component and switch
        # unescaping off for every value written.
        ws_path = tmp_path / "ws.duckdb"
        runner = FakeRunner(ROWS)
        with (
            Workspace(ws_path, mode="rw") as ws,
            pytest.raises(ValueError, match="unrecognizable tshark version"),
        ):
            ws.materialize(make_pcap(tmp_path), [IP_SRC], tshark_version=version, runner=runner)
        assert runner.argv is None
        assert_untouched(ws_path)

    def test_oldest_supported_tshark_materializes(self, tmp_path: Path) -> None:
        with Workspace(tmp_path / "ws.duckdb", mode="rw") as ws:
            result = ws.materialize(
                make_pcap(tmp_path),
                [IP_SRC, TCP_PORT],
                tshark_version="4.6.0",
                runner=FakeRunner(ROWS),
            )
        assert result.row_count == 3
        assert result.cache_key.tshark_version == "4.6.0"

    def test_workspace_method_end_to_end(self, tmp_path: Path) -> None:
        pcap = make_pcap(tmp_path)
        runner = FakeRunner(ROWS)
        with Workspace(tmp_path / "ws.duckdb", mode="rw") as ws:
            result = ws.materialize(pcap, [IP_SRC, TCP_PORT], tshark_version="4.6.7", runner=runner)
            assert isinstance(result, MaterializeResult)
            assert result.row_count == 3
            assert result.dfilter is None
            with ws.read() as con:
                assert count(con, "main.pkts") == 3
                rows = con.execute(
                    "SELECT ip_src, tcp_port FROM main.pkts ORDER BY frame_number"
                ).fetchall()
                assert rows == [
                    (int(IPv4Address("10.0.0.1")), [51234, 443]),
                    (int(IPv4Address("10.0.0.2")), [443, 51234]),
                    (None, []),
                ]
        argv = runner.argv
        assert argv is not None
        assert argv[argv.index("-r") + 1] == str(pcap)

    def test_ro_mode_raises_before_spawning(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pcap = make_pcap(tmp_path)
        ws_path = tmp_path / "ws.duckdb"
        with Workspace(ws_path, mode="rw"):
            pass
        runner = FakeRunner(ROWS)
        # Neither subprocess-spawning step may run: the version probe is
        # replaced by a sentinel that records its calls, and no tshark_version
        # is passed, so a detection would show up here.
        detected: list[str] = []

        def spy(tshark: str) -> str:
            detected.append(tshark)
            return "4.6.7"

        monkeypatch.setattr("wireseq.workspace.workspace.detect_tshark_version", spy)
        with Workspace(ws_path) as ws, pytest.raises(WorkspaceModeError, match="read-only"):
            ws.materialize(pcap, [IP_SRC], runner=runner)
        assert detected == []
        assert runner.argv is None
        assert_untouched(ws_path)

    def test_rw_lock_released_after_materialize(self, tmp_path: Path) -> None:
        pcap = make_pcap(tmp_path)
        ws_path = tmp_path / "ws.duckdb"
        runner = FakeRunner(ROWS)
        with Workspace(ws_path, mode="rw") as ws:
            ws.materialize(pcap, [IP_SRC, TCP_PORT], tshark_version="4.6.7", runner=runner)
            # DuckDB refuses a same-process connection whose configuration
            # differs from a live one, so a read-only connect succeeding here
            # proves the write connection was closed.
            probe = duckdb.connect(str(ws_path), read_only=True)
            probe.close()
        with reading(ws_path) as con:
            assert count(con, "main.pkts") == 3

    def test_failed_materialize_releases_lock_too(self, tmp_path: Path) -> None:
        pcap = make_pcap(tmp_path)
        ws_path = tmp_path / "ws.duckdb"
        runner = FakeRunner(ROWS, fail_after=1)
        with Workspace(ws_path, mode="rw") as ws:
            with pytest.raises(RuntimeError, match="mid-stream failure"):
                ws.materialize(
                    pcap,
                    [IP_SRC, TCP_PORT],
                    tshark_version="4.6.7",
                    runner=runner,
                    batch_size=1,
                )
            probe = duckdb.connect(str(ws_path), read_only=True)
            probe.close()
        assert_untouched(ws_path)

    def test_explicit_version_skips_detection(self, tmp_path: Path) -> None:
        pcap = make_pcap(tmp_path)
        ws_path = tmp_path / "ws.duckdb"
        runner = FakeRunner(ROWS)
        # A binary that does not exist: detection would raise, so the call
        # succeeding proves the explicit version short-circuited it.
        missing = str(tmp_path / "no-such-tshark")
        with Workspace(ws_path, mode="rw") as ws:
            result = ws.materialize(
                pcap,
                [IP_SRC, TCP_PORT],
                tshark=missing,
                tshark_version="9.9.9",
                runner=runner,
            )
        assert result.cache_key.tshark_version == "9.9.9"
        with reading(ws_path) as con:
            stored = read_cache_key(con, result.cache_key.key)
            assert stored is not None
            assert stored.tshark_version == "9.9.9"
            assert stored.argv[0] == missing


#: One frame half a second before the epoch, as ``tshark -T fields`` prints its
#: ``frame.time_epoch``: the whole seconds carry the sign and the fraction is
#: added (#117).
PRE_EPOCH_ROWS = [line("1", "-1.500000000", "10.0.0.1")]
#: What a fresh materialization stores for it.
PRE_EPOCH_TIME = datetime(1969, 12, 31, 23, 59, 59, 500000)
#: What wireseq stored for it before #117, which read the text as -1.5 s.
PRE_117_TIME = datetime(1969, 12, 31, 23, 59, 58, 500000)


class TestPre117Workspace:
    """A workspace written before #117 is refused, not reused (schema version 3).

    #117 changed the instant a pre-epoch fractional ``frame.time_epoch`` reads
    as, without changing the argv or the layout, so an older file's cache key
    still matches a fresh request. Only the schema version can tell it apart.
    """

    @staticmethod
    def _pre_117_workspace(tmp_path: Path) -> tuple[Path, Path]:
        """Materialize ``PRE_EPOCH_ROWS``, then leave the file as wireseq 2 left it.

        A version 2 wireseq wrote the same layout and the same cache key over the
        same argv; what differed was the stored instant and the version row.
        """
        pcap = make_pcap(tmp_path)
        ws_path = tmp_path / "pre117.duckdb"
        with Workspace(ws_path, mode="rw") as ws:
            ws.materialize(
                pcap, [IP_SRC], tshark_version="4.6.9", runner=FakeRunner(PRE_EPOCH_ROWS)
            )
        con = duckdb.connect(str(ws_path))
        try:
            con.execute("UPDATE main.pkts SET frame_time = ?", [PRE_117_TIME])
            con.execute("UPDATE meta.info SET value = '2' WHERE key = 'schema_version'")
        finally:
            con.close()
        return ws_path, pcap

    def test_fresh_workspace_stores_the_tshark_instant(self, tmp_path: Path) -> None:
        ws_path, _runner, _result = materialized(tmp_path, lines=PRE_EPOCH_ROWS, fields=[IP_SRC])
        with reading(ws_path) as con:
            stored = con.execute("SELECT frame_time FROM main.pkts").fetchall()
        assert stored == [(PRE_EPOCH_TIME,)]
        # The bump #117 made is still in force (#69 made the next one).
        assert SCHEMA_VERSION >= 3

    def test_rw_open_refuses_before_any_reuse(self, tmp_path: Path) -> None:
        ws_path, pcap = self._pre_117_workspace(tmp_path)
        runner = FakeRunner(PRE_EPOCH_ROWS)
        # Without the bump this repeat request was a cache hit: same pcap, same
        # field set, same tshark version and argv, so the early time stayed.
        with (
            pytest.raises(SchemaVersionError) as excinfo,
            Workspace(ws_path, mode="rw") as ws,
        ):
            ws.materialize(pcap, [IP_SRC], tshark_version="4.6.9", runner=runner)
        message = str(excinfo.value)
        assert "version 2" in message
        assert str(SCHEMA_VERSION) in message
        assert "recreate the workspace" in message
        assert runner.argv is None

    def test_the_version_row_is_the_only_thing_that_tells(self, tmp_path: Path) -> None:
        # The control: the same file carrying the current version is accepted
        # as a hit and keeps the early time. Only the version row refuses it.
        ws_path, pcap = self._pre_117_workspace(tmp_path)
        con = duckdb.connect(str(ws_path))
        try:
            con.execute(
                "UPDATE meta.info SET value = ? WHERE key = 'schema_version'",
                [str(SCHEMA_VERSION)],
            )
        finally:
            con.close()
        runner = FakeRunner(PRE_EPOCH_ROWS)
        with Workspace(ws_path, mode="rw") as ws:
            result = ws.materialize(pcap, [IP_SRC], tshark_version="4.6.9", runner=runner)
            with ws.read() as reader:
                stored = reader.execute("SELECT frame_time FROM main.pkts").fetchall()
        assert result.outcome == "hit"
        assert stored == [(PRE_117_TIME,)]

    def test_ro_open_refuses(self, tmp_path: Path) -> None:
        ws_path, _pcap = self._pre_117_workspace(tmp_path)
        with pytest.raises(SchemaVersionError, match="older wireseq"):
            Workspace(ws_path).open()

    @pytest.mark.parametrize("mode", ["ro", "rw"])
    def test_attach_refuses(self, tmp_path: Path, mode: Literal["ro", "rw"]) -> None:
        peer, _pcap = self._pre_117_workspace(tmp_path)
        primary = tmp_path / "ws.duckdb"
        with Workspace(primary, mode="rw"):
            pass
        with Workspace(primary, mode=mode) as ws:
            with pytest.raises(SchemaVersionError, match="older wireseq"):
                ws.attach(peer, "peer")
            assert dict(ws.attachments) == {}


DHCP_UUID: FieldRef[UUID] = FieldRef("dhcp.client_id.uuid", "FT_GUID", False)
DNS_EUI64: FieldRef[bytes] = FieldRef("dns.eui64", "FT_EUI64", False)
GUID_TEXT = "33221100-5544-7766-8899-aabbccddeeff"
EUI64_TEXT = "02:11:22:33:44:55:66:77"
#: One frame carrying both, projected abbrev-sorted after the two row-key fields.
GUID_EUI64_ROWS = [line("1", "1614597071.5", GUID_TEXT, EUI64_TEXT)]


class TestPre69Workspace:
    """A workspace written before #69 is refused, not reused (schema version 4).

    Version 3 stored ``FT_GUID`` and ``FT_EUI64`` columns as ``VARCHAR`` text.
    Its registry and its live columns agree with each other, so nothing but the
    version row tells it from a current file.
    """

    @staticmethod
    def _pre_69_workspace(tmp_path: Path, version: int) -> tuple[Path, Path]:
        """Materialize a GUID and an EUI-64, then retype them as version 3 had them."""
        pcap = make_pcap(tmp_path)
        ws_path = tmp_path / "pre69.duckdb"
        with Workspace(ws_path, mode="rw") as ws:
            ws.materialize(
                pcap,
                [DHCP_UUID, DNS_EUI64],
                tshark_version="4.6.9",
                runner=FakeRunner(GUID_EUI64_ROWS),
            )
        con = duckdb.connect(str(ws_path))
        try:
            for column, text in (("dhcp_client_id_uuid", GUID_TEXT), ("dns_eui64", EUI64_TEXT)):
                con.execute(f"ALTER TABLE main.pkts DROP COLUMN {column}")
                con.execute(f"ALTER TABLE main.pkts ADD COLUMN {column} VARCHAR")
                con.execute(f"UPDATE main.pkts SET {column} = ?", [text])
                con.execute(
                    "UPDATE meta.fields SET column_type = 'VARCHAR' WHERE column_name = ?",
                    [column],
                )
            con.execute(
                "UPDATE meta.info SET value = ? WHERE key = 'schema_version'", [str(version)]
            )
        finally:
            con.close()
        return ws_path, pcap

    def test_fresh_workspace_stores_native_types(self, tmp_path: Path) -> None:
        ws_path, _runner, _result = materialized(
            tmp_path, lines=GUID_EUI64_ROWS, fields=[DHCP_UUID, DNS_EUI64]
        )
        with reading(ws_path) as con:
            assert pkts_column_type(con, "dhcp_client_id_uuid") == "UUID"
            assert pkts_column_type(con, "dns_eui64") == "BLOB"
            stored = con.execute("SELECT dhcp_client_id_uuid, dns_eui64 FROM main.pkts").fetchall()
        assert stored == [(UUID(GUID_TEXT), bytes.fromhex("0211223344556677"))]
        assert SCHEMA_VERSION == 4

    def test_rw_open_refuses_before_any_reuse(self, tmp_path: Path) -> None:
        ws_path, pcap = self._pre_69_workspace(tmp_path, version=3)
        runner = FakeRunner(GUID_EUI64_ROWS)
        with (
            pytest.raises(SchemaVersionError) as excinfo,
            Workspace(ws_path, mode="rw") as ws,
        ):
            ws.materialize(pcap, [DHCP_UUID, DNS_EUI64], tshark_version="4.6.9", runner=runner)
        assert "version 3" in str(excinfo.value)
        assert runner.argv is None

    def test_the_version_row_is_the_only_thing_that_tells(self, tmp_path: Path) -> None:
        # The control: carrying the current version, the same file is a hit and
        # reads back text where the stubs promise a UUID and 8 bytes.
        ws_path, pcap = self._pre_69_workspace(tmp_path, version=SCHEMA_VERSION)
        runner = FakeRunner(GUID_EUI64_ROWS)
        with Workspace(ws_path, mode="rw") as ws:
            result = ws.materialize(
                pcap, [DHCP_UUID, DNS_EUI64], tshark_version="4.6.9", runner=runner
            )
            with ws.read() as reader:
                stored = reader.execute(
                    "SELECT dhcp_client_id_uuid, dns_eui64 FROM main.pkts"
                ).fetchall()
        assert result.outcome == "hit"
        assert stored == [(GUID_TEXT, EUI64_TEXT)]

    def test_ro_open_refuses(self, tmp_path: Path) -> None:
        ws_path, _pcap = self._pre_69_workspace(tmp_path, version=3)
        with pytest.raises(SchemaVersionError, match="older wireseq"):
            Workspace(ws_path).open()
