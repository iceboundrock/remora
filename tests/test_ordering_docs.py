"""docs/ordering.md's contract, checked against its fences and the real pipeline (issue #168).

The fences run with their printed output compared to the document. The rest
drives materialize, query, streams and export over rows where capture order,
event time and stream order disagree, with a canned-line runner standing in for
tshark; ``tests/integration/test_ordering_integration.py`` covers the live one.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from docs_snippets import (
    REPO_ROOT,
    check_every_marker_is_extracted,
    exec_snippet,
    requires_tshark,
    run_snippets_in,
    snippets,
    snippets_for,
    typecheck_snippet,
)
from wireseq.fields import FieldRef
from wireseq.workspace import Workspace, column_sql_type
from workspace_doubles import FRAME_NUMBER, FakeRunner, line, make_pcap

if TYPE_CHECKING:
    from duckdb import DuckDBPyConnection

duckdb = pytest.importorskip("duckdb")

DOC = REPO_ROOT / "docs" / "ordering.md"

FRAME_LEN: FieldRef[int] = FieldRef("frame.len", "FT_UINT32", False)
#: build_streams()'s prerequisites, sorted by abbrev: the order materialize projects.
FIELDS: list[FieldRef[Any]] = [
    FRAME_LEN,
    FieldRef("ip.dst", "FT_IPv4", False),
    FieldRef("ip.src", "FT_IPv4", False),
    FieldRef("tcp.dstport", "FT_UINT16", False),
    FieldRef("tcp.srcport", "FT_UINT16", False),
    FieldRef("tcp.stream", "FT_UINT32", False),
    FieldRef("udp.dstport", "FT_UINT16", False),
    FieldRef("udp.srcport", "FT_UINT16", False),
    FieldRef("udp.stream", "FT_UINT32", False),
]

A, B, C = "10.0.6.1", "10.0.6.2", "10.0.6.3"
#: One line per frame: number, epoch, then FIELDS. Frames 1 and 2 tie below a
#: microsecond, 4 steps the clock back, 5 is in no stream and ties with 6.
LINES = [
    line("1", "10.000000100", "54", B, A, "443", "40001", "0", "", "", ""),
    line("2", "10.000000900", "60", B, C, "443", "40002", "1", "", "", ""),
    line("3", "11.000000000", "73", B, A, "", "", "", "53", "53001", "0"),
    line("4", "9.500000000", "54", A, B, "40001", "443", "0", "", "", ""),
    line("5", "12.000000000", "42", "", "", "", "", "", "", "", ""),
    line("6", "12.000000000", "66", C, B, "40002", "443", "1", "", "", ""),
]


def build(tmp_path: Path, name: str, lines: list[str]) -> Path:
    """Materialize canned tshark lines into a fresh workspace file."""
    path = tmp_path / f"{name}.duckdb"
    with Workspace(path, mode="rw") as ws:
        ws.materialize(
            make_pcap(tmp_path, f"{name}.pcap"),
            FIELDS,
            tshark_version="4.6.10",
            runner=FakeRunner(lines),
        )
    return path


@pytest.fixture
def ws_path(tmp_path: Path) -> Path:
    return build(tmp_path, "a", LINES)


@pytest.fixture
def con() -> Iterator[DuckDBPyConnection]:
    """A plain DuckDB connection: a consumer that knows nothing of wireseq."""
    connection: DuckDBPyConnection = duckdb.connect()
    try:
        yield connection
    finally:
        connection.close()


def shuffle_rows(path: Path) -> None:
    """Rewrite pkts so that its physical order is not capture order."""
    with Workspace(path, mode="rw") as ws, ws.write() as con:
        rows = con.execute(
            "SELECT * FROM main.pkts ORDER BY frame_number % 3, frame_number DESC"
        ).fetchall()
        con.execute("DELETE FROM main.pkts")
        con.executemany(
            f"INSERT INTO main.pkts VALUES ({', '.join('?' for _ in rows[0])})",
            [list(row) for row in rows],
        )


def export(ws_path: Path, target: Path) -> Path:
    with Workspace(ws_path) as ws:
        return ws.export_parquet("pkts", target)


def frames(con: DuckDBPyConnection, sql: str, *params: Any) -> list[int]:
    return [int(row[0]) for row in con.execute(sql, list(params)).fetchall()]


def physical_frames(con: DuckDBPyConnection, parquet: Path) -> list[int]:
    return frames(
        con,
        "SELECT frame_number FROM read_parquet(?, file_row_number = true) ORDER BY file_row_number",
        str(parquet),
    )


class TestDocument:
    def test_every_marker_line_is_extracted(self) -> None:
        check_every_marker_is_extracted(DOC)
        assert [mode for mode, _ in snippets(DOC)] == ["exec", "run"]

    @pytest.mark.parametrize(("index", "snippet"), list(enumerate(snippets(DOC))))
    def test_marked_snippet_typechecks(
        self, tmp_path: Path, index: int, snippet: tuple[str, str]
    ) -> None:
        typecheck_snippet(tmp_path, "ordering_doc", index, snippet[1])

    def test_example_prints_what_the_document_shows(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        ((_, code),) = snippets_for(DOC, "exec")
        shown = re.search(
            re.escape(code) + r"```\n\n```text\n(.*?)```", DOC.read_text(encoding="utf-8"), re.S
        )
        assert shown is not None, "the example must be followed by its output"
        exec_snippet(code, "<docs/ordering.md example>")
        assert capsys.readouterr().out == shown[1]

    def test_named_test_files_exist(self) -> None:
        named = set(re.findall(r"tests/[\w/]+\.py", DOC.read_text(encoding="utf-8")))
        assert named
        assert [path for path in sorted(named) if not (REPO_ROOT / path).is_file()] == []

    @pytest.mark.integration
    @requires_tshark
    def test_sorting_recipe_runs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.chdir(tmp_path)
        run_snippets_in(tmp_path, DOC, "<docs/ordering.md recipe>")
        assert capsys.readouterr().out == "site-a 1\nsite-a 2\nsite-a 3\n"


class TestLogicalOrders:
    def test_capture_order_survives_a_clock_regression(self, ws_path: Path) -> None:
        with Workspace(ws_path) as ws:
            rows = list(ws.query())
        assert [row.frame_number for row in rows] == [1, 2, 3, 4, 5, 6]
        times = [row.frame_time for row in rows if row.frame_time is not None]
        assert len(times) == 6
        assert times[3] < times[2]

    def test_ties_need_the_frame_number(self, ws_path: Path) -> None:
        """800 ns apart in the capture, one microsecond here: frame_time alone is not total."""
        with Workspace(ws_path) as ws, ws.read() as con:
            tied = con.execute(
                "SELECT list(frame_number ORDER BY frame_number) FROM main.pkts "
                "GROUP BY frame_time HAVING count(*) > 1 ORDER BY frame_time"
            ).fetchall()
            by_time = "SELECT frame_number FROM main.pkts ORDER BY frame_time, frame_number"
            assert frames(con, by_time) == [4, 1, 2, 3, 5, 6]
        assert tied == [([1, 2],), ([5, 6],)]

    def test_event_time_order_does_not_prove_unique_packets(
        self, tmp_path: Path, con: DuckDBPyConnection
    ) -> None:
        """A repeated frame number at a later time leaves every event-time key distinct."""
        repeated = LINES[2].replace("11.000000000", "14.000000000")
        path = build(tmp_path, "repeated", [LINES[0], LINES[2], repeated])
        exported = export(path, tmp_path / "repeated.parquet")
        not_ascending = (
            "SELECT count(*) FILTER (WHERE previous >= current) FROM (SELECT "
            "row(frame_time, frame_number) AS current, lag(row(frame_time, frame_number)) "
            "OVER (ORDER BY file_row_number) AS previous "
            "FROM read_parquet(?, file_row_number = true))"
        )
        assert physical_frames(con, exported) == [1, 3, 3]
        assert frames(con, not_ascending, str(exported)) == [0]
        repeats = f"SELECT frame_number FROM '{exported}' GROUP BY ALL HAVING count(*) > 1"
        assert frames(con, repeats) == [3]

    def test_filtered_frames_keep_their_numbers(self, tmp_path: Path) -> None:
        path = build(tmp_path, "filtered", [LINES[1], LINES[5]])
        with Workspace(path) as ws:
            assert [row.frame_number for row in ws.query()] == [2, 6]

    def test_rollup_times_are_extremes_not_the_first_frames(self, ws_path: Path) -> None:
        with Workspace(ws_path, mode="rw") as ws:
            ws.build_streams()
            with ws.read() as con:
                row = con.execute(
                    "SELECT first_frame, src_port, first_time = "
                    "(SELECT frame_time FROM main.pkts WHERE frame_number = 4) "
                    "FROM main.streams WHERE protocol = 'tcp' AND stream_id = 0"
                ).fetchone()
        assert row == (1, 40001, True)

    def test_stream_ids_collide_across_captures_without_a_capture_id(
        self, tmp_path: Path, con: DuckDBPyConnection
    ) -> None:
        for name, lines in (("a", LINES), ("b", LINES[:2])):
            export(build(tmp_path, name, lines), tmp_path / f"{name}.parquet")
        count = (
            f"WITH merged AS (SELECT 'a' AS capture_id, * FROM '{tmp_path / 'a.parquet'}' "
            f"UNION ALL SELECT 'b', * FROM '{tmp_path / 'b.parquet'}') "
            "SELECT count(*) FROM merged WHERE tcp_stream IS NOT NULL GROUP BY {0} ORDER BY {0}"
        )
        assert frames(con, count.format("tcp_stream")) == [3, 3]
        assert frames(con, count.format("capture_id, tcp_stream")) == [2, 2, 1, 1]


class TestPhysicalLayout:
    def test_shuffled_storage_changes_the_export_but_not_a_query(
        self, ws_path: Path, tmp_path: Path, con: DuckDBPyConnection
    ) -> None:
        shuffle_rows(ws_path)
        with Workspace(ws_path) as ws:
            assert [row.frame_number for row in ws.query()] == [1, 2, 3, 4, 5, 6]
        exported = export(ws_path, tmp_path / "pkts.parquet")
        physical = physical_frames(con, exported)
        assert sorted(physical) == [1, 2, 3, 4, 5, 6]
        assert physical != sorted(physical), "an export is not sorted for the caller"

    def test_explicit_sort_repairs_a_shuffled_export(
        self, ws_path: Path, tmp_path: Path, con: DuckDBPyConnection
    ) -> None:
        shuffle_rows(ws_path)
        exported = export(ws_path, tmp_path / "pkts.parquet")
        for key, expected in (
            ("frame_number", [1, 2, 3, 4, 5, 6]),
            ("frame_time NULLS LAST, frame_number", [4, 1, 2, 3, 5, 6]),
        ):
            target = tmp_path / "sorted.parquet"
            con.execute(f"COPY (SELECT * FROM '{exported}' ORDER BY {key}) TO '{target}'")
            assert physical_frames(con, target) == expected


class TestDataTypes:
    def test_documented_column_types_are_the_stored_ones(self) -> None:
        text = DOC.read_text(encoding="utf-8")
        for label, ftype in (
            ("`frame_time`", "FT_ABSOLUTE_TIME"),
            ("`pkts.tcp_stream`, `pkts.udp_stream`, `frame.len`", "FT_UINT32"),
            ("IPv4 address", "FT_IPv4"),
            ("IPv6 address", "FT_IPv6"),
            ("MAC address", "FT_ETHER"),
        ):
            assert f"| {label} | `{column_sql_type(ftype)}`" in text, label

    def test_stream_index_is_unsigned_per_packet_and_signed_in_the_rollup(
        self, ws_path: Path, tmp_path: Path
    ) -> None:
        pq = pytest.importorskip("pyarrow.parquet")
        text = DOC.read_text(encoding="utf-8")
        with Workspace(ws_path, mode="rw") as ws:
            ws.build_streams()
            for table, columns, stored, exported in (
                ("pkts", ["tcp_stream", "udp_stream", "frame_len"], "UINTEGER", "uint32"),
                ("streams", ["stream_id"], "BIGINT", "int64"),
            ):
                schema = pq.read_schema(ws.export_parquet(table, tmp_path / f"{table}.parquet"))
                with ws.read() as con:
                    live = {
                        row[0]: row[1] for row in con.execute(f"DESCRIBE main.{table}").fetchall()
                    }
                assert {live[column] for column in columns} == {stored}
                assert {str(schema.field(column).type) for column in columns} == {exported}
        assert "`pkts.udp_stream`, `frame.len` | `UINTEGER` | `uint32` |" in text
        assert "| `streams.stream_id` | `BIGINT` | `int64` |" in text

    def test_missing_ids_are_null_and_zero_is_a_stream(self, ws_path: Path) -> None:
        with Workspace(ws_path) as ws, ws.read() as con:
            rows = con.execute(
                "SELECT frame_number, tcp_stream, udp_stream FROM main.pkts "
                "WHERE frame_number IN (1, 3, 5) ORDER BY frame_number"
            ).fetchall()
        assert rows == [(1, 0, None), (3, None, 0), (5, None, None)]

    def test_length_deltas_need_a_signed_type(self, ws_path: Path) -> None:
        delta = (
            "SELECT {0} - {1} FROM main.pkts a, main.pkts b "
            "WHERE a.frame_number = 1 AND b.frame_number = 2"
        )
        with Workspace(ws_path) as ws, ws.read() as con:
            with pytest.raises(duckdb.OutOfRangeException):
                con.execute(delta.format("a.frame_len", "b.frame_len")).fetchall()
            signed = delta.format("CAST(a.frame_len AS BIGINT)", "CAST(b.frame_len AS BIGINT)")
            assert frames(con, signed) == [-6]

    def test_exported_ipv6_text_must_be_cast_before_sorting(
        self, tmp_path: Path, con: DuckDBPyConnection
    ) -> None:
        source: FieldRef[Any] = FieldRef("ipv6.src", "FT_IPv6", False)
        with Workspace(tmp_path / "v6.duckdb", mode="rw") as ws:
            ws.materialize(
                make_pcap(tmp_path),
                [FRAME_NUMBER, source],
                tshark_version="4.6.10",
                runner=FakeRunner([line("1", "1.0", "::9"), line("2", "2.0", "::a")]),
            )
            exported = ws.export_parquet("pkts", tmp_path / "v6.parquet")
        by = f"SELECT frame_number FROM '{exported}' ORDER BY "
        assert frames(con, by + "ipv6_src") == [2, 1]
        assert frames(con, by + "CAST(ipv6_src AS UHUGEINT)") == [1, 2]

    def test_summed_lengths_need_a_cast_before_parquet(
        self, tmp_path: Path, con: DuckDBPyConnection
    ) -> None:
        target = tmp_path / "sum.parquet"
        con.execute(
            "COPY (SELECT sum(v) AS raw, CAST(sum(v) AS BIGINT) AS cast_first "
            f"FROM (VALUES (54::UINTEGER)) t(v)) TO '{target}'"
        )
        types = con.execute(f"DESCRIBE SELECT * FROM '{target}'").fetchall()
        assert [row[1] for row in types] == ["DOUBLE", "BIGINT"]
