"""docs/ordering.md's contract through a live tshark (issue #168).

``tests/fixtures/ordering.pcap`` makes capture order, event time and stream
order disagree; ``tests/fixtures/README.md`` lists its frames.
"""

from __future__ import annotations

import os
import shutil
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("duckdb")

from wireseq import TCP, UDP
from wireseq.fields import FieldRef
from wireseq.workspace import Workspace

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"
ORDERING = FIXTURES_DIR / "ordering.pcap"

FRAME_LEN: FieldRef[int] = FieldRef("frame.len", "FT_UINT32", False)
#: Multi-value on purpose: frame 7's tunnel makes ip.src occur twice.
IP_SRC: FieldRef[IPv4Address] = FieldRef("ip.src", "FT_IPv4", True)
FIELDS: list[FieldRef[Any]] = [FRAME_LEN, IP_SRC, TCP.stream, UDP.stream]

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        shutil.which(os.environ.get("TSHARK") or "tshark") is None
        and not os.environ.get("WIRESEQ_REQUIRE_TSHARK"),
        reason="tshark not installed; skipping integration tests",
    ),
]


@pytest.fixture(scope="module")
def ws_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("ordering") / "ordering.duckdb"
    with Workspace(path, mode="rw") as ws:
        assert ws.materialize(ORDERING, FIELDS).row_count == 7
    return path


def test_capture_order_and_stream_keys(ws_path: Path) -> None:
    with Workspace(ws_path) as ws:
        rows = [(r.frame_number, r.get(TCP.stream), r.get(UDP.stream)) for r in ws.query()]
    assert rows == [
        (1, 0, None),
        (2, 1, None),
        (3, None, 0),
        (4, 0, None),
        (5, None, None),
        (6, 1, None),
        (7, 2, 1),
    ]


def test_event_time_has_ties_and_a_regression(ws_path: Path) -> None:
    with Workspace(ws_path) as ws, ws.read() as con:
        order = con.execute(
            "SELECT frame_number FROM main.pkts ORDER BY frame_time, frame_number"
        ).fetchall()
        times = dict(con.execute("SELECT frame_number, frame_time FROM main.pkts").fetchall())
    assert [row[0] for row in order] == [4, 1, 2, 3, 5, 6, 7]
    assert times[1] == times[2], "800 ns apart, truncated to one microsecond"
    assert times[5] == times[6]


def test_a_filter_leaves_gaps_and_renumbers_nothing(tmp_path: Path) -> None:
    with Workspace(tmp_path / "filtered.duckdb", mode="rw") as ws:
        ws.materialize(ORDERING, FIELDS, TCP.stream == 1)
        rows = [(row.frame_number, row.get(TCP.stream)) for row in ws.query()]
    assert rows == [(2, 1), (6, 1)]


def test_tunnel_occurrences_are_outer_first(ws_path: Path) -> None:
    with Workspace(ws_path) as ws:
        last = list(ws.query())[-1]
    assert last.get_all(IP_SRC) == (IPv4Address("10.0.6.1"), IPv4Address("10.0.7.1"))


def test_a_repeated_field_declared_scalar_is_refused(tmp_path: Path) -> None:
    scalar: FieldRef[IPv4Address] = FieldRef("ip.src", "FT_IPv4", False)
    with (
        Workspace(tmp_path / "scalar.duckdb", mode="rw") as ws,
        pytest.raises(ValueError, match=r"ip\.src"),
    ):
        ws.materialize(ORDERING, [scalar])
