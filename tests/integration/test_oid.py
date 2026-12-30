"""``FT_OID`` through a live tshark and a real workspace (issue #149).

``FT_OID`` is ``str``: the numeric dotted text tshark prints. #149 measured
that text, and this suite holds the result over ``tests/fixtures/oid.pcap``:

- both readers print the same text, which is the text ``docs/semantics.md``
  documents for each encoding, malformed ones included, except that
  ``-T fields`` reads frame 11's lone empty OID as absence;
- tshark rejects the quoted literal the ``str`` rendering would push, and
  compares a bare one by its encoded bytes rather than its text or its arcs,
  which is why the dfilter backend pushes presence only;
- for every expression below, the plan pushes what it should, and selects the
  frames the expression is declared to select with and without a projection,
  because a residual over an OID reads ``-T ek``. The Python residual over
  ``-T fields`` and the workspace's SQL, whose rows come from ``-T fields``,
  select the same frames except where frame 11's empty value and absence give
  different answers; those rows pin the difference.

Measured on 4.2.2, 4.4.19 and 4.6.9. They print the same text and agree on
everything asserted here. One difference is recorded, not asserted: a two-arc
literal (``snmp.name == 1.3``) is an OID on 4.2.2 and a rejected ``Double``
on 4.4.19 and 4.6.9.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from wireseq import Capture
from wireseq.compile.predicate import compile_predicate
from wireseq.expr import Expr
from wireseq.fields import FieldRef, RawPacket
from wireseq.proto import SNMP

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
OID_PCAP = REPO_ROOT / "tests" / "fixtures" / "oid.pcap"
SEMANTICS_DOC = REPO_ROOT / "docs" / "semantics.md"

FRAME_NUMBER = FieldRef[int]("frame.number", "FT_UINT32", False)
# snmp.name occurs once per varbind, but ships scalar; the workspace refuses a
# second occurrence in a scalar column, so this suite declares it multi.
NAME = FieldRef[str]("snmp.name", "FT_OID", True)
ALL_REFS: tuple[FieldRef[str], ...] = (NAME, SNMP.value_oid, SNMP.enterprise)
ALL_FRAMES = frozenset(range(1, 12))
#: Its only snmp.name prints empty, which -T fields cannot tell from absence.
LONE_EMPTY = 11

#: Per field, frame number -> every occurrence as tshark prints it, from
#: tests/fixtures/make_fixtures.py.
EXPECTED: dict[str, dict[int, tuple[str, ...]]] = {
    NAME.name: {
        1: ("1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.1.1.0"),
        3: ("1.3.6.1.2.1.1.10", "1.3.6.1.2.1.1.9"),
        # The third arc of 2**32 prints empty, and dissection stops there.
        4: ("1.3", "2.999.1", ""),
        5: ("1.3.6",),
        6: ("1.3.1",),
        7: ("0",),
        8: ("1.3.6.16383",),
        9: ("1.3.6.16384",),
        # One occurrence on each side of the subtree 1.3.6.1.2.1.1.
        10: ("1.3.6.1.2.1.0", "1.3.6.1.2.1.3"),
        # Frame 4's arc of 2**32 alone: -T ek keeps the empty value.
        LONE_EMPTY: ("",),
    },
    SNMP.value_oid.name: {1: ("1.3.6.1.4.1.8072.3.2.10",)},
    SNMP.enterprise.name: {2: ("1.3.6.1.4.1.9",)},
}

_TSHARK = os.environ.get("TSHARK") or "tshark"
_TSHARK_TIMEOUT = 60

# WIRESEQ_REQUIRE_TSHARK (set in CI) turns "tshark missing" from a skip into a
# hard failure, so a broken CI install can never silently skip the suite.
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        shutil.which(_TSHARK) is None and not os.environ.get("WIRESEQ_REQUIRE_TSHARK"),
        reason="tshark not installed; skipping integration tests",
    ),
]


def _fields_expected(ref: FieldRef[Any]) -> dict[int, tuple[str, ...]]:
    """EXPECTED as -T fields reads it: a lone empty value is an empty column."""
    return {frame: values for frame, values in EXPECTED[ref.name].items() if values != ("",)}


def _ek() -> list[RawPacket]:
    cap = Capture(OID_PCAP)
    assert cap.plan().mode == "ek"
    return list(cap)


def _fields() -> list[RawPacket]:
    cap = Capture(OID_PCAP).select(FRAME_NUMBER, *ALL_REFS)
    assert cap.plan().mode == "fields"
    return list(cap)


def _frame(pkt: RawPacket) -> int:
    return int(pkt.get_raw("frame.number")[0])


def _occurrences(packets: Sequence[RawPacket], ref: FieldRef[Any]) -> dict[int, tuple[str, ...]]:
    """Frame number -> every raw occurrence of *ref*, for frames carrying it."""
    return {_frame(pkt): pkt.get_raw(ref.name) for pkt in packets if pkt.get_raw(ref.name)}


def _doc_rows() -> list[tuple[int, str, str]]:
    """``(frame, field, printed text)`` from the marked table in docs/semantics.md.

    The same parse as tests/test_semantics_docs.py, which checks the octets
    column against the fixture; this one checks the printed column against tshark.
    """
    text = SEMANTICS_DOC.read_text(encoding="utf-8")
    body = text.split("<!-- oid-forms:start -->", 1)[1].split("<!-- oid-forms:end -->", 1)[0]
    rows: list[tuple[int, str, str]] = []
    for raw in body.splitlines():
        line = raw.strip()
        if not line.startswith("|") or set(line) <= set("|-: "):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 4 or cells[0] == "frame":
            continue
        printed = "" if cells[3] == "(empty)" else cells[3].strip("`")
        rows.append((int(cells[0]), cells[1].strip("`"), printed))
    return rows


class TestReadersAgree:
    @pytest.mark.parametrize("ref", ALL_REFS, ids=lambda ref: ref.name)
    def test_ek_and_fields_print_the_built_text(self, ref: FieldRef[str]) -> None:
        assert _occurrences(_ek(), ref) == EXPECTED[ref.name]
        assert _occurrences(_fields(), ref) == _fields_expected(ref)

    def test_fields_reads_a_lone_empty_oid_as_absent(self) -> None:
        ek = {_frame(pkt): pkt for pkt in _ek()}
        fields = {_frame(pkt): pkt for pkt in _fields()}
        assert ek[LONE_EMPTY].get_raw(NAME.name) == ("",)
        assert fields[LONE_EMPTY].get_raw(NAME.name) == ()
        # Among other occurrences the empty value survives in both readers.
        assert fields[4].get_raw(NAME.name) == ("1.3", "2.999.1", "")

    def test_the_documented_renderings_are_what_tshark_prints(self) -> None:
        rows = _doc_rows()
        assert rows, "the oid-forms table parsed to nothing"
        for mode, packets in (("ek", _ek()), ("fields", _fields())):
            by_frame = {_frame(pkt): pkt for pkt in packets}
            for frame, field, printed in rows:
                if mode == "fields" and frame == LONE_EMPTY:
                    continue  # test_fields_reads_a_lone_empty_oid_as_absent
                assert printed in by_frame[frame].get_raw(field), (mode, frame, field, printed)

    def test_instance_access_is_the_printed_text(self) -> None:
        packets = {_frame(pkt): pkt for pkt in Capture(OID_PCAP)}
        assert packets[2][SNMP].enterprise == "1.3.6.1.4.1.9"
        assert packets[1][SNMP].value_oid == "1.3.6.1.4.1.8072.3.2.10"
        assert packets[1][SNMP].enterprise is None


def _tshark(dfilter: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [_TSHARK, "-n", "-r", str(OID_PCAP), "-Y", dfilter, "-T", "fields", "-e", "frame.number"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=_TSHARK_TIMEOUT,
        check=False,
    )


def _tshark_frames(dfilter: str) -> set[int]:
    result = _tshark(dfilter)
    assert result.returncode == 0, result.stderr
    return {int(line) for line in result.stdout.split()}


class TestTsharkEvidence:
    """What tshark does with an OID filter: the reasons nothing but presence is pushed."""

    @pytest.mark.parametrize(
        "dfilter",
        [
            'snmp.name == "1.3.6.1.2.1.1.2.0"',
            'snmp.name > "1.3.6.1.2.1.1.9"',
            'snmp.name in {"1.3.6.1.2.1.1.2.0"}',
            'snmp.name contains "1.3.6"',
        ],
    )
    def test_a_quoted_oid_is_rejected(self, dfilter: str) -> None:
        result = _tshark(dfilter)
        assert result.returncode != 0
        assert "cannot be converted from a string" in result.stderr

    def test_matches_is_rejected(self) -> None:
        result = _tshark('snmp.name matches "^1"')
        assert result.returncode != 0
        assert "cannot participate in matches comparison" in result.stderr

    def test_a_bare_oid_compares_the_encoding_not_the_text(self) -> None:
        assert _tshark_frames("snmp.name == 1.3.6.1.2.1.1.2.0") == {1}
        # Frame 5 prints 1.3.6, but its encoding (2b 06 81) is not 1.3.6's.
        assert _tshark_frames("snmp.name == 1.3.6") == set()
        # Byte order puts .10 above .9 (frame 3), and the encodings of frames 5
        # and 6 sort above it too, as does frame 11's, which prints empty; the
        # text puts .10 below .9.
        assert _tshark_frames("snmp.name > 1.3.6.1.2.1.1.9") == {3, 4, 5, 6, 8, 9, 10, 11}

    def test_a_bare_oid_orders_the_encoding_not_the_arcs(self) -> None:
        # Well formed, and still not arc order: 16383 is ff 7f and 16384 is
        # 81 80 00, so tshark puts 1.3.6.16383 (frame 8) above 1.3.6.16384
        # (frame 9). Numeric arc order is the API's proposal, not tshark parity.
        assert _tshark_frames("frame.number in {8, 9} && snmp.name > 1.3.6.16384") == {8}
        assert _tshark_frames("frame.number in {8, 9} && snmp.name < 1.3.6.16383") == {9}

    def test_bounds_quantify_per_comparison_and_a_range_per_occurrence(self) -> None:
        # Frame 10 holds 1.3.6.1.2.1.0 and 1.3.6.1.2.1.3, neither in the
        # subtree 1.3.6.1.2.1.1, but each satisfies one bound. The same is true
        # of the Python and SQL backends (the straddle rows of MATRIX).
        assert _tshark_frames("snmp.name >= 1.3.6.1.2.1.1 && snmp.name < 1.3.6.1.2.1.2") == {
            1,
            3,
            4,
            10,
        }
        assert _tshark_frames("snmp.name in {1.3.6.1.2.1.1 .. 1.3.6.1.2.1.2}") == {1, 3}


@dataclass(frozen=True)
class Row:
    """One expression, the frames it selects, and the ``-Y`` the plan carries.

    ``expected`` is what the pcap path selects. ``stored`` is what an engine
    reading ``-T fields`` rows selects (the residual over ``_fields()`` and the
    workspace's SQL): the same, unless the expression answers frame 11's lone
    empty value differently from absence.
    """

    label: str
    expr: Expr
    expected: frozenset[int]
    dfilter: str | None
    residual: bool
    stored: frozenset[int]


def row(
    label: str,
    expr: Expr,
    expected: set[int],
    *,
    dfilter: str | None = None,
    stored: set[int] | None = None,
) -> Row:
    """A row whose OID value tests are residual; *dfilter* is the pushed remainder."""
    return Row(
        label,
        expr,
        frozenset(expected),
        dfilter,
        residual=True,
        stored=frozenset(expected if stored is None else stored),
    )


SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
SUBTREE = r"^1\.3\.6\.1\.2\.1\.1(\.|$)"

MATRIX: list[Row] = [
    # -Y sees frame 11's name; the workspace stored it as absent.
    Row(
        "present",
        NAME.present(),
        ALL_FRAMES - {2},
        "(snmp.name)",
        residual=False,
        stored=ALL_FRAMES - {2, LONE_EMPTY},
    ),
    row("==", NAME == SYS_OBJECT_ID, {1}),
    row("!= (absent included)", NAME != SYS_OBJECT_ID, set(ALL_FRAMES - {1})),
    row("value oid ==", SNMP.value_oid == "1.3.6.1.4.1.8072.3.2.10", {1}),
    row("enterprise ==", SNMP.enterprise == "1.3.6.1.4.1.9", {2}),
    row("malformed encodings by their text", NAME.in_(["1.3.6", "1.3.1", "0"]), {5, 6, 7}),
    # Frame 11's only name prints empty: the residual reads -T ek to see it.
    row("the empty rendering", NAME == "", {4, LONE_EMPTY}, stored={4}),
    row(
        "not the empty rendering",
        NAME != "",
        set(ALL_FRAMES - {4, LONE_EMPTY}),
        stored=set(ALL_FRAMES - {4}),
    ),
    row("the empty rendering sorts first", NAME < "1", {4, 7, LONE_EMPTY}, stored={4, 7}),
    row("a pattern the empty rendering matches", NAME.matches("^$"), {4, LONE_EMPTY}, stored={4}),
    row("> is text order", NAME > "1.3.6.1.2.1.1.9", {4, 8, 9, 10}),
    # tshark adds frame 8 (1.3.6.16383) by its encoding; text and arcs do not.
    row("> is not byte order", NAME > "1.3.6.16384", {4}),
    row("text range", NAME.in_([("1.3.6.1.2.1.1", "1.3.6.1.2.1.1.9")]), {1, 3}),
    row("contains", NAME.contains("1.3.6.1.2.1.1."), {1, 3}),
    row("subtree by matches", NAME.matches(SUBTREE), {1, 3}),
    # Frame 10 has no member of the subtree, but one occurrence per bound.
    row(
        "independent bounds straddle the subtree",
        (NAME >= "1.3.6.1.2.1.1") & (NAME < "1.3.6.1.2.1.2"),
        {1, 3, 4, 10},
    ),
    row("a range tests one occurrence", NAME.in_([("1.3.6.1.2.1.1", "1.3.6.1.2.1.2")]), {1, 3}),
    row(
        "refused term inside an or",
        (SNMP.enterprise == "1.3.6.1.4.1.9") | (NAME == "2.999.1"),
        {2, 4},
    ),
    row(
        "pushed presence and a residual",
        NAME.present() & (NAME > "1.3.6.1.2.1.1.9"),
        {4, 8, 9, 10},
        dfilter="(snmp.name)",
    ),
]

_IDS = [item.label for item in MATRIX]


@pytest.fixture(scope="module")
def workspace(tmp_path_factory: pytest.TempPathFactory) -> Path:
    duckdb = pytest.importorskip("duckdb")
    del duckdb
    from wireseq.workspace import Workspace

    path = tmp_path_factory.mktemp("oid") / "ws.duckdb"
    with Workspace(path, mode="rw") as ws:
        result = ws.materialize(OID_PCAP, list(ALL_REFS))
        assert result.row_count == len(ALL_FRAMES)
    return path


class TestRowSetParity:
    @pytest.mark.parametrize("item", MATRIX, ids=_IDS)
    def test_pushdown_and_residual_as_planned(self, item: Row) -> None:
        cap = Capture(OID_PCAP).filter(item.expr)
        plan = cap.plan()
        assert plan.dfilter == item.dfilter, plan.explain()
        assert (plan.residual is not None) is item.residual, plan.explain()
        assert {_frame(pkt) for pkt in cap} == item.expected

    @pytest.mark.parametrize("item", MATRIX, ids=_IDS)
    def test_a_projection_selects_the_same_frames(self, item: Row) -> None:
        # A residual over an OID reads -T ek even under a projection, so
        # select() cannot turn frame 11's empty name into absence.
        cap = Capture(OID_PCAP).filter(item.expr).select(FRAME_NUMBER)
        plan = cap.plan()
        assert plan.dfilter == item.dfilter, plan.explain()
        assert plan.mode == ("ek" if item.residual else "fields"), plan.explain()
        assert {_frame(pkt) for pkt in cap} == item.expected

    @pytest.mark.parametrize("item", MATRIX, ids=_IDS)
    def test_python_residual_in_both_reader_modes(self, item: Row) -> None:
        predicate = compile_predicate(item.expr)
        assert {_frame(pkt) for pkt in _ek() if predicate(pkt)} == item.expected
        assert {_frame(pkt) for pkt in _fields() if predicate(pkt)} == item.stored

    @pytest.mark.parametrize("item", MATRIX, ids=_IDS)
    def test_workspace_sql(self, workspace: Path, item: Row) -> None:
        # The workspace materializes through -T fields, so it stores frame
        # 11's lone empty name as absent (docs/semantics.md).
        from wireseq.workspace import Workspace

        with Workspace(workspace) as ws:
            frames = {r.frame_number for r in ws.query().filter(item.expr)}
        assert frames == item.stored


class TestWorkspaceRoundTrip:
    def test_rows_keep_the_printed_text(self, workspace: Path) -> None:
        from wireseq.workspace import Workspace

        with Workspace(workspace) as ws:
            rows = {r.frame_number: r for r in ws.query().select(*ALL_REFS)}
        stored = {n: r.get_all(NAME) for n, r in rows.items() if r.get_all(NAME)}
        assert stored == _fields_expected(NAME)
        # The known loss: frame 11's lone empty name is stored as absent.
        assert rows[LONE_EMPTY].get_all(NAME) == ()
        assert rows[4].get_all(NAME) == ("1.3", "2.999.1", "")
        assert rows[2].get(SNMP.enterprise) == "1.3.6.1.4.1.9"
        assert rows[1].get(SNMP.value_oid) == "1.3.6.1.4.1.8072.3.2.10"
