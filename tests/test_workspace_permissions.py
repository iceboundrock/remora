"""copy_permissions, compact()'s use of it, and what the directory protects (#85, #147).

compact() swaps in a temp file DuckDB creates with this process's defaults.
These tests pin three things. The temp has the workspace file's mode before
any row is copied into it, and the compacted file keeps it. The temp and its
``.wal`` sit inside an owner-only directory for as long as they hold rows,
because a mode set after DuckDB creates a file cannot revoke a descriptor
opened before it, and the ``.wal`` never gets one.
And the workspace's own ``.wal`` is created with the process defaults, a
known DuckDB limitation pinned so a fixed DuckDB is noticed. A restricted
workspace in a directory whose defaults are wider is the case that fails
without all that: ``0o600`` under umask ``022``.
"""

from __future__ import annotations

import contextlib
import os
import re
import stat
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest

import wireseq.workspace.workspace as workspace_module
from wireseq.workspace.errors import WorkspaceError
from wireseq.workspace.permissions import copy_permissions
from wireseq.workspace.workspace import Workspace

duckdb = pytest.importorskip("duckdb")


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


@pytest.fixture
def shared_dir(tmp_path: Path) -> Iterator[Path]:
    """A directory whose defaults let other users read new files.

    The umask is pinned to ``022`` for the test, so a new file is ``0o644``
    whatever the developer's own umask is, and the directory itself is set to
    ``0o755``, since ``mkdir`` ran under that umask too.
    """
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, 0o755)
    previous = os.umask(0o022)
    try:
        yield shared
    finally:
        os.umask(previous)


class _ProbingConnection:
    """compact()'s source connection, running a probe as a statement starts."""

    def __init__(self, con: Any, probes: Mapping[str, Callable[[], None]]) -> None:
        self._con = con
        self._probes = probes

    def execute(self, query: str, *args: Any) -> Any:
        for prefix, probe in self._probes.items():
            if query.startswith(prefix):
                probe()
        return self._con.execute(query, *args)

    def close(self) -> None:
        self._con.close()


def _probe_compact(
    monkeypatch: pytest.MonkeyPatch, probes: Mapping[str, Callable[[], None]]
) -> None:
    real_connect = workspace_module._connect

    def connect(path: str, *, read_only: bool) -> Any:
        return _ProbingConnection(real_connect(path, read_only=read_only), probes)

    monkeypatch.setattr(workspace_module, "_connect", connect)


def _stagings(path: Path) -> list[Path]:
    """compact()'s staging directories beside the workspace at ``path`` (#147).

    Their names do not embed the workspace's, so the marker inside says whose
    they are.
    """
    expected = workspace_module._staging_marker(path.name)
    found = []
    for p in path.parent.iterdir():
        if not p.name.startswith("wireseq-compact-") or p.is_symlink() or not p.is_dir():
            continue
        with contextlib.suppress(OSError):
            if (p / "wireseq-compact").read_bytes().startswith(expected):
                found.append(p)
    return sorted(found)


def _compact_temp(path: Path) -> Path:
    """The temp database of the one compact in flight on the workspace at ``path``.

    ``compact.duckdb`` inside its private staging directory.
    """
    (staging,) = _stagings(path)
    return staging / "compact.duckdb"


def _stale_staging(path: Path) -> Path:
    """Leave what a compact of ``path`` killed mid-copy leaves: its marked
    staging directory, the temp and the temp's ``.wal``."""
    staging = workspace_module._make_staging(path)
    workspace_module._append_claim(staging, workspace_module._STAGING_CLAIM)
    (staging / "compact.duckdb").write_bytes(b"garbage from an interrupted compact")
    (staging / "compact.duckdb.wal").write_bytes(b"garbage wal")
    return staging


def _snapshot(root: Path, *, but: str | None = None) -> dict[str, tuple[str, object, int]]:
    """Everything under ``root`` without following links: kind, content and mode.

    ``but`` leaves out one top-level entry, such as the workspace a compact
    rewrites.
    """
    found: dict[str, tuple[str, object, int]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for entry in (*dirnames, *filenames):
            p = Path(dirpath) / entry
            rel = p.relative_to(root).as_posix()
            if rel == but:
                continue
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                found[rel] = ("link", os.readlink(p), 0)
            elif stat.S_ISDIR(st.st_mode):
                found[rel] = ("dir", None, stat.S_IMODE(st.st_mode))
            else:
                found[rel] = ("file", p.read_bytes(), stat.S_IMODE(st.st_mode))
    return found


def _insert_row(ws: Workspace) -> None:
    with ws.write() as con:
        con.execute(
            "INSERT INTO pkts (frame_number, frame_time) "
            "VALUES (7, TIMESTAMP '2024-01-01 00:00:00')"
        )


class TestCopyPermissions:
    def test_fresh_file_gets_the_source_mode(self, shared_dir: Path) -> None:
        src = shared_dir / "src"
        src.write_bytes(b"src")
        os.chmod(src, 0o600)
        dst = shared_dir / "dst"
        dst.write_bytes(b"dst")
        assert _mode(dst) == 0o644  # the umask's default is wider
        copy_permissions(src, dst)
        assert _mode(dst) == 0o600
        assert dst.read_bytes() == b"dst"


class TestCompactPermissions:
    def test_temp_is_restricted_before_any_row_is_copied(
        self, shared_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = shared_dir / "ws.duckdb"
        with Workspace(path, mode="rw") as ws:
            _insert_row(ws)
        # Without the copy the temp would have the umask's 0o644, which is wider.
        assert _mode(path) == 0o644
        os.chmod(path, 0o600)
        seen: list[int] = []

        with Workspace(path, mode="rw") as ws:
            with monkeypatch.context() as m:
                _probe_compact(
                    m, {"COPY FROM DATABASE": lambda: seen.append(_mode(_compact_temp(path)))}
                )
                ws.compact()
            with ws.read() as con:
                rows = con.execute("SELECT frame_number FROM pkts").fetchall()
        assert seen == [0o600]
        assert _mode(path) == 0o600
        assert rows == [(7,)]

    def test_refuses_before_copying_when_restrictions_cannot_be_carried(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "ws.duckdb"
        error = PermissionError(13, "simulated: cannot set permissions", "the temp")
        copies: list[str] = []
        temps: list[Path] = []

        def cannot_copy(src: Path, dst: Path) -> None:
            # Names only: compact works on the realpath, which may respell
            # the directory (macOS /private/var).
            tmp = _compact_temp(path)
            assert (src.name, dst.parent.name, dst.name) == (
                path.name,
                tmp.parent.name,
                tmp.name,
            )
            temps.append(tmp)
            raise error

        with Workspace(path, mode="rw") as ws:
            _insert_row(ws)
            with monkeypatch.context() as m:
                m.setattr(workspace_module, "copy_permissions", cannot_copy)
                _probe_compact(m, {"COPY FROM DATABASE": lambda: copies.append("copy")})
                with pytest.raises(WorkspaceError, match="access restrictions") as excinfo:
                    ws.compact()
            assert excinfo.value.__cause__ is error
            assert "unchanged" in str(excinfo.value)
            assert copies == []
            (tmp,) = temps
            assert not tmp.exists()
            assert not tmp.with_name(tmp.name + ".wal").exists()
            assert _stagings(path) == []
            with ws.read() as con:
                rows = con.execute("SELECT frame_number FROM pkts").fetchall()
            assert rows == [(7,)]
            ws.compact()  # the refusal released the lock and both identity flags
        leftovers = [p.name for p in tmp_path.iterdir() if p.name != path.name]
        assert leftovers == []


class TestCompactStaging:
    """compact()'s temp and its .wal live in an owner-only directory (#147)."""

    def test_temp_and_wal_hold_rows_only_inside_a_private_directory(
        self, shared_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = shared_dir / "ws.duckdb"
        with Workspace(path, mode="rw") as ws:
            _insert_row(ws)
        os.chmod(path, 0o600)
        # The directory everyone may enter: what the temp would sit in otherwise.
        assert _mode(shared_dir) & 0o005 == 0o005
        seen: dict[str, object] = {}
        scratch: list[Path] = []

        def staged() -> dict[str, object]:
            (staging,) = _stagings(path)
            scratch.append(staging)
            return {
                "beside": sorted(p.name for p in shared_dir.iterdir()),
                "scratch_mode": _mode(staging),
                "scratch_owner": os.lstat(staging).st_uid,
                "inside": sorted(p.name for p in staging.iterdir()),
            }

        def at_copy() -> None:
            seen["copy"] = staged()
            seen["tmp_mode"] = _mode(_compact_temp(path))

        def at_detach() -> None:
            # COPY wrote rows into the temp's .wal, created with the umask's
            # 0o644; only the directory keeps other users from it.
            seen["detach"] = staged()
            tmp_wal = _compact_temp(path).with_name("compact.duckdb.wal")
            seen["wal_mode"] = _mode(tmp_wal)
            seen["wal_size"] = tmp_wal.stat().st_size

        real_replace = os.replace

        def at_swap(src: Path, dst: Path) -> None:
            # Final, closed and without a .wal, the temp is swapped in from
            # inside the staging directory.
            seen["swap"] = staged()
            seen["swap_src"] = (src.parent.name, src.name)
            seen["swap_mode"] = _mode(src)
            real_replace(src, dst)

        with Workspace(path, mode="rw") as ws:
            _probe_compact(
                monkeypatch, {"COPY FROM DATABASE": at_copy, "DETACH compact_dst": at_detach}
            )
            monkeypatch.setattr(os, "replace", at_swap)
            ws.compact()
            monkeypatch.undo()
            with ws.read() as con:
                rows = con.execute("SELECT frame_number FROM pkts").fetchall()
        # One staging directory, this compact's, throughout.
        assert len(set(scratch)) == 1
        name = scratch[0].name
        assert re.fullmatch(r"wireseq-compact-[0-9a-f]{16}", name)
        private = {
            "beside": sorted(["ws.duckdb", name]),
            "scratch_mode": 0o700,
            "scratch_owner": os.stat(path).st_uid,  # this process's user
        }
        assert seen["copy"] == {**private, "inside": ["compact.duckdb", "wireseq-compact"]}
        assert seen["detach"] == {
            **private,
            "inside": ["compact.duckdb", "compact.duckdb.wal", "wireseq-compact"],
        }
        assert seen["tmp_mode"] == 0o600
        assert seen["wal_mode"] == 0o644
        assert isinstance(seen["wal_size"], int)
        assert seen["wal_size"] > 0
        assert seen["swap"] == {**private, "inside": ["compact.duckdb", "wireseq-compact"]}
        assert seen["swap_src"] == (name, "compact.duckdb")
        assert seen["swap_mode"] == 0o600
        # The compacted file keeps the workspace's mode, and nothing of the
        # compact is left beside it.
        assert _mode(path) == 0o600
        assert rows == [(7,)]
        assert sorted(p.name for p in shared_dir.iterdir()) == ["ws.duckdb"]

    def test_staging_directory_is_private_under_a_permissive_umask(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "ws.duckdb"
        with Workspace(path, mode="rw") as ws:
            _insert_row(ws)
        modes: list[int] = []
        previous = os.umask(0)
        try:
            with Workspace(path, mode="rw") as ws:
                _probe_compact(
                    monkeypatch,
                    {"COPY FROM DATABASE": lambda: modes.append(_mode(_compact_temp(path).parent))},
                )
                ws.compact()
        finally:
            os.umask(previous)
        assert modes == [0o700]

    @pytest.mark.parametrize("stale_mode", [0o755, 0o700, 0o500])
    def test_stale_staging_directory_is_removed_under_the_lock(
        self, tmp_path: Path, stale_mode: int
    ) -> None:
        path = tmp_path / "ws.duckdb"
        with Workspace(path, mode="rw") as ws:
            _insert_row(ws)
        # What a compact killed mid-copy leaves, in whatever mode.
        scratch = _stale_staging(path)
        os.chmod(scratch, stale_mode)
        try:
            with Workspace(path, mode="rw") as ws:
                if stale_mode == 0o500:
                    # Entries of a directory its owner cannot write cannot be
                    # removed (as root they can, so the test asks the kernel).
                    removable = os.access(scratch, os.W_OK)
                    if not removable:
                        with pytest.raises(WorkspaceError, match="remove it and retry"):
                            ws.compact()
                        assert (scratch / "compact.duckdb").exists()
                        os.chmod(scratch, 0o700)
                ws.compact()
                with ws.read() as con:
                    rows = con.execute("SELECT frame_number FROM pkts").fetchall()
        finally:
            if scratch.exists():
                os.chmod(scratch, 0o700)
        assert rows == [(7,)]
        assert sorted(p.name for p in tmp_path.iterdir()) == ["ws.duckdb"]

    def test_symlinks_at_staging_names_are_not_followed_or_removed(self, tmp_path: Path) -> None:
        # A symlink is never a compact's own staging, even one pointing at a
        # directory that would pass for it; neither it nor its target is
        # touched.
        path = tmp_path / "ws.duckdb"
        with Workspace(path, mode="rw") as ws:
            _insert_row(ws)
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        lookalike = _stale_staging(elsewhere / "ws.duckdb")
        (tmp_path / ("wireseq-compact-" + "0" * 16)).symlink_to(lookalike, target_is_directory=True)
        (tmp_path / "ws.duckdb.compacting").symlink_to(elsewhere, target_is_directory=True)
        before = _snapshot(tmp_path)
        with Workspace(path, mode="rw") as ws:
            ws.compact()
        assert _snapshot(tmp_path, but="ws.duckdb") == {
            k: v for k, v in before.items() if k != "ws.duckdb"
        }
        assert before["wireseq-compact-" + "0" * 16][0] == "link"

    def test_refuses_to_swap_when_the_temp_wal_outlives_detach(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "ws.duckdb"
        with Workspace(path, mode="rw") as ws:
            _insert_row(ws)
        real_connect = workspace_module._connect

        class _WalLeftBehind(_ProbingConnection):
            def execute(self, query: str, *args: Any) -> Any:
                result = super().execute(query, *args)
                if query.startswith("DETACH compact_dst"):
                    # A DuckDB whose detach did not fold the .wal back in.
                    tmp = _compact_temp(path)
                    tmp.with_name(tmp.name + ".wal").write_bytes(b"rows not in the temp")
                return result

        def connect(path_: str, *, read_only: bool) -> Any:
            return _WalLeftBehind(real_connect(path_, read_only=read_only), {})

        swaps: list[Path] = []
        monkeypatch.setattr(workspace_module, "_connect", connect)
        monkeypatch.setattr(os, "replace", lambda src, dst: swaps.append(src))
        with Workspace(path, mode="rw") as ws:
            with pytest.raises(WorkspaceError, match="still present after detaching"):
                ws.compact()
            monkeypatch.undo()
            assert swaps == []
            with ws.read() as con:
                rows = con.execute("SELECT frame_number FROM pkts").fetchall()
            assert rows == [(7,)]
            ws.compact()
        assert sorted(p.name for p in tmp_path.iterdir()) == ["ws.duckdb"]


class TestWorkspaceWal:
    """The workspace's own .wal: a DuckDB limitation, not something wireseq can fix (#147).

    DuckDB creates a database's ``.wal`` with the process defaults, not with
    the database file's mode, and a committed row sits in it until the next
    checkpoint. wireseq has no hook between DuckDB creating the file and
    writing to it, and neither a ``chmod`` after the fact (a descriptor opened
    before it stays usable) nor a process-wide ``umask`` change (not
    thread-safe) is a fix, so the directory is the documented boundary. The
    test states the behaviour wireseq would want and is a strict xfail: the day
    a DuckDB release creates the ``.wal`` with the database's mode it starts
    passing, the strict xfail fails the run, and the boundary in
    docs/workspace.md is due for a second look.
    """

    @pytest.mark.xfail(
        strict=True,
        reason="DuckDB creates the .wal with the process defaults, not the database's mode (#147)",
    )
    def test_committed_rows_wal_has_the_database_mode(
        self, shared_dir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = shared_dir / "ws.duckdb"
        wal = path.with_name(path.name + ".wal")
        with Workspace(path, mode="rw"):
            pass
        os.chmod(path, 0o600)
        observed: list[tuple[int, int]] = []
        real_connect = workspace_module._connect

        class _ProbeAtClose(_ProbingConnection):
            def close(self) -> None:
                # After write() committed, before the close checkpoints the
                # .wal away: the moment the committed row is in it.
                if wal.exists():
                    observed.append((_mode(wal), wal.stat().st_size))
                super().close()

        def connect(path_: str, *, read_only: bool) -> Any:
            return _ProbeAtClose(real_connect(path_, read_only=read_only), {})

        with Workspace(path, mode="rw") as ws:
            monkeypatch.setattr(workspace_module, "_connect", connect)
            _insert_row(ws)
            monkeypatch.undo()
        assert len(observed) == 1
        wal_mode, wal_size = observed[0]
        assert wal_size > 0  # the committed row is in it
        assert wal_mode == _mode(path)  # fails today: 0o644 beside 0o600
