"""Workspace lifecycle: connection and lock ownership (issue #28).

DuckDB holds a single-writer lock: one long-lived read-write connection
blocks every other process's reads. :class:`Workspace` therefore opens
read-only by default, and in ``"rw"`` mode holds **no** persistent
connection at all — every operation acquires a short-lived read-write
connection and releases it promptly, so the file stays readable by other
processes between writes. Nothing at module level opens or caches a
connection, and duckdb itself is imported lazily inside the connect
helper, keeping the package import-pure like its siblings.

A DuckDB checkpoint truncates only *trailing* free blocks, so deleting
everything largely shrinks the file on its own while scattered deletes
leave interior free blocks the file keeps forever;
:meth:`Workspace.compact` reclaims those by rewriting into a temp file
and atomically swapping it in, holding the source's exclusive lock
across both steps so a concurrent writer cannot slip a commit into the
gap, and so an interrupted compact always leaves the original intact.

The swap primitive lives in :mod:`remora.workspace.swap`, which is where the
Windows rename semantics are explained.

The file lock cannot arbitrate *within* one process — same-process
connections to one file share DuckDB's database instance — so a
module-level registry keyed by the file's *identity* (``st_dev`` and
``st_ino``, so every spelling, symlink and hard link of one file lands on
one entry) makes writes and compaction mutually exclusive across every
:class:`Workspace` object and thread here. It holds plain counters and
flags, never a connection.

Identity keys move under compaction, which is the one thing the registry
has to survive: ``compact`` swaps a new inode into the path, so its flag
is held under **both** the old and the new identity — claimed the moment
the temp is final and released only after the source connection is
closed — and every writer re-stats the file after taking its slot,
retrying if the identity moved in between. Neither side of the swap has
a window: a writer that stats before it and one that stats after it both
land on a key the compact is holding. The claim itself is validated the
same way: another *process's* compact can swap the inode between the
stat and this compact's connect, so the identity is re-checked once the
source's exclusive lock is held — under which no swap can happen — and
the claim retried against the new file on a mismatch.
"""

from __future__ import annotations

import functools
import os
import re
import secrets
import stat
import sys
import tempfile
import threading
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from datetime import datetime
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING, Any, Final, Literal

from remora.capture import _resolve_tshark
from remora.expr import Expr
from remora.fields import FieldRef
from remora.reader.process import TsharkProcess
from remora.workspace import annotations as _annotations
from remora.workspace.annotations import AnnotationRecord, AnnotationScope
from remora.workspace.attach import (
    Attachment,
    apply_attachments,
    attach_database,
    detach_database,
    is_duplicate_database_error,
    roll_back_attachments,
    validate_alias,
)
from remora.workspace.errors import (
    SchemaVersionError,
    WorkspaceAliasError,
    WorkspaceError,
    WorkspaceModeError,
)
from remora.workspace.export import export_parquet as _export_parquet
from remora.workspace.materialize import (
    MaterializeResult,
    TsharkRunner,
    detect_tshark_version,
    materialize_into,
)
from remora.workspace.permissions import copy_permissions, copy_permissions_to_descriptor
from remora.workspace.query import Query
from remora.workspace.schema import check_compatible, create_schema
from remora.workspace.streams import StreamsResult, build_streams
from remora.workspace.swap import (
    SourceReplacedError,
    remove_file,
    replace_file,
    stat_unfollowed,
)

if TYPE_CHECKING:
    from duckdb import DuckDBPyConnection

__all__ = ["Workspace"]

Mode = Literal["ro", "rw"]

_MODES: tuple[Mode, ...] = ("ro", "rw")

# compact()'s staging: one directory per compact, created beside the workspace
# file as ``remora-compact-<16 hex digits>`` and marked as that workspace's by
# a marker file inside (see _make_staging). The name does not embed the
# workspace's, so its length is fixed whatever the workspace is called; the
# marker alone says whose it is. On POSIX it holds the temp database and its
# .wal; on Windows the temp is the sibling file ``<staging name>.tmp`` (see
# _staging_temp), whose identity a claim file inside records.
_STAGING_PREFIX: Final = "remora-compact-"
_STAGING_TOKEN: Final = re.compile(r"[0-9a-f]{16}")
_STAGING_MARKER: Final = "remora-compact"
# The temp inside a POSIX staging directory. A fixed name, never the
# workspace's, so no workspace name can collide with the marker.
_STAGING_DB: Final = "compact.duckdb"
_STAGING_CLAIM: Final = "temp-claim"

# Whether the temp is the staging directory's sibling rather than inside it,
# as on Windows (see _staging_temp). Read at call time, so a test can run the
# Windows layout on any platform.
_TEMP_BESIDE_STAGING: bool = sys.platform == "win32"

# ``(st_dev, st_ino)`` normally; the resolved pathname only as a fallback for
# a file that cannot be stat'ed (see :func:`_file_key`).
_FileKey = tuple[int, int] | str


class _FileState:
    """Per-file coordination shared by every Workspace in this process."""

    __slots__ = ("busy", "compacting")

    def __init__(self) -> None:
        self.busy = 0  # write()/rw-read() bodies currently executing
        self.compacting = False


# Same-process connections to one file share DuckDB's database instance, so
# the file lock cannot arbitrate between Workspace objects in this process.
# This registry does; it holds plain counters and flags, never a connection.
_FILE_STATES: Final[dict[_FileKey, _FileState]] = {}
_FILE_STATES_GUARD: Final[threading.Lock] = threading.Lock()


def _file_key(path: Path) -> _FileKey:
    """Identity of the file behind ``path`` for the coordination registry.

    ``os.stat`` follows symlinks, and one inode has one ``(st_dev, st_ino)``
    no matter how the path spells it — case aliases and hard links included,
    which pathname-based keys get wrong on case-insensitive filesystems.
    Computed fresh for every operation rather than cached, because
    ``compact()`` swaps the inode: operations that begin after the swap key
    on the new file, which is correct — the old inode can no longer be
    reached through any path — and is safe because ``compact()`` flags the
    new identity too, from the moment the temp is final. A stat is a
    snapshot either way, so callers pair it with a re-stat once their slot
    is held (:func:`_acquire_write_slot_validated`). Falls back to the
    resolved pathname when the file cannot be stat'ed, so acquisition never
    masks the real error the connect attempt is about to raise.
    """
    try:
        st = os.stat(path)
    except OSError:
        return os.path.realpath(path)
    return (st.st_dev, st.st_ino)


def _acquire_write_slot(key: _FileKey, path: Path) -> None:
    with _FILE_STATES_GUARD:
        state = _FILE_STATES.setdefault(key, _FileState())
        if state.compacting:
            raise WorkspaceError(
                f"a compact() is in progress on {path}; writes and rw-mode "
                f"reads fail fast until it finishes"
            )
        state.busy += 1


def _release_write_slot(key: _FileKey) -> None:
    with _FILE_STATES_GUARD:
        state = _FILE_STATES[key]
        state.busy -= 1
        if state.busy == 0 and not state.compacting:
            del _FILE_STATES[key]


def _acquire_write_slot_validated(path: Path) -> _FileKey:
    """Acquire a write slot whose key provably matches the live file.

    A compact() can swap the inode between the stat and the acquire, leaving
    the slot keyed to a dead file. Re-statting after the acquire closes that
    window: once the slot is held, no compact can begin under this key, so a
    matching re-stat proves the key is the live file's identity; on a
    mismatch the slot is released and the acquire retried against the new
    file.
    """
    while True:
        key = _file_key(path)
        _acquire_write_slot(key, path)
        if _file_key(path) == key:
            return key
        _release_write_slot(key)


def _begin_compact(key: _FileKey, path: Path) -> None:
    with _FILE_STATES_GUARD:
        state = _FILE_STATES.setdefault(key, _FileState())
        if state.busy:
            raise WorkspaceError(
                f"workspace {path} has a write() or read() in flight; "
                f"compact() would swap the file out from under it"
            )
        if state.compacting:
            raise WorkspaceError(f"another compact() is already in progress on {path}")
        state.compacting = True


def _end_compact(key: _FileKey) -> None:
    with _FILE_STATES_GUARD:
        state = _FILE_STATES[key]
        state.compacting = False
        if state.busy == 0:
            del _FILE_STATES[key]


def _connect(path: str, *, read_only: bool) -> DuckDBPyConnection:
    """Open a DuckDB connection, importing duckdb only now.

    Raises:
        ImportError: If duckdb is not installed, naming the extra that
            provides it.
    """
    try:
        import duckdb
    except ImportError as exc:
        raise ImportError(
            "the remora workspace requires duckdb; install it with pip install 'remora[workspace]'"
        ) from exc
    return duckdb.connect(path, read_only=read_only)


def _staging_marker(name: str) -> bytes:
    """What compact()'s marker holds in a staging directory for workspace ``name``."""
    return b"remora compact staging v1\n" + os.fsencode(name) + b"\n"


def _wal(path: Path) -> Path:
    """DuckDB's write-ahead log for the database at ``path``."""
    return path.with_name(path.name + ".wal")


def _staging_temp(staging: Path) -> Path:
    """The temp database of the compact that owns ``staging``.

    On POSIX the temp is inside the private staging directory. On Windows it
    is beside the workspace, where DuckDB's share mode protects it and it
    inherits the workspace directory's ACL rather than the staging
    directory's (#147); the staging directory only reserves its name.
    """
    if _TEMP_BESIDE_STAGING:
        return staging.with_name(staging.name + ".tmp")
    return staging / _STAGING_DB


def _temp_claim(st: os.stat_result) -> bytes:
    """What the claim file holds for a sibling temp whose ``lstat`` is ``st``."""
    return b"remora compact temp v1\n%d %d\n" % (st.st_dev, st.st_ino)


def _write_exclusive(path: Path, data: bytes) -> None:
    """Create ``path``, which must not exist, owner-only, holding ``data``."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _claim_temp(staging: Path, st: os.stat_result | None = None) -> bytes:
    """Record in ``staging`` the identity of the sibling temp, and return the claim.

    ``st`` is the temp's status. :func:`_create_temp_beside` passes the
    :func:`os.fstat` of the descriptor it created the temp with, while it
    still holds it open, so the file the claim names is provably this
    compact's: on Windows nothing can remove or rename a file while a handle
    without delete sharing is open on it. Without ``st`` the file now at the
    temp's name is claimed, read by :func:`remora.workspace.swap.stat_unfollowed`.
    A sibling is outside the staging directory, so its name alone proves
    nothing: after the swap whatever appears at the name is another file.
    The swap, a failing compact and a later one's cleanup act on the sibling
    only while it is the very file claimed here, and check that through the
    handle they act with (see :func:`_remove_temp`). On NTFS a file ID
    carries a sequence number, so a file created after the temp is gone does
    not take over its identity.
    """
    if st is None:
        st = stat_unfollowed(_staging_temp(staging))
    claim = _temp_claim(st)
    _write_exclusive(staging / _STAGING_CLAIM, claim)
    return claim


def _read_claim(staging: Path) -> bytes | None:
    """The claim a compact wrote into ``staging``, or ``None`` if there is none."""
    try:
        with open(staging / _STAGING_CLAIM, "rb") as claim_file:
            return claim_file.read(4096)
    except OSError:
        return None


@functools.cache
def _empty_database_image() -> bytes:
    """The bytes of a database file DuckDB has just created, holding nothing.

    compact() writes these into the Windows sibling temp it creates itself:
    DuckDB refuses to attach an empty file, and letting ``ATTACH`` create the
    temp would leave no proof that what it attached is compact's (see
    :func:`_create_temp_beside`). Made once per process in a directory of its
    own; the file holds no row, so where it is made reveals nothing.
    """
    with tempfile.TemporaryDirectory(prefix="remora-compact-image-") as scratch:
        image = Path(scratch) / _STAGING_DB
        _connect(str(image), read_only=False).close()
        data = image.read_bytes()
        _wal(image).unlink(missing_ok=True)
    return data


def _is_claimed(st: os.stat_result, claim: bytes) -> bool:
    """True when ``st`` is the status of the regular file ``claim`` records.

    A reparse point (a symlink or junction, opened as itself) never is.
    """
    return (
        stat.S_ISREG(st.st_mode)
        and not getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        and _temp_claim(st) == claim
    )


def _same_file(path: Path, claim: bytes) -> bool:
    """True when ``path`` is, as of this call, the file ``claim`` records.

    A check by name, which only refuses early: whatever is at a name can
    change the next instant, so acting on the file goes through
    :func:`remora.workspace.swap.replace_file` or :func:`_remove_temp`,
    which check the file they act on.
    """
    try:
        return _is_claimed(stat_unfollowed(path), claim)
    except OSError:
        return False


def _create_temp_beside(staging: Path, source: Path) -> bytes:
    """Create the Windows sibling temp of ``staging`` as a new, empty database.

    A pathname found free proves nothing: another program can create a file
    there before DuckDB would, and ``ATTACH`` would open it and a failing
    compact remove it. So compact creates the file itself, with
    ``O_CREAT | O_EXCL``, which fails on any existing entry instead of opening
    it, writes :func:`_empty_database_image` into it and, while still holding
    it open, records its identity in the claim (:func:`_claim_temp`). Created
    in place, it inherits the workspace directory's ACL, as a file DuckDB
    creates there would (#147). The returned claim is what the swap and every
    later removal check the file they act on against, so a file that has
    since replaced the temp at its name is never swapped in or removed.

    Through the same descriptor, before anything is written into the file,
    it gets the access restrictions of ``source``, the workspace file
    (:func:`remora.workspace.permissions.copy_permissions_to_descriptor`).
    The claim and the restrictions are thus bound to one file, the one this
    call created: a file another program puts at the temp's name, at any
    instant, keeps its own permissions (R8-F1), and ``ATTACH`` of it is
    refused by the claim.

    Raises:
        FileExistsError: Something is already at the temp's name; it is left
            alone.
        WorkspaceError: ``source``'s restrictions could not be carried onto
            the temp; the temp is removed.
        OSError: The temp could not be created, filled or claimed; whatever
            this call created is removed.
    """
    tmp = _staging_temp(staging)
    image = _empty_database_image()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    claim: bytes | None = None
    try:
        with os.fdopen(fd, "wb") as f:
            # The descriptor's own status: the file this call created, not
            # whatever is at its name by now.
            st = os.fstat(f.fileno())
            claim = _temp_claim(st)
            try:
                copy_permissions_to_descriptor(source, f.fileno(), name=tmp)
            except OSError as exc:
                raise WorkspaceError(_restrictions_refused(source, exc)) from exc
            f.write(image)
            f.flush()
            _claim_temp(staging, st)
    except BaseException:
        if claim is not None:
            with suppress(OSError):
                _remove_temp(staging, claim)
        raise
    return claim


def _make_staging(target: Path) -> Path:
    """Create and mark this compact's own staging directory beside ``target``.

    The name is fresh, so nothing another program or another workspace
    keeps beside ``target`` is ever reused or replaced: ``mkdir`` fails on
    any existing entry and another name is tried, the way
    :func:`tempfile.mkdtemp` does. ``0o700`` is never widened by the umask.
    The marker naming ``target`` is what lets a later compact recognize the
    directory as its own debris if this one is killed (see
    :func:`_own_stale_stagings`).
    """
    while True:
        staging = target.with_name(_STAGING_PREFIX + secrets.token_hex(8))
        try:
            os.mkdir(staging, 0o700)
        except FileExistsError:
            continue
        break
    try:
        _write_exclusive(staging / _STAGING_MARKER, _staging_marker(target.name))
    except BaseException:
        with suppress(OSError):
            _remove_staging(staging)
        raise
    return staging


def _is_own_stale_staging(staging: Path, name: str) -> bool:
    """True when ``staging`` is provably a compact staging directory of workspace ``name``.

    Every condition must hold: a real directory (not a symlink or junction),
    owned by this user on POSIX, holding the marker naming ``name`` and
    nothing but the regular files a compact creates there. Anything else may
    belong to someone else and is left alone. On Windows this says nothing
    about the sibling temp, which :func:`_remove_temp` judges by its claim.
    """
    try:
        st = os.lstat(staging)
        if not stat.S_ISDIR(st.st_mode):
            return False
        if getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return False
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            return False
        allowed = {_STAGING_MARKER}
        if _TEMP_BESIDE_STAGING:
            allowed.add(_STAGING_CLAIM)
        else:
            allowed |= {_STAGING_DB, _STAGING_DB + ".wal"}
        entries = os.listdir(staging)
        if _STAGING_MARKER not in entries or not set(entries) <= allowed:
            return False
        if not all(stat.S_ISREG(os.lstat(staging / entry).st_mode) for entry in entries):
            return False
        expected = _staging_marker(name)
        with open(staging / _STAGING_MARKER, "rb") as marker:
            return marker.read(len(expected) + 1) == expected
    except OSError:
        return False


def _own_stale_stagings(target: Path) -> list[Path]:
    """The staging directories earlier, interrupted compacts of ``target`` left.

    Only called with ``target``'s exclusive lock held, so no compact of it is
    in flight: a staging directory of ``target`` is either debris or that of a
    compact that has already swapped and is about to remove it. Candidates
    are the exact ``remora-compact-<16 hex digits>`` names, and each must
    pass :func:`_is_own_stale_staging` for ``target``'s name, so the staging
    of another workspace in the same directory is never a candidate. A
    directory that cannot be listed yields none.
    """
    try:
        names = os.listdir(target.parent)
    except OSError:
        return []
    return [
        target.with_name(entry)
        for entry in sorted(names)
        if entry.startswith(_STAGING_PREFIX)
        and _STAGING_TOKEN.fullmatch(entry[len(_STAGING_PREFIX) :])
        and _is_own_stale_staging(target.with_name(entry), target.name)
    ]


def _remove_temp(staging: Path, claim: bytes | None) -> None:
    """Remove what of the temp of ``staging``'s compact provably is that compact's.

    Inside a POSIX staging directory, the temp and its ``.wal``, whatever is
    there: only the owner can put anything in it. In the Windows layout the
    sibling temp only while it is the very file ``claim`` records, checked
    and removed as one file (:func:`remora.workspace.swap.remove_file`: one
    handle that does not share deletion on Windows, a move into the private
    staging directory in the layout's POSIX stand-in), so a file that
    replaces the temp at its name at any instant, before the check or after
    it, is never removed. Without ``claim`` (a compact killed between
    creating the temp and writing the claim) or once the claimed file is
    gone (renamed over the workspace by the swap), whatever is at the name
    is left alone. Never the sibling's ``.wal``, a separate file at a
    derived name, outside the staging directory, that no claim covers.
    DuckDB creates and deletes that file itself, so a name found occupied
    may be DuckDB's leftover or anyone else's file (one created after a
    detach deleted the temp's own, say), and compact leaves it alone (#147).
    """
    tmp = _staging_temp(staging)
    if not _TEMP_BESIDE_STAGING:
        _wal(tmp).unlink(missing_ok=True)
        tmp.unlink(missing_ok=True)
        return
    # The check by name spares a file that plainly is not the temp the move
    # into the staging directory the POSIX stand-in makes; remove_file checks
    # again the file it removes, after the last moment it could be replaced.
    if claim is None:
        return
    recorded: bytes = claim
    if _same_file(tmp, recorded):
        remove_file(tmp, lambda st: _is_claimed(st, recorded), holding=staging)


def _restrictions_refused(source: Path, exc: OSError) -> str:
    """The refusal when the temp cannot be given the workspace's restrictions."""
    return (
        f"compact() could not give the rewritten file the access restrictions of {source} "
        f"({exc}), and refuses rather than copy the workspace into a file other users may "
        "be able to open. The workspace is unchanged"
    )


def _replaced_temp(tmp: Path) -> str:
    """The refusal when the Windows sibling temp is no longer the file compact created."""
    return (
        f"compact() found {tmp}, the file it created to rewrite the workspace into, "
        "replaced by a file it did not create, and refuses rather than write into, swap "
        "in or remove it. The workspace is unchanged"
    )


def _remove_staging(staging: Path) -> None:
    """Remove a staging directory this compact owns, once its temp is dealt with.

    The caller first removes what of the temp is the compact's
    (:func:`_remove_temp`). Then the claim goes, and the marker last before
    the directory, so a removal that fails part way leaves debris a later
    compact still recognizes. Only the entries a compact creates are removed,
    never a tree, so whatever else has appeared in the directory makes the
    final ``rmdir`` fail rather than be deleted.
    """
    (staging / _STAGING_CLAIM).unlink(missing_ok=True)
    (staging / _STAGING_MARKER).unlink(missing_ok=True)
    staging.rmdir()


def _quote_path(path: str) -> str:
    """Escape a path for interpolation into a single-quoted SQL literal."""
    return path.replace("'", "''")


def _quote_ident(name: str) -> str:
    """Quote a SQL identifier, escaping embedded double quotes."""
    return '"' + name.replace('"', '""') + '"'


class Workspace:
    """A remora workspace file and the discipline for connecting to it.

    Args:
        path: The workspace file. In ``"rw"`` mode a missing file is
            created; in ``"ro"`` mode it is an error.
        mode: ``"ro"`` (the default) holds one long-lived read-only
            connection for the workspace's lifetime; concurrent readers in
            other processes are unaffected. ``"rw"`` holds no connection
            between operations: each write takes the exclusive DuckDB
            write lock only for its own short transaction.
    """

    def __init__(self, path: str | os.PathLike[str], mode: Mode = "ro") -> None:
        if mode not in _MODES:
            raise ValueError(f"mode must be 'ro' or 'rw', not {mode!r}")
        self._path = Path(os.fspath(path))
        self._mode: Mode = mode
        # Held only in ro mode; rw mode never keeps a connection open.
        self._con: DuckDBPyConnection | None = None
        self._opened = False
        # Alias -> attachment, in the order attached. Replayed onto every
        # connection this workspace opens, because a DuckDB ATTACH lives on the
        # database instance and rw mode holds no connection between operations.
        self._attachments: dict[str, Attachment] = {}

    @property
    def path(self) -> Path:
        """The workspace file."""
        return self._path

    @property
    def mode(self) -> Mode:
        """The mode the workspace was constructed with."""
        return self._mode

    def open(self) -> Workspace:
        """Open the workspace, creating it first when rw mode needs to.

        Opening always verifies the schema version. In rw mode a brand-new
        (empty) database gets the schema; a non-empty database is never
        touched before :func:`~remora.workspace.schema.check_compatible`
        accepts it, so an old-format file is refused rather than
        half-upgraded.

        Returns:
            This workspace, for use as ``with Workspace(...) as ws:``.

        Raises:
            WorkspaceError: If already open, or ro mode finds no file.
            SchemaVersionError: If the file is not a compatible workspace.
            ImportError: If duckdb is not installed.
        """
        if self._opened:
            raise WorkspaceError("workspace is already open")
        if self._mode == "ro":
            if not self._path.exists():
                raise WorkspaceError(
                    f"no workspace at {self._path}; create one by opening "
                    f"with Workspace(path, mode='rw')"
                )
            con = _connect(str(self._path), read_only=True)
            try:
                check_compatible(con)
            except BaseException:
                con.close()
                raise
            self._con = con
        else:
            con = _connect(str(self._path), read_only=False)
            try:
                if self._is_empty(con):
                    create_schema(con)
                check_compatible(con)
            finally:
                con.close()
        self._opened = True
        return self

    def close(self) -> None:
        """Close the workspace, dropping any recorded attachments. Idempotent.

        Attachments are per-``Workspace`` state, so closing forgets them: the
        shared read lock each one held on its peer file is released, and
        reopening this workspace starts with nothing attached.
        """
        if self._con is not None:
            self._con.close()
            self._con = None
        self._attachments.clear()
        self._opened = False

    def __enter__(self) -> Workspace:
        return self.open()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def _require_open(self) -> None:
        if not self._opened:
            raise WorkspaceError("workspace is not open; use it as a context manager")

    def _replay_attachments(self, con: DuckDBPyConnection) -> None:
        """Replay recorded attachments, naming the one that fails.

        Everything ``apply_attachments`` can refuse is a failure of *this*
        workspace's operation, whatever the operation was about: replay runs on
        every connection, so an unattachable peer fails a ``materialize()`` that
        never mentions it. A raw ``_duckdb.IOException`` there names neither the
        alias nor the remedy, so every non-workspace failure is translated —
        with the alias, the path and the way out, which is to
        :meth:`detach` it.

        One attachment at a time, so the message can name the one that failed.
        That costs one ``duckdb_databases()`` read per recorded attachment
        rather than one per connection; it is an in-memory catalog query, and
        recorded attachments number in the handfuls.

        Splitting the batch that way is also why the rollback lives here as
        well as inside :func:`~remora.workspace.attach.apply_attachments`: each
        call is atomic on its own, but the *batch* spans several of them, and a
        replay that raises must leave none of its attachments behind. Only what
        this replay attached is detached — an alias already live on the
        instance belongs to another connection.
        """
        attached_here: list[str] = []
        try:
            self._replay_each(con, attached_here)
        except BaseException:
            # All or nothing across the whole replay, not merely within each
            # call: an ATTACH lives on the database instance, so one left
            # behind by a failed replay outlives this connection whenever
            # another shares the instance — holding its peer's read lock,
            # invisible to a caller whose operation raised.
            roll_back_attachments(con, attached_here)
            raise

    def _replay_each(self, con: DuckDBPyConnection, attached_here: list[str]) -> None:
        """Replay one attachment at a time, recording what actually attached."""
        for attachment in self._attachments.values():
            try:
                attached_here.extend(apply_attachments(con, (attachment,)))
            except SchemaVersionError as exc:
                raise SchemaVersionError(
                    f"cannot re-attach {attachment.alias!r} at {attachment.path}: "
                    f"{exc}; detach it to continue"
                ) from exc
            except WorkspaceError:
                raise
            except Exception as exc:
                raise WorkspaceError(
                    f"cannot re-attach {attachment.alias!r} at {attachment.path}: "
                    f"{exc}; detach it to continue"
                ) from exc

    @contextmanager
    def read(self) -> Iterator[DuckDBPyConnection]:
        """Yield a connection for reading.

        In ro mode this is the workspace's held read-only connection. In
        rw mode it is a short-lived connection opened for this read and
        closed on exit — opened read-write, not read-only, because DuckDB
        refuses two live same-process connections to one file with
        different configurations, and a caller may nest a read inside
        :meth:`write`. Callers must not write through the yielded
        connection; writes go through :meth:`write`, which owns the
        one-transaction discipline.

        Every connection carries this workspace's :attr:`attachments`: the
        rw-mode connection has them replayed onto it as it opens, and the
        ro-mode held connection is the one they were attached on.

        Raises:
            WorkspaceError: In rw mode, if a :meth:`compact` on this file is
                in progress anywhere in this process — mirroring the
                fail-fast lock error a second process gets; or if replaying a
                recorded attachment fails for a reason with no more specific
                type below — a peer that no longer exists, or one another
                process holds read-write. A replay message always names the
                alias, the path and the remedy: :meth:`detach` it.
            WorkspaceAliasError: If an alias this workspace recorded is
                already attached to a different file, or writable, on the
                connection's database instance.
            SchemaVersionError: If a peer replaced at its path since it was
                attached is no longer a workspace of this layout version.
        """
        self._require_open()
        if self._mode == "ro":
            assert self._con is not None
            yield self._con
            return
        key = _acquire_write_slot_validated(self._path)
        try:
            con = _connect(str(self._path), read_only=False)
            try:
                self._replay_attachments(con)
                yield con
            finally:
                con.close()
        finally:
            _release_write_slot(key)

    @contextmanager
    def write(self) -> Iterator[DuckDBPyConnection]:
        """Yield a short-lived read-write connection wrapping one transaction.

        The transaction commits on clean exit and rolls back on exception;
        the connection closes either way, releasing DuckDB's exclusive
        write lock promptly so other processes can read between writes.

        This workspace's :attr:`attachments` are replayed onto the connection
        before the transaction opens, so the write body can read across them —
        read-only, as always. They stay attached even if the transaction rolls
        back, which is why the replay happens outside it.

        Raises:
            WorkspaceModeError: In ro mode; reopen with
                ``Workspace(path, mode='rw')`` to write.
            WorkspaceError: If a :meth:`compact` on this file is in progress
                anywhere in this process — mirroring the fail-fast lock
                error a second process gets; or if replaying a recorded
                attachment fails for a reason with no more specific type below
                — a peer that no longer exists, or one another process holds
                read-write. A replay message always names the alias, the path
                and the remedy: :meth:`detach` it.
            WorkspaceAliasError: If an alias this workspace recorded is
                already attached to a different file, or writable, on the
                connection's database instance.
            SchemaVersionError: If a peer replaced at its path since it was
                attached is no longer a workspace of this layout version.
        """
        self._require_open()
        if self._mode == "ro":
            raise WorkspaceModeError(
                f"workspace {self._path} is open read-only; reopen with "
                f"Workspace(path, mode='rw') to write"
            )
        key = _acquire_write_slot_validated(self._path)
        try:
            con = _connect(str(self._path), read_only=False)
            try:
                # Before BEGIN: a ROLLBACK undoes an ATTACH issued inside the
                # transaction, so replaying there would lose the attachments
                # exactly when an exception makes a caller want them least.
                self._replay_attachments(con)
                con.execute("BEGIN")
                try:
                    yield con
                except BaseException:
                    con.execute("ROLLBACK")
                    raise
                con.execute("COMMIT")
            finally:
                con.close()
        finally:
            _release_write_slot(key)

    def add_annotation(
        self,
        scope: AnnotationScope,
        target_id: int,
        key: str,
        value: str | None = None,
        *,
        protocol: str | None = None,
        created_at: datetime | None = None,
    ) -> int:
        """Attach an annotation to a packet or stream in one transaction.

        A stream annotation names its target by ``(protocol, target_id)``, the
        pair ``streams`` is keyed by; see
        :mod:`remora.workspace.annotations`.

        Args:
            scope: ``"packet"`` (``target_id`` is a frame number) or
                ``"stream"`` (``target_id`` is a stream id).
            target_id: The frame number or stream id being annotated.
            key: Short label, e.g. ``"verdict"``. Must not be empty.
            value: Free-form body, or ``None`` for a bare tag.
            protocol: Required for ``scope="stream"`` (``"tcp"``/``"udp"``),
                refused for ``scope="packet"``.
            created_at: When the annotation was made; defaults to now.

        Returns:
            The new ``annotation_id``, taken from the ``meta.info``
            high-water mark :mod:`remora.workspace.annotations` documents:
            monotonic, and never reused.

        Raises:
            WorkspaceModeError: In ro mode.
            ValueError: If ``scope``, ``key`` or ``protocol`` is invalid — a
                stream annotation without a legal protocol, or a packet
                annotation with one.
            WorkspaceError: If the workspace holds annotation rows but no
                ``next_annotation_id`` mark — the deleted-id history is
                unrecoverable, so no seed can honour the never-reused
                guarantee. The message names the manual escape;
                :mod:`remora.workspace.annotations` documents the policy.
                Nothing is modified.
            duckdb.Error: If another thread's :meth:`write` transaction is
                allocating an id at the same moment — ``TransactionException``
                when both advance an existing mark, ``ConstraintException``
                when both seed a missing one. The transaction rolls back
                whole, so no annotation is written and no id is shared;
                whether to retry is the caller's decision.
        """
        with self.write() as con:
            return _annotations.add_annotation(
                con, scope, target_id, key, value, protocol=protocol, created_at=created_at
            )

    def remove_annotation(self, annotation_id: int) -> bool:
        """Remove one annotation by id, in one transaction.

        Args:
            annotation_id: The id :meth:`add_annotation` returned.

        Returns:
            Whether a row was removed.

        Raises:
            WorkspaceModeError: In ro mode.
        """
        with self.write() as con:
            return _annotations.remove_annotation(con, annotation_id)

    def remove_annotations(
        self,
        *,
        scope: AnnotationScope | None = None,
        target_id: int | None = None,
        key: str | None = None,
        protocol: str | None = None,
    ) -> int:
        """Remove every annotation matching the filters, in one transaction.

        Args:
            scope: Restrict to one scope.
            target_id: Restrict to one frame number / stream id. A bare stream
                id matches the tcp and the udp conversation alike; pair it with
                ``protocol`` to mean one.
            key: Restrict to one label.
            protocol: Restrict to one stream protocol.

        Returns:
            How many annotations were removed.

        Raises:
            WorkspaceModeError: In ro mode.
            ValueError: If no filter is given.
        """
        with self.write() as con:
            return _annotations.remove_annotations(
                con, scope=scope, target_id=target_id, key=key, protocol=protocol
            )

    def delete_orphan_annotations(self) -> int:
        """Remove annotations whose target is gone, in one transaction.

        Orphans are kept and flagged until this is called explicitly; see
        :mod:`remora.workspace.annotations` for the policy.

        Returns:
            How many orphaned annotations were removed.

        Raises:
            WorkspaceModeError: In ro mode.
        """
        with self.write() as con:
            return _annotations.delete_orphan_annotations(con)

    def list_annotations(
        self,
        *,
        scope: AnnotationScope | None = None,
        target_id: int | None = None,
        key: str | None = None,
        protocol: str | None = None,
    ) -> tuple[AnnotationRecord, ...]:
        """List annotations, each flagged for orphanhood. Works in ro mode.

        Args:
            scope: Restrict to one scope.
            target_id: Restrict to one frame number / stream id. A bare stream
                id matches the tcp and the udp conversation alike; pair it with
                ``protocol`` to mean one.
            key: Restrict to one label.
            protocol: Restrict to one stream protocol.

        Returns:
            Matching annotations, ascending by ``annotation_id``.
        """
        with self.read() as con:
            return _annotations.list_annotations(
                con, scope=scope, target_id=target_id, key=key, protocol=protocol
            )

    def export_parquet(self, table: str, path: str | os.PathLike[str]) -> Path:
        """Write one workspace table to a Parquet file. Works in ro mode.

        Parquet is remora's *export* format, not its storage format: the live
        workspace stays DuckDB-native because it is mutable (annotations),
        and this is how a table leaves for delivery, archival or a downstream
        Spark/Athena load. The whole export is a single DuckDB ``COPY``
        statement, so a table of any size streams to disk without a row
        passing through Python.

        This is a read, so it runs through :meth:`read` and works in ro mode;
        it never opens a write connection.

        **The export is a derivative, not a replacement for the capture.** It
        holds the table's columns and nothing else: no packet payloads, no
        fields that were never projected into a column, and no ``meta``
        catalog. The pcap remains the source of truth, and a question about a
        field nobody materialized has to go back to it.

        The exported schema mirrors the stored one with **exactly two
        deliberate exceptions**, listed here because they are the whole of the
        divergence for any schema remora wrote: DuckDB's Parquet writer cannot
        represent these two types exactly, and shipping a silent corruption is
        worse than shipping a documented type change.

        * ``UHUGEINT`` (``FT_IPv6``) would be written as a ``double`` — 53
          bits of mantissa for a 128-bit address, so
          ``7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff`` and ``8000::`` collide on
          one value. It is exported as **exact decimal text** instead, the same
          form :mod:`remora.workspace.types` already binds IPv6 with; read it
          back with ``IPv6Address(int(text))`` or ``CAST(col AS UHUGEINT)``.
        * ``INTERVAL`` (``FT_RELATIVE_TIME``) would be written at Parquet's
          millisecond interval resolution, truncating microseconds. It is
          exported as text (``'00:00:00.001234'``), which casts straight back
          with ``CAST(col AS INTERVAL)``.

        Both rewrites apply at list depth too, so ``UHUGEINT[]`` exports as
        ``list<string>``. Every other column type passes through unchanged —
        ``UINTEGER`` IPv4 columns stay unsigned ``uint32``, narrow ints keep
        their width, and a multi-value ``T[]`` column stays ``list<T>``.
        :mod:`remora.workspace.export` holds the full mapping.

        Args:
            table: ``"pkts"``, ``"streams"`` or ``"annotations"``. A table name
                cannot be a bound parameter, so the set is closed and anything
                else is refused.
            path: Destination file, replaced if it exists. It must not be this
                workspace's own file or its ``.wal`` sidecar — under any
                spelling, symlink or hard link — since that would destroy the
                workspace. The export is written inside a private ``0700``
                directory beside the destination and renamed into place, so the
                replacement is atomic and a failed export leaves the previous
                file untouched. What that leaves: the destination's directory
                is trusted, and another process moving the database itself onto
                this path mid-export is not defended against — neither is
                something a writer can guard.
                :mod:`remora.workspace.export` states both boundaries.

        Returns:
            The path written.

        Raises:
            ValueError: If ``table`` is not one of the three exportable tables.
            WorkspaceError: If ``path`` is this workspace's database file or its
                write-ahead log (refused before anything is written), if the
                workspace is not open, or — in rw mode — if a :meth:`compact` on
                this file is in progress in this process.
            OSError: If the destination's directory cannot hold the temporary
                directory, or the rename into place fails.
        """
        with self.read() as con:
            return _export_parquet(con, table, path)

    def materialize(
        self,
        pcap: str | os.PathLike[str],
        fields: Sequence[FieldRef[Any]] = (),
        # `filter` shadows the builtin deliberately, mirroring Capture.filter.
        filter: Expr | None = None,
        *,
        tshark: str | None = None,
        tshark_version: str | None = None,
        batch_size: int = 1024,
        runner: TsharkRunner | None = None,
    ) -> MaterializeResult:
        """Stream a capture's projected fields into ``pkts`` in one transaction.

        Writes are rw-only, and the whole run — spawning tshark, reading its
        output, appending every batch — happens inside a single
        :meth:`write` transaction. So the exclusive write lock is held for
        as long as tshark takes on this capture, and is released when this
        method returns *or* raises: a failure rolls back every appended row
        and every column the projection added, leaving the workspace exactly
        as it was.

        ``filter`` must be fully pushable to a tshark display filter. There
        is no Python-side residual here, unlike :class:`remora.Capture`, and
        that is a correctness requirement: the cache key records the
        dfilter, so rows produced by a half-pushed filter would be stored as
        if the ``-Y`` alone had selected them, and a later query with a
        different residual would silently reuse them.

        A workspace that already holds a materialization is *reused* rather
        than re-run: a request whose fields are a subset of what is stored is
        a cache hit that spawns no dissecting tshark at all, a request adding
        fields backfills just those columns, and a request that changes the
        capture, the filter, the tshark version or its arguments is refused
        with :class:`~remora.workspace.errors.MaterializationMismatchError`.

        A backfill aligns its rescan to the stored rows by matching frame
        numbers as a set, which establishes row alignment only. Whether the
        columns it does *not* rescan still hold values from the same capture
        contents rests on the #27 fingerprint, which is a sample rather than a
        whole-file digest: an in-place middle edit preserving size, mtime and
        the sampled blocks is invisible to it, so a backfill can in principle
        join new-field values from an edited capture to older columns read
        from the original. That is an accepted cache-integrity limitation
        inherited from #27 and documented in
        :mod:`remora.workspace.materialize`; materialize into a fresh
        workspace file when a capture may have been mutated in place.
        :func:`~remora.workspace.materialize.materialize_into` documents the
        comparison rule and why refusing beats rematerializing in place.

        A hit spawns no *dissecting* tshark, which is the cost reuse exists to
        avoid — but it still runs the ``tshark --version`` probe when
        ``tshark_version`` is omitted, and that is deliberate: the version is
        one of the components the decision compares, so it must be read from
        the live binary rather than assumed from the stored key. Reusing the
        recorded version instead would make every workspace hit forever across
        a tshark upgrade that changes how the capture dissects. Pass
        ``tshark_version`` explicitly to guarantee the call spawns no
        subprocess at all.

        Args:
            pcap: Capture file to read.
            fields: Field refs to project. Duplicates of one abbrev
                collapse; ``frame.number`` / ``frame.time`` need no column
                of their own, since the ``pkts`` row key already holds them.
            filter: Display-filter expression pushed to tshark as ``-Y``.
            tshark: tshark executable to run; defaults to ``$TSHARK`` and
                then to ``tshark`` on ``PATH``.
            tshark_version: Version of that binary, recorded as a cache-key
                component. Probed with :func:`detect_tshark_version` when
                omitted, which spawns ``tshark --version``; pass it to skip
                that.
            batch_size: Rows per ``executemany``, bounding memory on a
                capture of any size.
            runner: Builds the tshark run from the argv — the injection
                seam. Defaults to
                :class:`~remora.reader.process.TsharkProcess`.

        Returns:
            What was decided and written: the outcome, row and batch counts,
            the cache key the workspace now holds, the pushed filter, every
            materialized field and the ones this call added.

        Raises:
            WorkspaceModeError: In ro mode. Raised before anything is
                spawned or probed, so a read-only workspace has no
                subprocess side effects.
            WorkspaceError: If the workspace is not one this pipeline can
                reuse — packet data no cache key describes, a cache key and
                field registry that disagree, a registered column missing from
                ``pkts`` or retyped under it, or ``pkts`` rows whose
                ``frame_number`` is duplicated or ``NULL`` when a backfill
                needs to match on it. Also if a requested field claims a
                ``pkts`` skeleton column name, if a backfill scan's row keys
                are not exactly the stored ones, or if a :meth:`compact` on
                this file is in progress in this process.
            MaterializationMismatchError: If the workspace already
                materializes a different capture, filter, tshark version or
                tshark argument vector.
            ColumnNameCollisionError: If two distinct abbrevs map onto one
                column name.
            UnsupportedExprError: If ``filter`` cannot be pushed to tshark.
            TsharkNotFoundError: If the tshark binary cannot be run — but
                which failures reach you as this error depends on the path
                taken. When ``tshark_version`` is omitted the version probe
                runs first, and :func:`detect_tshark_version` converts *any*
                OS-level failure to execute the binary into this error:
                missing, not executable, or a path naming a directory. When
                ``tshark_version`` is supplied the probe is skipped, and only
                a *missing* binary is converted — that conversion happens at
                spawn time in
                :class:`~remora.reader.process.TsharkProcess`, which handles
                ``FileNotFoundError`` alone, so every other ``OSError`` (a
                directory path, arriving as ``IsADirectoryError``)
                propagates as itself. That asymmetry lives in the M1 reader
                and is stated here rather than papered over; unifying it is
                tracked as a follow-up.
            TsharkError: If the binary's version, probed or passed, is below
                the supported minimum, which is refused before anything is
                dissected or written. Also if the run exits non-zero
                (:class:`remora.reader.process.TsharkError`, raised at end of
                stream). The transaction rolls back, so a partial run leaves
                the workspace as it was.
            ValueError: If ``batch_size`` is below 1, if ``tshark_version``
                is not a version, if a capture path or argv element cannot be
                stored, or if a field declared scalar occurs more than once
                in one packet.
            OSError: If ``pcap`` cannot be read for its fingerprint.
        """
        # write() first, so ro mode is refused before a subprocess is spawned.
        with self.write() as con:
            resolved = _resolve_tshark(tshark)
            version = (
                tshark_version if tshark_version is not None else detect_tshark_version(resolved)
            )
            run: TsharkRunner = TsharkProcess if runner is None else runner
            return materialize_into(
                con,
                pcap=pcap,
                fields=fields,
                filter=filter,
                tshark=resolved,
                tshark_version=version,
                runner=run,
                batch_size=batch_size,
            )

    def query(self, *, alias: str | None = None) -> Query:
        """Start a query over this workspace's, or an attached workspace's, rows.

        The cache-side counterpart of :class:`remora.Capture`: the same ``Expr``
        trees, compiled to a DuckDB predicate instead of a display filter, over
        columns that were dissected once. The returned query is immutable and
        chainable (``ws.query().filter(TCP.port == 443).select(IP.src)``) and
        touches the database only when it is iterated, exported or rendered.

        Every execution goes through :meth:`read`, so this works in ro mode: a
        ``Query`` never enters the write API and never writes — no :meth:`write`
        call, no DDL, no DML. (In rw mode :meth:`read` still opens a
        read-write-*configured* connection, for the same-process reason
        documented there; what the query issues on it is ``SELECT`` either way.)
        A field the workspace holds no column for, or one whose declaration
        disagrees with the stored catalog, is refused by name before any
        generated SQL reaches DuckDB; see :mod:`remora.workspace.query`.

        Args:
            alias: Query a workspace attached with :meth:`attach` instead of
                this one. The query then selects from ``alias.main.pkts`` and
                validates every referenced field against *that* workspace's
                ``meta.fields``, so a field materialized here but not there is
                refused with the alias named. ``Query`` stays single-table; a
                cross-capture *join* is ordinary SQL over the connection
                :meth:`read` hands out.

        Returns:
            A new :class:`~remora.workspace.query.Query`.

        Raises:
            WorkspaceAliasError: If ``alias`` names no attached workspace.
        """
        if alias is not None and alias not in self._attachments:
            attached = ", ".join(self._attachments) or "none"
            raise WorkspaceAliasError(
                f"no workspace is attached as {alias!r}; attached: {attached}"
            )
        return Query(self, alias)

    def build_streams(self) -> StreamsResult:
        """Roll materialized packets up into ``streams`` in one transaction.

        Sessionization is the capability a display filter cannot express: a
        filter selects packets, this aggregates the conversations they belong
        to — per-stream endpoints, packet and byte counts, first/last frame
        and timestamp — so ``pkts`` can be joined back to the stream each row
        belongs to. :mod:`remora.workspace.streams` documents the record
        shape, the byte definition (``frame.len``, matching tshark's own
        conversation statistics) and the endpoint convention.

        The whole rebuild — delete plus one grouped insert per protocol — is
        a single :meth:`write` transaction, so the exclusive lock is held
        briefly and no reader ever sees the table empty. Rerunning it after a
        re-materialization replaces the rollups rather than duplicating them.

        Returns:
            How many streams were written, per protocol.

        Raises:
            WorkspaceModeError: In ro mode.
            MissingStreamFieldsError: If the fields sessionization reads were
                not materialized. Both protocols' fields are required, and
                the message names the exact abbrevs to add to
                :meth:`materialize`'s field set; nothing is modified.
            WorkspaceError: If a :meth:`compact` on this file is in progress
                in this process.
        """
        with self.write() as con:
            return build_streams(con)

    @property
    def attachments(self) -> Mapping[str, Path]:
        """Workspaces attached to this one, alias to file, in attach order."""
        return {alias: item.path for alias, item in self._attachments.items()}

    def attach(self, path: str | os.PathLike[str], alias: str) -> None:
        """Attach another workspace file read-only under ``alias``.

        Cross-capture correlation is why the workspace is DuckDB-native: an
        attached workspace's tables are reachable as ``alias.main.pkts`` and
        ``alias.meta.fields`` from raw SQL on the connection :meth:`read` hands
        out. Joining an attached ``pkts`` against this one is ordinary SQL::

            with ws.read() as con:
                con.execute(
                    'SELECT p.ip_src FROM main.pkts p '
                    'JOIN "peer".main.pkts q ON p.ip_src = q.ip_src'
                ).fetchall()

        **Read-only, in either mode.** The ATTACH always carries
        ``(READ_ONLY)``, so DuckDB refuses every write against an attached
        workspace whatever mode this one is open in. Cross-workspace writes are
        out of scope, and this is what makes them impossible rather than merely
        unattempted.

        Attachments are recorded on this workspace and replayed onto every
        connection it opens, because a DuckDB attachment belongs to the
        *database instance* rather than the connection and ``"rw"`` mode holds
        no connection between operations. :meth:`close` clears them. Each replay
        validates the file it attaches, after the ATTACH has opened and
        read-locked it — so a peer *replaced* at its path between operations is
        refused rather than adopted, however closely the replacement resembles
        the original on disk. A replay that fails names the alias, the path and
        :meth:`detach` as the remedy, and detaches whatever it had already
        attached, so a failed operation leaves no half-applied attachments
        holding read locks on peers; see :meth:`read` and :meth:`write`.

        One consequence worth knowing: an attachment binds to the **file** that
        was attached, not to the pathname. While an alias stays live on the
        database instance — continuously in ``"ro"`` mode, and for the duration
        of a body in ``"rw"`` — a replacement at its path does not change what
        the alias serves, and :attr:`attachments` goes on reporting a path
        whose current contents are not what queries against that alias see.
        :meth:`detach` and attach again to pick the replacement up; see
        :func:`remora.workspace.attach.apply_attachments`.

        **What an attachment costs.** It takes a shared read lock on the
        attached file for as long as it stays attached — which is for as long
        as a connection carrying it is open. Another process cannot write to
        the attached file meanwhile. Within *this* process the consequence
        depends on this workspace's mode: in ``"ro"`` mode the connection is
        held continuously, so the attached file cannot be opened read-write at
        all (DuckDB's ``Unique file handle conflict``) until it is detached; in
        ``"rw"`` mode the attachment — and its lock — exists only for the
        duration of each :meth:`read` / :meth:`write` body, so between
        operations ``Workspace(peer, mode="rw")`` opens fine. Opening the
        attached file ``mode="ro"`` is unaffected either way, as is
        :meth:`compact` on *this* workspace, which replays no attachment and
        copies only its own database.

        Args:
            path: The workspace file to attach. Must exist, must be a workspace
                of this library's layout version, and must not be this
                workspace's own file — under any spelling, symlink or hard
                link, since the comparison is by file identity
                (``(st_dev, st_ino)``) rather than by pathname.
            alias: Database name to reach it by. A bare SQL identifier
                (``[A-Za-z_][A-Za-z0-9_]*``), not one of DuckDB's reserved
                names ``main``/``temp``/``system``, not already attached here —
                **compared case-insensitively**, since DuckDB compares database
                names that way, so ``"Peer"`` is refused while ``"peer"`` is
                attached — and not this workspace's own database name.

        Raises:
            WorkspaceAliasError: If the alias is invalid, reserved, already in
                use (exactly, or differing from a recorded alias only in case —
                and whether this workspace recorded it or another ``Workspace``
                object on this same file attached it on the DuckDB instance the
                two share, which only DuckDB's binder can see), or names this
                workspace's own database.
            WorkspaceError: If the workspace is not open, if ``path`` does not
                exist or is this workspace's own file, or if DuckDB refuses the
                attach — a file that is not a DuckDB database, or one another
                process holds read-write.
            SchemaVersionError: If ``path`` is not a remora workspace, or its
                layout version is not this library's. Nothing is recorded and
                the alias is detached again, so a refused attach leaves no
                trace.
        """
        self._require_open()
        validate_alias(alias)
        # Case-insensitively, because DuckDB compares database names that way:
        # 'Peer' and 'peer' are one database to it, so a case-differing alias
        # would reach the ATTACH and come back as a generic binder error rather
        # than as this named refusal. The record stays case-sensitive on
        # purpose — folding the keys would change lookup semantics for
        # `attachments`, `detach`, `query(alias=)` and the replay check.
        recorded = next((a for a in self._attachments if a.lower() == alias.lower()), None)
        if recorded is not None:
            if recorded == alias:
                raise WorkspaceAliasError(
                    f"alias {alias!r} is already attached to "
                    f"{self._attachments[alias].path}; detach it first or choose another"
                )
            raise WorkspaceAliasError(
                f"alias {alias!r} differs only in case from {recorded!r}, already attached "
                f"to {self._attachments[recorded].path}; DuckDB compares database names "
                f"case-insensitively, so the two name one database — detach {recorded!r} "
                f"first or choose another alias"
            )
        resolved = Path(os.path.realpath(os.fspath(path)))
        # By file identity, not by pathname: (st_dev, st_ino) is the same for
        # every spelling of one file, symlinks and hard links alike, which
        # realpath gets wrong for a hard link. _file_key falls back to the
        # resolved pathname for a path it cannot stat, so a missing `path`
        # never keys equal to the (stat-able) open workspace file and the
        # missing-file refusal below still gets to name it.
        if _file_key(resolved) == _file_key(self._path):
            raise WorkspaceError(
                f"{path} is this workspace's own file; its tables are already "
                f"reachable as main.pkts"
            )
        if not resolved.exists():
            raise WorkspaceError(
                f"no workspace at {path} to attach as {alias!r}; create one by "
                f"opening it with Workspace(path, mode='rw')"
            )
        attachment = Attachment(alias=alias, path=resolved)
        with self.read() as con:
            row = con.execute("SELECT current_database()").fetchone()
            if row is not None and str(row[0]).lower() == alias.lower():
                raise WorkspaceAliasError(
                    f"alias {alias!r} is this workspace's own database name; choose another alias"
                )
            try:
                attach_database(con, attachment)
            except SchemaVersionError as exc:
                raise SchemaVersionError(f"cannot attach {path} as {alias!r}: {exc}") from exc
            except ImportError:
                raise
            except WorkspaceError:
                raise
            except Exception as exc:
                # An alias this workspace has not recorded can still be live on
                # the shared database instance, attached by another Workspace
                # object on this same file: same-process connections to one file
                # share the instance, and the duplicate check above compares
                # against *this* workspace's record only. DuckDB's binder is what
                # catches that shape, and a colliding alias is a
                # WorkspaceAliasError by #37's decision D7 whichever half found
                # it, so it is classified rather than reported as a generic
                # workspace failure.
                if is_duplicate_database_error(exc):
                    raise WorkspaceAliasError(
                        f"cannot attach {path} as {alias!r}: {exc}; another Workspace on "
                        f"{self._path} attached that alias on the DuckDB instance this "
                        f"one shares — detach it there, or choose another alias"
                    ) from exc
                raise WorkspaceError(f"cannot attach {path} as {alias!r}: {exc}") from exc
        # Recorded only after the connection block, so a refused attach leaves
        # nothing behind for the next connection to replay.
        self._attachments[alias] = attachment

    def detach(self, alias: str) -> None:
        """Detach a workspace attached by :meth:`attach`.

        What that takes is mode-dependent, because an attachment lives exactly
        as long as a connection carrying it. In ``"ro"`` mode the held
        connection is the one it was attached on, so the ``DETACH`` is issued
        there **before** the record is dropped: a statement that fails leaves
        the workspace exactly as it was, rather than reporting a failure for
        something that already took effect. In ``"rw"`` mode there is normally
        no connection between operations and therefore nothing attached (see
        the residual below for when that does not hold), so this is pure
        bookkeeping — dropping the record stops :meth:`read` and
        :meth:`write` replaying the alias onto the connections they open, which
        is the whole of what "attached" means there. No connection is opened
        for it, so a :meth:`detach` cannot fail on a lock or on a
        :meth:`compact` in flight.

        The rw-mode residual is the reach of "nothing is attached between
        operations", which holds only while **no** connection to this
        workspace's database file is live. The attach belongs to the database
        *instance*, so any live connection keeps the instance — and the
        attachment on it — alive: an enclosing :meth:`read` or :meth:`write`
        body, or one a caller opened themselves (a bare
        ``duckdb.connect(ws_path)`` held alongside). While one exists, a
        record-only rw-mode :meth:`detach` reports success but the alias stays
        attached on that instance, with three consequences. The alias remains
        queryable — through that connection and through a later :meth:`read`,
        which joins the same instance. Re-attaching under the same alias fails
        with DuckDB's ``database with name "peer" already exists``, so
        detach-then-reattach of one alias is not possible while a connection is
        live. And the peer's **shared read lock is still held** for that
        connection's lifetime, so ``Workspace(peer, mode="rw")`` can keep
        failing after a detach that reported success. Only once every
        connection to this file closes does the instance — and the attachment —
        go, and no later connection replays it. In ``"ro"`` mode none of this
        applies: the ``DETACH`` is really issued.

        Args:
            alias: The alias to detach.

        Raises:
            WorkspaceAliasError: If nothing is attached under that alias.
            WorkspaceError: If the workspace is not open.
        """
        self._require_open()
        if alias not in self._attachments:
            attached = ", ".join(self._attachments) or "none"
            raise WorkspaceAliasError(
                f"no workspace is attached as {alias!r}; attached: {attached}"
            )
        if self._mode == "ro":
            with self.read() as con:
                detach_database(con, alias)
        del self._attachments[alias]

    def compact(self) -> None:
        """Rewrite the workspace file to reclaim space.

        A checkpoint only truncates trailing free blocks, so a file stays
        large after scattered deletes; this copies every schema, table and
        row into a temp database and atomically swaps it in by renaming the
        temp over the open original. Each compact creates its own staging
        directory beside the original, ``remora-compact-<16 hex digits>``,
        under a name nothing else holds, with a marker file naming the
        workspace. The name is the same length whatever the workspace is
        called, so a workspace whose name is near the filesystem's limit
        compacts too. On POSIX the temp is written inside it as
        ``compact.duckdb``, and only the owner can enter it; on Windows the
        directory only reserves the name, and the temp is the sibling file
        ``remora-compact-<16 hex digits>.tmp``, which compact creates itself,
        exclusively, and fills with an empty database before ``ATTACH``; a
        claim file in the directory records its identity while the creating
        handle is still open. Either way the
        temp is renamed over the original from the same directory or one
        inside it, so the final rename never crosses a filesystem, and the
        staging directory is removed after the swap.
        The original is only ever replaced whole: an interruption at any
        point leaves it intact, and at worst a stale staging directory (with
        the temp and the ``.wal`` sidecar a hard kill mid-copy can leave)
        that the next compact removes once it holds the lock. It removes a
        staging directory only when it can prove the directory is this
        workspace's: a real directory owned by this user on POSIX, holding
        the marker naming this workspace and only the files a compact puts
        there. On Windows it swaps in or removes the sibling temp only as
        the file the claim names, checked through the very handle the rename
        or removal uses, so a file that replaces the temp at its name, even
        right after a check, is never swapped in or removed; a compact
        killed before writing the claim leaves its temp for removal by hand,
        and whatever appears at the name after the swap is left alone.
        Nothing claims the Windows
        temp's ``.wal``, a separate file at a derived name that DuckDB
        creates and deletes itself, so compact never removes one: a stale
        one, which a hard kill mid-copy can leave, is for removal by hand
        too. Anything else beside the workspace is never removed,
        whatever its name, including the ``<name>.compacting`` file a remora
        from before #147 used as its temp: delete such debris by hand.

        A workspace addressed through a symlink is compacted at its
        *resolved* target: the temp lives beside the real file and the swap
        replaces the real file, so the symlink itself survives instead of
        being turned into an independent regular file. A *hard* link cannot
        survive an atomic swap by construction — the replaced name gets a
        new inode while the other name keeps the old one, so the two
        diverge; coordination is unaffected (it follows file identity, and
        this compact holds the flag under both the pre- and post-swap
        identity, so writes are locked out through every alias for its
        whole duration), but a hardlinked alias goes on referring to the
        pre-compact file.

        Access restrictions survive the swap. The temp and its ``.wal`` are
        created with this process's defaults (the umask on POSIX, the
        directory's inherited ACL on Windows): on POSIX DuckDB creates both
        at ``ATTACH``, and on Windows compact creates the temp itself before
        ``ATTACH`` and DuckDB creates its ``.wal``. So each platform keeps
        other users away from them while they hold rows. On POSIX that is the
        ``0o700`` directory they are created in, which no other user can
        enter: a descriptor opened on the temp before its mode is set, or on
        its ``.wal``, which no mode is ever set on, needs a path through that
        directory (#147). On Windows DuckDB holds both without read or write
        sharing from ``ATTACH`` on, before any row is written. Whatever the
        platform, while the temp is still an empty database it gets the
        source's mode bits and, on Windows, the source's DACL and its
        inheritance setting, so the compacted file is exactly as restricted
        as the workspace was: a ``0o640`` workspace stays ``0o640``, and a
        Windows workspace made private inside a shared directory stays
        private (#132). On POSIX
        :func:`remora.workspace.permissions.copy_permissions` sets them by
        name right after ``ATTACH``, inside the private directory. On Windows,
        where the temp's name is in the shared directory and another program
        can put its own file there at any instant,
        :func:`remora.workspace.permissions.copy_permissions_to_descriptor`
        sets them before ``ATTACH``, through the descriptor that created the
        temp and from which its claim was read, so they reach only that file
        and never one at its name (R8-F1). If the restrictions cannot be carried over, compact
        raises :class:`WorkspaceError` before copying any row, and the
        workspace is unchanged. Ownership and other metadata follow the
        fresh file, because changing them would need privileges compact does
        not assume.

        None of that reaches the workspace's *own* ``.wal``, which DuckDB
        creates with the process defaults when a commit first writes to it
        (a ``0o600`` database gets a ``0o644`` ``.wal`` under umask ``022``)
        and which holds committed rows until the next checkpoint. remora has
        no hook between DuckDB creating it and writing to it, so the boundary
        that keeps other users from a workspace's data is its *directory*:
        keep a sensitive workspace in a directory only its owner can enter,
        such as ``0o700``. compact never changes that directory's
        permissions.

        The swap is :func:`remora.workspace.swap.replace_file`: ``os.replace``
        on POSIX, and on Windows a POSIX-semantics rename
        (``FileRenameInfoEx``), which can replace the file while this
        process's connection holds it open because DuckDB 1.5.0 and later
        open their database with ``FILE_SHARE_DELETE`` (#85). An older
        duckdb, a scanner holding the file for a moment, or a Windows or
        volume without POSIX rename semantics makes the swap raise
        :class:`WorkspaceError` naming the requirement, with the workspace
        unchanged. Access denied (Windows error 5) may mean missing delete
        permission rather than a sharing conflict, so its original
        :class:`PermissionError` propagates unchanged, as does any other
        unclassified :class:`OSError` from the rename.

        The copy runs on a read-write connection to the source and the
        swap happens while that connection is still open, so the source's
        exclusive lock is held across both. Other processes — readers as
        well as writers — fail fast on that lock from the moment it is
        taken *through the atomic rename*, rather than losing data: a
        concurrent writer either commits before the lock is taken (and is
        copied) or cannot connect until the rename is done, so no commit
        can land between the snapshot and the rename and be silently
        discarded. The rename, not the return, is the cross-process
        linearization point: it installs a new inode the old file's lock
        does not cover, so another process may connect the instant it
        lands — safely, because such a write goes into the compacted file
        and survives; there is nothing left for compact to discard.
        Conversely, compaction needs sole access: if any other process —
        even a read-only reader — is already connected when it starts, the
        connect fails with DuckDB's lock error and nothing is modified.
        Cleanup of stale artifacts from an earlier crash happens only
        *after* that exclusive lock is held, so a compact that loses the
        lock modifies nothing at all — including another process's
        in-flight staging. A failed compact removes its own temp and staging
        directory before it closes the source connection. After the swap a
        compact in another process may already have started on the new file;
        the finishing compact then removes only its own staging directory,
        whose name no other compact uses.

        Within this process the file lock cannot arbitrate, since
        same-process connections share one DuckDB instance; a module-level
        registry keyed by file identity does instead, so every spelling,
        symlink and hard link of one file coordinates as one — and the swap
        itself does not open a gap in that, because the flag is claimed
        under the temp's identity as soon as the temp is final and both
        identities stay flagged until *after* the source connection is
        closed. Writers on the far side of the swap therefore stat the new
        inode and still find the flag, and writers that stat before it
        re-validate their key once their slot is held, so neither can slip
        through and commit into a file the swap has already discarded
        (DuckDB's instance cache keys on the path, so an admitted
        writer would have joined the pre-swap instance). The flag's own
        claim is validated under the exclusive lock too: another process's
        compact can swap the inode between this compact's stat and its
        connect, so the identity is re-checked once the lock is held and
        the claim retried on a mismatch — the flag always covers the live
        file for as long as the source connection is open. A
        :meth:`write` or rw-mode :meth:`read` in
        flight on *any* :class:`Workspace` for this file raises
        :class:`WorkspaceError` here, a second concurrent :meth:`compact`
        is rejected the same way, and writers and rw-mode readers fail
        fast for compact's whole duration — through the rename and until
        the source connection is closed, deliberately a hair longer than
        other processes are held out, precisely because an admitted
        same-process writer would join the pre-swap instance where a
        fresh process opens the new file.

        Raises:
            WorkspaceModeError: In ro mode; reopen with
                ``Workspace(path, mode='rw')`` to compact.
            WorkspaceError: If a :meth:`write` or rw-mode :meth:`read` on
                this file is in flight in this process, if another
                :meth:`compact` is already running, if the exclusive lock
                cannot be taken (another process, or an ro-mode
                :class:`Workspace` on this file in this process), if the
                workspace file's access restrictions cannot be carried onto
                the temp (refused before any row is copied), or if the
                Windows swap is refused (a handle without delete sharing —
                duckdb older than 1.5.0 or a scanner — or a Windows/volume
                without POSIX rename semantics, #85). Also if a stale
                staging directory of this workspace from an earlier crash
                cannot be removed, if on Windows a file it did not create is
                already at its temp's name or replaces the temp before the
                swap (that file is left alone), or if the temp's ``.wal``
                outlives its detach, so the temp may lack rows; the
                workspace is unchanged in each case.
            OSError: An unclassified failure from the swap, unchanged. This
                includes :class:`PermissionError` for Windows access denied
                (error 5), which may mean missing delete permission. Also a
                failure to create the staging directory or one of the files
                compact keeps in it, such as a workspace directory this
                process cannot write; the workspace is unchanged.
        """
        self._require_open()
        if self._mode == "ro":
            raise WorkspaceModeError(
                f"workspace {self._path} is open read-only; reopen with "
                f"Workspace(path, mode='rw') to compact"
            )
        # Compact the resolved target, never the alias: placing the temp
        # beside a symlink and replacing the symlink would turn it into an
        # independent regular file and orphan the real one.
        #
        # The compacting flag guards a file *identity*, and only the file's
        # exclusive lock can pin that identity down: another process's
        # compact can swap a new inode into the path at any instant this
        # process does not hold the lock — after the stat, after the flag is
        # taken, right up to the connect — leaving the flag on a dead key
        # and the live inode unguarded for a same-process writer. So the
        # source connection is opened *inside* the loop (before touching
        # anything on disk, so a lock-conflicted compact leaves even another
        # process's in-flight temp file alone) and the resolution and
        # identity are re-checked while both the flag and the lock are held:
        # no swap can happen under the lock, so a match proves the flag
        # guards the very file the connection holds, and holds it for as
        # long as the connection stays open. On a mismatch the connection is
        # closed, the flag dropped, and the whole begin retried against the
        # new file.
        while True:
            target = Path(os.path.realpath(self._path))
            key = _file_key(target)
            _begin_compact(key, target)
            try:
                # Hold the source's exclusive lock through both the copy and
                # the swap: a writer in another process either commits
                # before the lock is taken (and is copied) or cannot connect
                # until the swap is done, so no commit can land between the
                # snapshot and the swap and be silently discarded.
                try:
                    con = _connect(str(target), read_only=False)
                except ImportError:
                    raise
                except Exception as exc:
                    raise WorkspaceError(
                        f"compact() needs sole access to {target} but could not take its "
                        f"exclusive lock (is another connection open, perhaps an ro-mode "
                        f"Workspace in this process?): {exc}"
                    ) from exc
            except BaseException:
                _end_compact(key)
                raise
            if _file_key(target) == key and Path(os.path.realpath(self._path)) == target:
                break
            con.close()
            _end_compact(key)
        # Set once the temp is final, so the flag is also visible under the
        # identity the live file is about to have (see below).
        claimed_new_key: _FileKey | None = None
        try:
            # This compact's own staging directory, with a fresh name and a
            # marker naming the workspace, so nothing it removes can belong
            # to anyone else; see _make_staging.
            staging: Path | None = None
            tmp_ours = False
            # The claim on the Windows sibling temp this compact created.
            tmp_claim: bytes | None = None
            attached = False
            tmp_key: _FileKey | None = None
            try:
                try:
                    # Now that the lock is ours no compact of this workspace
                    # is in flight, so a staging directory that provably is
                    # one of its compacts' is debris from an earlier crash.
                    # Anything else beside the workspace, whatever its name,
                    # is left alone.
                    for stale in _own_stale_stagings(target):
                        try:
                            _remove_temp(stale, _read_claim(stale))
                            _remove_staging(stale)
                        except OSError as exc:
                            raise WorkspaceError(
                                f"compact() could not remove {stale}, left by an earlier "
                                f"interrupted compact ({exc}); remove it and retry. The "
                                "workspace is unchanged"
                            ) from exc
                    # On POSIX the temp is created inside this private
                    # directory, so no other user can open it or its .wal
                    # while rows are written; see the docstring. On Windows
                    # the temp sits beside the workspace, where DuckDB's
                    # share mode already shuts other handles out and the file
                    # inherits the directory's ACL rather than a staging
                    # directory's.
                    staging = _make_staging(target)
                    tmp = _staging_temp(staging)
                    tmp_wal = _wal(tmp)
                    taken = (
                        f"compact() found {tmp} or its .wal already present, which it "
                        "did not create, and refuses rather than write into or remove "
                        "it. The workspace is unchanged"
                    )
                    if os.path.lexists(tmp) or os.path.lexists(tmp_wal):
                        # Only possible on Windows, where the temp is outside
                        # the fresh directory. ATTACH would open what is there.
                        raise WorkspaceError(taken)
                    if _TEMP_BESIDE_STAGING:
                        # A name found free proves nothing: another program
                        # can create a file there at any moment. So the temp
                        # is created here, exclusively, and claimed and given
                        # the workspace's restrictions through the descriptor
                        # that created it; from then on it is removed, here or
                        # by a later compact, only while it is still that
                        # very file (see _create_temp_beside).
                        try:
                            tmp_claim = _create_temp_beside(staging, target)
                        except FileExistsError as exc:
                            raise WorkspaceError(taken) from exc
                    tmp_ours = True
                    row = con.execute("SELECT current_database()").fetchone()
                    assert row is not None
                    con.execute(f"ATTACH '{_quote_path(str(tmp))}' AS compact_dst")
                    attached = True
                    if tmp_claim is not None:
                        # _create_temp_beside already gave the Windows temp
                        # the workspace's restrictions, through the descriptor
                        # that created and claimed it, so nothing here changes
                        # a file by name (R8-F1). Replaced between its
                        # creation and the ATTACH, what is attached is someone
                        # else's file, left with its own permissions.
                        if not _same_file(tmp, tmp_claim):
                            raise WorkspaceError(_replaced_temp(tmp))
                    else:
                        # DuckDB has just created the POSIX temp with the
                        # umask, which may be wider than the workspace file's
                        # own mode. Carry that over while the temp is still an
                        # empty database, so the compacted file ends up exactly
                        # as restricted as the workspace; if that is
                        # impossible, refuse before copying. By name, which is
                        # safe only because the temp is inside the private
                        # staging directory, where no other user can put a
                        # file at that name.
                        try:
                            copy_permissions(target, tmp)
                        except OSError as exc:
                            raise WorkspaceError(_restrictions_refused(target, exc)) from exc
                    con.execute(f"COPY FROM DATABASE {_quote_ident(str(row[0]))} TO compact_dst")
                    con.execute("DETACH compact_dst")
                    attached = False
                    # DETACH checkpoints the temp and deletes its .wal. Only
                    # the database file is swapped in, so rows still in a .wal
                    # would be lost with it: refuse rather than install them.
                    if os.path.lexists(tmp_wal):
                        left = (
                            ", and the .wal is left for removal by hand, since nothing "
                            "proves it is the temp's own"
                            if _TEMP_BESIDE_STAGING
                            else ""
                        )
                        raise WorkspaceError(
                            f"compact() found {tmp_wal} still present after detaching the "
                            "rewritten file, so that file may not hold every row; it was "
                            f"not swapped in{left}. The workspace is unchanged"
                        )
                    # An early refusal only: the swap below checks again the
                    # file it renames.
                    if tmp_claim is not None and not _same_file(tmp, tmp_claim):
                        raise WorkspaceError(_replaced_temp(tmp))
                    tmp_key = new_key = _file_key(tmp)
                    if new_key != key:
                        # The temp is private to this compact (fresh file, held
                        # exclusive lock on the source), so claiming its identity
                        # cannot conflict with a live operation; it makes the
                        # compacting flag visible to writers that stat the path
                        # after the swap but before this compact fully ends.
                        _begin_compact(new_key, target)
                        claimed_new_key = new_key
                    # The temp is the target's sibling, or inside a directory
                    # that is, so the rename stays on one filesystem and keeps
                    # the inode.
                    if tmp_claim is None:
                        replace_file(tmp, target)
                    else:
                        # After DETACH nothing holds the Windows temp, so the
                        # file at its name can change after any check by
                        # name. replace_file checks the claim through the
                        # very handle it renames with (in the POSIX stand-in,
                        # after moving the temp into the staging directory),
                        # so what is swapped in is the file compact created.
                        claim = tmp_claim
                        try:
                            replace_file(
                                tmp,
                                target,
                                verify=lambda st: _is_claimed(st, claim),
                                holding=staging,
                            )
                        except SourceReplacedError as exc:
                            raise WorkspaceError(_replaced_temp(tmp)) from exc
                except BaseException:
                    # Clean up while the source connection, and with it the
                    # exclusive lock, is still held. Only this compact's own
                    # artifacts are removed: its staging directory and, unless
                    # the swap has landed (an interrupt just after the rename),
                    # the temp it created, on Windows only while it is still
                    # the file claimed at its creation, and on POSIX the
                    # temp's .wal (see _remove_temp). Best effort, so the
                    # error that brought us here is the one that propagates;
                    # whatever is left keeps its marker, and the next compact
                    # removes it.
                    swapped = tmp_key is not None and _file_key(target) == tmp_key
                    if attached:
                        # Windows cannot remove a file DuckDB holds open.
                        with suppress(Exception):
                            con.execute("DETACH compact_dst")
                    if staging is not None:
                        with suppress(OSError):
                            if tmp_ours and not swapped:
                                _remove_temp(staging, tmp_claim)
                            _remove_staging(staging)
                    raise
                # The temp is the workspace now. What is left is the staging
                # directory this compact created, holding only its marker; its
                # name is this compact's alone, so removing it cannot touch
                # another compact's staging even though a compact in another
                # process may already have started on the new file. That one
                # may also find and remove it first, hence best effort.
                with suppress(OSError):
                    _remove_staging(staging)
            finally:
                con.close()
        finally:
            # Both identities stay flagged until here, which is *after* the
            # inner finally closed the source connection: DuckDB's instance
            # cache keys on the path, so releasing earlier could admit a
            # writer that joins the pre-swap instance and commits into the
            # file the swap has already thrown away.
            try:
                if claimed_new_key is not None:
                    _end_compact(claimed_new_key)
            finally:
                _end_compact(key)

    @staticmethod
    def _is_empty(con: DuckDBPyConnection) -> bool:
        """True when the current database holds no user objects at all.

        A foreign database is not necessarily betrayed by a table: a file
        holding only a view, sequence, macro, user type or schema is
        foreign all the same, and counting only ``duckdb_tables()`` would
        classify it as fresh and graft the remora schema onto it. So this
        counts every user-creatable catalog object; ``internal`` objects
        (the ``main`` schema itself, built-in functions and types) are
        DuckDB's own and present in a truly fresh file. Indexes need a
        table, so tables cover them. Every probe is pinned to
        ``current_database()`` like the catalog probes in
        :mod:`remora.workspace.schema`, so an attached database cannot
        make a fresh file look populated.
        """
        row = con.execute(
            """
            SELECT count(*) FROM (
                SELECT 1 FROM duckdb_tables() WHERE database_name = current_database()
                UNION ALL
                SELECT 1 FROM duckdb_views()
                    WHERE database_name = current_database() AND NOT internal
                UNION ALL
                SELECT 1 FROM duckdb_sequences() WHERE database_name = current_database()
                UNION ALL
                SELECT 1 FROM duckdb_schemas()
                    WHERE database_name = current_database() AND NOT internal
                UNION ALL
                SELECT 1 FROM duckdb_functions()
                    WHERE database_name = current_database() AND NOT internal
                UNION ALL
                SELECT 1 FROM duckdb_types()
                    WHERE database_name = current_database() AND NOT internal
            )
            """
        ).fetchone()
        return row is None or int(row[0]) == 0
