"""Give compact()'s temp file the workspace file's permission bits (#85, #147).

:meth:`wireseq.workspace.workspace.Workspace.compact` copies the workspace into
a temp file, and swaps it in. DuckDB creates the temp when compact attaches it,
with the process umask's defaults. Swapped in as it is, it would replace a
workspace whose own file was restricted (``0o600``, say) with a file other
users can open. This module gives the temp the source's mode while it is still
an empty database, so no row is ever written into it while its mode is wider
than the workspace's.

:func:`copy_permissions` sets the mode by name right after ``ATTACH``. That is
safe because the temp is inside compact's owner-only staging directory, where
no other user can put a file at that name. The directory is also what protects
the rows while they are copied: a descriptor another user opened between DuckDB
creating the temp and its mode being set would stay usable afterwards, and no
other user can reach the temp to open one (#147). This module then only decides
the compacted file's own mode.

DuckDB's ``.wal`` sidecars, the temp's included, are created with the defaults,
and this module does not reach them. The temp's lives in compact's private
directory. The workspace's own ``.wal`` is outside anything wireseq can do: a
``0o600`` database's ``.wal`` is ``0o644`` under umask ``022`` and holds
committed rows until the next checkpoint, so the directory's permissions are
what protect a workspace's data (#147).

The module is import-pure and never imports duckdb.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

__all__ = ["copy_permissions"]


def copy_permissions(src: Path, dst: Path) -> None:
    """Give ``dst`` the permission bits of ``src``.

    Ownership and the group stay as ``dst`` has them, because changing those
    needs privileges.

    ``dst`` is reached by name, so whatever is at that name when this runs is
    what changes. Use it only where nobody else can put a file at that name,
    as inside compact's private staging directory.

    Args:
        src: The file whose permission bits are copied.
        dst: The file that receives them. The caller must be allowed to
            change its permissions, which the owner of a newly created file
            always is.

    Raises:
        OSError: If ``src``'s mode cannot be read or ``dst``'s cannot be set.
            The error names the file the failed step was working on.
    """
    os.chmod(dst, stat.S_IMODE(os.stat(src).st_mode))
