"""tshark subprocess lifecycle management.

This module owns exactly one concern: the lifecycle of a single tshark child
process. It knows nothing about capture filters, field selection, or output
parsing — callers hand it a fully-formed argv and consume stdout lines.

Two failure modes are engineered away at this layer:

1. **stderr pipe deadlock** — tshark writes progress/diagnostics to stderr; if
   nobody drains that pipe it fills (typically at 64 KiB) and the child blocks
   forever mid-write. A daemon thread drains stderr from the moment the child
   is spawned, keeping only a bounded tail of lines for error messages.
2. **orphaned children** — a consumer that breaks out of the stdout iterator
   early must not leak a running tshark. ``close()`` terminates, waits with a
   timeout, escalates to kill, and always reaps the child, so cleanup is
   bounded in time and leaves no zombies. It is invoked by ``__exit__``, by
   the iterator's ``finally`` clause (early break, iterator close, consumer
   exception, or GC of the generator), and as a last resort by ``__del__``.

One property of the child's *environment* is fixed here too, because every
tshark Remora spawns (``Capture`` and the workspace alike) comes through this
class: ``TZ`` is pinned to :data:`TSHARK_TZ`, UTC. tshark renders a field with
a local-time display base in the local zone, and before 4.6 ``-T fields``
names that zone by abbreviation only (``"Nov 14, 2023 15:13:20.0 MST"``),
which no parser can turn back into an instant (``IST`` alone is three
offsets). From 4.6 the rendering carries a numeric offset instead, but that is
only as right as the C library's ``%z``: on macOS in ``America/Vancouver``,
whose rules recently changed, it prints the zone's *current* offset for a 2023
instant, which names a time an hour off and is undetectable in the text. Under
UTC the zone is ``UTC`` / ``+0000`` on every build and platform, so the value
reads back exactly (issue #117). The pin changes renderings and nothing else:
Remora never sends tshark an absolute-time literal (``dfilter.py`` refuses
them), so no filter semantics depend on the zone.
"""

from __future__ import annotations

import contextlib
import os
import re
import subprocess
import threading
from collections import deque
from collections.abc import Iterator, Sequence
from typing import Final

__all__ = [
    "MIN_TSHARK_VERSION",
    "TSHARK_TZ",
    "TsharkError",
    "TsharkNotFoundError",
    "TsharkProcess",
    "parse_major_minor",
    "probe_tshark_version",
    "require_supported_tshark",
]

#: The ``TZ`` every spawned tshark runs under (see the module docstring). A
#: POSIX zone string rather than a zone name, so it needs no tzdata: a minimal
#: container without ``/usr/share/zoneinfo`` still resolves it to UTC.
TSHARK_TZ = "UTC0"

#: Oldest ``(major, minor)`` tshark release Remora runs (issue #156).
MIN_TSHARK_VERSION: Final = (4, 6)

#: Number of trailing stderr lines retained for diagnostics.
_STDERR_TAIL_LINES = 256

#: Seconds to wait after terminate() before escalating to kill().
_TERMINATE_TIMEOUT = 3.0

#: Seconds to wait for the stderr drain thread to finish.
_THREAD_JOIN_TIMEOUT = 3.0

#: Seconds allowed for the ``--version`` probe. A binary that cannot answer
#: that fast is broken, and the reader must not hang waiting to find out.
#:
#: Deliberately tighter than the 30s in
#: ``remora.workspace.materialize._VERSION_PROBE_TIMEOUT``, and the reason is
#: the failure mode rather than the caller: this probe degrades gracefully —
#: giving up yields ``None``, which the reader reads as "assume the escaping
#: is not invertible", a correct if conservative answer — so waiting longer
#: buys nothing. Over there the version is a cache-key component and a
#: timeout fails the whole materialization, so being patient is worth it.
_VERSION_PROBE_TIMEOUT = 10.0


def probe_tshark_version(tshark: str) -> str | None:
    """Best-effort ``X.Y.Z`` version of the *tshark* binary; ``None`` if unknown.

    This deliberately never raises, which is what separates it from
    :func:`remora.workspace.materialize.detect_tshark_version`: that one is a
    cache-key component and must fail loudly about which binary produced a
    materialization, whereas ``Capture`` can carry on without an answer.
    ``None`` passes :func:`require_supported_tshark` and makes
    :func:`remora.reader.fields_reader.escaping_is_reversible` leave escapes
    intact. A binary that is genuinely missing or broken surfaces a moment
    later from the real run, with a better message than a version probe could
    give.

    It uses :func:`subprocess.run` directly rather than :class:`TsharkProcess`
    even though both live here, because the two want opposite things.
    ``TsharkProcess`` is built for a long-lived dissecting run: it streams
    stdout lazily so a multi-gigabyte capture never lands in memory, drains
    stderr on a background thread to avoid a pipe deadlock, has no timeout
    because a legitimate run may take hours, and raises
    :class:`TsharkError` on a nonzero exit. ``tshark --version`` is the exact
    inverse — two lines of output, bounded and wanted in full, no deadlock to
    avoid, and a hang that must be cut short (``_VERSION_PROBE_TIMEOUT``)
    rather than waited out, since the caller only needs a default. Routing it
    through ``TsharkProcess`` would mean adding a timeout and a
    do-not-raise mode to the streaming path to serve the one caller that
    wants neither streaming nor errors.
    """
    # Imported in the function body, not at module scope: remora.codegen is
    # the code generator, and importing the reader must not drag it in for a
    # parse that only this probe performs.
    from remora.codegen.fingerprint import parse_tshark_version

    try:
        output = subprocess.run(
            [tshark, "--version"],
            check=True,
            capture_output=True,
            text=True,
            # UTF-8 as TsharkProcess decodes, not the locale codec (a code
            # page on Windows); ``replace`` because a UnicodeDecodeError is
            # neither exception below, and this probe must never raise.
            encoding="utf-8",
            errors="replace",
            timeout=_VERSION_PROBE_TIMEOUT,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    try:
        return parse_tshark_version(output)
    except ValueError:
        return None


class TsharkError(RuntimeError):
    """tshark cannot serve the run.

    Either it exited nonzero, and the message includes the tail of captured
    stderr, or its version is below :data:`MIN_TSHARK_VERSION` and
    :func:`require_supported_tshark` refused it before anything was dissected.
    """


def parse_major_minor(version: str) -> tuple[int, int]:
    """The ``(major, minor)`` of a tshark version string; ``ValueError`` if unreadable.

    The one reading of a version string that every version gate shares, so no
    two of them can disagree about what a string means. Only the first two
    dot-separated components count, and both must be plain digits: ``4.6``,
    ``4.6.0rc1`` and ``4.6.0.1`` are all 4.6, a bare ``4`` is 4.0, and
    ``v4.6.0``, ``" 4.6.0"`` and ``4.6rc1`` are refused.
    """
    parts = version.split(".")[:2]
    if not all(re.fullmatch(r"[0-9]+", part) for part in parts):
        raise ValueError(f"unrecognizable tshark version {version!r}: expected X.Y.Z, e.g. '4.6.0'")
    return int(parts[0]), int(parts[1]) if len(parts) > 1 else 0


def require_supported_tshark(version: str | None) -> None:
    """Refuse a tshark below :data:`MIN_TSHARK_VERSION`.

    ``None`` means :func:`probe_tshark_version` could not tell, and passes: the
    run itself reports a missing or broken binary better than this could.

    Raises:
        TsharkError: If *version* is older than the minimum.
        ValueError: If *version* is not a version. Neither probe returns such
            a string, so it came from an explicit ``tshark_version=``.
    """
    if version is None:
        return
    if parse_major_minor(version) < MIN_TSHARK_VERSION:
        raise TsharkError(
            f"Remora requires TShark 4.6.0 or newer, found {version}. "
            "Upgrade TShark or set TSHARK to a supported executable."
        )


class TsharkNotFoundError(TsharkError):
    """tshark binary missing; message names the binary and how to point Remora at one."""


class TsharkProcess:
    """Context manager owning one tshark subprocess.

    - stdout: line iterator (text, utf-8, ``errors='replace'``, line separators stripped)
    - environment: the caller's, with ``TZ`` pinned to :data:`TSHARK_TZ`
    - stderr: drained on a background thread into a bounded buffer (tail only)
    - ``close()``/``__exit__``: terminate -> wait(timeout) -> kill -> reap; bounded
      in time; no zombies
    - natural EOF with ``returncode != 0`` raises :class:`TsharkError` with the
      stderr tail; an exit we caused via ``close()`` never does
    - double-close and close-after-exhaustion are safe no-ops
    """

    def __init__(self, argv: Sequence[str]) -> None:
        self._argv = list(argv)
        self._closed = False
        self._we_terminated = False
        self._stderr_lines: deque[str] = deque(maxlen=_STDERR_TAIL_LINES)
        try:
            self._proc = subprocess.Popen(
                self._argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                env={**os.environ, "TZ": TSHARK_TZ},
            )
        except FileNotFoundError as exc:
            raise TsharkNotFoundError(
                f"tshark binary not found: {self._argv[0]!r}. Install Wireshark "
                "(which provides tshark) or point Remora at an explicit tshark "
                "executable path."
            ) from exc
        # Drain stderr immediately so the child can never block on a full
        # stderr pipe while we are (or are not yet) reading stdout.
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr,
            name="remora-tshark-stderr",
            daemon=True,
        )
        self._stderr_thread.start()

    def __enter__(self) -> TsharkProcess:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        # Last-resort safety net for consumers that use neither the context
        # manager nor the iterator; close() is idempotent and bounded.
        with contextlib.suppress(Exception):
            self.close()

    @property
    def returncode(self) -> int | None:
        """The child's exit code, or None while it is still running."""
        return self._proc.poll()

    def __iter__(self) -> Iterator[str]:
        stdout = self._proc.stdout
        if stdout is None:  # pragma: no cover - stdout=PIPE guarantees a stream
            return
        # The finally clause honors "terminate-and-reap on iterator close":
        # closing this generator (explicitly, on early break, or via GC)
        # raises GeneratorExit at the yield point, and any consumer exception
        # unwinds through here too — with or without the context manager.
        try:
            for line in stdout:
                yield line.rstrip("\r\n")
            # Natural EOF: reap the child and surface its failure, if any.
            returncode = self._proc.wait()
            self._stderr_thread.join(timeout=_THREAD_JOIN_TIMEOUT)
            if returncode != 0 and not self._we_terminated:
                message = f"tshark exited with code {returncode}"
                tail = self._stderr_tail()
                if tail:
                    message = f"{message}; stderr tail:\n{tail}"
                raise TsharkError(message)
        finally:
            self.close()

    def close(self) -> None:
        """Stop the child if still running and reap it. Idempotent and bounded."""
        if self._closed:
            return
        self._closed = True
        if self._proc.poll() is None:
            # Remember that *we* stopped the child so a subsequent iterator
            # EOF does not mistake the signal exit for a tshark failure.
            self._we_terminated = True
            self._proc.terminate()
            try:
                self._proc.wait(timeout=_TERMINATE_TIMEOUT)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()
        self._stderr_thread.join(timeout=_THREAD_JOIN_TIMEOUT)
        for stream in (self._proc.stdout, self._proc.stderr):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()

    def _drain_stderr(self) -> None:
        stderr = self._proc.stderr
        if stderr is None:  # pragma: no cover - stderr=PIPE guarantees a stream
            return
        try:
            for line in stderr:
                self._stderr_lines.append(line.rstrip("\r\n"))
        except ValueError:  # pragma: no cover - stream closed during shutdown
            pass

    def _stderr_tail(self) -> str:
        return "\n".join(self._stderr_lines)
