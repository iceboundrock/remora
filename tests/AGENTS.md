# tests/AGENTS.md

The root `AGENTS.md` has the commands and the five-part CI gate. Tests that freeze a module's contract are named in that module's `AGENTS.md`.

## Typing

- mypy verifies the `assert_type(...)` calls in `tests/`. Put them before runtime asserts, because `assert x == value` narrows a type and can break a later `assert_type`.

## Doubles and dependency guards

- `tests/conftest.py` provides `FakePacket`, the standard `RawPacket` double, and the dependency guard. Workspace suites `importorskip("duckdb")`, and `WIRESEQ_REQUIRE_DUCKDB=1` / `WIRESEQ_REQUIRE_TSHARK=1` (set in CI) turn a missing dependency into a failed run instead of a skipped one.

## CI legs

- CI's `checks` job uses the Wireshark stable PPA on Ubuntu 24.04. Live tests require TShark 4.6.0 or newer.
- Wireseq v1 supports Linux and macOS only (native Windows unsupported, WSL 2 untested and unsupported), so tests carry no Windows branches or skips (#189).
- The `macos` job (`.github/workflows/macos.yml`: daily when `main` has an untested commit, on `v*` tags, and on demand) runs `mypy --strict src tests` and `pytest -rs -m "not integration"` on `macos-latest` (Apple Silicon, Python 3.13) with `WIRESEQ_REQUIRE_DUCKDB=1`. It installs no tshark; integration tests on macOS are deferred.
- Tests that write a file another step reads back pass `encoding="utf-8"`, and so does anything that decodes a subprocess's output, rather than taking the locale codec (#130). A fake tshark must be a path that exists on both platforms (`sys.executable`), not `/usr/bin/true` (#129).

## Workspace integration suites (`integration/workspace/`)

- `test_parity_matrix.py` asserts parity between the workspace and the pcap path operator by operator (#38).
- `test_benchmark.py` (`slow`) asserts `MIN_SPEEDUP = 5.0` for a cached repeat query against the projected `Capture.select(...)` baseline, an order of magnitude under the measured speedup so a shared runner cannot flake it. The `-T ek` side is printed and never asserted (#105).
