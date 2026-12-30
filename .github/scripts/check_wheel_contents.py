"""Spot-check built wheel contents (issue #22 acceptance criteria)."""

import glob
import sys
import zipfile

EXTRAS = {
    "wireless": ["wlan", "radiotap"],
    "industrial": ["modbus", "mbtcp", "dnp3"],
    "telecom": ["gtp", "diameter"],
}


def names(pattern: str) -> list[str]:
    matches = glob.glob(pattern)
    assert len(matches) == 1, f"{pattern}: expected exactly one wheel, got {matches}"
    return zipfile.ZipFile(matches[0]).namelist()


def main() -> int:
    core = names("dist/wireseq-*.whl")
    assert "wireseq/proto/tcp.py" in core and "wireseq/proto/tcp.pyi" in core
    assert "wireseq/proto/_extras.py" in core
    assert "wireseq/py.typed" in core
    # Per-directory agent guidance is repository documentation (pyproject's
    # wheel `exclude`), and hatchling packs every file under src/wireseq/.
    leaked = [name for name in core if name.endswith(("/AGENTS.md", "/CLAUDE.md"))]
    assert not leaked, f"agent guidance leaked into core: {leaked}"
    for modules in EXTRAS.values():
        for module in modules:
            assert f"wireseq/proto/{module}.py" not in core, f"{module} leaked into core"
    for extra, modules in EXTRAS.items():
        wheel = names(f"dist/wireseq_{extra}-*.whl")
        for module in modules:
            assert f"wireseq/proto/{module}.py" in wheel, f"{module}.py missing from {extra}"
            assert f"wireseq/proto/{module}.pyi" in wheel, f"{module}.pyi missing from {extra}"
        # PEP 561 marker (#77). Redundant in a wheel install -- every dist
        # unpacks into one site-packages/wireseq/, so core's marker already
        # covers these stubs -- but a marker the build backend silently drops
        # would break the editable/multi-root layout, where mypy looks for it
        # under the extra's own wireseq/ root. A marker file that is not
        # packaged is worse than none, because it looks fixed.
        assert "wireseq/py.typed" in wheel, f"py.typed missing from {extra}"
        assert not any(name.endswith("wireseq/__init__.py") for name in wheel), extra
        assert not any(name.endswith("wireseq/proto/__init__.py") for name in wheel), extra
    print("wheel contents OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
