"""Extras stub resolution: mypy must resolve `wireseq.proto.<module>` from every extra.

`assert_type` is the load-bearing assertion. Without the shipped `wlan.pyi`,
`ProtocolMeta.__getattr__` types `WLAN.fc_type` as `Any`, and a plain
`ref: FieldRef[int] = WLAN_DIRECT.fc_type` annotation would still typecheck --
only an exact-type assertion tells "stub resolved" apart from "fell back to Any".

Resolving a stub needs two things, and this file is checked in the two layouts
that differ in the second:

* the `.pyi` itself, which each extras distribution ships beside its `.py`;
* a `py.typed` marker in the `wireseq/` directory the module was found in
  (PEP 561), which each extras distribution ships as `wireseq/py.typed` (#77).

In a **wheel** install every distribution unpacks into one
`site-packages/wireseq/`, so core's marker already covered the extras and the
per-distribution ones are redundant. In an **editable or multi-root** layout
each distribution keeps its own `wireseq/` root, mypy finds `wireseq.proto.wlan`
under the extra's root, and without a marker *there* it reports
`Skipping analyzing "wireseq.proto.wlan": module is installed, but missing
library stubs or py.typed marker` and types the field as `Any`. CI therefore
runs this file in both layouts -- the `checks` job in this repo's editable uv
workspace, the `wheels` job in a venv built from the wheels.

One module per extras distribution, so a marker missing from any single
distribution fails here rather than riding on its siblings'.

Run under `mypy --strict` from the repository root, so that both layouts are
checked with the `python_version` this repo's pyproject pins.
"""

from typing import assert_type

# These modules ship in the wireseq-{wireless,industrial,telecom} distributions,
# not in this repo's src/ tree, so ruff's isort sorts them into the third-party
# block.
from wireseq.proto.gtp import GTP as GTP_DIRECT
from wireseq.proto.modbus import MODBUS as MODBUS_DIRECT
from wireseq.proto.wlan import WLAN as WLAN_DIRECT

from wireseq.expr import Expr
from wireseq.fields import FieldRef

assert_type(WLAN_DIRECT.fc_type, FieldRef[int])
assert_type(MODBUS_DIRECT.func_code, FieldRef[int])
assert_type(GTP_DIRECT.flags, FieldRef[int])

expr: Expr = WLAN_DIRECT.fc_type == 1
