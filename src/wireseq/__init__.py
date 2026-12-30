"""Wireseq: a type-safe, IDE-friendly Python DSL for Wireshark/tshark capture analysis."""

from pkgutil import extend_path

# Extras distributions (wireseq-wireless, ...) ship their own ``wireseq/proto``
# directory under a separate sys.path root. ``wireseq.proto``'s own extend_path
# searches *this* package's ``__path__`` (pkgutil walks the parent package, not
# sys.path), so the top-level merge has to happen first — and before the
# ``wireseq.proto`` import below, which is what triggers it.
__path__ = extend_path(__path__, __name__)

from wireseq.capture import Capture
from wireseq.proto import DNS, ETH, IP, TCP, UDP

__version__ = "0.1.0"

__all__ = ["DNS", "ETH", "IP", "TCP", "UDP", "Capture", "__version__"]
