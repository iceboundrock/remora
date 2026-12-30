"""Generated protocol classes — the codegen.toml core set.

Extras-only protocols (codegen.toml ``[extras]``) resolve through
``__getattr__``: installed extras import transparently; missing ones raise an
ImportError naming the extra to install. ``__path__`` is pkgutil-extended so
extras distributions merge into this package from any sys.path root (wheel
installs share the directory; editable installs contribute their own). That
merge only works in tandem with the matching ``extend_path`` call in
``wireseq/__init__.py``: pkgutil resolves a sub-package's portions by walking
the *parent* package's ``__path__``, so ``wireseq`` has to be extended first.

Extras reached this way are untyped. A module-level ``__getattr__`` returns
``object``, which also switches off attribute checking on ``wireseq.proto`` as a
whole, so a type checker cannot verify ``wireseq.proto.WLAN`` (nor catch a typo
next to it). Import from the submodule — ``from wireseq.proto.wlan import
WLAN`` — for full static typing via the generated ``.pyi`` stubs;
``wireseq.proto.WLAN`` is the runtime convenience.
"""

from pkgutil import extend_path

from wireseq.proto._extras import EXTRAS_MODULES
from wireseq.proto.arp import ARP
from wireseq.proto.dhcp import DHCP
from wireseq.proto.dhcpv6 import DHCPV6
from wireseq.proto.dns import DNS
from wireseq.proto.eth import ETH
from wireseq.proto.ftp import FTP
from wireseq.proto.gre import GRE
from wireseq.proto.http import HTTP
from wireseq.proto.http2 import HTTP2
from wireseq.proto.icmp import ICMP
from wireseq.proto.icmpv6 import ICMPV6
from wireseq.proto.igmp import IGMP
from wireseq.proto.imap import IMAP
from wireseq.proto.ip import IP
from wireseq.proto.ipv6 import IPV6
from wireseq.proto.llc import LLC
from wireseq.proto.ntp import NTP
from wireseq.proto.pop import POP
from wireseq.proto.quic import QUIC
from wireseq.proto.rtp import RTP
from wireseq.proto.sctp import SCTP
from wireseq.proto.sip import SIP
from wireseq.proto.smtp import SMTP
from wireseq.proto.snmp import SNMP
from wireseq.proto.ssh import SSH
from wireseq.proto.stp import STP
from wireseq.proto.tcp import TCP
from wireseq.proto.tls import TLS
from wireseq.proto.udp import UDP
from wireseq.proto.vlan import VLAN

__path__ = extend_path(__path__, __name__)

__all__ = [
    "ARP",
    "DHCP",
    "DHCPV6",
    "DNS",
    "ETH",
    "FTP",
    "GRE",
    "HTTP",
    "HTTP2",
    "ICMP",
    "ICMPV6",
    "IGMP",
    "IMAP",
    "IP",
    "IPV6",
    "LLC",
    "NTP",
    "POP",
    "QUIC",
    "RTP",
    "SCTP",
    "SIP",
    "SMTP",
    "SNMP",
    "SSH",
    "STP",
    "TCP",
    "TLS",
    "UDP",
    "VLAN",
]


def __getattr__(name: str) -> object:
    module_name = name.lower()
    extra = EXTRAS_MODULES.get(module_name)
    # Only the two spellings the package itself would bind: the module name
    # (``wlan``) and the class name (``WLAN``). Anything else is a typo.
    if extra is None or name not in (module_name, module_name.upper()):
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib

    try:
        module = importlib.import_module(f"{__name__}.{module_name}")
    except ModuleNotFoundError as exc:
        # Only the protocol module's own absence means "extra not installed";
        # an installed extra failing on its own missing dependency must surface
        # that real failure instead of this advice.
        if exc.name != f"{__name__}.{module_name}":
            raise
        raise ImportError(
            f"Protocol {module_name!r} is in the {extra!r} extra, which is not "
            f"installed. Install it with: pip install 'wireseq[{extra}]'"
        ) from exc
    if name == module_name:
        return module
    return getattr(module, name)
