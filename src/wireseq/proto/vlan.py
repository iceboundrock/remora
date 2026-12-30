# wireseq-fingerprint: v1
# tshark: 4.6.10
# dump-sha256: 3b266752608a39ce24c7e7f06bde20c21c44d462eb8da19e5344135cd9ff3654
# env: plugins=sha256:8654174b828b
# generator: wireseq 0.1.0

"""Generated protocol module for tshark layer ``vlan`` — do not edit."""

from typing import ClassVar

from wireseq.proto._meta import FieldTable, ProtocolBase

__all__ = ["VLAN"]


class VLAN(ProtocolBase):
    """802.1Q Virtual LAN (tshark layer ``vlan``)."""

    _proto_ = "vlan"
    _table_: ClassVar[FieldTable] = {
        "cfi": ("vlan.cfi", "FT_BOOLEAN", 0),
        "dei": ("vlan.dei", "FT_BOOLEAN", 0),
        "etype": ("vlan.etype", "FT_UINT16", 0),
        "id": ("vlan.id", "FT_UINT16", 0),
        "id_name": ("vlan.id_name", "FT_STRING", 0),
        "len": ("vlan.len", "FT_UINT16", 0),
        "len_past_end": ("vlan.len.past_end", "FT_NONE", 0),
        "priority": ("vlan.priority", "FT_UINT16", 0),
        "too_many_tags": ("vlan.too_many_tags", "FT_NONE", 0),
        "trailer": ("vlan.trailer", "FT_BYTES", 0),
    }
