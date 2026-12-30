# wireseq-fingerprint: v1
# tshark: 4.6.10
# dump-sha256: 3b266752608a39ce24c7e7f06bde20c21c44d462eb8da19e5344135cd9ff3654
# env: plugins=sha256:8654174b828b
# generator: wireseq 0.1.0

"""Generated protocol module for tshark layer ``mbtcp`` — do not edit."""

from typing import ClassVar

from wireseq.proto._meta import FieldTable, ProtocolBase

__all__ = ["MBTCP"]


class MBTCP(ProtocolBase):
    """Modbus/TCP (tshark layer ``mbtcp``)."""

    _proto_ = "mbtcp"
    _table_: ClassVar[FieldTable] = {
        "cannot_classify": ("mbtcp.cannot_classify", "FT_NONE", 0),
        "invalid_len": ("mbtcp.invalid_len", "FT_NONE", 0),
        "invalid_prot_id": ("mbtcp.invalid_prot_id", "FT_NONE", 0),
        "len": ("mbtcp.len", "FT_UINT16", 0),
        "prot_id": ("mbtcp.prot_id", "FT_UINT16", 0),
        "trans_id": ("mbtcp.trans_id", "FT_UINT16", 0),
        "unit_id": ("mbtcp.unit_id", "FT_UINT8", 0),
    }
