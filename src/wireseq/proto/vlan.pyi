# wireseq-fingerprint: v1
# tshark: 4.6.10
# dump-sha256: 3b266752608a39ce24c7e7f06bde20c21c44d462eb8da19e5344135cd9ff3654
# env: plugins=sha256:8654174b828b
# generator: wireseq 0.1.0

from wireseq.fields import Field
from wireseq.proto._meta import ProtocolBase

class VLAN(ProtocolBase):
    cfi: Field[bool]
    dei: Field[bool]
    etype: Field[int]
    id: Field[int]
    id_name: Field[str]
    len: Field[int]
    len_past_end: Field[str]
    priority: Field[int]
    too_many_tags: Field[str]
    trailer: Field[bytes]
