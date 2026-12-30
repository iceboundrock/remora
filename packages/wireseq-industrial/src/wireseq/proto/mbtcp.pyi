# wireseq-fingerprint: v1
# tshark: 4.6.10
# dump-sha256: 3b266752608a39ce24c7e7f06bde20c21c44d462eb8da19e5344135cd9ff3654
# env: plugins=sha256:8654174b828b
# generator: wireseq 0.1.0

from wireseq.fields import Field
from wireseq.proto._meta import ProtocolBase

class MBTCP(ProtocolBase):
    cannot_classify: Field[str]
    invalid_len: Field[str]
    invalid_prot_id: Field[str]
    len: Field[int]
    prot_id: Field[int]
    trans_id: Field[int]
    unit_id: Field[int]
