# wireseq-fingerprint: v1
# tshark: 4.6.10
# dump-sha256: 3b266752608a39ce24c7e7f06bde20c21c44d462eb8da19e5344135cd9ff3654
# env: plugins=sha256:8654174b828b
# generator: wireseq 0.1.0

from wireseq.fields import Field
from wireseq.proto._meta import ProtocolBase

class SMTP(ProtocolBase):
    auth_password: Field[str]
    auth_username: Field[str]
    auth_username_password: Field[str]
    base64_decode: Field[str]
    command_line: Field[str]
    data_fragment: Field[int]
    data_fragment_count: Field[int]
    data_fragment_error: Field[int]
    data_fragment_multiple_tails: Field[bool]
    data_fragment_overlap: Field[bool]
    data_fragment_overlap_conflicts: Field[bool]
    data_fragment_too_long_fragment: Field[bool]
    data_fragments: Field[str]
    data_reassembled_in: Field[int]
    data_reassembled_length: Field[int]
    eom: Field[str]
    message: Field[str]
    req: Field[bool]
    req_command: Field[str]
    req_parameter: Field[str]
    response: Field[str]
    response_code: Field[int]
    response_code_unexpected: Field[str]
    rsp: Field[bool]
    rsp_parameter: Field[str]
