# wireseq-fingerprint: v1
# tshark: 4.6.10
# dump-sha256: 3b266752608a39ce24c7e7f06bde20c21c44d462eb8da19e5344135cd9ff3654
# env: plugins=sha256:8654174b828b
# generator: wireseq 0.1.0

from datetime import timedelta

from wireseq.fields import Field
from wireseq.proto._meta import ProtocolBase

class IMAP(ProtocolBase):
    command: Field[str]
    isrequest: Field[bool]
    line: Field[str]
    request: Field[str]
    request_command: Field[str]
    request_command_uid: Field[bool]
    request_folder: Field[str]
    request_password: Field[str]
    request_username: Field[str]
    request_tag: Field[str]
    response: Field[str]
    response_command: Field[str]
    response_status: Field[str]
    response_in: Field[int]
    response_tag: Field[str]
    response_to: Field[int]
    tag: Field[str]
    time: Field[timedelta]
