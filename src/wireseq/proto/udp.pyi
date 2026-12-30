# wireseq-fingerprint: v1
# tshark: 4.6.10
# dump-sha256: 3b266752608a39ce24c7e7f06bde20c21c44d462eb8da19e5344135cd9ff3654
# env: plugins=sha256:8654174b828b
# generator: wireseq 0.1.0

from datetime import timedelta

from wireseq.fields import Field, MultiField
from wireseq.proto._meta import ProtocolBase

class UDP(ProtocolBase):
    checksum: Field[int]
    checksum_bad: Field[str]
    checksum_partial: Field[str]
    checksum_status: Field[int]
    checksum_zero: Field[str]
    checksum_calculated: Field[int]
    dstport: Field[int]
    length: Field[int]
    length_bad: Field[str]
    length_bad_zero: Field[str]
    payload: Field[bytes]
    pdu_size: Field[int]
    port: MultiField[int]
    possible_traceroute: Field[str]
    proc_dstcmd: Field[str]
    proc_dstpid: Field[int]
    proc_dstuid: Field[int]
    proc_dstuname: Field[str]
    proc_srccmd: Field[str]
    proc_srcpid: Field[int]
    proc_srcuid: Field[int]
    proc_srcuname: Field[str]
    srcport: Field[int]
    stream: Field[int]
    stream_pnum: Field[int]
    time_delta: Field[timedelta]
    time_relative: Field[timedelta]
    udplite_checksum_coverage_bad: Field[str]
