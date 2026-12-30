# wireseq-fingerprint: v1
# tshark: 4.6.10
# dump-sha256: 3b266752608a39ce24c7e7f06bde20c21c44d462eb8da19e5344135cd9ff3654
# env: plugins=sha256:8654174b828b
# generator: wireseq 0.1.0

from wireseq.fields import Field
from wireseq.proto._meta import ProtocolBase

class LLC(ProtocolBase):
    apple_atalk_pid: Field[int]
    apple_awdl_pid: Field[int]
    bluetooth_pid: Field[int]
    cimetrics_pid: Field[int]
    cisco_pid: Field[int]
    control: Field[int]
    control_f: Field[bool]
    control_ftype: Field[int]
    control_n_r: Field[int]
    control_n_s: Field[int]
    control_p: Field[bool]
    control_s_ftype: Field[int]
    control_u_modifier_cmd: Field[int]
    control_u_modifier_resp: Field[int]
    dsap: Field[int]
    dsap_ig: Field[bool]
    dsap_sap: Field[int]
    extreme_pid: Field[int]
    force10_pid: Field[int]
    foundry_pid: Field[int]
    hpteam_pid: Field[int]
    iana_pid: Field[int]
    nortel_pid: Field[int]
    oui: Field[int]
    pid: Field[int]
    ssap: Field[int]
    ssap_cr: Field[bool]
    ssap_sap: Field[int]
    type: Field[int]
    wlccp_pid: Field[int]
    locamation_im_llc_pid: Field[int]
    mausb_pid: Field[int]
