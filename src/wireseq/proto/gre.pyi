# wireseq-fingerprint: v1
# tshark: 4.6.10
# dump-sha256: 3b266752608a39ce24c7e7f06bde20c21c44d462eb8da19e5344135cd9ff3654
# env: plugins=sha256:8654174b828b
# generator: wireseq 0.1.0

from wireseq.fields import Field
from wireseq.proto._meta import ProtocolBase

class GRE(ProtocolBase):
    f_3gpp2_attrib: Field[str]
    f_3gpp2_attrib_id: Field[int]
    f_3gpp2_attrib_length: Field[int]
    f_3gpp2_di: Field[bool]
    f_3gpp2_fci: Field[bool]
    f_3gpp2_sdi: Field[bool]
    ack_number: Field[int]
    checksum: Field[int]
    checksum_incorrect: Field[str]
    checksum_status: Field[int]
    flags_ack: Field[bool]
    flags_checksum: Field[bool]
    flags_key: Field[bool]
    flags_recursion_control: Field[int]
    flags_reserved: Field[int]
    flags_routing: Field[bool]
    flags_sequence_number: Field[bool]
    flags_strict_source_route: Field[bool]
    flags_version: Field[int]
    flags_and_version: Field[int]
    ggp2_3gpp2_seg: Field[int]
    ggp2_flow_disc: Field[bytes]
    key: Field[int]
    key_call_id: Field[int]
    key_payload_length: Field[int]
    offset: Field[int]
    proto: Field[int]
    routing: Field[str]
    routing_address_family: Field[int]
    routing_information: Field[bytes]
    routing_src_length: Field[int]
    routing_sre_offset: Field[int]
    sequence_number: Field[int]
    wccp_alternative_bucket: Field[int]
    wccp_alternative_bucket_used: Field[bool]
    wccp_dynamic_service: Field[bool]
    wccp_primary_bucket: Field[int]
    wccp_redirect_header: Field[str]
    wccp_redirect_header_valid: Field[bool]
    wccp_service_id: Field[int]
