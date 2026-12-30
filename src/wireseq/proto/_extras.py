# wireseq-fingerprint: v1
# tshark: 4.6.10
# dump-sha256: 3b266752608a39ce24c7e7f06bde20c21c44d462eb8da19e5344135cd9ff3654
# env: plugins=sha256:8654174b828b
# generator: wireseq 0.1.0

"""Extras-only protocol modules: module name -> extra that ships it.

Consumed by wireseq.proto.__getattr__ to import installed extras and to
name the missing extra in ImportError. Generated from codegen.toml.
"""

EXTRAS_MODULES: dict[str, str] = {
    "diameter": "telecom",
    "dnp3": "industrial",
    "gtp": "telecom",
    "mbtcp": "industrial",
    "modbus": "industrial",
    "radiotap": "wireless",
    "wlan": "wireless",
}
