"""
filters.py — Packet Filters (unchanged from original)
"""


def is_syn(tcp) -> bool:
    flags = tcp.sprintf("%TCP.flags%")
    return flags == "S"
