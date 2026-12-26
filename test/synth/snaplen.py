"""
snaplen.pcap / snaplen-144.pcap — the same packets, whole and captured at 144
bytes; both must give the same output. snaplen6.pcap / snaplen6-144.pcap are
the IPv6 version.

  A: no TS; the IPv4 version has a segment with a zero IP length field.
  B: TS-capable.

malformed.pcap — flow A over IPv6, then a packet whose payload length exceeds
the frame.

The server's first data segment is two segments merged by receive offload, and
the client ACKs its first half before the whole.
"""
from scapy.all import Ether, IP, IPv6

from . import common

SNAP_LEN = 144
BASE_TIME = 1_000_002_000


def _exchange(t0, cport, ts=False, v6=False):
    mss = 1448
    hosts = ("2001:db8:6::10", "2001:db8:7::1") if v6 else ("10.0.6.10", "10.0.7.1")
    C2S, S2C = common.flow(*hosts, cport, 443)
    c = common.isn() + 1
    s = common.isn() + 1
    # (builder, seq, ack, flags, payload length)
    rows = [
        (C2S, c - 1,   0,           "S",  0),
        (S2C, s - 1,   c,           "SA", 0),
        (C2S, c,       s,           "A",  0),
        (C2S, c,       s,           "PA", 50),
        (S2C, s,       c + 50,      "A",  2 * mss),
        (C2S, c + 50,  s + mss,     "A",  0),
        (C2S, c + 50,  s + 2 * mss, "A",  0),
        (S2C, s + 2 * mss, c + 50,  "PA", mss),
        (C2S, c + 50,  s + 3 * mss, "A",  0),
        (C2S, c + 50,  s + 3 * mss, "FA", 0),
        (S2C, s + 3 * mss, c + 51,  "FA", 0),
        (C2S, c + 51,  s + 3 * mss + 1, "A", 0),
    ]
    pkts = []
    for i, (seg, seq, ack, flags, size) in enumerate(rows):
        opts = None
        if ts:
            peer = max((j for j in range(i) if rows[j][0] is not seg), default=None)
            opts = common.LIN_OPTS_DATA(7000 + i, 0 if peer is None else 7000 + peer)
        pkt = seg(seq, ack, flags, b"Z" * size, opts)
        pkt.time = t0 + i * 0.05
        pkts.append(pkt)
    return pkts


def build(v6=False):
    common.seed(20261224)
    a = _exchange(BASE_TIME, 61000, v6=v6)
    if not v6:
        a[3][IP].len = 0
    return a + _exchange(BASE_TIME + 1, 61001, ts=True, v6=v6)


def build_malformed():
    common.seed(20261224)
    pkts = _exchange(BASE_TIME, 61000, v6=True)
    bad = pkts[-1].copy()
    bad[IPv6].plen = 1000
    bad.time = pkts[-1].time + 0.05
    return pkts + [bad]


def truncate(pkts):
    """Return pkts as a capture with a SNAP_LEN snapshot length records them."""
    out = []
    for p in pkts:
        raw = bytes(p)
        cut = Ether(raw[:SNAP_LEN])
        cut.time, cut.wirelen = p.time, len(raw)
        out.append(cut)
    return out
