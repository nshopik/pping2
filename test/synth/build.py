"""Run all pcap-synth modules and write outputs to test/pcaps/."""
from . import (
    common,
    dns_tcp_linux,
    dns_tcp_windows,
    mixed_with_retx,
    age_cap,
    idle,
    no_synack,
    known,
    snaplen,
)


def main():
    common.write("dns-tcp-linux.pcap",   dns_tcp_linux.build())
    common.write("dns-tcp-windows.pcap", dns_tcp_windows.build())
    common.write("mixed-with-retx.pcap", mixed_with_retx.build())
    common.write("age_cap.pcap",         age_cap.build())
    common.write("idle.pcap",            idle.build())
    common.write("no_synack.pcap",       no_synack.build())
    common.write("known.pcap",           known.build())
    for name, v6 in (("snaplen", False), ("snaplen6", True)):
        pkts = snaplen.build(v6)
        common.write(f"{name}.pcap",     pkts)
        common.write(f"{name}-144.pcap", snaplen.truncate(pkts))
    common.write("malformed.pcap",       snaplen.build_malformed())


if __name__ == "__main__":
    main()
