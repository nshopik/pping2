# pping2

_pping2_ measures TCP round-trip time by passively monitoring active
connections, without injecting traffic. It works on Linux, macOS, and BSD,
and handles flows from clients that omit the TCP timestamp option (Windows,
middleboxes that strip it). Unlike per-endpoint tools like `ss`, pping2 can
measure RTT at the sender, receiver, or anywhere on a connection's path.
For example, an OpenWrt border router can monitor RTT of all traffic to and
from the Internet.

## Key features

- **Hybrid RTT measurement** — SEQ/ACK path covers flows without TCP timestamps
  (Windows, stripped-TS middleboxes).
- **Aggregated output** (`-a`) — one row per flow per window, built for direct
  ClickHouse ingest.
- **~2× throughput over upstream** — packed POD hot path, allocation-free IP
  formatting, localtime caching.

See [`CHANGELOG.md`](CHANGELOG.md) for the full list of changes.

## Install

### Debian / Ubuntu (recommended)

Built for Debian 13 (trixie), Debian 12 (bookworm), and Ubuntu 24.04 LTS
(noble). Download the `.deb` from the
[Releases](https://github.com/nshopik/pping2/releases) page, then:

```sh
sudo apt install ./pping2_<version>_<distro>_<arch>.deb
```

`apt` pulls the runtime libraries automatically. The debian12 package links
libtins statically (bookworm ships 4.4, not the 4.5 pping2 uses); the others
depend on the distro's `libtins`/`libpcap` packages. `postinst` sets
`cap_net_raw` on the binary, creates a dedicated `pping2` system user, and
creates `/var/log/pping2/` owned by it. Edit `/etc/default/pping2` to set
your interface, then:

```sh
sudo systemctl enable --now pping2
```

### From a binary tarball

Download `pping2-<version>-macos-<arch>.tar.gz` (or, on aarch64 Linux,
`pping2-<version>-linux-aarch64-musl-static.tar.gz` for a fully static
build) from [Releases](https://github.com/nshopik/pping2/releases), extract,
then:

```sh
tar xzf pping2-<version>-macos-arm64.tar.gz
cd pping2-<version>-macos-arm64
sudo make install              # binary + setcap
sudo make install-all          # binary + systemd + ClickHouse loader (Linux)
```

### From source

See **Compiling** below.

## Compiling

### CPU baseline

Hardware CRC32C is a **compile-time requirement** — the flow-table hash uses
`_mm_crc32_u64` (x86) / `__crc32cd` (ARM):

- **amd64:** `-march=x86-64-v3` — SSE4.2 (Intel Haswell ≥ 2013, AMD Excavator ≥ 2015)
- **aarch64:** `-march=armv8-a+crc` — ARMv8 CRC32

The aarch64 `+crc` opt-in is needed because GCC's default `armv8-a` profile
keeps the CRC extension off even though the ARMv8.0-A spec mandates it.

For older CPUs, edit `-march=...` out of the Makefile and replace `CRC32Hash`
with a software fallback — not supported out of the box.

### Prerequisites

pping2 depends on the [libtins](http://libtins.github.io/) packet parsing
library, which should be [downloaded](http://libtins.github.io/download/) and
built or installed first.

Building pping2 requires libpcap 1.10.0 or later.

pping2 uses only the core functions of libtins, so a static version with fewer
dependencies (only _cmake_ and _libpcap_) can be built and 'installed' in its
own source directory:

```Shell
cd "$HOME"
curl -fL -o libtins-4.6.tar.gz https://github.com/mfontanini/libtins/archive/refs/tags/v4.6.tar.gz
tar -xzf libtins-4.6.tar.gz
cd libtins-4.6
mkdir build
cd build
cmake ../ -DLIBTINS_BUILD_SHARED=0 -DLIBTINS_ENABLE_CXX11=1 \
 -DLIBTINS_ENABLE_ACK_TRACKER=0 -DLIBTINS_ENABLE_WPA2=0 \
 -DCMAKE_INSTALL_PREFIX="$HOME/libtins-4.6"
make
make install
```

(Static libtins makes the binary self-contained, so it runs where libtins
isn't installed.)

## Building

From the pping2 source directory, set `LIBTINS` to the libtins install prefix.
Use an absolute path so the compiler receives a valid include path. With the
installation above, run:

```Shell
make LIBTINS="$HOME/libtins-4.6"
```

On FreeBSD, use `gmake`:

```Shell
gmake LIBTINS="$HOME/libtins-4.6"
```

If libtins is installed under `/usr/local`, use `LIBTINS=/usr/local`:

```Shell
make LIBTINS=/usr/local
```

## Installing

The Makefile ships three install targets and an umbrella:

```Shell
sudo make install              # binary + setcap cap_net_raw+ep on Linux
sudo make install-systemd      # +pping2.service, /etc/default/pping2
sudo make install-clickhouse   # +timer-driven loader, +schema.sql for the pping_flows table
sudo make install-all          # all three (Linux only)
```

Each has a matching `uninstall*` target. `DESTDIR` and `PREFIX` are honored
for distro packagers; `setcap` is skipped (with a warning) when `DESTDIR` is
set so packaging postinst scripts can apply it. Installed scripts have their
paths rewritten at install time, so `make install-all PREFIX=/usr` produces
correct paths (no hardcoded `/usr/local` in the units, loader).

For the worked end-to-end example (pping2 → timer loader → ClickHouse), see
[`clickhouse.md`](clickhouse.md).

### FreeBSD rc.d service

Build with `gmake` as shown above, then install the binary and service:

```sh
sudo gmake install
sudo install -d /usr/local/etc/rc.d
sudo install -m 755 contrib/freebsd/pping2.rc /usr/local/etc/rc.d/pping2
sudo install -d -o nobody -g nobody -m 750 /var/log/pping2
sudo sysrc pping2_enable=YES pping2_iface=em0
sudo service pping2 start
```

Replace `em0` with the capture interface. The service starts as root to open the
capture device, then pping2 drops privileges to `nobody`.

In `/etc/rc.conf`, `pping2_flags` takes space-separated flags and defaults to `-a`.
Individual arguments cannot contain whitespace. `pping2_logfile` defaults to
`/var/log/pping2/pping2.log`. For a custom path, give `nobody` write access to its directory.

Use `service pping2 status` to check the process, `service pping2 reload` to reopen
its log after rotation, and `service pping2 stop` to stop capture. To load rotated
logs every minute, follow the [FreeBSD ClickHouse setup](clickhouse.md#freebsd-setup).

### Running without installing

Two ad-hoc options skip installation:

```Shell
sudo ./pping2 -i eth0                          # run as root
sudo setcap cap_net_raw+ep ./pping2            # grant capability once
./pping2 -i eth0                               #   then run as your user
```

The `setcap` form is preferred — pping2 drops privileges to `nobody` after
opening the socket, but starting unprivileged is simpler.

## Examples

`pping2 -i <interface>` reports each packet's RTT to stdout:

```Shell
pping2 -i en0          # macOS
pping2 -i wlp2s0       # Linux
```

`pping2 -r <pcapfile>` prints the RTT of TCP packets from a pcap captured with
`tcpdump` or Wireshark.

A few flags control capture duration, output format, and BPF filter. To
see the RTT of the next 100 TCP packets to/from Netflix or YouTube:

```Shell
pping2 -i en0 -c 100 -f 'net 45.57 or 74.125'
```

On a busy interface, redirect output to a file or pipe to a summarization
or plotting utility. Format is selected by `-m` (compact) or `-e`
(extended); see below.

## Output formats

Four formats. Each prints one line per RTT measurement (or per flow window
in aggregate mode).

### Field reference

| Field | Meaning |
| --- | --- |
| `epoch.usec` | Unix capture time, microsecond precision. |
| `time` | Local capture time (`%T`). |
| `RTT` | Round-trip time. Seconds (machine formats); SI-formatted with adaptive precision (default). |
| `minRTT` / `min_rtt` | Minimum RTT observed for this flow. (`min_rtt` in `-a` output.) |
| `n_samples` | Count of RTT matches in this aggregate window. |
| `fBytes` | Total bytes through the capture point on this flow direction. |
| `dBytes` | Bytes departed when this RTT's timestamp was recorded. 0 on `s`-tagged (SEQ path) samples. |
| `pBytes` | Bytes since the previous RTT sample on this flow. |
| `srcIP`/`sport` | TCP source. |
| `dstIP`/`dport` | TCP destination. |
| `node` | Capture host's FQDN. |
| `tag` | `t` (TCP-timestamp path) or `s` (SEQ/ACK path). |

### Default — human-readable

```
time RTT minRTT src:sport+dst:dport [tag]
15:30:42 12.3ms 8.7ms 192.168.1.5:54321+34.107.221.82:443 [t]
```

### `-m` — machine-readable, compact

```
epoch.usec RTT srcIP dstIP
1715876442.123456 0.012300 192.168.1.5 34.107.221.82
```

### `-e` — machine-readable, extended

```
epoch.usec RTT minRTT fBytes dBytes pBytes srcIP sport dstIP dport node tag
1715876442.123456 0.012300 0.008700 1234567 1200000 1500 192.168.1.5 54321 34.107.221.82 443 host.example.com t
```

### `-a` — aggregated, one row per flow

```
epoch.usec min_rtt n_samples srcIP sport dstIP dport node tag
1715876442.123456 0.008700 247 192.168.1.5 54321 34.107.221.82 443 host.example.com t
```

Triggers: FIN (this direction's flow), RST (both directions), idle expiry
(`--flowMaxIdle`), age-cap (`--flowMaxAge`), shutdown flush. Mutually
exclusive with `-e` and `-m`.

```Shell
./pping2 -a -r capture.pcap                     # aggregated; default age-cap = 1800s
./pping2 -a --flowMaxAge=900 -r capture.pcap    # 15-min windows for investigation
./pping2 -a --flowMaxAge=0   -r capture.pcap    # cap disabled — emit on close/idle only
```

## Measurement modes

pping2 has two RTT measurement paths and a hybrid that combines them:

- **TS path** (TCP timestamp option, RFC 7323): the original method. Works on
  Linux/BSD/macOS. Flows without timestamps (Windows, stripped-TS middleboxes)
  produce no samples.
- **SEQ path** (TCP sequence/acknowledgement numbers): works on every TCP flow.
  Tracks one outstanding `(seq + len, capture_time)` per flow direction;
  matches when the reverse ACK reaches that boundary; drops samples whose
  forward window was retransmitted (strict Karn).

Select with `--mode {ts,seq,hybrid}` (default: `hybrid`).

```Shell
./pping2 --mode ts     -r capture.pcap   # legacy TS-only
./pping2 --mode seq    -r capture.pcap   # SEQ on every flow (ignores TSopt)
./pping2 --mode hybrid -r capture.pcap   # TS where available, SEQ otherwise
```

Which path produced a sample is shown in the output (see Output formats above):
`[t]` / `[s]` in the default format, the `tag` field in `-e`. The `-m` format
omits the tag.

The summary line gains three new counters when non-zero:
`<n> seq samples,` `<n> seq karn drops,` `<n> seq stale,`.

`<n> malformed,` counts the packets that could not be parsed. When it is above
zero at exit, a last summary line is printed unless `-q` is given, for `-r` too.

The `no_TS` counter only increments in `--mode ts` (where non-TS packets are
dropped). In `seq` and `hybrid` modes those packets are handled by the SEQ
path and are not counted.

## Benchmarking

```Shell
./pping2 -m -r bench.pcap > /dev/null
```

prints a wall-clock summary line to stderr:

```
wall-clock: 1.787s, 4000000 packets, 446.7 ns/pkt, 2.24 Mpps
```

Live capture (`-i`) does not print this line.

### Line-rate rule of thumb

At 10 Gbit/s line rate each packet on the wire has a fixed per-packet budget
(frame + 8 B preamble + 12 B inter-frame gap, all at 10 Gb/s):

| Frame size | Per-packet budget | Line-rate pps |
| :--------- | :---------------- | :------------ |
| 64 B (minimum) | **~67 ns** | 14.88 Mpps |
| 512 B          | ~430 ns    | 2.34 Mpps  |
| 1500 B (default MTU) | ~1216 ns | 822 kpps |

### Reference numbers

Run the bench harness on your hardware (`make bench` prints the results to
stdout). On an Intel i7-12700F (Alder Lake,
x86-64-v3), 4 M-packet pcap, 10 iterations median:

| mode | ns/pkt | Mpps |
| :--- | -----: | ---: |
| `-a` hybrid (aggregated) | 428.6 | 2.33 |
| `-m` hybrid (compact)    | 465.7 | 2.15 |
| human (default)          | 507.1 | 1.96 |
| `-e` hybrid (extended)   | 562.1 | 1.78 |

## Releases

See [`CHANGELOG.md`](CHANGELOG.md) for release notes.

---

_pping2 is a fork of [Pollere's pping](https://github.com/pollere/pping)._
