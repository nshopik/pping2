# Changelog

pping2 is a fork of [Pollere's pping](https://github.com/pollere/pping),
started at upstream commit
[`6cc6a604`](https://github.com/pollere/pping/commit/6cc6a604916d29415bd2c8f51f8be8900f6c83c8).
This is the first versioned release of the fork.

The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/).

## Unreleased

## v1.2.5 — 2026-12-27

### Added

- The summary line shows how many packets could not be parsed, as `<n> malformed`.

### Changed

- Building pping2 requires libpcap 1.10.0 or later.
- pping2 keeps the memory of expired flows for reuse instead of returning it to the system.
- pping2 expires old flows and timestamps in small steps, so captures with millions of flows no
  longer pause for tens of milliseconds every 10 seconds.
- On macOS and BSD, the `capture:` line ends with `(<x>% loss of all interface packets)` instead
  of `(<x>% loss)`.
- Releases no longer include a macOS tarball, so macOS users build pping2 from source.

### Fixed

- `-c` stops after N packets when periodic summaries are on, and the `capture-time` line counts all packets since start.
- The ClickHouse loader no longer aborts when `/etc/default/pping2` is absent.
- Source tarballs without `.git` report the correct version in `-V` and the `--help` banner.
- SIGINT and SIGTERM stop a live capture on a link with no matching traffic.
- The `-e` byte fields take each packet's size from its IP length instead of its captured bytes.
- SEQ-path RTT samples no longer end early at an ACK for part of a segment whose capture was
  truncated.
- pping2 measures IPv6 packets longer than the captured bytes instead of skipping them.
- The loss percentage in the `capture:` line no longer counts dropped packets twice.
- The `capture:` line shows correct counts and loss on captures of more than 2^32 packets.

## v1.2.4 — 2026-07-21

### Added

- pping2 reads a BPF capture filter from the `PPING_FILTER` environment variable when no `-f` is
  given.
- The `PPING_CURL_ZSTD` loader knob zstd-compresses the curl ingest upload, off by default.

### Changed

- **Breaking:** A systemd timer (`pping2-load.timer`) schedules the ClickHouse loader instead of
  cron, and `make install-clickhouse` removes `/etc/cron.d/pping2-load`.
- **Upgrade note:** Start the loader with `systemctl enable --now pping2-load.timer`.
- `pping2.service` invokes the binary directly, without a shell wrapper.

### Fixed

- `pping2-load.sh` takes a `flock`, so overlapping loader runs skip instead of stacking.

## v1.2.3 — 2026-07-10

### Fixed

- `pping2-load.sh` waits for pping2 to reopen its logfile before ingesting the rotated `.load`
  file, which ends intermittent batch rejections.

## v1.2.2 — 2026-07-09

### Added

- The `PPING_FILTER` knob in `/etc/default/pping2` adds a pcap capture filter, ANDed onto the
  built-in `tcp` filter.
- `make install-clickhouse` installs a write-only ClickHouse ingest user
  (`contrib/clickhouse/ingest-user.sql`).
- `contrib/systemd/pping2-netns-override.conf.example` runs pping2 inside an existing network
  namespace.

### Changed

- **Breaking:** `pping2.service` runs as a dedicated `pping2` user and group instead of `nobody`,
  and install and upgrade re-chown `/var/log/pping2` to it.
- `pping2-load.sh` retries a stale `.load` file left by a failed ingest on every run.

## v1.2.1 — 2026-07-09

### Added

- Debian 12 (bookworm) `.deb` packages for amd64 and arm64, with libtins linked statically.

## v1.2.0 — 2026-07-02

### Added

- `make pgo` builds pping2 with profile-guided optimization, trained on `$BENCH_PCAP` or
  `~/bench.pcap`.
- Live capture prints a cumulative `capture: <recv> recv, <drop> drop, <ifdrop> ifdrop (<x>% loss)`
  line to stderr at shutdown.

### Changed

- The `flows` and `tsTbl` maps use the vendored `ankerl::unordered_dense` instead of
  `std::unordered_map`, about 10-13% faster per packet with byte-identical output.
- The libpcap capture ring buffer is 16 MB.
- `tsDropped` counts every packet rejected at the `maxTSvals` cap, not only those with an unseen
  key.

## v1.1.2 — 2026-05-24

### Added

- A static musl aarch64 tarball (`pping2-<v>-linux-aarch64-musl-static.tar.gz`) runs with no
  shared-library or libc dependency.
- The `--version` / `-V` flag prints the version baked in at build time.

### Changed

- The default build enables LTO (`-flto=auto`).
- The `.deb` declares `libtins4.5` in `Depends:`, so `apt install ./pping2_<v>_<distro>_<arch>.deb`
  pulls in libtins.
- The release matrix drops Debian 12 (bookworm).

### Fixed

- The node label falls back to the hostname when `getaddrinfo` returns a NULL `ai_canonname`.
- `localAddrOf` null-checks `ifa_addr`.

## v1.1.0 — 2026-05-12

### Changed

- **Breaking:** The CPU baseline is x86-64-v3 on amd64 and ARMv8-A with CRC (`-march=armv8-a+crc`)
  on aarch64, and builds for lower targets fail with `#error`.
- The flow-table hash is a hardware CRC32C (`CRC32Hash`) instead of FNV-1a, about 24% faster per
  packet.

### Added

- The `test_crc32hash_sanity` unit test checks the hash's determinism, avalanche and bucket
  distribution.

## v1.0.0 — 2026-05-07

### Added

- The `-a` / `--aggregate` output mode prints one row per flow per closure or window event.
- `--flowMaxAge=<sec>` (default 1800, 0 disables) caps how long one flow's accumulator runs before
  it emits a row.
- The summary line adds the `aggregated rows,` and `flows dropped (cap),` counters.
- `--logfile=PATH` writes output to a file and reopens it on SIGHUP.
- A bundled systemd unit (`contrib/systemd/pping2.service`) reloads on SIGHUP and reads
  `/etc/default/pping2`.
- A bundled ClickHouse loader (`contrib/clickhouse/`) ships a load script, schedule and
  `pping_flows` schema, with `clickhouse-client` or `curl` ingest.
- Makefile `install`, `install-systemd`, `install-clickhouse` and `install-all` targets, with
  matching `uninstall*` targets, honor `DESTDIR` and `PREFIX`.
- `clickhouse.md` documents setup end to end, replacing `deploy.md`.
- The `--mode {ts,seq,hybrid}` flag selects the RTT measurement path.
- A SEQ/ACK-based RTT path measures flows without TCP timestamps, with strict Karn filtering.
- The `-e` extended output adds a 12th field, `t` (TS path) or `s` (SEQ path).
- Human-readable output tags each sample `[t]` or `[s]`.
- The summary adds the `seq samples`, `seq karn drops` and `seq stale` counters.
- `make pcaps` synthesizes the `dns-tcp-linux.pcap`, `dns-tcp-windows.pcap` and
  `mixed-with-retx.pcap` test fixtures.
- A cross-mode parity test checks that `--mode ts` and `--mode hybrid` match on TS-capable traffic.
- `test/bench.sh` compares per-mode throughput.

### Changed

- **Breaking:** RTT measurement defaults to `--mode hybrid`; pass `--mode ts` for the old
  behavior.
- The `maxFlows` default is `1 << 26` (67,108,864).
- The `maxTSvals` default is `size_t(1) << 25` (33,554,432), down 8x.
- Flow-cap rejections are counted in `flows dropped (cap),` instead of logged per flow.
- The default `PPING_LOGFILE` is `/var/log/pping/pping.log`.
- `-m` compact output and TS-path samples are unchanged byte for byte.

### Fixed

- Log rotation works after pping drops privileges.
- The ClickHouse loader logs its errors to syslog and the journal.
