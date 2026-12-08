# Sending pping2 output to ClickHouse

This is the worked end-to-end example for the most common pping2 deployment:
capture on a host, batch-load aggregated rows into ClickHouse every minute.
On Linux, the Makefile installs the service and loader timer. On FreeBSD, use rc.d and cron.

## Quickstart

On a Debian-flavored host with pping2 built and `clickhouse-client` available:

```sh
sudo make install-all
sudo $EDITOR /etc/default/pping2        # set PPING_IFACE and CH_ARGS
clickhouse-client < /usr/local/share/pping2/schema.sql
clickhouse-client < /usr/local/share/pping2/ingest-user.sql   # edit password first
sudo systemctl enable --now pping2 pping2-load.timer
```

That's the entire setup. Within a minute the timer-driven loader picks up
`/var/log/pping2/pping2.log` and inserts into the `pping_flows` table.

## FreeBSD setup

Set up the [rc.d capture service](README.md#freebsd-rcd-service) with aggregate mode (`-a`).
The loader uses the file-descriptor mode of `lockf` (FreeBSD 14.1 or later).
Install Bash and an ingest client, then install the loader:

```sh
sudo pkg install bash curl
sudo install -m 755 contrib/clickhouse/pping2-load.sh /usr/local/bin/pping2-load.sh
```

Apply `contrib/clickhouse/schema.sql` on the ClickHouse server and configure the ingest account
as described [below](#ingest-user). Create `/usr/local/etc/pping2-load.conf` with mode `0600`,
owned by root. The loader accepts the same ingest settings described below. For HTTP:

```sh
PPING_INGEST=curl
CH_URL=https://clickhouse.example.net:8443
CH_AUTH=pping2:your-password
```

If you set a custom `pping2_logfile` for rc.d, use an absolute path and set `PPING_LOGFILE` to the
same path in the loader config. Add this line to `/etc/crontab`:

```cron
* * * * * root env PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin /usr/local/bin/pping2-load.sh
```

On FreeBSD the loader uses `lockf` to skip overlapping runs, handles batch files as `nobody`, and
uses `service pping2 reload` to reopen the capture log. Watch syslog for messages tagged
`pping2-load`.

## Linux install paths

| Path | Source | Purpose |
| --- | --- | --- |
| `/usr/local/bin/pping2` | binary | the daemon |
| `/etc/systemd/system/pping2.service` | `contrib/systemd/` | systemd unit; `ExecReload` sends SIGHUP for log rotation |
| `/etc/default/pping2` | `contrib/systemd/pping2.default` | the **only** file you edit; sourced by both daemon and loader |
| `/usr/local/bin/pping2-load.sh` | `contrib/clickhouse/` | batch loader |
| `/etc/systemd/system/pping2-load.service` | `contrib/clickhouse/` | oneshot unit wrapping the loader |
| `/etc/systemd/system/pping2-load.timer` | `contrib/clickhouse/` | fires the loader every minute |
| `/usr/local/share/pping2/schema.sql` | `contrib/clickhouse/` | reference schema (apply manually) |
| `/usr/local/share/pping2/ingest-user.sql` | `contrib/clickhouse/` | write-only loader user (apply manually) |
| `/var/log/pping2/` | `make install-systemd` | log dir, owned by the `pping2` system user so the daemon can recreate the file on SIGHUP |

`make uninstall-all` removes everything except `/etc/default/pping2` (your
edited config) and `/var/log/pping2/pping2.log` (your data).

## Configuring `/etc/default/pping2`

Three settings you must touch, two you might:

```sh
PPING_IFACE=eth0                       # required; single interface only
PPING_FLAGS=-a                         # default: aggregate mode (recommended)
PPING_LOGFILE=/var/log/pping2/pping2.log # default; dir must be writable by the `pping2` user
PPING_TABLE=pping_flows                # default; only change if you renamed
PPING_INGEST=clickhouse-client         # or 'curl' — see below

# clickhouse-client mode:
CH_ARGS="--host ch.internal --user pping2 --password=hunter2 --database metrics"

# curl mode (alternative):
# CH_URL=https://ch.internal:8443
# CH_AUTH=pping:hunter2
# CH_DATABASE=metrics
```

**Multi-interface:** not supported. Tracked in `TODOS.md`.

**`CH_ARGS`** is passed unquoted to `clickhouse-client`, so multi-flag values
like the example above just work. Values must not contain internal spaces;
for passwords with spaces use a clickhouse-client config file.

## Choosing an ingest method

The loader supports two ingest paths, selected via `PPING_INGEST`:

**`clickhouse-client` (default).** Requires the `clickhouse-client` binary
on the capture host. Speaks ClickHouse's native TCP protocol — slightly
more efficient than HTTP and supports every server feature.

**`curl`.** Uses ClickHouse's HTTP interface and requires `curl` on the capture host.
This is useful for minimal appliances or containers without ClickHouse tools. Configure with
`CH_URL`, `CH_AUTH`, optional `CH_DATABASE`, and `CH_CURL_OPTS` for options such as `--cacert`
or `--max-time`.

Both modes use the same rotation and `.load` file retry logic. Switch by editing the loader config.
The next run reads the updated file.

## How rotation works

`pping2-load.sh` atomically renames the active log to `.load` and reloads the capture service to
send SIGHUP. pping2 checks for reopen requests between capture reads and waits at most 250 ms for
packets. It flushes buffered rows into the renamed file before opening a fresh log, even on an
idle interface.

If ingestion fails, the loader preserves the batch and retries it before rotating the current
log. It removes the batch after successful ingestion.

## Tuning the load

- Set `PPING_FLAGS` on Linux or `pping2_flags` on FreeBSD to `-a --flowMaxAge=900`. This halves
  the default per-flow window from 1800 seconds, emitting closed flows and 15-minute snapshots
  for long-lived flows.
  See README's "Output formats" for the full `-a` semantics.
- The loader runs every minute. If ClickHouse is unreachable, the
  `.load` stays on disk and the next minute's run keeps appending to a fresh
  `pping2.log` — no data loss, just a bigger batch on the next success.
- The shipped table TTL is 30 days
  (`TTL toDateTime(timestamp) + toIntervalDay(30)`). Adjust to taste.

## Schema reference

```sql
CREATE TABLE IF NOT EXISTS pping_flows
(
    `timestamp`  DateTime64(6),
    `min_rtt`    Float64,
    `n_samples`  UInt32,
    `src_ip`     String,
    `sport`      UInt16,
    `dst_ip`     String,
    `dport`      UInt16,
    `node`       LowCardinality(String),
    `tag`        LowCardinality(String)
)
ENGINE = MergeTree
ORDER BY (timestamp, src_ip, sport, dst_ip, dport)
TTL toDateTime(timestamp) + toIntervalDay(30);
```

| Column | Meaning |
| --- | --- |
| `timestamp` | flow's `last_tm` (last packet time) at emit |
| `min_rtt` | minimum RTT observed in this row's window, seconds |
| `n_samples` | RTT matches contributing to `min_rtt` (confidence signal) |
| `src_ip`/`sport`/`dst_ip`/`dport` | TCP 4-tuple |
| `node` | capture host's FQDN |
| `tag` | `t` (TCP-timestamp path) or `s` (SEQ/ACK path) |

`node` and `tag` are `LowCardinality(String)` — both have small distinct-value
sets and benefit from the dictionary encoding.

## Ingest user

`contrib/clickhouse/ingest-user.sql` creates a `pping2` user with `INSERT`
on `pping_flows` only — no `SELECT`, no DDL, no other table or database.
Edit the password before applying, then point `CH_ARGS`/`CH_AUTH` at it:

```sql
CREATE USER IF NOT EXISTS pping2 IDENTIFIED WITH sha256_password BY 'CHANGE_ME';
GRANT INSERT ON pping_flows TO pping2;
```

## Alternative: Vector

If you already operate [Vector](https://vector.dev/), you can drop the batch
loader entirely:

```sh
sudo /usr/local/bin/pping2 $PPING_FLAGS -i $PPING_IFACE | vector --config vector.toml
```

Configure a `stdin` source → `regex_parser` transform (one regex per pping2
output field) → `clickhouse` sink. Vector handles buffering, retries, and
backpressure on its own. Not recommended over the timer path for a fresh
deployment — it's only worth it if Vector is already part of your stack.
