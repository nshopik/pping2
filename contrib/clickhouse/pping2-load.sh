#!/usr/bin/env bash
# Batch-load pping2's log file into ClickHouse. Driven by the systemd timer or cron.
#
# Rotation: mv $LOGFILE → $LOADFILE (atomic, same fs), then reload the service
# to send SIGHUP so pping2 reopens --logfile at a fresh empty $LOGFILE. Old
# data ingests from $LOADFILE; new data accumulates in $LOGFILE.
#
# Two ingest paths: clickhouse-client (default) and curl.
set -euo pipefail

# logger -s: diagnostics reach syslog/journal tagged pping2-load AND stderr,
# so failures are greppable by tag and visible in manual runs.
log() {
    local level=$1; shift
    logger -s -t pping2-load -p "daemon.$level" -- "$*"
}

config=/etc/default/pping2
default_lockfile=/run/pping2-load.lock
lock=(flock -E 75 -n 9)
reload=(systemctl reload pping2.service)
batch_user=()
if [ "$(uname -s)" = FreeBSD ]; then
    config=/usr/local/etc/pping2-load.conf
    default_lockfile=/var/run/pping2-load.lock
    lock=(lockf -s -t 0 9)
    reload=(service pping2 reload)
    batch_user=(/usr/bin/env -i /usr/sbin/chroot -u nobody -g nobody -G nobody /)
fi

# shellcheck source=/dev/null  # runtime config, not present at lint time
[ -r "$config" ] && . "$config"

# tr ' ' '\t' below assumes no spaces inside fields. Holds for current
# -a/-e formats; a space-bearing field would need an awk/perl reformatter.

LOGFILE="${PPING_LOGFILE:-/var/log/pping2/pping2.log}"
LOADFILE="${LOGFILE}.load"
TABLE="${PPING_TABLE:-pping_flows}"
INGEST="${PPING_INGEST:-clickhouse-client}"

# Single-instance guard. The timer fires this every minute; systemd won't
# overlap the oneshot unit itself, but manual runs or a stray cron entry can.
# Without the lock a slow or stuck ingest (CH briefly unreachable, a stalled
# upload) lets each tick stack another loader, and they pile up until the
# sensors and the CH server mutually starve — none finishes, the .load never
# drains, and the live log grows unbounded. If a prior run still holds the
# lock, skip this tick rather than queue behind it (a blocking wait would
# just re-stack).
LOCKFILE="${PPING_LOCKFILE:-$default_lockfile}"
exec 9>"$LOCKFILE"
"${lock[@]}" || {
    status=$?
    if [ "$status" -eq 75 ]; then
        log info "another pping2-load holds $LOCKFILE; skipping this run"
        exit 0
    fi
    log err "could not lock $LOCKFILE (exit $status)"
    exit "$status"
}

# The FreeBSD capture user controls the log directory, so run batch file
# operations without root privileges or the loader's environment.
batch_op() {
    "${batch_user[@]}" "$@" 9>&-
}

batch_tsv() {
    if [ "${#batch_user[@]}" -eq 0 ]; then
        tr ' ' '\t' < "$LOADFILE"
    else
        # shellcheck disable=SC2016  # The unprivileged shell expands the batch path.
        batch_op /bin/sh -c '[ -f "$1" ] && exec tr " " "\t" < "$1"' sh "$LOADFILE"
    fi
}

ingest_via_clickhouse_client() {
    # shellcheck disable=SC2086  # CH_ARGS is a space-separated arg list; must word-split
    batch_tsv \
      | clickhouse-client ${CH_ARGS:-} --query="INSERT INTO ${TABLE} FORMAT TSV"
}

ingest_via_curl() {
    : "${CH_URL:?CH_URL not set in $config (required when PPING_INGEST=curl)}"
    local full_table="${CH_DATABASE:+${CH_DATABASE}.}${TABLE}"
    local auth_arg=()
    [ -n "${CH_AUTH:-}" ] && auth_arg=(-u "$CH_AUTH")
    # PPING_CURL_ZSTD=true: zstd the body at a fixed level; CH decompresses via
    # the Content-Encoding header alone (no server-side setting needed).
    local compress=(cat) enc_header=()
    if [ "${PPING_CURL_ZSTD:-false}" = true ]; then
        compress=(zstd -c -3)
        enc_header=(-H 'Content-Encoding: zstd')
    fi

    # shellcheck disable=SC2086  # CH_CURL_OPTS is a space-separated flag list; must word-split
    {
        echo "INSERT INTO ${full_table} FORMAT TabSeparated"
        batch_tsv
    } | "${compress[@]}" | curl -sS -f \
        "${enc_header[@]}" "${auth_arg[@]}" ${CH_CURL_OPTS:-} "$CH_URL/" --data-binary @-
}

case "$INGEST" in
    clickhouse-client) ingest_fn=ingest_via_clickhouse_client ;;
    curl)              ingest_fn=ingest_via_curl ;;
    *)
        log err "unknown PPING_INGEST='$INGEST' (expected 'clickhouse-client' or 'curl')"
        exit 1
        ;;
esac

# Route the ingest tool's stderr through logger so CH/curl errors reach
# syslog/journal. Process substitution requires bash (shebang mandates it).
ingest() {
    "$ingest_fn" 2> >(logger -s -t pping2-load -p daemon.err)
}

# Retry a $LOADFILE left by a previous failed ingest (e.g. CH unreachable).
# Checked before LOGFILE so a quiet pping2 still retries the stuck file.
if [ -f "$LOADFILE" ]; then
    log warning "$LOADFILE present from previous run; retrying ingest"
    if ingest; then
        batch_op rm -- "$LOADFILE"
    else
        log err "$INGEST retry of $LOADFILE failed; preserving for next run"
        exit 1
    fi
fi

[ -s "$LOGFILE" ] || exit 0    # nothing new to load (file missing or empty); silent — normal case

batch_op mv -- "$LOGFILE" "$LOADFILE"
if ! "${reload[@]}"; then
    log err "${reload[*]} failed; pping2 is still writing to $LOADFILE — aborting load to preserve data"
    exit 1
fi

# Fence against pping2's block-buffered stdout. The reload command only
# sends SIGHUP; pping2 reopens on its next packet-loop iteration, fflush()ing
# its buffer tail to $LOADFILE (old inode) *before* open()ing the fresh
# $LOGFILE. printf writes whole records, so that flush lands on a record
# boundary — $LOGFILE reappearing means $LOADFILE is fully flushed. Ingest
# earlier and the tail is a partial buffer cut mid-record; ClickHouse rejects
# the whole batch: "Cannot parse input: expected '\t' at end of stream".
# Wait up to ~3s (first check before any sleep); an idle node has no torn
# tail anyway and just retries next run.
reopened=false
for ((attempt = 0; attempt < 6; attempt++)); do
    [ -e "$LOGFILE" ] && { reopened=true; break; }
    sleep 0.5
done
if [ "$reopened" != true ]; then
    log err "pping2 did not reopen $LOGFILE within 3s; $LOADFILE may be mid-flush — preserving for next run"
    exit 1
fi

if ingest; then
    batch_op rm -- "$LOADFILE"
else
    log err "$INGEST ingest failed; preserving $LOADFILE for next run"
    exit 1
fi
