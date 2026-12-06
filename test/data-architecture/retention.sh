#!/bin/bash
# retention.sh <workspace>: the server's own retention statement for events, on a copy of the workspace's events table,
# beside the same removal in batches and by dropping daily partitions.
#
#   bash test/data-architecture/retention.sh nv_da_medium
set -u
. "$(dirname "$0")/local.sh"
db=$1
P() { nv_da_psql "$db" "$@"; }
copy() { P -c "SET statement_timeout = 0" -c "DROP TABLE IF EXISTS nv_da_events" -c "CREATE TABLE nv_da_events (LIKE nv_intelligence_events INCLUDING ALL)" -c "INSERT INTO nv_da_events SELECT * FROM nv_intelligence_events" -c "ANALYZE nv_da_events" 2>/dev/null; }
OLD="created_at < now() - (30 * interval '1 day')"
copy
echo "events: $(P -c "SELECT to_char(count(*), 'FM999,999,999') FROM nv_da_events"); past thirty days: $(P -c "SELECT to_char(count(*), 'FM999,999,999') FROM nv_da_events WHERE $OLD")"
echo "table: $(P -c "SELECT pg_size_pretty(pg_relation_size('nv_da_events'))"); with its indexes: $(P -c "SELECT pg_size_pretty(pg_total_relation_size('nv_da_events'))")"
# 1. As the server sends it (platform/persistence/database-lifecycle.ts), under the pool's ten-second statement limit.
t0=$(date +%s.%N)
out=$(P -c "SET statement_timeout = 10000" -c "WITH gone AS (DELETE FROM nv_da_events WHERE $OLD RETURNING 1) SELECT 'removed ' || to_char(count(*), 'FM999,999,999') FROM gone" 2>&1 | tail -1)
t1=$(date +%s.%N)
echo "one statement under the server's 10 s limit: $out ($(nv_da_seconds "$t0" "$t1") s); still to remove: $(P -c "SELECT to_char(count(*), 'FM999,999,999') FROM nv_da_events WHERE $OLD")"
# 2. The same statement with no limit, on a fresh copy.
copy
lsn0=$(P -c "SELECT pg_current_wal_lsn()"); t0=$(date +%s.%N)
out=$(P -c "SET statement_timeout = 0" -c "WITH gone AS (DELETE FROM nv_da_events WHERE $OLD RETURNING 1) SELECT 'removed ' || to_char(count(*), 'FM999,999,999') FROM gone" 2>&1 | tail -1)
t1=$(date +%s.%N); lsn1=$(P -c "SELECT pg_current_wal_lsn()")
echo "one statement, no limit: $out in $(nv_da_seconds "$t0" "$t1") s; WAL written: $(P -c "SELECT pg_size_pretty(pg_wal_lsn_diff('$lsn1', '$lsn0'))"); table afterwards: $(P -c "SELECT pg_size_pretty(pg_relation_size('nv_da_events'))")"
t0=$(date +%s.%N); P -c "SET statement_timeout = 0" -c "VACUUM nv_da_events"; t1=$(date +%s.%N)
echo "  vacuum: $(nv_da_seconds "$t0" "$t1") s; table: $(P -c "SELECT pg_size_pretty(pg_relation_size('nv_da_events'))"); with its indexes: $(P -c "SELECT pg_size_pretty(pg_total_relation_size('nv_da_events'))")"
# 3. In batches of 10,000, each a statement of its own, on a fresh copy.
copy
t0=$(date +%s.%N); n=0; worst=0
while :; do
  s0=$(date +%s.%N)
  got=$(P -c "WITH doomed AS (SELECT ctid FROM nv_da_events WHERE $OLD LIMIT 10000), gone AS (DELETE FROM nv_da_events e USING doomed d WHERE e.ctid = d.ctid RETURNING 1) SELECT count(*) FROM gone" 2>&1 | tail -1)
  s1=$(date +%s.%N); d=$(echo "$s1 - $s0" | bc); worst=$(echo "if ($d > $worst) $d else $worst" | bc)
  [ "${got:-0}" -gt 0 ] 2>/dev/null || break
  n=$((n + 1))
done
t1=$(date +%s.%N)
echo "in batches of 10,000: $n statements in $(nv_da_seconds "$t0" "$t1") s; the slowest took $(echo "$worst" | sed 's/^\./0./' | cut -c1-5) s"
P -c "DROP TABLE nv_da_events"
# 4. The same rows in daily partitions, removed by dropping partitions.
t0=$(date +%s.%N)
P -c "SET statement_timeout = 0" -c "DROP TABLE IF EXISTS nv_da_events_by_day" \
  -c "CREATE TABLE nv_da_events_by_day (LIKE nv_intelligence_events INCLUDING DEFAULTS, PRIMARY KEY (event_id, created_at)) PARTITION BY RANGE (created_at)" \
  -c "DO \$\$ DECLARE d date; BEGIN FOR d IN SELECT generate_series((now() - interval '92 days')::date, (now() + interval '2 days')::date, interval '1 day')::date LOOP EXECUTE format('CREATE TABLE nv_da_events_%s PARTITION OF nv_da_events_by_day FOR VALUES FROM (%L) TO (%L)', to_char(d, 'YYYYMMDD'), d, d + 1); END LOOP; END \$\$" \
  -c "INSERT INTO nv_da_events_by_day SELECT * FROM nv_intelligence_events" \
  -c "CREATE INDEX ON nv_da_events_by_day (identity_key, provider, lower(owner), lower(repo), created_at DESC, event_id DESC)" 2>/dev/null
t1=$(date +%s.%N)
SIZE="SELECT pg_size_pretty(sum(pg_total_relation_size(inhrelid))) FROM pg_inherits WHERE inhparent='nv_da_events_by_day'::regclass"
echo "in daily partitions: $(P -c "SELECT count(*) FROM pg_inherits WHERE inhparent='nv_da_events_by_day'::regclass") partitions, $(P -c "$SIZE"), built in $(nv_da_seconds "$t0" "$t1") s"
lsn0=$(P -c "SELECT pg_current_wal_lsn()"); t0=$(date +%s.%N)
P -c "DO \$\$ DECLARE p record; BEGIN FOR p IN SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid=i.inhrelid WHERE i.inhparent='nv_da_events_by_day'::regclass AND to_date(right(c.relname, 8), 'YYYYMMDD') < (now() - interval '30 days')::date LOOP EXECUTE format('DROP TABLE %I', p.relname); END LOOP; END \$\$"
t1=$(date +%s.%N); lsn1=$(P -c "SELECT pg_current_wal_lsn()")
echo "  dropping the partitions past thirty days: $(nv_da_seconds "$t0" "$t1") s; WAL written: $(P -c "SELECT pg_size_pretty(pg_wal_lsn_diff('$lsn1', '$lsn0'))"); left: $(P -c "SELECT to_char(count(*), 'FM999,999,999') FROM nv_da_events_by_day") rows, $(P -c "$SIZE")"
P -c "DROP TABLE nv_da_events_by_day"
