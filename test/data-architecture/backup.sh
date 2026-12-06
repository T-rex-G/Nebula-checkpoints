#!/bin/bash
# backup.sh <workspace>: a dump and a restore of a synthetic workspace, timed, with the tools the operator's backup uses.
#
#   bash test/data-architecture/backup.sh nv_da_medium
set -u
. "$(dirname "$0")/local.sh"
db=$1
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
echo "$db: $(nv_da_psql "$db" -c "SELECT pg_size_pretty(pg_database_size(current_database()))")"
t0=$(date +%s.%N); pg_dump --format=custom --file="$dir/dump" "$(nv_da_url "$db")"; t1=$(date +%s.%N)
echo "pg_dump --format=custom: $(nv_da_seconds "$t0" "$t1") s; the file: $(du -h "$dir/dump" | cut -f1) (synthetic rows repeat, and compress better than real ones)"
for jobs in 1 4; do
  nv_da_admin -c "DROP DATABASE IF EXISTS nv_da_restored WITH (FORCE)" -c "CREATE DATABASE nv_da_restored" 2>/dev/null
  t0=$(date +%s.%N); pg_restore --dbname="$(nv_da_url nv_da_restored)" --no-owner --jobs=$jobs "$dir/dump"; t1=$(date +%s.%N)
  echo "pg_restore, $jobs job(s): $(nv_da_seconds "$t0" "$t1") s"
done
echo "restored: $(nv_da_psql nv_da_restored -c "SELECT to_char(count(*), 'FM999,999,999') FROM nv_code_audit_findings") audit findings, $(nv_da_psql nv_da_restored -c "SELECT to_char(count(*), 'FM999,999,999') FROM nv_intelligence_events") events"
nv_da_admin -c "DROP DATABASE IF EXISTS nv_da_restored WITH (FORCE)"
