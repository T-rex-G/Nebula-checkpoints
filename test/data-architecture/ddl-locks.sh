#!/bin/bash
# ddl-locks.sh <workspace>: how long each form of schema change holds its lock on a table that holds rows.
#
#   bash test/data-architecture/ddl-locks.sh nv_da_medium
#
# Every change runs in a transaction that is rolled back, so the workspace is left as it was. An index built
# CONCURRENTLY cannot run in one, so it is built and dropped.
set -u
. "$(dirname "$0")/local.sh"
db=$1
rows() { nv_da_psql "$db" -c "SELECT to_char(reltuples::bigint, 'FM999,999,999') FROM pg_class WHERE relname='$1'"; }
timed() { # timed <lock held> <label> <statements...>
  local lock=$1 label=$2; shift 2
  local t0 t1 failed
  t0=$(date +%s.%N)
  failed=$(nv_da_psql "$db" -c "SET statement_timeout = 0" -c "BEGIN" "$@" -c "ROLLBACK" 2>&1 | grep -i "error" | head -1)
  t1=$(date +%s.%N)
  printf '%8.2f s  %-24s %s %s\n' "$(echo "$t1 - $t0" | bc)" "$lock" "$label" "$failed"
}
F=nv_code_audit_findings
echo "$F: $(rows $F) rows; nv_code_audits: $(rows nv_code_audits) rows"
echo "the forms the migration history used on tables that already held rows"
timed "exclusive" "add a nullable column (migration 032's form, on nv_code_audits)" -c "ALTER TABLE nv_code_audits ADD COLUMN nv_da_flag boolean NULL"
timed "exclusive" "add a nullable column with a check (033's form, on nv_code_audits)" -c "ALTER TABLE nv_code_audits ADD COLUMN nv_da_digest text NULL CHECK (nv_da_digest ~ '^[a-f0-9]{64}$')"
timed "exclusive" "add a nullable column (030's form)" -c "ALTER TABLE $F ADD COLUMN nv_da_seen timestamptz NULL"
timed "exclusive" "add a nullable column with a check (030's form)" -c "ALTER TABLE $F ADD COLUMN nv_da_waived text NULL CHECK (nv_da_waived IS NULL OR nv_da_waived IN ('code','policy','triage'))"
timed "exclusive" "add a check over existing columns" -c "ALTER TABLE $F ADD CONSTRAINT nv_da_check CHECK (length(finding_id) <= 64)"
timed "writers wait" "create an index" -c "CREATE INDEX nv_da_rule ON $F (rule)"
timed "every row" "update every row in one statement" -c "UPDATE $F SET waived = waived"
echo "the forms that hold neither readers nor writers"
timed "exclusive, brief" "add the column bare, then its check NOT VALID" -c "ALTER TABLE $F ADD COLUMN nv_da_waived text NULL" -c "ALTER TABLE $F ADD CONSTRAINT nv_da_check CHECK (nv_da_waived IS NULL OR nv_da_waived IN ('code','policy','triage')) NOT VALID"
timed "none that blocks" "... and validate it" -c "ALTER TABLE $F ADD COLUMN nv_da_waived text NULL" -c "ALTER TABLE $F ADD CONSTRAINT nv_da_check CHECK (nv_da_waived IS NULL OR nv_da_waived IN ('code','policy','triage')) NOT VALID" -c "ALTER TABLE $F VALIDATE CONSTRAINT nv_da_check"
t0=$(date +%s.%N); nv_da_psql "$db" -c "SET statement_timeout = 0" -c "CREATE INDEX CONCURRENTLY nv_da_rule ON $F (rule)"; t1=$(date +%s.%N); nv_da_psql "$db" -c "DROP INDEX nv_da_rule"
printf '%8.2f s  %-24s %s\n' "$(echo "$t1 - $t0" | bc)" "none that blocks" "create the index CONCURRENTLY"
