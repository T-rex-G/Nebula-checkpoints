#!/bin/bash
# indexes.sh <workspace>: three reads and one sweep, as the schema stands and with an index each can use.
#
#   bash test/data-architecture/indexes.sh nv_da_medium
#
# Every index is created in a transaction that is rolled back, so the workspace is left as it was. A plan is shown as the
# blocks it touched and the time it took.
set -u
. "$(dirname "$0")/local.sh"
db=$1
ID=$(nv_da_large_tenant)
plan() { # plan <statements...>: the blocks of the top node and the time of the last EXPLAIN among them
  local out
  out=$(nv_da_psql "$db" -c "SET statement_timeout = 0" -c "SET jit = off" -c "BEGIN" "$@" -c "ROLLBACK")
  { echo "$out" | grep -m1 "^  Buffers" | sed 's/^ *Buffers: shared/blocks/'; echo "$out" | grep "Trigger for constraint nv_exposure_scans_parent" | sed 's/Trigger for constraint nv_exposure_scans_parent_scan_id_fkey on nv_exposure_scans: /the check: /'; echo "$out" | grep "Execution Time" | sed 's/Execution Time/in all/'; } | tr '\n' ';' | sed 's/;$/\n/; s/;/; /g'
}
FEED="FROM nv_intelligence_events WHERE provider='github' AND lower(owner)=lower('org-0') AND lower(repo)=lower('api-1') AND identity_key='$ID'"
FEED_INDEX="CREATE INDEX nv_da_feed ON nv_intelligence_events (identity_key, provider, lower(owner), lower(repo), created_at DESC, event_id DESC)"
E="EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF)"
echo "the event feed: a page of 201 for one repository of the large tenant"
echo "  as the release asks, as the schema stands:      $(plan -c "$E SELECT event_id $FEED ORDER BY date_trunc('milliseconds', created_at) DESC, event_id DESC LIMIT 201")"
echo "  as the release asks, with an index it can use:  $(plan -c "$FEED_INDEX" -c "$E SELECT event_id $FEED ORDER BY date_trunc('milliseconds', created_at) DESC, event_id DESC LIMIT 201")"
echo "  ordered by the stored time, from a full cursor: $(plan -c "$FEED_INDEX" -c "$E SELECT event_id $FEED AND (created_at, event_id) < (now() - interval '40 days', 'evt') ORDER BY created_at DESC, event_id DESC LIMIT 201")"
POINTS="SELECT owner, repo, max(created_at), count(*) FROM nv_recovery_snapshots WHERE provider='github' AND identity_key='$ID' GROUP BY owner, repo ORDER BY max(created_at) DESC LIMIT 500"
echo "recovery points of one identity"
echo "  as the schema stands:                           $(plan -c "$E $POINTS")"
echo "  with an index led by the identity:              $(plan -c "CREATE INDEX nv_da_points ON nv_recovery_snapshots (identity_key, provider, owner, repo, created_at DESC)" -c "$E $POINTS")"
SWEEP="EXPLAIN (ANALYZE, COSTS OFF) DELETE FROM nv_exposure_scans WHERE scan_id IN (SELECT scan_id FROM nv_exposure_scans ORDER BY created_at LIMIT 500)"
echo "deleting 500 scans of $(nv_da_psql "$db" -c "SELECT to_char(count(*), 'FM999,999,999') FROM nv_exposure_scans"): the check of the scan's reference to its own table"
echo "  as the schema stands:                           $(plan -c "$SWEEP")"
echo "  with an index on parent_scan_id:                $(plan -c "CREATE INDEX nv_da_parent ON nv_exposure_scans (parent_scan_id) WHERE parent_scan_id IS NOT NULL" -c "$SWEEP")"
echo "a key by five names, and the same key by one identifier"
nv_da_psql "$db" -F ' | ' -c "SET statement_timeout = 0" -c "BEGIN" \
  -c "CREATE INDEX nv_da_k1 ON nv_code_audits ((md5(provider||authority||owner_login||repo_name||identity_key)::uuid), ref_name, audited_at DESC, audit_id)" \
  -c "CREATE UNIQUE INDEX nv_da_k2 ON nv_exposure_findings ((md5(provider||authority||owner_login||repo_name||identity_key)::uuid), fingerprint)" \
  -c "CREATE INDEX nv_da_k3 ON nv_code_audit_resolutions ((md5(provider||authority||owner_login||repo_name||identity_key)::uuid), ref_name, finding_id, resolved_at)" \
  -c "SELECT '  audit history index', pg_size_pretty(pg_relation_size('nv_code_audits_history_idx')), pg_size_pretty(pg_relation_size('nv_da_k1'))
      UNION ALL SELECT '  exposure findings key', pg_size_pretty(pg_relation_size('nv_exposure_findings_pkey')), pg_size_pretty(pg_relation_size('nv_da_k2'))
      UNION ALL SELECT '  audit resolutions key', pg_size_pretty(pg_relation_size('nv_code_audit_resolutions_pkey')), pg_size_pretty(pg_relation_size('nv_da_k3'))" -c "ROLLBACK"
