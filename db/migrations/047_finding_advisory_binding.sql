-- NX-6: how a dependency finding's advisories were bound at publication (ADR-114 §5).
--
-- The worker now names, beside a dependency finding (DEP-003, DEP-005,
-- DEP-006), the advisory ids and CVEs the engine's own detail listed: a
-- claim, not evidence. At publication the native asset store binds each
-- claim to the scan's own dependency lookups (044) of the attempt that
-- publishes (046), never to the workspace's cache, and keeps only what
-- those answers named in nv_code_scan_finding_advisories (044). A claim
-- they contradict refuses the publication. The new column
-- nv_code_scan_findings.advisory_binding says how far the binding went:
-- not_applicable (nothing claimed), unasked (no lookup of the scan named the
-- package version), stale (only an earlier attempt's did), unavailable
-- (this attempt's went unanswered), checked (answered, but not every id or
-- CVE could be confirmed) or verified. Findings published before leave it
-- null.
--
-- Expand-only: one nullable column and its check. No row, grant, policy or
-- earlier object changes; the table's grants cover a new column (ADR-111
-- §4). To undo: drop the column; nothing else refers to it.

ALTER TABLE nv_code_scan_findings
  ADD COLUMN advisory_binding text
    CHECK (advisory_binding IN ('not_applicable', 'unasked', 'stale', 'unavailable', 'checked', 'verified'));
