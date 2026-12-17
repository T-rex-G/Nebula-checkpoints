-- NX-6: a finding's evidence, and the length of what the broker released.
--
-- Additive: two nullable columns and their checks. No row, grant, policy or
-- earlier object changes; nothing here needs a role to hold more than it
-- holds (ADR-111 §4).

-- 1. A finding's evidence, version 1.
--
-- How the engine came to the finding: the kind of reading it is (a fact the
-- file states, a pattern, a flow the tracer followed, an endpoint the
-- surface map found), the flow's steps with the places they name, the
-- endpoint it is reached from, the standards its rule maps to, and what a
-- dependency or credential finding is about. Never a value or a line of the
-- source. The control plane checks its shape and bounds before the store
-- sees it, and the store holds every place a trace names to the files the
-- broker released to the publishing attempt. A finding published before
-- this column has none.
ALTER TABLE nv_code_scan_findings
  ADD COLUMN evidence jsonb CHECK (
    evidence IS NULL
    OR (jsonb_typeof(evidence) = 'object' AND evidence ->> 'v' = '1' AND octet_length(evidence::text) <= 16384)
  );

-- 2. How many lines a released file has.
--
-- The broker counts them over the bytes it released: each newline ends a
-- line, and what follows the last one is a line too, so a file has at least
-- one. A finding or a trace step that names a line past that count names a
-- line the worker was never given, and the publication is refused. Only a
-- released file has a count; a later delivery of the same blob that is not
-- a release clears it with the release.
ALTER TABLE nv_code_scan_files
  ADD COLUMN lines integer CHECK (lines >= 1),
  ADD CONSTRAINT nv_code_scan_files_lines_released CHECK (lines IS NULL OR delivery = 'released');
