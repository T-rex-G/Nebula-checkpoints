-- NX-6 completion (mission B1, B5): whether a repository has moved past the
-- commit that was scanned.
--
-- An owner may ask which commit the default branch is at. What GitHub answered
-- is kept with the branch it was asked about and when, so every page says the
-- same thing of it: a newer commit than the scan's, or none when it was last
-- asked. It is an answer at a time, never the branch's state now, and nothing
-- is scanned because of it.
--
-- For the rows that exist nothing was asked, and the columns stay empty.
-- No grant changes: the store's role holds nv_asset_repositories already.
-- To undo: drop the constraint and the three columns; nothing else refers to
-- them.
ALTER TABLE nv_asset_repositories
  ADD COLUMN head_sha text CHECK (head_sha ~ '^[0-9a-f]{40}$'),
  ADD COLUMN head_branch text CHECK (length(head_branch) BETWEEN 1 AND 255),
  ADD COLUMN head_checked_at timestamptz,
  ADD CONSTRAINT nv_asset_repositories_head
    CHECK ((head_sha IS NULL) = (head_checked_at IS NULL) AND (head_branch IS NULL) = (head_checked_at IS NULL));
