-- Which spaces a user can see (`GET /spaces`, M2 contract §8.3, rev 20): from the user and the
-- groups the user is in to the tuples on spaces. Every resource has an owner tuple, so an index of
-- all tuples by subject would make a user's spaces a search through everything the user ever made.
ALTER TABLE proj_tuples ADD COLUMN IF NOT EXISTS on_space boolean NOT NULL DEFAULT false;

CREATE INDEX IF NOT EXISTS proj_tuples_spaces_idx
  ON proj_tuples ((tenant_id, subject_kind, subject_id) HASH, resource_id) WHERE on_space;

CREATE INDEX IF NOT EXISTS proj_group_closure_member_idx
  ON proj_group_closure ((tenant_id, member_id) HASH, group_id);

-- What was shared with a user or group. Not what they own, which is most of the table.
CREATE INDEX IF NOT EXISTS proj_tuples_shared_idx
  ON proj_tuples ((tenant_id, subject_id) HASH, resource_id) WHERE relation <> 'owner';
