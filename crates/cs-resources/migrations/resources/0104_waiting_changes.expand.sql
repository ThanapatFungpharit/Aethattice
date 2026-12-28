-- M2 contract §4.5 (rev 35): changes that wait for the row of a busy resource. Writes that lock the
-- row shared let them go first. A row counts until `until`; its writer removes it.

CREATE TABLE IF NOT EXISTS waiting_changes (
  tenant_id   uuid        NOT NULL,
  resource_id uuid        NOT NULL,
  waiter      uuid        NOT NULL,
  until       timestamptz NOT NULL,
  PRIMARY KEY ((tenant_id, resource_id) HASH, waiter)
);
