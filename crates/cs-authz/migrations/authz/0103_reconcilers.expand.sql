-- M2 contract §2.7, §3.3: the progress of the reconcilers, and finding expired snapshot handles.

CREATE TABLE IF NOT EXISTS reconciler_state (
  name         text        NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 64),
  position     int         NOT NULL CHECK (position >= 0),
  divergences  bigint      NOT NULL DEFAULT 0 CHECK (divergences >= 0),
  started_at   timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  PRIMARY KEY ((name) HASH)
);

CREATE INDEX IF NOT EXISTS snapshot_handles_expiry_idx
  ON snapshot_handles (((yb_hash_code(tenant_id, handle_id) % 16)) HASH, expires_at ASC);
