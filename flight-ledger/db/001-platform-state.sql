-- Canonical versioned JSONB recovery snapshot for the platform service.
CREATE TABLE IF NOT EXISTS platform_state (
  state_key text PRIMARY KEY,
  payload jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT NOW(),
  CONSTRAINT platform_state_primary_key CHECK (state_key = 'primary')
);
