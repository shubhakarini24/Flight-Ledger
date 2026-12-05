-- Normalized operational projection. platform_state remains a recovery snapshot;
-- these tables provide queryable records and enforce relational constraints.
CREATE TABLE IF NOT EXISTS platform_users (
  id text PRIMARY KEY, name text NOT NULL, email text NOT NULL UNIQUE,
  role text NOT NULL CHECK (role IN ('admin','analyst','passenger')),
  status text NOT NULL CHECK (status IN ('ACTIVE','SUSPENDED')),
  password_salt text NOT NULL, password_hash text NOT NULL, created_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS security_events (
  id text PRIMARY KEY, actor text NOT NULL, event text NOT NULL,
  occurred_at timestamptz NOT NULL, detail jsonb NOT NULL DEFAULT '{}', source_ip text NOT NULL DEFAULT '',
  previous_hash text NOT NULL, record_hash text NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS security_events_time_idx ON security_events(occurred_at DESC);
CREATE INDEX IF NOT EXISTS security_events_type_time_idx ON security_events(event, occurred_at DESC);
CREATE TABLE IF NOT EXISTS forensic_cases (
  id text PRIMARY KEY, case_number text NOT NULL UNIQUE, title text NOT NULL,
  description text NOT NULL DEFAULT '', status text NOT NULL CHECK (status IN ('OPEN','CLOSED')),
  created_by text NOT NULL REFERENCES platform_users(id), created_at timestamptz NOT NULL,
  closed_at timestamptz, closed_by text REFERENCES platform_users(id)
);
CREATE TABLE IF NOT EXISTS forensic_evidence (
  id text PRIMARY KEY, case_id text NOT NULL REFERENCES forensic_cases(id), name text NOT NULL,
  media_type text NOT NULL, size_bytes bigint NOT NULL CHECK(size_bytes >= 0), sha256 char(64) NOT NULL,
  content_base64 text NOT NULL, acquired_by text NOT NULL REFERENCES platform_users(id),
  acquired_at timestamptz NOT NULL, status text NOT NULL
);
CREATE TABLE IF NOT EXISTS forensic_findings (
  id text PRIMARY KEY, case_id text NOT NULL REFERENCES forensic_cases(id), text text NOT NULL,
  confidence text NOT NULL CHECK(confidence IN ('Low','Medium','High')),
  created_by text NOT NULL REFERENCES platform_users(id), created_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS custody_records (
  id text PRIMARY KEY, case_id text REFERENCES forensic_cases(id), evidence_id text REFERENCES forensic_evidence(id),
  action text NOT NULL, actor text NOT NULL REFERENCES platform_users(id), occurred_at timestamptz NOT NULL,
  evidence_hash char(64), finding_id text, previous_hash text NOT NULL, record_hash text NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS custody_case_time_idx ON custody_records(case_id, occurred_at);
CREATE TABLE IF NOT EXISTS app_sessions (
  token_hash char(64) PRIMARY KEY, user_id text NOT NULL REFERENCES platform_users(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT NOW()
);

-- Airline operations: normalized, queryable records projected from the workspace snapshot.
CREATE TABLE IF NOT EXISTS airline_workspace (
  workspace_key text PRIMARY KEY CHECK (workspace_key = 'primary'),
  payload jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS airline_users (
  id bigint PRIMARY KEY, name text NOT NULL, email text NOT NULL UNIQUE,
  role text NOT NULL CHECK (role IN ('admin','analyst','passenger')),
  status text NOT NULL CHECK (status IN ('ACTIVE','SUSPENDED')),
  created_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS airline_flights (
  id bigint PRIMARY KEY, flight_no text NOT NULL UNIQUE, origin char(3) NOT NULL,
  destination char(3) NOT NULL, depart_at timestamptz NOT NULL, arrive_at timestamptz NOT NULL,
  price numeric(12,2) NOT NULL CHECK (price >= 0), seats_total integer NOT NULL CHECK (seats_total >= 0),
  seats_available integer NOT NULL CHECK (seats_available >= 0), status text NOT NULL, delay_min integer NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS airline_flights_route_time_idx ON airline_flights(origin,destination,depart_at);
CREATE TABLE IF NOT EXISTS airline_bookings (
  id bigint PRIMARY KEY, pnr char(6) NOT NULL UNIQUE, user_id bigint NOT NULL REFERENCES airline_users(id),
  flight_id bigint NOT NULL REFERENCES airline_flights(id), passenger_name text NOT NULL,
  seat text NOT NULL, status text NOT NULL CHECK (status IN ('CONFIRMED','CANCELLED')),
  booked_at timestamptz NOT NULL, cancelled_at timestamptz, cancelled_by text,
  extras text NOT NULL DEFAULT '', source_ip text NOT NULL DEFAULT '', device text NOT NULL DEFAULT '',
  UNIQUE(flight_id,seat,id)
);
CREATE UNIQUE INDEX IF NOT EXISTS airline_confirmed_seat_unique_idx ON airline_bookings(flight_id,seat) WHERE status='CONFIRMED';
CREATE INDEX IF NOT EXISTS airline_bookings_user_time_idx ON airline_bookings(user_id,booked_at DESC);
CREATE INDEX IF NOT EXISTS airline_bookings_flight_status_idx ON airline_bookings(flight_id,status);
CREATE TABLE IF NOT EXISTS airline_payments (
  id bigint PRIMARY KEY, booking_id bigint NOT NULL UNIQUE REFERENCES airline_bookings(id),
  amount numeric(12,2) NOT NULL CHECK (amount >= 0), method text NOT NULL,
  status text NOT NULL CHECK (status IN ('PAID','REFUNDED','FORFEITED')),
  refund numeric(12,2) NOT NULL DEFAULT 0 CHECK (refund >= 0 AND refund <= amount), coupon text, paid_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS airline_audit_log (
  id bigint PRIMARY KEY, occurred_at timestamptz NOT NULL,
  user_id bigint REFERENCES airline_users(id), event text NOT NULL, detail text NOT NULL DEFAULT '', source_ip text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS airline_audit_time_idx ON airline_audit_log(occurred_at DESC);
CREATE TABLE IF NOT EXISTS airline_coupons (
  id bigint PRIMARY KEY, code text NOT NULL UNIQUE, type text NOT NULL,
  value numeric(12,2) NOT NULL, min_fare numeric(12,2) NOT NULL DEFAULT 0,
  active boolean NOT NULL DEFAULT false, uses integer NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS airline_case_notes (
  id bigint PRIMARY KEY, user_id bigint NOT NULL REFERENCES airline_users(id),
  author text NOT NULL, occurred_at timestamptz NOT NULL, note text NOT NULL
);
