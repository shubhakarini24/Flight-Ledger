-- Queryable operational projection. The versioned workspace JSONB is the recovery source;
-- these normalized tables support reporting and relational constraints.
CREATE TABLE IF NOT EXISTS airline_users (
  id bigint PRIMARY KEY, name text NOT NULL, email text NOT NULL UNIQUE,
  role text NOT NULL, status text NOT NULL, created_at text NOT NULL
);
CREATE TABLE IF NOT EXISTS airline_flights (
  id bigint PRIMARY KEY, flight_no text NOT NULL UNIQUE, origin char(3) NOT NULL, destination char(3) NOT NULL,
  depart_at text NOT NULL, arrive_at text NOT NULL, price numeric(12,2) NOT NULL CHECK(price >= 0),
  seats_total integer NOT NULL CHECK(seats_total > 0), seats_available integer NOT NULL CHECK(seats_available >= 0),
  status text NOT NULL, delay_min integer NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS airline_bookings (
  id bigint PRIMARY KEY, pnr char(6) NOT NULL UNIQUE, user_id bigint NOT NULL REFERENCES airline_users(id),
  flight_id bigint NOT NULL REFERENCES airline_flights(id), passenger_name text NOT NULL, seat text NOT NULL,
  status text NOT NULL CHECK(status IN ('CONFIRMED','CANCELLED')), booked_at text NOT NULL,
  cancelled_at text, cancelled_by text, extras text NOT NULL DEFAULT '', ip text NOT NULL DEFAULT '', device text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS airline_confirmed_seat_uq ON airline_bookings(flight_id,seat) WHERE status='CONFIRMED';
CREATE INDEX IF NOT EXISTS airline_bookings_user_idx ON airline_bookings(user_id,booked_at DESC);
CREATE TABLE IF NOT EXISTS airline_payments (
  id bigint PRIMARY KEY, booking_id bigint NOT NULL UNIQUE REFERENCES airline_bookings(id),
  amount numeric(12,2) NOT NULL CHECK(amount >= 0), method text NOT NULL,
  status text NOT NULL, refund numeric(12,2) NOT NULL DEFAULT 0 CHECK(refund >= 0 AND refund <= amount), coupon text, paid_at text NOT NULL
);
CREATE TABLE IF NOT EXISTS airline_audit_log (
  id bigint PRIMARY KEY, ts text NOT NULL, user_id bigint, event text NOT NULL, detail text NOT NULL, ip text NOT NULL
);
CREATE INDEX IF NOT EXISTS airline_audit_time_idx ON airline_audit_log(ts DESC);
CREATE TABLE IF NOT EXISTS airline_coupons (
  id bigint PRIMARY KEY, code text NOT NULL UNIQUE, type text NOT NULL, value numeric(12,2) NOT NULL,
  min_fare numeric(12,2) NOT NULL, active boolean NOT NULL, uses integer NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS airline_passenger_notes (
  id bigint PRIMARY KEY, user_id bigint NOT NULL REFERENCES airline_users(id), author text NOT NULL, ts text NOT NULL, note text NOT NULL
);
