# REST API Contract

Base URL: `http://127.0.0.1:5500`. Protected routes require `Authorization: Bearer <token>`. JSON requests use `Content-Type: application/json`.

## Authentication and profile

- `POST /api/auth/login` — `{ "email": "admin@flightledger.com", "password": "..." }`; returns an opaque eight-hour session token and public identity. Invalid credentials return 401; throttled attempts return 429.
- `POST /api/auth/register` — `{ "name": "Passenger Name", "email": "person@example.test", "password": "at-least-12-characters" }`; creates a passenger account.
- `POST /api/auth/logout` — revokes the current session.
- `POST /api/auth/password` — `{ "current_password": "...", "new_password": "at-least-12-characters" }`; verifies the current password, rotates the salted `scrypt` hash and revokes other sessions.
- `GET /api/me` — returns the authenticated identity.
- `PATCH /api/profile` — `{ "name": "Updated Name" }`; updates the authenticated profile.

## Operational workspace

- `GET /api/workspace` — returns the persisted airline workspace. Administrators and analysts receive the full workspace; passengers receive their own profile, bookings, payments, audit entries and notes plus shared flight/coupon reference data. Password hashes are never returned.
- `PUT /api/workspace` — persists a workspace snapshot. Administrators can manage operational records. Analysts cannot alter users, flights, bookings, payments or coupons. Passenger writes are restricted to the authenticated passenger's profile, bookings, payments and audit rows; the service validates identity, booking/payment relationships, seat uniqueness/capacity, flight/coupon immutability and server-calculated fare totals. Other passengers' records are retained server-side.
- `POST /api/admin/users/:id/status` — administrator-only; body `{ "status": "ACTIVE" | "SUSPENDED" }`.

The workspace is cached in browser IndexedDB for responsiveness but loaded from and synchronized to the server after authentication. The server's canonical workspace is stored in the file-backed platform snapshot or PostgreSQL JSONB, with normalized airline projections in PostgreSQL mode.

## Security events

`POST /api/events` accepts supported event types: `BOOKING_CREATED`, `BOOKING_CANCELLED`, `PAYMENT_COMPLETED`, `PROFILE_UPDATED`, `ACCOUNT_SUSPENDED`, `ACCOUNT_REACTIVATED`. The server derives actor and source address from the authenticated request.

## Wazuh integration

- `POST /api/integrations/wazuh/alerts` — accepts Wazuh alert JSON and requires `X-Integration-Key` matching `WAZUH_INTEGRATION_KEY`. Rule levels map to LOW (0–4), MEDIUM (5–7), HIGH (8–11) and CRITICAL (12+).

## SOC

- `GET /api/soc/alerts` — administrator/analyst only; returns rolling-window detections and event-chain verification.
- `GET /api/soc/events?limit=50` — administrator/analyst only; returns up to 200 newest server events.

## Forensic cases

- `POST /api/cases` — administrator/analyst only; `{ "title": "Suspicious access", "description": "Investigation context" }`.
- `GET /api/cases` — lists cases for investigators.
- `GET /api/cases/:caseId` — returns case detail, findings and evidence metadata.
- `GET /api/cases/:caseId/findings` / `POST /api/cases/:caseId/findings` — list or record a finding with `text` and `confidence` (`Low`, `Medium`, `High`).
- `POST /api/cases/:caseId/close` — closes an open case and records the custody action.
- `GET /api/cases/:caseId/evidence` — returns evidence metadata without evidence bytes.
- `POST /api/cases/:caseId/evidence` — `{ "name": "auth-events.json", "content": "[...]" }`; maximum content size is 512 KB. The server calculates SHA-256.
- `POST /api/evidence/:evidenceId/verify` — recalculates SHA-256 from stored bytes and appends a custody event.
- `GET /api/forensics/custody` / `GET /api/forensics/custody/verify` — retrieve custody history or verify the chain.

## Error format

`{ "error": "Human-readable error" }`

Status codes include 400 invalid input, 401 unauthenticated, 403 insufficient role, 404 not found, 409 state conflict, 413 request too large and 429 rate limited.
