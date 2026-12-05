# System Architecture

## Trust boundaries

1. **Browser client:** presents airline operations and DFIR interfaces. IndexedDB is a local cache, not the shared source of truth. The server validates passenger ownership, booking/payment relationships, seat conflicts and fare totals.
2. **Application API:** authenticates identities, issues expiring sessions, enforces role-based access, persists workspace changes, assigns event actors and evaluates SOC rules.
3. **PostgreSQL persistence:** stores the canonical platform/workspace JSONB snapshots, sessions, security and DFIR records, plus normalized airline operational projections. File-backed JSON is supported for local evaluation.
4. **Wazuh integration boundary:** accepts alert JSON through a shared-key authenticated webhook and normalizes severity into the event stream.

## Authentication sequence

```text
Browser -> POST /api/auth/login -> Application API
Application API -> salted scrypt verification -> issue opaque session
Browser -> GET /api/workspace -> server returns role-scoped operational records
Browser -> local IndexedDB cache
Browser -> PUT /api/workspace after an operational change
Application API -> role/ownership/seat/fare validation -> persist snapshot + projections
```

## Operational data flow

```text
Passenger booking/cancellation or administrator operation
  -> browser updates working view and schedules workspace synchronization
  -> PUT /api/workspace with bearer session
  -> API checks role and ownership
  -> API validates booking identity, seat uniqueness/capacity and payment ledger
  -> server persists canonical workspace snapshot
  -> PostgreSQL mode refreshes normalized airline projections transactionally
  -> API acknowledges durable write
```

The API serializes writes within a single Node.js process. This is not a horizontally scaled multi-writer design. A real payment gateway is not connected; payment rows are simulated ledger records.

## Security event processing

```text
Authenticated application action
  -> POST /api/events or server-side event creation
  -> server derives actor and source address
  -> append event with previous_hash
  -> calculate SHA-256 event hash
  -> persist event and chain head
  -> SOC correlation rules evaluate rolling window
  -> analyst retrieves alerts from /api/soc/alerts
```

## External SIEM event flow

```text
Wazuh manager / trusted forwarder
  -> POST /api/integrations/wazuh/alerts with X-Integration-Key
  -> validate shared key
  -> normalize rule ID, level, agent and description
  -> append WAZUH_ALERT to the server event chain
  -> SOC analyst retrieves the alert
```

## Forensic evidence flow

```text
Investigator opens case
  -> evidence text submitted to server
  -> server validates case state and size
  -> server calculates SHA-256
  -> evidence copy persisted
  -> custody acquisition event recorded
  -> investigator requests verification
  -> server recalculates digest from stored bytes
  -> result appended to custody history
```

## Data ownership

The security API is authoritative for authentication, security events, server-side DFIR cases, evidence and custody records. The server workspace is authoritative for shared airline operational state; browser IndexedDB is a cache. PostgreSQL mode stores a canonical JSONB snapshot and normalized projections for airline users, flights, bookings, payments, coupons, audit rows and passenger notes. Session tokens are stored only as SHA-256 hashes in `app_sessions`.
