# Flight Ledger 1.4.1 — Release Notes

## Included in this release

- Server-side identity service with salted scrypt password storage, expiring bearer sessions, login throttling, profile/password updates and role enforcement.
- Shared airline workspace loaded from and synchronized to the server after authentication; browser IndexedDB is a local cache.
- Passenger-scoped workspace reads and ownership validation for passenger booking, cancellation, profile and payment-ledger changes.
- Server-side seat-conflict, capacity, booking-state, coupon and fare-total validation before the client reports a booking commit.
- Administrator flight/passenger operations and analyst read-only operational access.
- PostgreSQL migrations for platform security/DFIR records and normalized airline operational projections.
- SOC event ingestion, hash-linked security event history, rolling-window detections and Wazuh inbound webhook.
- DFIR cases, findings, server-side SHA-256 evidence preservation, re-verification and hash-linked chain of custody.
- Docker Compose deployment, environment template, API contract, architecture/security documentation and automated API smoke suite.

## Verification performed

- `node --check server.js` — passed.
- Front-end inline JavaScript syntax check — passed.
- `npm test` — passed. The suite covers authentication, RBAC, shared workspace initialization, passenger-scoped booking persistence, seat conflicts, fare validation, cancellation/refund records, account suspension/reactivation, password changes, SOC detections, Wazuh ingestion, DFIR cases, evidence hashing and custody-chain verification.
- ZIP integrity verification — performed on the release archive.

## Deployment boundaries

- File-backed local mode was exercised by the automated test suite.
- A live PostgreSQL/Docker runtime could not be launched in the build environment; run the documented Compose workflow on the target machine to verify the database/container deployment.
- Payment entries are simulated ledger records. No real payment provider or card/bank data is connected.
- The DFIR evidence API preserves text evidence payloads; it is not a disk, memory, mobile-device or network forensic acquisition agent.
- This is an engineering release for local development and controlled staging. It has not undergone independent penetration testing, formal forensic validation or production certification.
