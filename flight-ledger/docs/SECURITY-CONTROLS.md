# Security Controls and Deployment Baseline

## Implemented

- Salted `scrypt` password hashes and timing-safe password verification.
- Cryptographically random bearer sessions with an eight-hour expiry; PostgreSQL stores only session token hashes.
- Authentication checks, login throttling and role enforcement on protected routes.
- Password changes verify the current password and revoke other active sessions.
- Passenger-scoped workspace reads and server-side ownership validation for workspace writes.
- Passenger writes cannot change flight configuration or coupon rules, alter another passenger's records, delete prior bookings, duplicate a confirmed seat, exceed flight capacity or submit a client-calculated fare that differs from the server calculation.
- Analyst and administrator workspace permissions are separated.
- Optional trusted-proxy IP extraction; forwarded headers are ignored unless explicitly enabled.
- Shared-key authenticated Wazuh alert receiver with constant-time key comparison.
- Production startup guard requiring long unique seed passwords and a long Wazuh integration key.
- Event actors derived from authenticated context, not client-supplied actor IDs.
- Request-body size limits and server-side input validation.
- Server-calculated SHA-256 evidence digests and SHA-256 hash-linked event/custody chains.
- Security response headers and restrictive data-file permissions where supported.

## Required before production

- HTTPS termination, HSTS and hardened reverse-proxy configuration.
- Multi-instance concurrency control, distributed locking and idempotency keys for operational writes.
- Database migration tooling, tested backup/restore, failover and disaster-recovery exercises.
- MFA, account recovery, managed identity and stronger session lifecycle controls.
- Independent immutable audit retention and external chain-head anchoring.
- Encryption at rest, managed keys and evidence access auditing.
- Centralized observability, alert escalation, retention and incident-response runbooks.
- Threat modelling, secure code review, dependency scanning and penetration testing.
- Data minimization, privacy notices, lawful basis and retention schedules.
- A real payment integration only if required, with a compliant provider-hosted checkout; do not store raw card credentials.

## Forensic boundary

Application-level text evidence is not equivalent to forensic acquisition of a disk, memory image, mobile device or network capture. A SHA-256 digest verifies byte-level consistency of a preserved copy against its recorded digest; it does not prove authenticity, completeness, source truth or attribution.
