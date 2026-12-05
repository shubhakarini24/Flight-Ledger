# Flight Ledger — Security Operations & Digital Forensics Platform

Flight Ledger is a locally deployable airline-operations workspace with integrated Security Operations Center (SOC) monitoring and a Digital Forensics & Incident Response (DFIR) workflow. The application includes passenger booking operations, flight administration, payment-ledger simulation, fraud signals, security-event correlation, investigation cases, evidence preservation and chain-of-custody verification.

This repository is an engineering release intended for local development and controlled staging. It is not a certified airline reservation system, a payment processor or a legally validated forensic acquisition suite.

## Product capabilities

### Airline operations
- Passenger registration, authentication, profile management and role-based access.
- Flight search, seat selection, simulated booking and cancellation/refund ledger.
- Flight administration, delay/cancellation controls and passenger account status management.
- Revenue, booking, cancellation and passenger-risk analytics.
- Server-backed shared workspace with passenger-scoped reads and server-side ownership, seat-conflict, fare and payment-ledger validation.
- Local IndexedDB cache for responsive UI; the server workspace is the persisted shared record. PostgreSQL mode also maintains queryable relational projections.

### Security operations
- Passwords stored by salted Node.js `scrypt`; timing-safe verification.
- Eight-hour opaque bearer sessions and login throttling.
- Server-side security events with SHA-256 hash-linked records and integrity verification.
- Rolling-window detections for login failure bursts, success after repeated failures and booking cancellation bursts.
- Wazuh inbound alert webhook with a shared integration key and rule-level severity mapping.
- Role-based access for administrator, SOC analyst and passenger.

### Digital forensics and incident response
- Investigation case creation, findings, evidence inventory and case closure.
- Server-side SHA-256 calculation for preserved text evidence (up to 512 KB per evidence item).
- Evidence re-verification against the preserved copy.
- Append-only hash-linked custody records for acquisition, findings, verification and closure.
- Forensic report and case-manifest export from the browser workspace.

## Architecture and persistence

- **Node.js 22+** serves the same-origin web application and JSON API.
- **File-backed mode** stores the complete service state in `data/platform.json`; useful for local evaluation and smoke tests.
- **PostgreSQL 16+ mode** stores a canonical JSONB recovery snapshot, hashed sessions, security/DFIR tables and normalized airline operational projections. Database writes are serialized for a single application instance.
- The browser keeps a local cache in IndexedDB. After authentication, the workspace is loaded from the server and changes are synchronized to the server. Passenger API reads are scoped to that passenger; passenger writes are validated and cannot alter flight configuration, other passengers' bookings or payment records.
- Payment records are **simulated ledger entries only**. No bank, UPI, card network or payment gateway is connected. Never enter real card or bank details.

## Requirements

- Node.js 22.9 or later and npm.
- PostgreSQL 16+ for durable database mode.
- Docker Desktop for the Compose deployment (optional).

## Quick start — Windows / VS Code (file-backed local mode)

1. Extract the ZIP and open the `flight-ledger` folder in VS Code.
2. Open a terminal in that folder.
3. Install the dependency:

   ```powershell
   npm install
   ```

4. Copy the environment template:

   ```powershell
   Copy-Item .env.example .env
   ```

5. Keep `DATABASE_URL=` blank for file-backed mode. The development seed credentials below are used only when the local data store is first created.
6. Start the service:

   ```powershell
   npm start
   ```

7. Open `http://127.0.0.1:5500`.
8. Sign in as the administrator once. This initializes the shared operational workspace on the server. Other accounts can then sign in and use their role-scoped workspace.

Stop the service with `Ctrl+C`.

## PostgreSQL deployment with Docker Compose

1. Install and start Docker Desktop.
2. Copy `.env.example` to `.env`.
3. Set a unique `POSTGRES_PASSWORD` in `.env`. Use the same password in `DATABASE_URL`; the Compose service supplies the in-network host name `postgres` automatically. URL-encode reserved characters in the connection string.
4. Start the stack:

   ```powershell
   docker compose up --build
   ```

5. Wait for PostgreSQL health and open `http://127.0.0.1:5500`.
6. Sign in as the administrator once to initialize the airline workspace.
7. Stop with `Ctrl+C`, then run `docker compose down`. Use `docker compose down -v` only when you intentionally want to delete the PostgreSQL data volume.

## Development seed accounts

These credentials are created only when the service data store is first initialized. Change them before any shared use.

| Role | Email | Development password |
|---|---|---|
| Administrator | `admin@flightledger.com` | `admin123` |
| SOC analyst | `analyst@flightledger.com` | `analyst123` |
| Passenger | `demo@flightledger.com` | `demo123` |

For production mode, configure `ADMIN_PASSWORD`, `ANALYST_PASSWORD` and `PASSENGER_PASSWORD` with unique values of at least 16 characters, plus a `WAZUH_INTEGRATION_KEY` of at least 32 characters. The application refuses to start in `NODE_ENV=production` if those values are missing or too short. Environment changes do not reset credentials in an existing data store.

## Verification

```powershell
npm install
npm test
npm start
```

The API smoke suite checks authentication, role restrictions, workspace initialization, passenger-scoped reads and writes, seat conflict controls, account suspension/reactivation, password updates, SOC detections, Wazuh ingestion, DFIR cases, evidence hashing and custody-chain integrity. The automated suite runs in file-backed mode. A live PostgreSQL/Docker runtime check must be completed in the target deployment environment.

## API overview

Protected endpoints use `Authorization: Bearer <session-token>`.

| Method | Endpoint | Access | Purpose |
|---|---|---|---|
| POST | `/api/auth/login` | Public | Authenticate and issue session |
| POST | `/api/auth/register` | Public | Register passenger account |
| POST | `/api/auth/logout` | Authenticated | Revoke session |
| POST | `/api/auth/password` | Authenticated | Change password after current-password verification |
| GET | `/api/me` | Authenticated | Current identity |
| PATCH | `/api/profile` | Authenticated | Update profile name |
| GET / PUT | `/api/workspace` | Authenticated; role-scoped | Load and persist operational workspace |
| POST | `/api/admin/users/:id/status` | Admin | Suspend/reactivate workspace account |
| POST | `/api/events` | Authenticated | Append supported security event |
| POST | `/api/integrations/wazuh/alerts` | Integration key | Receive Wazuh alert |
| GET | `/api/soc/alerts` | Admin / analyst | Detections and integrity status |
| GET | `/api/soc/events` | Admin / analyst | Recent server event history |
| GET / POST | `/api/cases` | Admin / analyst | List or create DFIR cases |
| GET | `/api/cases/:id` | Admin / analyst | Case detail, findings and evidence metadata |
| GET / POST | `/api/cases/:id/findings` | Admin / analyst | List or record findings |
| GET / POST | `/api/cases/:id/evidence` | Admin / analyst | List metadata or preserve text evidence |
| POST | `/api/cases/:id/close` | Admin / analyst | Close a case |
| POST | `/api/evidence/:id/verify` | Admin / analyst | Recalculate evidence digest |
| GET | `/api/forensics/custody` | Admin / analyst | Retrieve custody history |
| GET | `/api/forensics/custody/verify` | Admin / analyst | Verify custody hash chain |

See [`backend/API.md`](backend/API.md), [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/SECURITY-CONTROLS.md`](docs/SECURITY-CONTROLS.md).

## Wazuh integration

Configure `WAZUH_INTEGRATION_KEY` in the service environment and send normalized alert JSON to `POST /api/integrations/wazuh/alerts` with the `X-Integration-Key` header. Wazuh Manager/agents and the forwarding integration are deployed and configured separately; this application does not install or manage Wazuh.

## Important operational and forensic limitations

- This is a controlled engineering release, not a production-certified airline system. It has not undergone an independent penetration test, formal threat-model review or operational resilience assessment.
- Payment records are simulated; no real funds are authorized, captured or refunded.
- The DFIR evidence endpoint currently preserves text payloads, not raw disk, memory, mobile-device or network forensic images. Hash verification proves that the stored copy matches its recorded digest; it does not prove source authenticity, acquisition completeness, attribution or legal admissibility.
- Wazuh support is an authenticated inbound webhook. A Wazuh Manager, agents, alert rules and forwarding must be deployed separately.
- PostgreSQL persistence uses a canonical JSONB recovery snapshot plus normalized projections and is intended for a single application instance. Multi-instance writes, distributed locking, failover and restore drills are not implemented.
- Before handling real passenger or sensitive evidence data, complete a separate security/privacy/legal review, configure TLS, backups, monitoring, MFA, secrets management, external immutable log retention and formal evidence-handling procedures.
