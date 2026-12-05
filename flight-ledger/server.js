'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { URL } = require('node:url');

const ROOT = __dirname;
const DATA_DIR = process.env.FL_DATA_DIR || path.join(ROOT, 'data');
const STORE = path.join(DATA_DIR, 'platform.json');
const PORT = Number(process.env.PORT || 5500);
const HOST = process.env.HOST || '127.0.0.1';
const TRUST_PROXY = process.env.TRUST_PROXY === 'true';
const INTEGRATION_KEY = process.env.WAZUH_INTEGRATION_KEY || '';
const IS_PRODUCTION = process.env.NODE_ENV === 'production';
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const MAX_BODY = 25 * 1024 * 1024;
const sessions = new Map();
const attempts = new Map();
let pgPool = null;
let pgWriteQueue = Promise.resolve();
let pgPersistenceError = null;
let workspaceProjectionDirty = false;
const scrypt = (password, salt) => crypto.scryptSync(password, salt, 64).toString('hex');
const sha256 = data => crypto.createHash('sha256').update(data).digest('hex');
const canonicalHash = value => sha256(JSON.stringify(value));
const now = () => new Date().toISOString();
const id = prefix => `${prefix}_${crypto.randomUUID()}`;

if (IS_PRODUCTION) {
  for (const key of ['ADMIN_PASSWORD', 'ANALYST_PASSWORD', 'PASSENGER_PASSWORD']) {
    if (!process.env[key] || process.env[key].length < 16) {
      console.error(`${key} must be configured with at least 16 characters in production.`);
      process.exit(1);
    }
  }
  if (!INTEGRATION_KEY || INTEGRATION_KEY.length < 32) {
    console.error('WAZUH_INTEGRATION_KEY must be configured with at least 32 characters in production.');
    process.exit(1);
  }
}

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
function makeUser(userId, name, email, password, role) {
  const salt = crypto.randomBytes(16).toString('hex');
  return { id: userId, name, email, role, status: 'ACTIVE', password_salt: salt, password_hash: scrypt(password, salt), created_at: now() };
}
function initialStore() {
  return {
    schema_version: 1,
    workspace: null,
    users: [
      makeUser('usr_admin', 'Platform Administrator', 'admin@flightledger.com', process.env.ADMIN_PASSWORD || 'admin123', 'admin'),
      makeUser('usr_analyst', 'SOC Analyst', 'analyst@flightledger.com', process.env.ANALYST_PASSWORD || 'analyst123', 'analyst'),
      makeUser('usr_passenger', 'Divya Demo', 'demo@flightledger.com', process.env.PASSENGER_PASSWORD || 'demo123', 'passenger')
    ],
    events: [], cases: [], evidence: [], findings: [], custody: [],
    chain_head: 'GENESIS', custody_head: 'GENESIS', created_at: now(), updated_at: now()
  };
}
let store;
try { store = fs.existsSync(STORE) ? JSON.parse(fs.readFileSync(STORE, 'utf8')) : initialStore(); if (!Object.prototype.hasOwnProperty.call(store, 'workspace')) store.workspace = null; }
catch (e) { console.error('Cannot read platform store:', e.message); process.exit(1); }
async function syncRelationalProjection(client, includeWorkspace = false) {
  // A single transaction keeps the normalized query model consistent with the
  // versioned recovery snapshot. The snapshot is retained for deterministic recovery.
  await client.query('DELETE FROM custody_records');
  await client.query('DELETE FROM forensic_findings');
  await client.query('DELETE FROM forensic_evidence');
  await client.query('DELETE FROM forensic_cases');
  await client.query('DELETE FROM security_events');
  for (const u of store.users) await client.query(
    `INSERT INTO platform_users(id,name,email,role,status,password_salt,password_hash,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,email=EXCLUDED.email,role=EXCLUDED.role,status=EXCLUDED.status,password_salt=EXCLUDED.password_salt,password_hash=EXCLUDED.password_hash`,
    [u.id,u.name,u.email,u.role,u.status,u.password_salt,u.password_hash,u.created_at]);
  for (const e of store.events) await client.query(
    `INSERT INTO security_events(id,actor,event,occurred_at,detail,source_ip,previous_hash,record_hash) VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8)`,
    [e.id,e.actor,e.event,e.timestamp,e.detail,e.source_ip,e.previous_hash,e.hash]);
  for (const c of store.cases) await client.query(
    `INSERT INTO forensic_cases(id,case_number,title,description,status,created_by,created_at,closed_at,closed_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
    [c.id,c.case_number,c.title,c.description,c.status,c.created_by,c.created_at,c.closed_at||null,c.closed_by||null]);
  for (const e of store.evidence) await client.query(
    `INSERT INTO forensic_evidence(id,case_id,name,media_type,size_bytes,sha256,content_base64,acquired_by,acquired_at,status) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
    [e.id,e.case_id,e.name,e.media_type,e.size_bytes,e.sha256,e.content_base64,e.acquired_by,e.acquired_at,e.status]);
  for (const f of store.findings) await client.query(
    `INSERT INTO forensic_findings(id,case_id,text,confidence,created_by,created_at) VALUES($1,$2,$3,$4,$5,$6)`,
    [f.id,f.case_id,f.text,f.confidence,f.created_by,f.created_at]);
  for (const c of store.custody) await client.query(
    `INSERT INTO custody_records(id,case_id,evidence_id,action,actor,occurred_at,evidence_hash,finding_id,previous_hash,record_hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
    [c.id,c.case_id||null,c.evidence_id||null,c.action,c.actor,c.timestamp,c.evidence_hash||null,c.finding_id||null,c.previous_hash,c.hash]);
  if (store.workspace && includeWorkspace) await syncAirlineProjection(client);
}
async function syncAirlineProjection(client) {
  const w = store.workspace;
  for (const table of ['airline_payments','airline_bookings','airline_audit_log','airline_passenger_notes','airline_coupons','airline_flights','airline_users']) await client.query(`DELETE FROM ${table}`);
  await client.query(`INSERT INTO airline_users(id,name,email,role,status,created_at)
    SELECT id,name,email,role,status,created_at FROM jsonb_to_recordset($1::jsonb) AS x(id bigint,name text,email text,role text,status text,created_at text)`, [JSON.stringify(w.users || [])]);
  await client.query(`INSERT INTO airline_flights(id,flight_no,origin,destination,depart_at,arrive_at,price,seats_total,seats_available,status,delay_min)
    SELECT id,flight_no,origin,destination,depart_at,arrive_at,price,seats_total,seats_available,status,coalesce(delay_min,0)
    FROM jsonb_to_recordset($1::jsonb) AS x(id bigint,flight_no text,origin text,destination text,depart_at text,arrive_at text,price numeric,seats_total integer,seats_available integer,status text,delay_min integer)`, [JSON.stringify(w.flights || [])]);
  await client.query(`INSERT INTO airline_bookings(id,pnr,user_id,flight_id,passenger_name,seat,status,booked_at,cancelled_at,cancelled_by,extras,ip,device)
    SELECT id,pnr,user_id,flight_id,passenger_name,seat,status,booked_at,cancelled_at,cancelled_by,coalesce(extras,''),coalesce(ip,''),coalesce(device,'')
    FROM jsonb_to_recordset($1::jsonb) AS x(id bigint,pnr text,user_id bigint,flight_id bigint,passenger_name text,seat text,status text,booked_at text,cancelled_at text,cancelled_by text,extras text,ip text,device text)`, [JSON.stringify(w.bookings || [])]);
  await client.query(`INSERT INTO airline_payments(id,booking_id,amount,method,status,refund,coupon,paid_at)
    SELECT id,booking_id,amount,method,status,coalesce(refund,0),coupon,paid_at
    FROM jsonb_to_recordset($1::jsonb) AS x(id bigint,booking_id bigint,amount numeric,method text,status text,refund numeric,coupon text,paid_at text)`, [JSON.stringify(w.payments || [])]);
  await client.query(`INSERT INTO airline_audit_log(id,ts,user_id,event,detail,ip)
    SELECT id,ts,user_id,event,coalesce(detail,''),coalesce(ip,'')
    FROM jsonb_to_recordset($1::jsonb) AS x(id bigint,ts text,user_id bigint,event text,detail text,ip text)`, [JSON.stringify(w.audit || [])]);
  await client.query(`INSERT INTO airline_coupons(id,code,type,value,min_fare,active,uses)
    SELECT id,code,type,value,min_fare,active,coalesce(uses,0)
    FROM jsonb_to_recordset($1::jsonb) AS x(id bigint,code text,type text,value numeric,min_fare numeric,active boolean,uses integer)`, [JSON.stringify(w.coupons || [])]);
  await client.query(`INSERT INTO airline_passenger_notes(id,user_id,author,ts,note)
    SELECT id,user_id,author,ts,note
    FROM jsonb_to_recordset($1::jsonb) AS x(id bigint,user_id bigint,author text,ts text,note text)`, [JSON.stringify(w.notes || [])]);
}

function persist() {
  store.updated_at = now();
  const syncWorkspace = workspaceProjectionDirty; workspaceProjectionDirty = false;
  const tmp = STORE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(store, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, STORE);
  if (pgPool) {
    const snapshot = JSON.stringify(store);
    pgWriteQueue = pgWriteQueue.then(async () => {
      const client = await pgPool.connect();
      try {
        await client.query('BEGIN');
        await client.query(`INSERT INTO platform_state (state_key,payload,updated_at) VALUES ('primary',$1::jsonb,NOW()) ON CONFLICT (state_key) DO UPDATE SET payload=EXCLUDED.payload,updated_at=NOW()`, [snapshot]);
        if (store.workspace && syncWorkspace) { await client.query(`INSERT INTO airline_workspace (workspace_key,payload,updated_at) VALUES ('primary',$1::jsonb,NOW()) ON CONFLICT (workspace_key) DO UPDATE SET payload=EXCLUDED.payload,updated_at=NOW()`, [JSON.stringify(store.workspace)]); await syncAirlineProjection(client); }
        await syncRelationalProjection(client);
        await client.query('COMMIT');
      } catch (err) { await client.query('ROLLBACK'); throw err; }
      finally { client.release(); }
    }).then(() => { pgPersistenceError = null; }).catch(err => { pgPersistenceError = err; console.error('CRITICAL PostgreSQL persistence failure:', err.message); });
  }
}

if (!fs.existsSync(STORE)) persist();
function appendEvent(actor, event, detail = {}, sourceIp = '') {
  const entry = { id: id('evt'), timestamp: now(), actor, event, detail, source_ip: sourceIp, previous_hash: store.chain_head };
  entry.hash = sha256(JSON.stringify(entry));
  store.events.push(entry); store.chain_head = entry.hash; persist(); return entry;
}
async function send(res, status, data) {
  if (pgPool) {
    await pgWriteQueue;
    if (pgPersistenceError) { status = 503; data = { error: 'Persistent storage write failed; request was not durably committed' }; }
  }
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer', 'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline' https://fonts.googleapis.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; connect-src 'self'; img-src 'self' data:"
  }); res.end(body);
}
function fail(res, status, message) { send(res, status, { error: message }); }
function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = ''; req.on('data', chunk => { raw += chunk; if (raw.length > MAX_BODY) { reject(new Error('Request body too large')); req.destroy(); } });
    req.on('end', () => { if (!raw) return resolve({}); try { resolve(JSON.parse(raw)); } catch { reject(new Error('Invalid JSON body')); } });
    req.on('error', reject);
  });
}
function safeUser(u) { return { id: u.id, name: u.name, email: u.email, role: u.role, status: u.status }; }
function publicWorkspace(w) { const x = JSON.parse(JSON.stringify(w)); for (const u of (x.users || [])) delete u.password_hash; return x; }
async function auth(req) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (!token || token.length > 128) return null;
  let session = sessions.get(token);
  if (!session && pgPool) {
    const result = await pgPool.query('SELECT user_id, expires_at FROM app_sessions WHERE token_hash=$1 AND expires_at>NOW()', [sha256(token)]);
    if (result.rows.length) { session = { user_id: result.rows[0].user_id, expires: Date.parse(result.rows[0].expires_at) }; sessions.set(token, session); }
  }
  if (!session || session.expires < Date.now()) { if (token) sessions.delete(token); return null; }
  const user = store.users.find(u => u.id === session.user_id && u.status === 'ACTIVE');
  return user ? { user, token } : null;
}
async function issueSession(user) {
  const token = crypto.randomBytes(32).toString('base64url');
  const expires = Date.now() + SESSION_TTL_MS;
  sessions.set(token, { user_id: user.id, expires });
  if (pgPool) await pgPool.query('INSERT INTO app_sessions(token_hash,user_id,expires_at) VALUES($1,$2,$3)', [sha256(token), user.id, new Date(expires).toISOString()]);
  return token;
}
function requireRole(ctx, roles) { return !!ctx && roles.includes(ctx.user.role); }
function rateLimited(key) {
  const t = Date.now(), a = (attempts.get(key) || []).filter(x => t - x < 15 * 60 * 1000);
  if (a.length >= 8) { attempts.set(key, a); return true; }
  a.push(t); attempts.set(key, a); return false;
}
function detectAlerts() {
  const events = store.events;
  const cutoff = Date.now() - 15 * 60 * 1000;
  const recent = events.filter(e => Date.parse(e.timestamp) >= cutoff);
  const fails = new Map(), alerts = [];
  for (const e of recent) {
    if (e.event === 'AUTH_FAILURE') fails.set(e.detail.account || e.actor || 'unknown', (fails.get(e.detail.account || e.actor || 'unknown') || 0) + 1);
  }
  for (const [account, count] of fails) if (count >= 5) alerts.push({ id: `auth-${account}`, severity: count >= 8 ? 'HIGH' : 'MEDIUM', rule: 'AUTH_FAILURE_BURST', account, count, window: '15 minutes', description: `${count} failed authentication attempts observed in 15 minutes` });
  for (const e of recent) {
    if (e.event !== 'AUTH_SUCCESS') continue;
    const account = e.detail.account || e.actor || 'unknown';
    const precedingFailures = recent.filter(x => x.event === 'AUTH_FAILURE' && (x.detail.account || x.actor || 'unknown') === account && Date.parse(x.timestamp) < Date.parse(e.timestamp));
    if (precedingFailures.length >= 5) alerts.push({ id: `success-${e.id}`, severity: 'HIGH', rule: 'SUCCESS_AFTER_FAILURES', account, preceding_failures: precedingFailures.length, timestamp: e.timestamp, description: 'Successful authentication observed after repeated failures in the detection window' });
  }
  const cancels = recent.filter(e => e.event === 'BOOKING_CANCELLED');
  const byActor = new Map(); for (const e of cancels) byActor.set(e.actor, (byActor.get(e.actor) || 0) + 1);
  for (const [actor, count] of byActor) if (count >= 3) alerts.push({ id: `cancel-${actor}`, severity: 'MEDIUM', rule: 'CANCELLATION_BURST', actor, count, window: '15 minutes', description: `${count} booking cancellations observed in 15 minutes` });
  for (const e of recent.filter(x => x.event === 'WAZUH_ALERT')) alerts.push({ id: e.id, severity: e.detail.severity, rule: `WAZUH_${e.detail.rule_id}`, source: 'Wazuh', timestamp: e.timestamp, description: e.detail.description, agent: e.detail.agent_name || e.detail.agent_id || 'Wazuh agent' });
  return alerts;
}
function appendCustody(record) {
  const entry = { ...record, id: id('cust'), previous_hash: store.custody_head };
  entry.hash = sha256(JSON.stringify(entry)); store.custody.push(entry); store.custody_head = entry.hash; return entry;
}
function verifyCustodyChain() {
  let previous = 'GENESIS';
  for (let i = 0; i < store.custody.length; i++) { const e = store.custody[i], copy = { ...e }; delete copy.hash; if (e.previous_hash !== previous || sha256(JSON.stringify(copy)) !== e.hash) return { valid: false, failed_entry: e.id, index: i }; previous = e.hash; }
  return { valid: previous === store.custody_head, entries_verified: store.custody.length, head: previous };
}
function verifyChain() {
  let previous = 'GENESIS';
  for (let i = 0; i < store.events.length; i++) {
    const e = store.events[i], copy = { ...e }; delete copy.hash;
    if (e.previous_hash !== previous || sha256(JSON.stringify(copy)) !== e.hash) return { valid: false, failed_event: e.id, index: i };
    previous = e.hash;
  }
  return { valid: previous === store.chain_head, events_verified: store.events.length, head: previous };
}
async function route(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const p = url.pathname, method = req.method;
  const forwarded = TRUST_PROXY ? req.headers['x-forwarded-for'] : '';
  const ip = (forwarded || req.socket.remoteAddress || '').toString().split(',')[0].trim().slice(0, 64);
  if (method === 'GET' && p === '/api/health') return send(res, 200, { status: 'ok', service: 'Flight Ledger Security Platform API', version: '1.4.1', timestamp: now(), storage: pgPool ? 'PostgreSQL snapshot + normalized relational projections; local recovery copy' : 'file-backed JSON store (configure DATABASE_URL for PostgreSQL)', integrations: { wazuh_webhook: !!INTEGRATION_KEY }, event_chain: verifyChain(), custody_chain: verifyCustodyChain() });
  if (method === 'POST' && p === '/api/integrations/wazuh/alerts') {
    if (!INTEGRATION_KEY) return fail(res, 503, 'Wazuh integration is not configured');
    const supplied = String(req.headers['x-integration-key'] || '');
    const a = Buffer.from(supplied), b = Buffer.from(INTEGRATION_KEY);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return fail(res, 401, 'Invalid integration credentials');
    const payload = await readBody(req);
    const alert = payload.alert || payload;
    const rule = alert.rule || {}; const agent = alert.agent || {};
    const ruleId = String(rule.id || alert.rule_id || 'unknown').slice(0, 80);
    const level = Number(rule.level ?? alert.level ?? 0);
    const severity = level >= 12 ? 'CRITICAL' : level >= 8 ? 'HIGH' : level >= 5 ? 'MEDIUM' : 'LOW';
    const description = String(rule.description || alert.description || 'Wazuh alert received').slice(0, 1000);
    const e = appendEvent('wazuh-integration', 'WAZUH_ALERT', { rule_id: ruleId, rule_level: Number.isFinite(level) ? level : 0, severity, description, agent_id: String(agent.id || alert.agent_id || '').slice(0, 80), agent_name: String(agent.name || '').slice(0, 120), source: 'Wazuh' }, ip);
    return send(res, 202, { accepted: true, event_id: e.id, severity, timestamp: e.timestamp });
  }
  if (method === 'POST' && p === '/api/auth/register') {
    const b = await readBody(req), name = String(b.name || '').trim(), email = String(b.email || '').trim().toLowerCase(), password = String(b.password || '');
    if (name.length < 2 || name.length > 100 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 12 || password.length > 256) return fail(res, 400, 'Provide a valid name and email; password must be at least 12 characters');
    if (!store.workspace) return fail(res, 503, 'An administrator must initialize the airline workspace before passenger registration');
    if (store.users.some(u => u.email === email)) return fail(res, 409, 'An account with this email already exists');
    const u = makeUser(id('usr'), name, email, password, 'passenger'); store.users.push(u);
    persist(); if (pgPool) await pgWriteQueue;
    const token = await issueSession(u);
    appendEvent(u.id, 'ACCOUNT_REGISTERED', { account: email }, ip); persist();
    return send(res, 201, { token, expires_in: SESSION_TTL_MS / 1000, user: safeUser(u) });
  }
  if (method === 'POST' && p === '/api/auth/login') {
    const b = await readBody(req), email = String(b.email || '').trim().toLowerCase(), password = String(b.password || '');
    if (!email || !password || email.length > 254 || password.length > 256) return fail(res, 400, 'Email and password are required');
    if (rateLimited(`${ip}:${email}`)) return fail(res, 429, 'Too many authentication attempts. Try again later.');
    const u = store.users.find(x => x.email === email);
    const candidate = u ? scrypt(password, u.password_salt) : scrypt(password, 'fixed-invalid-user-salt');
    const valid = !!u && crypto.timingSafeEqual(Buffer.from(candidate, 'hex'), Buffer.from(u.password_hash, 'hex')) && u.status === 'ACTIVE';
    if (!valid) { appendEvent(u?.id || 'unknown', 'AUTH_FAILURE', { account: email }, ip); return fail(res, 401, 'Invalid credentials'); }
    const token = await issueSession(u);
    appendEvent(u.id, 'AUTH_SUCCESS', { account: email, role: u.role }, ip);
    return send(res, 200, { token, expires_in: SESSION_TTL_MS / 1000, user: safeUser(u) });
  }
  const ctx = await auth(req);
  if (method === 'POST' && p === '/api/auth/logout') { if (ctx) { sessions.delete(ctx.token); if (pgPool) await pgPool.query('DELETE FROM app_sessions WHERE token_hash=$1',[sha256(ctx.token)]); appendEvent(ctx.user.id, 'AUTH_LOGOUT', {}, ip); } return send(res, 200, { status: 'signed_out' }); }
  if (method === 'PATCH' && p === '/api/profile') {
    if (!ctx) return fail(res, 401, 'Authentication required');
    const b = await readBody(req), name = String(b.name || '').trim();
    if (name.length < 2 || name.length > 100) return fail(res, 400, 'Name must contain 2 to 100 characters');
    ctx.user.name = name; persist(); appendEvent(ctx.user.id, 'PROFILE_UPDATED', { name }, ip);
    return send(res, 200, { user: safeUser(ctx.user) });
  }
  if (method === 'POST' && p === '/api/auth/password') {
    if (!ctx) return fail(res, 401, 'Authentication required');
    const b = await readBody(req), oldPassword = String(b.current_password || ''), newPassword = String(b.new_password || '');
    if (newPassword.length < 12 || newPassword.length > 256) return fail(res, 400, 'New password must be at least 12 characters');
    const candidate = scrypt(oldPassword, ctx.user.password_salt);
    if (!crypto.timingSafeEqual(Buffer.from(candidate, 'hex'), Buffer.from(ctx.user.password_hash, 'hex'))) return fail(res, 401, 'Current password is incorrect');
    const salt = crypto.randomBytes(16).toString('hex'); ctx.user.password_salt = salt; ctx.user.password_hash = scrypt(newPassword, salt); persist();
    if (pgPool) await pgPool.query('DELETE FROM app_sessions WHERE user_id=$1 AND token_hash<>$2', [ctx.user.id, sha256(ctx.token)]);
    for (const [token, session] of sessions) if (session.user_id === ctx.user.id && token !== ctx.token) sessions.delete(token);
    appendEvent(ctx.user.id, 'PASSWORD_CHANGED', {}, ip);
    return send(res, 200, { changed: true });
  }
  const userStatusMatch = p.match(/^\/api\/admin\/users\/(\d+)\/status$/);
  if (method === 'POST' && userStatusMatch) {
    if (!requireRole(ctx, ['admin']) || !store.workspace) return fail(res, 403, 'Administrator role required');
    const target = store.workspace.users.find(u => String(u.id) === userStatusMatch[1]);
    if (!target) return fail(res, 404, 'Workspace user not found');
    const b = await readBody(req), status = b.status;
    if (!['ACTIVE','SUSPENDED'].includes(status)) return fail(res, 400, 'Invalid account status');
    const account = store.users.find(u => u.email === target.email);
    if (!account) return fail(res, 404, 'Security account not found');
    if (account.id === ctx.user.id) return fail(res, 400, 'You cannot suspend your own administrator account');
    account.status = status; target.status = status; workspaceProjectionDirty = true;
    if (status === 'SUSPENDED') {
      for (const [token, session] of sessions) if (session.user_id === account.id) sessions.delete(token);
      if (pgPool) await pgPool.query('DELETE FROM app_sessions WHERE user_id=$1', [account.id]);
    }
    persist();
    appendEvent(ctx.user.id, status === 'SUSPENDED' ? 'ACCOUNT_SUSPENDED' : 'ACCOUNT_REACTIVATED', { account: target.email }, ip);
    return send(res, 200, { status });
  }
  if (method === 'GET' && p === '/api/me') return ctx ? send(res, 200, { user: safeUser(ctx.user) }) : fail(res, 401, 'Authentication required');
  if (!ctx) return fail(res, 401, 'Authentication required');
  // The operational workspace is persisted by the service, not only in browser IndexedDB.
  // Passenger reads are scoped to the authenticated passenger; privileged roles receive the full workspace.
  if (method === 'GET' && p === '/api/workspace') {
    if (!store.workspace) return send(res, 200, { workspace: null, initialized: false });
    if (requireRole(ctx, ['admin', 'analyst'])) return send(res, 200, { workspace: publicWorkspace(store.workspace), initialized: true });
    const w = publicWorkspace(store.workspace);
    const own = (w.users || []).find(u => String(u.email).toLowerCase() === ctx.user.email);
    const uid = own?.id;
    w.users = own ? [own] : [];
    if (!own) { w.bookings = []; w.payments = []; w.audit = []; w.notes = []; w.cases = []; w.evidence = []; w.custody = []; w.findings = []; return send(res, 200, { workspace: w, initialized: true, next_ids: { users: Math.max(0, ...(store.workspace.users || []).map(u => Number(u.id) || 0)), bookings: Math.max(0, ...(store.workspace.bookings || []).map(x => Number(x.id) || 0)), payments: Math.max(0, ...(store.workspace.payments || []).map(x => Number(x.id) || 0)) } }); }
    w.bookings = (w.bookings || []).filter(x => String(x.user_id) === String(uid));
    const bookingIds = new Set(w.bookings.map(x => String(x.id)));
    w.payments = (w.payments || []).filter(x => bookingIds.has(String(x.booking_id)));
    w.audit = (w.audit || []).filter(x => String(x.user_id) === String(uid));
    w.notes = (w.notes || []).filter(x => String(x.user_id) === String(uid));
    w.cases = []; w.evidence = []; w.custody = []; w.findings = [];
    return send(res, 200, { workspace: w, initialized: true, next_ids: { users: Math.max(0, ...(store.workspace.users || []).map(u => Number(u.id) || 0)), bookings: Math.max(0, ...(store.workspace.bookings || []).map(x => Number(x.id) || 0)), payments: Math.max(0, ...(store.workspace.payments || []).map(x => Number(x.id) || 0)) } });
  }
  if (method === 'PUT' && p === '/api/workspace') {
    const b = await readBody(req); let incoming = b.workspace;
    if (!incoming || typeof incoming !== 'object' || !Array.isArray(incoming.users) || !Array.isArray(incoming.flights) || !Array.isArray(incoming.bookings) || !Array.isArray(incoming.payments) || !Array.isArray(incoming.audit)) return fail(res, 400, 'Workspace payload is incomplete');
    if (JSON.stringify(incoming).length > 22 * 1024 * 1024) return fail(res, 413, 'Workspace payload exceeds the storage limit');
    incoming = JSON.parse(JSON.stringify(incoming)); incoming.users = incoming.users.map(({ password_hash, ...u }) => u);
    if (!store.workspace) {
      if (!requireRole(ctx, ['admin'])) return fail(res, 403, 'An administrator must initialize the operational workspace first');
      store.workspace = publicWorkspace(incoming);
    } else if (requireRole(ctx, ['admin'])) {
      store.workspace = publicWorkspace(incoming);
    } else if (requireRole(ctx, ['analyst'])) {
      const old = store.workspace;
      for (const k of ['users','flights','bookings','payments','coupons']) if (JSON.stringify(incoming[k] || []) !== JSON.stringify(old[k] || [])) return fail(res, 403, `Analyst role cannot modify ${k}`);
      for (const k of ['audit','notes','cases','evidence','custody','findings']) old[k] = incoming[k] || [];
      store.workspace = old;
    } else {
      const old = store.workspace, own = (old.users || []).find(u => String(u.email).toLowerCase() === ctx.user.email);
      const incomingFlightConfig = incoming.flights.map(({seats_available,...f}) => f), oldFlightConfig = old.flights.map(({seats_available,...f}) => f);
      const couponConfig = (incoming.coupons || []).map(({uses,...c}) => c), oldCouponConfig = (old.coupons || []).map(({uses,...c}) => c);
      if (JSON.stringify(incomingFlightConfig) !== JSON.stringify(oldFlightConfig) || JSON.stringify(couponConfig) !== JSON.stringify(oldCouponConfig)) return fail(res, 403, 'Passenger role cannot modify flight or coupon rules');
      const incomingOwn = incoming.users.find(u => String(u.email).toLowerCase() === ctx.user.email);
      if (!own && (!incomingOwn || incomingOwn.role !== 'passenger' || Number(incomingOwn.id) <= Math.max(0, ...(old.users || []).map(u => Number(u.id) || 0)))) return fail(res, 403, 'Passenger workspace identity is not provisioned');
      const uid = own ? own.id : incomingOwn.id, oldOwn = (old.bookings || []).filter(x => String(x.user_id) === String(uid));
      const ownUser = incoming.users.find(x => String(x.email).toLowerCase() === ctx.user.email);
      if (!ownUser || String(ownUser.id) !== String(uid) || incoming.users.length !== 1) return fail(res, 403, 'Passenger identity cannot be changed');
      const newOwn = incoming.bookings.filter(x => String(x.user_id) === String(uid));
      if (oldOwn.some(x => !newOwn.some(y => String(y.id) === String(x.id)))) return fail(res, 403, 'Existing bookings cannot be deleted');
      const oldById = new Map(oldOwn.map(x => [String(x.id), x]));
      const maxBookingId = Math.max(0, ...(old.bookings || []).map(x => Number(x.id) || 0));
      const pnrSet = new Set((old.bookings || []).filter(x => !oldOwn.some(y => String(y.id) === String(x.id))).map(x => x.pnr));
      for (const x of newOwn) {
        const prior = oldById.get(String(x.id)), flight = old.flights.find(f => String(f.id) === String(x.flight_id));
        if (!Number.isFinite(Number(x.id)) || !flight || !/^[A-Z0-9]{6}$/.test(String(x.pnr || '')) || !/^[1-5][A-F]$/.test(String(x.seat || '')) || !String(x.passenger_name || '').trim() || String(x.passenger_name).length > 100 || !['', '+10 kg baggage', 'Meal', '+10 kg baggage, Meal'].includes(x.extras || '')) return fail(res, 400, 'Booking fields are invalid');
        if (!prior && (Number(x.id) <= maxBookingId || x.status !== 'CONFIRMED' || pnrSet.has(x.pnr))) return fail(res, 400, 'New booking identity or state is invalid');
        if (prior) {
          for (const k of ['pnr','user_id','flight_id','passenger_name','seat','booked_at','extras','ip','device']) if (String(x[k] ?? '') !== String(prior[k] ?? '')) return fail(res, 403, `Passenger cannot modify booking field ${k}`);
          if (prior.status === 'CANCELLED' && x.status !== 'CANCELLED') return fail(res, 409, 'A cancelled booking cannot be reactivated');
          if (prior.status === 'CONFIRMED' && x.status === 'CANCELLED' && x.cancelled_by !== 'USER') return fail(res, 403, 'Passenger cancellation must be user initiated');
        }
        pnrSet.add(x.pnr);
      }
      const foreign = (old.bookings || []).filter(x => String(x.user_id) !== String(uid));
      const seats = new Set();
      const confirmedByFlight = {};
      for (const x of [...foreign, ...newOwn].filter(x => x.status === 'CONFIRMED')) { const k = `${x.flight_id}:${x.seat}`; if (seats.has(k)) return fail(res, 409, 'Seat is already booked'); seats.add(k); confirmedByFlight[x.flight_id] = (confirmedByFlight[x.flight_id] || 0) + 1; }
      for (const [flightId, count] of Object.entries(confirmedByFlight)) { const flight = old.flights.find(f => String(f.id) === String(flightId)); if (!flight || count > Number(flight.seats_total) || flight.status === 'CANCELLED') return fail(res, 409, 'Flight has no available capacity'); }
      const newPayments = incoming.payments.filter(x => newOwn.some(y => String(y.id) === String(x.booking_id)));
      if (newPayments.length !== newOwn.length || new Set(newPayments.map(x => String(x.booking_id))).size !== newOwn.length) return fail(res, 400, 'Each booking must have exactly one payment record');
      const oldOwnPayments = (old.payments || []).filter(x => oldOwn.some(y => String(y.id) === String(x.booking_id)));
      const maxPaymentId = Math.max(0, ...(old.payments || []).map(x => Number(x.id) || 0));
      const couponUses = {};
      for (const x of newPayments) {
        const booking = newOwn.find(y => String(y.id) === String(x.booking_id)), prior = oldOwnPayments.find(y => String(y.id) === String(x.id));
        const flight = old.flights.find(f => String(f.id) === String(booking.flight_id));
        if (!Number.isFinite(Number(x.amount)) || Number(x.amount) < 0 || Number(x.amount) > Number(flight.price) * 2 + 2000 || !['PAID','REFUNDED','FORFEITED'].includes(x.status) || !['UPI','Card','NetBanking'].includes(x.method)) return fail(res, 400, 'Payment record is invalid');
        if (!prior) {
          const base = Number(flight.price), seatFee = Number(booking.seat[0]) <= 2 ? 450 : (booking.seat[1] === 'A' || booking.seat[1] === 'F') ? 150 : 0;
          const bagFee = String(booking.extras || '').includes('+10 kg baggage') ? 900 : 0, mealFee = String(booking.extras || '').includes('Meal') ? 350 : 0;
          const spend = oldOwn.filter(y => y.status === 'CONFIRMED').reduce((sum,y) => sum + Number(oldOwnPayments.find(q => String(q.booking_id) === String(y.id))?.amount || 0), 0);
          const tierRate = spend >= 90000 ? 6 : spend >= 40000 ? 4 : spend >= 15000 ? 2 : 0;
          const tierDiscount = Math.round(base * tierRate / 100); let couponDiscount = 0;
          if (x.coupon) { const coupon = (old.coupons || []).find(c => c.code === x.coupon && c.active && base >= Number(c.min_fare)); if (!coupon) return fail(res, 400, 'Coupon is invalid for this fare'); couponUses[coupon.id] = (couponUses[coupon.id] || 0) + 1; couponDiscount = Math.min(base, coupon.type === 'PERCENT' ? Math.round(base * Number(coupon.value) / 100) : Number(coupon.value)); }
          const subtotal = base + seatFee + bagFee + mealFee - tierDiscount - couponDiscount, expected = subtotal + Math.round(subtotal * 0.12);
          if (Number(x.id) <= maxPaymentId || x.status !== 'PAID' || Number(x.amount) !== expected || Number(x.refund || 0) !== 0 || !booking || booking.status !== 'CONFIRMED') return fail(res, 400, 'New payment amount or state does not match the server-calculated fare');
        } else {
          const oldBooking = oldOwn.find(y => String(y.id) === String(x.booking_id));
          if (Number(x.amount) !== Number(prior.amount) || x.method !== prior.method || x.coupon !== prior.coupon || x.paid_at !== prior.paid_at) return fail(res, 403, 'Passenger cannot rewrite payment details');
          if (booking.status === 'CONFIRMED' && (x.status !== prior.status || Number(x.refund || 0) !== Number(prior.refund || 0))) return fail(res, 403, 'A confirmed booking payment cannot be altered');
          if (booking.status === 'CANCELLED' && (oldBooking?.status !== 'CANCELLED' && (x.status !== (Number(x.refund) > 0 ? 'REFUNDED' : 'FORFEITED') || Number(x.refund) < 0 || Number(x.refund) > Number(x.amount)))) return fail(res, 400, 'Cancellation refund is invalid');
        }
      }
      for (const c of old.coupons || []) { const submitted = (incoming.coupons || []).find(x => String(x.id) === String(c.id)); if (!submitted || Number(submitted.uses || 0) !== Number(c.uses || 0) + (couponUses[c.id] || 0)) return fail(res, 403, 'Coupon usage count is inconsistent with new bookings'); }
      const next = JSON.parse(JSON.stringify(old));
      next.coupons = incoming.coupons || old.coupons;
      if (own) next.users = next.users.map(x => String(x.id) === String(uid) ? { ...x, name: String(ownUser.name || x.name).slice(0,100) } : x);
      else { const safeOwnUser = { ...ownUser }; delete safeOwnUser.password_hash; next.users.push({ ...safeOwnUser, name: String(ownUser.name || '').slice(0,100), role: 'passenger', status: 'ACTIVE' }); }
      next.bookings = [...foreign, ...newOwn];
      const foreignPayments = (old.payments || []).filter(x => !oldOwn.some(y => String(y.id) === String(x.booking_id)));
      next.payments = [...foreignPayments, ...newPayments];
      const ownAudit = incoming.audit.filter(x => String(x.user_id) === String(uid));
      next.audit = [...(old.audit || []).filter(x => String(x.user_id) !== String(uid)), ...ownAudit];
      next.flights = old.flights;
      const counts = {}; next.bookings.filter(x => x.status === 'CONFIRMED').forEach(x => counts[x.flight_id] = (counts[x.flight_id] || 0) + 1);
      next.flights = next.flights.map(f => ({ ...f, seats_available: Math.max(0, Number(f.seats_total) - (counts[f.id] || 0)) }));
      store.workspace = next;
    }
    workspaceProjectionDirty = true; persist();
    if (pgPool) await pgWriteQueue;
    return send(res, 200, { saved: true, updated_at: store.updated_at });
  }

  if (method === 'POST' && p === '/api/events') {
    const b = await readBody(req), allowed = new Set(['BOOKING_CREATED', 'BOOKING_CANCELLED', 'PAYMENT_COMPLETED', 'PROFILE_UPDATED', 'ACCOUNT_SUSPENDED', 'ACCOUNT_REACTIVATED']);
    if (!allowed.has(b.event)) return fail(res, 400, 'Unsupported event type');
    const detail = typeof b.detail === 'string' ? b.detail.slice(0, 500) : {};
    const e = appendEvent(ctx.user.id, b.event, { detail }, ip); return send(res, 201, { event_id: e.id, timestamp: e.timestamp, hash: e.hash });
  }
  if (method === 'GET' && p === '/api/soc/alerts') {
    if (!requireRole(ctx, ['admin', 'analyst'])) return fail(res, 403, 'SOC analyst role required');
    return send(res, 200, { generated_at: now(), alerts: detectAlerts(), event_chain: verifyChain(), custody_chain: verifyCustodyChain() });
  }
  if (method === 'GET' && p === '/api/soc/events') {
    if (!requireRole(ctx, ['admin', 'analyst'])) return fail(res, 403, 'SOC analyst role required');
    const limit = Math.min(200, Math.max(1, Number(url.searchParams.get('limit') || 50)));
    return send(res, 200, { events: store.events.slice(-limit).reverse() });
  }
  if (method === 'GET' && p === '/api/cases') {
    if (!requireRole(ctx, ['admin', 'analyst'])) return fail(res, 403, 'Investigator role required');
    return send(res, 200, { cases: store.cases });
  }
  if (method === 'POST' && p === '/api/cases') {
    if (!requireRole(ctx, ['admin', 'analyst'])) return fail(res, 403, 'Investigator role required');
    const b = await readBody(req), title = String(b.title || '').trim(), description = String(b.description || '').slice(0, 4000);
    if (!title || title.length > 180) return fail(res, 400, 'A case title (max 180 characters) is required');
    const c = { id: id('case'), case_number: `FL-${new Date().getUTCFullYear()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`, title, description, status: 'OPEN', created_by: ctx.user.id, created_at: now() };
    store.cases.push(c); appendEvent(ctx.user.id, 'FORENSIC_CASE_CREATED', { case_id: c.id, case_number: c.case_number }, ip); persist(); return send(res, 201, { case: c });
  }
  const findingsListMatch = p.match(/^\/api\/cases\/([^/]+)\/findings$/);
  if (method === 'GET' && findingsListMatch) {
    if (!requireRole(ctx, ['admin', 'analyst'])) return fail(res, 403, 'Investigator role required');
    const c = store.cases.find(x => x.id === findingsListMatch[1]); if (!c) return fail(res, 404, 'Case not found');
    return send(res, 200, { findings: store.findings.filter(x => x.case_id === c.id) });
  }
  const caseDetailMatch = p.match(/^\/api\/cases\/([^/]+)$/);
  if (method === 'GET' && caseDetailMatch) {
    if (!requireRole(ctx, ['admin', 'analyst'])) return fail(res, 403, 'Investigator role required');
    const c = store.cases.find(x => x.id === caseDetailMatch[1]); if (!c) return fail(res, 404, 'Case not found');
    return send(res, 200, { case: c, findings: store.findings.filter(x => x.case_id === c.id), evidence: store.evidence.filter(x => x.case_id === c.id).map(({content_base64,...safe})=>safe) });
  }
  const findingMatch = p.match(/^\/api\/cases\/([^/]+)\/findings$/);
  if (method === 'POST' && findingMatch) {
    if (!requireRole(ctx, ['admin', 'analyst'])) return fail(res, 403, 'Investigator role required');
    const c = store.cases.find(x => x.id === findingMatch[1]); if (!c) return fail(res, 404, 'Case not found'); if (c.status !== 'OPEN') return fail(res, 409, 'Case is closed');
    const b = await readBody(req), findingText = String(b.text || '').trim(), confidence = String(b.confidence || 'Medium');
    if (!findingText || findingText.length > 4000 || !['Low', 'Medium', 'High'].includes(confidence)) return fail(res, 400, 'Finding text and valid confidence are required');
    const f = { id: id('finding'), case_id: c.id, text: findingText, confidence, created_by: ctx.user.id, created_at: now() };
    store.findings.push(f); appendCustody({ case_id: c.id, action: 'FINDING_RECORDED', actor: ctx.user.id, timestamp: now(), finding_id: f.id });
    appendEvent(ctx.user.id, 'FORENSIC_FINDING_RECORDED', { case_id: c.id, finding_id: f.id, confidence }, ip); persist(); return send(res, 201, { finding: f });
  }
  const closeMatch = p.match(/^\/api\/cases\/([^/]+)\/close$/);
  if (method === 'POST' && closeMatch) {
    if (!requireRole(ctx, ['admin', 'analyst'])) return fail(res, 403, 'Investigator role required');
    const c = store.cases.find(x => x.id === closeMatch[1]); if (!c) return fail(res, 404, 'Case not found');
    if (c.status !== 'OPEN') return fail(res, 409, 'Case is already closed');
    c.status = 'CLOSED'; c.closed_at = now(); c.closed_by = ctx.user.id;
    appendCustody({ case_id: c.id, action: 'CASE_CLOSED', actor: ctx.user.id, timestamp: c.closed_at });
    appendEvent(ctx.user.id, 'FORENSIC_CASE_CLOSED', { case_id: c.id }, ip); persist(); return send(res, 200, { case: c });
  }
  const evMatch = p.match(/^\/api\/cases\/([^/]+)\/evidence$/);
  if (method === 'POST' && evMatch) {
    if (!requireRole(ctx, ['admin', 'analyst'])) return fail(res, 403, 'Investigator role required');
    const c = store.cases.find(x => x.id === evMatch[1]); if (!c) return fail(res, 404, 'Case not found'); if (c.status !== 'OPEN') return fail(res, 409, 'Case is closed');
    const b = await readBody(req), name = String(b.name || '').trim(), content = String(b.content || '');
    if (!name || name.length > 180 || !content || Buffer.byteLength(content) > 512 * 1024) return fail(res, 400, 'Evidence name and content (up to 512 KB) are required');
    const bytes = Buffer.from(content, 'utf8'), e = { id: id('ev'), case_id: c.id, name, media_type: 'text/plain', size_bytes: bytes.length, sha256: sha256(bytes), content_base64: bytes.toString('base64'), acquired_by: ctx.user.id, acquired_at: now(), status: 'PRESERVED' };
    store.evidence.push(e); appendCustody({ evidence_id: e.id, case_id: c.id, action: 'ACQUIRED_AND_HASHED', actor: ctx.user.id, timestamp: now(), evidence_hash: e.sha256 });
    appendEvent(ctx.user.id, 'EVIDENCE_ACQUIRED', { case_id: c.id, evidence_id: e.id, sha256: e.sha256 }, ip); persist();
    const { content_base64, ...safe } = e; return send(res, 201, { evidence: safe });
  }
  const caseEvidenceMatch = p.match(/^\/api\/cases\/([^/]+)\/evidence$/);
  if (method === 'GET' && caseEvidenceMatch) {
    if (!requireRole(ctx, ['admin', 'analyst'])) return fail(res, 403, 'Investigator role required');
    const c = store.cases.find(x => x.id === caseEvidenceMatch[1]); if (!c) return fail(res, 404, 'Case not found');
    const evidence = store.evidence.filter(x => x.case_id === c.id).map(({ content_base64, ...safe }) => safe);
    return send(res, 200, { evidence });
  }
  const verifyMatch = p.match(/^\/api\/evidence\/([^/]+)\/verify$/);
  if (method === 'POST' && verifyMatch) {
    if (!requireRole(ctx, ['admin', 'analyst'])) return fail(res, 403, 'Investigator role required');
    const e = store.evidence.find(x => x.id === verifyMatch[1]); if (!e) return fail(res, 404, 'Evidence not found');
    const actual = sha256(Buffer.from(e.content_base64, 'base64')), valid = actual === e.sha256;
    appendCustody({ evidence_id: e.id, case_id: e.case_id, action: valid ? 'INTEGRITY_VERIFIED' : 'INTEGRITY_MISMATCH', actor: ctx.user.id, timestamp: now(), evidence_hash: actual });
    appendEvent(ctx.user.id, 'EVIDENCE_VERIFIED', { evidence_id: e.id, valid, sha256: actual }, ip); persist();
    return send(res, 200, { valid, expected_sha256: e.sha256, actual_sha256: actual });
  }
  if (method === 'GET' && p === '/api/forensics/custody') {
    if (!requireRole(ctx, ['admin', 'analyst'])) return fail(res, 403, 'Investigator role required');
    return send(res, 200, { custody: store.custody, chain: verifyCustodyChain() });
  }
  if (method === 'GET' && p === '/api/forensics/custody/verify') {
    if (!requireRole(ctx, ['admin', 'analyst'])) return fail(res, 403, 'Investigator role required');
    return send(res, 200, verifyCustodyChain());
  }
  return fail(res, 404, 'Route not found');
}
const MIME = { '.html':'text/html; charset=utf-8', '.css':'text/css; charset=utf-8', '.js':'text/javascript; charset=utf-8', '.json':'application/json; charset=utf-8', '.svg':'image/svg+xml' };
const server = http.createServer(async (req, res) => {
  try {
    if (req.url.startsWith('/api/')) return await route(req, res);
    if (req.method !== 'GET' && req.method !== 'HEAD') return fail(res, 405, 'Method not allowed');
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    let pathname = decodeURIComponent(url.pathname); if (pathname === '/') pathname = '/index.html';
    const file = path.resolve(ROOT, '.' + pathname);
    if (!file.startsWith(ROOT + path.sep) && file !== path.join(ROOT, 'index.html')) return fail(res, 403, 'Forbidden');
    fs.readFile(file, (err, data) => { if (err) return fail(res, 404, 'Not found'); res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'X-Content-Type-Options':'nosniff', 'X-Frame-Options':'DENY', 'Referrer-Policy':'no-referrer', 'Permissions-Policy':'camera=(), microphone=(), geolocation=()', 'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline' https://fonts.googleapis.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; connect-src 'self'; img-src 'self' data:", 'Cache-Control': path.extname(file) === '.html' ? 'no-cache' : 'public, max-age=3600' }); res.end(req.method === 'HEAD' ? undefined : data); });
  } catch (e) { console.error(e); fail(res, e.message === 'Request body too large' ? 413 : 400, e.message || 'Request failed'); }
});
async function bootstrap() {
  if (process.env.DATABASE_URL) {
    const { Pool } = require('pg');
    pgPool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSLMODE === 'require' ? { rejectUnauthorized: true } : undefined, max: 10, idleTimeoutMillis: 30000, connectionTimeoutMillis: 10000 });
    await pgPool.query(`CREATE TABLE IF NOT EXISTS platform_state (state_key text PRIMARY KEY, payload jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT NOW())`);
    await pgPool.query(`CREATE TABLE IF NOT EXISTS airline_workspace (workspace_key text PRIMARY KEY, payload jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT NOW())`);
    const schema = fs.readFileSync(path.join(ROOT, 'db/002-relational-platform.sql'), 'utf8');
    await pgPool.query(schema);
    await pgPool.query(fs.readFileSync(path.join(ROOT, 'db/003-airline-operations.sql'), 'utf8'));
    await pgPool.query('DELETE FROM app_sessions WHERE expires_at <= NOW()');
    const result = await pgPool.query(`SELECT payload FROM platform_state WHERE state_key = 'primary'`);
    if (result.rows.length) {
      const recovered = result.rows[0].payload;
      if (!recovered || recovered.schema_version !== 1 || !Array.isArray(recovered.users) || !Array.isArray(recovered.events)) throw new Error('PostgreSQL platform snapshot failed schema validation');
      store = recovered; workspaceProjectionDirty = !!store.workspace; persist(); await pgWriteQueue;
      console.log('Loaded platform state from PostgreSQL and refreshed normalized tables.');
    } else {
      await pgPool.query(`INSERT INTO platform_state (state_key, payload) VALUES ('primary', $1::jsonb)`, [JSON.stringify(store)]);
      const client = await pgPool.connect(); try { await client.query('BEGIN'); await syncRelationalProjection(client, !!store.workspace); if (store.workspace) { await client.query(`INSERT INTO airline_workspace (workspace_key,payload,updated_at) VALUES ('primary',$1::jsonb,NOW()) ON CONFLICT (workspace_key) DO UPDATE SET payload=EXCLUDED.payload,updated_at=NOW()`, [JSON.stringify(store.workspace)]); await syncAirlineProjection(client); } await client.query('COMMIT'); } catch(e) { await client.query('ROLLBACK'); throw e; } finally { client.release(); }
      console.log('Initialized PostgreSQL platform state and normalized tables.');
    }
  }
  server.listen(PORT, HOST, () => console.log(`Flight Ledger API listening at http://${HOST}:${PORT}`));
}
async function shutdown() {
  try { persist(); await pgWriteQueue; } catch (e) { console.error(e); }
  server.close(async () => { if (pgPool) await pgPool.end(); process.exit(0); });
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
bootstrap().catch(err => { console.error('Startup failed:', err.message); process.exit(1); });
