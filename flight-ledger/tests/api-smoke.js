'use strict';
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const port = 5800 + Math.floor(Math.random() * 500);
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'flight-ledger-test-'));
const child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
  env: { ...process.env, HOST: '127.0.0.1', PORT: String(port), FL_DATA_DIR: dataDir,
    ADMIN_PASSWORD: 'SmokeTestAdmin!2026', ANALYST_PASSWORD: 'SmokeTestAnalyst!2026', PASSENGER_PASSWORD: 'SmokeTestPassenger!2026', WAZUH_INTEGRATION_KEY: 'SmokeTestWazuhIntegrationKey!2026-Long' },
  stdio: 'ignore'
});
const base = `http://127.0.0.1:${port}`;
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function request(route, options = {}) {
  const r = await fetch(base + route, options);
  const data = await r.json();
  return { status: r.status, data };
}
(async () => {
  try {
    let health;
    for (let i = 0; i < 40; i++) { try { health = await request('/api/health'); if (health.status === 200) break; } catch {} await sleep(100); }
    assert.equal(health.status, 200);
    assert.equal(health.data.event_chain.valid, true);

    const login = await request('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'admin@flightledger.com', password: 'SmokeTestAdmin!2026' }) });
    assert.equal(login.status, 200);
    const token = login.data.token;
    const headers = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };

    const workspace = {
      users: [
        { id: 1, name: 'Platform Administrator', email: 'admin@flightledger.com', role: 'admin', status: 'ACTIVE', created_at: '2026-01-01 09:00' },
        { id: 2, name: 'Divya Demo', email: 'demo@flightledger.com', role: 'passenger', status: 'ACTIVE', created_at: '2026-01-01 09:00' },
        { id: 3, name: 'SOC Analyst', email: 'analyst@flightledger.com', role: 'analyst', status: 'ACTIVE', created_at: '2026-01-01 09:00' }
      ],
      flights: [{ id: 1, flight_no: 'FL201', origin: 'MAA', destination: 'BLR', depart_at: '2027-01-01 10:00', arrive_at: '2027-01-01 11:00', price: 3200, seats_total: 30, seats_available: 30, status: 'SCHEDULED', delay_min: 0 }],
      bookings: [], payments: [], audit: [], coupons: [{ id: 1, code: 'FLY10', type: 'PERCENT', value: 10, min_fare: 2000, active: true, uses: 0 }], notes: [], cases: [], evidence: [], custody: [], findings: []
    };
    const initialized = await request('/api/workspace', { method: 'PUT', headers, body: JSON.stringify({ workspace }) });
    assert.equal(initialized.status, 200);

    const denied = await request('/api/soc/alerts');
    assert.equal(denied.status, 401);

    const analystLogin = await request('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'analyst@flightledger.com', password: 'SmokeTestAnalyst!2026' }) });
    assert.equal(analystLogin.status, 200);
    const analystHeaders = { Authorization: `Bearer ${analystLogin.data.token}`, 'Content-Type': 'application/json' };
    assert.equal((await request('/api/soc/alerts', { headers: analystHeaders })).status, 200);
    assert.equal((await request('/api/cases', { method: 'POST', headers: analystHeaders, body: JSON.stringify({ title: 'Analyst access check', description: 'RBAC test' }) })).status, 201);

    const passengerLogin = await request('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'demo@flightledger.com', password: 'SmokeTestPassenger!2026' }) });
    assert.equal(passengerLogin.status, 200);
    let passengerHeaders = { Authorization: `Bearer ${passengerLogin.data.token}`, 'Content-Type': 'application/json' };
    assert.equal((await request('/api/soc/alerts', { headers: passengerHeaders })).status, 403);
    const passengerWorkspace = await request('/api/workspace', { headers: passengerHeaders });
    assert.equal(passengerWorkspace.status, 200);
    assert.equal(passengerWorkspace.data.workspace.users.length, 1);
    assert.equal(passengerWorkspace.data.workspace.users[0].email, 'demo@flightledger.com');
    passengerWorkspace.data.workspace.bookings.push({ id: 1, pnr: 'ABC234', user_id: 2, flight_id: 1, passenger_name: 'Divya Demo', seat: '1A', status: 'CONFIRMED', booked_at: '2026-12-05 10:00', cancelled_at: null, cancelled_by: null, extras: '', ip: '127.0.0.1', device: 'Test' });
    passengerWorkspace.data.workspace.payments.push({ id: 1, booking_id: 1, amount: 4088, method: 'UPI', status: 'PAID', refund: 0, coupon: null, paid_at: '2026-12-05 10:00' });
    passengerWorkspace.data.workspace.flights[0].seats_available = 29;
    const passengerSave = await request('/api/workspace', { method: 'PUT', headers: passengerHeaders, body: JSON.stringify({ workspace: passengerWorkspace.data.workspace }) });
    assert.equal(passengerSave.status, 200);
    const adminWorkspace = await request('/api/workspace', { headers });
    assert.equal(adminWorkspace.data.workspace.bookings.length, 1);
    assert.ok(adminWorkspace.data.workspace.users.every(u => !Object.hasOwn(u, 'password_hash')));
    assert.equal((await request('/api/admin/users/2/status', { method: 'POST', headers, body: JSON.stringify({ status: 'SUSPENDED' }) })).status, 200);
    assert.equal((await request('/api/workspace', { headers: passengerHeaders })).status, 401);
    assert.equal((await request('/api/admin/users/2/status', { method: 'POST', headers, body: JSON.stringify({ status: 'ACTIVE' }) })).status, 200);
    assert.equal((await request('/api/workspace', { headers: passengerHeaders })).status, 401);
    const passengerReLogin = await request('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'demo@flightledger.com', password: 'SmokeTestPassenger!2026' }) });
    assert.equal(passengerReLogin.status, 200); passengerHeaders = { Authorization: `Bearer ${passengerReLogin.data.token}`, 'Content-Type': 'application/json' };
    assert.equal((await request('/api/profile', { method: 'PATCH', headers: passengerHeaders, body: JSON.stringify({ name: 'Divya Updated' }) })).status, 200);
    assert.equal((await request('/api/auth/password', { method: 'POST', headers: passengerHeaders, body: JSON.stringify({ current_password: 'SmokeTestPassenger!2026', new_password: 'ChangedPassengerPassword!2026' }) })).status, 200);
    const changedPasswordLogin = await request('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'demo@flightledger.com', password: 'ChangedPassengerPassword!2026' }) });
    assert.equal(changedPasswordLogin.status, 200);
    assert.equal(adminWorkspace.data.workspace.flights[0].seats_available, 29);
    const tamperWorkspace = JSON.parse(JSON.stringify(passengerWorkspace.data.workspace));
    tamperWorkspace.flights[0].price = 1;
    assert.equal((await request('/api/workspace', { method: 'PUT', headers: passengerHeaders, body: JSON.stringify({ workspace: tamperWorkspace }) })).status, 403);
    for (let i = 0; i < 5; i++) {
      const bad = await request('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'admin@flightledger.com', password: 'incorrect-password' }) });
      assert.equal(bad.status, 401);
    }
    const recovered = await request('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'admin@flightledger.com', password: 'SmokeTestAdmin!2026' }) });
    assert.equal(recovered.status, 200);
    const detected = await request('/api/soc/alerts', { headers: { Authorization: `Bearer ${recovered.data.token}` } });
    assert.ok(detected.data.alerts.some(x => x.rule === 'AUTH_FAILURE_BURST'));
    assert.ok(detected.data.alerts.some(x => x.rule === 'SUCCESS_AFTER_FAILURES'));

    const wazuhDenied = await request('/api/integrations/wazuh/alerts', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ rule: { id: '5710', level: 12, description: 'SSH brute force detected' } }) });
    assert.equal(wazuhDenied.status, 401);
    const wazuhAccepted = await request('/api/integrations/wazuh/alerts', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Integration-Key': 'SmokeTestWazuhIntegrationKey!2026-Long' }, body: JSON.stringify({ rule: { id: '5710', level: 12, description: 'SSH brute force detected' }, agent: { id: '007', name: 'edge-server' } }) });
    assert.equal(wazuhAccepted.status, 202);
    const wazuhAlerts = await request('/api/soc/alerts', { headers: { Authorization: `Bearer ${recovered.data.token}` } });
    assert.ok(wazuhAlerts.data.alerts.some(x => x.source === 'Wazuh' && x.severity === 'CRITICAL'));

    const opened = await request('/api/cases', { method: 'POST', headers, body: JSON.stringify({ title: 'API smoke case', description: 'Integration test' }) });
    assert.equal(opened.status, 201);
    const caseId = opened.data.case.id;
    const caseDetail = await request(`/api/cases/${caseId}`, { headers });
    assert.equal(caseDetail.status, 200);
    const acquired = await request(`/api/cases/${caseId}/evidence`, { method: 'POST', headers, body: JSON.stringify({ name: 'sample.json', content: '[{"event":"AUTH_FAILURE"}]' }) });
    assert.equal(acquired.status, 201);
    const evidenceId = acquired.data.evidence.id;
    const evidenceList = await request(`/api/cases/${caseId}/evidence`, { headers });
    assert.equal(evidenceList.status, 200);
    assert.equal(evidenceList.data.evidence.length, 1);
    const finding = await request(`/api/cases/${caseId}/findings`, { method: 'POST', headers, body: JSON.stringify({ text: 'Authentication event sequence requires review.', confidence: 'Medium' }) });
    assert.equal(finding.status, 201);
    const findingsList = await request(`/api/cases/${caseId}/findings`, { headers });
    assert.equal(findingsList.data.findings.length, 1);
    const verified = await request(`/api/evidence/${evidenceId}/verify`, { method: 'POST', headers });
    assert.equal(verified.status, 200);
    assert.equal(verified.data.valid, true);

    const custody = await request('/api/forensics/custody/verify', { headers });
    assert.equal(custody.status, 200);
    assert.equal(custody.data.valid, true);
    const closed = await request(`/api/cases/${caseId}/close`, { method: 'POST', headers });
    assert.equal(closed.status, 200);
    assert.equal(closed.data.case.status, 'CLOSED');
    const finalHealth = await request('/api/health');
    assert.equal(finalHealth.data.event_chain.valid, true);
    assert.equal(finalHealth.data.custody_chain.valid, true);

    const registered = await request('/api/auth/register', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'New Test User', email: 'new.user@example.test', password: 'NewUserPassword!2026' }) });
    assert.equal(registered.status, 201);
    const newHeaders = { Authorization: `Bearer ${registered.data.token}`, 'Content-Type': 'application/json' };
    assert.equal((await request('/api/me', { headers: newHeaders })).status, 200);
    const newWorkspace = await request('/api/workspace', { headers: newHeaders });
    assert.equal(newWorkspace.status, 200);
    const newUserId = newWorkspace.data.next_ids.users + 1; assert.equal(newWorkspace.data.workspace.bookings.length, 0);
    newWorkspace.data.workspace.users.push({ id: newUserId, name: 'New Test User', email: 'new.user@example.test', role: 'passenger', status: 'ACTIVE', created_at: '2026-12-05 12:00' });
    assert.equal((await request('/api/workspace', { method: 'PUT', headers: newHeaders, body: JSON.stringify({ workspace: newWorkspace.data.workspace }) })).status, 200);
    const conflict = await request('/api/workspace', { headers: newHeaders });
    conflict.data.workspace.bookings.push({ id: 2, pnr: 'CDE345', user_id: newUserId, flight_id: 1, passenger_name: 'New Test User', seat: '1A', status: 'CONFIRMED', booked_at: '2026-12-05 12:01', cancelled_at: null, cancelled_by: null, extras: '', ip: '127.0.0.1', device: 'Test' });
    conflict.data.workspace.payments.push({ id: 2, booking_id: 2, amount: 4088, method: 'UPI', status: 'PAID', refund: 0, coupon: null, paid_at: '2026-12-05 12:01' });
    const conflictResult = await request('/api/workspace', { method: 'PUT', headers: newHeaders, body: JSON.stringify({ workspace: conflict.data.workspace }) }); assert.equal(conflictResult.status, 409);
    const validBooking = await request('/api/workspace', { headers: newHeaders });
    validBooking.data.workspace.bookings.push({ id: 2, pnr: 'CDE345', user_id: newUserId, flight_id: 1, passenger_name: 'New Test User', seat: '3B', status: 'CONFIRMED', booked_at: '2026-12-05 12:01', cancelled_at: null, cancelled_by: null, extras: '', ip: '127.0.0.1', device: 'Test' });
    validBooking.data.workspace.payments.push({ id: 2, booking_id: 2, amount: 3226, method: 'UPI', status: 'PAID', refund: 0, coupon: 'FLY10', paid_at: '2026-12-05 12:01' });
    validBooking.data.workspace.coupons[0].uses += 1;
    const badFare = JSON.parse(JSON.stringify(validBooking.data.workspace)); badFare.payments[0].amount = 1;
    assert.equal((await request('/api/workspace', { method: 'PUT', headers: newHeaders, body: JSON.stringify({ workspace: badFare }) })).status, 400);
    assert.equal((await request('/api/workspace', { method: 'PUT', headers: newHeaders, body: JSON.stringify({ workspace: validBooking.data.workspace }) })).status, 200);
    const cancelWorkspace = await request('/api/workspace', { headers: passengerHeaders });
    cancelWorkspace.data.workspace.bookings[0].status = 'CANCELLED';
    cancelWorkspace.data.workspace.bookings[0].cancelled_at = new Date().toISOString();
    cancelWorkspace.data.workspace.bookings[0].cancelled_by = 'USER';
    cancelWorkspace.data.workspace.payments[0].status = 'REFUNDED';
    cancelWorkspace.data.workspace.payments[0].refund = 1000;
    assert.equal((await request('/api/workspace', { method: 'PUT', headers: passengerHeaders, body: JSON.stringify({ workspace: cancelWorkspace.data.workspace }) })).status, 200);
    assert.equal((await request('/api/workspace', { headers })).data.workspace.bookings.find(x => x.user_id === 2).status, 'CANCELLED');
    assert.equal((await request('/api/profile', { method: 'PATCH', headers: newHeaders, body: JSON.stringify({ name: 'Updated Test User' }) })).status, 200);
    assert.equal((await request('/api/auth/password', { method: 'POST', headers: newHeaders, body: JSON.stringify({ current_password: 'NewUserPassword!2026', new_password: 'UpdatedUserPassword!2026' }) })).status, 200);
    assert.equal((await request('/api/auth/logout', { method: 'POST', headers: newHeaders })).status, 200);
    assert.equal((await request('/api/me', { headers: newHeaders })).status, 401);
    console.log('Flight Ledger API smoke tests passed.');
  } catch (error) {
    console.error(error);
    process.exitCode = 1;
  } finally {
    child.kill('SIGTERM');
    await sleep(150);
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
})();
