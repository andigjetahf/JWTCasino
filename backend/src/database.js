'use strict';

const fs = require('fs');
const path = require('path');
const initSqlJs = require('sql.js');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { config } = require('./config');

let db = null;

function persistDb() {
  if (!db) return;
  fs.mkdirSync(path.dirname(config.dbPath), { recursive: true });
  const data = db.export();
  fs.writeFileSync(config.dbPath, Buffer.from(data));
}

function queryAll(sql, params = []) {
  const stmt = db.prepare(sql);
  try {
    stmt.bind(params);
    const rows = [];
    while (stmt.step()) {
      rows.push(stmt.getAsObject());
    }
    return rows;
  } finally {
    stmt.free();
  }
}

function queryOne(sql, params = []) {
  const rows = queryAll(sql, params);
  return rows.length > 0 ? rows[0] : null;
}

function execute(sql, params = []) {
  db.run(sql, params);
  persistDb();
}

function encodePart(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

// Intentional alg:none replay artifact for SOC analysis; long exp keeps CAP-04 testing signature
// verification rather than expiration failure even across extended 120-minute lab TTLs.
function buildCapturedIncidentToken(incident) {
  const header = encodePart({ alg: 'none', typ: 'JWT' });
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = encodePart({
    id: incident.attackerUserId,
    username: incident.attackerUsername,
    role: 'admin',
    tier: 'vault',
    traceId: incident.traceId,
    iat: nowSec - 3600,
    exp: nowSec + 86400 * 7,
  });
  return `${header}.${payload}.`;
}

function seedIfEmpty() {
  const existing = queryOne('SELECT COUNT(*) AS cnt FROM users');
  if (existing && Number(existing.cnt) > 0) {
    return;
  }

  const nowIso = new Date().toISOString();
  const playerHash = bcrypt.hashSync(config.demoPlayerPassword, 10);
  const adminHash = bcrypt.hashSync(config.demoAdminPassword, 10);
  const guestHash = bcrypt.hashSync('GuestDemo!2026', 10);

  db.run(
    'INSERT INTO users (id, username, password_hash, role, balance, tier, support_ref, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    [1, 'administrator', adminHash, 'admin', 950000, 'vault', config.supportRef, nowIso]
  );
  db.run(
    'INSERT INTO users (id, username, password_hash, role, balance, tier, support_ref, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    [2, 'player', playerHash, 'user', 1250, 'bronze', config.supportRef, nowIso]
  );
  db.run(
    'INSERT INTO users (id, username, password_hash, role, balance, tier, support_ref, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    [3, config.incident.attackerUsername, guestHash, 'user', 420, 'bronze', config.supportRef, nowIso]
  );

  db.run(
    'INSERT INTO transactions (user_id, kind, amount, note, created_at) VALUES (?, ?, ?, ?, ?)',
    [2, 'DEPOSIT', 1000, 'Welcome bonus credit', nowIso]
  );
  db.run(
    'INSERT INTO transactions (user_id, kind, amount, note, created_at) VALUES (?, ?, ?, ?, ?)',
    [2, 'WIN', 250, 'Blackjack practice table', nowIso]
  );
  db.run(
    'INSERT INTO transactions (user_id, kind, amount, note, created_at) VALUES (?, ?, ?, ?, ?)',
    [3, 'DEPOSIT', 420, 'Initial guest chips', nowIso]
  );

  const normalIps = ['203.0.113.14', '203.0.113.27', '203.0.113.48', '203.0.113.63'];
  const normalPaths = ['/', '/login.html', '/dashboard.html', '/profile', '/api/status', '/api/casino/announcements'];
  const userAgents = [
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/128.0',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/131.0',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/605.1.15',
  ];

  const baseTimeMs = Date.now() - 10 * 60 * 60 * 1000;
  for (let i = 0; i < 142; i++) {
    const ts = new Date(baseTimeMs + i * 180_000).toISOString();
    const ip = normalIps[i % normalIps.length];
    const reqPath = normalPaths[i % normalPaths.length];
    const method = reqPath === '/login.html' ? 'GET' : 'GET';
    const status = 200;
    const ua = userAgents[i % userAgents.length];
    const snippet = reqPath === '/profile' ? 'Bearer eyJhbGciOiJIUzI1NiJ9...' : '-';
    db.run(
      'INSERT INTO soc_logs (ts, ip, method, path, status, user_agent, token_snippet) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [ts, ip, method, reqPath, status, ua, snippet]
    );
  }

  const incidentEvents = [
    { offset: 143, method: 'GET', path: '/robots.txt', status: 200, snippet: '-' },
    { offset: 144, method: 'GET', path: '/.well-known/auth-notes.json', status: 200, snippet: '-' },
    { offset: 145, method: 'POST', path: '/login', status: 200, snippet: `user_id=${config.incident.attackerUserId}` },
    { offset: 146, method: 'GET', path: '/api/casino/announcements', status: 200, snippet: 'Bearer <session_token>' },
    { offset: 147, method: 'GET', path: '/admin', status: 403, snippet: `uid=${config.incident.attackerUserId} role=user` },
    { offset: 148, method: 'GET', path: '/admin/flag', status: 403, snippet: 'missing x-vault-ticket' },
    { offset: 149, method: 'GET', path: '/admin/flag', status: 403, snippet: `uid=${config.incident.attackerUserId} invalid_ticket` },
    {
      offset: 150,
      method: 'GET',
      path: '/admin/flag',
      status: 200,
      snippet: `traceId=${config.incident.traceId} claimed_role=admin`,
    },
  ];

  for (const ev of incidentEvents) {
    const ts = new Date(baseTimeMs + ev.offset * 180_000).toISOString();
    db.run(
      'INSERT INTO soc_logs (ts, ip, method, path, status, user_agent, token_snippet) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [ts, config.incident.attackerIp, ev.method, ev.path, ev.status, 'curl/8.5.0', ev.snippet]
    );
  }

  const samplePlayerTokenA = jwt.sign(
    { id: 2, username: 'player', role: 'user', tier: 'bronze', supportRef: config.supportRef },
    config.jwtSecret,
    { algorithm: 'HS256', expiresIn: '2h' }
  );
  const samplePlayerTokenB = jwt.sign(
    { id: 3, username: config.incident.attackerUsername, role: 'user', tier: 'bronze', supportRef: config.supportRef },
    config.jwtSecret,
    { algorithm: 'HS256', expiresIn: '2h' }
  );
  const expiredToken = jwt.sign(
    { id: 2, username: 'player', role: 'user', tier: 'bronze' },
    config.jwtSecret,
    { algorithm: 'HS256', expiresIn: -600 }
  );
  const capturedIncidentToken = buildCapturedIncidentToken(config.incident);

  const captures = [
    ['CAP-01', normalIps[0], samplePlayerTokenA, 'Standard authenticated player request to /profile'],
    ['CAP-02', config.incident.attackerIp, samplePlayerTokenB, 'Initial guest login token before escalation'],
    ['CAP-03', normalIps[1], expiredToken, 'Expired player session token rejected during refresh'],
    ['CAP-04', config.incident.attackerIp, capturedIncidentToken, 'Captured Bearer token sent on GET /admin/flag (HTTP 200)'],
  ];
  for (const [label, ip, tokenVal, note] of captures) {
    db.run(
      'INSERT INTO captured_tokens (label, source_ip, token_value, note) VALUES (?, ?, ?, ?)',
      [label, ip, tokenVal, note]
    );
  }

  const auditRows = [
    [new Date(baseTimeMs + 145 * 180_000).toISOString(), 2, 'player', 'PROFILE_VIEW', 'user', 'user', 'ALLOW'],
    [new Date(baseTimeMs + 147 * 180_000).toISOString(), config.incident.attackerUserId, config.incident.attackerUsername, 'ADMIN_ACCESS_ATTEMPT', 'user', 'user', 'DENY'],
    [new Date(baseTimeMs + 150 * 180_000).toISOString(), config.incident.attackerUserId, config.incident.attackerUsername, 'VAULT_FLAG_READ', 'admin', 'user', 'ALLOW_UNVERIFIED'],
  ];
  for (const row of auditRows) {
    db.run(
      'INSERT INTO audit_events (ts, actor_user_id, actor_username, event_type, claimed_role, db_role, outcome) VALUES (?, ?, ?, ?, ?, ?, ?)',
      row
    );
  }

  persistDb();
}

async function initDatabase() {
  if (db) return db;
  const SQL = await initSqlJs();
  fs.mkdirSync(path.dirname(config.dbPath), { recursive: true });

  if (fs.existsSync(config.dbPath)) {
    const buffer = fs.readFileSync(config.dbPath);
    db = new SQL.Database(buffer);
  } else {
    db = new SQL.Database();
  }

  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      balance INTEGER NOT NULL DEFAULT 500,
      tier TEXT NOT NULL DEFAULT 'bronze',
      support_ref TEXT NOT NULL DEFAULT 'audit-log-v1',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      kind TEXT NOT NULL,
      amount INTEGER NOT NULL,
      note TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS soc_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ts TEXT NOT NULL,
      ip TEXT NOT NULL,
      method TEXT NOT NULL,
      path TEXT NOT NULL,
      status INTEGER NOT NULL,
      user_agent TEXT,
      token_snippet TEXT
    );

    CREATE TABLE IF NOT EXISTS captured_tokens (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      label TEXT NOT NULL,
      source_ip TEXT NOT NULL,
      token_value TEXT NOT NULL,
      note TEXT
    );

    CREATE TABLE IF NOT EXISTS audit_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ts TEXT NOT NULL,
      actor_user_id INTEGER,
      actor_username TEXT,
      event_type TEXT NOT NULL,
      claimed_role TEXT,
      db_role TEXT,
      outcome TEXT NOT NULL
    );
  `);

  seedIfEmpty();
  return db;
}

module.exports = {
  initDatabase,
  queryAll,
  queryOne,
  execute,
};
