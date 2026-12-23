'use strict';

const crypto = require('crypto');
const express = require('express');
const jwt = require('jsonwebtoken');
const { config } = require('../config');
const { queryAll, queryOne } = require('../database');

const router = express.Router();

function ensureBlueMode(_req, res, next) {
  if (config.mode !== 'blue') {
    res.status(404).json({ error: 'SOC endpoints are only enabled in Blue Team mode.' });
    return;
  }
  next();
}

router.use('/soc', ensureBlueMode);

function decodeCapturedPayload(tokenValue) {
  try {
    const parts = String(tokenValue || '').split('.');
    if (parts.length < 2) return null;
    const jsonText = Buffer.from(parts[1], 'base64url').toString('utf8');
    return JSON.parse(jsonText);
  } catch {
    return null;
  }
}

function getExpectedIncidentFromDb() {
  const cap04 = queryOne('SELECT source_ip, token_value FROM captured_tokens WHERE label = ?', ['CAP-04']);
  const auditRow = queryOne(
    "SELECT actor_user_id, actor_username, outcome FROM audit_events WHERE outcome = 'ALLOW_UNVERIFIED' ORDER BY id DESC LIMIT 1"
  );
  const decodedCap04 = cap04 ? decodeCapturedPayload(cap04.token_value) : null;

  return {
    sourceIp: (cap04 && cap04.source_ip) || config.incident.attackerIp,
    traceId: (decodedCap04 && decodedCap04.traceId) || config.incident.traceId,
    flawId: config.incident.expectedFlawId,
    username: (auditRow && auditRow.actor_username) || config.incident.attackerUsername,
    capturedToken: cap04 ? cap04.token_value : null,
  };
}

// Simulates candidate JWT middleware rules against attack/edge-case tokens (alg:none, HS512 downgrade,
// untrusted secret, expired exp, and DB role mismatch) to score Blue Team remediation accuracy.
function evaluateCandidatePolicy(tokenValue, policy, expectedDbUserId) {
  if (!tokenValue) {
    return { status: 401, reason: 'Missing token' };
  }

  let claims = null;

  if (policy.verifySignature) {
    try {
      const verifyOpts = {
        ignoreExpiration: !policy.requireExp,
      };
      if (policy.allowedAlgorithm && policy.allowedAlgorithm !== 'ANY') {
        verifyOpts.algorithms = [policy.allowedAlgorithm];
      }
      claims = jwt.verify(tokenValue, config.jwtSecret, verifyOpts);
    } catch (err) {
      return { status: 401, reason: err.message || 'Verification failed' };
    }
  } else {
    const decoded = jwt.decode(tokenValue, { complete: true });
    if (!decoded || !decoded.payload || typeof decoded.payload !== 'object') {
      return { status: 401, reason: 'Malformed token' };
    }
    if (policy.requireExp && decoded.payload.exp && Date.now() >= decoded.payload.exp * 1000) {
      return { status: 401, reason: 'Token expired' };
    }
    claims = decoded.payload;
  }

  if (policy.checkDbRole && expectedDbUserId) {
    const userRow = queryOne('SELECT id, role FROM users WHERE id = ?', [Number(claims.id)]);
    if (!userRow || userRow.role !== claims.role) {
      return { status: 403, reason: 'Role mismatch against users table' };
    }
  }

  return { status: 200, reason: 'Authorized' };
}

router.get('/soc/logs', (req, res) => {
  const rows = queryAll(
    'SELECT id, ts, ip, method, path, status, user_agent, token_snippet FROM soc_logs ORDER BY id ASC'
  );

  if (String(req.query.download || '') === '1') {
    const csvLines = ['id,ts,ip,method,path,status,user_agent,token_snippet'];
    for (const r of rows) {
      const fields = [r.id, r.ts, r.ip, r.method, r.path, r.status, r.user_agent || '', r.token_snippet || ''].map(
        (val) => `"${String(val).replace(/"/g, '""')}"`
      );
      csvLines.push(fields.join(','));
    }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="jwtcasino-http-logs.csv"');
    res.send(csvLines.join('\n'));
    return;
  }

  res.json({ total: rows.length, logs: rows });
});

router.get('/soc/captures', (_req, res) => {
  const rows = queryAll('SELECT id, label, source_ip, token_value, note FROM captured_tokens ORDER BY id ASC');
  res.json({ captures: rows });
});

router.get('/soc/code-audit', (_req, res) => {
  res.json({
    files: [
      {
        path: 'backend/src/middleware/authentication.js',
        summary: 'JWT parsing middleware captured prior to remediation.',
        content: [
          "const decoded = jwt.decode(token, { complete: true });",
          'if (!decoded || !decoded.payload) {',
          '  return res.status(401).json({ error: "Invalid token" });',
          '}',
          '// Issue: signature and algorithm are not verified against config.jwtSecret',
          'req.user = decoded.payload;',
          'next();',
        ].join('\n'),
      },
      {
        path: 'backend/src/middleware/authorization.js',
        summary: 'Role verification middleware captured prior to remediation.',
        content: [
          'function requireAdminRole(req, res, next) {',
          "  // Issue: relies only on token claim without checking users.role in SQLite",
          "  if (!req.user || req.user.role !== 'admin') {",
          '    return res.status(403).json({ error: "Admin role required" });',
          '  }',
          '  next();',
          '}',
        ].join('\n'),
      },
    ],
    flawOptions: [
      {
        id: 'missing_signature_verification',
        label: 'jwt.decode() skips signature & algorithm verification (plus missing DB role check)',
      },
      {
        id: 'sql_injection_login',
        label: 'Unparameterized SQL concatenation inside /login query',
      },
      {
        id: 'cors_wildcard',
        label: 'Permissive CORS origin header on static stylesheet files',
      },
      {
        id: 'weak_css_csp',
        label: 'Inline CSS rules allowed on dashboard template',
      },
    ],
  });
});

router.get('/soc/db-audit', (_req, res) => {
  const users = queryAll(
    'SELECT id, username, role, balance, tier, support_ref, created_at FROM users ORDER BY id ASC'
  );
  const auditEvents = queryAll(
    'SELECT id, ts, actor_user_id, actor_username, event_type, claimed_role, db_role, outcome FROM audit_events ORDER BY id ASC'
  );
  res.json({ users, auditEvents });
});

router.post('/soc/verify-incident', (req, res) => {
  const evidence = req.body?.evidence || {};
  const patch = req.body?.patch || {};
  const expected = getExpectedIncidentFromDb();

  const submittedIp = String(evidence.sourceIp || evidence.attackerIp || '').trim();
  const submittedTraceId = String(evidence.traceId || '').trim().toUpperCase();
  const submittedFlawId = String(evidence.flawId || '').trim();
  const submittedUsername = String(evidence.accountUsername || evidence.attackerUsername || '')
    .trim()
    .toLowerCase();

  const evidenceChecks = {
    sourceIp: submittedIp === expected.sourceIp,
    traceId: submittedTraceId === String(expected.traceId).toUpperCase(),
    flawId: submittedFlawId === expected.flawId,
    accountUsername: submittedUsername === String(expected.username).toLowerCase(),
  };

  const policy = {
    verifySignature: Boolean(patch.verifySignature),
    allowedAlgorithm: String(patch.allowedAlgorithm || 'ANY').toUpperCase(),
    requireExp: Boolean(patch.requireExp),
    checkDbRole: Boolean(patch.checkDbRole),
  };

  const wrongKeyToken = jwt.sign(
    { id: 3, username: expected.username, role: 'admin' },
    crypto.randomBytes(16).toString('hex'),
    { algorithm: 'HS256', expiresIn: '1h' }
  );

  const expiredToken = jwt.sign(
    { id: 2, username: 'player', role: 'user' },
    config.jwtSecret,
    { algorithm: 'HS256', expiresIn: -300 }
  );

  const validPlayerToken = jwt.sign(
    { id: 2, username: 'player', role: 'user' },
    config.jwtSecret,
    { algorithm: 'HS256', expiresIn: '1h' }
  );

  const hs512Token = jwt.sign(
    { id: 2, username: 'player', role: 'user' },
    config.jwtSecret,
    { algorithm: 'HS512', expiresIn: '1h' }
  );

  const roleMismatchToken = jwt.sign(
    { id: 3, username: expected.username, role: 'admin' },
    config.jwtSecret,
    { algorithm: 'HS256', expiresIn: '1h' }
  );

  const cap04Check = expected.capturedToken
    ? evaluateCandidatePolicy(expected.capturedToken, policy, 3)
    : { status: policy.verifySignature ? 401 : 200, reason: 'Fallback policy check' };
  const wrongKeyCheck = evaluateCandidatePolicy(wrongKeyToken, policy, 3);
  const expiredCheck = evaluateCandidatePolicy(expiredToken, policy, 2);
  const validPlayerCheck = evaluateCandidatePolicy(validPlayerToken, policy, 2);
  const hs512Check = evaluateCandidatePolicy(hs512Token, policy, 2);
  const roleMismatchCheck = evaluateCandidatePolicy(roleMismatchToken, policy, 3);

  let fourthTest = {
    name: 'Allow legitimate HS256 player session & block non-HS256 / DB role mismatch',
    expectedStatus: 200,
    actualStatus: validPlayerCheck.status,
    passed: validPlayerCheck.status === 200 && hs512Check.status === 401 && roleMismatchCheck.status === 403,
  };

  if (hs512Check.status !== 401) {
    fourthTest = {
      name: 'Reject non-HS256 algorithm (enforce strict HS256 allowlist)',
      expectedStatus: 401,
      actualStatus: hs512Check.status,
      passed: false,
    };
  } else if (roleMismatchCheck.status !== 403) {
    fourthTest = {
      name: 'Reject token claim whose role mismatches SQLite users.role',
      expectedStatus: 403,
      actualStatus: roleMismatchCheck.status,
      passed: false,
    };
  }

  const replayTests = [
    {
      name: 'Reject captured unsigned token (CAP-04)',
      expectedStatus: 401,
      actualStatus: cap04Check.status,
      passed: cap04Check.status === 401,
    },
    {
      name: 'Reject token signed with untrusted secret',
      expectedStatus: 401,
      actualStatus: wrongKeyCheck.status,
      passed: wrongKeyCheck.status === 401,
    },
    {
      name: 'Reject expired session token',
      expectedStatus: 401,
      actualStatus: expiredCheck.status,
      passed: expiredCheck.status === 401,
    },
    fourthTest,
  ];

  const allEvidencePassed = Object.values(evidenceChecks).every(Boolean);
  const allReplaysPassed = replayTests.every((t) => t.passed);
  const passed = allEvidencePassed && allReplaysPassed;

  res.json({
    passed,
    evidenceChecks,
    replayTests,
    message: passed
      ? 'Incident verified and security patch passed all replay checks.'
      : 'Verification incomplete. Check highlighted evidence fields or remediation rules.',
    ...(passed ? { flag: config.flag } : {}),
  });
});

module.exports = router;
