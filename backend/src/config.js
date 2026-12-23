'use strict';

const crypto = require('crypto');
const path = require('path');

// Prefer explicit CASINO_MODE from Core-Backend so renamed Blue/SOC challenges still boot in SOC mode.
const slugLower = String(process.env.CTF_CHALLENGE_SLUG || '').toLowerCase();
const rawMode = (
  process.env.CASINO_MODE ||
  (slugLower.includes('blue') || slugLower.includes('soc') ? 'blue' : 'red')
)
  .trim()
  .toLowerCase();

const mode = rawMode === 'blue' ? 'blue' : 'red';

const randomCode = (bytes) => crypto.randomBytes(bytes).toString('hex').toUpperCase();

const incidentIpOctet = 10 + (crypto.randomBytes(1)[0] % 220);

const config = {
  mode,
  port: parseInt(process.env.PORT || '3000', 10),
  dbPath: process.env.DB_PATH || path.resolve(__dirname, '../../data/casino.db'),
  flag: process.env.CTF_FLAG || 'CTF{jwt_security_master}',
  jwtSecret: process.env.CASINO_JWT_SECRET || crypto.randomBytes(32).toString('hex'),
  vaultTicket: process.env.CASINO_VAULT_TICKET || `CV-${randomCode(3)}`,
  supportRef: 'audit-log-v1',
  demoPlayerPassword: process.env.DEMO_PLAYER_PASSWORD || 'PlayerDemo!2026',
  demoAdminPassword: process.env.DEMO_ADMIN_PASSWORD || crypto.randomBytes(12).toString('hex'),
  challengeUser: process.env.CTF_USER_NAME || '',
  incident: {
    attackerIp: process.env.INCIDENT_IP || `198.51.100.${incidentIpOctet}`,
    attackerUserId: 3,
    attackerUsername: 'vip_guest_09',
    traceId: process.env.INCIDENT_TRACE_ID || `TRC-${randomCode(4)}`,
    expectedFlawId: 'missing_signature_verification',
  },
};

module.exports = { config };
