'use strict';

const express = require('express');
const { config } = require('../config');
const { authenticateToken } = require('../middleware/authentication');
const { requireAdminRole, requireVaultTicket } = require('../middleware/authorization');

const router = express.Router();

router.get('/admin', authenticateToken, requireAdminRole, (req, res) => {
  const hasTicket = Boolean(String(req.headers['x-vault-ticket'] || '').trim());
  const ticketMatches = String(req.headers['x-vault-ticket'] || '').trim() === config.vaultTicket;

  res.json({
    message: 'Welcome to the JWTCasino Administrator Console.',
    operator: req.user.username || 'admin',
    mode: config.mode,
    vaultStatus: ticketMatches ? 'unlocked' : 'locked',
    hint: hasTicket
      ? ticketMatches
        ? 'Ticket accepted. Request GET /admin/flag with the same headers.'
        : 'Provided X-Vault-Ticket did not match the current audit ticket.'
      : 'Include the X-Vault-Ticket header from internal audit notices to unlock GET /admin/flag.',
  });
});

router.get('/admin/flag', authenticateToken, requireAdminRole, requireVaultTicket, (_req, res) => {
  res.json({
    status: 'unlocked',
    message: 'Vault access granted.',
    flag: config.flag,
  });
});

module.exports = router;
