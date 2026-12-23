'use strict';

const express = require('express');
const { config } = require('../config');
const { queryOne, queryAll } = require('../database');
const { authenticateToken } = require('../middleware/authentication');

const router = express.Router();

router.get('/api/status', (_req, res) => {
  const body = {
    service: 'JWTCasino',
    mode: config.mode,
    status: 'online',
    authScheme: 'Authorization: Bearer <token>',
  };

  if (config.mode === 'red') {
    body.notesEndpoint = '/.well-known/auth-notes.json';
  } else {
    body.socPortal = '/soc.html';
  }

  res.json(body);
});

router.get('/profile', authenticateToken, (req, res) => {
  const userId = Number(req.user.id);
  const dbUser = Number.isInteger(userId)
    ? queryOne('SELECT id, username, role, balance, tier, support_ref, created_at FROM users WHERE id = ?', [userId])
    : null;

  const transactions = dbUser
    ? queryAll(
        'SELECT id, kind, amount, note, created_at FROM transactions WHERE user_id = ? ORDER BY id DESC LIMIT 20',
        [dbUser.id]
      )
    : [];

  res.json({
    user: {
      id: dbUser ? dbUser.id : req.user.id,
      username: dbUser ? dbUser.username : req.user.username,
      role: req.user.role || (dbUser ? dbUser.role : 'user'),
      dbRole: dbUser ? dbUser.role : null,
      balance: dbUser ? dbUser.balance : 0,
      tier: req.user.tier || (dbUser ? dbUser.tier : 'bronze'),
      supportRef: req.user.supportRef || (dbUser ? dbUser.support_ref : config.supportRef),
    },
    jwtStatus: config.mode === 'blue' ? 'HS256 verified' : 'Bearer session active',
    tokenHeader: req.tokenHeader || { alg: 'HS256', typ: 'JWT' },
    transactions,
  });
});

function handleAnnouncements(_req, res) {
  if (config.mode === 'blue') {
    res.json({
      items: [
        {
          id: 'OPS-100',
          title: 'Security Incident Under Review',
          summary: 'The casino SOC team is reviewing last night HTTP access logs and token captures.',
        },
      ],
    });
    return;
  }

  res.json({
    reference: config.supportRef,
    items: [
      {
        id: 'AUD-101',
        title: 'Maintenance Window Notice',
        summary: 'Table balances synchronize every 5 minutes with the ledger service.',
      },
      {
        id: 'AUD-102',
        title: 'Vault Audit Ticket Rotation',
        summary: 'Administrative vault checks require the X-Vault-Ticket request header alongside an admin role.',
        vaultTicket: config.vaultTicket,
      },
    ],
  });
}

router.get('/api/casino/announcements', authenticateToken, handleAnnouncements);
router.get('/api/v1/audit-notice', authenticateToken, handleAnnouncements);

module.exports = router;
