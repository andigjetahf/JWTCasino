'use strict';

const { config } = require('../config');
const { queryOne } = require('../database');

function requireAdminRole(req, res, next) {
  if (!req.user) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }

  if (config.mode === 'blue') {
    const dbUser = queryOne('SELECT id, role FROM users WHERE id = ?', [Number(req.user.id)]);
    if (!dbUser || dbUser.role !== 'admin') {
      res.status(403).json({ error: 'Access denied: administrator privileges required.' });
      return;
    }
    next();
    return;
  }

  if (req.user.role !== 'admin') {
    res.status(403).json({ error: 'Access denied: administrator role required.' });
    return;
  }

  next();
}

function requireVaultTicket(req, res, next) {
  const provided = String(req.headers['x-vault-ticket'] || '').trim();
  if (!provided) {
    res.status(403).json({
      error: 'Missing X-Vault-Ticket header. Review internal casino audit notices.',
    });
    return;
  }

  if (provided !== config.vaultTicket) {
    res.status(403).json({
      error: 'Invalid X-Vault-Ticket value.',
    });
    return;
  }

  next();
}

module.exports = { requireAdminRole, requireVaultTicket };
