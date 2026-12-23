'use strict';

const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { config } = require('../config');
const { queryOne, execute } = require('../database');

const router = express.Router();

function issueSessionToken(user) {
  return jwt.sign(
    {
      id: user.id,
      username: user.username,
      role: user.role,
      tier: user.tier,
      supportRef: user.support_ref || config.supportRef,
    },
    config.jwtSecret,
    { algorithm: 'HS256', expiresIn: '2h' }
  );
}

router.post('/register', (req, res) => {
  const rawUsername = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (rawUsername.length < 3 || rawUsername.length > 32 || !/^[a-zA-Z0-9_.-]+$/.test(rawUsername)) {
    res.status(400).json({ error: 'Username must be 3-32 characters (letters, digits, _, ., -).' });
    return;
  }

  if (password.length < 6 || password.length > 128) {
    res.status(400).json({ error: 'Password must be between 6 and 128 characters.' });
    return;
  }

  const existing = queryOne('SELECT id FROM users WHERE username = ?', [rawUsername]);
  if (existing) {
    res.status(409).json({ error: 'That username is already registered.' });
    return;
  }

  const passwordHash = bcrypt.hashSync(password, 10);
  const nowIso = new Date().toISOString();

  // Server always assigns the standard user role regardless of request payload
  execute(
    'INSERT INTO users (username, password_hash, role, balance, tier, support_ref, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    [rawUsername, passwordHash, 'user', 500, 'bronze', config.supportRef, nowIso]
  );

  const created = queryOne(
    'SELECT id, username, role, balance, tier, support_ref, created_at FROM users WHERE username = ?',
    [rawUsername]
  );

  execute(
    'INSERT INTO transactions (user_id, kind, amount, note, created_at) VALUES (?, ?, ?, ?, ?)',
    [created.id, 'DEPOSIT', 500, 'Starter casino chips', nowIso]
  );

  const token = issueSessionToken(created);
  res.status(201).json({
    token,
    user: {
      id: created.id,
      username: created.username,
      role: created.role,
      balance: created.balance,
      tier: created.tier,
      supportRef: created.support_ref,
    },
  });
});

router.post('/login', (req, res) => {
  const rawUsername = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (!rawUsername || !password) {
    res.status(400).json({ error: 'Username and password are required.' });
    return;
  }

  const user = queryOne(
    'SELECT id, username, password_hash, role, balance, tier, support_ref FROM users WHERE username = ?',
    [rawUsername]
  );

  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    res.status(401).json({ error: 'Invalid username or password.' });
    return;
  }

  const token = issueSessionToken(user);
  res.json({
    token,
    user: {
      id: user.id,
      username: user.username,
      role: user.role,
      balance: user.balance,
      tier: user.tier,
      supportRef: user.support_ref,
    },
  });
});

module.exports = router;
