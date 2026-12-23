'use strict';

const jwt = require('jsonwebtoken');
const { config } = require('../config');

function extractBearerToken(req) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    return null;
  }
  const token = header.slice(7).trim();
  return token || null;
}

/**
 * Red mode: intentionally skips cryptographic signature verification to isolate
 * the JWT authentication weakness strictly inside this middleware.
 * Blue mode: enforces HS256 signature and expiration verification via jwt.verify().
 */
function authenticateToken(req, res, next) {
  const token = extractBearerToken(req);
  if (!token) {
    res.status(401).json({ error: 'Authentication required: missing Bearer token.' });
    return;
  }

  if (config.mode === 'blue') {
    try {
      const verified = jwt.verify(token, config.jwtSecret, { algorithms: ['HS256'] });
      req.user = verified;
      req.token = token;
      next();
    } catch (err) {
      res.status(401).json({ error: 'Invalid or expired JWT token.' });
    }
    return;
  }

  try {
    const decoded = jwt.decode(token, { complete: true });
    if (!decoded || !decoded.payload || typeof decoded.payload !== 'object') {
      res.status(401).json({ error: 'Malformed JWT token.' });
      return;
    }

    if (decoded.payload.exp && Date.now() >= decoded.payload.exp * 1000) {
      res.status(401).json({ error: 'JWT token has expired.' });
      return;
    }

    req.user = decoded.payload;
    req.tokenHeader = decoded.header || {};
    req.token = token;
    next();
  } catch {
    res.status(401).json({ error: 'Invalid JWT token format.' });
  }
}

module.exports = { authenticateToken, extractBearerToken };
