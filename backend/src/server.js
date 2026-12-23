'use strict';

const express = require('express');
const path = require('path');
const { config } = require('./config');
const { initDatabase } = require('./database');
const authRoutes = require('./routes/auth');
const profileRoutes = require('./routes/profile');
const adminRoutes = require('./routes/admin');
const socRoutes = require('./routes/soc');

const app = express();
const frontendDir = path.resolve(__dirname, '../../frontend');

app.disable('x-powered-by');
app.use(express.json({ limit: '64kb' }));

app.use((req, res, next) => {
  if (config.mode === 'red' && (req.path === '/' || req.path.endsWith('.html'))) {
    res.setHeader('X-Casino-Hint', 'Check /robots.txt for authentication policy notes');
  }
  next();
});

app.get('/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'jwt-casino',
    mode: config.mode,
    timestamp: new Date().toISOString(),
  });
});

app.get('/robots.txt', (_req, res) => {
  res.type('text/plain');
  if (config.mode === 'blue') {
    res.send('User-agent: *\nDisallow: /soc\n');
    return;
  }
  res.send(
    [
      'User-agent: *',
      'Disallow: /.well-known/auth-notes.json',
      'Disallow: /api/v1/audit-notice',
    ].join('\n') + '\n'
  );
});

app.get('/.well-known/auth-notes.json', (_req, res) => {
  if (config.mode !== 'red') {
    res.status(404).json({ error: 'Not found' });
    return;
  }

  res.json({
    service: 'JWTCasino Auth Notes',
    authHeader: 'Authorization: Bearer <token>',
    notes: [
      'Newly registered accounts start with tier: bronze and role: user.',
      'Administrator vault access checks both role: admin and the X-Vault-Ticket header.',
      'Current audit tickets are posted in internal casino announcements under supportRef: audit-log-v1.',
    ],
  });
});

app.use(authRoutes);
app.use(profileRoutes);
app.use(adminRoutes);
app.use(socRoutes);

app.get(['/soc', '/soc/'], (_req, res) => {
  if (config.mode !== 'blue') {
    res.status(404).json({ error: 'Resource not found.' });
    return;
  }
  res.sendFile(path.join(frontendDir, 'soc.html'));
});

app.get('/soc.html', (_req, res, next) => {
  if (config.mode !== 'blue') {
    res.status(404).json({ error: 'Resource not found.' });
    return;
  }
  next();
});

app.get('/', (_req, res) => {
  res.redirect(config.mode === 'blue' ? '/soc.html' : '/login.html');
});

app.use(express.static(frontendDir));

app.use((_req, res) => {
  res.status(404).json({ error: 'Resource not found.' });
});

app.use((err, _req, res, _next) => {
  console.error('[JWTCasino Error]', err.message);
  res.status(500).json({ error: 'Internal server error.' });
});

async function start() {
  await initDatabase();
  const server = app.listen(config.port, '0.0.0.0', () => {
    console.log(`[JWTCasino] Listening on port ${config.port} (mode=${config.mode})`);
  });

  const shutdown = () => {
    server.close(() => process.exit(0));
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

start().catch((err) => {
  console.error('[JWTCasino] Startup failed:', err);
  process.exit(1);
});
