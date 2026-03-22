'use strict';
/**
 * SecureForge Example — Node.js Express Application
 * Minimal Express API demonstrating distroless container best practices.
 */

const express = require('express');
const { createServer } = require('http');

const app = express();
const PORT = parseInt(process.env.PORT || '8080', 10);
const START_TIME = Date.now();

// ── Middleware ─────────────────────────────────────────────────────────────────

// JSON body parsing
app.use(express.json({ limit: '10mb' }));

// Remove identifying headers
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '0');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

// Structured JSON logging
app.use((req, res, next) => {
  const start = Date.now();
  res.on('finish', () => {
    console.log(JSON.stringify({
      time: new Date().toISOString(),
      method: req.method,
      path: req.path,
      status: res.statusCode,
      duration_ms: Date.now() - start,
      remote: req.ip,
    }));
  });
  next();
});

// ── Routes ─────────────────────────────────────────────────────────────────────

// Health probes
app.get('/healthz', (req, res) => {
  res.json({ status: 'ok', uptime_ms: Date.now() - START_TIME });
});

app.get('/readyz', (req, res) => {
  res.json({ status: 'ready' });
});

// Service info
app.get('/', (req, res) => {
  res.json({
    service: 'secureforge-nodejs-example',
    version: '1.0.0',
    runtime: `node ${process.version}`,
    environment: process.env.NODE_ENV,
  });
});

// Items API
const items = [
  { id: 1, name: 'Alpha', status: 'active', created_at: new Date().toISOString() },
  { id: 2, name: 'Beta',  status: 'active', created_at: new Date().toISOString() },
];

app.get('/api/v1/items', (req, res) => {
  res.json({ items, total: items.length });
});

app.get('/api/v1/items/:id', (req, res) => {
  const id = parseInt(req.params.id, 10);
  const item = items.find(i => i.id === id);
  if (!item) {
    return res.status(404).json({ error: 'Item not found' });
  }
  res.json(item);
});

app.post('/api/v1/echo', (req, res) => {
  if (!req.body || typeof req.body !== 'object') {
    return res.status(400).json({ error: 'Invalid JSON body' });
  }
  res.json({ echo: req.body, timestamp: new Date().toISOString() });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({ error: 'Not found', path: req.path });
});

// Error handler
app.use((err, req, res, next) => {
  console.error(JSON.stringify({ level: 'error', message: err.message, stack: err.stack }));
  res.status(500).json({ error: 'Internal server error' });
});

// ── Server startup ──────────────────────────────────────────────────────────────

const server = createServer(app);

server.listen(PORT, '0.0.0.0', () => {
  console.log(JSON.stringify({
    time: new Date().toISOString(),
    level: 'info',
    message: `SecureForge Node.js Example listening on port ${PORT}`,
  }));
});

// Graceful shutdown (handles SIGTERM from Kubernetes)
const shutdown = (signal) => {
  console.log(JSON.stringify({ level: 'info', message: `Received ${signal} — shutting down` }));
  server.close(() => {
    console.log(JSON.stringify({ level: 'info', message: 'Server closed' }));
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 30000);
};

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT',  () => shutdown('SIGINT'));

module.exports = app;
