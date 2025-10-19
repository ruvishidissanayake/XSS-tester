// server.js
const express = require('express');
const bodyParser = require('body-parser');
const helmet = require('helmet');

const app = express();
const PORT = process.env.PORT || 3000;

// Simple in-memory "database" for stored messages
const storedMessages = [];

// Use helmet for basic security headers (we disable global CSP here so safe/vulnerable pages can be demonstrated)
app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(express.static('public'));

// Simple XSS detection heuristics
function detectXSS(input) {
  if (!input || typeof input !== 'string') return [];
  const checks = [
    {name: 'script-tag', re: /<\s*script\b/i},
    {name: 'on-event', re: /\bon\w+\s*=/i},
    {name: 'javascript-protocol', re: /javascript:/i},
    {name: 'img-on', re: /<\s*img\b[^>]*on\w+\s*=/i},
    {name: 'svg-on', re: /<\s*svg\b[^>]*on\w+\s*=/i},
    {name: 'iframe', re: /<\s*iframe\b/i},
    {name: 'embed', re: /<\s*(embed|object)\b/i},
    {name: 'tag-with-attr-script', re: /<\s*\w+[^>]*\s(on\w+)\s*=/i}
  ];
  return checks.filter(c => c.re.test(input)).map(c => c.name);
}

function escapeHtml(str) {
  if (!str) return '';
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

// Public API: analyze input (returns detection result)
app.post('/api/analyze', (req, res) => {
  const { input } = req.body || {};
  const issues = detectXSS(input);
  res.json({ ok: true, issues });
});

// Vulnerable reflected endpoint (for local demo only).
// NOTE: This returns the raw user input inside HTML — DO NOT deploy this.
app.get('/reflect-vulnerable', (req, res) => {
  const input = req.query.input || '';
  res.send(`
    <!doctype html>
    <html>
      <head><meta charset="utf-8"><title>Reflected (VULNERABLE)</title></head>
      <body>
        <h2>Reflected (VULNERABLE) response</h2>
        <div id="output">You sent: ${input}</div>
        <p><a href="/">Back</a></p>
      </body>
    </html>
  `);
});

// Safe reflected endpoint — encodes output to prevent XSS
app.get('/reflect-safe', (req, res) => {
  const input = req.query.input || '';
  res.send(`
    <!doctype html>
    <html>
      <head><meta charset="utf-8"><title>Reflected (SAFE)</title></head>
      <body>
        <h2>Reflected (SAFE) response</h2>
        <div id="output">You sent: ${escapeHtml(input)}</div>
        <p><a href="/">Back</a></p>
      </body>
    </html>
  `);
});

// Store message (simulate stored XSS). We store raw input (to demonstrate unsafe rendering later).
app.post('/api/store', (req, res) => {
  const { message } = req.body || {};
  const id = storedMessages.length;
  storedMessages.push({ id, raw: message || '', createdAt: new Date().toISOString() });
  const issues = detectXSS(message);
  res.json({ ok: true, id, issues });
});

// Endpoint to get stored messages (raw and escaped versions)
app.get('/api/messages', (req, res) => {
  const out = storedMessages.map(m => ({
    id: m.id,
    raw: m.raw,
    escaped: escapeHtml(m.raw),
    createdAt: m.createdAt,
    issues: detectXSS(m.raw)
  }));
  res.json({ ok: true, messages: out });
});

app.listen(PORT, () => {
  console.log(`XSS tester running on http://localhost:${PORT}`);
});
