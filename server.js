const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');

const ROOT_DIR = __dirname;
const ASSETS_DIR = path.join(ROOT_DIR, 'assets');
const DATA_DIR = path.join(ROOT_DIR, 'data');
const INQUIRIES_FILE = path.join(DATA_DIR, 'inquiries.json');
const HTML_FILE = path.join(ROOT_DIR, 'moka-consulting.html');

const PORT = Number(process.env.PORT) || 3010;
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '';
const CONTACT_TO_EMAIL = process.env.CONTACT_TO_EMAIL || 'kharismadinahijram@gmail.com';
const RESEND_API_KEY = process.env.RESEND_API_KEY || '';
const RESEND_FROM_EMAIL = process.env.RESEND_FROM_EMAIL || 'onboarding@resend.dev';

const MAX_BODY_BYTES = 64 * 1024;
const RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000;
const RATE_LIMIT_MAX_REQUESTS = 10;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.webp': 'image/webp',
};

const rateHits = new Map();

function applySecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];

    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });

    req.on('error', reject);
  });
}

function isRateLimited(ip) {
  const now = Date.now();
  const recent = (rateHits.get(ip) || []).filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
  if (recent.length >= RATE_LIMIT_MAX_REQUESTS) {
    rateHits.set(ip, recent);
    return true;
  }
  recent.push(now);
  rateHits.set(ip, recent);
  return false;
}

function loadInquiries() {
  if (!fs.existsSync(INQUIRIES_FILE)) {
    return [];
  }
  const raw = fs.readFileSync(INQUIRIES_FILE, 'utf8');
  return raw.trim() ? JSON.parse(raw) : [];
}

function saveInquiry(entry) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const list = loadInquiries();
  list.unshift(entry);
  const tmpFile = `${INQUIRIES_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(list, null, 2), 'utf8');
  fs.renameSync(tmpFile, INQUIRIES_FILE);
}

function sanitizeText(value, maxLen) {
  return String(value ?? '')
    .trim()
    .slice(0, maxLen);
}

function validateInquiry(body) {
  const name = sanitizeText(body.name, 120);
  const company = sanitizeText(body.company, 120);
  const email = sanitizeText(body.email, 160);
  const phone = sanitizeText(body.phone, 40);
  const service = sanitizeText(body.service, 120);
  const message = sanitizeText(body.message, 2500);

  if (!name || !email || !message) {
    return { error: 'Nama, email, dan kebutuhan wajib diisi.' };
  }
  if (!EMAIL_PATTERN.test(email)) {
    return { error: 'Format email tidak valid.' };
  }

  return {
    inquiry: {
      id: `MSD-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
      createdAt: new Date().toISOString(),
      name,
      company: company || null,
      email,
      phone: phone || null,
      service: service || 'Umum',
      message,
    },
  };
}

async function notifyEmail(inquiry) {
  if (!RESEND_API_KEY) {
    return false;
  }
  const text = [
    `Inquiry Baru: ${inquiry.id}`,
    `Nama: ${inquiry.name}`,
    `Perusahaan: ${inquiry.company || '-'}`,
    `Email: ${inquiry.email}`,
    `Telepon: ${inquiry.phone || '-'}`,
    `Layanan: ${inquiry.service}`,
    '',
    'Kebutuhan:',
    inquiry.message,
  ].join('\n');

  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${RESEND_API_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from: RESEND_FROM_EMAIL,
      to: [CONTACT_TO_EMAIL],
      reply_to: inquiry.email,
      subject: `[Moka Solutions Digital] Konsultasi ${inquiry.id} - ${inquiry.name}`,
      text,
    }),
  });

  if (!response.ok) {
    const detail = await response.text();
    console.error('Resend notification failed:', response.status, detail);
    return false;
  }
  return true;
}

function isAuthorized(req) {
  if (!ADMIN_TOKEN) {
    return { ok: false, status: 503, error: 'ADMIN_TOKEN belum dikonfigurasi pada server.' };
  }
  const authHeader = req.headers.authorization || '';
  const provided = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
  const expectedBuf = Buffer.from(ADMIN_TOKEN);
  const providedBuf = Buffer.from(provided);
  if (expectedBuf.length !== providedBuf.length || !crypto.timingSafeEqual(expectedBuf, providedBuf)) {
    return { ok: false, status: 401, error: 'Token tidak valid.' };
  }
  return { ok: true };
}

function serveStaticFile(res, filePath) {
  if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
    sendJson(res, 404, { ok: false, error: 'Not found' });
    return;
  }
  const ext = path.extname(filePath).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  const data = fs.readFileSync(filePath);
  res.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': data.length,
    'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=86400',
  });
  res.end(data);
}

async function handleContact(req, res) {
  const clientIp = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown')
    .toString()
    .split(',')[0]
    .trim();

  if (isRateLimited(clientIp)) {
    sendJson(res, 429, { ok: false, error: 'Terlalu banyak permintaan. Coba lagi beberapa menit lagi.' });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req);
  } catch (err) {
    const status = err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400;
    const message = status === 413 ? 'Ukuran data terlalu besar.' : 'Format JSON tidak valid.';
    sendJson(res, status, { ok: false, error: message });
    return;
  }

  const { error, inquiry } = validateInquiry(body);
  if (error) {
    sendJson(res, 400, { ok: false, error });
    return;
  }

  saveInquiry(inquiry);
  process.stdout.write(`[inquiry] ${inquiry.id} from ${inquiry.name} <${inquiry.email}> (${inquiry.service})\n`);

  const emailSent = await notifyEmail(inquiry);
  const waText = encodeURIComponent(
    `Halo Moka Solutions Digital, saya ${inquiry.name} (Ref: ${inquiry.id}). ${inquiry.message}`,
  );

  sendJson(res, 201, {
    ok: true,
    id: inquiry.id,
    emailSent,
    whatsappUrl: `https://wa.me/6285776589788?text=${waText}`,
  });
}

function handleGetInquiries(req, res) {
  const auth = isAuthorized(req);
  if (!auth.ok) {
    sendJson(res, auth.status, { ok: false, error: auth.error });
    return;
  }
  const inquiries = loadInquiries();
  sendJson(res, 200, { ok: true, count: inquiries.length, data: inquiries });
}

function handleAssetRequest(res, pathname) {
  const rel = pathname.slice('/assets/'.length);
  const resolved = path.resolve(ASSETS_DIR, rel);
  if (!resolved.startsWith(ASSETS_DIR + path.sep)) {
    sendJson(res, 403, { ok: false, error: 'Forbidden' });
    return;
  }
  serveStaticFile(res, resolved);
}

const server = http.createServer(async (req, res) => {
  applySecurityHeaders(res);
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const { pathname } = url;

  try {
    if (req.method === 'GET' && pathname === '/api/health') {
      sendJson(res, 200, {
        ok: true,
        service: 'moka-solutions-digital',
        timestamp: new Date().toISOString(),
        emailNotificationsConfigured: Boolean(RESEND_API_KEY),
      });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/contact') {
      await handleContact(req, res);
      return;
    }

    if (req.method === 'GET' && pathname === '/api/inquiries') {
      handleGetInquiries(req, res);
      return;
    }

    if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html' || pathname === '/moka-consulting.html')) {
      serveStaticFile(res, HTML_FILE);
      return;
    }

    if (req.method === 'GET' && pathname === '/favicon.ico') {
      serveStaticFile(res, path.join(ASSETS_DIR, 'favicon.svg'));
      return;
    }

    if (req.method === 'GET' && pathname.startsWith('/assets/')) {
      handleAssetRequest(res, pathname);
      return;
    }

    sendJson(res, 404, { ok: false, error: 'Endpoint tidak ditemukan.' });
  } catch (err) {
    console.error('Unhandled request error:', err);
    sendJson(res, 500, { ok: false, error: 'Terjadi kesalahan pada server.' });
  }
});

server.listen(PORT, () => {
  process.stdout.write(`Moka Solutions Digital server running at http://localhost:${PORT}\n`);
});
