import { suggestLocal, solveVtvAll, isDictLoaded } from './data_noitu.js';

const VN_OFFSET_MS  = 7 * 3_600_000;
const DAY_MS        = 86_400_000;
const WORKER_ORIGIN = 'https://wyndev-key-server.nhwi1003.workers.dev';

const _memRateMap = new Map(); // ip → { [slot]: { c: count, w: windowStart } }
const _MEM_LIMITS = {
  'create-key':    { max: 3,   ms: 300_000 }, // tối đa 3 lần/5 phút — bảo vệ KV write quota
  'pow-challenge': { max: 10,  ms: 60_000  }, // 10/phút (DC: 2/phút) — chặn pre-compute attack
  'bypass-url':    { max: 8,   ms: 60_000  }, // tối đa 8 lần/phút  — bảo vệ shortlink API
  'bypass-status': { max: 60,  ms: 60_000  }, // 60 lần/phút — polling là OK
  'bypass-confirm':{ max: 5,   ms: 60_000  }, // 5 lần/phút
  'validate-key':  { max: 20,  ms: 60_000  }, // 20 lần/phút (giảm từ 30 — chặt hơn)
  'global':        { max: 100, ms: 60_000  }, // tổng 100 req/phút (giảm từ 120 — chặt hơn)
};
function _memRateCheck(ip, endpoint) {
  const now = Date.now();
  if (_memRateMap.size > 4_000) {
    for (const [k, slots] of _memRateMap) {
      if (!Object.values(slots).some(s => now - s.w < 600_000)) _memRateMap.delete(k);
    }
  }
  const slots = _memRateMap.get(ip) ?? {};
  const g = slots['global'] ?? { c: 0, w: now };
  if (now - g.w > _MEM_LIMITS.global.ms) { g.c = 0; g.w = now; }
  g.c++;
  slots['global'] = g;
  if (g.c > _MEM_LIMITS.global.max) {
    _memRateMap.set(ip, slots);
    return { ok: false, retryAfter: Math.ceil((_MEM_LIMITS.global.ms - (now - g.w)) / 1000) };
  }
  if (endpoint && _MEM_LIMITS[endpoint]) {
    const lim = _MEM_LIMITS[endpoint];
    const e = slots[endpoint] ?? { c: 0, w: now };
    if (now - e.w > lim.ms) { e.c = 0; e.w = now; }
    e.c++;
    slots[endpoint] = e;
    _memRateMap.set(ip, slots);
    if (e.c > lim.max) {
      return { ok: false, retryAfter: Math.ceil((lim.ms - (now - e.w)) / 1000) };
    }
  } else {
    _memRateMap.set(ip, slots);
  }
  return { ok: true };
}
function _validateTs(ts, maxDriftMs = 90_000) {
  const n = Number(ts);
  return Number.isFinite(n) && n > 1_000_000_000_000 && Math.abs(Date.now() - n) <= maxDriftMs;
}
function _validateSid(sid) {
  return typeof sid === 'string' && /^[\w\-]{4,128}$/.test(sid);
}

const _DC_ASNS = new Set([
  14061,393406,19905,           // DigitalOcean
  14618,16509,38895,8987,       // Amazon AWS
  63949,63179,396982,           // Linode/Akamai
  20473,64515,                  // Vultr
  16276,35540,21500,            // OVH
  24940,213230,24961,           // Hetzner
  51167,                        // Contabo
  15169,36385,                  // Google Cloud
  8075,8069,6182,               // Microsoft Azure
  13335,209242,                 // Cloudflare
  54113,                        // Fastly
  60626,28753,                  // LeaseWeb
  45102,37963,45090,132203,     // Alibaba / Tencent Cloud
  135905,                       // Bizflycloud VN
  45544,                        // VNPT Cloud VN
  38731,55836,                  // Viettel IDC
  131281,                       // VNPT-I
  9821,                         // CMC Telecom IDC
  200651,50673,                 // Serverius
  20860,                        // Iomart
  47583,                        // Hostinger
  44273,                        // ColoCrossing
  36352,                        // AS36352 (ColoCrossing)
  30633,                        // Lumen/CenturyLink
  7922,                         // Comcast Business
]);

function _isDatacenter(cf) {
  if (!cf) return false;
  const asn = Number(cf.asn);
  return asn > 0 && _DC_ASNS.has(asn);
}

const _sec = {
  datacenterHits: 0, datacenterBlocked: 0,
  sigFail: 0, sigOk: 0,
  powFail: 0, powSolved: 0, powChallengeRl: 0,
  uaFlagged: 0, uaHardBlocked: 0,
  totalBlocked: 0, asnBlocked: 0,
  honeypotHits: 0, bannedIpHits: 0, ipBanned: 0,
  bodySizeBlocked: 0, tsInvalid: 0,
  nonceOk: 0, nonceMiss: 0, // migration tracking — see /api/admin/nonce-stats
};
const _secLog = [];
// Hardening Part 3: critical events được persist sang KV (audit log, TTL 14 ngày).
const _CRITICAL_EVENT_TYPES = new Set([
  'ip_banned', 'admin_login_rl', 'admin_login_fail',
  'asn_blocked', 'sig_fail', 'pow_fail',
  'nonce_replay',
]);
const _auditHooks = { kv: null, ctx: null };
function _setAuditHooks(kv, ctx) {
  _auditHooks.kv = kv;
  _auditHooks.ctx = ctx;
}
async function _persistSecEvent(evt) {
  const kv = _auditHooks.kv;
  if (!kv) return;
  try {
    const day = new Date(evt.ts).toISOString().slice(0, 10);
    const key = `seclog:${day}:${evt.ts}:${Math.random().toString(36).slice(2, 8)}`;
    await kv.put(key, JSON.stringify(evt), { expirationTtl: 14 * 24 * 3600 });
  } catch { /* swallow KV errors */ }
}
function _logSecEvent(type, detail) {
  _sec.totalBlocked++;
  const evt = { type, detail, ts: Date.now() };
  _secLog.unshift(evt);
  if (_secLog.length > 200) _secLog.length = 200;
  if (_CRITICAL_EVENT_TYPES.has(type) && _auditHooks.ctx) {
    _auditHooks.ctx.waitUntil(_persistSecEvent(evt));
  }
}

const _banMap     = new Map(); // ip → banExpiry (ms timestamp)
const _repeatFail = new Map(); // ip → { pow, sig, lastFail }
const _BAN_MS       = 3_600_000; // ban 1 giờ
const _POW_FAIL_BAN = 5;         // 5 PoW fail liên tiếp trong 10 phút → ban
const _SIG_FAIL_BAN = 8;         // 8 sig fail → ban

function _isBanned(ip) {
  const exp = _banMap.get(ip);
  if (!exp) return false;
  if (exp < Date.now()) { _banMap.delete(ip); return false; }
  return true;
}
function _banIp(ip, reason) {
  if (_banMap.size > 5_000) {
    const now = Date.now();
    for (const [k, v] of _banMap) if (v < now) _banMap.delete(k);
  }
  _banMap.set(ip, Date.now() + _BAN_MS);
  _sec.ipBanned++;
  _logSecEvent('ip_banned', { ip, reason, banMins: 60 });
}
function _trackFail(ip, type) {
  const now = Date.now();
  const r = _repeatFail.get(ip) ?? { pow: 0, sig: 0, lastFail: now };
  if (now - r.lastFail > 600_000) { r.pow = 0; r.sig = 0; } // reset sau 10 phút không fail
  r[type] = (r[type] || 0) + 1;
  r.lastFail = now;
  _repeatFail.set(ip, r);
  if (type === 'pow' && r.pow >= _POW_FAIL_BAN) { _banIp(ip, 'repeat_pow_fail'); return true; }
  if (type === 'sig' && r.sig >= _SIG_FAIL_BAN) { _banIp(ip, 'repeat_sig_fail'); return true; }
  return false;
}

function _isHardBlockUa(req) {
  const ua = req.headers.get('User-Agent') || '';
  if (!ua || ua.trim().length < 10) return true;                          // UA trống/quá ngắn
  if (/^python-requests\//i.test(ua)) return true;                       // requests lib
  if (/^curl\/[\d.]+\s*$/i.test(ua)) return true;                        // bare curl
  if (/^(wget|libwww-perl|Java\/|Jakarta Commons|okhttp|Go\/go|Go-http-client)\//i.test(ua)) return true;
  if (/^(axios|node-fetch|got|undici|superagent)[\/@]/i.test(ua)) return true;
  if (/^(PostmanRuntime|insomnia|Thunder Client)\//i.test(ua)) return true; // API testing tools
  return false;
}

function _bodyTooBig(req, maxBytes = 32_768) { // 32 KB max
  const cl = parseInt(req.headers.get('Content-Length') || '0', 10);
  return cl > maxBytes;
}

const _HONEYPOT = new Set([
  '/api/v1/keys','/api/v1/create','/api/v1/validate','/api/v1/license',
  '/api/keys','/api/generate','/api/key/create','/api/key/generate',
  '/api/license','/api/license/create','/api/token','/api/tokens',
  '/v1/create-key','/v2/create-key','/api/create','/api/admin/generate',
  '/api/v2/keys','/api/v2/create','/api/auth','/api/auth/token',
]);

const _uaRateMap = new Map(); // ua_fp → { c, w }
const _UA_LIMITS = { max: 20, ms: 60_000 }; // 20 req/phút per UA fingerprint

function _getUaFingerprint(req) {
  const ua = req.headers.get('User-Agent') || '';
  if (!ua || ua.length < 5) return 'no-ua';
  if (/python-requests|python\//i.test(ua)) return 'py:' + ua.slice(0, 50);
  if (/go-http|libwww|curl\/|wget\//i.test(ua)) return 'tool:' + ua.slice(0, 50);
  if (/axios|node-fetch|got\/|undici|superagent/i.test(ua)) return 'jsbot:' + ua.slice(0, 50);
  return null; // Browser UA → không cần track riêng
}

function _uaRateCheck(uaFp, endpoint) {
  if (!uaFp || uaFp === 'ok') return { ok: true };
  const now = Date.now();
  if (_uaRateMap.size > 2_000) {
    for (const [k, v] of _uaRateMap) if (now - v.w > 300_000) _uaRateMap.delete(k);
  }
  const key = uaFp + ':' + (endpoint || 'global');
  const s = _uaRateMap.get(key) ?? { c: 0, w: now };
  if (now - s.w > _UA_LIMITS.ms) { s.c = 0; s.w = now; }
  s.c++;
  _uaRateMap.set(key, s);
  if (s.c > _UA_LIMITS.max) {
    _sec.uaFlagged++;
    _logSecEvent('ua_blocked', { ua: uaFp.slice(0, 60), endpoint });
    return { ok: false, retryAfter: Math.ceil((_UA_LIMITS.ms - (now - s.w)) / 1000) };
  }
  return { ok: true };
}

function _advancedRateCheck(ip, endpoint, cf, uaFp) {
  const isDC = _isDatacenter(cf);
  if (isDC) _sec.datacenterHits++;

  const memKey = isDC ? 'dc:' + ip : ip;
  const multiplier = isDC ? 5 : 1; // Datacenter bị limit 5x chặt hơn

  const now = Date.now();
  const slots = _memRateMap.get(memKey) ?? {};

  const g = slots['global'] ?? { c: 0, w: now };
  if (now - g.w > _MEM_LIMITS.global.ms) { g.c = 0; g.w = now; }
  g.c++;
  slots['global'] = g;
  const globalMax = Math.floor(_MEM_LIMITS.global.max / multiplier);
  if (g.c > globalMax) {
    _memRateMap.set(memKey, slots);
    if (isDC) { _sec.datacenterBlocked++; _sec.asnBlocked++; _logSecEvent('asn_blocked', { ip, asn: cf?.asn, endpoint }); }
    return { ok: false, retryAfter: Math.ceil((_MEM_LIMITS.global.ms - (now - g.w)) / 1000) };
  }

  if (endpoint && _MEM_LIMITS[endpoint]) {
    const lim = _MEM_LIMITS[endpoint];
    const e = slots[endpoint] ?? { c: 0, w: now };
    if (now - e.w > lim.ms) { e.c = 0; e.w = now; }
    e.c++;
    slots[endpoint] = e;
    _memRateMap.set(memKey, slots);
    const epMax = Math.floor(lim.max / multiplier);
    if (e.c > epMax) {
      if (isDC) { _sec.datacenterBlocked++; _logSecEvent('asn_blocked', { ip, asn: cf?.asn, endpoint }); }
      return { ok: false, retryAfter: Math.ceil((lim.ms - (now - e.w)) / 1000) };
    }
  } else {
    _memRateMap.set(memKey, slots);
  }

  if (uaFp && uaFp !== 'ok') {
    const uaCheck = _uaRateCheck(uaFp, endpoint);
    if (!uaCheck.ok) return uaCheck;
  }

  return { ok: true };
}

const _powStore = new Map();
const _POW_DIFF_NORMAL = 4;         // ~65k hash avg — người dùng thường
const _POW_DIFF_DC     = 6;         // ~16M hash avg — datacenter phải trả 256x CPU
const _POW_CHALLENGE_TTL = 300_000; // Challenge hết hạn sau 5 phút

function _genChallenge() {
  const b = crypto.getRandomValues(new Uint8Array(16)); // 128-bit entropy
  return Array.from(b).map(x => x.toString(16).padStart(2, '0')).join('');
}

function _validateNonce(nonce) {
  return Number.isInteger(nonce) && nonce >= 0 && nonce <= 10_000_000;
}

function _getPowEntry(ip, difficulty = _POW_DIFF_NORMAL) {
  const now = Date.now();
  if (_powStore.size > 10_000) {
    for (const [k, v] of _powStore) if (v.expires < now) _powStore.delete(k);
  }
  const ex = _powStore.get(ip);
  if (ex && ex.expires > now && !ex.used && ex.difficulty === difficulty) return ex;
  const entry = { challenge: _genChallenge(), expires: now + _POW_CHALLENGE_TTL, used: false, difficulty };
  _powStore.set(ip, entry);
  return entry;
}

async function _verifyPow(ip, challenge, nonce) {
  if (!challenge || !_validateNonce(nonce)) {
    _sec.powFail++;
    _trackFail(ip, 'pow');
    _logSecEvent('pow_fail', { ip, reason: 'invalid_nonce', val: String(nonce).slice(0, 20) });
    return false;
  }
  const entry = _powStore.get(ip);
  if (!entry || entry.challenge !== challenge || entry.expires < Date.now()) {
    _sec.powFail++;
    _trackFail(ip, 'pow');
    _logSecEvent('pow_fail', { ip, reason: 'expired_or_mismatch' });
    return false;
  }
  if (entry.used) {
    _sec.powFail++;
    _logSecEvent('pow_fail', { ip, reason: 'replay' });
    return false;
  }
  const difficulty = entry.difficulty || _POW_DIFF_NORMAL;
  const buf = new TextEncoder().encode(challenge + ':' + String(nonce));
  const hash = await crypto.subtle.digest('SHA-256', buf);
  const hex  = Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('');
  const ok   = hex.startsWith('0'.repeat(difficulty));
  if (ok) {
    entry.used = true;
    _sec.powSolved++;
  } else {
    _sec.powFail++;
    _trackFail(ip, 'pow');
    _logSecEvent('pow_fail', { ip, reason: 'wrong_hash', diff: difficulty });
  }
  return ok;
}

async function _verifySig(sig, action, ts, deviceId, secret, ip = null, nonce = '') {
  // Fail-CLOSED: if secret missing or sig missing → reject (was fail-open).
  if (!sig || !secret) {
    _sec.sigFail++;
    if (ip) _trackFail(ip, 'sig');
    _logSecEvent('sig_missing', { action, ip, hasSig: !!sig, hasSecret: !!secret });
    return false;
  }
  try {
    const payload = action + ':' + String(ts) + ':' + String(deviceId || '') + (nonce ? (':' + String(nonce)) : '');
    const mac = await hmacSign(secret, payload);
    const expected = b32Encode(mac.slice(0, 10));
    const ok = safeEq((sig || '').toUpperCase(), expected);
    if (ok) {
      _sec.sigOk++;
    } else {
      _sec.sigFail++;
      if (ip) _trackFail(ip, 'sig');
      _logSecEvent('sig_fail', { action, ip });
    }
    return ok;
  } catch { return false; }
}


// --- Anti-replay nonce (KV-backed, fail-open if KV missing) ---
const _MEM_NONCE = new Map();
function _gcMemNonce(now) {
  if (_MEM_NONCE.size < 5000) return;
  for (const [k, exp] of _MEM_NONCE) if (exp < now) _MEM_NONCE.delete(k);
}
async function _checkAndUseNonce(kv, deviceId, nonce, ttlSec = 180) {
  if (!nonce || typeof nonce !== 'string') return { ok: false, code: 'NONCE_MISSING' };
  if (!/^[a-f0-9]{16,64}$/i.test(nonce)) return { ok: false, code: 'NONCE_INVALID' };
  const key = `nonce:${deviceId || 'anon'}:${nonce.toLowerCase()}`;
  const now = Date.now();
  _gcMemNonce(now);
  if (_MEM_NONCE.has(key)) {
    _logSecEvent('nonce_replay', { deviceId: String(deviceId || '').slice(0, 16), src: 'mem' });
    return { ok: false, code: 'NONCE_REPLAY' };
  }
  if (kv) {
    const existed = await kv.get(key).catch(() => null);
    if (existed) {
      _MEM_NONCE.set(key, now + ttlSec * 1000);
      _logSecEvent('nonce_replay', { deviceId: String(deviceId || '').slice(0, 16), src: 'kv' });
      return { ok: false, code: 'NONCE_REPLAY' };
    }
    await kv.put(key, '1', { expirationTtl: ttlSec }).catch(() => {});
  }
  _MEM_NONCE.set(key, now + ttlSec * 1000);
  return { ok: true };
}

// --- Migration deadline for nonce-less requests (epoch ms) ---
// Extended to 2026-06-01 — monitor /api/admin/nonce-stats to see % clients upgraded before enforcing
const _NONCE_REQUIRED_AFTER = Date.UTC(2026, 5, 1); // 2026-06-01 UTC
function _isNonceRequired() { return Date.now() >= _NONCE_REQUIRED_AFTER; }

// --- Admin cookie auth (HMAC) ---
const _ADMIN_COOKIE = 'wd_admin';
const _ADMIN_TTL_MS = 4 * 60 * 60 * 1000; // 4h
async function _signAdminCookie(adminToken, ip, ts) {
  const mac = await hmacSign(adminToken, `admin:${ip}:${ts}`);
  return ts + '.' + b32Encode(mac.slice(0, 16));
}
async function _verifyAdminCookie(cookieVal, adminToken, ip) {
  if (!cookieVal || typeof cookieVal !== 'string') return false;
  const dot = cookieVal.indexOf('.');
  if (dot < 0) return false;
  const ts = parseInt(cookieVal.slice(0, dot), 10);
  if (!ts || (Date.now() - ts) > _ADMIN_TTL_MS) return false;
  const expected = await _signAdminCookie(adminToken, ip, ts);
  return safeEq(cookieVal, expected);
}
function _readCookie(req, name) {
  const c = req.headers.get('Cookie') || '';
  for (const part of c.split(';')) {
    const [k, ...rest] = part.trim().split('=');
    if (k === name) return rest.join('=');
  }
  return '';
}
async function _isAdminAuth(req, adminToken, ip) {
  // Accept cookie OR legacy X-Admin-Token header
  const cookie = _readCookie(req, _ADMIN_COOKIE);
  if (cookie && await _verifyAdminCookie(cookie, adminToken, ip)) return true;
  const hdr = req.headers.get('X-Admin-Token') ?? '';
  if (hdr && safeEq(hdr, adminToken)) return true;
  return false;
}

// --- Rate-limit for /admin/login (5 attempts / 15 min per IP) ---
const _ADMIN_LOGIN_RL = new Map();
function _adminLoginCheck(ip) {
  const now = Date.now();
  const win = 15 * 60 * 1000;
  const arr = (_ADMIN_LOGIN_RL.get(ip) || []).filter(t => now - t < win);
  if (arr.length >= 5) {
    _ADMIN_LOGIN_RL.set(ip, arr);
    return { ok: false, retryAfter: Math.ceil((win - (now - arr[0])) / 1000) };
  }
  return { ok: true, push: () => { arr.push(now); _ADMIN_LOGIN_RL.set(ip, arr); } };
}

async function _getSessionSecret(kv, deviceId) {
  if (!kv || !deviceId) return null;
  return await kv.get(`session_secret:${deviceId}`).catch(() => null);
}

async function _issueSessionSecret(kv, deviceId, expiresAt) {
  if (!kv || !deviceId || !_validateSid(deviceId)) return null;
  const existing = await kv.get(`session_secret:${deviceId}`).catch(() => null);
  if (existing) return existing;
  const secretBytes = crypto.getRandomValues(new Uint8Array(32));
  const sessionSecret = Array.from(secretBytes).map(b => b.toString(16).padStart(2, '0')).join('');
  const ttl = expiresAt ? Math.max(300, Math.floor((expiresAt - Date.now()) / 1000)) : 86400;
  await kv.put(`session_secret:${deviceId}`, sessionSecret, { expirationTtl: ttl }).catch(() => {});
  return sessionSecret;
}

const B32ABC = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function b32Encode(bytes) {
  let buf = 0, bits = 0, out = '';
  for (const b of bytes) {
    buf = (buf << 8) | b; bits += 8;
    while (bits >= 5) { bits -= 5; out += B32ABC[(buf >> bits) & 31]; }
  }
  if (bits > 0) out += B32ABC[(buf << (5 - bits)) & 31];
  return out;
}

function b32Decode(str) {
  const lut = new Uint8Array(128).fill(255);
  for (let i = 0; i < 32; i++) lut[B32ABC.charCodeAt(i)] = i;
  const bytes = new Uint8Array(Math.floor(str.length * 5 / 8));
  let buf = 0, bits = 0, j = 0;
  for (const ch of str.toUpperCase()) {
    const v = lut[ch.charCodeAt(0)];
    if (v === 255) continue;
    buf = (buf << 5) | v; bits += 5;
    if (bits >= 8) { bits -= 8; if (j < bytes.length) bytes[j++] = (buf >> bits) & 0xff; }
  }
  return bytes;
}

async function hmacSign(secret, data) {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data)));
}

function safeEq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

function nextMidnightVN(timestampMs) {
  const vnMs = timestampMs + VN_OFFSET_MS;
  const nextVnDayMs = (Math.floor(vnMs / DAY_MS) + 1) * DAY_MS;
  return nextVnDayMs - VN_OFFSET_MS;
}

function calcExpiresAt(now, daysValid) {
  const days = parseInt(daysValid, 10) || 1;
  if (days <= 1) return nextMidnightVN(now);
  return nextMidnightVN(now) + (days - 1) * DAY_MS;
}

async function genSignedKey(tool, secret, daysValid = 1) {
  const prefix   = tool === 'noitu' ? 'WN' : 'WC';
  const now      = Date.now();
  const hoursNow = Math.floor(now / 3_600_000);
  const nonce    = crypto.getRandomValues(new Uint8Array(2));

  const p1 = new Uint8Array(5);
  p1[0] = (hoursNow >> 16) & 0xff;
  p1[1] = (hoursNow >> 8)  & 0xff;
  p1[2] =  hoursNow        & 0xff;
  p1.set(nonce, 3);
  const part1 = b32Encode(p1);

  const sig   = await hmacSign(secret, prefix + ':' + part1);
  const part2 = b32Encode(sig.slice(0, 5));

  const key       = `${prefix}-${part1}-${part2}`;
  const expiresAt = calcExpiresAt(now, daysValid);

  return { key, tool, expiresAt, daysValid: Math.max(1, Number(daysValid) || 1) };
}

async function verifySignedKey(rawKey, secret, kv = null) {
  const k = rawKey.trim().toUpperCase();
  const m = k.match(/^(WN|WC)-([A-Z2-7]{8})-([A-Z2-7]{8})$/);
  if (!m) return { valid: false, error: 'Định dạng key không hợp lệ' };

  const [, prefix, part1, part2] = m;
  const tool = prefix === 'WN' ? 'noitu' : 'caro';

  const sig      = await hmacSign(secret, prefix + ':' + part1);
  const expected = b32Encode(sig.slice(0, 5));
  if (!safeEq(part2, expected)) return { valid: false, error: 'Key không hợp lệ' };

  if (kv) {
    const revoked = await kv.get(`revoked:${k}`).catch(() => null);
    if (revoked) return { valid: false, error: 'Key đã bị thu hồi bởi Admin' };
  }

  let expiresAt;
  if (kv) {
    let customExpiry = await kv.get(`key_expiry:${k}`).catch(() => null);
    if (customExpiry === null) {
      await new Promise(r => setTimeout(r, 120));
      customExpiry = await kv.get(`key_expiry:${k}`).catch(() => null);
    }
    if (customExpiry) {
      expiresAt = parseInt(customExpiry, 10);
    }
  }

  if (!expiresAt) {
    const bytes      = b32Decode(part1);
    const hoursEpoch = (bytes[0] << 16) | (bytes[1] << 8) | bytes[2];
    const createMs   = hoursEpoch * 3_600_000;
    expiresAt        = nextMidnightVN(createMs);
  }

  if (expiresAt <= Date.now()) return { valid: false, error: 'Key đã hết hạn' };

  return { valid: true, tool, expiresAt };
}

function todayVN() {
  return new Date().toLocaleDateString('sv', { timeZone: 'Asia/Ho_Chi_Minh' });
}

async function genBypassToken(sessionId, shortlinkSecret) {
  const sig = await hmacSign(shortlinkSecret, 'sid:' + sessionId + ':' + todayVN());
  return b32Encode(sig.slice(0, 10));
}

async function verifyBypassToken(token, sessionId, shortlinkSecret) {
  const expected = await genBypassToken(sessionId, shortlinkSecret);
  return safeEq(token.toUpperCase(), expected);
}

const kvBypassKey  = (sid) => `bypass:${sid}:${todayVN()}`;
const kvPendingKey = (sid) => `bypass_pending:${sid}:${todayVN()}`;
const kvRateKey    = (tool, ip) => `rate:${tool}:${ip}`;
const kvKeyLog     = (dateStr, ts, tool) => `k:${dateStr}:${ts}:${tool}`;
const kvKeyDevices = (key) => `key_devices:${key}`;
const kvKeyMaxDev  = (key) => `key_maxdevices:${key}`;
const kvKeyDeviceEntry  = (key, deviceId) => `key_device:${key}:${deviceId}`;
const kvKeyDevicePrefix = (key) => `key_device:${key}:`;

async function kvListAll(kv, opts = {}) {
  const keys = [];
  let cursor = undefined;
  do {
    const page = await kv.list({ ...opts, ...(cursor ? { cursor } : {}) }).catch(() => ({ keys: [], list_complete: true }));
    keys.push(...page.keys);
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  return keys;
}

async function checkAndRegisterDevice(kv, normalizedKey, deviceId, keyExpiresAt) {
  if (!kv) return { allowed: true };

  const maxDevRaw = await kv.get(kvKeyMaxDev(normalizedKey)).catch(() => null);
  if (maxDevRaw === null) return { allowed: true }; // key cũ không có giới hạn → cho phép

  const maxDevices = parseInt(maxDevRaw, 10);
  if (maxDevices === 0) {
    if (deviceId) {
      const ulTtl = keyExpiresAt ? Math.max(300, Math.floor((keyExpiresAt - Date.now()) / 1000)) : 86400 * 30;
      kv.put(kvKeyDeviceEntry(normalizedKey, deviceId), '1', { expirationTtl: ulTtl }).catch(() => {});
    }
    return { allowed: true, unlimited: true };
  }

  if (!deviceId) {
    return {
      allowed: false,
      maxDevices,
      error: 'Yêu cầu deviceId để xác thực thiết bị. Vui lòng cập nhật tool lên phiên bản mới nhất.',
    };
  }

  const ttl = keyExpiresAt ? Math.max(300, Math.floor((keyExpiresAt - Date.now()) / 1000)) : 86400 * 30;
  const deviceEntryKey = kvKeyDeviceEntry(normalizedKey, deviceId);

  const existingEntry = await kv.get(deviceEntryKey).catch(() => null);
  if (existingEntry !== null) {
    const allEntries = await kvListAll(kv, { prefix: kvKeyDevicePrefix(normalizedKey) });
    return { allowed: true, usedDevices: allEntries.length, maxDevices };
  }

  const currentEntries = await kvListAll(kv, { prefix: kvKeyDevicePrefix(normalizedKey) });
  if (currentEntries.length >= maxDevices) {
    return {
      allowed: false,
      usedDevices: currentEntries.length,
      maxDevices,
      error: `Key đã đạt giới hạn ${maxDevices} thiết bị. Liên hệ admin để nâng cấp key.`,
    };
  }

  await kv.put(deviceEntryKey, '1', { expirationTtl: ttl }).catch(() => {});

  await new Promise(r => setTimeout(r, 100));
  const verifiedEntries = await kvListAll(kv, { prefix: kvKeyDevicePrefix(normalizedKey) });

  if (verifiedEntries.length > maxDevices) {
    await kv.delete(deviceEntryKey).catch(() => {});
    return {
      allowed: false,
      usedDevices: maxDevices,
      maxDevices,
      error: `Key đã đạt giới hạn ${maxDevices} thiết bị. Liên hệ admin để nâng cấp key.`,
    };
  }

  return { allowed: true, usedDevices: verifiedEntries.length, maxDevices };
}

function secsTillMidnightVN() {
  const now   = Date.now();
  const nextM = nextMidnightVN(now);
  return Math.max(60, Math.floor((nextM - now) / 1000));
}

async function createShortlink(destinationUrl, apiToken) {
  const apiUrl = `https://site2s.com/api?api=${apiToken}&url=${encodeURIComponent(destinationUrl)}`;
  const res = await fetch(apiUrl);
  const contentType = res.headers.get('content-type');
  if (!contentType || !contentType.includes('application/json')) {
    throw new Error('API trả về dữ liệu không hợp lệ (không phải JSON).');
  }
  const data = await res.json();
  const shortUrl = data.shortenedUrl || data.shortUrl || data.short || data.data?.short_url || data.data?.url || null;
  if (!shortUrl) throw new Error('Không lấy được link từ API: ' + JSON.stringify(data).slice(0, 200));
  return shortUrl;
}

async function tgSend(chatId, text, extra, token) {
  if (!token) return;
  try {
    await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, text, parse_mode: 'HTML',
                             disable_web_page_preview: true, ...extra }),
    });
  } catch { /* ignore */ }
}

async function handleTelegram(body, botToken) {
  const msg = body.message ?? body.channel_post;
  if (!msg) return;
  const chatId   = msg.chat?.id;
  const username = msg.from?.username ?? '';
  const text     = (msg.text ?? '').trim();
  const cmd      = text.split(/\s+/)[0]?.toLowerCase().split('@')[0];

  if (cmd === '/start') {
    await tgSend(chatId,
      `⚡ <b>WynDev Tool Bot</b>\n\nXin chào <b>${username || 'bạn'}</b>! 👋\n\n`
      + `📢 <a href="https://t.me/wyndevtool">Kênh hỗ trợ: t.me/wyndevtool</a>`,
      { reply_markup: { inline_keyboard: [[{ text: '🔑 Lấy Key miễn phí', url: WORKER_ORIGIN }]] } },
      botToken);
  } else if (cmd === '/getkey') {
    await tgSend(chatId,
      `🔑 <b>Lấy Key WynDev Auto</b>\n\nNhấn nút để vào trang lấy key.\nKey có hiệu lực đến <b>00:00 VN ngày mai</b>.`,
      { reply_markup: { inline_keyboard: [[{ text: '🔑 Lấy Key miễn phí', url: WORKER_ORIGIN }]] } },
      botToken);
  }
}

function getIp(req) {
  return req.headers.get('CF-Connecting-IP')
      ?? req.headers.get('X-Forwarded-For')?.split(',')[0]?.trim()
      ?? 'unknown';
}

function cors(h) {
  h.set('Access-Control-Allow-Origin', '*');
  h.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  h.set('Access-Control-Allow-Headers', 'Content-Type');
}

function jsonR(data, status = 200) {
  const h = new Headers({ 'Content-Type': 'application/json' });
  cors(h);
  return new Response(JSON.stringify(data), { status, headers: h });
}

function htmlR(html, status = 200) {
  return new Response(html, { status, headers: { 'Content-Type': 'text/html; charset=utf-8' } });
}

function fmtVN(ts) {
  return new Date(ts).toLocaleString('vi-VN', {
    timeZone: 'Asia/Ho_Chi_Minh',
    day: '2-digit', month: '2-digit', year: 'numeric',
    hour: '2-digit', minute: '2-digit',
  });
}

function fmtTimeVN(ts) {
  return new Date(ts).toLocaleString('vi-VN', {
    timeZone: 'Asia/Ho_Chi_Minh',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
  });
}

function randomId(len = 6) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let out = '';
  const arr = crypto.getRandomValues(new Uint8Array(len));
  for (const b of arr) out += chars[b % chars.length];
  return out;
}

function landingHtml(bypassEnabled) {
  return `<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WynDev Auto — Tạo Key</title>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent}
html,body{-webkit-tap-highlight-color:transparent;-webkit-touch-callout:none}
button,a,[role=button]{-webkit-tap-highlight-color:transparent;outline:none;user-select:none;-webkit-user-select:none}
:root{--ind:#6366f1;--vio:#a855f7;--cya:#00e5ff;--green:#00e676;--amber:#fbbf24;--red:#f87171;--ios-blue:#0a84ff;--ios-blue-2:#5e9bff;--ios-purple:#bf5af2;--ios-green:#30d158;--ios-gray:rgba(235,235,245,.6);--ios-sep:rgba(255,255,255,.08)}
body{background:#07070f;color:#f0f0f8;font-family:-apple-system,BlinkMacSystemFont,'SF Pro Text','Segoe UI',sans-serif;min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:20px 16px;overflow-x:hidden}
body::before{content:'';position:fixed;inset:0;background:radial-gradient(ellipse 80% 55% at 18% 18%,rgba(99,102,241,.12) 0%,transparent 60%),radial-gradient(ellipse 65% 45% at 82% 82%,rgba(168,85,247,.09) 0%,transparent 55%),radial-gradient(ellipse 50% 35% at 50% 0%,rgba(0,229,255,.05) 0%,transparent 50%);pointer-events:none}
body::after{content:'';position:fixed;inset:0;background-image:linear-gradient(rgba(255,255,255,.018) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.018) 1px,transparent 1px);background-size:44px 44px;pointer-events:none;mask-image:radial-gradient(ellipse 80% 80% at 50% 50%,black 30%,transparent 100%)}
.wrap{width:100%;max-width:440px;display:flex;flex-direction:column;gap:12px;position:relative;z-index:1}
.card{background:rgba(255,255,255,.026);border:1px solid rgba(255,255,255,.075);border-radius:26px;overflow:hidden;backdrop-filter:blur(28px);-webkit-backdrop-filter:blur(28px);box-shadow:0 32px 80px rgba(0,0,0,.75)}
.card-header{background:linear-gradient(135deg,rgba(99,102,241,.16),rgba(168,85,247,.11),rgba(0,229,255,.07));padding:26px 26px 20px;border-bottom:1px solid rgba(255,255,255,.07);text-align:center}
.brand{display:flex;align-items:center;justify-content:center;gap:14px;margin-bottom:14px}
.brand-logo{width:52px;height:52px;background:linear-gradient(135deg,var(--ind),var(--vio));border-radius:17px;display:flex;align-items:center;justify-content:center;font-size:25px;box-shadow:0 10px 30px rgba(99,102,241,.52);flex-shrink:0}
.brand-name{font-size:21px;font-weight:900;background:linear-gradient(90deg,#a5b4fc,#e879f9,#67e8f9);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;line-height:1.1}
.brand-handle{font-size:10.5px;color:rgba(255,255,255,.28);margin-top:4px}
.chips{display:flex;gap:5px;justify-content:center;flex-wrap:wrap;margin-top:4px}
.chip{padding:3px 10px;border-radius:20px;font-size:9.5px;font-weight:700;letter-spacing:.2px}
.ca{background:rgba(99,102,241,.12);border:1px solid rgba(99,102,241,.25);color:#a5b4fc}
.cb{background:rgba(16,185,129,.09);border:1px solid rgba(16,185,129,.20);color:#6ee7b7}
.cc{background:rgba(0,229,255,.08);border:1px solid rgba(0,229,255,.20);color:#67e8f9}
/* ===== iOS-native Verify Gate ===== */
.bypass-gate{padding:30px 22px 26px;display:flex;flex-direction:column;align-items:center;gap:16px;text-align:center;position:relative}
.bypass-gate::before{content:'';position:absolute;inset:0;background:radial-gradient(60% 50% at 50% 0%,rgba(10,132,255,.18),transparent 70%);pointer-events:none;border-radius:inherit}
.bypass-shield{position:relative;width:78px;height:78px;display:flex;align-items:center;justify-content:center;margin-bottom:2px;z-index:1}
.bypass-shield::before,.bypass-shield::after{content:'';position:absolute;inset:0;border-radius:50%}
.bypass-shield::before{background:radial-gradient(circle at 30% 25%,#5e9bff 0%,#0a84ff 55%,#0040a8 100%);box-shadow:0 14px 36px rgba(10,132,255,.55),inset 0 1px 0 rgba(255,255,255,.45),inset 0 -10px 20px rgba(0,0,0,.18)}
.bypass-shield::after{inset:-10px;border:1.5px solid rgba(10,132,255,.18);animation:bgPulse 2.4s ease-in-out infinite}
@keyframes bgPulse{0%,100%{transform:scale(1);opacity:.55}50%{transform:scale(1.18);opacity:0}}
.bypass-shield svg{position:relative;z-index:2;width:38px;height:38px;color:#fff;filter:drop-shadow(0 2px 4px rgba(0,0,0,.3))}
.bypass-title{font-size:21px;font-weight:800;color:#f5f5f7;letter-spacing:-.4px;line-height:1.2;z-index:1}
.bypass-desc{font-size:13px;color:rgba(235,235,245,.6);line-height:1.55;max-width:300px;font-weight:500;z-index:1;letter-spacing:-.1px}
.bypass-features{display:flex;gap:8px;flex-wrap:wrap;justify-content:center;margin:2px 0 4px;z-index:1}
.bf{display:inline-flex;align-items:center;gap:5px;padding:5px 10px;background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.08);border-radius:100px;font-size:10.5px;font-weight:600;color:rgba(235,235,245,.75)}
.bf svg{width:11px;height:11px;color:var(--ios-green)}
.bypass-btn{position:relative;display:flex;align-items:center;justify-content:center;gap:8px;width:100%;max-width:300px;padding:15px 22px;background:linear-gradient(180deg,#3a9eff 0%,#0a84ff 50%,#0066df 100%);border:none;border-radius:16px;color:#fff;font-size:15px;font-weight:700;cursor:pointer;letter-spacing:-.2px;box-shadow:0 8px 24px rgba(10,132,255,.42),inset 0 1px 0 rgba(255,255,255,.35),inset 0 -1px 0 rgba(0,0,0,.18);transition:transform .12s ease,box-shadow .2s ease,filter .2s;z-index:1;overflow:hidden;-webkit-appearance:none;appearance:none}
.bypass-btn::before{content:'';position:absolute;inset:0 0 50% 0;background:linear-gradient(180deg,rgba(255,255,255,.22),transparent);border-radius:16px 16px 0 0;pointer-events:none}
.bypass-btn:hover{filter:brightness(1.06)}
.bypass-btn:active{transform:scale(.97);box-shadow:0 4px 14px rgba(10,132,255,.4),inset 0 1px 0 rgba(255,255,255,.25)}
.bypass-btn:disabled{opacity:.5;cursor:not-allowed;transform:none;filter:saturate(.7)}
.bypass-btn svg{width:17px;height:17px;flex-shrink:0}
.bypass-btn .ios-spin{width:15px;height:15px;border:2.2px solid rgba(255,255,255,.3);border-top-color:#fff;border-radius:50%;animation:spin .65s linear infinite;flex-shrink:0}
.bypass-note{display:inline-flex;align-items:center;gap:6px;font-size:11px;color:rgba(235,235,245,.4);font-weight:500;z-index:1;margin-top:2px}
.bypass-note svg{width:11px;height:11px;color:rgba(235,235,245,.5)}
.card-body{padding:22px 22px 18px}
.section-label{font-size:9.5px;font-weight:800;text-transform:uppercase;letter-spacing:1.2px;color:rgba(255,255,255,.22);margin-bottom:14px;text-align:center}
.tools-grid{display:grid;grid-template-columns:1fr 1fr;gap:11px;margin-bottom:18px}
.tool-card{background:rgba(255,255,255,.02);border-radius:19px;padding:19px 13px;display:flex;flex-direction:column;align-items:center;gap:10px;border:1px solid;transition:border-color .25s,background .25s,transform .22s,box-shadow .22s}
.tool-card:hover{transform:translateY(-3px)}
.tool-card.noitu{border-color:rgba(99,102,241,.22)}.tool-card.noitu:hover{border-color:rgba(99,102,241,.52);background:rgba(99,102,241,.05);box-shadow:0 8px 28px rgba(99,102,241,.12)}
.tool-card.caro{border-color:rgba(168,85,247,.22)}.tool-card.caro:hover{border-color:rgba(168,85,247,.52);background:rgba(168,85,247,.05);box-shadow:0 8px 28px rgba(168,85,247,.12)}
.tool-icon{width:45px;height:45px;border-radius:13px;display:flex;align-items:center;justify-content:center;font-size:22px}
.noitu .tool-icon{background:rgba(99,102,241,.11);border:1px solid rgba(99,102,241,.22)}
.caro  .tool-icon{background:rgba(168,85,247,.11);border:1px solid rgba(168,85,247,.22)}
.tool-name{font-size:11.5px;font-weight:800;color:#f0f0f8;text-align:center;line-height:1.35}
.tool-prefix{font-size:9px;color:rgba(255,255,255,.22);font-family:'SF Mono','Courier New',monospace;letter-spacing:.5px}
.create-btn{width:100%;padding:9px 8px;border:none;border-radius:11px;color:#fff;font-size:11.5px;font-weight:800;cursor:pointer;transition:opacity .2s,transform .15s;letter-spacing:.3px}
.create-btn:hover{opacity:.9;transform:translateY(-1px)}.create-btn:active{transform:scale(.97)}.create-btn:disabled{opacity:.35;cursor:not-allowed;transform:none}
.create-btn.noitu{background:linear-gradient(135deg,#5254cc,#6366f1,#818cf8);box-shadow:0 4px 16px rgba(99,102,241,.4)}
.create-btn.caro{background:linear-gradient(135deg,#9333ea,#a855f7,#c084fc);box-shadow:0 4px 16px rgba(168,85,247,.4)}
@keyframes fadeUp{from{opacity:0;transform:translateY(7px)}to{opacity:1;transform:translateY(0)}}
.key-box{display:none;margin-top:10px;border-radius:13px;padding:13px 12px;text-align:left;animation:fadeUp .22s ease}
.noitu .key-box{background:rgba(99,102,241,.07);border:1px solid rgba(99,102,241,.22)}
.caro  .key-box{background:rgba(168,85,247,.07);border:1px solid rgba(168,85,247,.22)}
.key-timer-bar{height:2.5px;border-radius:2px;margin-bottom:10px;overflow:hidden;background:rgba(255,255,255,.07)}
.key-timer-fill{height:100%;border-radius:2px;transition:width .5s linear}
.noitu .key-timer-fill{background:linear-gradient(90deg,#6366f1,#818cf8)}
.caro  .key-timer-fill{background:linear-gradient(90deg,#a855f7,#c084fc)}
.key-label{font-size:9px;color:rgba(255,255,255,.3);font-weight:700;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px}
.key-value{font-family:'SF Mono','Fira Code','Courier New',monospace;font-size:12px;color:#f0f0f8;letter-spacing:1.4px;word-break:break-all;margin-bottom:6px;padding:8px 9px;background:rgba(0,0,0,.32);border-radius:8px;border:1px solid rgba(255,255,255,.06)}
.key-expiry{font-size:9.5px;color:rgba(255,255,255,.26);margin-bottom:5px}
.key-countdown{font-size:10px;font-weight:700;margin-bottom:9px}
.noitu .key-countdown{color:#818cf8}.caro .key-countdown{color:#c084fc}
.copy-btn{width:100%;padding:8px;border-radius:9px;font-size:11px;font-weight:700;cursor:pointer;transition:background .2s,border-color .2s;display:flex;align-items:center;justify-content:center;gap:5px;border:1.5px solid}
.noitu .copy-btn{background:rgba(99,102,241,.09);border-color:rgba(99,102,241,.28);color:#a5b4fc}
.caro  .copy-btn{background:rgba(168,85,247,.09);border-color:rgba(168,85,247,.28);color:#c084fc}
.copy-btn:hover{opacity:.82}.copy-btn.ok{border-color:rgba(16,185,129,.45)!important;color:#34d399!important;background:rgba(16,185,129,.08)!important}
.err-box{display:none;margin-top:10px;padding:10px 13px;background:rgba(239,68,68,.07);border:1px solid rgba(239,68,68,.22);border-radius:11px;color:#fca5a5;font-size:12px;font-weight:600;line-height:1.55;text-align:center}
.divider{height:1px;background:linear-gradient(90deg,transparent,rgba(255,255,255,.07),transparent);margin:3px 0 16px}
.tg-bar{display:flex;align-items:center;gap:10px;padding:12px 15px;background:rgba(41,182,246,.065);border:1px solid rgba(41,182,246,.18);border-radius:15px;text-decoration:none;transition:background .2s,transform .15s}
.tg-bar:hover{background:rgba(41,182,246,.13);transform:translateY(-1px)}
.tg-icon{width:33px;height:33px;background:linear-gradient(135deg,#29b6f6,#0288d1);border-radius:10px;display:flex;align-items:center;justify-content:center;font-size:16px;flex-shrink:0}
.tg-text{flex:1}
.tg-title{font-size:11.5px;font-weight:700;color:#7dd3fc}
.tg-sub{font-size:9.5px;color:rgba(255,255,255,.26);margin-top:2px}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <div class="card-header">
      <div class="brand">
        <div class="brand-logo">⚡</div>
        <div>
          <div class="brand-name">WynDev Auto</div>
          <div class="brand-handle">@wynd2k · t.me/wyndevtool</div>
        </div>
      </div>
      <div class="chips">
        <span class="chip ca">Nối Từ AI</span>
        <span class="chip cb">Vua T.Việt</span>
        <span class="chip cc">Cờ Caro AI</span>
      </div>
    </div>
    <div class="card-body">
      ${bypassEnabled ? `
      <div class="bypass-gate" id="bypass-section">
        <div class="bypass-shield">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>
        </div>
        <div class="bypass-title">Xác thực bảo mật</div>
        <div class="bypass-desc">Hoàn tất xác thực một lần để nhận key miễn phí. An toàn, riêng tư, không cần đăng nhập.</div>
        <div class="bypass-features">
          <span class="bf"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>Miễn phí</span>
          <span class="bf"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>Bảo mật cao</span>
          <span class="bf"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>Nhanh chóng</span>
        </div>
        <button class="bypass-btn" id="bypass-btn">
          <span id="bypass-btn-text"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-3px"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg> Bắt đầu xác thực</span>
        </button>
        <div class="bypass-note">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
          Xác thực 1 lần/ngày · Key hết hạn 00:00 VN
        </div>
      </div>
      <div id="key-section" style="display:none">` : `<div id="key-section">`}
        <div class="section-label">Chọn tool để tạo key miễn phí</div>
        <div class="tools-grid">
          <div class="tool-card noitu">
            <div class="tool-icon">🎮</div>
            <div class="tool-name">Auto Nối Từ<br>+ Vua T.Việt</div>
            <div class="tool-prefix">WN-XXXXXXXX-XXXXXXXX</div>
            <button class="create-btn noitu" onclick="createKey('noitu',this)" id="btn-noitu">Tạo Key</button>
            <div class="err-box" id="err-noitu"></div>
            <div class="key-box" id="box-noitu">
              <div class="key-timer-bar"><div class="key-timer-fill" id="fill-noitu"></div></div>
              <div class="key-label">Key của bạn</div>
              <div class="key-value" id="val-noitu"></div>
              <div class="key-expiry" id="exp-noitu"></div>
              <div class="key-countdown" id="cd-noitu"></div>
              <button class="copy-btn" id="copy-noitu" onclick="copyKey('noitu')">
                <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                Sao chép key
              </button>
            </div>
          </div>
          <div class="tool-card caro">
            <div class="tool-icon">♟</div>
            <div class="tool-name">Auto Cờ<br>Caro AI</div>
            <div class="tool-prefix">WC-XXXXXXXX-XXXXXXXX</div>
            <button class="create-btn caro" onclick="createKey('caro',this)" id="btn-caro">Tạo Key</button>
            <div class="err-box" id="err-caro"></div>
            <div class="key-box" id="box-caro">
              <div class="key-timer-bar"><div class="key-timer-fill" id="fill-caro"></div></div>
              <div class="key-label">Key của bạn</div>
              <div class="key-value" id="val-caro"></div>
              <div class="key-expiry" id="exp-caro"></div>
              <div class="key-countdown" id="cd-caro"></div>
              <button class="copy-btn" id="copy-caro" onclick="copyKey('caro')">
                <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                Sao chép key
              </button>
            </div>
          </div>
        </div>
        <div class="divider"></div>
        <a class="tg-bar" href="https://t.me/wyndevtool" target="_blank">
          <div class="tg-icon">✈</div>
          <div class="tg-text">
            <div class="tg-title">Kênh Telegram @wyndevtool</div>
            <div class="tg-sub">Cập nhật, hỗ trợ và key miễn phí hàng ngày</div>
          </div>
        </a>
      </div>
    </div>
  </div>
</div>
<script>
${bypassEnabled ? `
function getOrCreateSessionId() {
  try {
    let sid = localStorage.getItem('_bypass_sid');
    if (!sid) {
      sid = (typeof crypto !== 'undefined' && crypto.randomUUID)
        ? crypto.randomUUID()
        : (Math.random().toString(36).slice(2) + Date.now().toString(36));
      localStorage.setItem('_bypass_sid', sid);
    }
    return sid;
  } catch { return 'nostorage_' + Math.random().toString(36).slice(2); }
}
const _SID = getOrCreateSessionId();
const BYPASS_URL = location.origin + '/api/bypass-url';
const STATUS_URL = location.origin + '/api/bypass-status';
let bypassChecked = false;
async function checkBypass() {
  try {
    const r = await fetch(STATUS_URL + '?sid=' + encodeURIComponent(_SID)); const d = await r.json();
    if (d.verified) { document.getElementById('bypass-section').style.display='none'; document.getElementById('key-section').style.display='block'; bypassChecked = true; }
  } catch {}
}
checkBypass();
const _LINK_ICON_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-3px"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>';
const _CLOCK_ICON_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-3px"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>';
const _START_LABEL = _LINK_ICON_SVG + ' Bắt đầu xác thực';
document.getElementById('bypass-btn')?.addEventListener('click', async () => {
  const btn = document.getElementById('bypass-btn'); const txt = document.getElementById('bypass-btn-text');
  btn.disabled = true; txt.innerHTML = '<span class="ios-spin"></span> Đang tạo link bảo mật...';
  try {
    const r = await fetch(BYPASS_URL + '?sid=' + encodeURIComponent(_SID)); const d = await r.json();
    if (d.verified) { document.getElementById('bypass-section').style.display='none'; document.getElementById('key-section').style.display='block'; return; }
    if (d.shortUrl) {
      window.open(d.shortUrl, '_blank');
      txt.innerHTML = _CLOCK_ICON_SVG + ' Đang chờ xác nhận...';
      let attempts = 0;
      const poll = setInterval(async () => {
        attempts++;
        await checkBypass();
        if (bypassChecked) { clearInterval(poll); return; }
        if (attempts > 60) {
          clearInterval(poll);
          txt.innerHTML = _START_LABEL;
          btn.disabled = false;
        }
      }, 2000);
    } else { txt.innerHTML = _START_LABEL; btn.disabled = false; }
  } catch (e) { txt.innerHTML = _START_LABEL; btn.disabled = false; }
});` : ''}
const CREATE_URL = location.origin + '/api/create-key';
const POW_URL    = location.origin + '/api/pow-challenge';
const expiryData = {};

async function _sha256hex(data) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(data));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2,'0')).join('');
}
async function _solvePoW(challenge, difficulty) {
  const prefix = '0'.repeat(difficulty || 4);
  for (let nonce = 0; nonce < 10_000_000; nonce++) {
    const hash = await _sha256hex(challenge + ':' + nonce);
    if (hash.startsWith(prefix)) return nonce;
    if (nonce % 500 === 0) await new Promise(r => setTimeout(r, 0)); // yield
  }
  return null;
}

async function createKey(tool, btn) {
  btn.disabled = true;
  const errEl = document.getElementById('err-' + tool);
  if (errEl) errEl.style.display = 'none';
  try {
    const sid = (typeof _SID !== 'undefined') ? _SID : '';
    const ts  = Date.now();

    let powChallenge, powNonce;
    btn.textContent = 'Xác thực bảo mật…';
    const pc = await fetch(POW_URL);
    if (!pc.ok) throw new Error('Không lấy được challenge bảo mật — thử lại');
    const pd = await pc.json();
    if (!pd.challenge) throw new Error('Challenge bảo mật không hợp lệ — tải lại trang');
    btn.textContent = 'Đang tính toán…';
    powChallenge = pd.challenge;
    powNonce = await _solvePoW(pd.challenge, pd.difficulty || 4);
    if (powNonce === null) throw new Error('Không giải được bảo mật — thử lại');

    btn.textContent = 'Đang tạo key…';
    const r = await fetch(CREATE_URL, {
      method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({ tool, sid, ts, powChallenge, powNonce })
    });
    const d = await r.json();
    if (!r.ok || !d.key) { showErr(tool, d.error || 'Lỗi tạo key'); btn.disabled=false; btn.textContent='Tạo Key'; return; }
    document.getElementById('val-'+tool).textContent = d.key;
    document.getElementById('exp-'+tool).textContent = 'Hết hạn: ' + (d.expiresAtVN || '');
    document.getElementById('box-'+tool).style.display = 'block';
    expiryData[tool] = d.expiresAt;
    startCountdown(tool, d.expiresAt);
    btn.textContent = '✓ Tạo lại'; btn.disabled = false;
  } catch(e) { showErr(tool, 'Lỗi kết nối — thử lại'); btn.disabled=false; btn.textContent='Tạo Key'; }
}
function showErr(tool, msg) {
  const e = document.getElementById('err-'+tool);
  if (e) { e.textContent = msg; e.style.display='block'; }
}
function copyKey(tool) {
  const val = document.getElementById('val-'+tool)?.textContent || '';
  if (!val) return;
  navigator.clipboard.writeText(val).then(() => {
    const btn = document.getElementById('copy-'+tool);
    if (btn) { btn.innerHTML = '<span class="mi" style="font-size:14px">check</span> Đã sao chép!'; btn.classList.add('ok'); setTimeout(() => { btn.innerHTML = '<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg> Sao chép key'; btn.classList.remove('ok'); }, 2000); }
  }).catch(() => { const btn = document.getElementById('copy-'+tool); if (btn) { btn.textContent = 'Không sao chép được'; setTimeout(() => { btn.textContent = 'Sao chép key'; }, 2000); } });
}
function startCountdown(tool, expiresAt) {
  const fillEl = document.getElementById('fill-'+tool);
  const cdEl   = document.getElementById('cd-'+tool);
  if (!fillEl || !cdEl) return;
  const now = Date.now();
  const totalMs = expiresAt - now;
  if (totalMs <= 0) return;
  function tick() {
    const rem = expiresAt - Date.now();
    if (rem <= 0) { fillEl.style.width = '0%'; cdEl.textContent = 'Đã hết hạn'; return; }
    const pct = (rem / totalMs) * 100;
    fillEl.style.width = pct + '%';
    const h = Math.floor(rem/3600000), m = Math.floor((rem%3600000)/60000), s = Math.floor((rem%60000)/1000);
    cdEl.textContent = 'Còn ' + h + 'h ' + String(m).padStart(2,'0') + 'm ' + String(s).padStart(2,'0') + 's';
  }
  tick();
  setInterval(tick, 1000);
}
</script>
</body>
</html>`;
}

function buildAdminJs(token) {
  return `
const TOKEN = ${JSON.stringify(token)};
const API = location.origin;
let pages = {};
let currentFilter = 'all';
let allKeysData = [];

function escHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function showPage(p) {
  if (typeof _stopDashRefresh === 'function' && p !== 'dashboard') _stopDashRefresh();
  if (typeof _stopSecRefresh  === 'function' && p !== 'security')  _stopSecRefresh();
  ['dashboard','create','keys','bypass','verify','revoked','security'].forEach(n => {
    const el  = document.getElementById('page-' + n);
    const nav = document.getElementById('nav-'  + n);
    if (el)  el.style.display  = n === p ? '' : 'none';
    if (nav) nav.classList.toggle('active', n === p);
  });
  pages[p] = true;
  if (p === 'keys')      loadKeys();
  if (p === 'dashboard') loadDashboard();
  if (p === 'bypass')    loadBypass();
  if (p === 'revoked')   loadRevoked();
  if (p === 'security') { loadSecurity(); _startSecRefresh(); }
}

let _secTimer = null;
function _stopSecRefresh() { if (_secTimer) { clearInterval(_secTimer); _secTimer = null; } }
function _startSecRefresh() {
  _stopSecRefresh();
  _secTimer = setInterval(() => {
    if (document.hidden) return;
    if (document.getElementById('page-security')?.style.display === 'none') { _stopSecRefresh(); return; }
    loadSecurity();
  }, 5000);
}

async function loadSecurity() {
  try {
    const r = await fetch(API + '/api/admin/security-stats', { headers: { 'X-Admin-Token': TOKEN } });
    const d = await r.json();
    const f = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val ?? '—'; };
    f('sec-dc-hits',       d.datacenterHits);
    f('sec-dc-blocked',    d.datacenterBlocked);
    f('sec-asn-blocked',   d.asnBlocked);
    f('sec-ua-flagged',    d.uaFlagged);
    f('sec-ua-hardblocked',d.uaHardBlocked);
    f('sec-sig-fail',      d.sigFail);
    f('sec-sig-ok',        d.sigOk);
    f('sec-pow-fail',      d.powFail);
    f('sec-pow-solved',    d.powSolved);
    f('sec-pow-rl',        d.powChallengeRl);
    f('sec-honeypot',      d.honeypotHits);
    f('sec-banned-hits',   d.bannedIpHits);
    f('sec-ip-banned',     d.ipBanned);
    f('sec-body-blocked',  d.bodySizeBlocked);
    f('sec-ts-invalid',    d.tsInvalid);
    f('sec-total-blocked', d.totalBlocked);
    f('sec-rate-map',      d.memRateMapSize);
    f('sec-pow-map',       d.powMapSize);
    f('sec-ban-map',       d.banMapSize);
    f('sec-repeat-map',    d.repeatFailMapSize);
    const log = d.secLog ?? [];
    const tbody = document.getElementById('sec-log-tbody');
    if (tbody) {
      if (!log.length) {
        tbody.innerHTML = '<tr><td colspan="3" style="text-align:center;color:var(--txt3);padding:20px">Chưa có sự kiện bảo mật</td></tr>';
      } else {
        tbody.innerHTML = log.slice(0, 50).map((e,i) => {
          const ts = new Date(e.ts).toLocaleString('vi-VN', { timeZone: 'Asia/Ho_Chi_Minh' });
          const isBad = e.type.includes('fail') || e.type.includes('blocked') || e.type.includes('banned') || e.type.includes('honeypot') || e.type.includes('large') || e.type.includes('invalid');
          const typeColor = isBad ? 'var(--red-fg,#f87171)' : e.type.includes('ok') || e.type.includes('solved') ? '#4ade80' : '#fbbf24';
          const detail = typeof e.detail === 'object' ? Object.entries(e.detail).map(([k,v]) => \`\${k}: \${v}\`).join(', ') : String(e.detail);
          return \`<tr><td style="font-size:10px;color:var(--txt3)">\${ts}</td><td style="color:\${typeColor};font-size:11px;font-weight:700">\${e.type}</td><td style="font-size:10.5px;color:var(--txt2);word-break:break-all">\${detail}</td></tr>\`;
        }).join('');
      }
    }
  } catch(e) { console.error('loadSecurity failed:', e); }
}

function selectDur(tool, days, btn) {
  document.querySelectorAll('#dur-' + tool + ' .dur-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('create-days-' + tool).value = days;
}
function selectDev(tool, devices, btn) {
  document.querySelectorAll('#dev-' + tool + ' .dur-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('create-devices-' + tool).value = devices;
}

async function genKey(tool, daysParam, maxDevicesParam) {
  const days       = daysParam       !== undefined ? daysParam       : parseInt(document.getElementById('create-days-' + tool)?.value || '1');
  const maxDevices = maxDevicesParam !== undefined ? maxDevicesParam : parseInt(document.getElementById('create-devices-' + tool)?.value || '1');
  const resultId = tool + '-key-result';
  const kvId     = tool + '-kr-key';
  const metaId   = tool + '-kr-meta';
  const btnId    = 'gen-btn-' + tool;
  let btn = document.getElementById(btnId);
  if (!btn) btn = document.getElementById(btnId + '2'); // support create page buttons (gen-btn-noitu2 etc)
  if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner-sm"></span> Đang tạo...'; }
  try {
    const r = await fetch(API + '/api/admin/create-key', {
      method:'POST',
      headers:{'Content-Type':'application/json','X-Admin-Token':TOKEN},
      body: JSON.stringify({ tool, days: parseInt(days), maxDevices: parseInt(maxDevices) })
    });
    const d = await r.json();
    if (d.key) {
      const dayLabel = d.daysValid > 1 ? d.daysValid + ' ngày' : '1 ngày';
      const devLabel = d.maxDevices === 0 ? '∞ máy' : (d.maxDevices > 1 ? d.maxDevices + ' máy' : '1 máy');

      const kr = document.getElementById(resultId);
      const kv = document.getElementById(kvId);
      const km = document.getElementById(metaId);
      if (kr) { kr.style.display = 'block'; kr.classList.add('result-animate'); }
      if (kv) kv.textContent = d.key;
      if (km) {
        km.innerHTML = \`Thời hạn: <b>\${dayLabel}</b> &nbsp;·&nbsp; Thiết bị: <b>\${devLabel}</b> &nbsp;·&nbsp; Hết hạn: <b>\${d.expiresAtVN || ''}</b> &nbsp;·&nbsp; Tool: <b>\${d.tool}</b>\`;
      }

      const kr2 = document.getElementById(tool + '-key-result2');
      const kv2 = document.getElementById(tool + '-kr-key2');
      const km2 = document.getElementById(tool + '-kr-meta2');
      if (kr2) { kr2.style.display = 'block'; kr2.classList.add('result-animate'); }
      if (kv2) kv2.textContent = d.key;
      if (km2) {
        km2.innerHTML = \`Thời hạn: <b>\${dayLabel}</b> &nbsp;·&nbsp; Thiết bị: <b>\${devLabel}</b> &nbsp;·&nbsp; Hết hạn: <b>\${d.expiresAtVN || ''}</b> &nbsp;·&nbsp; Tool: <b>\${d.tool}</b>\`;
      }

      const dkr = document.getElementById('dash-key-result');
      const dkv = document.getElementById('dash-kr-key');
      const dkm = document.getElementById('dash-kr-meta');
      if (dkr) { dkr.style.display = 'block'; }
      if (dkv) dkv.textContent = d.key;
      if (dkm) dkm.innerHTML = \`\${d.tool.toUpperCase()} &nbsp;·&nbsp; \${dayLabel} &nbsp;·&nbsp; \${devLabel} &nbsp;·&nbsp; HH: \${d.expiresAtVN || ''}\`;

      showToast(\`Tạo key thành công! \${d.tool.toUpperCase()}-key • \${dayLabel} • \${devLabel} • Hết hạn: \${d.expiresAtVN || ''}\`, 'success');
    } else {
      showToast('Lỗi: ' + (d.error || JSON.stringify(d)), 'error');
    }
  } catch(e) { showToast('Lỗi kết nối: ' + e.message, 'error'); }
  if (btn) { btn.disabled = false; btn.textContent = btn.dataset.label || 'Tạo Key'; }
}

async function genKeyQuick(tool) {
  const days       = parseInt(document.getElementById('dash-days')?.value    || '1');
  const maxDevices = parseInt(document.getElementById('dash-devices')?.value || '1');
  await genKey(tool, days, maxDevices);
}

function copyResult(prefix) {
  const kv = document.getElementById(prefix + '-kr-key') || document.getElementById('dash-kr-key');
  if (!kv?.textContent) return;
  navigator.clipboard.writeText(kv.textContent).then(() => {
    const btn = document.getElementById(prefix + '-kr-copy') || document.getElementById('dash-kr-copy');
    if (btn) { const old = btn.innerHTML; btn.innerHTML = '✓ Đã sao chép!'; setTimeout(() => btn.innerHTML = old, 2000); }
    showToast('Đã sao chép key!', 'success');
  });
}


// ---- Animated number count-up
function _animCount(el, target) {
  if (!el) return;
  const tnum = Number(target) || 0;
  const start = Number(el.dataset.val || 0);
  if (start === tnum) { el.textContent = tnum; return; }
  el.dataset.val = String(tnum);
  const dur = 600, t0 = performance.now();
  function step(t) {
    const k = Math.min(1, (t - t0) / dur);
    const eased = 1 - Math.pow(1 - k, 3);
    el.textContent = Math.round(start + (tnum - start) * eased);
    if (k < 1) requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
}

// ---- 7-day SVG chart
async function loadDashboardChart() {
  const host = document.getElementById('chart-host');
  if (!host) return;
  try {
    const r = await fetch(API + '/api/admin/keys-7day', { headers: { 'X-Admin-Token': TOKEN } });
    const d = await r.json();
    const days = d.days || [];
    if (!days.length) { host.innerHTML = '<div class="chart-empty">Chưa có dữ liệu</div>'; return; }
    const W = host.clientWidth || 600, H = host.clientHeight || 230;
    const padL = 30, padR = 18, padT = 14, padB = 26;
    const innerW = W - padL - padR, innerH = H - padT - padB;
    const maxVal = Math.max(3, ...days.map(x => x.total));
    const xAt = i => padL + (days.length === 1 ? innerW/2 : (i / (days.length - 1)) * innerW);
    const yAt = v => padT + innerH - (v / maxVal) * innerH;
    const buildPath = key => days.map((p, i) => (i ? 'L' : 'M') + xAt(i).toFixed(1) + ',' + yAt(p[key]).toFixed(1)).join(' ');
    const areaPath = key => buildPath(key) + ' L' + xAt(days.length - 1).toFixed(1) + ',' + (padT + innerH) + ' L' + xAt(0).toFixed(1) + ',' + (padT + innerH) + ' Z';
    const xLabels = days.map((p,i) => {
      const dt = new Date(p.date + 'T00:00:00');
      const lbl = (dt.getDate() + '/' + (dt.getMonth() + 1));
      return '<text class="axis-lbl" x="' + xAt(i).toFixed(1) + '" y="' + (H - 8) + '" text-anchor="middle">' + lbl + '</text>';
    }).join('');
    const yTicks = [0, .25, .5, .75, 1].map(p => {
      const v = Math.round(maxVal * p);
      const y = yAt(v).toFixed(1);
      return '<line class="grid-line" x1="' + padL + '" y1="' + y + '" x2="' + (W - padR) + '" y2="' + y + '"/>' +
             '<text class="axis-lbl" x="' + (padL - 6) + '" y="' + (Number(y) + 3) + '" text-anchor="end">' + v + '</text>';
    }).join('');
    const pts = key => days.map((p,i) =>
      '<circle class="pt" data-i="' + i + '" data-k="' + key + '" cx="' + xAt(i).toFixed(1) + '" cy="' + yAt(p[key]).toFixed(1) + '" r="3.4" fill="' + (key==='noitu'?'#6366f1':key==='caro'?'#a855f7':'#06b6d4') + '"/>'
    ).join('');
    const svg = '<svg viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none">' +
      yTicks + xLabels +
      '<path class="area" d="' + areaPath('total') + '" fill="#06b6d4"/>' +
      '<path class="line" d="' + buildPath('total')  + '" stroke="#06b6d4"/>' +
      '<path class="line" d="' + buildPath('noitu')  + '" stroke="#6366f1" stroke-dasharray="4 3"/>' +
      '<path class="line" d="' + buildPath('caro')   + '" stroke="#a855f7" stroke-dasharray="4 3"/>' +
      pts('total') + pts('noitu') + pts('caro') +
    '</svg><div class="tip" id="chart-tip"></div>';
    host.innerHTML = svg;
    // Hover tooltip
    const tip = host.querySelector('#chart-tip');
    host.querySelectorAll('circle.pt').forEach(c => {
      c.addEventListener('mouseenter', () => {
        const i = +c.dataset.i, p = days[i];
        tip.innerHTML = '<b>' + p.date + '</b><br>Tổng: ' + p.total + ' · Noitu: ' + p.noitu + ' · Caro: ' + p.caro;
        const cx = +c.getAttribute('cx'), cy = +c.getAttribute('cy');
        const ratioX = cx / W, ratioY = cy / H;
        tip.style.left = (ratioX * host.clientWidth + 12) + 'px';
        tip.style.top  = Math.max(0, ratioY * host.clientHeight - 36) + 'px';
        tip.classList.add('show');
      });
      c.addEventListener('mouseleave', () => tip.classList.remove('show'));
    });
  } catch (e) {
    host.innerHTML = '<div class="chart-empty">Lỗi tải biểu đồ</div>';
  }
}

// ---- Live security feed (mini, dashboard)
let _lastFeedSig = '';
async function loadDashSecFeed() {
  const host = document.getElementById('dash-sec-feed');
  if (!host) return;
  try {
    const r = await fetch(API + '/api/admin/security-stats', { headers: { 'X-Admin-Token': TOKEN } });
    const d = await r.json();
    const log = (d.secLog || []).slice(0, 12);
    const sig = log.map(e => e.ts + ':' + e.type).join('|');
    if (sig === _lastFeedSig) return; // no change → skip re-render to avoid flicker
    const isNewBatch = !!_lastFeedSig && sig !== _lastFeedSig;
    _lastFeedSig = sig;
    if (!log.length) { host.innerHTML = '<div class="sec-feed-empty">Chưa có sự kiện bảo mật</div>'; return; }
    const klass = type => {
      const t = String(type);
      if (/fail|blocked|banned|honeypot|large|invalid|replay|missing|rl/i.test(t)) return 'bad';
      if (/ok|solved/i.test(t)) return 'ok';
      if (/login|admin/i.test(t)) return 'warn';
      return 'info';
    };
    host.innerHTML = log.map((e, i) => {
      const ts = new Date(e.ts);
      const hh = String(ts.getHours()).padStart(2,'0') + ':' + String(ts.getMinutes()).padStart(2,'0') + ':' + String(ts.getSeconds()).padStart(2,'0');
      const det = e.detail && typeof e.detail === 'object'
        ? Object.entries(e.detail).map(([k,v]) => '<span style="color:var(--txt3)">' + escHtml(k) + '</span>=' + escHtml(v)).join(' · ')
        : escHtml(String(e.detail || ''));
      const newCls = (i < 3 && isNewBatch) ? ' new' : '';
      return '<div class="sec-feed-row' + newCls + '">' +
               '<span class="t">' + hh + '</span>' +
               '<div><span class="kind ' + klass(e.type) + '">' + escHtml(e.type) + '</span><div class="det">' + det + '</div></div>' +
               '<span></span>' +
             '</div>';
    }).join('');
  } catch {}
}

// ---- Dashboard auto-refresh manager
let _dashTimer = null;
function _stopDashRefresh() { if (_dashTimer) { clearInterval(_dashTimer); _dashTimer = null; } }
function _startDashRefresh() {
  _stopDashRefresh();
  _dashTimer = setInterval(() => {
    if (document.hidden) return;
    if (document.getElementById('page-dashboard')?.style.display === 'none') { _stopDashRefresh(); return; }
    loadDashSecFeed();
  }, 5000);
}

async function loadDashboard() {
  try {
    const [statsR, bypassR] = await Promise.all([
      fetch(API + '/api/admin/stats',       { headers: { 'X-Admin-Token': TOKEN } }),
      fetch(API + '/api/admin/bypass-list', { headers: { 'X-Admin-Token': TOKEN } }),
    ]);
    const d = await statsR.json();
    const b = bypassR.ok ? await bypassR.json() : { verified: [], pending: [] };
    const el = id => document.getElementById(id);
    if (el('stat-date'))    el('stat-date').textContent = d.date ? '(' + d.date + ')' : '';
    _animCount(el('stat-total'),    d.total       || 0);
    _animCount(el('stat-noitu'),    d.noitu       || 0);
    _animCount(el('stat-caro'),     d.caro        || 0);
    _animCount(el('stat-admin'),    d.admin       || 0);
    _animCount(el('stat-user'),     d.user        || 0);
    _animCount(el('stat-multidev'), d.multiDevice || 0);
    _animCount(el('stat-bypass'),   (b.verified?.length || 0));
    _animCount(el('stat-pending'),  (b.pending?.length  || 0));
    fetch(API + '/api/admin/revoked-list', { headers: { 'X-Admin-Token': TOKEN } })
      .then(r => r.json()).then(rd => _animCount(el('stat-revoked'), rd.count || 0)).catch(() => {});
    loadDashboardChart();
    loadDashSecFeed();
    _startDashRefresh();
  } catch {}
  startMidnightCountdown();
}

function startMidnightCountdown() {
  const el = document.getElementById('midnight-countdown');
  if (!el) return;
  function tick() {
    const vn = new Date(new Date().toLocaleString('en-US', { timeZone: 'Asia/Ho_Chi_Minh' }));
    const midnight = new Date(vn); midnight.setHours(24, 0, 0, 0);
    const diff = midnight - vn;
    const h = Math.floor(diff / 3600000), m = Math.floor((diff % 3600000) / 60000), s = Math.floor((diff % 60000) / 1000);
    el.textContent = String(h).padStart(2,'0') + ':' + String(m).padStart(2,'0') + ':' + String(s).padStart(2,'0');
  }
  tick(); setInterval(tick, 1000);
}

let _keysCursor = null;   // cursor của trang hiện tại (null = trang đầu)
let _keysPrevStack = [];  // stack cursor để quay lại trang trước

async function loadKeys(cursor = null) {
  const tbody = document.getElementById('keys-tbody');
  const label = document.getElementById('keys-date-label');
  if (!tbody) return;
  tbody.innerHTML = '<tr class="loading-row"><td colspan="9"><div class="loading-pulse"><span class="mi">progress_activity</span> Đang tải danh sách key...</div></td></tr>';
  try {
    const qs = cursor ? \`?cursor=\${encodeURIComponent(cursor)}\` : '';
    const r = await fetch(API + '/api/admin/keys' + qs, { headers: { 'X-Admin-Token': TOKEN } });
    const d = await r.json();
    allKeysData = d.keys || [];
    _keysCursor = cursor;
    if (label) label.textContent = 'Ngày: ' + (d.date || '');
    updateKeyCount(d.hasMore);
    renderKeys();
    const prevBtn = document.getElementById('keys-prev-btn');
    const nextBtn = document.getElementById('keys-next-btn');
    if (prevBtn) prevBtn.disabled = _keysPrevStack.length === 0;
    if (nextBtn) { nextBtn.disabled = !d.hasMore; nextBtn.dataset.nextCursor = d.nextCursor || ''; }
  } catch(e) {
    tbody.innerHTML = '<tr class="loading-row"><td colspan="9">Lỗi: ' + (e.message || e) + '</td></tr>';
  }
}

function keysNextPage() {
  const nextBtn = document.getElementById('keys-next-btn');
  if (!nextBtn || !nextBtn.dataset.nextCursor) return;
  _keysPrevStack.push(_keysCursor);
  loadKeys(nextBtn.dataset.nextCursor);
}

function keysPrevPage() {
  if (_keysPrevStack.length === 0) return;
  loadKeys(_keysPrevStack.pop());
}

function updateKeyCount(hasMore = false) {
  const el = document.getElementById('keys-count');
  if (el) el.textContent = allKeysData.length + ' key' + (hasMore ? ' (trang này)' : '');
}

function setFilter(f) {
  currentFilter = f;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.toggle('active', b.dataset.filter === f));
  renderKeys();
}

function renderKeys() {
  const tbody = document.getElementById('keys-tbody');
  if (!tbody) return;
  let data = allKeysData;
  if (currentFilter === 'noitu')   data = data.filter(k => k.tool === 'noitu');
  if (currentFilter === 'caro')    data = data.filter(k => k.tool === 'caro');
  if (currentFilter === 'admin')   data = data.filter(k => k.source === 'admin');
  if (currentFilter === 'user')    data = data.filter(k => k.source === 'user');
  if (currentFilter === 'multidev') data = data.filter(k => k.maxDevices !== undefined && k.maxDevices !== 1);
  if (!data.length) {
    tbody.innerHTML = '<tr class="loading-row"><td colspan="10">Không có key nào phù hợp.</td></tr>';
    return;
  }
  tbody.innerHTML = data.map((k, i) => {
    const isMultiDay = k.daysValid && k.daysValid > 1;
    const hasDevLimit = k.maxDevices !== undefined;
    const maxDev = k.maxDevices ?? 1;
    const usedDev = k.usedDevices ?? 0;
    const safeKey     = escHtml(k.key || '');
    const safeLogId   = escHtml(k.logId || '');
    const safeIp      = escHtml(k.ip || '?');
    const safeCreated = escHtml(k.createdAtVN || '');
    const safeExpiry  = escHtml(k.expiresAtVN || '');
    const safeDays    = escHtml(String(k.daysValid || 1));
    const devDisplay = !hasDevLimit
      ? '<span class="td-muted">—</span>'
      : maxDev === 0
        ? \`<span class="badge badge-cyan">\${usedDev}/∞</span>\`
        : maxDev === 1
          ? \`<span class="td-muted">1/1</span>\`
          : \`<span class="dev-badge \${usedDev >= maxDev ? 'dev-full' : usedDev > 0 ? 'dev-partial' : ''}">\${usedDev}/\${maxDev}</span>\`;
    const resetBtn = (hasDevLimit && maxDev !== 1)
      ? \`<button class="act-btn act-warn" data-key="\${safeKey}" onclick="resetKeyDevices(this.dataset.key, this)" title="Reset thiết bị đã đăng ký">
          <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>
        </button>\`
      : '';
    return \`<tr class="key-row \${isMultiDay ? 'multi-day' : ''}">
      <td class="td-num">\${i + 1}</td>
      <td class="td-key"><span class="key-mono">\${safeKey}</span></td>
      <td><span class="badge \${k.tool === 'noitu' ? 'badge-indigo' : 'badge-violet'}">\${k.tool === 'noitu' ? '<span class=\"mi\" style=\"font-size:13px\">sports_esports</span> Noitu' : '<span class=\"mi\" style=\"font-size:13px\">grid_4x4</span> Caro'}</span></td>
      <td><span class="badge \${k.source === 'admin' ? 'badge-amber' : 'badge-green'}">\${k.source === 'admin' ? '<span class=\"mi\" style=\"font-size:13px\">build</span> Admin' : '<span class=\"mi\" style=\"font-size:13px\">person</span> User'}</span></td>
      <td>\${isMultiDay ? '<span class="badge badge-cyan">' + safeDays + 'd</span>' : '<span class="td-muted">1d</span>'}</td>
      <td>\${devDisplay}</td>
      <td class="td-muted td-mono">\${safeIp}</td>
      <td class="td-muted">\${safeCreated}</td>
      <td class="td-muted">\${safeExpiry}</td>
      <td>
        <div class="action-row">
          <button class="act-btn act-copy" onclick="copyKeyStr('\${safeKey}', this)" title="Sao chép key">
            <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
          </button>
          \${resetBtn}
          <button class="act-btn act-revoke" data-logid="\${safeLogId}" data-key="\${safeKey}" onclick="deleteKey(this.dataset.logid, this.dataset.key, this)" title="Thu hồi & xoá key">
            <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4h6v2"/></svg>
          </button>
        </div>
      </td>
    </tr>\`;
  }).join('');
}

async function resetKeyDevices(keyStr, btn) {
  if (!confirm('Reset danh sách thiết bị cho key này?\\n\\nKey: ' + keyStr + '\\n\\nTất cả thiết bị đã đăng ký sẽ bị xoá. Các máy cũ sẽ cần đăng ký lại.')) return;
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner-sm"></span>';
  try {
    const r = await fetch(API + '/api/admin/reset-key-devices', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Token': TOKEN },
      body: JSON.stringify({ key: keyStr })
    });
    const d = await r.json();
    if (d.ok) {
      showToast('Đã reset thiết bị thành công!', 'success');
      await loadKeys();
    } else {
      showToast('Lỗi: ' + (d.error || '?'), 'error');
      btn.disabled = false;
      btn.innerHTML = '<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>';
    }
  } catch(e) { showToast('Lỗi: ' + e.message, 'error'); btn.disabled = false; }
}

function copyKeyStr(keyStr, btn) {
  navigator.clipboard.writeText(keyStr).then(() => {
    const old = btn.innerHTML;
    btn.innerHTML = '<span class="mi" style="font-size:14px">check</span>';
    btn.style.color = '#34d399';
    setTimeout(() => { btn.innerHTML = old; btn.style.color = ''; }, 1500);
    showToast('Đã sao chép key!', 'success');
  });
}

async function deleteKey(logId, keyStr, btn) {
  if (!logId && !keyStr) { showToast('Thiếu thông tin key — không thể xoá.', 'error'); return; }
  if (!confirm('Thu hồi key này?\\n\\nKey: ' + keyStr + '\\n\\n✅ Key sẽ bị vô hiệu hoá NGAY LẬP TỨC.\\nLog KV cũng sẽ bị xoá.')) return;
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner-sm"></span>';
  try {
    const r = await fetch(API + '/api/admin/delete-key', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Token': TOKEN },
      body: JSON.stringify({ logId, key: keyStr })
    });
    const d = await r.json();
    if (d.ok) {
      const row = btn.closest('tr');
      if (row) { row.style.transition = 'opacity .4s, transform .4s'; row.style.opacity = '0'; row.style.transform = 'translateX(12px)'; setTimeout(() => row.remove(), 420); }
      showToast('Key đã bị thu hồi thành công.', 'success');
    } else {
      showToast('Lỗi: ' + (d.error || '?'), 'error');
      btn.disabled = false;
      btn.innerHTML = '<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4h6v2"/></svg>';
    }
  } catch(e) {
    showToast('Lỗi: ' + e.message, 'error');
    btn.disabled = false;
  }
}

async function loadBypass() {
  const vtbody = document.getElementById('bypass-verified-tbody');
  const ptbody = document.getElementById('bypass-pending-tbody');
  if (!vtbody || !ptbody) return;
  vtbody.innerHTML = '<tr class="loading-row"><td colspan="4"><div class="loading-pulse">⏳ Đang tải...</div></td></tr>';
  ptbody.innerHTML = '<tr class="loading-row"><td colspan="4"><div class="loading-pulse">⏳ Đang tải...</div></td></tr>';
  try {
    const r = await fetch(API + '/api/admin/bypass-list', { headers: { 'X-Admin-Token': TOKEN } });
    const d = await r.json();
    if (!d.verified?.length) {
      vtbody.innerHTML = '<tr class="loading-row"><td colspan="4">Không có session nào đã xác thực hôm nay.</td></tr>';
    } else {
      vtbody.innerHTML = d.verified.map((kvKey, i) => {
        const parts = kvKey.split(':');
        const date  = escHtml(parts.pop() || '');
        const sid   = escHtml(parts.slice(1).join(':') || '');
        const safeKvKey = escHtml(kvKey);
        return \`<tr><td class="td-num">\${i+1}</td><td class="td-mono" style="word-break:break-all;max-width:200px">\${sid}</td><td class="td-muted">\${date}</td><td>
          <button class="act-btn act-revoke" data-kvkey="\${safeKvKey}" onclick="revokeBypass(this.dataset.kvkey, this)" title="Thu hồi bypass">
            <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
            Thu hồi
          </button>
        </td></tr>\`;
      }).join('');
    }
    if (!d.pending?.length) {
      ptbody.innerHTML = '<tr class="loading-row"><td colspan="4">Không có phiên chờ nào.</td></tr>';
    } else {
      ptbody.innerHTML = d.pending.map((kvKey, i) => {
        const parts = kvKey.split(':');
        const date  = escHtml(parts.pop() || '');
        const sid   = escHtml(parts.slice(1).join(':') || '');
        const safeKvKey = escHtml(kvKey);
        return \`<tr><td class="td-num">\${i+1}</td><td class="td-mono" style="word-break:break-all;max-width:200px">\${sid}</td><td class="td-muted">\${date}</td><td>
          <button class="act-btn act-warn" data-kvkey="\${safeKvKey}" onclick="revokeBypass(this.dataset.kvkey, this)" title="Huỷ phiên">
            <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
            Huỷ phiên
          </button>
        </td></tr>\`;
      }).join('');
    }
  } catch(e) {
    vtbody.innerHTML = \`<tr class="loading-row"><td colspan="4">Lỗi: \${e.message}</td></tr>\`;
    ptbody.innerHTML = \`<tr class="loading-row"><td colspan="4">Lỗi: \${e.message}</td></tr>\`;
  }
}

async function revokeBypass(kvKey, btn) {
  const isPending = kvKey.startsWith('bypass_pending:');
  const label = isPending ? 'huỷ phiên chờ' : 'thu hồi bypass';
  if (!confirm('Xác nhận ' + label + '?\\nIP: ' + kvKey)) return;
  btn.disabled = true; btn.innerHTML = '<span class="spinner-sm"></span>';
  try {
    const r = await fetch(API + '/api/admin/revoke-bypass', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Token': TOKEN },
      body: JSON.stringify({ kvKey })
    });
    const d = await r.json();
    if (d.ok) {
      const row = btn.closest('tr');
      if (row) { row.style.transition = 'opacity .35s'; row.style.opacity = '0'; setTimeout(() => row.remove(), 380); }
      showToast('Đã ' + label + ' thành công.', 'success');
    } else {
      showToast('Lỗi: ' + (d.error || '?'), 'error');
      btn.disabled = false;
    }
  } catch(e) { showToast('Lỗi: ' + e.message, 'error'); btn.disabled = false; }
}

async function loadRevoked() {
  const tbody = document.getElementById('revoked-tbody');
  if (!tbody) return;
  tbody.innerHTML = '<tr class="loading-row"><td colspan="4"><div class="loading-pulse">⏳ Đang tải...</div></td></tr>';
  try {
    const r = await fetch(API + '/api/admin/revoked-list', { headers: { 'X-Admin-Token': TOKEN } });
    const d = await r.json();
    if (!d.keys?.length) {
      tbody.innerHTML = '<tr class="loading-row"><td colspan="4">Chưa có key nào bị thu hồi.</td></tr>';
    } else {
      tbody.innerHTML = d.keys.map((item, i) => {
        const sk = escHtml(item.key || '');
        const sr = escHtml(item.revokedAtVN || '');
        return \`<tr>
          <td class="td-num">\${i+1}</td>
          <td class="td-mono">\${sk}</td>
          <td class="td-muted">\${sr}</td>
          <td>
            <button class="act-btn act-copy" data-key="\${sk}" onclick="copyKeyStr(this.dataset.key, this)" title="Sao chép">
              <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
            </button>
          </td>
        </tr>\`;
      }).join('');
    }
    const cnt = document.getElementById('revoked-count');
    if (cnt) cnt.textContent = (d.keys?.length || 0) + ' key';
  } catch(e) {
    tbody.innerHTML = \`<tr class="loading-row"><td colspan="4">Lỗi: \${e.message}</td></tr>\`;
  }
}

async function verifyKey() {
  const input  = document.getElementById('verify-input');
  const result = document.getElementById('verify-result');
  const detail = document.getElementById('verify-detail');
  const key = input?.value?.trim();
  if (!key) { showResult(result, 'error', 'Nhập key cần kiểm tra'); return; }
  showResult(result, '', 'Đang kiểm tra...');
  try {
    const r = await fetch(API + '/api/validate-key', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ key }) });
    const d = await r.json();
    if (d.valid) {
      showResult(result, 'ok', 'Key hợp lệ');
      if (detail) {
        detail.style.display = 'block';
        const days = d.daysValid || 1;
        document.getElementById('vr-key').textContent    = key;
        document.getElementById('vr-tool').textContent   = d.tool || '?';
        document.getElementById('vr-days').textContent   = days > 1 ? days + ' ngày' : '1 ngày (mặc định)';
        document.getElementById('vr-expiry').textContent = d.expiresAt ? new Date(d.expiresAt).toLocaleString('vi-VN', { timeZone: 'Asia/Ho_Chi_Minh' }) : '?';
        const vrDevEl = document.getElementById('vr-devices');
        if (vrDevEl) {
          if (d.maxDevices !== undefined) {
            const maxLabel = d.maxDevices === 0 ? '∞ (không giới hạn)' : String(d.maxDevices);
            vrDevEl.textContent = (d.usedDevices ?? '?') + ' / ' + maxLabel + ' thiết bị';
          } else {
            vrDevEl.textContent = 'Không giới hạn (key cũ)';
          }
        }
      }
    } else {
      showResult(result, 'error', (d.error || 'Key không hợp lệ'));
      if (detail) detail.style.display = 'none';
    }
  } catch(e) { showResult(result, 'error', 'Lỗi kết nối: ' + e.message); }
}

function showResult(el, cls, msg) {
  if (!el) return;
  el.className = 'result' + (cls ? ' ' + cls : '');
  el.textContent = msg;
}

function showToast(msg, type = 'info') {
  const el = document.getElementById('toast');
  if (!el) return;
  el.textContent = msg;
  el.className = 'toast toast-' + type + ' toast-show';
  clearTimeout(el._t);
  el._t = setTimeout(() => { el.className = 'toast'; }, 3200);
}

`;
}

function adminLoginHtml(errMsg) {
  const err = String(errMsg || '').replace(/[&<>"']/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
  return `<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WynDev Admin — Đăng nhập</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#06060c;color:#f0f0f8;font-family:-apple-system,BlinkMacSystemFont,'SF Pro Display','Segoe UI',sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px;overflow:hidden}
body::before{content:'';position:fixed;inset:0;background:radial-gradient(ellipse 80% 60% at 50% 20%,rgba(99,102,241,.18) 0%,transparent 60%),radial-gradient(ellipse 50% 40% at 20% 90%,rgba(168,85,247,.14) 0%,transparent 60%),radial-gradient(ellipse 50% 40% at 90% 80%,rgba(34,211,238,.10) 0%,transparent 60%);pointer-events:none;animation:bg 18s ease-in-out infinite alternate}
@keyframes bg{from{transform:translate3d(0,0,0)}to{transform:translate3d(0,-12px,0)}}
.card{position:relative;background:rgba(20,20,32,.55);backdrop-filter:blur(28px) saturate(180%);-webkit-backdrop-filter:blur(28px) saturate(180%);border:1px solid rgba(255,255,255,.08);border-radius:24px;padding:40px 36px 32px;max-width:400px;width:100%;box-shadow:0 30px 80px -20px rgba(0,0,0,.6),inset 0 1px 0 rgba(255,255,255,.06)}
.logo{width:64px;height:64px;border-radius:16px;background:linear-gradient(135deg,#6366f1,#a855f7,#22d3ee);display:flex;align-items:center;justify-content:center;font-weight:900;font-size:26px;color:#fff;margin:0 auto 18px;box-shadow:0 14px 32px -10px rgba(99,102,241,.55);letter-spacing:-1px}
h1{font-size:22px;font-weight:800;text-align:center;background:linear-gradient(135deg,#fff,#c7d2fe);-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:6px;letter-spacing:-.5px}
.sub{text-align:center;color:rgba(255,255,255,.42);font-size:13px;margin-bottom:28px}
form{display:flex;flex-direction:column;gap:14px}
.field{position:relative}
input[type=password],input[type=text]{width:100%;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.08);color:#fff;font-size:14px;padding:14px 44px 14px 16px;border-radius:12px;outline:none;transition:.2s;font-family:inherit}
input:focus{border-color:rgba(99,102,241,.55);background:rgba(99,102,241,.06);box-shadow:0 0 0 3px rgba(99,102,241,.18)}
input::placeholder{color:rgba(255,255,255,.28)}
.toggle{position:absolute;right:10px;top:50%;transform:translateY(-50%);background:none;border:none;color:rgba(255,255,255,.45);cursor:pointer;padding:8px;border-radius:8px;font-size:13px}
.toggle:hover{color:#fff;background:rgba(255,255,255,.06)}
button.submit{width:100%;background:linear-gradient(135deg,#6366f1,#a855f7);color:#fff;font-weight:700;font-size:14px;padding:14px;border-radius:12px;border:none;cursor:pointer;transition:.2s;letter-spacing:.3px;margin-top:6px;box-shadow:0 10px 26px -6px rgba(99,102,241,.5)}
button.submit:hover{transform:translateY(-1px);box-shadow:0 14px 30px -6px rgba(168,85,247,.55)}
button.submit:active{transform:translateY(0)}
.err{background:rgba(248,113,113,.08);border:1px solid rgba(248,113,113,.25);color:#fca5a5;padding:10px 14px;border-radius:10px;font-size:12.5px;text-align:center;display:${err ? 'block' : 'none'}}
.foot{margin-top:22px;text-align:center;color:rgba(255,255,255,.32);font-size:11.5px}
.foot a{color:rgba(129,140,248,.85);text-decoration:none}
.shake{animation:shake .4s ease}
@keyframes shake{0%,100%{transform:translateX(0)}25%{transform:translateX(-8px)}75%{transform:translateX(8px)}}
</style>
</head>
<body>
<div class="card${err ? ' shake' : ''}">
  <div class="logo">WD</div>
  <h1>WynDev Admin</h1>
  <div class="sub">Đăng nhập để vào bảng điều khiển</div>
  <form method="POST" action="/admin/login" autocomplete="off">
    <div class="err">${err}</div>
    <div class="field">
      <input id="pw" name="password" type="password" placeholder="Mật khẩu admin" required autofocus>
      <button type="button" class="toggle" onclick="(()=>{const i=document.getElementById('pw');i.type=i.type==='password'?'text':'password';})()">Hiện</button>
    </div>
    <button type="submit" class="submit">Đăng nhập</button>
  </form>
  <div class="foot">WynDev Auto · Secure Admin Panel</div>
</div>
</body>
</html>`;
}

function adminHtml(token, workerOrigin) {
  const UNAME_H = '8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918';
  const PASSW_H = '0f6c52e5e8b8ee29830e3ae9af84b9f34f99de7ae64f46b5e4ede7b8d20675a4';

  return `<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WynDev Admin Console</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Google+Sans:wght@400;500;600;700&family=Google+Sans+Text:wght@400;500;600&family=Roboto+Mono:wght@400;500&display=swap">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Material+Symbols+Rounded:opsz,wght,FILL,GRAD@20..48,300..700,0..1,-25..200&display=block">
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent}
html,body{-webkit-tap-highlight-color:transparent;-webkit-touch-callout:none}
button,a,[role=button],.sb-link,.tab,.chip,.stat-card,.btn,.refresh-btn,.copy-btn{-webkit-tap-highlight-color:transparent;outline:none}
button,a,[role=button]{-webkit-user-select:none;user-select:none}

/* ====== Material 3-inspired tokens ====== */
:root{
  --bg:#0b0f17;
  --surface:#11161f;
  --surface-2:#161c27;
  --surface-3:#1c2330;
  --surface-4:#212a39;
  --outline:rgba(255,255,255,.08);
  --outline-2:rgba(255,255,255,.14);
  --txt:#e7ecf3;
  --txt2:rgba(231,236,243,.66);
  --txt3:rgba(231,236,243,.42);
  --txt4:rgba(231,236,243,.22);

  /* Google brand-ish palette */
  --g-blue:#4f8df5;
  --g-blue-h:#82aaff;
  --g-blue-a:rgba(79,141,245,.14);
  --g-green:#34a853;
  --g-green-a:rgba(52,168,83,.14);
  --g-yellow:#fbbc05;
  --g-yellow-a:rgba(251,188,5,.14);
  --g-red:#ea4335;
  --g-red-a:rgba(234,67,53,.14);
  --g-purple:#9c8cff;
  --g-purple-a:rgba(156,140,255,.14);
  --g-cyan:#22c1d6;
  --g-cyan-a:rgba(34,193,214,.14);
  --g-pink:#ff7ab6;

  /* Legacy aliases for existing CSS classes (badge-indigo, badge-violet, …) */
  --ind:var(--g-blue); --vio:var(--g-purple); --green:var(--g-green);
  --amber:var(--g-yellow); --red:var(--g-red); --cyan:var(--g-cyan);
  --ind-a:var(--g-blue-a); --vio-a:var(--g-purple-a); --green-a:var(--g-green-a);
  --amber-a:var(--g-yellow-a); --red-a:var(--g-red-a); --cyan-a:var(--g-cyan-a);
  --bg2:var(--surface); --bg3:var(--surface-2); --bg4:var(--surface-3);
  --bd:var(--outline); --bd2:var(--outline-2);

  --r-sm:10px; --r-md:14px; --r-lg:20px; --r-xl:28px;
  --elev-1:0 1px 0 rgba(255,255,255,.03), 0 4px 16px rgba(0,0,0,.35);
  --elev-2:0 1px 0 rgba(255,255,255,.04), 0 12px 36px rgba(0,0,0,.45);
  --font-display:'Google Sans','Inter','SF Pro Display',-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
  --font-text:'Google Sans Text','Inter','SF Pro Text',-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
  --font-mono:'Roboto Mono','SF Mono','JetBrains Mono','Menlo',monospace;
}

html,body{height:100%}
body{
  background:var(--bg);
  color:var(--txt);
  font-family:var(--font-text);
  font-size:13.5px;
  line-height:1.45;
  -webkit-font-smoothing:antialiased;
  text-rendering:optimizeLegibility;
  min-height:100vh;
}
body::before{
  content:'';position:fixed;inset:0;z-index:0;pointer-events:none;
  background:
    radial-gradient(900px 600px at 12% 8%, rgba(79,141,245,.10), transparent 60%),
    radial-gradient(800px 600px at 88% 96%, rgba(156,140,255,.07), transparent 55%),
    radial-gradient(700px 500px at 50% 110%, rgba(52,168,83,.05), transparent 60%);
}

/* ====== Material Symbols helper ====== */
.mi{
  font-family:'Material Symbols Rounded';
  font-weight:400;font-style:normal;
  font-size:20px;line-height:1;display:inline-flex;align-items:center;justify-content:center;
  font-variation-settings:'FILL' 0,'wght' 400,'GRAD' 0,'opsz' 24;
  vertical-align:middle;
  -webkit-font-feature-settings:'liga';
  font-feature-settings:'liga';
  -webkit-font-smoothing:antialiased;
  user-select:none;
}
.mi.fill{font-variation-settings:'FILL' 1,'wght' 500,'GRAD' 0,'opsz' 24}
.mi.sm{font-size:16px}
.mi.lg{font-size:24px}
.mi.xl{font-size:32px}

/* ====== Login overlay ====== */
#login-overlay{position:fixed;inset:0;z-index:9999;display:flex;align-items:center;justify-content:center;background:rgba(11,15,23,.94);backdrop-filter:blur(22px) saturate(140%);-webkit-backdrop-filter:blur(22px) saturate(140%);padding:24px}
.login-card{width:100%;max-width:400px;background:var(--surface);border:1px solid var(--outline);border-radius:var(--r-xl);overflow:hidden;box-shadow:var(--elev-2);animation:loginFadeUp .42s cubic-bezier(.2,.7,.2,1)}
@keyframes loginFadeUp{from{opacity:0;transform:translateY(18px) scale(.97)}to{opacity:1;transform:none}}
@keyframes shake{0%,100%{transform:translateX(0)}20%,60%{transform:translateX(-6px)}40%,80%{transform:translateX(6px)}}
@keyframes spin{to{transform:rotate(360deg)}}
.login-header{padding:32px 28px 22px;text-align:center;border-bottom:1px solid var(--outline);background:linear-gradient(180deg,rgba(79,141,245,.10),transparent)}
.login-logo{width:60px;height:60px;border-radius:18px;background:conic-gradient(from 220deg,var(--g-blue),var(--g-green),var(--g-yellow),var(--g-red),var(--g-blue));display:flex;align-items:center;justify-content:center;margin:0 auto 14px;box-shadow:0 10px 28px -8px rgba(79,141,245,.55)}
.login-logo .mi{color:#fff;font-size:30px;font-variation-settings:'FILL' 1,'wght' 600,'GRAD' 0,'opsz' 32}
.login-title{font-family:var(--font-display);font-size:21px;font-weight:600;color:var(--txt);letter-spacing:-.3px}
.login-sub{font-size:12.5px;color:var(--txt3);margin-top:6px}
.login-body{padding:24px 28px 26px}
.login-field{margin-bottom:14px}
.login-label{font-size:11px;font-weight:500;color:var(--txt3);margin-bottom:6px;display:block;letter-spacing:.2px}
.login-input{width:100%;padding:13px 16px;background:var(--surface-2);border:1.5px solid var(--outline);border-radius:12px;color:var(--txt);font-size:14px;outline:none;transition:border-color .18s,background .18s;font-family:inherit}
.login-input:focus{border-color:var(--g-blue);background:var(--surface-3)}
.login-btn{width:100%;padding:13px;background:var(--g-blue);border:none;border-radius:12px;color:#fff;font-size:14px;font-weight:600;cursor:pointer;transition:filter .15s,transform .12s;margin-top:6px;display:flex;align-items:center;justify-content:center;gap:8px;font-family:var(--font-display)}
.login-btn:hover{filter:brightness(1.08)}.login-btn:active{transform:scale(.98)}.login-btn:disabled{opacity:.5;cursor:not-allowed}
.login-spinner{display:inline-block;width:14px;height:14px;border:2px solid rgba(255,255,255,.3);border-top-color:#fff;border-radius:50%;animation:spin .7s linear infinite}
.login-error{font-size:12px;color:var(--g-red);background:var(--g-red-a);border:1px solid rgba(234,67,53,.28);border-radius:10px;padding:10px 13px;margin-top:13px;display:none;text-align:center;font-weight:500}
.login-footer{font-size:11px;color:var(--txt4);text-align:center;margin-top:18px}
.login-shake{animation:shake .4s ease}

/* ====== Layout ====== */
.layout{display:flex;min-height:100vh;position:relative;z-index:1}
.sidebar{width:248px;background:var(--surface);border-right:1px solid var(--outline);display:flex;flex-direction:column;position:sticky;top:0;height:100vh;overflow-y:auto;flex-shrink:0}
.sb-brand{padding:22px 20px 18px;border-bottom:1px solid var(--outline);display:flex;align-items:center;gap:12px}
.sb-logo{width:42px;height:42px;border-radius:12px;background:conic-gradient(from 220deg,var(--g-blue),var(--g-green),var(--g-yellow),var(--g-red),var(--g-blue));display:flex;align-items:center;justify-content:center;flex-shrink:0;box-shadow:0 6px 16px -6px rgba(79,141,245,.5)}
.sb-logo .mi{color:#fff;font-size:22px;font-variation-settings:'FILL' 1,'wght' 600,'GRAD' 0,'opsz' 24}
.sb-brandtext{min-width:0}
.sb-title{font-family:var(--font-display);font-size:15px;font-weight:600;color:var(--txt);letter-spacing:-.2px}
.sb-sub{font-size:11px;color:var(--txt3);margin-top:2px}
.sb-nav{padding:14px 10px;flex:1}
.sb-section{font-size:10.5px;color:var(--txt4);text-transform:uppercase;letter-spacing:1px;font-weight:600;padding:14px 12px 6px}
.sb-link{display:flex;align-items:center;gap:12px;width:100%;padding:10px 12px;background:none;border:none;border-radius:12px;color:var(--txt2);font-size:13.5px;cursor:pointer;text-align:left;text-decoration:none;transition:background .16s,color .16s;margin-bottom:2px;font-family:var(--font-text);font-weight:500;letter-spacing:.05px}
.sb-link:hover{background:var(--surface-2);color:var(--txt)}
.sb-link.active{background:var(--g-blue-a);color:var(--g-blue-h)}
.sb-link.active .mi{color:var(--g-blue-h);font-variation-settings:'FILL' 1,'wght' 500,'GRAD' 0,'opsz' 24}
.sb-icon{font-size:14px;flex-shrink:0;width:20px;text-align:center}
.sb-link .mi{font-size:20px;color:var(--txt3);transition:color .16s}
.sb-link:hover .mi{color:var(--txt2)}
.sb-bottom{padding:14px;border-top:1px solid var(--outline)}
.sb-logout{display:flex;align-items:center;justify-content:center;gap:8px;width:100%;padding:11px 14px;background:transparent;border:1px solid rgba(234,67,53,.28);border-radius:12px;color:var(--g-red);font-size:12.5px;cursor:pointer;transition:background .16s;font-family:var(--font-display);font-weight:500}
.sb-logout:hover{background:var(--g-red-a)}
.sb-logout .mi{font-size:18px}

.main{flex:1;padding:32px 36px;max-width:1140px;overflow-x:hidden}
@media(max-width:980px){.main{padding:22px;max-width:100%}}

/* ====== Page header ====== */
.page-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:24px;gap:14px;flex-wrap:wrap}
.page-title{font-family:var(--font-display);font-size:24px;font-weight:600;color:var(--txt);letter-spacing:-.4px;display:flex;align-items:center;gap:10px}
.page-title .mi{font-size:26px;color:var(--g-blue-h)}
.page-sub{font-size:12.5px;color:var(--txt3);margin-top:4px}

/* ====== Stat cards ====== */
.cards-row{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:22px}
.stat-card{background:var(--surface);border:1px solid var(--outline);border-radius:var(--r-md);padding:18px 16px;position:relative;overflow:hidden;transition:border-color .2s,transform .2s,background .2s}
.stat-card:hover{border-color:var(--outline-2);background:var(--surface-2);transform:translateY(-1px)}
.stat-card .stat-head{display:flex;align-items:center;gap:8px;margin-bottom:12px}
.stat-card .stat-icon{width:32px;height:32px;border-radius:10px;display:flex;align-items:center;justify-content:center;background:var(--g-blue-a);color:var(--g-blue-h);flex-shrink:0}
.stat-card .stat-icon .mi{font-size:18px}
.stat-label{font-size:11.5px;color:var(--txt2);font-weight:500;letter-spacing:.1px}
.stat-value{font-family:var(--font-display);font-size:26px;font-weight:600;color:var(--txt);margin-bottom:4px;line-height:1.1;letter-spacing:-.4px}
.stat-sub{font-size:11px;color:var(--txt3)}
.stat-value.cu{display:inline-block;will-change:contents}

.stat-card.accent-ind  .stat-icon{background:var(--g-blue-a);color:var(--g-blue-h)}
.stat-card.accent-vio  .stat-icon{background:var(--g-purple-a);color:var(--g-purple)}
.stat-card.accent-green .stat-icon{background:var(--g-green-a);color:var(--g-green)}
.stat-card.accent-amber .stat-icon{background:var(--g-yellow-a);color:var(--g-yellow)}
.stat-card.accent-red  .stat-icon{background:var(--g-red-a);color:var(--g-red)}
.stat-card.accent-cyan .stat-icon{background:var(--g-cyan-a);color:var(--g-cyan)}

/* ====== Section ====== */
.section{background:var(--surface);border:1px solid var(--outline);border-radius:var(--r-lg);margin-bottom:18px;overflow:hidden}
.section-head{display:flex;align-items:center;justify-content:space-between;padding:16px 22px;border-bottom:1px solid var(--outline);gap:12px;flex-wrap:wrap}
.section-head-title{font-family:var(--font-display);font-size:14.5px;font-weight:600;color:var(--txt);display:flex;align-items:center;gap:10px}
.section-head-title .mi{font-size:20px;color:var(--g-blue-h)}
.section-body{padding:22px}

/* ====== Dashboard grid ====== */
.dash-grid{display:grid;grid-template-columns:1.55fr 1fr;gap:18px;margin-bottom:18px}
@media(max-width:980px){.dash-grid{grid-template-columns:1fr}}
.chart-legend{display:flex;gap:14px;font-size:11.5px;color:var(--txt2);align-items:center}
.chart-legend i.lg{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:6px;vertical-align:middle}
.lg-ind{background:var(--g-blue)}.lg-vio{background:var(--g-purple)}.lg-cyan{background:var(--g-cyan)}
.chart-host{position:relative;width:100%;height:240px;background:var(--surface-2);border-radius:14px;padding:14px;overflow:hidden;border:1px solid var(--outline)}
.chart-host svg{width:100%;height:100%;display:block;overflow:visible}
.chart-empty{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;color:var(--txt3);font-size:12.5px}
.chart-host .grid-line{stroke:rgba(255,255,255,.05);stroke-width:1}
.chart-host .axis-lbl{fill:var(--txt3);font-size:10px;font-family:var(--font-mono)}
.chart-host .area{opacity:.16}
.chart-host .line{fill:none;stroke-width:2.2;stroke-linejoin:round;stroke-linecap:round}
.chart-host circle.pt{stroke:var(--surface-2);stroke-width:2}
.chart-host .tip{position:absolute;background:var(--surface-4);border:1px solid var(--outline-2);color:#fff;padding:8px 11px;border-radius:10px;font-size:11px;pointer-events:none;opacity:0;transition:opacity .15s;white-space:nowrap;z-index:5;box-shadow:var(--elev-1)}
.chart-host .tip.show{opacity:1}
.chart-host .tip b{color:var(--g-blue-h)}

.live-dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--g-green);margin-left:8px;vertical-align:middle;box-shadow:0 0 0 0 rgba(52,168,83,.55);animation:livePulse 1.6s infinite}
@keyframes livePulse{0%{box-shadow:0 0 0 0 rgba(52,168,83,.5)}70%{box-shadow:0 0 0 8px rgba(52,168,83,0)}100%{box-shadow:0 0 0 0 rgba(52,168,83,0)}}

.sec-feed{max-height:280px;overflow-y:auto;scrollbar-width:thin}
.sec-feed::-webkit-scrollbar{width:6px}
.sec-feed::-webkit-scrollbar-thumb{background:rgba(255,255,255,.08);border-radius:3px}
.sec-feed-row{display:grid;grid-template-columns:64px 1fr auto;gap:10px;align-items:start;padding:11px 18px;border-bottom:1px solid var(--outline);font-size:11.5px;transition:background .15s}
.sec-feed-row:hover{background:var(--surface-2)}
.sec-feed-row.new{animation:rowIn .35s ease}
@keyframes rowIn{from{background:var(--g-blue-a);transform:translateX(-6px)}to{background:transparent;transform:translateX(0)}}
.sec-feed-row .t{color:var(--txt3);font-size:10.5px;font-family:var(--font-mono);font-variant-numeric:tabular-nums}
.sec-feed-row .kind{font-weight:600;font-size:11px;letter-spacing:.2px;text-transform:uppercase;font-family:var(--font-mono)}
.sec-feed-row .kind.bad{color:var(--g-red)}
.sec-feed-row .kind.warn{color:var(--g-yellow)}
.sec-feed-row .kind.ok{color:var(--g-green)}
.sec-feed-row .kind.info{color:var(--g-cyan)}
.sec-feed-row .det{color:var(--txt2);font-size:11px;word-break:break-all;line-height:1.5;margin-top:4px}
.sec-feed-empty{padding:36px 18px;text-align:center;color:var(--txt3);font-size:12px}

/* ====== Duration / Filter chips (Material) ====== */
.dur-label{font-size:11px;font-weight:500;color:var(--txt3);margin-bottom:10px;letter-spacing:.1px}
.dur-selector{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}
.dur-btn{padding:7px 14px;border:1px solid var(--outline);border-radius:999px;background:transparent;color:var(--txt2);font-size:12px;font-weight:500;cursor:pointer;transition:all .18s;font-family:var(--font-display)}
.dur-btn:hover{border-color:var(--outline-2);background:var(--surface-2);color:var(--txt)}
.dur-btn.active{background:var(--g-blue-a);border-color:var(--g-blue);color:var(--g-blue-h)}
.dur-hidden{display:none}

.filter-row{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}
.filter-btn{padding:6px 14px;border:1px solid var(--outline);border-radius:999px;background:transparent;color:var(--txt2);font-size:12px;font-weight:500;cursor:pointer;transition:all .18s;font-family:var(--font-display);display:inline-flex;align-items:center;gap:6px}
.filter-btn:hover{border-color:var(--outline-2);background:var(--surface-2);color:var(--txt)}
.filter-btn.active{background:var(--g-blue-a);border-color:var(--g-blue);color:var(--g-blue-h)}
.filter-btn .mi{font-size:15px}

/* ====== Create cards ====== */
.create-grid{display:grid;grid-template-columns:1fr 1fr;gap:18px}
.create-icon{width:40px;height:40px;border-radius:12px;display:flex;align-items:center;justify-content:center;flex-shrink:0}
.create-icon .mi{font-size:22px;color:#fff;font-variation-settings:'FILL' 1,'wght' 500,'GRAD' 0,'opsz' 24}
.create-icon.noitu{background:linear-gradient(135deg,var(--g-blue),#3b6ddb)}
.create-icon.caro{background:linear-gradient(135deg,var(--g-purple),#7460e6)}
.create-title{font-family:var(--font-display);font-size:14.5px;font-weight:600;color:var(--txt)}
.create-badge{font-size:10.5px;font-weight:500;font-family:var(--font-mono);padding:3px 9px;border-radius:8px}
.create-desc{font-size:12.5px;color:var(--txt2);line-height:1.65;margin-bottom:18px}

/* ====== Buttons ====== */
.btn{padding:11px 22px;border:none;border-radius:999px;font-size:13px;font-weight:500;cursor:pointer;transition:filter .15s,transform .12s,box-shadow .15s;font-family:var(--font-display);display:inline-flex;align-items:center;justify-content:center;gap:8px;letter-spacing:.1px}
.btn .mi{font-size:18px}
.btn:hover{filter:brightness(1.08)}.btn:active{transform:scale(.98)}.btn:disabled{opacity:.5;cursor:not-allowed;filter:none}
.btn-noitu{background:var(--g-blue);color:#fff;box-shadow:0 4px 14px -4px rgba(79,141,245,.5);width:100%}
.btn-caro{background:var(--g-purple);color:#fff;box-shadow:0 4px 14px -4px rgba(156,140,255,.5);width:100%}
.btn-ghost{background:var(--surface-2);border:1px solid var(--outline);color:var(--txt)}
.btn-ghost:hover{background:var(--surface-3);border-color:var(--outline-2)}
.btn-danger{background:var(--g-red-a);border:1px solid rgba(234,67,53,.32);color:var(--g-red)}
.btn-danger:hover{background:rgba(234,67,53,.22)}
.btn-sm{padding:8px 16px;font-size:12px}
.justify-end{display:flex;justify-content:flex-end}

.refresh-btn{display:inline-flex;align-items:center;gap:6px;padding:8px 14px;background:var(--surface-2);border:1px solid var(--outline);border-radius:999px;color:var(--txt2);font-size:12px;cursor:pointer;transition:all .18s;font-family:var(--font-display);font-weight:500}
.refresh-btn:hover{border-color:var(--outline-2);background:var(--surface-3);color:var(--txt)}
.refresh-btn .mi{font-size:16px}
.refresh-btn:disabled{opacity:.4;cursor:not-allowed}

/* ====== Key result ====== */
.key-result{display:none;margin-top:18px;background:var(--surface-2);border:1px solid var(--g-blue-a);border-radius:16px;padding:18px}
.key-result.result-animate{animation:fadeSlideUp .28s ease}
@keyframes fadeSlideUp{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
.kr-label{font-size:11px;color:var(--txt3);font-weight:500;letter-spacing:.3px;text-transform:uppercase;margin-bottom:10px;display:flex;align-items:center;gap:6px}
.kr-label .mi{font-size:15px;color:var(--g-blue-h)}
.kr-key{font-family:var(--font-mono);font-size:14px;color:var(--txt);letter-spacing:1px;word-break:break-all;padding:12px 14px;background:var(--bg);border-radius:10px;border:1px solid var(--outline);margin-bottom:10px;font-weight:500}
.kr-meta{font-size:11.5px;color:var(--txt2);margin-bottom:14px;line-height:1.7}
.kr-meta b{color:var(--txt);font-weight:600}
.kr-copy{display:inline-flex;align-items:center;gap:7px;padding:8px 16px;background:var(--g-blue-a);border:1px solid rgba(79,141,245,.34);border-radius:999px;color:var(--g-blue-h);font-size:12px;font-weight:500;cursor:pointer;transition:background .18s;font-family:var(--font-display)}
.kr-copy:hover{background:rgba(79,141,245,.22)}
.kr-copy .mi{font-size:15px}

/* ====== Tables ====== */
.table-wrap{overflow-x:auto}
.keys-table{width:100%;border-collapse:collapse;font-size:12.5px}
.keys-table th{color:var(--txt3);font-weight:500;text-align:left;padding:11px 13px;border-bottom:1px solid var(--outline);font-size:10.5px;text-transform:uppercase;letter-spacing:.6px;white-space:nowrap;font-family:var(--font-display)}
.keys-table td{padding:11px 13px;border-bottom:1px solid rgba(255,255,255,.04);color:var(--txt2);vertical-align:middle}
.keys-table tr:last-child td{border-bottom:none}
.keys-table tr.key-row:hover td{background:var(--surface-2)}
.keys-table tr.multi-day td:first-child::after{content:'';display:inline-block;width:6px;height:6px;border-radius:50%;background:var(--g-cyan);margin-left:5px;vertical-align:middle}
.td-num{color:var(--txt3);font-size:11.5px;width:36px;font-family:var(--font-mono)}
.td-key{max-width:220px}
.key-mono{font-family:var(--font-mono);font-size:11.5px;color:var(--g-blue-h);word-break:break-all;font-weight:500}
.td-muted{color:var(--txt3);font-size:11.5px}
.td-mono{font-family:var(--font-mono);font-size:11.5px}
.loading-row td{text-align:center;padding:36px;color:var(--txt3);font-size:12.5px}
.loading-pulse{display:inline-flex;align-items:center;gap:8px}
.loading-pulse .mi{font-size:18px;color:var(--g-blue-h);animation:spin 1.4s linear infinite}

/* ====== Badges ====== */
.badge{display:inline-flex;align-items:center;gap:5px;padding:4px 10px;border-radius:999px;font-size:11px;font-weight:500;font-family:var(--font-display)}
.badge .mi{font-size:13px}
.badge-indigo{background:var(--g-blue-a);border:1px solid rgba(79,141,245,.26);color:var(--g-blue-h)}
.badge-violet{background:var(--g-purple-a);border:1px solid rgba(156,140,255,.26);color:#bfb4ff}
.badge-green{background:var(--g-green-a);border:1px solid rgba(52,168,83,.26);color:#6fd28b}
.badge-amber{background:var(--g-yellow-a);border:1px solid rgba(251,188,5,.26);color:#fbcf4a}
.badge-red{background:var(--g-red-a);border:1px solid rgba(234,67,53,.26);color:#f47e74}
.badge-cyan{background:var(--g-cyan-a);border:1px solid rgba(34,193,214,.26);color:#5cd6e3}
.status-dot{width:8px;height:8px;border-radius:50%;background:var(--g-green);box-shadow:0 0 0 3px rgba(52,168,83,.18);display:inline-block;flex-shrink:0}

/* ====== Action buttons ====== */
.action-row{display:flex;gap:6px;align-items:center}
.act-btn{display:inline-flex;align-items:center;justify-content:center;gap:5px;width:30px;height:30px;padding:0;border-radius:8px;font-size:11px;font-weight:500;cursor:pointer;font-family:var(--font-display);border:1px solid;transition:background .15s,transform .12s}
.act-btn .mi{font-size:16px}
.act-btn:hover{transform:translateY(-1px)}
.act-copy{background:var(--surface-2);border-color:var(--outline);color:var(--txt2)}
.act-copy:hover{background:var(--surface-3);color:var(--txt)}
.act-revoke{background:var(--g-red-a);border-color:rgba(234,67,53,.28);color:var(--g-red)}
.act-revoke:hover{background:rgba(234,67,53,.24)}
.act-warn{background:var(--g-yellow-a);border-color:rgba(251,188,5,.28);color:var(--g-yellow)}
.act-warn:hover{background:rgba(251,188,5,.24)}
.act-btn:disabled{opacity:.4;cursor:not-allowed;transform:none}

/* ====== Verify ====== */
.verify-form{display:flex;gap:10px;align-items:center;margin-bottom:14px}
.verify-input{flex:1;padding:13px 16px;background:var(--surface-2);border:1.5px solid var(--outline);border-radius:12px;color:var(--txt);font-size:13px;font-family:var(--font-mono);outline:none;transition:border-color .18s,background .18s;letter-spacing:.5px;font-weight:500}
.verify-input:focus{border-color:var(--g-blue);background:var(--surface-3)}
.result{min-height:16px;font-size:12.5px;font-weight:500;padding:11px 15px;border-radius:12px;display:none;font-family:var(--font-display)}
.result:not(:empty){display:flex;align-items:center;gap:8px}
.result.ok{background:var(--g-green-a);border:1px solid rgba(52,168,83,.28);color:#6fd28b}
.result.error{background:var(--g-red-a);border:1px solid rgba(234,67,53,.28);color:#f47e74}
.verify-detail{margin-top:18px;background:var(--surface-2);border:1px solid var(--outline);border-radius:14px;padding:6px 18px;display:none}
.vd-row{display:flex;align-items:center;justify-content:space-between;padding:13px 0;border-bottom:1px solid rgba(255,255,255,.05)}
.vd-row:last-child{border-bottom:none}
.vd-label{font-size:11.5px;color:var(--txt3);font-weight:500;letter-spacing:.2px}
.vd-val{font-size:12.5px;color:var(--txt);font-weight:500}

.spinner-sm{display:inline-block;width:12px;height:12px;border:2px solid rgba(255,255,255,.2);border-top-color:#fff;border-radius:50%;animation:spin .6s linear infinite}

/* ====== Toast (Material Snackbar) ====== */
.toast{position:fixed;bottom:24px;left:50%;transform:translate(-50%,80px);padding:13px 20px;border-radius:14px;font-size:13px;font-weight:500;color:#fff;z-index:9999;opacity:0;transition:transform .3s cubic-bezier(.2,.7,.2,1),opacity .3s;pointer-events:none;max-width:420px;display:flex;align-items:center;gap:10px;font-family:var(--font-display);box-shadow:var(--elev-2)}
.toast .mi{font-size:18px}
.toast-show{transform:translate(-50%,0);opacity:1}
.toast-success{background:#1f3a2a;border:1px solid rgba(52,168,83,.4);color:#a5dcb6}
.toast-error{background:#3a1f1c;border:1px solid rgba(234,67,53,.4);color:#f4a59c}
.toast-info{background:var(--surface-3);border:1px solid var(--outline-2);color:var(--txt)}

/* ====== Dev select ====== */
.dev-badge{display:inline-flex;align-items:center;padding:3px 10px;border-radius:999px;font-size:11px;font-weight:500;font-family:var(--font-mono);background:var(--g-cyan-a);color:#5cd6e3;border:1px solid rgba(34,193,214,.24)}
.dev-badge.dev-partial{background:var(--g-yellow-a);color:#fbcf4a;border-color:rgba(251,188,5,.24)}
.dev-badge.dev-full{background:var(--g-red-a);color:#f47e74;border-color:rgba(234,67,53,.24)}
.dev-quick-select{padding:7px 12px;background:var(--surface-2);border:1px solid var(--outline);border-radius:10px;color:var(--txt2);font-size:12px;cursor:pointer;outline:none;font-family:var(--font-display)}
.dev-quick-select:focus{border-color:var(--g-blue)}

/* ====== Misc ====== */
::-webkit-scrollbar{width:8px;height:8px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:rgba(255,255,255,.1);border-radius:4px}
::-webkit-scrollbar-thumb:hover{background:rgba(255,255,255,.18)}

.layer-label{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.8px;color:var(--txt3);margin:18px 0 10px;display:flex;align-items:center;gap:8px;font-family:var(--font-display)}
.layer-label .mi{font-size:16px;color:var(--g-blue-h)}

.info-card{background:var(--surface-2);border:1px solid var(--outline);border-radius:14px;padding:14px 18px;font-size:12px;color:var(--txt2);line-height:1.85}
.info-card b{color:var(--g-blue-h);font-weight:600}
.info-card code{background:var(--bg);padding:2px 7px;border-radius:6px;font-family:var(--font-mono);font-size:11px;color:var(--g-yellow)}

.mini-stat{background:var(--surface-2);border:1px solid var(--outline);border-radius:14px;padding:14px 16px}
.mini-stat .lbl{font-size:11px;font-weight:500;letter-spacing:.2px;color:var(--txt3);margin-bottom:6px}
.mini-stat .val{font-family:var(--font-display);font-size:24px;font-weight:600}
.mini-stat .sub{font-size:11px;color:var(--txt3);margin-top:3px}

@media(max-width:980px){.cards-row{grid-template-columns:repeat(2,1fr)}.create-grid{grid-template-columns:1fr}}
@media(max-width:640px){.layout{flex-direction:column}.sidebar{width:100%;height:auto;position:relative}.main{padding:18px}.cards-row{grid-template-columns:1fr 1fr}.create-grid{grid-template-columns:1fr}.page-title{font-size:20px}}

/* ════════════════ iOS-Native Create Key Page ════════════════ */
#page-create.ios-create{--ios-blue:#0a84ff;--ios-indigo:#5e5ce6;--ios-purple:#bf5af2;--ios-pink:#ff375f;--ios-teal:#64d2ff;--ios-green:#30d158;--ios-glass:rgba(255,255,255,.06);--ios-glass-2:rgba(255,255,255,.09);--ios-stroke:rgba(255,255,255,.10);--ios-stroke-2:rgba(255,255,255,.16);--ios-text:#f5f5f7;--ios-text-2:rgba(235,235,245,.62);--ios-text-3:rgba(235,235,245,.38)}
#page-create.ios-create .ios-hero{position:relative;border-radius:28px;padding:26px 28px;margin-bottom:22px;overflow:hidden;background:linear-gradient(135deg,rgba(10,132,255,.16),rgba(191,90,242,.14) 55%,rgba(100,210,255,.12));border:1px solid var(--ios-stroke);backdrop-filter:blur(28px) saturate(180%);-webkit-backdrop-filter:blur(28px) saturate(180%)}
#page-create.ios-create .ios-hero::before{content:"";position:absolute;inset:0;background:radial-gradient(circle at 18% 22%,rgba(10,132,255,.32),transparent 45%),radial-gradient(circle at 86% 78%,rgba(191,90,242,.28),transparent 50%);pointer-events:none;opacity:.7}
#page-create.ios-create .ios-hero-inner{position:relative;display:flex;align-items:center;gap:18px;flex-wrap:wrap}
#page-create.ios-create .ios-hero-badge{width:58px;height:58px;border-radius:18px;background:linear-gradient(135deg,#0a84ff,#5e5ce6);display:flex;align-items:center;justify-content:center;box-shadow:0 10px 30px -8px rgba(10,132,255,.6),inset 0 1px 0 rgba(255,255,255,.25);flex-shrink:0}
#page-create.ios-create .ios-hero-badge .mi{font-size:30px;color:#fff;font-variation-settings:'FILL' 1,'wght' 600}
#page-create.ios-create .ios-hero h2{font-family:var(--font-display);font-size:26px;font-weight:700;color:#fff;letter-spacing:-.4px;margin:0 0 4px;line-height:1.15}
#page-create.ios-create .ios-hero p{font-size:13.5px;color:rgba(235,235,245,.78);margin:0;max-width:560px;line-height:1.55}
#page-create.ios-create .ios-grid{display:grid;grid-template-columns:1fr 1fr;gap:22px}
#page-create.ios-create .ios-card{position:relative;border-radius:26px;background:linear-gradient(180deg,rgba(255,255,255,.05),rgba(255,255,255,.025));border:1px solid var(--ios-stroke);overflow:hidden;backdrop-filter:blur(24px) saturate(170%);-webkit-backdrop-filter:blur(24px) saturate(170%);box-shadow:0 1px 0 rgba(255,255,255,.04) inset,0 24px 48px -28px rgba(0,0,0,.7);transition:transform .25s cubic-bezier(.2,.8,.2,1),border-color .2s}
#page-create.ios-create .ios-card:hover{transform:translateY(-2px);border-color:var(--ios-stroke-2)}
#page-create.ios-create .ios-card.tone-noitu::before{content:"";position:absolute;inset:-1px -1px auto -1px;height:120px;background:radial-gradient(140% 100% at 0% 0%,rgba(10,132,255,.32),transparent 60%);pointer-events:none}
#page-create.ios-create .ios-card.tone-caro::before{content:"";position:absolute;inset:-1px -1px auto -1px;height:120px;background:radial-gradient(140% 100% at 100% 0%,rgba(191,90,242,.32),transparent 60%);pointer-events:none}
#page-create.ios-create .ios-card-head{position:relative;padding:22px 24px 14px;display:flex;align-items:center;gap:14px}
#page-create.ios-create .ios-app-icon{width:52px;height:52px;border-radius:16px;display:flex;align-items:center;justify-content:center;flex-shrink:0;box-shadow:0 8px 22px -8px rgba(0,0,0,.55),inset 0 1px 0 rgba(255,255,255,.28)}
#page-create.ios-create .ios-app-icon .mi{font-size:28px;color:#fff;font-variation-settings:'FILL' 1,'wght' 600}
#page-create.ios-create .ios-app-icon.noitu{background:linear-gradient(135deg,#0a84ff 0%,#5e5ce6 100%)}
#page-create.ios-create .ios-app-icon.caro{background:linear-gradient(135deg,#bf5af2 0%,#ff375f 100%)}
#page-create.ios-create .ios-card-title{font-family:var(--font-display);font-size:18px;font-weight:600;color:#fff;letter-spacing:-.2px;margin:0;line-height:1.2}
#page-create.ios-create .ios-card-sub{font-size:12px;color:var(--ios-text-3);margin-top:3px;font-family:var(--font-mono);letter-spacing:.4px}
#page-create.ios-create .ios-card-tag{margin-left:auto;font-size:10.5px;font-weight:600;font-family:var(--font-mono);padding:5px 10px;border-radius:999px;letter-spacing:.6px}
#page-create.ios-create .ios-card-tag.noitu{background:rgba(10,132,255,.18);color:#7cb6ff;border:1px solid rgba(10,132,255,.28)}
#page-create.ios-create .ios-card-tag.caro{background:rgba(191,90,242,.18);color:#dba0ff;border:1px solid rgba(191,90,242,.28)}
#page-create.ios-create .ios-card-body{position:relative;padding:6px 24px 24px}
#page-create.ios-create .ios-desc{font-size:13px;color:var(--ios-text-2);line-height:1.6;margin:6px 0 18px}
#page-create.ios-create .ios-row-label{display:flex;align-items:center;gap:8px;font-size:11.5px;font-weight:600;color:var(--ios-text-3);text-transform:uppercase;letter-spacing:.8px;margin:14px 0 10px}
#page-create.ios-create .ios-row-label .mi{font-size:14px;color:var(--ios-text-3)}
#page-create.ios-create .ios-seg{display:flex;flex-wrap:wrap;gap:6px;padding:5px;background:rgba(0,0,0,.28);border:1px solid var(--ios-stroke);border-radius:14px;backdrop-filter:blur(8px)}
#page-create.ios-create .ios-seg .dur-btn{flex:1 1 auto;min-width:0;padding:9px 12px;border:none;border-radius:10px;background:transparent;color:var(--ios-text-2);font-size:12.5px;font-weight:600;cursor:pointer;transition:all .22s cubic-bezier(.2,.8,.2,1);font-family:var(--font-display);letter-spacing:.1px;position:relative}
#page-create.ios-create .ios-seg .dur-btn:hover{color:#fff;background:rgba(255,255,255,.04)}
#page-create.ios-create .ios-seg .dur-btn.active{color:#fff;background:linear-gradient(180deg,rgba(255,255,255,.16),rgba(255,255,255,.08));box-shadow:0 4px 12px -4px rgba(0,0,0,.5),inset 0 1px 0 rgba(255,255,255,.22);transform:scale(1.01)}
#page-create.ios-create .ios-card.tone-noitu .ios-seg .dur-btn.active{background:linear-gradient(135deg,#0a84ff,#5e5ce6);box-shadow:0 6px 16px -4px rgba(10,132,255,.5),inset 0 1px 0 rgba(255,255,255,.25)}
#page-create.ios-create .ios-card.tone-caro .ios-seg .dur-btn.active{background:linear-gradient(135deg,#bf5af2,#ff375f);box-shadow:0 6px 16px -4px rgba(191,90,242,.5),inset 0 1px 0 rgba(255,255,255,.25)}
#page-create.ios-create .ios-cta{width:100%;margin-top:20px;padding:14px 22px;border:none;border-radius:16px;color:#fff;font-family:var(--font-display);font-size:15px;font-weight:600;letter-spacing:.1px;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:10px;transition:transform .14s cubic-bezier(.2,.8,.2,1),filter .18s,box-shadow .18s;position:relative;overflow:hidden}
#page-create.ios-create .ios-cta .mi{font-size:20px}
#page-create.ios-create .ios-cta::after{content:"";position:absolute;inset:0;background:linear-gradient(180deg,rgba(255,255,255,.18),transparent 60%);pointer-events:none;opacity:.9}
#page-create.ios-create .ios-cta.noitu{background:linear-gradient(135deg,#0a84ff 0%,#5e5ce6 100%);box-shadow:0 12px 28px -10px rgba(10,132,255,.65),inset 0 1px 0 rgba(255,255,255,.3)}
#page-create.ios-create .ios-cta.caro{background:linear-gradient(135deg,#bf5af2 0%,#ff375f 100%);box-shadow:0 12px 28px -10px rgba(191,90,242,.6),inset 0 1px 0 rgba(255,255,255,.3)}
#page-create.ios-create .ios-cta:hover{filter:brightness(1.06)}
#page-create.ios-create .ios-cta:active{transform:scale(.985)}
#page-create.ios-create .ios-cta:disabled{opacity:.6;cursor:not-allowed;filter:saturate(.6)}
#page-create.ios-create .key-result{display:none;margin-top:18px;padding:0;background:transparent;border:none;border-radius:0}
#page-create.ios-create .key-result[style*="block"],#page-create.ios-create .key-result.result-animate{display:block}
#page-create.ios-create .ios-result{border-radius:20px;padding:18px 18px 16px;background:linear-gradient(180deg,rgba(48,209,88,.10),rgba(48,209,88,.04));border:1px solid rgba(48,209,88,.32);box-shadow:inset 0 1px 0 rgba(255,255,255,.06);position:relative;overflow:hidden}
#page-create.ios-create .ios-result::before{content:"";position:absolute;top:-30px;right:0;width:110px;height:110px;border-radius:50%;background:radial-gradient(circle,rgba(48,209,88,.22),transparent 70%);pointer-events:none}
#page-create.ios-create .ios-result .kr-label{position:relative;font-size:11px;color:#30d158;font-weight:700;letter-spacing:.6px;text-transform:uppercase;margin-bottom:10px;display:flex;align-items:center;gap:7px}
#page-create.ios-create .ios-result .kr-label .mi{font-size:18px;color:#30d158;font-variation-settings:'FILL' 1,'wght' 700}
#page-create.ios-create .ios-result .kr-key{position:relative;font-family:var(--font-mono);font-size:13.5px;color:#fff;letter-spacing:.6px;word-break:break-all;padding:14px 16px;background:rgba(0,0,0,.42);border-radius:14px;border:1px solid rgba(255,255,255,.08);margin-bottom:12px;font-weight:600;line-height:1.45}
#page-create.ios-create .ios-result .kr-meta{position:relative;font-size:12px;color:var(--ios-text-2);margin-bottom:14px;line-height:1.7;display:grid;gap:4px}
#page-create.ios-create .ios-result .kr-meta b{color:#fff;font-weight:600}
#page-create.ios-create .ios-result .kr-copy{position:relative;display:inline-flex;align-items:center;gap:8px;padding:10px 18px;background:linear-gradient(135deg,#30d158,#27a447);border:none;border-radius:999px;color:#fff;font-size:12.5px;font-weight:600;cursor:pointer;transition:transform .14s,filter .18s;font-family:var(--font-display);box-shadow:0 8px 20px -8px rgba(48,209,88,.6),inset 0 1px 0 rgba(255,255,255,.25)}
#page-create.ios-create .ios-result .kr-copy:hover{filter:brightness(1.08)}
#page-create.ios-create .ios-result .kr-copy:active{transform:scale(.97)}
#page-create.ios-create .ios-result .kr-copy .mi{font-size:16px}
@media(max-width:980px){#page-create.ios-create .ios-grid{grid-template-columns:1fr}}
@media(max-width:640px){#page-create.ios-create .ios-hero{padding:20px 18px;border-radius:22px}#page-create.ios-create .ios-hero h2{font-size:22px}#page-create.ios-create .ios-hero-badge{width:48px;height:48px;border-radius:14px}#page-create.ios-create .ios-card{border-radius:22px}#page-create.ios-create .ios-card-head{padding:18px 18px 12px}#page-create.ios-create .ios-card-body{padding:4px 18px 20px}#page-create.ios-create .ios-app-icon{width:44px;height:44px;border-radius:13px}#page-create.ios-create .ios-app-icon .mi{font-size:24px}#page-create.ios-create .ios-card-title{font-size:16px}#page-create.ios-create .ios-seg{gap:4px;padding:4px}#page-create.ios-create .ios-seg .dur-btn{padding:8px 10px;font-size:12px}#page-create.ios-create .ios-cta{padding:13px 18px;font-size:14px;border-radius:14px}}
</style>
</head>
<body>

<!-- ── Login Overlay ─────────────────────────────────────────── -->
<div id="login-overlay">
  <div class="login-card" id="login-card">
    <div class="login-header">
      <div class="login-logo"><span class="mi">admin_panel_settings</span></div>
      <div class="login-title">WynDev Admin Console</div>
      <div class="login-sub">Đăng nhập để quản lý key server</div>
    </div>
    <div class="login-body">
      <div class="login-field">
        <label class="login-label" for="l-user">Tên đăng nhập</label>
        <input class="login-input" id="l-user" type="text" autocomplete="username" placeholder="admin" spellcheck="false">
      </div>
      <div class="login-field">
        <label class="login-label" for="l-pass">Mật khẩu</label>
        <input class="login-input" id="l-pass" type="password" autocomplete="current-password" placeholder="••••••••••">
      </div>
      <button class="login-btn" id="login-btn" onclick="doLogin()"><span class="mi sm">login</span> Đăng nhập</button>
      <div class="login-error" id="login-error">Sai tên đăng nhập hoặc mật khẩu</div>
      <div class="login-footer">WynDev Key Server v7.0 · @wynd2k</div>
    </div>
  </div>
</div>

<!-- ── Admin Panel ───────────────────────────────────────────── -->
<div class="layout">
  <aside class="sidebar">
    <div class="sb-brand">
      <div class="sb-logo"><span class="mi">workspace_premium</span></div>
      <div class="sb-brandtext">
        <div class="sb-title">WynDev Admin</div>
        <div class="sb-sub">Console v7.0</div>
      </div>
    </div>
    <nav class="sb-nav">
      <div class="sb-section">Quản lý</div>
      <button class="sb-link active" onclick="showPage('dashboard')" id="nav-dashboard"><span class="mi">space_dashboard</span> Dashboard</button>
      <button class="sb-link" onclick="showPage('create')"    id="nav-create"><span class="mi">vpn_key</span> Tạo Key</button>
      <button class="sb-link" onclick="showPage('keys')"      id="nav-keys"><span class="mi">list_alt</span> Danh Sách Key</button>
      <button class="sb-link" onclick="showPage('revoked')"   id="nav-revoked"><span class="mi">block</span> Key Bị Thu Hồi</button>
      <button class="sb-link" onclick="showPage('bypass')"    id="nav-bypass"><span class="mi">link</span> Bypass Manager</button>
      <button class="sb-link" onclick="showPage('verify')"    id="nav-verify"><span class="mi">search</span> Xác Minh Key</button>
      <button class="sb-link" onclick="showPage('security')"  id="nav-security"><span class="mi">shield</span> Bảo Mật</button>
      <div class="sb-section">Hệ thống</div>
      <a class="sb-link" href="${workerOrigin}" target="_blank"><span class="mi">public</span> Trang tạo key</a>
      <a class="sb-link" href="https://t.me/wyndevtool" target="_blank"><span class="mi">chat</span> Kênh Telegram</a>
    </nav>
    <div class="sb-bottom">
      <button class="sb-logout" onclick="doLogout()"><span class="mi">logout</span> Đăng xuất</button>
    </div>
  </aside>

  <main class="main">

    <!-- ── Dashboard ──────────────────────────── -->
    <div id="page-dashboard">
      <div class="page-header">
        <div>
          <div class="page-title"><span class="mi fill">space_dashboard</span> Dashboard</div>
          <div class="page-sub">Tổng quan hệ thống WynDev Key Server</div>
        </div>
        <span class="badge badge-green"><span class="status-dot"></span> Đang hoạt động</span>
      </div>
      <div class="cards-row">
        <div class="stat-card accent-amber">
          <div class="stat-head"><div class="stat-icon"><span class="mi">schedule</span></div><div class="stat-label">Đặt lại sau</div></div>
          <div class="stat-value" style="font-size:22px;color:var(--g-yellow)"><span id="midnight-countdown">--:--:--</span></div>
          <div class="stat-sub">Key 1-day hết hạn lúc 00:00 VN</div>
        </div>
        <div class="stat-card accent-ind">
          <div class="stat-head"><div class="stat-icon"><span class="mi">list_alt</span></div><div class="stat-label">Keys đang hoạt động</div></div>
          <div class="stat-value" id="stat-total">—</div>
          <div class="stat-sub">Chưa hết hạn <span id="stat-date"></span></div>
        </div>
        <div class="stat-card accent-vio">
          <div class="stat-head"><div class="stat-icon"><span class="mi">sports_esports</span></div><div class="stat-label">Noitu</div></div>
          <div class="stat-value" id="stat-noitu">—</div>
          <div class="stat-sub">WN- keys</div>
        </div>
        <div class="stat-card accent-cyan">
          <div class="stat-head"><div class="stat-icon"><span class="mi">grid_4x4</span></div><div class="stat-label">Caro</div></div>
          <div class="stat-value" id="stat-caro">—</div>
          <div class="stat-sub">WC- keys</div>
        </div>
        <div class="stat-card accent-green">
          <div class="stat-head"><div class="stat-icon"><span class="mi">supervisor_account</span></div><div class="stat-label">Admin / User</div></div>
          <div class="stat-value" style="font-size:22px"><span id="stat-admin">—</span> / <span id="stat-user">—</span></div>
          <div class="stat-sub">Nguồn tạo key</div>
        </div>
        <div class="stat-card accent-ind">
          <div class="stat-head"><div class="stat-icon"><span class="mi">link</span></div><div class="stat-label">IP Bypass xác thực</div></div>
          <div class="stat-value" id="stat-bypass">—</div>
          <div class="stat-sub">Hôm nay</div>
        </div>
        <div class="stat-card accent-amber">
          <div class="stat-head"><div class="stat-icon"><span class="mi">hourglass_top</span></div><div class="stat-label">IP đang chờ</div></div>
          <div class="stat-value" id="stat-pending">—</div>
          <div class="stat-sub">Chưa xác nhận</div>
        </div>
        <div class="stat-card accent-red">
          <div class="stat-head"><div class="stat-icon"><span class="mi">block</span></div><div class="stat-label">Key bị thu hồi</div></div>
          <div class="stat-value" id="stat-revoked">—</div>
          <div class="stat-sub">Vô hiệu hoá bởi Admin</div>
        </div>
        <div class="stat-card accent-cyan">
          <div class="stat-head"><div class="stat-icon"><span class="mi">devices</span></div><div class="stat-label">Key nhiều thiết bị</div></div>
          <div class="stat-value" id="stat-multidev">—</div>
          <div class="stat-sub">MaxDevices ≠ 1</div>
        </div>
      </div>

      <div class="dash-grid">
        <div class="section dash-chart">
          <div class="section-head">
            <div class="section-head-title"><span class="mi">show_chart</span> Key tạo 7 ngày qua</div>
            <div class="chart-legend">
              <span><i class="lg lg-ind"></i> Noitu</span>
              <span><i class="lg lg-vio"></i> Caro</span>
              <span><i class="lg lg-cyan"></i> Tổng</span>
            </div>
          </div>
          <div class="section-body" style="padding-top:14px">
            <div id="chart-host" class="chart-host">
              <div class="chart-empty">Đang tải biểu đồ…</div>
            </div>
          </div>
        </div>

        <div class="section dash-feed">
          <div class="section-head">
            <div class="section-head-title">
              <span class="mi">shield</span> Sự kiện bảo mật <span class="live-dot" title="Cập nhật mỗi 5s"></span>
            </div>
            <button class="refresh-btn" onclick="loadDashboard()" title="Tải lại"><span class="mi">refresh</span></button>
          </div>
          <div class="section-body" style="padding:0">
            <div id="dash-sec-feed" class="sec-feed">
              <div class="sec-feed-empty">Đang tải…</div>
            </div>
          </div>
        </div>
      </div>

      <div class="section">
        <div class="section-head">
          <div class="section-head-title"><span class="mi">bolt</span> Tạo nhanh</div>
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <span style="font-size:11.5px;color:var(--txt3)">Thời hạn:</span>
            <select id="dash-days" class="dev-quick-select">
              <option value="1">1 Ngày</option>
              <option value="3">3 Ngày</option>
              <option value="7">7 Ngày</option>
              <option value="14">14 Ngày</option>
              <option value="30">30 Ngày</option>
            </select>
            <span style="font-size:11.5px;color:var(--txt3)">Thiết bị:</span>
            <select id="dash-devices" class="dev-quick-select">
              <option value="1">1 máy</option>
              <option value="5">5 máy</option>
              <option value="10">10 máy</option>
              <option value="25">25 máy</option>
              <option value="50">50 máy</option>
              <option value="100">100 máy</option>
              <option value="0">∞ Không giới hạn</option>
            </select>
          </div>
        </div>
        <div class="section-body">
          <div style="display:flex;gap:12px;margin-bottom:16px;flex-wrap:wrap">
            <button class="btn btn-noitu" id="gen-btn-noitu" data-label="Tạo Noitu (WN-)" onclick="genKeyQuick('noitu')"><span class="mi">sports_esports</span> Tạo Key Noitu (WN-)</button>
            <button class="btn btn-caro"  id="gen-btn-caro"  data-label="Tạo Caro (WC-)"  onclick="genKeyQuick('caro')"><span class="mi">grid_4x4</span> Tạo Key Caro (WC-)</button>
          </div>
          <div class="key-result" id="noitu-key-result" style="display:none">
            <div class="kr-label"><span class="mi">key_vertical</span> Key vừa tạo</div>
            <div class="kr-key" id="noitu-kr-key"></div>
            <div class="kr-meta" id="noitu-kr-meta"></div>
            <button class="kr-copy" id="noitu-kr-copy" onclick="copyResult('noitu')"><span class="mi">content_copy</span> Sao chép key</button>
          </div>
          <div class="key-result" id="caro-key-result" style="display:none">
            <div class="kr-label"><span class="mi">key_vertical</span> Key vừa tạo</div>
            <div class="kr-key" id="caro-kr-key"></div>
            <div class="kr-meta" id="caro-kr-meta"></div>
            <button class="kr-copy" id="caro-kr-copy" onclick="copyResult('caro')"><span class="mi">content_copy</span> Sao chép key</button>
          </div>
          <div class="key-result" id="dash-key-result" style="display:none">
            <div class="kr-label"><span class="mi">key_vertical</span> Key vừa tạo</div>
            <div class="kr-key" id="dash-kr-key"></div>
            <div class="kr-meta" id="dash-kr-meta"></div>
            <button class="kr-copy" id="dash-kr-copy" onclick="copyResult('dash')"><span class="mi">content_copy</span> Sao chép</button>
          </div>
        </div>
      </div>
    </div>

    <!-- ── Create Key ─────────────────────────── -->
    <div id="page-create" class="ios-create" style="display:none">
      <div class="ios-hero">
        <div class="ios-hero-inner">
          <div class="ios-hero-badge"><span class="mi">vpn_key</span></div>
          <div>
            <h2>Tạo Key</h2>
            <p>Sinh key admin cho ToolAutoNoitu / ToolAutoCaro. Chọn thời hạn và số thiết bị, key sẽ được phát hành tức thì và đồng bộ vào hệ thống audit.</p>
          </div>
        </div>
      </div>

      <div class="ios-grid">
        <!-- ── ToolAutoNoitu ────────────────────────────── -->
        <div class="ios-card tone-noitu">
          <div class="ios-card-head">
            <div class="ios-app-icon noitu"><span class="mi">sports_esports</span></div>
            <div>
              <div class="ios-card-title">ToolAutoNoitu</div>
              <div class="ios-card-sub">Nối từ tự động · Vua T.Việt</div>
            </div>
            <span class="ios-card-tag noitu">WN-</span>
          </div>
          <div class="ios-card-body">
            <div class="ios-desc">Phát hành key bản quyền cho người dùng ToolAutoNoitu. Tự động ký HMAC, ghi log thiết bị và đồng bộ trạng thái thời gian thực.</div>

            <div class="ios-row-label"><span class="mi">schedule</span> Thời hạn key</div>
            <div class="ios-seg" id="dur-noitu">
              <button class="dur-btn active" data-days="1"  onclick="selectDur('noitu',1,this)">1 Ngày</button>
              <button class="dur-btn"        data-days="3"  onclick="selectDur('noitu',3,this)">3 Ngày</button>
              <button class="dur-btn"        data-days="7"  onclick="selectDur('noitu',7,this)">7 Ngày</button>
              <button class="dur-btn"        data-days="14" onclick="selectDur('noitu',14,this)">14 Ngày</button>
              <button class="dur-btn"        data-days="30" onclick="selectDur('noitu',30,this)">30 Ngày</button>
            </div>
            <input type="hidden" id="create-days-noitu" value="1">

            <div class="ios-row-label"><span class="mi">devices</span> Số thiết bị tối đa</div>
            <div class="ios-seg" id="dev-noitu">
              <button class="dur-btn active" data-dev="1"   onclick="selectDev('noitu',1,this)">1</button>
              <button class="dur-btn"        data-dev="5"   onclick="selectDev('noitu',5,this)">5</button>
              <button class="dur-btn"        data-dev="10"  onclick="selectDev('noitu',10,this)">10</button>
              <button class="dur-btn"        data-dev="25"  onclick="selectDev('noitu',25,this)">25</button>
              <button class="dur-btn"        data-dev="50"  onclick="selectDev('noitu',50,this)">50</button>
              <button class="dur-btn"        data-dev="100" onclick="selectDev('noitu',100,this)">100</button>
              <button class="dur-btn"        data-dev="0"   onclick="selectDev('noitu',0,this)">∞</button>
            </div>
            <input type="hidden" id="create-devices-noitu" value="1">

            <button class="ios-cta noitu" id="gen-btn-noitu2" data-label="Tạo Key Noitu" onclick="genKey('noitu')">
              <span class="mi">auto_awesome</span> Tạo Key Noitu
            </button>

            <div class="key-result" id="noitu-key-result2">
              <div class="ios-result">
                <div class="kr-label"><span class="mi">check_circle</span> Key đã phát hành</div>
                <div class="kr-key" id="noitu-kr-key2"></div>
                <div class="kr-meta" id="noitu-kr-meta2"></div>
                <button class="kr-copy" onclick="copyKr('noitu2')"><span class="mi">content_copy</span> Sao chép key</button>
              </div>
            </div>
          </div>
        </div>

        <!-- ── ToolAutoCaro ─────────────────────────────── -->
        <div class="ios-card tone-caro">
          <div class="ios-card-head">
            <div class="ios-app-icon caro"><span class="mi">grid_4x4</span></div>
            <div>
              <div class="ios-card-title">ToolAutoCaro</div>
              <div class="ios-card-sub">AI Caro · VCF/VCT deep search</div>
            </div>
            <span class="ios-card-tag caro">WC-</span>
          </div>
          <div class="ios-card-body">
            <div class="ios-desc">Phát hành key cho người dùng ToolAutoCaro. Bộ não AI cấp cao nhất với thuật toán null-move + LMR, đồng bộ realtime tới worker.</div>

            <div class="ios-row-label"><span class="mi">schedule</span> Thời hạn key</div>
            <div class="ios-seg" id="dur-caro">
              <button class="dur-btn active" data-days="1"  onclick="selectDur('caro',1,this)">1 Ngày</button>
              <button class="dur-btn"        data-days="3"  onclick="selectDur('caro',3,this)">3 Ngày</button>
              <button class="dur-btn"        data-days="7"  onclick="selectDur('caro',7,this)">7 Ngày</button>
              <button class="dur-btn"        data-days="14" onclick="selectDur('caro',14,this)">14 Ngày</button>
              <button class="dur-btn"        data-days="30" onclick="selectDur('caro',30,this)">30 Ngày</button>
            </div>
            <input type="hidden" id="create-days-caro" value="1">

            <div class="ios-row-label"><span class="mi">devices</span> Số thiết bị tối đa</div>
            <div class="ios-seg" id="dev-caro">
              <button class="dur-btn active" data-dev="1"   onclick="selectDev('caro',1,this)">1</button>
              <button class="dur-btn"        data-dev="5"   onclick="selectDev('caro',5,this)">5</button>
              <button class="dur-btn"        data-dev="10"  onclick="selectDev('caro',10,this)">10</button>
              <button class="dur-btn"        data-dev="25"  onclick="selectDev('caro',25,this)">25</button>
              <button class="dur-btn"        data-dev="50"  onclick="selectDev('caro',50,this)">50</button>
              <button class="dur-btn"        data-dev="100" onclick="selectDev('caro',100,this)">100</button>
              <button class="dur-btn"        data-dev="0"   onclick="selectDev('caro',0,this)">∞</button>
            </div>
            <input type="hidden" id="create-devices-caro" value="1">

            <button class="ios-cta caro" id="gen-btn-caro2" data-label="Tạo Key Caro" onclick="genKey('caro')">
              <span class="mi">auto_awesome</span> Tạo Key Caro
            </button>

            <div class="key-result" id="caro-key-result2">
              <div class="ios-result">
                <div class="kr-label"><span class="mi">check_circle</span> Key đã phát hành</div>
                <div class="kr-key" id="caro-kr-key2"></div>
                <div class="kr-meta" id="caro-kr-meta2"></div>
                <button class="kr-copy" onclick="copyKr('caro2')"><span class="mi">content_copy</span> Sao chép key</button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- ── Keys List ──────────────────────────── -->
    <div id="page-keys" style="display:none">
      <div class="page-header">
        <div>
          <div class="page-title"><span class="mi fill">list_alt</span> Danh Sách Key</div>
          <div class="page-sub" id="keys-date-label">Tải dữ liệu...</div>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
          <span class="badge badge-indigo" id="keys-count">0 key</span>
          <button id="keys-prev-btn" class="refresh-btn" onclick="keysPrevPage()" disabled title="Trang trước"><span class="mi">chevron_left</span> Trước</button>
          <button id="keys-next-btn" class="refresh-btn" onclick="keysNextPage()" disabled title="Trang sau">Sau <span class="mi">chevron_right</span></button>
          <button class="refresh-btn" onclick="loadKeys()"><span class="mi">refresh</span> Tải lại</button>
        </div>
      </div>
      <div class="section">
        <div class="section-head">
          <div class="section-head-title"><span class="mi">inventory_2</span> Tất cả key</div>
          <div style="font-size:11.5px;color:var(--txt3);display:flex;align-items:center;gap:6px"><span style="display:inline-block;width:6px;height:6px;border-radius:50%;background:var(--g-cyan)"></span> = multi-day · Nút xoá thu hồi key NGAY LẬP TỨC</div>
        </div>
        <div class="section-body" style="padding-bottom:8px">
          <div class="filter-row">
            <button class="filter-btn active" data-filter="all"      onclick="setFilter('all')">Tất cả</button>
            <button class="filter-btn" data-filter="noitu"   onclick="setFilter('noitu')"><span class="mi">sports_esports</span> Noitu</button>
            <button class="filter-btn" data-filter="caro"    onclick="setFilter('caro')"><span class="mi">grid_4x4</span> Caro</button>
            <button class="filter-btn" data-filter="admin"   onclick="setFilter('admin')"><span class="mi">build</span> Admin</button>
            <button class="filter-btn" data-filter="user"    onclick="setFilter('user')"><span class="mi">person</span> User</button>
            <button class="filter-btn" data-filter="multidev" onclick="setFilter('multidev')"><span class="mi">devices</span> Nhiều máy</button>
          </div>
        </div>
        <div class="table-wrap">
          <table class="keys-table">
            <thead>
              <tr>
                <th>#</th><th>Key</th><th>Tool</th><th>Nguồn</th><th>Thời hạn</th><th>Thiết bị</th><th>IP</th><th>Tạo lúc</th><th>Hết hạn</th><th>Thao tác</th>
              </tr>
            </thead>
            <tbody id="keys-tbody">
              <tr class="loading-row"><td colspan="10"><div class="loading-pulse"><span class="mi">progress_activity</span> Đang tải...</div></td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- ── Revoked Keys ───────────────────────── -->
    <div id="page-revoked" style="display:none">
      <div class="page-header">
        <div>
          <div class="page-title"><span class="mi fill">block</span> Key Bị Thu Hồi</div>
          <div class="page-sub">Các key đã bị vô hiệu hoá hoàn toàn bởi Admin</div>
        </div>
        <div style="display:flex;gap:8px;align-items:center">
          <span class="badge badge-red" id="revoked-count">0 key</span>
          <button class="refresh-btn" onclick="loadRevoked()"><span class="mi">refresh</span> Tải lại</button>
        </div>
      </div>
      <div class="section">
        <div class="section-head">
          <div class="section-head-title"><span class="mi">do_not_disturb_on</span> Danh sách key đã thu hồi</div>
          <div style="font-size:11.5px;color:var(--txt3)">Key trong danh sách sẽ bị từ chối ngay lập tức</div>
        </div>
        <div class="table-wrap">
          <table class="keys-table">
            <thead><tr><th>#</th><th>Key</th><th>Thu hồi lúc</th><th>Thao tác</th></tr></thead>
            <tbody id="revoked-tbody">
              <tr class="loading-row"><td colspan="4"><div class="loading-pulse"><span class="mi">progress_activity</span> Đang tải...</div></td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- ── Bypass Manager ─────────────────────── -->
    <div id="page-bypass" style="display:none">
      <div class="page-header">
        <div>
          <div class="page-title"><span class="mi fill">link</span> Bypass Manager</div>
          <div class="page-sub">Quản lý Session đã vượt link xác thực (mỗi session = 1 trình duyệt)</div>
        </div>
        <button class="refresh-btn" onclick="loadBypass()"><span class="mi">refresh</span> Tải lại</button>
      </div>
      <div class="section" style="margin-bottom:16px">
        <div class="section-head">
          <div class="section-head-title"><span class="badge badge-green" style="margin-right:4px"><span class="mi">check_circle</span></span> IP đã xác thực (Verified)</div>
          <div style="font-size:11.5px;color:var(--txt3)">Đã bấm "Xác nhận" — có thể tạo key hôm nay</div>
        </div>
        <div class="table-wrap">
          <table class="keys-table">
            <thead><tr><th>#</th><th>Session ID</th><th>Ngày</th><th>Thao tác</th></tr></thead>
            <tbody id="bypass-verified-tbody"><tr class="loading-row"><td colspan="4"><div class="loading-pulse"><span class="mi">progress_activity</span> Đang tải...</div></td></tr></tbody>
          </table>
        </div>
      </div>
      <div class="section">
        <div class="section-head">
          <div class="section-head-title"><span class="badge badge-amber" style="margin-right:4px"><span class="mi">hourglass_top</span></span> Đang chờ xác nhận (Pending)</div>
          <div style="font-size:11.5px;color:var(--txt3)">Đã click link nhưng chưa bấm "Xác nhận" · TTL 10 phút</div>
        </div>
        <div class="table-wrap">
          <table class="keys-table">
            <thead><tr><th>#</th><th>Session ID</th><th>Ngày</th><th>Thao tác</th></tr></thead>
            <tbody id="bypass-pending-tbody"><tr class="loading-row"><td colspan="4"><div class="loading-pulse"><span class="mi">progress_activity</span> Đang tải...</div></td></tr></tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- ── Verify Key ─────────────────────────── -->
    <div id="page-verify" style="display:none">
      <div class="page-header">
        <div>
          <div class="page-title"><span class="mi fill">search</span> Xác Minh Key</div>
          <div class="page-sub">Kiểm tra tính hợp lệ và thông tin chi tiết của một key</div>
        </div>
      </div>
      <div class="section">
        <div class="section-head"><div class="section-head-title"><span class="mi">policy</span> Kiểm tra key</div></div>
        <div class="section-body">
          <div class="verify-form">
            <input class="verify-input" id="verify-input" placeholder="WN-XXXXXXXX-XXXXXXXX hoặc WC-XXXXXXXX-XXXXXXXX"
              oninput="this.value=this.value.toUpperCase().replace(/[^A-Z2-7\\-]/g,'')"
              onkeydown="if(event.key==='Enter')verifyKey()">
            <button class="btn btn-ghost" onclick="verifyKey()"><span class="mi">search</span> Kiểm tra</button>
          </div>
          <div class="result" id="verify-result"></div>
          <div class="verify-detail" id="verify-detail">
            <div class="vd-row">
              <span class="vd-label">Key</span>
              <span class="vd-val td-mono" id="vr-key" style="font-size:11.5px;color:var(--g-blue-h);word-break:break-all;max-width:60%"></span>
            </div>
            <div class="vd-row"><span class="vd-label">Tool</span><span class="vd-val" id="vr-tool"></span></div>
            <div class="vd-row"><span class="vd-label">Thời hạn</span><span class="vd-val" id="vr-days"></span></div>
            <div class="vd-row"><span class="vd-label">Hết hạn lúc</span><span class="vd-val" id="vr-expiry"></span></div>
            <div class="vd-row"><span class="vd-label">Thiết bị</span><span class="vd-val" id="vr-devices">—</span></div>
          </div>
        </div>
      </div>
    </div>

    <!-- ── Security Monitor ────────────────────── -->
    <div id="page-security" style="display:none">
      <div class="page-header">
        <div>
          <div class="page-title"><span class="mi fill">shield</span> Bảo Mật</div>
          <div class="page-sub">Giám sát thời gian thực · 7 lớp bảo vệ · IP Ban · Honeypot · PoW Scaling · Body Guard</div>
        </div>
        <button class="refresh-btn" onclick="loadSecurity()"><span class="mi">refresh</span> Tải lại</button>
      </div>

      <div class="layer-label"><span class="mi">layers</span> Layer 1 — Rate Limit + ASN + UA</div>
      <div class="cards-row">
        <div class="stat-card accent-amber"><div class="stat-head"><div class="stat-icon"><span class="mi">cloud</span></div><div class="stat-label">Datacenter Hits</div></div><div class="stat-value" id="sec-dc-hits">—</div><div class="stat-sub">Yêu cầu từ VPS / Cloud IP</div></div>
        <div class="stat-card accent-red"><div class="stat-head"><div class="stat-icon"><span class="mi">block</span></div><div class="stat-label">Datacenter Chặn</div></div><div class="stat-value" id="sec-dc-blocked">—</div><div class="stat-sub">Rate limit 5× với DC IP</div></div>
        <div class="stat-card accent-red"><div class="stat-head"><div class="stat-icon"><span class="mi">lan</span></div><div class="stat-label">ASN Blocked</div></div><div class="stat-value" id="sec-asn-blocked">—</div><div class="stat-sub">Chặn theo danh sách ASN</div></div>
        <div class="stat-card accent-amber"><div class="stat-head"><div class="stat-icon"><span class="mi">smart_toy</span></div><div class="stat-label">UA Rate-Flagged</div></div><div class="stat-value" id="sec-ua-flagged">—</div><div class="stat-sub">Script UA bị rate limit</div></div>
        <div class="stat-card accent-red"><div class="stat-head"><div class="stat-icon"><span class="mi">do_not_disturb_on</span></div><div class="stat-label">UA Hard-Blocked</div></div><div class="stat-value" id="sec-ua-hardblocked">—</div><div class="stat-sub">Bot UA bị chặn hoàn toàn</div></div>
        <div class="stat-card accent-red"><div class="stat-head"><div class="stat-icon"><span class="mi">inventory_2</span></div><div class="stat-label">Body Too Large</div></div><div class="stat-value" id="sec-body-blocked">—</div><div class="stat-sub">Request body vượt 32 KB</div></div>
        <div class="stat-card accent-amber"><div class="stat-head"><div class="stat-icon"><span class="mi">schedule</span></div><div class="stat-label">TS Invalid</div></div><div class="stat-value" id="sec-ts-invalid">—</div><div class="stat-sub">Timestamp lệch &gt;90 giây</div></div>
      </div>

      <div class="layer-label"><span class="mi">enhanced_encryption</span> Layer 2 — HMAC Signature</div>
      <div class="cards-row">
        <div class="stat-card accent-red"><div class="stat-head"><div class="stat-icon"><span class="mi">key_off</span></div><div class="stat-label">HMAC Sai</div></div><div class="stat-value" id="sec-sig-fail">—</div><div class="stat-sub">Chữ ký Layer 2 thất bại</div></div>
        <div class="stat-card accent-green"><div class="stat-head"><div class="stat-icon"><span class="mi">verified</span></div><div class="stat-label">HMAC Hợp lệ</div></div><div class="stat-value" id="sec-sig-ok">—</div><div class="stat-sub">Chữ ký Layer 2 thành công</div></div>
      </div>

      <div class="layer-label"><span class="mi">memory</span> Layer 3 — Proof of Work</div>
      <div class="cards-row">
        <div class="stat-card accent-red"><div class="stat-head"><div class="stat-icon"><span class="mi">error</span></div><div class="stat-label">PoW Thất bại</div></div><div class="stat-value" id="sec-pow-fail">—</div><div class="stat-sub">Hash sai / nonce invalid</div></div>
        <div class="stat-card accent-green"><div class="stat-head"><div class="stat-icon"><span class="mi">check_circle</span></div><div class="stat-label">PoW Giải được</div></div><div class="stat-value" id="sec-pow-solved">—</div><div class="stat-sub">Proof-of-Work hợp lệ</div></div>
        <div class="stat-card accent-amber"><div class="stat-head"><div class="stat-icon"><span class="mi">timer</span></div><div class="stat-label">Challenge Rate-Limited</div></div><div class="stat-value" id="sec-pow-rl">—</div><div class="stat-sub">Pre-compute attack bị chặn</div></div>
      </div>

      <div class="layer-label"><span class="mi">gpp_maybe</span> IP Ban + Honeypot</div>
      <div class="cards-row">
        <div class="stat-card accent-red"><div class="stat-head"><div class="stat-icon"><span class="mi">bug_report</span></div><div class="stat-label">Honeypot Hits</div></div><div class="stat-value" id="sec-honeypot">—</div><div class="stat-sub">Bot/scanner tự lộ diện → ban</div></div>
        <div class="stat-card accent-red"><div class="stat-head"><div class="stat-icon"><span class="mi">gavel</span></div><div class="stat-label">IP Đã Ban</div></div><div class="stat-value" id="sec-ip-banned">—</div><div class="stat-sub">Số lần ban IP (1 giờ)</div></div>
        <div class="stat-card accent-amber"><div class="stat-head"><div class="stat-icon"><span class="mi">construction</span></div><div class="stat-label">Bị Chặn (Đang Ban)</div></div><div class="stat-value" id="sec-banned-hits">—</div><div class="stat-sub">Request từ IP đang bị ban</div></div>
        <div class="stat-card accent-ind"><div class="stat-head"><div class="stat-icon"><span class="mi">remove_road</span></div><div class="stat-label">Tổng Bị Chặn</div></div><div class="stat-value" id="sec-total-blocked">—</div><div class="stat-sub">Tổng sự kiện bảo mật</div></div>
      </div>

      <div class="section">
        <div class="section-head">
          <div class="section-head-title"><span class="mi">monitor_heart</span> Trạng Thái Hệ Thống</div>
        </div>
        <div class="section-body">
          <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:12px">
            <div class="mini-stat"><div class="lbl">Rate Limiter Map (IP)</div><div class="val" style="color:var(--g-purple)" id="sec-rate-map">—</div><div class="sub">Số IP đang bị theo dõi</div></div>
            <div class="mini-stat"><div class="lbl">PoW Challenge Store</div><div class="val" style="color:var(--g-cyan)" id="sec-pow-map">—</div><div class="sub">Số challenge đang mở</div></div>
            <div class="mini-stat"><div class="lbl">IP Ban Map</div><div class="val" style="color:var(--g-red)" id="sec-ban-map">—</div><div class="sub">Số IP đang bị ban</div></div>
            <div class="mini-stat"><div class="lbl">Repeat Fail Tracker</div><div class="val" style="color:var(--g-yellow)" id="sec-repeat-map">—</div><div class="sub">IP đang bị theo dõi fail</div></div>
          </div>
          <div class="info-card" style="margin-top:14px">
            <b>[0] IP Ban</b>: Check trước mọi thứ. Ban 1 giờ sau 5 PoW fail / 8 Sig fail / truy cập honeypot.<br>
            <b>[1] Body Guard</b>: Từ chối POST body &gt;32 KB trước khi parse JSON (ngăn memory bomb).<br>
            <b>[2] Hard UA Block</b>: python-requests, curl, wget, axios, node-fetch → 403 ngay, không qua rate limiter.<br>
            <b>[3] Honeypot</b>: 20 path API giả — bot/scanner tự lộ → ban ngay 1 giờ.<br>
            <b>[4] Rate Limit</b>: Global (100/phút) + per-endpoint. DC IP: 5× chặt hơn. PoW challenge: 10/phút (DC: 2/phút).<br>
            <b>[5] HMAC Sig</b>: Extension client ký request bằng HMAC-SHA256. Set <code>REQUEST_SIG_SECRET</code> để bật.<br>
            <b>[6] PoW</b>: SHA-256 difficulty=4 (thường) / 6 (DC IP — 256× khó hơn). Nonce validation + replay protection.
          </div>
        </div>
      </div>

      <div class="section">
        <div class="section-head">
          <div class="section-head-title"><span class="mi">receipt_long</span> Security Event Log</div>
          <div style="font-size:11.5px;color:var(--txt3)">50 sự kiện gần nhất · Reset khi cold-start Worker</div>
        </div>
        <div class="section-body" style="padding:0">
          <div class="table-wrap">
            <table class="keys-table">
              <thead><tr><th>Thời gian (VN)</th><th>Loại sự kiện</th><th>Chi tiết</th></tr></thead>
              <tbody id="sec-log-tbody">
                <tr class="loading-row"><td colspan="3"><div class="loading-pulse"><span class="mi">progress_activity</span> Đang tải...</div></td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>

  </main>
</div>

<div class="toast" id="toast"></div>

<script>
function copyKr(prefix) {
  const base = prefix.replace(/2$/, '');
  const actualEl = document.getElementById(prefix + '-kr-key')
                || document.getElementById(base + '-kr-key2');
  if (actualEl?.textContent) {
    navigator.clipboard.writeText(actualEl.textContent).then(() => showToast('Đã sao chép key!', 'success'));
  }
}

const _UH = '${UNAME_H}';
const _PH = '${PASSW_H}';
const SESS_KEY = 'wd_admin_auth_v1';

async function sha256hex(str) {
  const buf  = new TextEncoder().encode(str);
  const hash = await crypto.subtle.digest('SHA-256', buf);
  return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2,'0')).join('');
}

async function doLogin() {
  const u   = document.getElementById('l-user')?.value?.trim() || '';
  const p   = document.getElementById('l-pass')?.value || '';
  const btn = document.getElementById('login-btn');
  const err = document.getElementById('login-error');
  const card= document.getElementById('login-card');
  if (!u || !p) { showLoginErr(card, err, 'Vui lòng điền đầy đủ thông tin'); return; }
  btn.disabled = true;
  btn.innerHTML = '<span class="login-spinner"></span> Đang xác thực...';
  err.style.display = 'none';
  const [uh, ph] = await Promise.all([sha256hex(u), sha256hex(p)]);
  if (uh === _UH && ph === _PH) {
    sessionStorage.setItem(SESS_KEY, '1');
    const overlay = document.getElementById('login-overlay');
    overlay.style.transition = 'opacity .4s ease';
    overlay.style.opacity = '0';
    setTimeout(() => { overlay.style.display = 'none'; }, 400);
    loadDashboard();
  } else {
    btn.disabled = false;
    btn.innerHTML = '<span class="mi sm">login</span> Đăng nhập';
    showLoginErr(card, err, 'Sai tên đăng nhập hoặc mật khẩu');
  }
}

function showLoginErr(card, err, msg) {
  err.textContent = msg; err.style.display = 'block';
  card.classList.remove('login-shake'); void card.offsetWidth;
  card.classList.add('login-shake');
}

function doLogout() { sessionStorage.removeItem(SESS_KEY); location.href = '/admin/logout'; }

(() => { const o = document.getElementById('login-overlay'); if (o) o.style.display = 'none'; })();

// Initial dashboard render — wait until layout is settled, then verify all
// stat cards are populated. If any value is still placeholder, retry once.
function _bootDashboard() {
  try { showPage('dashboard'); } catch { loadDashboard(); }
  // Retry once after a short delay in case first fetch raced with layout
  setTimeout(() => {
    const placeholders = ['stat-total','stat-noitu','stat-caro','stat-admin','stat-user','stat-bypass','stat-pending','stat-revoked','stat-multidev']
      .map(id => document.getElementById(id))
      .filter(el => el && (el.textContent === '—' || el.textContent === ''));
    if (placeholders.length > 0) loadDashboard();
  }, 700);
}
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => requestAnimationFrame(_bootDashboard));
} else {
  requestAnimationFrame(_bootDashboard);
}

document.addEventListener('keydown', e => {
  if (e.key === 'Enter' && document.getElementById('login-overlay')?.style.display !== 'none') doLogin();
});

${buildAdminJs(token)}
</script>
</body>
</html>`;
}

export default {
  async fetch(req, env, ctx) {
    try {
      // SECURITY: fail-fast if mandatory secrets missing (no more silent fallbacks).
      if (!env.KEY_SECRET || !env.ADMIN_TOKEN) {
        return jsonR({ error: 'Server misconfigured: missing KEY_SECRET/ADMIN_TOKEN', code: 'SERVER_MISCONFIG' }, 500);
      }
      if (!env.HF_AI_SECRET) {
        return jsonR({ error: 'Server misconfigured: missing HF_AI_SECRET', code: 'SERVER_MISCONFIG' }, 500);
      }
      const KEY_SECRET           = env.KEY_SECRET;
      const ADMIN_TOKEN          = env.ADMIN_TOKEN;
      const BOT_TOKEN            = env.BOT_TOKEN            ?? '';
      const SHORTLINK_API_TOKEN  = env.SHORTLINK_API_TOKEN  ?? '';
      const SHORTLINK_SECRET     = env.SHORTLINK_SECRET     ?? KEY_SECRET;
      const REQUEST_SIG_SECRET   = env.REQUEST_SIG_SECRET   ?? ''; // Layer 2: HMAC sig secret
      const HF_AI_SECRET         = env.HF_AI_SECRET; // REQUIRED — set via: wrangler secret put HF_AI_SECRET
      const kv = env.KV ?? null;

      // Hardening Part 3: wire KV-durable audit log.
      _setAuditHooks(kv, ctx);

      const bypassEnabled = !!(SHORTLINK_API_TOKEN && kv);

      const url    = new URL(req.url);
      const path   = url.pathname;
      const method = req.method;
      const ip     = getIp(req);


      if (method === 'OPTIONS') {
        const h = new Headers(); cors(h);
        return new Response(null, { status: 204, headers: h });
      }
      
// >>> BẮT ĐẦU CHÈN CODE CHO LOVABLE MCP VÀO ĐÂY <<<
      // ---------------------------------------------------------
      if (path === '/api/mcp') {
        const authHeader = req.headers.get('Authorization');
        
        // 1. Kiểm tra API Key từ Lovable
        // (Lưu ý: Phải tạo biến LOVABLE_API_KEY trong tab Settings -> Variables của Cloudflare Worker)
        if (authHeader !== `Bearer ${env.LOVABLE_API_KEY}`) {
          return jsonR({ error: 'Truy cập bị từ chối: Sai API Key Lovable!' }, 401);
        }

        // 2. Tạm thời trả về message thành công để Lovable kết nối được
        // (Sau này bạn sẽ viết các logic xử lý MCP chuẩn ở đây)
        return jsonR({ 
          status: "success", 
          message: "Lovable đã kết nối thành công với WynDev Server!" 
        });
      }
      // ---------------------------------------------------------

      if (_isBanned(ip)) {
        _sec.bannedIpHits++;
        return jsonR({ error: 'Tạm thời bị chặn do vi phạm bảo mật. Thử lại sau 1 giờ.', code: 'IP_BANNED' }, 403);
      }

      if ((method === 'POST' || method === 'PUT') && _bodyTooBig(req)) {
        _sec.bodySizeBlocked++;
        _logSecEvent('body_too_large', { ip, cl: req.headers.get('Content-Length') });
        return jsonR({ error: 'Request quá lớn.', code: 'BODY_TOO_LARGE' }, 413);
      }

      const _skipUaCheck = new Set(['/api/healthz', '/api/bypass-url', '/api/bypass-status', '/api/bypass-confirm', '/api/bypass-check']);
      if (path.startsWith('/api/') && !_skipUaCheck.has(path) && _isHardBlockUa(req)) {
        _sec.uaHardBlocked++;
        _logSecEvent('ua_hard_blocked', { ip, ua: (req.headers.get('User-Agent') || '').slice(0, 80) });
        return jsonR({ error: 'Yêu cầu bị từ chối.', code: 'FORBIDDEN' }, 403);
      }

      if (_HONEYPOT.has(path)) {
        _sec.honeypotHits++;
        _banIp(ip, 'honeypot:' + path);
        return jsonR({ error: 'Not found.', code: 'NOT_FOUND' }, 404);
      }

      const _cf     = req.cf ?? {};
      const _uaFp   = _getUaFingerprint(req);
      const _rlGlobal = _advancedRateCheck(ip, null, _cf, _uaFp);
      if (!_rlGlobal.ok) return jsonR({ error: 'Quá nhiều yêu cầu từ IP này. Thử lại sau ' + _rlGlobal.retryAfter + 's.', code: 'RATE_LIMITED' }, 429);

      if (method === 'GET' && path === '/') {
        let ipVerified = !bypassEnabled;
        if (bypassEnabled && kv) {
          const v = await kv.get(kvBypassKey(ip)).catch(() => null);
          ipVerified = !!v;
        }
        return htmlR(landingHtml(bypassEnabled && !ipVerified));
      }

      // ----- /admin/login (GET form) -----
      if (method === 'GET' && path === '/admin/login') {
        return htmlR(adminLoginHtml(''));
      }
      // ----- /admin/login (POST verify + set cookie) -----
      if (method === 'POST' && path === '/admin/login') {
        const rl = _adminLoginCheck(ip);
        if (!rl.ok) {
          _logSecEvent('admin_login_rl', { ip, retryAfter: rl.retryAfter });
          return jsonR({ error: 'Quá nhiều lần thử. Thử lại sau ' + rl.retryAfter + 's.', code: 'RATE_LIMITED' }, 429);
        }
        let bodyL = {};
        const ct = (req.headers.get('Content-Type') || '').toLowerCase();
        if (ct.includes('application/json')) {
          bodyL = await req.json().catch(() => ({}));
        } else {
          const fd = await req.formData().catch(() => null);
          if (fd) bodyL = { password: fd.get('password') ?? '' };
        }
        const pass = String(bodyL.password ?? '');
        if (!safeEq(pass, ADMIN_TOKEN)) {
          rl.push();
          _logSecEvent('admin_login_fail', { ip });
          if (ct.includes('application/json')) {
            return jsonR({ error: 'Sai mật khẩu', code: 'UNAUTHORIZED' }, 401);
          }
          return htmlR(adminLoginHtml('Sai mật khẩu — vui lòng thử lại.'), 401);
        }
        const ts = Date.now();
        const cookieVal = await _signAdminCookie(ADMIN_TOKEN, ip, ts);
        const setCookie = `${_ADMIN_COOKIE}=${cookieVal}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${Math.floor(_ADMIN_TTL_MS/1000)}`;
        const h = new Headers({ 'Set-Cookie': setCookie }); cors(h);
        if (ct.includes('application/json')) {
          h.set('Content-Type', 'application/json');
          return new Response(JSON.stringify({ ok: true }), { status: 200, headers: h });
        }
        h.set('Location', '/admin');
        return new Response(null, { status: 303, headers: h });
      }
      // ----- /admin/logout -----
      if (path === '/admin/logout') {
        const h = new Headers({
          'Set-Cookie': `${_ADMIN_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`,
          'Location': '/admin/login',
        }); cors(h);
        return new Response(null, { status: 303, headers: h });
      }
      // ----- /admin (cookie-gated only — legacy ?token= removed v4.1) -----
      if (method === 'GET' && path === '/admin') {
        const ok = await _isAdminAuth(req, ADMIN_TOKEN, ip);
        if (!ok) {
          const h = new Headers({ 'Location': '/admin/login' }); cors(h);
          return new Response(null, { status: 303, headers: h });
        }
        return htmlR(adminHtml(ADMIN_TOKEN, WORKER_ORIGIN));
      }

      if (method === 'GET' && path === '/api/healthz') {
        return jsonR({ ok: true, dict: isDictLoaded(), kv: !!kv, bypass: bypassEnabled, ts: Date.now() });
      }

      if ((method === 'GET' || method === 'POST') && path === '/setup-webhook') {
        const isAuth = await _isAdminAuth(req, ADMIN_TOKEN, ip);
        if (!isAuth) return jsonR({ error: 'Unauthorized' }, 401);
        if (!BOT_TOKEN) return jsonR({ error: 'BOT_TOKEN not set' }, 400);
        const r = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/setWebhook`, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: WORKER_ORIGIN + '/telegram-webhook', allowed_updates: ['message'], drop_pending_updates: true }),
        });
        return jsonR(await r.json());
      }

      if (method === 'POST' && path === '/telegram-webhook') {
        try { await handleTelegram(await req.json(), BOT_TOKEN); } catch { /* ignore */ }
        return new Response('ok');
      }

      if (method === 'GET' && path === '/api/pow-challenge') {
        const _rlPow = _advancedRateCheck(ip, 'pow-challenge', _cf, _uaFp);
        if (!_rlPow.ok) {
          _sec.powChallengeRl++;
          _logSecEvent('pow_challenge_rl', { ip, retryAfter: _rlPow.retryAfter });
          return jsonR({ error: 'Quá nhiều yêu cầu challenge. Thử lại sau ' + _rlPow.retryAfter + 's.', code: 'RATE_LIMITED' }, 429);
        }
        const difficulty = _isDatacenter(_cf) ? _POW_DIFF_DC : _POW_DIFF_NORMAL;
        const entry = _getPowEntry(ip, difficulty);
        return jsonR({ challenge: entry.challenge, difficulty: entry.difficulty, expires: entry.expires });
      }

      if (method === 'GET' && path === '/api/bypass-url') {
        if (!bypassEnabled) return jsonR({ shortUrl: null, bypass: false, message: 'Bypass không được cấu hình' });
        const _rlBu = _memRateCheck(ip, 'bypass-url');
        if (!_rlBu.ok) return jsonR({ error: 'Quá nhiều yêu cầu. Thử lại sau ' + _rlBu.retryAfter + 's.', code: 'RATE_LIMITED' }, 429);
        const _rawSidBu = (url.searchParams.get('sid') ?? '').trim();
        if (_rawSidBu && !_validateSid(_rawSidBu)) return jsonR({ error: 'sid không hợp lệ' }, 400);
        const sid = (_rawSidBu || ip).trim();
        const already = await kv.get(kvBypassKey(sid)).catch(() => null);
        if (already) return jsonR({ shortUrl: null, bypass: false, verified: true });
        const token = await genBypassToken(sid, SHORTLINK_SECRET);
        const callbackUrl = `${WORKER_ORIGIN}/callback?token=${token}&sid=${encodeURIComponent(sid)}`;
        let shortUrl;
        try { shortUrl = await createShortlink(callbackUrl, SHORTLINK_API_TOKEN); }
        catch (e) { return jsonR({ error: 'Không tạo được shortlink: ' + e.message }, 503); }
        return jsonR({ shortUrl, bypass: true });
      }

      if (method === 'GET' && path === '/api/bypass-status') {
        if (!bypassEnabled) return jsonR({ verified: true });
        const _rlBs = _memRateCheck(ip, 'bypass-status');
        if (!_rlBs.ok) return jsonR({ error: 'Quá nhiều yêu cầu. Thử lại sau ' + _rlBs.retryAfter + 's.', code: 'RATE_LIMITED' }, 429);
        const _rawSidBs = (url.searchParams.get('sid') ?? '').trim();
        if (_rawSidBs && !_validateSid(_rawSidBs)) return jsonR({ error: 'sid không hợp lệ' }, 400);
        const sid = (_rawSidBs || ip).trim();
        const v = await kv.get(kvBypassKey(sid)).catch(() => null);
        return jsonR({ verified: !!v });
      }

      if (method === 'GET' && path === '/callback') {
        const token = url.searchParams.get('token') ?? '';
        const sid   = (url.searchParams.get('sid') ?? ip).trim(); // sid từ URL
        if (!token) return htmlR('<h1>Token không hợp lệ</h1>', 400);
        const valid = await verifyBypassToken(token, sid, SHORTLINK_SECRET);
        if (!valid) {
          return htmlR(`<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>*{box-sizing:border-box;margin:0;padding:0}body{background:#07070f;color:#f87171;font-family:-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;text-align:center;padding:20px}.card{background:rgba(255,255,255,.03);border:1px solid rgba(248,113,113,.2);border-radius:20px;padding:32px 28px;max-width:360px;width:100%}.icon{font-size:44px;margin-bottom:16px}.title{font-size:18px;font-weight:800;margin-bottom:10px}.desc{font-size:13px;color:rgba(255,255,255,.38);line-height:1.65}.back{display:inline-block;margin-top:20px;color:#818cf8;font-size:13px;text-decoration:none;padding:10px 20px;border:1px solid rgba(99,102,241,.3);border-radius:10px}</style></head><body><div class="card"><div class="icon">❌</div><div class="title">Token không hợp lệ</div><div class="desc">Token sai hoặc đã hết hạn.<br>Hãy quay lại và thử tạo link mới.</div><a class="back" href="${WORKER_ORIGIN}">← Quay lại trang chính</a></div></body></html>`, 403);
        }
        const sessId = randomId(12);
        if (kv) {
          await kv.put(kvPendingKey(sid), sessId, { expirationTtl: 600 }).catch(() => {});
        }
        const confirmUrl = `${WORKER_ORIGIN}/api/bypass-confirm`;
        return htmlR(`<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Xác nhận — WynDev Auto</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#07070f;color:#f0f0f8;font-family:-apple-system,BlinkMacSystemFont,'SF Pro Text',sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:20px;text-align:center}
body::before{content:'';position:fixed;inset:0;background:radial-gradient(ellipse 70% 50% at 50% 30%,rgba(99,102,241,.10) 0%,transparent 65%);pointer-events:none}
.card{background:rgba(255,255,255,.026);border:1px solid rgba(255,255,255,.08);border-radius:26px;padding:36px 28px 30px;max-width:380px;width:100%;box-shadow:0 32px 80px rgba(0,0,0,.75);backdrop-filter:blur(24px);position:relative;z-index:1}
@keyframes popIn{from{opacity:0;transform:scale(.93) translateY(16px)}to{opacity:1;transform:scale(1) translateY(0)}}
.card{animation:popIn .32s cubic-bezier(0.32,0.72,0,1)}
.icon{font-size:52px;margin-bottom:18px;display:block}
.title{font-size:20px;font-weight:900;background:linear-gradient(90deg,#a5b4fc,#e879f9);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;margin-bottom:10px}
.desc{font-size:13px;color:rgba(255,255,255,.42);line-height:1.7;margin-bottom:26px}
.confirm-btn{display:flex;align-items:center;justify-content:center;gap:9px;width:100%;padding:14px;background:linear-gradient(135deg,#6366f1,#a855f7);border:none;border-radius:13px;color:#fff;font-size:15px;font-weight:800;cursor:pointer;transition:opacity .18s,transform .15s;box-shadow:0 4px 22px rgba(99,102,241,.45);letter-spacing:.2px;font-family:inherit}
.confirm-btn:hover{opacity:.9;transform:translateY(-1px)}.confirm-btn:active{transform:scale(.97)}.confirm-btn:disabled{opacity:.4;cursor:not-allowed;transform:none}
@keyframes spin{to{transform:rotate(360deg)}}
.spinner{display:inline-block;width:14px;height:14px;border:2px solid rgba(255,255,255,.22);border-top-color:#fff;border-radius:50%;animation:spin .7s linear infinite}
.note{font-size:10.5px;color:rgba(255,255,255,.18);margin-top:14px;line-height:1.6}
.ok-box{display:none;flex-direction:column;align-items:center;gap:12px}
.ok-icon{font-size:48px}
.ok-title{font-size:18px;font-weight:800;color:#34d399}
.ok-desc{font-size:13px;color:rgba(255,255,255,.38);line-height:1.6}
.ok-link{display:inline-block;margin-top:6px;padding:11px 24px;background:linear-gradient(135deg,#6366f1,#a855f7);border-radius:12px;color:#fff;font-weight:700;text-decoration:none;font-size:13px}
</style>
</head>
<body>
<div class="card">
  <div id="main-step">
    <span class="icon">🔗</span>
    <div class="title">Bước cuối — Xác nhận</div>
    <div class="desc">Bạn đã đi qua link xác thực.<br>Bấm nút bên dưới để hoàn tất và lấy key miễn phí.</div>
    <button class="confirm-btn" id="confirm-btn" onclick="doConfirm()">
      ✅ &nbsp;Xác nhận — Tôi đã đi qua link
    </button>
    <div class="note">Token hết hạn sau 10 phút &nbsp;·&nbsp; An toàn trên mọi mạng (kể cả 4G)</div>
  </div>
  <div class="ok-box" id="ok-step">
    <div class="ok-icon">🎉</div>
    <div class="ok-title">Xác thực thành công!</div>
    <div class="ok-desc">Bây giờ bạn có thể tạo key miễn phí.<br>Key hết hạn lúc 00:00 VN hôm nay.</div>
    <a class="ok-link" href="${WORKER_ORIGIN}">🔑 &nbsp;Tạo key ngay</a>
  </div>
</div>
<script>
async function doConfirm() {
  const btn = document.getElementById('confirm-btn');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> Đang xác nhận...';
  try {
    const r = await fetch('${confirmUrl}', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sessId: ${JSON.stringify(sessId)}, sid: ${JSON.stringify(sid)} }),
    });
    const d = await r.json();
    if (d.ok) {
      document.getElementById('main-step').style.display = 'none';
      const ok = document.getElementById('ok-step');
      ok.style.display = 'flex';
    } else {
      btn.disabled = false;
      btn.innerHTML = '✅ &nbsp;Xác nhận — Tôi đã đi qua link';
      alert(d.error || 'Xác nhận thất bại — thử lại.');
    }
  } catch(e) {
    btn.disabled = false;
    btn.innerHTML = '✅ &nbsp;Xác nhận — Tôi đã đi qua link';
    alert('Lỗi kết nối — thử lại.');
  }
}
<\/script>
</body>
</html>`);
      }

      if (method === 'POST' && path === '/api/bypass-confirm') {
        if (!bypassEnabled || !kv) return jsonR({ error: 'Bypass không được bật' }, 400);
        const _rlBc = _memRateCheck(ip, 'bypass-confirm');
        if (!_rlBc.ok) return jsonR({ error: 'Quá nhiều yêu cầu. Thử lại sau ' + _rlBc.retryAfter + 's.', code: 'RATE_LIMITED' }, 429);
        const { sessId, sid: bodySid } = await req.json().catch(() => ({}));
        const sid = (bodySid ?? ip).trim();
        const already = await kv.get(kvBypassKey(sid)).catch(() => null);
        if (already) return jsonR({ ok: true, already: true });
        if (!sessId) return jsonR({ error: 'Thiếu sessId' }, 400);
        const pending = await kv.get(kvPendingKey(sid)).catch(() => null);
        if (!pending) return jsonR({ error: 'Phiên xác thực hết hạn hoặc không tồn tại. Hãy thử lại từ trang chính.' }, 403);
        if (!safeEq(pending, sessId)) return jsonR({ error: 'Token không khớp.' }, 403);
        const ttl = secsTillMidnightVN();
        await Promise.all([
          kv.put(kvBypassKey(sid), '1', { expirationTtl: ttl }).catch(() => {}),
          kv.delete(kvPendingKey(sid)).catch(() => {}),
        ]);
        return jsonR({ ok: true });
      }

      if (method === 'POST' && path === '/api/create-key') {
        const body = await req.json().catch(() => ({}));
        const _rlCk = _advancedRateCheck(ip, 'create-key', _cf, _uaFp);
        if (!_rlCk.ok) return jsonR({ error: 'Tạo key quá nhanh. Thử lại sau ' + _rlCk.retryAfter + 's.', code: 'RATE_LIMITED' }, 429);
        if (!_validateTs(body.ts)) return jsonR({ error: 'Request không hợp lệ — vui lòng cập nhật tool lên phiên bản mới nhất.', code: 'INVALID_TS' }, 400);
        // Anti-replay nonce (soft until migration deadline)
        if (body.nonce) {
          const nc = await _checkAndUseNonce(kv, body.sid || ip, body.nonce, 180);
          if (!nc.ok) return jsonR({ error: 'Replay detected', code: nc.code }, 409);
        } else if (_isNonceRequired()) {
          return jsonR({ error: 'Thiếu nonce — vui lòng cập nhật tool.', code: 'NONCE_MISSING' }, 400);
        }
        if (body.powChallenge == null || body.powNonce == null) {
          _sec.powFail++;
          _logSecEvent('pow_missing', { ip, ua: (_uaFp || '').slice(0, 60) });
          return jsonR({ error: 'Thiếu xác thực bảo mật — vui lòng tải lại trang và thử lại.', code: 'POW_REQUIRED' }, 400);
        }
        const powOk = await _verifyPow(ip, body.powChallenge, body.powNonce);
        if (!powOk) {
          return jsonR({ error: 'Xác thực bảo mật thất bại — vui lòng thử lại.', code: 'POW_FAILED' }, 429);
        }
        const tool = body.tool;
        if (tool !== 'noitu' && tool !== 'caro') return jsonR({ error: "tool phải là 'noitu' hoặc 'caro'" }, 400);
        const _rawSidCk = (body.sid ?? '').trim();
        if (_rawSidCk && !_validateSid(_rawSidCk)) return jsonR({ error: 'sid không hợp lệ' }, 400);
        const sid = _rawSidCk;
        if (bypassEnabled && kv) {
          const verifiedBySid = sid ? await kv.get(kvBypassKey(sid)).catch(() => null) : null;
          const verifiedByIp  = verifiedBySid ? null : await kv.get(kvBypassKey(ip)).catch(() => null);
          if (!verifiedBySid && !verifiedByIp) {
            return jsonR({ error: 'Bạn cần vượt link xác thực trước khi tạo key.', code: 'BYPASS_REQUIRED' }, 403);
          }
        }
        if (kv) {
          const rateId = (bypassEnabled && sid) ? sid : ip;
          const rateRaw = await kv.get(kvRateKey(tool, rateId)).catch(() => null);
          if (rateRaw) {
            const waitSecs = secsTillMidnightVN();
            const waitMins = Math.ceil(waitSecs / 60);
            const waitDisplay = waitMins < 60
              ? `${waitMins} phút`
              : `${Math.ceil(waitMins / 60)} giờ`;
            return jsonR({ error: `Key ${tool} hôm nay đã được tạo rồi!\nVui lòng đợi đến 00:00 VN để tạo lại (~${waitDisplay} nữa).` }, 429);
          }
        }
        const rec = await genSignedKey(tool, KEY_SECRET, 1);
        if (kv) {
          const ttl   = secsTillMidnightVN();
          const rateId = (bypassEnabled && sid) ? sid : ip;
          const _nowU = Date.now();
          const _createdAtVNU = fmtTimeVN(_nowU);
          const _expiresAtVNU = fmtVN(rec.expiresAt);
          const logMeta = { key: rec.key, tool: rec.tool, daysValid: 1, source: 'user', maxDevices: 1, expiresAt: rec.expiresAt, ip, createdAt: _nowU, createdAtVN: _createdAtVNU, expiresAtVN: _expiresAtVNU };
          const logId = kvKeyLog(todayVN(), _nowU, tool + '_' + randomId(4));
          const logData = JSON.stringify(logMeta);
          await Promise.all([
            kv.put(logId, logData, { expirationTtl: ttl, metadata: logMeta }).catch(() => {}),
            kv.put(kvRateKey(tool, rateId), String(Date.now()), { expirationTtl: ttl }).catch(() => {}),
          ]);
        }
        return jsonR({ key: rec.key, tool: rec.tool, expiresAt: rec.expiresAt, expiresAtVN: fmtVN(rec.expiresAt) });
      }

      if (method === 'POST' && path === '/api/validate-key') {
        const { key, deviceId, ts } = await req.json().catch(() => ({}));
        if (!key) return jsonR({ valid: false, error: 'Missing key' }, 400);
        if (ts !== undefined && !_validateTs(ts)) {
          _sec.tsInvalid++;
          _logSecEvent('ts_invalid', { action: 'validate-key', ip });
          return jsonR({ valid: false, error: 'Request timestamp không hợp lệ — đồng hồ máy lệch quá 90 giây.', code: 'INVALID_TS' }, 400);
        }
        const result = await verifySignedKey(key, KEY_SECRET, kv);
        if (!result.valid) return jsonR(result, 403);

        const devCheck = await checkAndRegisterDevice(kv, key.trim().toUpperCase(), deviceId ?? null, result.expiresAt);
        if (!devCheck.allowed) {
          return jsonR({ valid: false, error: devCheck.error }, 403);
        }
        if (devCheck.usedDevices !== undefined) {
          result.usedDevices = devCheck.usedDevices;
          result.maxDevices  = devCheck.maxDevices;
        }
        if (kv) {
          const daysRaw = await kv.get(`key_days:${key.trim().toUpperCase()}`).catch(() => null);
          if (daysRaw) result.daysValid = parseInt(daysRaw, 10) || 1;
        }
        const sessionSecret = await _issueSessionSecret(kv, deviceId, result.expiresAt);
        return jsonR({ ...result, sessionSecret }, 200);
      }

      if (method === 'POST' && path === '/api/noitu/suggest') {
        const { key, deviceId: dId1, ts: ts1, sig: sig1, nonce: nonce1, lastSyllable, usedWords, invalidWords, handicapMode } = await req.json().catch(() => ({}));
        if (!key) return jsonR({ error: 'Missing key' }, 400);
        const dynSecret1 = kv ? await _getSessionSecret(kv, dId1) : REQUEST_SIG_SECRET;
        if (kv && dynSecret1 === null) return jsonR({ error: 'Phiên làm việc hết hạn — vui lòng xác thực lại key.', code: 'SESSION_EXPIRED' }, 403);
        const sigOk1 = await _verifySig(sig1, 'noitu-suggest', ts1, dId1, dynSecret1, ip, nonce1 || '');
        if (!sigOk1) return jsonR({ error: 'Phiên làm việc không hợp lệ — vui lòng xác thực lại key.', code: 'SIG_INVALID' }, 403);
        if (nonce1) {
          _sec.nonceOk++;
          const nc = await _checkAndUseNonce(kv, dId1, nonce1, 180);
          if (!nc.ok) return jsonR({ error: 'Replay detected', code: nc.code }, 409);
        } else if (_isNonceRequired()) return jsonR({ error: 'NONCE_MISSING', code: 'NONCE_MISSING' }, 400);
        else _sec.nonceMiss++;
        const check = await verifySignedKey(key, KEY_SECRET, kv);
        if (!check.valid) return jsonR({ error: check.error }, 403);
        if (check.tool !== 'noitu') return jsonR({ error: 'Cần key WN- cho ToolAutoNoitu' }, 403);
        if (!isDictLoaded()) return jsonR({ error: 'Dictionary not loaded' }, 503);
        const result = suggestLocal(lastSyllable ?? '', usedWords ?? [], invalidWords ?? [], !!handicapMode);
        if (!result) return jsonR({ error: `Không tìm được từ cho "${lastSyllable}"` }, 404);
        return jsonR(result);
      }

      if (method === 'POST' && path === '/api/noitu/vtv-solve') {
        const { key, deviceId: dId2, ts: ts2, sig: sig2, nonce: nonce2, scrambled } = await req.json().catch(() => ({}));
        if (!key) return jsonR({ error: 'Missing key' }, 400);
        const dynSecret2 = kv ? await _getSessionSecret(kv, dId2) : REQUEST_SIG_SECRET;
        if (kv && dynSecret2 === null) return jsonR({ error: 'Phiên làm việc hết hạn — vui lòng xác thực lại key.', code: 'SESSION_EXPIRED' }, 403);
        const sigOk2 = await _verifySig(sig2, 'noitu-vtv-solve', ts2, dId2, dynSecret2, ip, nonce2 || '');
        if (!sigOk2) return jsonR({ error: 'Phiên làm việc không hợp lệ — vui lòng xác thực lại key.', code: 'SIG_INVALID' }, 403);
        if (nonce2) {
          _sec.nonceOk++;
          const nc = await _checkAndUseNonce(kv, dId2, nonce2, 180);
          if (!nc.ok) return jsonR({ error: 'Replay detected', code: nc.code }, 409);
        } else if (_isNonceRequired()) return jsonR({ error: 'NONCE_MISSING', code: 'NONCE_MISSING' }, 400);
        else _sec.nonceMiss++;
        const check = await verifySignedKey(key, KEY_SECRET, kv);
        if (!check.valid) return jsonR({ error: check.error }, 403);
        if (check.tool !== 'noitu') return jsonR({ error: 'Cần key WN- cho ToolAutoNoitu' }, 403);
        const answers = solveVtvAll(scrambled ?? '');
        if (!answers.length) return jsonR({ answers: [], error: 'Không tìm thấy từ' }, 404);
        return jsonR({ answers });
      }

      if (method === 'POST' && path === '/api/caro/best-move') {
        const { key, deviceId: dId3, ts: ts3, sig: sig3, nonce: nonce3, board, mySymbol } = await req.json().catch(() => ({}));
        if (!key) return jsonR({ error: 'Missing key' }, 400);
        const dynSecret3 = kv ? await _getSessionSecret(kv, dId3) : REQUEST_SIG_SECRET;
        if (kv && dynSecret3 === null) return jsonR({ error: 'Phiên làm việc hết hạn — vui lòng xác thực lại key.', code: 'SESSION_EXPIRED' }, 403);
        const sigOk3 = await _verifySig(sig3, 'caro-best-move', ts3, dId3, dynSecret3, ip, nonce3 || '');
        if (!sigOk3) return jsonR({ error: 'Phiên làm việc không hợp lệ — vui lòng xác thực lại key.', code: 'SIG_INVALID' }, 403);
        if (nonce3) {
          _sec.nonceOk++;
          const nc = await _checkAndUseNonce(kv, dId3, nonce3, 180);
          if (!nc.ok) return jsonR({ error: 'Replay detected', code: nc.code }, 409);
        } else if (_isNonceRequired()) return jsonR({ error: 'NONCE_MISSING', code: 'NONCE_MISSING' }, 400);
        else _sec.nonceMiss++;
        const check = await verifySignedKey(key, KEY_SECRET, kv);
        if (!check.valid) return jsonR({ error: check.error }, 403);
        if (check.tool !== 'caro') return jsonR({ error: 'Cần key WC- cho ToolAutoCaro' }, 403);
        try {
          const aiResponse = await fetch('https://wynd2k-wyndev-caro-ai.hf.space/api/ai-caro', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'User-Agent': 'WynDev-Worker-Gateway',
              'x-ai-secret': HF_AI_SECRET
            },
            body: JSON.stringify({ board, mySymbol: mySymbol ?? 'X' })
          });
          if (!aiResponse.ok) return jsonR({ error: 'Server AI đang bận hoặc đang khởi động, hãy thử lại' }, 500);
          const move = await aiResponse.json();
          if (!move || move.row === undefined) return jsonR({ error: 'Không tìm thấy nước đi từ Server AI' }, 404);
          return jsonR(move);
        } catch (err) {
          return jsonR({ error: 'Lỗi kết nối đến hệ thống tính toán AI' }, 500);
        }
      }

      if (method === 'POST' && path === '/api/admin/create-key') {
        if (!(await _isAdminAuth(req, ADMIN_TOKEN, ip))) return jsonR({ error: 'Unauthorized' }, 401);
        const body = await req.json().catch(() => ({}));
        const { tool } = body;
        const days = Math.min(Math.max(parseInt(body.days, 10) || 1, 1), 365);
        const maxDevices = Math.min(Math.max(parseInt(body.maxDevices ?? 1, 10), 0), 100000);
        if (tool !== 'noitu' && tool !== 'caro') return jsonR({ error: "tool phải là 'noitu' hoặc 'caro'" }, 400);
        const rec = await genSignedKey(tool, KEY_SECRET, days);
        if (kv) {
          const ttl = Math.max(60, Math.floor((rec.expiresAt - Date.now()) / 1000));
          const _nowA = Date.now();
          const _createdAtVNA = fmtTimeVN(_nowA);
          const _expiresAtVNA = fmtVN(rec.expiresAt);
          const logId = kvKeyLog(todayVN(), _nowA, tool + '_' + randomId(4));
          const logMeta = { key: rec.key, tool: rec.tool, daysValid: days, source: 'admin', maxDevices, expiresAt: rec.expiresAt, ip, createdAt: _nowA, createdAtVN: _createdAtVNA, expiresAtVN: _expiresAtVNA };
          const logData = JSON.stringify(logMeta);
          const ops = [
            kv.put(logId, logData, { expirationTtl: ttl, metadata: logMeta }).catch(() => {}),
            kv.put(kvKeyMaxDev(rec.key), String(maxDevices), { expirationTtl: ttl }).catch(() => {}),
            kv.put(`key_days:${rec.key}`, String(days), { expirationTtl: ttl }).catch(() => {}),
          ];
          if (days > 1) {
            ops.push(kv.put(`key_expiry:${rec.key}`, String(rec.expiresAt), { expirationTtl: ttl }).catch(() => {}));
          }
          await Promise.all(ops);
        }
        return jsonR({ key: rec.key, tool: rec.tool, daysValid: days, maxDevices, expiresAt: rec.expiresAt, expiresAtVN: fmtVN(rec.expiresAt) });
      }

      if (method === 'GET' && path === '/api/admin/stats') {
        if (!(await _isAdminAuth(req, ADMIN_TOKEN, ip))) return jsonR({ error: 'Unauthorized' }, 401);
        if (!kv) return jsonR({ total: 0, noitu: 0, caro: 0, admin: 0, user: 0, multiDevice: 0, date: todayVN() });
        const date = todayVN();
        const allKeys = await kvListAll(kv, { prefix: 'k:' });
        const now = Date.now();
        const parsed = allKeys
          .map(k => k.metadata)
          .filter(Boolean)
          .filter(k => !k.expiresAt || k.expiresAt > now); // chỉ key chưa hết hạn
        return jsonR({
          total:       parsed.length,
          noitu:       parsed.filter(k => k.tool === 'noitu').length,
          caro:        parsed.filter(k => k.tool === 'caro').length,
          admin:       parsed.filter(k => k.source === 'admin').length,
          user:        parsed.filter(k => k.source === 'user').length,
          multiDevice: parsed.filter(k => k.maxDevices !== undefined && k.maxDevices !== 1).length,
          date,
        });
      }

      if (method === 'GET' && path === '/api/admin/keys') {
        if (!(await _isAdminAuth(req, ADMIN_TOKEN, ip))) return jsonR({ error: 'Unauthorized' }, 401);
        if (!kv) return jsonR({ keys: [], hasMore: false, nextCursor: null, date: todayVN() });

        const pageLimit = 50;
        const cursorParam = url.searchParams.get('cursor') || undefined;
        const listResult = await kv.list({ prefix: 'k:', limit: pageLimit, ...(cursorParam ? { cursor: cursorParam } : {}) });

        const now = Date.now();
        const pageKeys = listResult.keys;

        const needsFullRead = pageKeys.filter(k => !k.metadata || !k.metadata.createdAtVN);
        const fullVals = await Promise.all(needsFullRead.map(k => kv.get(k.name).catch(() => null)));
        const fullMap  = new Map(needsFullRead.map((k, i) => [k.name, fullVals[i]]));

        let parsed = pageKeys.map(k => {
          let data;
          if (k.metadata && k.metadata.createdAtVN) {
            data = k.metadata;
          } else {
            try {
              const fullData = JSON.parse(fullMap.get(k.name));
              data = fullData ? (k.metadata ? { ...fullData, ...k.metadata } : fullData) : null;
            } catch { return null; }
          }
          return data ? { ...data, logId: k.name } : null;
        }).filter(Boolean);

        parsed = parsed.filter(k => !k.expiresAt || k.expiresAt > now);

        const keys = await Promise.all(parsed.map(async k => {
          if (k.maxDevices !== undefined && k.key) {
            const nKey = k.key.trim().toUpperCase();
            const perDevEntries = await kvListAll(kv, { prefix: kvKeyDevicePrefix(nKey) });
            if (perDevEntries.length > 0) {
              k.usedDevices = perDevEntries.length;
            } else {
              const devRaw = await kv.get(kvKeyDevices(nKey)).catch(() => null);
              try { k.usedDevices = devRaw ? JSON.parse(devRaw).length : 0; }
              catch { k.usedDevices = 0; }
            }
          }
          return k;
        }));

        return jsonR({
          keys,
          hasMore: !listResult.list_complete,
          nextCursor: listResult.list_complete ? null : (listResult.cursor ?? null),
          date: todayVN(),
        });
      }

      if (method === 'POST' && path === '/api/admin/delete-key') {
        if (!(await _isAdminAuth(req, ADMIN_TOKEN, ip))) return jsonR({ error: 'Unauthorized' }, 401);
        if (!kv) return jsonR({ error: 'KV không khả dụng' }, 500);
        const { logId, key: keyStr } = await req.json().catch(() => ({}));
        if (!logId && !keyStr) return jsonR({ error: 'Thiếu logId hoặc key' }, 400);

        const ops = [];

        if (logId && logId.startsWith('k:')) {
          ops.push(kv.delete(logId).catch(() => {}));
        }

        if (keyStr) {
          const normalizedKey = keyStr.trim().toUpperCase();
          const revokeTtl = 30 * 24 * 3600;
          ops.push(
            kv.put(`revoked:${normalizedKey}`, JSON.stringify({ revokedAt: Date.now(), revokedAtVN: fmtVN(Date.now()) }), { expirationTtl: revokeTtl }).catch(() => {}),
          );
          ops.push(kv.delete(`key_expiry:${normalizedKey}`).catch(() => {}));
          ops.push(kv.delete(`key_days:${normalizedKey}`).catch(() => {}));
          ops.push(kv.delete(kvKeyDevices(normalizedKey)).catch(() => {}));
          ops.push(kv.delete(kvKeyMaxDev(normalizedKey)).catch(() => {}));
          const devEntriesToDelete = await kvListAll(kv, { prefix: kvKeyDevicePrefix(normalizedKey) });
          const prefix3 = kvKeyDevicePrefix(normalizedKey);
          devEntriesToDelete.forEach(e => {
            ops.push(kv.delete(e.name).catch(() => {}));
            const deviceId = e.name.slice(prefix3.length);
            if (deviceId) ops.push(kv.delete(`session_secret:${deviceId}`).catch(() => {}));
          });
        }

        await Promise.all(ops);
        return jsonR({ ok: true });
      }

      if (method === 'GET' && path === '/api/admin/key-devices') {
        if (!(await _isAdminAuth(req, ADMIN_TOKEN, ip))) return jsonR({ error: 'Unauthorized' }, 401);
        if (!kv) return jsonR({ error: 'KV không khả dụng' }, 500);
        const key = url.searchParams.get('key')?.trim().toUpperCase() ?? '';
        if (!key) return jsonR({ error: 'Missing key param' }, 400);
        const maxRaw = await kv.get(kvKeyMaxDev(key)).catch(() => null);
        const maxDevices = maxRaw !== null ? parseInt(maxRaw, 10) : null;
        const perDevEntries = await kvListAll(kv, { prefix: kvKeyDevicePrefix(key) });
        let devices;
        if (perDevEntries.length > 0) {
          devices = perDevEntries.map(e => e.name.slice(kvKeyDevicePrefix(key).length));
        } else {
          const devRaw = await kv.get(kvKeyDevices(key)).catch(() => null);
          try { devices = devRaw ? JSON.parse(devRaw) : []; }
          catch { devices = []; }
        }
        return jsonR({ key, devices, usedDevices: devices.length, maxDevices });
      }

      if (method === 'POST' && path === '/api/admin/reset-key-devices') {
        if (!(await _isAdminAuth(req, ADMIN_TOKEN, ip))) return jsonR({ error: 'Unauthorized' }, 401);
        if (!kv) return jsonR({ error: 'KV không khả dụng' }, 500);
        const { key: keyStr } = await req.json().catch(() => ({}));
        const normalizedKey = keyStr?.trim().toUpperCase() ?? '';
        if (!normalizedKey) return jsonR({ error: 'Missing key' }, 400);
        const devEntriesToReset = await kvListAll(kv, { prefix: kvKeyDevicePrefix(normalizedKey) });
        const prefixReset = kvKeyDevicePrefix(normalizedKey);
        const resetOps = devEntriesToReset.flatMap(e => {
          const deviceId = e.name.slice(prefixReset.length);
          const ops = [kv.delete(e.name).catch(() => {})];
          if (deviceId) ops.push(kv.delete(`session_secret:${deviceId}`).catch(() => {}));
          return ops;
        });
        await Promise.all(resetOps);
        await kv.delete(kvKeyDevices(normalizedKey)).catch(() => {});
        return jsonR({ ok: true, message: 'Đã reset danh sách thiết bị thành công.' });
      }

      if (method === 'GET' && path === '/api/admin/revoked-list') {
        if (!(await _isAdminAuth(req, ADMIN_TOKEN, ip))) return jsonR({ error: 'Unauthorized' }, 401);
        if (!kv) return jsonR({ keys: [], count: 0 });
        const allKeys = await kvListAll(kv, { prefix: 'revoked:' });
        const vals = await Promise.all(allKeys.map(k => kv.get(k.name).catch(() => null)));
        const keys = allKeys.map((k, i) => {
          const meta = (() => { try { return JSON.parse(vals[i]); } catch { return {}; } })();
          return { key: k.name.replace('revoked:', ''), ...meta };
        }).sort((a, b) => (b.revokedAt || 0) - (a.revokedAt || 0));
        return jsonR({ keys, count: keys.length });
      }

      if (method === 'GET' && path === '/api/admin/bypass-list') {
        if (!(await _isAdminAuth(req, ADMIN_TOKEN, ip))) return jsonR({ error: 'Unauthorized' }, 401);
        if (!kv) return jsonR({ verified: [], pending: [], date: todayVN() });
        const [vKeys, pKeys] = await Promise.all([
          kvListAll(kv, { prefix: 'bypass:' }),
          kvListAll(kv, { prefix: 'bypass_pending:' }),
        ]);
        return jsonR({ verified: vKeys.map(k => k.name), pending: pKeys.map(k => k.name), date: todayVN() });
      }

      if (method === 'POST' && path === '/api/admin/revoke-bypass') {
        if (!(await _isAdminAuth(req, ADMIN_TOKEN, ip))) return jsonR({ error: 'Unauthorized' }, 401);
        if (!kv) return jsonR({ error: 'KV không khả dụng' }, 500);
        const { kvKey } = await req.json().catch(() => ({}));
        if (!kvKey || (!kvKey.startsWith('bypass:') && !kvKey.startsWith('bypass_pending:')))
          return jsonR({ error: 'kvKey không hợp lệ' }, 400);
        await kv.delete(kvKey).catch(() => {});
        return jsonR({ ok: true });
      }

      if (method === 'GET' && path === '/api/admin/keys-7day') {
        if (!(await _isAdminAuth(req, ADMIN_TOKEN, ip))) return jsonR({ error: 'Unauthorized' }, 401);
        if (!kv) return jsonR({ days: [], total: 0 });
        // KV `k:` log entries embed createdAt → bucket by VN date
        const entries = await kvListAll(kv, { prefix: 'k:' });
        const buckets = {};   // date string -> { total, noitu, caro }
        for (const k of entries) {
          const meta = k.metadata;
          if (!meta || !meta.createdAt) continue;
          const d = new Date(meta.createdAt);
          // VN date YYYY-MM-DD
          const vn = new Date(d.toLocaleString('en-US', { timeZone: 'Asia/Ho_Chi_Minh' }));
          const ymd = vn.getFullYear() + '-' + String(vn.getMonth()+1).padStart(2,'0') + '-' + String(vn.getDate()).padStart(2,'0');
          if (!buckets[ymd]) buckets[ymd] = { date: ymd, total: 0, noitu: 0, caro: 0 };
          buckets[ymd].total++;
          if (meta.tool === 'noitu') buckets[ymd].noitu++;
          else if (meta.tool === 'caro') buckets[ymd].caro++;
        }
        // Build the last 7 days timeline (oldest → newest)
        const series = [];
        const today = new Date(new Date().toLocaleString('en-US', { timeZone: 'Asia/Ho_Chi_Minh' }));
        for (let i = 6; i >= 0; i--) {
          const dt = new Date(today); dt.setDate(today.getDate() - i);
          const ymd = dt.getFullYear() + '-' + String(dt.getMonth()+1).padStart(2,'0') + '-' + String(dt.getDate()).padStart(2,'0');
          series.push(buckets[ymd] || { date: ymd, total: 0, noitu: 0, caro: 0 });
        }
        return jsonR({ days: series, total: entries.length });
      }

      // Nonce migration monitoring — check % clients sending nonce before enforcing deadline
      if (method === 'GET' && path === '/api/admin/nonce-stats') {
        if (!(await _isAdminAuth(req, ADMIN_TOKEN, ip))) return jsonR({ error: 'Unauthorized' }, 401);
        const deadline = new Date(_NONCE_REQUIRED_AFTER).toISOString();
        const daysLeft = Math.max(0, Math.ceil((_NONCE_REQUIRED_AFTER - Date.now()) / 86400000));
        return jsonR({
          deadline,
          daysLeft,
          enforcing: _isNonceRequired(),
          nonceOk:   _sec.nonceOk   ?? 0,
          nonceMiss: _sec.nonceMiss ?? 0,
          pctReady:  (_sec.nonceOk ?? 0) + (_sec.nonceMiss ?? 0) > 0
            ? Math.round((_sec.nonceOk ?? 0) / ((_sec.nonceOk ?? 0) + (_sec.nonceMiss ?? 0)) * 100)
            : null,
        });
      }

      if (method === 'GET' && path === '/api/admin/security-stats') {
        if (!(await _isAdminAuth(req, ADMIN_TOKEN, ip))) return jsonR({ error: 'Unauthorized' }, 401);
        return jsonR({
          ..._sec,
          memRateMapSize:    _memRateMap.size,
          uaRateMapSize:     _uaRateMap.size,
          powMapSize:        _powStore.size,
          banMapSize:        _banMap.size,
          repeatFailMapSize: _repeatFail.size,
          honeypotPathCount: _HONEYPOT.size,
          secLog:            _secLog.slice(0, 100),
          dcAsnCount:        _DC_ASNS.size,
        });
      }

      return jsonR({ error: 'Not found' }, 404);
    } catch (err) {
      return jsonR({ error: String(err) }, 500);
    }
  },
};
