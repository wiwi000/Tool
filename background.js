const SERVER = 'https://wyndev-key-server.nhwi1003.workers.dev';

// --- Exponential backoff helper ---
const _retryState = { fails: 0, until: 0 };
function _backoffMs() {
  // 0 fails → 0ms, 1 → 2s, 2 → 4s, 3 → 8s, cap 60s
  return _retryState.fails === 0 ? 0 : Math.min(2000 * Math.pow(2, _retryState.fails - 1), 60000);
}
function _onNetSuccess() { _retryState.fails = 0; _retryState.until = 0; }
function _onNetFail()    { _retryState.fails++; _retryState.until = Date.now() + _backoffMs(); }

async function getDeviceId() {
  return new Promise((resolve) => {
    chrome.storage.local.get({ _deviceId: '' }, (s) => {
      if (s._deviceId) { resolve(s._deviceId); return; }
      const id = (typeof crypto !== 'undefined' && crypto.randomUUID)
        ? crypto.randomUUID()
        : Math.random().toString(36).slice(2) + Date.now().toString(36);
      chrome.storage.local.set({ _deviceId: id }, () => resolve(id));
    });
  });
}

async function getStoredKey() {
  return new Promise((resolve) => {
    chrome.storage.local.get(
      { _licenseKey: '', _licenseExpiry: 0, licenseKey: '', licenseExpiry: 0 },
      (s) => {
        resolve({
          key:       s._licenseKey || s.licenseKey || '',
          expiresAt: s._licenseExpiry || s.licenseExpiry || 0,
        });
      }
    );
  });
}

async function storeKey(key, expiresAt) {
  return new Promise((resolve) => {
    chrome.storage.local.set({
      _licenseKey:    key,
      _licenseExpiry: expiresAt,
      licenseKey:     key,
      licenseExpiry:  expiresAt,
    }, resolve);
  });
}

const _SIG_ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

async function _getSessionSecret() {
  return new Promise((resolve) => {
    chrome.storage.local.get({ _sessionSecret: '' }, s => resolve(s._sessionSecret || ''));
  });
}

function _genNonce() {
  const arr = new Uint8Array(16);
  (self.crypto || crypto).getRandomValues(arr);
  return Array.from(arr, b => b.toString(16).padStart(2, '0')).join('');
}

async function _signReq(action, ts, deviceId, nonce = '') {
  try {
    const secret = await _getSessionSecret();
    if (!secret) return '';
    const key = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(secret),
      { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
    );
    const payload = action + ':' + ts + ':' + (deviceId || '') + (nonce ? ':' + nonce : '');
    const mac   = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
    const bytes = new Uint8Array(mac).slice(0, 10);
    let bits = 0, val = 0, out = '';
    for (const b of bytes) { val = (val << 8) | b; bits += 8; while (bits >= 5) { bits -= 5; out += _SIG_ALPHA[(val >>> bits) & 31]; } }
    if (bits > 0) out += _SIG_ALPHA[(val << (5 - bits)) & 31];
    return out;
  } catch { return ''; }
}

async function serverPost(path, body, timeoutMs = 10000) {
  // Honour backoff window — fail fast if we're in a cooldown period
  if (_retryState.until > Date.now()) {
    throw Object.assign(new Error('offline'), { offline: true });
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(SERVER + path, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify(body),
      signal:  controller.signal,
    });
    clearTimeout(timer);
    _onNetSuccess();
    const json = await res.json();
    return { ok: res.ok, status: res.status, data: json };
  } catch (err) {
    clearTimeout(timer);
    _onNetFail();
    throw err;
  }
}

async function storeSessionSecret(secret) {
  return new Promise((resolve) => {
    chrome.storage.local.set({ _sessionSecret: secret || '' }, resolve);
  });
}

async function handleValidateKey(key) {
  const deviceId = await getDeviceId();
  const ts = Date.now();
  const { ok, data } = await serverPost('/api/validate-key', { key, deviceId, ts });
  if (ok && data.valid) {
    await storeKey(key, data.expiresAt || 0);
    if (data.sessionSecret) {
      await storeSessionSecret(data.sessionSecret);
    }
    return { valid: true, expiresAt: data.expiresAt };
  }
  return { valid: false, error: data?.error || 'Key không hợp lệ' };
}

async function handleCheckLicense() {
  const { key, expiresAt } = await getStoredKey();
  if (!key) return { valid: false, error: 'Chưa có key' };

  if (expiresAt > Date.now()) {
    (async () => {
      try {
        const deviceId = await getDeviceId();
        const ts = Date.now();
        const { ok, data } = await serverPost('/api/validate-key', { key, deviceId, ts });
        if (ok && data.valid) {
          await storeKey(key, data.expiresAt || expiresAt);
          if (data.sessionSecret) await storeSessionSecret(data.sessionSecret);
        } else if (ok && !data.valid) {
          await storeKey('', 0);
          await storeSessionSecret('');
        }
      } catch { /* ignore network errors */ }
    })();
    return { valid: true, expiresAt };
  }

  try {
    const deviceId = await getDeviceId();
    const ts = Date.now();
    const { ok, data } = await serverPost('/api/validate-key', { key, deviceId, ts });
    if (ok && data.valid) {
      await storeKey(key, data.expiresAt || 0);
      if (data.sessionSecret) await storeSessionSecret(data.sessionSecret);
      return { valid: true, expiresAt: data.expiresAt };
    }
    return { valid: false, error: data?.error || 'Key hết hạn' };
  } catch {
    if (expiresAt > 0 && (expiresAt + 30 * 60 * 1000) > Date.now()) {
      return { valid: true, expiresAt, cached: true };
    }
    return { valid: false, error: 'Không kết nối được server' };
  }
}

async function handleSuggest(message) {
  const { key, expiresAt } = await getStoredKey();
  if (!key)                                   return { error: 'KEY_REQUIRED' };
  if (expiresAt > 0 && expiresAt < Date.now()) return { error: 'KEY_EXPIRED' };

  const deviceId = await getDeviceId();
  const ts  = Date.now();
  const nonce = _genNonce();
  const sig = await _signReq('noitu-suggest', ts, deviceId, nonce);
  const { ok, data } = await serverPost('/api/noitu/suggest', {
    key,
    deviceId, ts, sig, nonce,
    lastSyllable: message.lastSyllable,
    usedWords:    message.usedWords    || [],
    invalidWords: message.invalidWords || [],
    handicapMode: message.handicapMode || false,
  }, 12000);

  if (!ok) return { error: data?.error || 'Server error' };
  return data;
}

async function handleVtvAnagram(scrambled) {
  const { key, expiresAt } = await getStoredKey();
  if (!key)                                   return { answers: [], error: 'KEY_REQUIRED' };
  if (expiresAt > 0 && expiresAt < Date.now()) return { answers: [], error: 'KEY_EXPIRED' };

  const deviceId = await getDeviceId();
  const ts  = Date.now();
  const nonce = _genNonce();
  const sig = await _signReq('noitu-vtv-solve', ts, deviceId, nonce);
  const { ok, data } = await serverPost('/api/noitu/vtv-solve', {
    key, deviceId, ts, sig, nonce, scrambled,
  }, 10000);

  if (!ok) return { answers: [], error: data?.error || 'Server error' };
  return data;
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message.type === 'VALIDATE_KEY') {
    handleValidateKey(message.key)
      .then(sendResponse)
      .catch((err) => sendResponse({ valid: false, error: String(err) }));
    return true;
  }

  if (message.type === 'CHECK_LICENSE') {
    handleCheckLicense()
      .then(sendResponse)
      .catch((err) => sendResponse({ valid: false, error: String(err) }));
    return true;
  }

  if (message.type === 'SUGGEST_WORD') {
    handleSuggest(message)
      .then(sendResponse)
      .catch((err) => sendResponse({ error: String(err) }));
    return true;
  }

  if (message.type === 'SOLVE_VTV_ANAGRAM') {
    handleVtvAnagram(message.scrambled || '')
      .then(sendResponse)
      .catch((err) => sendResponse({ answers: [], error: String(err) }));
    return true;
  }

  if (message.type === 'GET_API_URL') {
    sendResponse({ apiUrl: SERVER, useLocalDict: false });
    return true;
  }
});

// --- Key expiry badge + alarm ---
async function _updateBadge() {
  const { key, expiresAt } = await getStoredKey();
  if (!key || expiresAt === 0) { chrome.action.setBadgeText({ text: '' }); return; }
  const remaining = expiresAt - Date.now();
  if (remaining <= 0) {
    chrome.action.setBadgeText({ text: 'EXP' });
    chrome.action.setBadgeBackgroundColor({ color: '#ff453a' });
  } else if (remaining < 3_600_000) { // < 1h
    chrome.action.setBadgeText({ text: '!1h' });
    chrome.action.setBadgeBackgroundColor({ color: '#ff9f0a' });
  } else if (remaining < 6 * 3_600_000) { // < 6h
    chrome.action.setBadgeText({ text: '!6h' });
    chrome.action.setBadgeBackgroundColor({ color: '#ffd60a' });
  } else {
    chrome.action.setBadgeText({ text: '' });
  }
}

// Run badge check on startup and every 5 minutes via alarm
chrome.alarms.create('expiry-badge', { periodInMinutes: 5 });
chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === 'expiry-badge') _updateBadge();
});
_updateBadge(); // immediate on load

// Update badge after key store/validate ops
chrome.storage.onChanged.addListener((changes) => {
  if ('_licenseExpiry' in changes || '_licenseKey' in changes) _updateBadge();
});
