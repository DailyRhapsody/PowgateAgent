/**
 * powgate edge adapter — Cloudflare Workers / Next.js middleware / Vercel Edge / Deno / Bun / Fetch.
 *
 * Self-contained compact implementation of the same protocol as the Python and Rust gates:
 *   powgate_seed / powgate_pass cookies = base64url(JSON) + "." + hex HMAC-SHA256(secret, kind+":"+body)
 *   /__powgate/verify, /__powgate/stats, /__powgate/metrics; policy option names; challenge page.
 *
 * Scope: fixed difficulty, per-IP violation escalation, shadow counters, rate limits, CIDR,
 * allowPaths/bots/extensions, client IP from platform headers (clientIpHeader), audit callback.
 * Thompson adaptive promotion and the autonomous agent live in the Python implementation.
 *
 * Store: in-memory by default (per isolate). For multi-isolate deployments pass
 * createUpstashStore({url, token}) (Upstash-compatible REST) or createKvStore(namespace).
 */

import { SOLVER_TEXT } from './solver-text.mjs';

const ALLOWED = new Set([
  'secret', 'difficulty', 'adaptive', 'store', 'seedTtlMs', 'passTtlMs', 'bindSeedToSubnet',
  'bindPassToSubnet', 'passCookie', 'seedCookie', 'verifyPath', 'statsPath', 'metricsPath',
  'adminToken', 'protectHtmlOnly', 'allowPaths', 'denyPaths', 'allowBots', 'allowExtensions',
  'allowIps', 'denyIps', 'rateLimit', 'verifyRateLimit', 'violationWindowSeconds', 'armsTtlSeconds',
  'locale', 'siteName', 'trustedProxies', 'clientIpHeader', 'secureCookies', 'auditSink', 'maxBodyBytes',
]);

const DEFAULT_ALLOW_PATHS = [
  '/.well-known/', '/robots.txt', '/favicon.ico', '/favicon.svg', '/sitemap.xml',
  '/feed', '/rss', '/atom.xml', '/llms.txt', '/manifest.webmanifest', '/apple-touch-icon',
];
const DEFAULT_ALLOW_BOTS = [
  'googlebot', 'bingbot', 'duckduckbot', 'baiduspider', 'yandexbot', 'applebot',
  'feedfetcher', 'feedly', 'inoreader', 'netnewswire', 'newsblur', 'miniflux',
  'telegrambot', 'slackbot', 'slack-imgproxy', 'twitterbot', 'facebookexternalhit',
  'linkedinbot', 'whatsapp', 'discordbot', 'pinterestbot', 'redditbot',
];
const DEFAULT_ALLOW_EXTENSIONS = [
  '.css', '.js', '.mjs', '.map', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp',
  '.avif', '.woff', '.woff2', '.ttf', '.otf', '.mp4', '.webm', '.mp3', '.ogg', '.pdf',
  '.zip', '.gz', '.br', '.txt', '.xml', '.json', '.wasm',
];

const enc = new TextEncoder();
const dec = new TextDecoder();

function b64urlEncode(str) {
  const bytes = enc.encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(s) {
  const pad = s.length % 4 ? '='.repeat(4 - (s.length % 4)) : '';
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return dec.decode(bytes);
}
function toHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
  return out;
}
function randomHex(n) {
  const buf = new Uint8Array(n);
  crypto.getRandomValues(buf);
  return toHex(buf);
}
async function hmacHex(secret, data) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(data));
  return toHex(new Uint8Array(sig));
}
async function sha256Hex(str) {
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(str));
  return toHex(new Uint8Array(digest));
}
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

// ---- IP helpers ----
export function normalizeIp(raw) {
  let ip = String(raw || '').trim();
  if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);
  const m = ip.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i);
  return m ? m[1] : ip;
}
function ipv4ToInt(ip) {
  const p = ip.split('.');
  if (p.length !== 4) return null;
  let n = 0;
  for (const x of p) {
    if (!/^\d{1,3}$/.test(x) || Number(x) > 255) return null;
    n = n * 256 + Number(x);
  }
  return n >>> 0;
}
function ipv6ToBigInt(ip) {
  if (!ip.includes(':')) return null;
  const [left, right] = ip.includes('::') ? ip.split('::') : [ip, null];
  const lp = left ? left.split(':') : [];
  const rp = right ? right.split(':') : [];
  if (right === null && lp.length !== 8) return null;
  const groups = [...lp, ...Array(Math.max(0, 8 - lp.length - rp.length)).fill('0'), ...rp];
  if (groups.length !== 8) return null;
  let v = 0n;
  for (let g of groups) {
    if (g.includes('.')) {
      const n = ipv4ToInt(g);
      if (n === null) return null;
      v = (v << 32n) | BigInt(n);
      continue;
    }
    if (g === '') g = '0';
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    v = (v << 16n) | BigInt(parseInt(g, 16));
  }
  return v;
}
export function ipInCidr(ipRaw, cidrRaw) {
  const ip = normalizeIp(ipRaw);
  let range = String(cidrRaw || '').trim();
  let bits = null;
  if (range.includes('/')) {
    const parts = range.split('/');
    range = normalizeIp(parts[0]);
    bits = Number(parts[1]);
  }
  const v4ip = ipv4ToInt(ip), v4net = ipv4ToInt(range);
  if (v4ip !== null && v4net !== null) {
    const w = bits === null ? 32 : bits;
    if (!Number.isInteger(w) || w < 0 || w > 32) return false;
    const mask = w === 0 ? 0 : (~0 << (32 - w)) >>> 0;
    return (v4ip & mask) === (v4net & mask);
  }
  const v6ip = ipv6ToBigInt(ip), v6net = ipv6ToBigInt(range);
  if (v6ip !== null && v6net !== null) {
    const w = bits === null ? 128 : bits;
    if (!Number.isInteger(w) || w < 0 || w > 128) return false;
    if (w === 0) return true;
    const shift = BigInt(128 - w);
    return (v6ip >> shift) === (v6net >> shift);
  }
  return false;
}
export function ipSubnet(ipRaw) {
  const ip = normalizeIp(ipRaw);
  if (!ip || ip === 'unknown') return 'unknown';
  if (ipv4ToInt(ip) !== null) {
    const p = ip.split('.');
    return `v4:${p[0]}.${p[1]}.${p[2]}.0/24`;
  }
  const v6 = ipv6ToBigInt(ip);
  if (v6 !== null) {
    return `v6:${((v6 >> 112n) & 0xffffn).toString(16)}:${((v6 >> 96n) & 0xffffn).toString(16)}:${((v6 >> 80n) & 0xffffn).toString(16)}::/48`;
  }
  return 'unknown';
}

export function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of String(header).split(';')) {
    const i = part.indexOf('=');
    if (i === -1) continue;
    const k = part.slice(0, i).trim();
    if (!k || k in out) continue;
    const v = part.slice(i + 1).trim();
    try { out[k] = decodeURIComponent(v); } catch { out[k] = v; }
  }
  return out;
}
function serializeCookie(name, value, { maxAge, secure } = {}) {
  let s = `${name}=${encodeURIComponent(value)}; Path=/; SameSite=Lax; HttpOnly`;
  if (secure) s += '; Secure';
  if (typeof maxAge === 'number') s += `; Max-Age=${Math.max(0, Math.floor(maxAge))}`;
  return s;
}

// ---- canonical JSON + audit chain ----
export function canonicalJson(v) {
  if (v === null || v === undefined) return 'null';
  if (typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map((x) => canonicalJson(x === undefined ? null : x)).join(',')}]`;
  const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(',')}}`;
}

/**
 * Wrap a sink (function or {append}) into a SHA-256 hash-chained audit log matching
 * the Python/Rust format (seq, prev, hash). Appends are queued to preserve order.
 * Call `await sink.flush()` when you need all queued entries delivered.
 */
export function createChainedAuditSink(target) {
  const GENESIS = '0'.repeat(64);
  let prev = GENESIS;
  let seq = 0;
  let queue = Promise.resolve();
  const send = typeof target === 'function' ? target : (e) => target.append(e);
  const api = {
    append(event) {
      queue = queue.then(async () => {
        const entry = { seq: ++seq, ...event, prev };
        if (entry.ts === undefined) entry.ts = Date.now();
        entry.hash = await sha256Hex(canonicalJson(entry));
        prev = entry.hash;
        try { await send(entry); } catch { /* audit delivery must not break requests */ }
      }).catch(() => {});
      return queue;
    },
    flush() { return queue; },
  };
  return api;
}

// ---- stores ----
export function createMemoryStore() {
  const data = new Map();
  const live = (k) => {
    const hit = data.get(k);
    if (!hit) return null;
    if (hit.exp && hit.exp <= Date.now()) { data.delete(k); return null; }
    return hit;
  };
  return {
    async get(k) { const h = live(k); return h ? h.value : null; },
    async set(k, v, opts = {}) {
      if (opts.nx && live(k)) return null;
      data.set(k, { value: String(v), exp: opts.ex ? Date.now() + opts.ex * 1000 : 0 });
      return 'OK';
    },
    async incr(k, ex) {
      const h = live(k);
      const next = (h ? Number(h.value) || 0 : 0) + 1;
      data.set(k, { value: String(next), exp: h && h.exp ? h.exp : ex ? Date.now() + ex * 1000 : 0 });
      return next;
    },
  };
}

/** Upstash-compatible REST store over fetch (recommended for multiple Workers isolates). */
export function createUpstashStore({ url, token, fetchImpl = globalThis.fetch, prefix = 'powgate:' }) {
  if (!url || !token) throw new Error('createUpstashStore requires url and token');
  const cmd = async (...args) => {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify(args),
    });
    if (!res.ok) throw new Error(`upstash http ${res.status}`);
    const data = await res.json();
    if (data && data.error) throw new Error(String(data.error));
    return data ? data.result : null;
  };
  const k = (key) => prefix + key;
  const INCR = "local c = redis.call('INCR', KEYS[1]); if c == 1 and tonumber(ARGV[1]) > 0 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end; return c";
  return {
    async get(key) { const v = await cmd('GET', k(key)); return v == null ? null : String(v); },
    async set(key, value, opts = {}) {
      const args = ['SET', k(key), String(value)];
      if (opts.nx) args.push('NX');
      if (opts.ex) args.push('EX', String(opts.ex));
      const v = await cmd(...args);
      return v == null ? null : String(v);
    },
    async incr(key, ex) { return Number(await cmd('EVAL', INCR, 1, k(key), String(ex || 0))); },
  };
}

/** Cloudflare KV store (eventually consistent; fine for coarse rate limits/violations). */
export function createKvStore(kv, { prefix = 'powgate:' } = {}) {
  const k = (key) => prefix + key;
  return {
    async get(key) { return await kv.get(k(key)); },
    async set(key, value, opts = {}) {
      if (opts.nx && (await kv.get(k(key))) != null) return null;
      await kv.put(k(key), String(value), opts.ex ? { expirationTtl: Math.max(60, opts.ex) } : undefined);
      return 'OK';
    },
    async incr(key, ex) {
      const cur = Number(await kv.get(k(key)) || 0) + 1;
      await kv.put(k(key), String(cur), ex ? { expirationTtl: Math.max(60, ex) } : undefined);
      return cur;
    },
  };
}

// ---- challenge page ----
const TEXT = {
  en: {
    title: 'One moment — checking your browser',
    body: 'This site uses a small proof-of-work check to keep bulk scrapers out. It runs in your browser and usually takes under a second.',
    working: 'Checking your browser…', retrying: 'Retrying…',
    timeout: 'This is taking longer than usual. Reload to try again.',
    rejected: 'Verification failed. Reload to try again.', network: 'Network error. Reload to try again.',
  },
  zh: {
    title: '稍等 — 正在校验浏览器',
    body: '本站用一个轻量的工作量证明来拦住批量爬虫。计算在你的浏览器里完成，通常不到一秒。',
    working: '正在校验浏览器…', retrying: '正在重试…',
    timeout: '用时超出预期，请刷新页面重试。', rejected: '校验未通过，请刷新页面重试。', network: '网络异常，请刷新页面重试。',
  },
};
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function pickLocale(al) {
  return /^\s*zh\b/i.test(String(al || '')) ? 'zh' : 'en';
}
export function renderChallengePage({ nonce, difficulty, verifyPath, locale, siteName }) {
  const loc = locale === 'zh' ? 'zh' : 'en';
  const t = TEXT[loc];
  const cfg = { nonce, difficulty, verify: verifyPath, text: { working: t.working, retrying: t.retrying, timeout: t.timeout, rejected: t.rejected, network: t.network } };
  const title = siteName ? `${t.title} · ${siteName}` : t.title;
  const cfgJson = JSON.stringify(cfg).replace(/</g, '\\u003c');
  return `<!doctype html>
<html lang="${loc}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>${escapeHtml(title)}</title>
<style>
:root{color-scheme:light dark}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;font:15px/1.6 system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;background:#f6f7f9;color:#1c1e21}
@media (prefers-color-scheme:dark){body{background:#0f1115;color:#e6e8eb}.card{background:#171a21;border-color:#2a2f3a!important}.track{background:#232833!important}}
.card{max-width:420px;width:100%;background:#fff;border:1px solid #e3e6ea;border-radius:14px;padding:28px 26px;text-align:center}
h1{font-size:17px;margin:0 0 10px;font-weight:600}
p{margin:0 0 18px;color:#6b7280;font-size:14px}
.track{height:6px;background:#eceff3;border-radius:99px;overflow:hidden;margin:16px 0 10px}
#pg-bar{height:100%;width:4%;background:#4f7cff;transition:width .2s ease}
#pg-status{font-size:13px;color:#6b7280;margin:0}
#pg-retry{display:none;margin-top:14px;padding:8px 16px;border-radius:8px;border:1px solid #cfd5dd;background:transparent;color:inherit;font:inherit;cursor:pointer}
</style>
</head>
<body>
<main class="card">
<h1>${escapeHtml(t.title)}</h1>
<p>${escapeHtml(t.body)}</p>
<div class="track"><div id="pg-bar"></div></div>
<p id="pg-status" role="status" aria-live="polite"></p>
<button id="pg-retry" type="button">${loc === 'zh' ? '重试' : 'Retry'}</button>
</main>
<script>window.__POWGATE__=${cfgJson};</script>
<script>${SOLVER_TEXT}</script>
</body>
</html>`;
}

// ---- gate ----
function validate(options) {
  const errors = [];
  if (!options || typeof options !== 'object') return ['options must be an object'];
  for (const k of Object.keys(options)) if (!ALLOWED.has(k)) errors.push(`unknown option: ${k}`);
  if (typeof options.secret !== 'string' || options.secret.length < 16) errors.push('secret must be a string of at least 16 characters');
  if (options.secret && /replace-with|change-me|use-env/i.test(options.secret)) errors.push('secret looks like a placeholder');
  for (const k of ['allowPaths', 'denyPaths', 'allowBots', 'allowExtensions', 'allowIps', 'denyIps', 'trustedProxies']) {
    if (options[k] !== undefined && !Array.isArray(options[k])) errors.push(`${k} must be an array`);
  }
  for (const k of ['rateLimit', 'verifyRateLimit']) {
    if (options[k] !== undefined && options[k] !== false && (typeof options[k] !== 'object' || options[k] === null)) errors.push(`${k} must be an object or false`);
  }
  return errors;
}

export function createFetchGate(options = {}) {
  const errors = validate(options);
  if (errors.length) throw new Error(`powgate: invalid options — ${errors.join('; ')}`);
  const cfg = {
    secret: options.secret,
    difficulty: options.difficulty ?? 4,
    adaptive: {
      enabled: options.adaptive?.enabled === true,
      shadow: options.adaptive?.shadow !== false,
      base: options.adaptive?.base ?? options.difficulty ?? 4,
      max: options.adaptive?.max ?? Math.min(6, (options.adaptive?.base ?? options.difficulty ?? 4) + 1),
      violationsToEscalate: Math.max(1, Math.round(Number(options.adaptive?.violationsToEscalate ?? 2)) || 2),
    },
    seedTtlMs: options.seedTtlMs ?? 5 * 60_000,
    passTtlMs: options.passTtlMs ?? 7 * 24 * 60 * 60_000,
    bindSeedToSubnet: options.bindSeedToSubnet !== false,
    bindPassToSubnet: options.bindPassToSubnet === true,
    passCookie: options.passCookie ?? 'powgate_pass',
    seedCookie: options.seedCookie ?? 'powgate_seed',
    verifyPath: options.verifyPath ?? '/__powgate/verify',
    statsPath: options.statsPath ?? '/__powgate/stats',
    metricsPath: options.metricsPath ?? '/__powgate/metrics',
    adminToken: options.adminToken ?? null,
    protectHtmlOnly: options.protectHtmlOnly !== false,
    allowPaths: options.allowPaths ?? DEFAULT_ALLOW_PATHS,
    denyPaths: options.denyPaths ?? [],
    allowBots: (options.allowBots ?? DEFAULT_ALLOW_BOTS).map((v) => (v instanceof RegExp ? new RegExp(v.source, v.flags.replace(/[gy]/g, '')) : new RegExp(String(v), 'i'))),
    allowExtensions: (options.allowExtensions ?? DEFAULT_ALLOW_EXTENSIONS).map((s) => String(s).toLowerCase()),
    allowIps: options.allowIps ?? [],
    denyIps: options.denyIps ?? [],
    trustedProxies: options.trustedProxies ?? [],
    clientIpHeader: options.clientIpHeader ?? null,
    secureCookies: options.secureCookies ?? 'auto',
    rateLimit: options.rateLimit === false ? false : { limit: 120, windowMs: 60_000, ...(options.rateLimit || {}) },
    verifyRateLimit: options.verifyRateLimit === false ? false : { limit: 20, windowMs: 60_000, ...(options.verifyRateLimit || {}) },
    violationWindowSeconds: options.violationWindowSeconds ?? 600,
    locale: options.locale ?? 'auto',
    siteName: options.siteName ?? '',
    auditSink: options.auditSink ?? null,
    maxBodyBytes: options.maxBodyBytes ?? 1024 * 1024,
  };
  const store = options.store || createMemoryStore();
  const stats = { allowed: 0, challenged: 0, passed: 0, failed: 0, denied: 0, rateLimited: 0, abandoned: 0, difficulties: {}, shadow: new Map() };
  let policyHashPromise = null;
  const stable = {};
  for (const k of [...ALLOWED].sort()) {
    if (['store', 'auditSink'].includes(k) || options[k] === undefined) continue;
    stable[k] = options[k];
  }
  const getPolicyHash = () => (policyHashPromise ??= sha256Hex(canonicalJson(stable)));

  const hashId = async (value) => (await hmacHex(cfg.secret, `id:${value}`)).slice(0, 16);

  async function emit(type, payload) {
    if (!cfg.auditSink) return;
    try {
      const event = { ts: Date.now(), type, policyHash: await getPolicyHash(), ...payload };
      if (typeof cfg.auditSink === 'function') await cfg.auditSink(event);
      else if (typeof cfg.auditSink.append === 'function') await cfg.auditSink.append(event);
    } catch { /* never break requests */ }
  }

  async function signToken(kind, payload) {
    const body = b64urlEncode(JSON.stringify(payload));
    return `${body}.${await hmacHex(cfg.secret, `${kind}:${body}`)}`;
  }
  async function verifyToken(kind, token) {
    if (typeof token !== 'string') return null;
    const i = token.lastIndexOf('.');
    if (i <= 0) return null;
    const body = token.slice(0, i), sig = token.slice(i + 1);
    const expected = await hmacHex(cfg.secret, `${kind}:${body}`);
    if (!safeEqual(sig, expected)) return null;
    try {
      const payload = JSON.parse(b64urlDecode(body));
      if (!payload || typeof payload !== 'object' || typeof payload.e !== 'number' || payload.e <= Date.now()) return null;
      return payload;
    } catch { return null; }
  }

  function resolveIp(request) {
    if (!cfg.clientIpHeader) return 'unknown';
    const v = request.headers.get(cfg.clientIpHeader);
    return v ? normalizeIp(v.split(',')[0].trim()) : 'unknown';
  }
  function isSecure(request) {
    if (cfg.secureCookies === true) return true;
    if (cfg.secureCookies === false) return false;
    try { if (new URL(request.url).protocol === 'https:') return true; } catch { /* ignore */ }
    return false;
  }
  const pathAllowed = (list, path) => list.some((p) => (p.endsWith('*') ? path.startsWith(p.slice(0, -1)) : p.endsWith('/') ? path.startsWith(p) : path === p));

  async function decide(request, url, ip) {
    const path = url.pathname;
    const method = (request.method || 'GET').toUpperCase();
    let d;
    if (method !== 'GET' && method !== 'HEAD') d = { action: 'allow', reason: 'method' };
    else if (pathAllowed(cfg.allowPaths, path)) d = { action: 'allow', reason: 'allow-path' };
    else if (pathAllowed(cfg.denyPaths, path)) { stats.denied++; d = { action: 'deny', reason: 'deny-path' }; }
    else if (cfg.denyIps.some((c) => ipInCidr(ip, c))) { stats.denied++; d = { action: 'deny', reason: 'deny-ip' }; }
    else if (cfg.allowIps.some((c) => ipInCidr(ip, c))) d = { action: 'allow', reason: 'allow-ip' };
    else {
      const cookies = parseCookies(request.headers.get('cookie'));
      const pass = await verifyToken('pass', cookies[cfg.passCookie]);
      if (pass && (!cfg.bindPassToSubnet || !pass.b || pass.b === (await hashId(ipSubnet(ip))))) d = { action: 'allow', reason: 'pass' };
      else {
        const ua = request.headers.get('user-agent') || '';
        if (ua && cfg.allowBots.some((re) => re.test(ua))) d = { action: 'allow', reason: 'bot-allow' };
        else if (cfg.protectHtmlOnly && path.includes('.') && !path.endsWith('/') && cfg.allowExtensions.includes(path.slice(path.lastIndexOf('.')).toLowerCase())) d = { action: 'allow', reason: 'static' };
        else {
          let limited = false;
          if (cfg.rateLimit) {
            const key = `rl:${await hashId(ip)}`;
            const count = await store.incr(key, Math.ceil(cfg.rateLimit.windowMs / 1000));
            if (count > cfg.rateLimit.limit) { stats.rateLimited++; limited = true; }
          }
          if (limited) d = { action: 'rate-limit', reason: 'rate-limit' };
          else {
            const bucket = await hashId(ipSubnet(ip));
            const violations = Number(await store.get(`viol:${await hashId(ip)}`)) || 0;
            let diff = cfg.adaptive.base;
            let reason = 'baseline';
            if (violations >= cfg.adaptive.violationsToEscalate) { diff = cfg.adaptive.max; reason = 'violations'; }
            if (cfg.adaptive.shadow) {
              if (stats.shadow.size < 5000 || stats.shadow.has(bucket)) {
                const prev = stats.shadow.get(bucket) || { count: 0, higher: 0, reasons: {} };
                prev.count++;
                if (diff > cfg.adaptive.base) prev.higher++;
                prev.reasons[reason] = (prev.reasons[reason] || 0) + 1;
                prev.lastRec = diff;
                const existing = stats.shadow.get(bucket);
                stats.shadow.set(bucket, prev);
                if (!existing) stats.shadow.set(bucket, prev);
              }
              stats.challenged++;
              stats.difficulties[cfg.adaptive.base] = (stats.difficulties[cfg.adaptive.base] || 0) + 1;
              d = { action: 'challenge', reason: 'shadow', difficulty: cfg.adaptive.base, bucket };
            } else {
              stats.challenged++;
              stats.difficulties[diff] = (stats.difficulties[diff] || 0) + 1;
              d = { action: 'challenge', reason: cfg.adaptive.enabled ? reason : 'baseline', difficulty: diff, bucket };
            }
          }
        }
      }
    }
    await emit('gate.decision', { ipHash: await hashId(ip), bucket: d.bucket ?? null, action: d.action, reason: d.reason, difficulty: d.difficulty ?? null, method, path });
    return { ...d, ip };
  }

  async function challengeResponse(request, decision) {
    const ip = decision.ip;
    const difficulty = Math.min(6, Math.max(2, Math.round(decision.difficulty ?? cfg.difficulty)));
    const nonce = randomHex(12);
    const locale = cfg.locale === 'auto' ? pickLocale(request.headers.get('accept-language')) : cfg.locale;
    const html = renderChallengePage({ nonce, difficulty, verifyPath: cfg.verifyPath, locale, siteName: cfg.siteName });
    const payload = { n: nonce, d: difficulty, e: Date.now() + cfg.seedTtlMs, b: cfg.bindSeedToSubnet ? await hashId(ipSubnet(ip)) : '' };
    const cookie = serializeCookie(cfg.seedCookie, await signToken('seed', payload), { maxAge: Math.ceil(cfg.seedTtlMs / 1000), secure: isSecure(request) });
    const headers = new Headers({
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-powgate-difficulty': String(difficulty),
      'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; img-src data:",
    });
    headers.append('set-cookie', cookie);
    return new Response(html, { status: 200, headers });
  }

  async function verify(request, ip) {
    if ((request.method || 'GET').toUpperCase() !== 'POST') return json({ error: 'method not allowed' }, 405);
    if (cfg.verifyRateLimit) {
      try {
        const count = await store.incr(`vrl:${await hashId(ip)}`, Math.ceil(cfg.verifyRateLimit.windowMs / 1000));
        if (count > cfg.verifyRateLimit.limit) {
          await emit('gate.verify', { ipHash: await hashId(ip), ok: false, reason: 'rate_limited' });
          return json({ error: 'too many attempts' }, 429, { 'retry-after': String(Math.ceil(cfg.verifyRateLimit.windowMs / 1000)) });
        }
      } catch { /* store outage must not block verify */ }
    }
    const cookies = parseCookies(request.headers.get('cookie'));
    const seed = await verifyToken('seed', cookies[cfg.seedCookie]);
    if (!seed) {
      await emit('gate.verify', { ipHash: await hashId(ip), ok: false, reason: 'seed_invalid' });
      return json({ error: 'seed invalid or expired', retry: true }, 400);
    }
    if (cfg.bindSeedToSubnet && seed.b && seed.b !== (await hashId(ipSubnet(ip)))) {
      await emit('gate.verify', { ipHash: await hashId(ip), ok: false, reason: 'seed_subnet_mismatch' });
      return json({ error: 'seed does not match network', retry: true }, 400);
    }
    let body = null;
    try { body = await request.json(); } catch { body = null; }
    if (body && typeof body.report === 'string' && (body.report === 'timeout' || body.report === 'give_up')) {
      stats.abandoned++;
      const payload = { ipHash: await hashId(ip), difficulty: seed.d, reason: body.report };
      if (Number.isFinite(body.ms) && body.ms >= 0 && body.ms <= 600000) payload.ms = Math.round(body.ms);
      await emit('gate.challenge.abandon', payload);
      return json({ recorded: true }, 200);
    }
    const solveMs = body && Number.isFinite(body.ms) && body.ms >= 0 && body.ms <= 600000 ? Math.round(body.ms) : null;
    const counter = body && typeof body.counter === 'string' ? body.counter : '';
    const prefix = '0'.repeat(seed.d);
    const digest = counter && /^\d{1,32}$/.test(counter) ? await sha256Hex(`${seed.n}:${counter}`) : '';
    if (!digest.startsWith(prefix)) {
      stats.failed++;
      try { await store.incr(`viol:${await hashId(ip)}`, cfg.violationWindowSeconds); } catch { /* ignore */ }
      await emit('gate.verify', { ipHash: await hashId(ip), ok: false, reason: 'invalid_proof', difficulty: seed.d });
      return json({ error: 'invalid proof of work', difficulty: seed.d }, 400);
    }
    const fresh = await store.set(`used:${seed.n}`, '1', { nx: true, ex: Math.max(300, Math.ceil(cfg.seedTtlMs / 1000)) });
    if (fresh === null) {
      await emit('gate.verify', { ipHash: await hashId(ip), ok: false, reason: 'replay' });
      return json({ error: 'seed already used', retry: true }, 400);
    }
    stats.passed++;
    await emit('gate.verify', { ipHash: await hashId(ip), ok: true, difficulty: seed.d, ...(solveMs !== null ? { solveMs } : {}) });
    const passToken = await signToken('pass', { e: Date.now() + cfg.passTtlMs, r: randomHex(8), b: cfg.bindPassToSubnet ? await hashId(ipSubnet(ip)) : '' });
    const res = json({ ok: true }, 200);
    const secure = isSecure(request);
    res.headers.append('set-cookie', serializeCookie(cfg.passCookie, passToken, { maxAge: Math.ceil(cfg.passTtlMs / 1000), secure }));
    res.headers.append('set-cookie', serializeCookie(cfg.seedCookie, '', { maxAge: 0, secure }));
    return res;
  }

  function json(obj, status = 200, headers = {}) {
    return new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers } });
  }

  async function statsJson() {
    let higher = 0;
    const reasons = {};
    for (const rec of stats.shadow.values()) {
      if ((rec.lastRec ?? 0) > cfg.adaptive.base) higher++;
      for (const [k, n] of Object.entries(rec.reasons)) reasons[k] = (reasons[k] || 0) + n;
    }
    return {
      allowed: stats.allowed, challenged: stats.challenged, passed: stats.passed, failed: stats.failed,
      denied: stats.denied, rateLimited: stats.rateLimited, abandoned: stats.abandoned, difficulties: stats.difficulties,
      mode: cfg.adaptive.shadow ? 'shadow' : cfg.adaptive.enabled ? 'adaptive' : 'fixed',
      baseDifficulty: cfg.adaptive.base, policyHash: await getPolicyHash(),
      shadow: { buckets: stats.shadow.size, higher, reasons },
    };
  }

  async function handleEndpoint(request, url) {
    if (url.pathname === cfg.verifyPath) return verify(request, resolveIp(request));
    if (url.pathname === cfg.statsPath || url.pathname === cfg.metricsPath) {
      if (cfg.adminToken) {
        const given = request.headers.get('x-powgate-token') || '';
        if (!safeEqual(given, cfg.adminToken)) return json({ error: 'unauthorized' }, 401);
      }
      const s = await statsJson();
      if (url.pathname === cfg.statsPath) return json(s);
      const lines = [
        '# HELP powgate_allowed_total Requests allowed without challenge', '# TYPE powgate_allowed_total counter', `powgate_allowed_total ${s.allowed}`,
        '# HELP powgate_challenged_total Requests served the PoW challenge', '# TYPE powgate_challenged_total counter', `powgate_challenged_total ${s.challenged}`,
        '# HELP powgate_passed_total PoW verifications passed', '# TYPE powgate_passed_total counter', `powgate_passed_total ${s.passed}`,
        '# HELP powgate_failed_total PoW verifications failed', '# TYPE powgate_failed_total counter', `powgate_failed_total ${s.failed}`,
        '# HELP powgate_rate_limited_total Requests rejected by rate limit', '# TYPE powgate_rate_limited_total counter', `powgate_rate_limited_total ${s.rateLimited}`,
      ];
      for (const [d, n] of Object.entries(s.difficulties)) lines.push(`powgate_challenges_by_difficulty{difficulty="${d}"} ${n}`);
      return new Response(lines.join('\n') + '\n', { status: 200, headers: { 'content-type': 'text/plain; version=0.0.4; charset=utf-8' } });
    }
    return null;
  }

  async function run(request, callApp) {
    let url;
    try { url = new URL(request.url); } catch { return callApp(); }
    const isEndpoint = url.pathname === cfg.verifyPath || url.pathname === cfg.statsPath || url.pathname === cfg.metricsPath;
    if (isEndpoint) {
      try {
        if ((request.method || 'GET').toUpperCase() === 'POST') {
          const len = Number(request.headers.get('content-length') || 0);
          if (len > cfg.maxBodyBytes) return json({ error: 'payload too large' }, 413);
        }
        const res = await handleEndpoint(request, url);
        if (res) return res;
      } catch { return json({ error: 'gate temporarily unavailable', retry: true }, 503); }
    }
    const method = (request.method || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD') return callApp();
    const ip = resolveIp(request);
    let decision;
    try { decision = await decide(request, url, ip); } catch { stats.allowed++; return callApp(); }
    if (decision.action === 'allow') { stats.allowed++; return callApp(); }
    if (decision.action === 'deny') return json({ error: 'forbidden' }, 403);
    if (decision.action === 'rate-limit') return json({ error: 'too many requests' }, 429, { 'retry-after': String(Math.ceil(cfg.rateLimit.windowMs / 1000)) });
    return challengeResponse(request, decision);
  }

  return {
    policyHash: getPolicyHash,
    stats: statsJson,
    wrap(app) { return (request, ...rest) => run(request, () => app(request, ...rest)); },
    handler: (request, app, ...extra) => run(request, () => (app ? app(request, ...extra) : new Response('powgate: no handler provided', { status: 500 }))),
    // Exposed for tests/tooling
    _internals: { cfg, hashId, store },
  };
}
