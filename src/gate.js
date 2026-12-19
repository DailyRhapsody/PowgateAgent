/**
 * Core gate: signed cookies, PoW challenge/verify, policy rules, adaptive difficulty,
 * stats. Uses only Web-standard APIs (crypto.subtle, Response, URL) so it runs on
 * Node 20+, Cloudflare Workers, Deno, Bun and edge runtimes.
 */

import { verifyPow, sha256Hex } from './sha256.js';
import { canonicalJson } from './audit.js';
import {
  applyOutcome, clampDifficulty, emptyArmsState, normalizeAdaptive,
  normalizeArmsState, recommendDifficulty,
} from './policy.js';
import { renderChallengePage, pickLocale } from './challenge.js';
import { MemoryStore } from './store.js';

export const kPeerIp = Symbol.for('powgate.peerIp');

export const DEFAULT_ALLOW_PATHS = [
  '/.well-known/', '/robots.txt', '/favicon.ico', '/favicon.svg', '/sitemap.xml',
  '/feed', '/rss', '/atom.xml', '/llms.txt', '/manifest.webmanifest', '/apple-touch-icon',
];

export const DEFAULT_ALLOW_BOTS = [
  'googlebot', 'bingbot', 'duckduckbot', 'baiduspider', 'yandexbot', 'applebot',
  'feedfetcher', 'feedly', 'inoreader', 'netnewswire', 'newsblur', 'miniflux',
  'telegrambot', 'slackbot', 'slack-imgproxy', 'twitterbot', 'facebookexternalhit',
  'linkedinbot', 'whatsapp', 'discordbot', 'pinterestbot', 'redditbot',
];

export const DEFAULT_ALLOW_EXTENSIONS = [
  '.css', '.js', '.mjs', '.map', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp',
  '.avif', '.woff', '.woff2', '.ttf', '.otf', '.mp4', '.webm', '.mp3', '.ogg', '.pdf',
  '.zip', '.gz', '.br', '.txt', '.xml', '.json', '.wasm',
];

export const ALLOWED_OPTIONS = new Set([
  'secret', 'difficulty', 'adaptive', 'store', 'seedTtlMs', 'passTtlMs',
  'bindSeedToSubnet', 'bindPassToSubnet', 'passCookie', 'seedCookie',
  'verifyPath', 'statsPath', 'metricsPath', 'adminToken', 'protectHtmlOnly',
  'allowPaths', 'denyPaths', 'allowBots', 'allowExtensions', 'allowIps', 'denyIps',
  'rateLimit', 'verifyRateLimit', 'violationWindowSeconds', 'armsTtlSeconds',
  'locale', 'siteName', 'clock', 'rng', 'ipResolver', 'trustedProxies',
  'clientIpHeader', 'secureCookies', 'auditSink',
]);

const enc = new TextEncoder();

function toHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
  return out;
}

function randomHex(bytes = 16) {
  const buf = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(buf);
  return toHex(buf);
}

async function hmacHex(secret, data) {
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(data));
  return toHex(new Uint8Array(sig));
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// ---- base64url (UTF-8 safe) ----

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
  return new TextDecoder().decode(bytes);
}

export function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of String(header).split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (!k || k in out) continue;
    try { out[k] = decodeURIComponent(v); } catch { out[k] = v; }
  }
  return out;
}

function serializeCookie(name, value, { maxAge, httpOnly = true, sameSite = 'Lax', secure = false } = {}) {
  let s = `${name}=${encodeURIComponent(value)}; Path=/; SameSite=${sameSite}`;
  if (httpOnly) s += '; HttpOnly';
  if (secure) s += '; Secure';
  if (typeof maxAge === 'number') s += `; Max-Age=${Math.max(0, Math.floor(maxAge))}`;
  return s;
}

// ---- IP helpers (IPv4, IPv6, IPv4-mapped IPv6, CIDR) ----

export function normalizeIp(input) {
  let ip = String(input || '').trim();
  const mapped = ip.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i);
  if (mapped) ip = mapped[1];
  if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);
  return ip;
}

function ipv4ToInt(ip) {
  const p = ip.split('.');
  if (p.length !== 4) return null;
  let n = 0;
  for (const part of p) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const v = Number(part);
    if (v > 255) return null;
    n = (n * 256) + v;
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
  let bitsRaw = null;
  if (range.includes('/')) {
    const parts = range.split('/');
    range = normalizeIp(parts[0]);
    bitsRaw = Number(parts[1]);
  }
  const v4ip = ipv4ToInt(ip);
  const v4range = ipv4ToInt(range);
  if (v4ip !== null && v4range !== null) {
    const bits = bitsRaw === null ? 32 : bitsRaw;
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (v4ip & mask) === (v4range & mask);
  }
  const v6ip = ipv6ToBigInt(ip);
  const v6range = ipv6ToBigInt(range);
  if (v6ip !== null && v6range !== null) {
    const bits = bitsRaw === null ? 128 : bitsRaw;
    if (!Number.isInteger(bits) || bits < 0 || bits > 128) return false;
    if (bits === 0) return true;
    const shift = BigInt(128 - bits);
    return (v6ip >> shift) === (v6range >> shift);
  }
  return false;
}

export function ipSubnet(ipRaw) {
  const ip = normalizeIp(ipRaw);
  if (!ip || ip === 'unknown') return 'unknown';
  const v4 = ipv4ToInt(ip);
  if (v4 !== null) {
    const p = ip.split('.');
    return `v4:${p[0]}.${p[1]}.${p[2]}.0/24`;
  }
  const v6 = ipv6ToBigInt(ip);
  if (v6 !== null) {
    const g1 = (v6 >> 112n) & 0xffffn;
    const g2 = (v6 >> 96n) & 0xffffn;
    const g3 = (v6 >> 80n) & 0xffffn;
    return `v6:${g1.toString(16)}:${g2.toString(16)}:${g3.toString(16)}::/48`;
  }
  return 'unknown';
}

function asRegex(v) {
  if (v instanceof RegExp) {
    const flags = v.flags.replace(/[gy]/g, '');
    return new RegExp(v.source, flags);
  }
  return new RegExp(String(v), 'i');
}

export function validateGateOptions(options) {
  const errors = [];
  if (!options || typeof options !== 'object') return ['options must be an object'];
  for (const k of Object.keys(options)) {
    if (!ALLOWED_OPTIONS.has(k)) errors.push(`unknown option: ${k}`);
  }
  if (typeof options.secret !== 'string' || options.secret.length < 16) errors.push('secret must be a string of at least 16 characters');
  if (options.secret && /replace-with|change-me|use-env/i.test(options.secret)) errors.push('secret looks like a placeholder');
  if (options.difficulty !== undefined && (typeof options.difficulty !== 'number' || !Number.isFinite(options.difficulty))) errors.push('difficulty must be a number');
  if (options.adaptive !== undefined && (typeof options.adaptive !== 'object' || options.adaptive === null)) errors.push('adaptive must be an object');
  for (const key of ['allowPaths', 'denyPaths', 'allowBots', 'allowExtensions', 'allowIps', 'denyIps', 'trustedProxies']) {
    if (options[key] !== undefined && !Array.isArray(options[key])) errors.push(`${key} must be an array`);
  }
  for (const key of ['rateLimit', 'verifyRateLimit']) {
    if (options[key] !== undefined && options[key] !== false && (typeof options[key] !== 'object' || options[key] === null)) errors.push(`${key} must be an object or false`);
  }
  for (const key of ['allowPaths', 'allowIps', 'denyIps', 'trustedProxies', 'denyPaths']) {
    if (Array.isArray(options[key]) && options[key].some((p) => typeof p !== 'string')) errors.push(`${key} entries must be strings`);
  }
  if (options.secureCookies !== undefined && !['auto', true, false].includes(options.secureCookies)) errors.push('secureCookies must be true, false or "auto"');
  if (options.auditSink !== undefined && typeof options.auditSink !== 'function' && !(typeof options.auditSink === 'object' && options.auditSink !== null && typeof options.auditSink.append === 'function')) {
    errors.push('auditSink must be a function or an object with append(event)');
  }
  return errors;
}

export class Gate {
  constructor(options = {}) {
    const errors = validateGateOptions(options);
    if (errors.length) throw new Error(`powgate: invalid options — ${errors.join('; ')}`);
    this.secret = options.secret;
    this.adaptive = normalizeAdaptive({
      base: options.difficulty ?? 4,
      ...(options.adaptive || {}),
      min: options.adaptive?.min ?? (options.difficulty ?? 4),
      max: options.adaptive?.max ?? Math.min(6, (options.difficulty ?? 4) + 1),
    });
    this.difficulty = this.adaptive.base;
    this.store = options.store || new MemoryStore();

    this.seedTtlMs = options.seedTtlMs ?? 5 * 60_000;
    this.passTtlMs = options.passTtlMs ?? 7 * 24 * 60 * 60_000;
    this.bindSeedToSubnet = options.bindSeedToSubnet !== false;
    this.bindPassToSubnet = options.bindPassToSubnet === true;

    this.passCookie = options.passCookie ?? 'powgate_pass';
    this.seedCookie = options.seedCookie ?? 'powgate_seed';
    this.verifyPath = options.verifyPath ?? '/__powgate/verify';
    this.statsPath = options.statsPath ?? '/__powgate/stats';
    this.metricsPath = options.metricsPath ?? '/__powgate/metrics';
    this.adminToken = options.adminToken ?? null;

    this.protectHtmlOnly = options.protectHtmlOnly !== false;
    this.allowPaths = options.allowPaths ?? DEFAULT_ALLOW_PATHS;
    this.denyPaths = options.denyPaths ?? [];
    this.allowBots = (options.allowBots ?? DEFAULT_ALLOW_BOTS).map(asRegex);
    this.allowExtensions = (options.allowExtensions ?? DEFAULT_ALLOW_EXTENSIONS).map((s) => String(s).toLowerCase());
    this.allowIps = options.allowIps ?? [];
    this.denyIps = options.denyIps ?? [];
    this.trustedProxies = options.trustedProxies ?? [];
    this.clientIpHeader = options.clientIpHeader ?? null;
    this.secureCookies = options.secureCookies ?? 'auto';

    this.rateLimit = options.rateLimit === false ? false : { limit: 120, windowMs: 60_000, ...(options.rateLimit || {}) };
    this.verifyRateLimit = options.verifyRateLimit === false ? false : { limit: 20, windowMs: 60_000, ...(options.verifyRateLimit || {}) };
    this.violationWindowSeconds = options.violationWindowSeconds ?? 600;
    this.armsTtlSeconds = options.armsTtlSeconds ?? 7 * 24 * 60 * 60;

    this.locale = options.locale ?? 'auto';
    this.siteName = options.siteName ?? '';
    this.clock = options.clock ?? (() => Date.now());
    this.rng = options.rng ?? Math.random;
    this.ipResolver = options.ipResolver ?? null;
    this.auditSink = options.auditSink ?? null;
    this.policyHash = hashGateOptions(options);

    this._usedNonces = new Set(); // store-outage fallback for one-time seeds (per instance)
    this.stats = {
      allowed: 0, challenged: 0, passed: 0, failed: 0, denied: 0, rateLimited: 0,
      difficulties: {}, shadow: new Map(),
    };
  }

  // ---------- tokens & cookies ----------

  async signToken(kind, payload) {
    const body = b64urlEncode(JSON.stringify(payload));
    const sig = await hmacHex(this.secret, `${kind}:${body}`);
    return `${body}.${sig}`;
  }

  async verifyToken(kind, token) {
    if (typeof token !== 'string') return null;
    const dot = token.lastIndexOf('.');
    if (dot <= 0) return null;
    const body = token.slice(0, dot), sig = token.slice(dot + 1);
    const expected = await hmacHex(this.secret, `${kind}:${body}`);
    if (!safeEqual(sig, expected)) return null;
    let payload;
    try { payload = JSON.parse(b64urlDecode(body)); } catch { return null; }
    if (!payload || typeof payload !== 'object') return null;
    if (typeof payload.e !== 'number' || payload.e <= this.clock()) return null;
    return payload;
  }

  resolveIp(request) {
    if (this.ipResolver) return normalizeIp(String(this.ipResolver(request) || 'unknown'));
    // Peer symbol is only set by our own Node helpers on a freshly-created Request,
    // never from a client-controlled header.
    const peerRaw = request[kPeerIp];
    const peer = peerRaw ? normalizeIp(String(peerRaw)) : null;
    if (peer) {
      const trusted = this.trustedProxies.some((c) => ipInCidr(peer, c));
      if (trusted) {
        if (this.clientIpHeader) {
          const v = request.headers.get(this.clientIpHeader);
          if (v) return normalizeIp(v.split(',')[0].trim());
        }
        const xff = (request.headers.get('x-forwarded-for') || '').split(',').map((s) => s.trim()).filter(Boolean);
        for (let i = xff.length - 1; i >= 0; i--) {
          const cand = normalizeIp(xff[i]);
          if (!this.trustedProxies.some((c) => ipInCidr(cand, c))) return cand;
        }
        if (xff.length) return normalizeIp(xff[0]);
      }
      return peer;
    }
    if (this.clientIpHeader) {
      const v = request.headers.get(this.clientIpHeader);
      if (v) return normalizeIp(v.split(',')[0].trim());
    }
    return 'unknown';
  }

  isSecureRequest(request) {
    if (this.secureCookies === true) return true;
    if (this.secureCookies === false) return false;
    try {
      if (new URL(request.url).protocol === 'https:') return true;
    } catch { /* ignore */ }
    const peerRaw = request[kPeerIp];
    if (peerRaw) {
      const peer = normalizeIp(String(peerRaw));
      if (this.trustedProxies.some((c) => ipInCidr(peer, c))) {
        return (request.headers.get('x-forwarded-proto') || '').split(',')[0].trim().toLowerCase() === 'https';
      }
    }
    return false;
  }

  async hashId(value) {
    return (await hmacHex(this.secret, `id:${value}`)).slice(0, 16);
  }

  // ---------- policy ----------

  pathAllowed(list, pathname) {
    return list.some((p) => (p.endsWith('*') ? pathname.startsWith(p.slice(0, -1)) : pathname === p || (p.endsWith('/') && pathname.startsWith(p))));
  }

  async hasValidPass(request, ip) {
    const cookies = parseCookies(request.headers.get('cookie'));
    const payload = await this.verifyToken('pass', cookies[this.passCookie]);
    if (!payload) return false;
    if (this.bindPassToSubnet && payload.b && payload.b !== (await this.hashId(ipSubnet(ip)))) return false;
    return true;
  }

  emit(type, payload) {
    if (!this.auditSink) return;
    try {
      const event = { ts: this.clock(), type, policyHash: this.policyHash, ...payload };
      if (typeof this.auditSink === 'function') this.auditSink(event);
      else this.auditSink.append(event);
    } catch { /* audit failures must never break a request */ }
  }

  async decide(request) {
    const decision = await this._decide(request);
    this.emit('gate.decision', {
      ipHash: decision.ip ? await this.hashId(decision.ip) : null,
      bucket: decision.bucket ?? null,
      action: decision.action,
      reason: decision.reason,
      difficulty: decision.difficulty ?? null,
      method: (request.method || 'GET').toUpperCase(),
      path: (() => { try { return new URL(request.url, 'http://powgate.local').pathname; } catch { return ''; } })(),
    });
    return decision;
  }

  async _decide(request) {
    const url = new URL(request.url, 'http://powgate.local');
    const pathname = url.pathname;
    const method = (request.method || 'GET').toUpperCase();
    const ip = this.resolveIp(request);

    if (method !== 'GET' && method !== 'HEAD') return { action: 'allow', reason: 'method', ip };
    if (this.pathAllowed(this.allowPaths, pathname)) return { action: 'allow', reason: 'allow-path', ip };
    if (this.pathAllowed(this.denyPaths, pathname)) { this.stats.denied++; return { action: 'deny', reason: 'deny-path', ip }; }
    if (this.denyIps.some((c) => ipInCidr(ip, c))) { this.stats.denied++; return { action: 'deny', reason: 'deny-ip', ip }; }
    if (this.allowIps.some((c) => ipInCidr(ip, c))) return { action: 'allow', reason: 'allow-ip', ip };

    if (await this.hasValidPass(request, ip)) return { action: 'allow', reason: 'pass', ip };

    const ua = request.headers.get('user-agent') || '';
    if (ua && this.allowBots.some((re) => re.test(ua))) return { action: 'allow', reason: 'bot-allow', ip };

    if (this.protectHtmlOnly) {
      // Client-declared Accept is never trusted for bypass; only static asset
      // extensions (plus allowPaths above) are skipped.
      const ext = pathname.includes('.') && !pathname.endsWith('/') ? pathname.slice(pathname.lastIndexOf('.')).toLowerCase() : '';
      if (ext && this.allowExtensions.includes(ext)) return { action: 'allow', reason: 'static', ip };
    }

    const bucket = await this.hashId(ipSubnet(ip));
    if (this.rateLimit) {
      const key = `rl:${await this.hashId(ip)}`;
      const count = await this.store.incr(key, Math.ceil(this.rateLimit.windowMs / 1000));
      if (count > this.rateLimit.limit) { this.stats.rateLimited++; return { action: 'rate-limit', reason: 'rate-limit', ip, bucket }; }
    }

    const violations = Number(await this.store.get(`viol:${await this.hashId(ip)}`)) || 0;
    const armsRaw = await this.store.get(`arms:${bucket}`);
    const arms = armsRaw ? normalizeArmsState(armsRaw, this.adaptive) : emptyArmsState(this.adaptive);
    const rec = recommendDifficulty({ hasPass: false, violations }, arms, this.adaptive, this.clock(), this.rng);

    if (this.adaptive.shadow) {
      if (this.stats.shadow.size < 5000 || this.stats.shadow.has(bucket)) {
        const prev = this.stats.shadow.get(bucket) || { count: 0, higher: 0, reasons: {} };
        prev.count += 1;
        if (rec.difficulty > this.adaptive.base) prev.higher += 1;
        prev.reasons[rec.reason] = (prev.reasons[rec.reason] || 0) + 1;
        prev.lastRec = rec.difficulty;
        prev.lastReason = rec.reason;
        this.stats.shadow.set(bucket, prev);
      }
      this.stats.challenged += 1;
      return { action: 'challenge', reason: 'shadow', difficulty: this.adaptive.base, ip, bucket };
    }
    if (!this.adaptive.enabled) {
      this.stats.challenged += 1;
      return { action: 'challenge', reason: 'baseline', difficulty: this.adaptive.base, ip, bucket };
    }

    this.stats.challenged += 1;
    return { action: 'challenge', reason: rec.reason, difficulty: rec.difficulty, ip, bucket };
  }

  // ---------- responses ----------

  async challengeResponse(request, decision) {
    const ip = decision.ip || this.resolveIp(request);
    const difficulty = clampDifficulty(decision.difficulty ?? this.difficulty, 2, 6);
    const now = this.clock();
    const nonce = randomHex(12);
    const acceptLang = request.headers.get('accept-language') || '';
    const locale = this.locale === 'auto' ? pickLocale(acceptLang) : this.locale;
    const secure = this.isSecureRequest(request);
    const html = renderChallengePage({
      nonce, difficulty, verifyPath: this.verifyPath, locale, siteName: this.siteName,
    });
    this.stats.difficulties[difficulty] = (this.stats.difficulties[difficulty] || 0) + 1;
    const seedPayload = {
      n: nonce, d: difficulty, e: now + this.seedTtlMs,
      b: this.bindSeedToSubnet ? await this.hashId(ipSubnet(ip)) : '',
    };
    return { html, seedPayload, secure, locale };
  }

  async challenge(request, decision) {
    const { html, seedPayload, secure } = await this.challengeResponse(request, decision);
    const token = await this.signToken('seed', seedPayload);
    return new Response(html, {
      status: 200,
      headers: {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'x-powgate-difficulty': String(seedPayload.d),
        'set-cookie': serializeCookie(this.seedCookie, token, { maxAge: Math.ceil(this.seedTtlMs / 1000), secure }),
        'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; img-src data:",
      },
    });
  }

  async verify(request) {
    if ((request.method || 'GET').toUpperCase() !== 'POST') {
      return json({ error: 'method not allowed' }, 405);
    }
    const ip = this.resolveIp(request);
    if (this.verifyRateLimit) {
      try {
        const key = `vrl:${await this.hashId(ip)}`;
        const count = await this.store.incr(key, Math.ceil(this.verifyRateLimit.windowMs / 1000));
        if (count > this.verifyRateLimit.limit) {
          this.emit('gate.verify', { ipHash: await this.hashId(ip), ok: false, reason: 'rate_limited' });
          return json({ error: 'too many attempts' }, 429, { 'retry-after': String(Math.ceil(this.verifyRateLimit.windowMs / 1000)) });
        }
      } catch { /* store outage must not block verification */ }
    }

    const cookies = parseCookies(request.headers.get('cookie'));
    const seed = await this.verifyToken('seed', cookies[this.seedCookie]);
    if (!seed) {
      this.emit('gate.verify', { ipHash: await this.hashId(ip), ok: false, reason: 'seed_invalid' });
      return json({ error: 'seed invalid or expired', retry: true }, 400);
    }
    if (this.bindSeedToSubnet && seed.b && seed.b !== (await this.hashId(ipSubnet(ip)))) {
      return json({ error: 'seed does not match network', retry: true }, 400);
    }

    let body = null;
    try { body = await request.json(); } catch {}
    const counter = body && typeof body.counter === 'string' ? body.counter : '';

    if (!verifyPow(seed.n, counter, seed.d)) {
      this.stats.failed += 1;
      try {
        const vkey = `viol:${await this.hashId(ip)}`;
        await this.store.incr(vkey, this.violationWindowSeconds);
      } catch { /* ignore */ }
      if (this.adaptive.enabled) {
        try {
          const bucket = await this.hashId(ipSubnet(ip));
          await this.updateArms(bucket, seed.d, false);
        } catch { /* ignore */ }
      }
      this.emit('gate.verify', { ipHash: await this.hashId(ip), ok: false, reason: 'invalid_proof', difficulty: seed.d });
      return json({ error: 'invalid proof of work', difficulty: seed.d }, 400);
    }

    // One-time seed nonce: healthy store uses SET NX; on store error fall back to
    // an in-process Set so a solved proof still cannot be replayed in this instance.
    let fresh = true;
    try {
      const res = await this.store.set(`used:${seed.n}`, '1', { nx: true, ex: Math.max(300, Math.ceil(this.seedTtlMs / 1000)) });
      fresh = res !== null;
    } catch {
      if (this._usedNonces.has(seed.n)) fresh = false;
      else {
        this._usedNonces.add(seed.n);
        if (this._usedNonces.size > 10_000) {
          const first = this._usedNonces.values().next().value;
          this._usedNonces.delete(first);
        }
      }
    }
    if (!fresh) {
      this.emit('gate.verify', { ipHash: await this.hashId(ip), ok: false, reason: 'replay' });
      return json({ error: 'seed already used', retry: true }, 400);
    }

    this.stats.passed += 1;
    this.emit('gate.verify', { ipHash: await this.hashId(ip), ok: true, difficulty: seed.d });
    if (this.adaptive.enabled) {
      try {
        const bucket = await this.hashId(ipSubnet(ip));
        await this.updateArms(bucket, seed.d, true);
      } catch { /* ignore */ }
    }
    const now = this.clock();
    const passPayload = { e: now + this.passTtlMs, r: randomHex(8), b: this.bindPassToSubnet ? await this.hashId(ipSubnet(ip)) : '' };
    const passToken = await this.signToken('pass', passPayload);
    const secure = this.isSecureRequest(request);
    const res = json({ ok: true }, 200);
    res.headers.append('set-cookie', serializeCookie(this.passCookie, passToken, { maxAge: Math.ceil(this.passTtlMs / 1000), secure }));
    res.headers.append('set-cookie', serializeCookie(this.seedCookie, '', { maxAge: 0, secure }));
    return res;
  }

  async updateArms(bucket, difficulty, success) {
    try {
      await this.store.applyOutcome(`arms:${bucket}`, {
        baseArms: emptyArmsState(this.adaptive),
        ttlSeconds: this.armsTtlSeconds,
        apply: (state) => applyOutcome(
          normalizeArmsState(state, this.adaptive), difficulty, success, this.adaptive, this.clock(),
        ),
      });
    } catch { /* fail-open: adaptive stats must never block access */ }
  }

  async handleEndpoint(request) {
    const url = new URL(request.url, 'http://powgate.local');
    if (url.pathname === this.verifyPath) return this.verify(request);
    if (url.pathname === this.statsPath || url.pathname === this.metricsPath) {
      if (this.adminToken) {
        const given = request.headers.get('x-powgate-token') || '';
        if (!safeEqual(given, this.adminToken)) return json({ error: 'unauthorized' }, 401);
      }
      return url.pathname === this.statsPath ? json(this.statsJson(), 200, { 'cache-control': 'no-store' }) : this.metricsResponse();
    }
    return null;
  }

  statsJson() {
    const shadow = { buckets: this.stats.shadow.size, higher: 0, reasons: {} };
    for (const rec of this.stats.shadow.values()) {
      if ((rec.lastRec ?? 0) > this.adaptive.base) shadow.higher += 1;
      for (const [k, n] of Object.entries(rec.reasons)) shadow.reasons[k] = (shadow.reasons[k] || 0) + n;
    }
    const mode = this.adaptive.shadow ? 'shadow' : this.adaptive.enabled ? 'adaptive' : 'fixed';
    return {
      allowed: this.stats.allowed,
      challenged: this.stats.challenged,
      passed: this.stats.passed,
      failed: this.stats.failed,
      denied: this.stats.denied,
      rateLimited: this.stats.rateLimited,
      difficulties: this.stats.difficulties,
      mode,
      baseDifficulty: this.adaptive.base,
      policyHash: this.policyHash,
      shadow,
    };
  }

  metricsResponse() {
    const s = this.statsJson();
    const lines = [
      '# HELP powgate_allowed_total Requests allowed without challenge',
      '# TYPE powgate_allowed_total counter',
      `powgate_allowed_total ${s.allowed}`,
      '# HELP powgate_challenged_total Requests served the PoW challenge',
      '# TYPE powgate_challenged_total counter',
      `powgate_challenged_total ${s.challenged}`,
      '# HELP powgate_passed_total PoW verifications passed',
      '# TYPE powgate_passed_total counter',
      `powgate_passed_total ${s.passed}`,
      '# HELP powgate_failed_total PoW verifications failed',
      '# TYPE powgate_failed_total counter',
      `powgate_failed_total ${s.failed}`,
      '# HELP powgate_rate_limited_total Requests rejected by rate limit',
      '# TYPE powgate_rate_limited_total counter',
      `powgate_rate_limited_total ${s.rateLimited}`,
    ];
    for (const [d, n] of Object.entries(s.difficulties)) {
      lines.push(`powgate_challenges_by_difficulty{difficulty="${d}"} ${n}`);
    }
    return new Response(lines.join('\n') + '\n', {
      status: 200,
      headers: { 'content-type': 'text/plain; version=0.0.4; charset=utf-8', 'cache-control': 'no-store' },
    });
  }
}

export function hashGateOptions(options) {
  const stable = {};
  const skip = new Set(['store', 'auditSink', 'clock', 'rng', 'ipResolver']);
  let o = options;
  if (o && typeof o === 'object') {
    // Accept a Gate instance-like object too: fall back to the empty policy hash.
    for (const k of [...ALLOWED_OPTIONS].sort()) {
      if (skip.has(k) || !(k in o)) continue;
      let v = o[k];
      if (v instanceof RegExp) v = { regex: v.source, flags: v.flags };
      else if (Array.isArray(v)) v = v.map((x) => (x instanceof RegExp ? { regex: x.source, flags: x.flags } : x));
      if (typeof v === 'function') continue;
      stable[k] = v;
    }
  } else {
    o = {};
  }
  return sha256Hex(canonicalJson(stable));
}

export function json(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...headers },
  });
}
