/**
 * Core gate: signed cookies, PoW challenge/verify, policy rules, adaptive difficulty,
 * stats. Uses only Web-standard APIs (crypto.subtle, Response, URL) so it runs on
 * Node 20+, Cloudflare Workers, Deno, Bun and edge runtimes.
 */

import { solvePow, verifyPow } from './sha256.js';
import {
  applyOutcome, clampDifficulty, emptyArmsState, normalizeAdaptive,
  normalizeArmsState, recommendDifficulty,
} from './policy.js';
import { renderChallengePage, pickLocale } from './challenge.js';
import { MemoryStore } from './store.js';

export const DEFAULT_ALLOW_PATHS = [
  '/.well-known/', '/robots.txt', '/favicon.ico', '/favicon.svg', '/sitemap.xml',
  '/feed', '/rss', '/atom.xml', '/llms.txt', '/manifest.webmanifest', '/apple-touch-icon',
];

export const DEFAULT_ALLOW_BOTS = [
  'googlebot', 'bingbot', 'duckduckbot', 'baiduspider', 'yandexbot', 'applebot',
  'feedfetcher', 'feedly', 'inoreader', 'netnewswire', 'newsblur', 'miniflux', 'rss',
  'telegrambot', 'slackbot', 'slack-imgproxy', 'twitterbot', 'facebookexternalhit',
  'linkedinbot', 'whatsapp', 'discordbot', 'pinterestbot', 'redditbot',
];

export const DEFAULT_ALLOW_EXTENSIONS = [
  '.css', '.js', '.mjs', '.map', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp',
  '.avif', '.woff', '.woff2', '.ttf', '.otf', '.mp4', '.webm', '.mp3', '.ogg', '.pdf',
  '.zip', '.gz', '.br', '.txt', '.xml', '.json', '.wasm',
];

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

function b64encode(str) { return btoa(str); }
function b64decode(str) { return atob(str); }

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

function ipSubnet(ip) {
  const raw = String(ip || '').trim();
  if (!raw || raw === 'unknown') return 'unknown';
  const mapped = raw.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  const v4 = mapped ? mapped[1] : raw;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v4)) {
    const p = v4.split('.').map(Number);
    if (p.every((n) => n >= 0 && n <= 255)) return `v4:${p[0]}.${p[1]}.${p[2]}.0/24`;
  }
  if (v4.includes(':')) {
    const parts = v4.split('::');
    const head = parts[0] ? parts[0].split(':') : [];
    const tail = parts.length > 1 && parts[1] ? parts[1].split(':') : [];
    const fill = Math.max(0, 8 - head.length - tail.length);
    const segs = [...head, ...Array(fill).fill('0'), ...tail].map((s) => (parseInt(s || '0', 16) || 0).toString(16));
    if (segs.length === 8) return `v6:${segs[0]}:${segs[1]}:${segs[2]}::/48`;
  }
  return 'unknown';
}

function ipInCidr(ip, cidr) {
  const [range, bitsRaw] = String(cidr).split('/');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(range) && /^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
    const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
    const toInt = (a) => a.split('.').reduce((acc, n) => ((acc << 8) | Number(n)) >>> 0, 0);
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (toInt(ip) & mask) === (toInt(range) & mask);
  }
  if (range.includes(':') && ip.includes(':')) {
    const bits = bitsRaw === undefined ? 128 : Number(bitsRaw);
    const norm = (a) => ipSubnet(a).replace(/^v6:/, '').replace('::/48', '').split(':').map((x) => parseInt(x, 16) || 0);
    const ra = norm(range), ia = norm(ip);
    let remaining = bits;
    for (let i = 0; i < 3 && remaining > 0; i++) {
      const take = Math.min(16, remaining);
      const mask = take === 16 ? 0xffff : ((0xffff << (16 - take)) & 0xffff);
      if ((ra[i] & mask) !== (ia[i] & mask)) return false;
      remaining -= take;
    }
    return remaining <= 0;
  }
  return false;
}

function asRegex(v) {
  return v instanceof RegExp ? v : new RegExp(String(v), 'i');
}

export class Gate {
  constructor(options = {}) {
    if (typeof options.secret !== 'string' || options.secret.length < 16) {
      throw new Error('powgate: `secret` must be a string of at least 16 characters');
    }
    this.secret = options.secret;
    this.difficulty = clampDifficulty(options.difficulty ?? 4, 2, 6);
    this.adaptive = normalizeAdaptive({
      base: this.difficulty,
      ...(options.adaptive || {}),
      min: options.adaptive?.min ?? this.difficulty,
      max: options.adaptive?.max ?? Math.min(6, this.difficulty + 1),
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

    this.rateLimit = options.rateLimit === false ? false : { limit: 120, windowMs: 60_000, ...(options.rateLimit || {}) };
    this.verifyRateLimit = options.verifyRateLimit === false ? false : { limit: 20, windowMs: 60_000, ...(options.verifyRateLimit || {}) };
    this.violationWindowSeconds = options.violationWindowSeconds ?? 600;
    this.armsTtlSeconds = options.armsTtlSeconds ?? 7 * 24 * 60 * 60;

    this.locale = options.locale ?? 'auto';
    this.siteName = options.siteName ?? '';
    this.clock = options.clock ?? (() => Date.now());
    this.rng = options.rng ?? Math.random;
    this.ipResolver = options.ipResolver ?? null;

    this.stats = {
      allowed: 0, challenged: 0, passed: 0, failed: 0, denied: 0, rateLimited: 0,
      difficulties: {}, shadow: new Map(),
    };
  }

  // ---------- tokens & cookies ----------

  async signToken(kind, payload) {
    const body = b64encode(JSON.stringify(payload));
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
    try { payload = JSON.parse(b64decode(body)); } catch { return null; }
    if (!payload || typeof payload !== 'object') return null;
    if (typeof payload.e !== 'number' || payload.e <= this.clock()) return null;
    return payload;
  }

  resolveIp(request) {
    if (this.ipResolver) return String(this.ipResolver(request) || 'unknown');
    const h = request.headers;
    const v = h.get('x-powgate-client-ip')
      || h.get('cf-connecting-ip')
      || h.get('x-real-ip')
      || (h.get('x-forwarded-for') || '').split(',')[0].trim()
      || 'unknown';
    return v;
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

  /**
   * Decide what to do with a request. Returns:
   *  { action: 'allow'|'challenge'|'deny'|'rate-limit', reason, difficulty?, bucket?, ip? }
   */
  async decide(request) {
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
      const accept = request.headers.get('accept') || '';
      const ext = pathname.includes('.') ? pathname.slice(pathname.lastIndexOf('.')).toLowerCase() : '';
      if (!accept.includes('text/html') || this.allowExtensions.includes(ext)) {
        return { action: 'allow', reason: 'not-html', ip };
      }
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

    if (this.adaptive.shadow || !this.adaptive.enabled) {
      // Shadow/observation mode: record what the policy would pick, but serve base difficulty.
      const prev = this.stats.shadow.get(bucket) || { count: 0, higher: 0, reasons: {} };
      prev.count += 1;
      if (rec.difficulty > this.adaptive.base) prev.higher += 1;
      prev.reasons[rec.reason] = (prev.reasons[rec.reason] || 0) + 1;
      prev.lastRec = rec.difficulty;
      prev.lastReason = rec.reason;
      this.stats.shadow.set(bucket, prev);
      this.stats.challenged += 1;
      return { action: 'challenge', reason: this.adaptive.enabled ? 'shadow' : 'disabled', difficulty: this.adaptive.base, ip, bucket };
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
    let acceptLang = '';
    try { acceptLang = request.headers.get('accept-language') || ''; } catch {}
    const locale = this.locale === 'auto' ? pickLocale(acceptLang) : this.locale;
    const secure = request.url?.startsWith('https://') || false;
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
      const key = `vrl:${await this.hashId(ip)}`;
      const count = await this.store.incr(key, Math.ceil(this.verifyRateLimit.windowMs / 1000));
      if (count > this.verifyRateLimit.limit) return json({ error: 'too many attempts' }, 429, { 'retry-after': '60' });
    }

    const cookies = parseCookies(request.headers.get('cookie'));
    const seed = await this.verifyToken('seed', cookies[this.seedCookie]);
    if (!seed) return json({ error: 'seed invalid or expired', retry: true }, 400);
    if (this.bindSeedToSubnet && seed.b && seed.b !== (await this.hashId(ipSubnet(ip)))) {
      return json({ error: 'seed does not match network', retry: true }, 400);
    }

    let body = null;
    try { body = await request.json(); } catch {}
    const counter = body && typeof body.counter === 'string' ? body.counter : '';

    if (!verifyPow(seed.n, counter, seed.d)) {
      this.stats.failed += 1;
      const vkey = `viol:${await this.hashId(ip)}`;
      await this.store.incr(vkey, this.violationWindowSeconds);
      if (this.adaptive.enabled) {
        const bucket = await this.hashId(ipSubnet(ip));
        await this.updateArms(bucket, seed.d, false);
      }
      return json({ error: 'invalid proof of work', difficulty: seed.d }, 400);
    }

    this.stats.passed += 1;
    // One-time seed nonce: a solved proof cannot be replayed to mint more passes.
    try {
      const fresh = await this.store.set(`used:${seed.n}`, '1', { nx: true, ex: Math.max(300, Math.ceil(this.seedTtlMs / 1000)) });
      if (fresh === null) return json({ error: 'seed already used', retry: true }, 400);
    } catch { /* store errors must not block a valid pass */ }
    if (this.adaptive.enabled) {
      const bucket = await this.hashId(ipSubnet(ip));
      await this.updateArms(bucket, seed.d, true);
    }
    const now = this.clock();
    const passPayload = { e: now + this.passTtlMs, r: randomHex(8), b: this.bindPassToSubnet ? await this.hashId(ipSubnet(ip)) : '' };
    const passToken = await this.signToken('pass', passPayload);
    const secure = request.url?.startsWith('https://') || false;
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

  /** Handle /__powgate/* endpoints; returns null when the request is not ours. */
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
      if (rec.lastRec > this.adaptive.base) shadow.higher += 1;
      for (const [k, n] of Object.entries(rec.reasons)) shadow.reasons[k] = (shadow.reasons[k] || 0) + n;
    }
    return {
      allowed: this.stats.allowed,
      challenged: this.stats.challenged,
      passed: this.stats.passed,
      failed: this.stats.failed,
      denied: this.stats.denied,
      rateLimited: this.stats.rateLimited,
      difficulties: this.stats.difficulties,
      mode: this.adaptive.enabled ? (this.adaptive.shadow ? 'shadow' : 'adaptive') : 'fixed',
      baseDifficulty: this.adaptive.base,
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

export function json(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...headers },
  });
}

export { solvePow, verifyPow };
