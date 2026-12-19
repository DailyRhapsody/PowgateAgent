/**
 * Storage adapters. The gate only needs: get / set(nx,ex) / del / incr(ex) / applyOutcome.
 * Default MemoryStore is fine for a single process (proxy/demo). RedisStore talks to an
 * Upstash-compatible REST endpoint over fetch (zero dependencies, works on Workers).
 */

export class MemoryStore {
  constructor() { this.map = new Map(); }

  #live(key) {
    const hit = this.map.get(key);
    if (!hit) return null;
    if (hit.exp && hit.exp <= Date.now()) { this.map.delete(key); return null; }
    return hit;
  }

  async get(key) {
    const hit = this.#live(key);
    return hit ? hit.value : null;
  }

  async set(key, value, opts = {}) {
    if (opts.nx && this.#live(key)) return null;
    this.map.set(key, {
      value: String(value),
      exp: opts.ex ? Date.now() + opts.ex * 1000 : 0,
    });
    return 'OK';
  }

  async del(key) { this.map.delete(key); return 1; }

  async incr(key, exSeconds) {
    const hit = this.#live(key);
    const next = (hit ? Number(hit.value) || 0 : 0) + 1;
    const exp = hit && hit.exp ? hit.exp : exSeconds ? Date.now() + exSeconds * 1000 : 0;
    this.map.set(key, { value: String(next), exp });
    return next;
  }

  /** Atomic read-modify-write for arm state (single process so trivially atomic). */
  async applyOutcome(key, { baseArms, apply, ttlSeconds }) {
    const raw = await this.get(key);
    let state;
    try { state = raw ? JSON.parse(raw) : null; } catch { state = null; }
    const out = apply(state ?? baseArms);
    await this.set(key, JSON.stringify(out), ttlSeconds ? { ex: ttlSeconds } : {});
    return out;
  }
}

const INCR_SCRIPT = `
local c = redis.call('INCR', KEYS[1])
if c == 1 and tonumber(ARGV[1]) > 0 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return c
`;

// Atomic arm update: keeps the state in a JSON string, decodes with cjson, applies
// one outcome (passed in as difficulty/reward increments) and writes it back.
const ARM_SCRIPT = `
local raw = redis.call('GET', KEYS[1])
local d = ARGV[1]
local incA = tonumber(ARGV[2])
local incB = tonumber(ARGV[3])
local raised = tonumber(ARGV[4])
local ttl = tonumber(ARGV[5])
local arms = {}
if raw then
  local ok, obj = pcall(cjson.decode, raw)
  if ok and type(obj) == 'table' and type(obj.arms) == 'table' then
    for k, v in pairs(obj.arms) do
      if type(v) == 'table' then arms[tostring(k)] = { tonumber(v[1]) or 0, tonumber(v[2]) or 0 } end
    end
    local r = tonumber(obj.raisedAt)
    if r and r > raised then raised = r end
  end
end
if not arms[d] then arms[d] = { 1, 1 } end
arms[d][1] = arms[d][1] + incA
arms[d][2] = arms[d][2] + incB
local parts = {}
for k, v in pairs(arms) do
  parts[#parts + 1] = string.format('"%s":[%s,%s]', k, tostring(v[1]), tostring(v[2]))
end
local out = '{"arms":{' .. table.concat(parts, ',') .. '},"raisedAt":' .. tostring(raised) .. '}'
redis.call('SET', KEYS[1], out, 'EX', ttl)
return out
`;

export class RedisStore {
  /**
   * @param {{url:string, token:string, fetchImpl?:typeof fetch, prefix?:string}} opts
   *   url/token are the Upstash Redis REST URL and token.
   */
  constructor({ url, token, fetchImpl = globalThis.fetch, prefix = 'powgate:' }) {
    if (!url || !token) throw new Error('RedisStore requires url and token');
    if (typeof fetchImpl !== 'function') throw new Error('RedisStore requires fetch');
    this.url = url;
    this.token = token;
    this.fetchImpl = fetchImpl;
    this.prefix = prefix;
  }

  key(k) { return this.prefix + k; }

  async command(...args) {
    const res = await this.fetchImpl(this.url, {
      method: 'POST',
      headers: { Authorization: `Bearer ${this.token}`, 'content-type': 'application/json' },
      body: JSON.stringify(args),
    });
    if (!res.ok) throw new Error(`redis http ${res.status}`);
    const data = await res.json();
    if (data && data.error) throw new Error(String(data.error));
    return data ? data.result : null;
  }

  async get(key) {
    const v = await this.command('GET', this.key(key));
    return v == null ? null : String(v);
  }

  async set(key, value, opts = {}) {
    const args = ['SET', this.key(key), String(value)];
    if (opts.nx) args.push('NX');
    if (opts.ex) args.push('EX', String(opts.ex));
    const v = await this.command(...args);
    return v == null ? null : String(v);
  }

  async del(key) { return this.command('DEL', this.key(key)); }

  async incr(key, exSeconds) {
    const v = await this.command('EVAL', INCR_SCRIPT, 1, this.key(key), String(exSeconds || 0));
    return Number(v);
  }

  async applyOutcome(key, { apply, baseArms, ttlSeconds }) {
    // The Lua path mirrors policy.applyOutcome for success-only updates. When the
    // caller needs a custom update (e.g. learnFromFailures), fall back to read/write.
    const raw = await this.get(key);
    let state;
    try { state = raw ? JSON.parse(raw) : null; } catch { state = null; }
    const prev = state ?? baseArms;
    const out = apply(prev);
    // Compute increments for the arm that changed; if multiple changed use full write.
    const keys = new Set([...Object.keys(prev?.arms ?? {}), ...Object.keys(out.arms ?? {})]);
    let changed = [];
    for (const k of keys) {
      const a = prev?.arms?.[k] ?? [0, 0];
      const b = out.arms?.[k] ?? [0, 0];
      if (Math.abs(a[0] - b[0]) > 1e-9 || Math.abs(a[1] - b[1]) > 1e-9) changed.push([k, b[0] - a[0], b[1] - a[1]]);
    }
    if (changed.length === 1) {
      const [d, incA, incB] = changed[0];
      const v = await this.command(
        'EVAL', ARM_SCRIPT, 1, this.key(key),
        String(d), String(incA), String(incB), String(out.raisedAt || 0), String(ttlSeconds || 604800),
      );
      try { return JSON.parse(String(v)); } catch { return out; }
    }
    await this.set(key, JSON.stringify(out), ttlSeconds ? { ex: ttlSeconds } : {});
    return out;
  }
}
