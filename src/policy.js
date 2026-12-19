/**
 * Difficulty policy: Thompson sampling over a small ladder of PoW difficulties,
 * with hard guardrails (see README "How difficulty is chosen").
 *
 * Pure functions, no I/O. State shape: { arms: { "4": [alpha, beta], ... }, raisedAt }
 */

export const DEFAULT_ADAPTIVE = {
  enabled: false,
  shadow: false,
  min: 4,
  max: 5,
  base: 4,
  violationsToEscalate: 2,
  cost: 0.1,
  cooldownMs: 60 * 60 * 1000,
  /** Learn from PoW failures. Off by default: failures are cheap for attackers to
   *  generate and would let one host push every neighbour sharing the subnet bucket
   *  to the hardest difficulty. Escalation uses per-IP violations instead. */
  learnFromFailures: false,
};

export function clampDifficulty(d, min = 2, max = 6) {
  const n = Math.round(Number(d));
  if (!Number.isFinite(n)) return 4;
  return Math.min(max, Math.max(min, n));
}

export function normalizeAdaptive(input = {}) {
  const cfg = { ...DEFAULT_ADAPTIVE, ...input };
  cfg.base = clampDifficulty(cfg.base, 2, 6);
  cfg.max = clampDifficulty(cfg.max, cfg.base, 6);
  cfg.min = clampDifficulty(cfg.min, 2, cfg.base);
  const rawV = Number(cfg.violationsToEscalate);
  cfg.violationsToEscalate = Math.max(1, Math.round(Number.isFinite(rawV) ? rawV : 2));
  cfg.cost = Number.isFinite(Number(cfg.cost)) ? Math.max(0, Number(cfg.cost)) : 0.2;
  cfg.cooldownMs = Math.max(0, Number(cfg.cooldownMs) || 0);
  return cfg;
}

export function ladder(cfg) {
  const out = [];
  for (let d = cfg.min; d <= cfg.max; d++) out.push(d);
  return out;
}

export function emptyArmsState(cfg) {
  const arms = {};
  for (const d of ladder(cfg)) arms[String(d)] = d === cfg.base ? [6, 1] : [1, 1];
  return { arms, raisedAt: 0 };
}

export function normalizeArmsState(raw, cfg) {
  const base = emptyArmsState(cfg);
  let obj = raw;
  if (typeof raw === 'string') {
    try { obj = JSON.parse(raw); } catch { return base; }
  }
  if (!obj || typeof obj !== 'object') return base;
  const out = emptyArmsState(cfg);
  if (obj.arms && typeof obj.arms === 'object') {
    for (const d of ladder(cfg)) {
      const pair = obj.arms[String(d)];
      if (Array.isArray(pair) && pair.length === 2) {
        const a = Number(pair[0]), b = Number(pair[1]);
        if (Number.isFinite(a) && Number.isFinite(b) && a > 0 && b > 0) out.arms[String(d)] = [a, b];
      }
    }
  }
  const raisedAt = Number(obj.raisedAt);
  if (Number.isFinite(raisedAt) && raisedAt > 0) out.raisedAt = raisedAt;
  return out;
}

export function armCost(d, cfg) {
  // Higher difficulty costs the visitor; lower than base is mildly rewarded.
  return cfg.cost * (d - cfg.base);
}

function sampleStandardNormal(rng) {
  let u = 0, v = 0;
  while (u === 0) u = rng();
  while (v === 0) v = rng();
  return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v);
}

export function sampleGamma(shape, rng) {
  if (!(shape > 0)) return 0;
  if (shape < 1) return sampleGamma(shape + 1, rng) * Math.pow(rng(), 1 / shape);
  const d = shape - 1 / 3, c = 1 / Math.sqrt(9 * d);
  for (;;) {
    let x = 0, v = 0;
    do { x = sampleStandardNormal(rng); v = 1 + c * x; } while (v <= 0);
    v = v * v * v;
    const u = rng();
    if (u < 1 - 0.0331 * x * x * x * x) return d * v;
    if (Math.log(u) < 0.5 * x * x + d * (1 - v + Math.log(v))) return d * v;
  }
}

export function sampleBeta(alpha, beta, rng) {
  const a = Math.max(0.01, alpha), b = Math.max(0.01, beta);
  const x = sampleGamma(a, rng), y = sampleGamma(b, rng);
  return x + y > 0 ? x / (x + y) : 0.5;
}

/**
 * @param {{hasPass:boolean, violations:number}} features
 * @param {{arms:Record<string,[number,number]>, raisedAt:number}} state
 * @param {object} cfg normalized adaptive config
 * @param {number} nowMs
 * @param {() => number} rng
 */
export function recommendDifficulty(features, state, cfg, nowMs, rng) {
  if (features.hasPass) return { difficulty: cfg.base, reason: 'pass' };
  if (features.violations >= cfg.violationsToEscalate) return { difficulty: cfg.max, reason: 'violations' };
  if (!cfg.enabled) return { difficulty: cfg.base, reason: 'disabled' };

  let best = cfg.base;
  let bestValue = -Infinity;
  for (const d of ladder(cfg)) {
    const pair = state?.arms?.[String(d)] ?? (d === cfg.base ? [6, 1] : [1, 1]);
    const value = sampleBeta(pair[0], pair[1], rng) - armCost(d, cfg);
    if (value > bestValue) { bestValue = value; best = d; }
  }
  if (best > cfg.base && state?.raisedAt > 0 && nowMs - state.raisedAt < cfg.cooldownMs) {
    return { difficulty: cfg.base, reason: 'cooldown' };
  }
  return { difficulty: best, reason: best === cfg.base ? 'baseline' : 'bandit' };
}

/**
 * Update arms with one outcome.
 * success: reward = 1 - max(0, cost(d)); failure: reward 0.
 */
export function applyOutcome(state, difficulty, success, cfg, nowMs) {
  const d = clampDifficulty(difficulty, 2, 6);
  const next = normalizeArmsState(state, cfg);
  if (!(String(d) in next.arms)) return next;
  if (!success && !cfg.learnFromFailures) return next;
  const [a, b] = next.arms[String(d)];
  const reward = success ? Math.max(0, 1 - Math.max(0, armCost(d, cfg))) : 0;
  next.arms[String(d)] = [a + reward, b + (1 - reward)];
  if (d > cfg.base) next.raisedAt = Math.max(next.raisedAt, nowMs);
  return next;
}

export function expectedHashes(difficulty) {
  return Math.pow(16, Math.max(0, Math.min(10, difficulty)));
}
