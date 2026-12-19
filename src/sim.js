/**
 * Offline policy simulator (synthetic populations; NOT real-world measurements).
 *   powgate sim [--difficulty 4|5]
 */

import { applyOutcome, emptyArmsState, recommendDifficulty, normalizeAdaptive } from './policy.js';

function seeded(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export const DEFAULT_POPULATIONS = [
  { name: 'human', buckets: 120, sessions: 4, p: { 4: 0.985, 5: 0.95 }, ms: { 4: 100, 5: 1600 } },
  { name: 'naive-bot', buckets: 60, sessions: 8, p: { 4: 0.35, 5: 0.02 }, ms: { 4: 1, 5: 16 } },
  { name: 'smart-bot', buckets: 20, sessions: 10, p: { 4: 0.98, 5: 0.98 }, ms: { 4: 0.2, 5: 3 } },
];

/**
 * @param {{base?: 4|5}} params base must be 4 or 5 (populations only model those)
 */
export function simulate(params = {}, rng = seeded(20261219), populations = DEFAULT_POPULATIONS) {
  const base = params.base ?? 4;
  if (base !== 4 && base !== 5) throw new Error('simulate: base must be 4 or 5');
  const cfg = normalizeAdaptive({
    enabled: true, shadow: false, base,
    min: base, max: base === 4 ? 5 : 5, // ladder 4..5; base 5 = single rung
    cost: 0.1,
  });
  const rows = [];
  for (const name of ['fixed-4', 'fixed-5', 'adaptive']) {
    let humanDelay = 0, humanSessions = 0, humanFail = 0;
    let botSessions = 0, botPass = 0;
    for (const pop of populations) {
      for (let b = 0; b < pop.buckets; b++) {
        let state = emptyArmsState(cfg);
        let violations = 0;
        for (let s = 0; s < pop.sessions; s++) {
          let d = 4;
          if (name === 'fixed-5') d = 5;
          else if (name === 'adaptive') {
            d = recommendDifficulty({ hasPass: false, violations }, state, cfg, 1000 * s, rng).difficulty;
          }
          const p = pop.p[d] ?? (d > 5 ? 0 : 0.5);
          const solved = rng() < p;
          if (name === 'adaptive') state = applyOutcome(state, d, solved, { ...cfg, learnFromFailures: true }, 1000 * s);
          if (!solved) violations += 1;
          if (pop.name === 'human') {
            humanSessions += 1;
            humanDelay += pop.ms[d] ?? 0;
            if (!solved) humanFail += 1;
          } else {
            botSessions += 1;
            if (solved) botPass += 1;
          }
        }
      }
    }
    rows.push({
      policy: name,
      humanAvgDelayMs: Math.round(humanDelay / humanSessions),
      humanFailPct: Number(((humanFail / humanSessions) * 100).toFixed(2)),
      botPassPct: Number(((botPass / botSessions) * 100).toFixed(1)),
    });
  }
  return rows;
}

export function formatSimTable(rows) {
  const lines = [
    '| policy | human avg delay | human fail rate | bot pass rate |',
    '|---|---|---|---|',
    ...rows.map((r) => `| ${r.policy} | ${r.humanAvgDelayMs} ms | ${r.humanFailPct}% | ${r.botPassPct}% |`),
  ];
  return lines.join('\n');
}
