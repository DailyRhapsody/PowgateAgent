// Type definitions for adaptive-pow-gate 1.0.x
// Minimal but usable; see README/docs for behaviour.

export interface GateFeatures { hasPass: boolean; violations: number; }
export interface GateDecision { difficulty: number; reason: string; }
export interface Store {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, opts?: { nx?: boolean; ex?: number }): Promise<string | null>;
  del(key: string): Promise<unknown>;
  incr(key: string, exSeconds?: number): Promise<number>;
  applyOutcome(key: string, args: { baseArms: unknown; apply: (state: any) => any; ttlSeconds?: number }): Promise<any>;
}

export interface GateOptions {
  secret: string;
  difficulty?: number;
  adaptive?: {
    enabled?: boolean;
    shadow?: boolean;
    min?: number;
    max?: number;
    base?: number;
    violationsToEscalate?: number;
    cost?: number;
    cooldownMs?: number;
    learnFromFailures?: boolean;
  };
  store?: Store;
  seedTtlMs?: number;
  passTtlMs?: number;
  bindSeedToSubnet?: boolean;
  bindPassToSubnet?: boolean;
  passCookie?: string;
  seedCookie?: string;
  verifyPath?: string;
  statsPath?: string;
  metricsPath?: string;
  adminToken?: string | null;
  protectHtmlOnly?: boolean;
  allowPaths?: string[];
  denyPaths?: string[];
  allowBots?: Array<string | RegExp>;
  allowExtensions?: string[];
  allowIps?: string[];
  denyIps?: string[];
  trustedProxies?: string[];
  clientIpHeader?: string | null;
  secureCookies?: true | false | 'auto';
  rateLimit?: { limit: number; windowMs: number } | false;
  verifyRateLimit?: { limit: number; windowMs: number } | false;
  violationWindowSeconds?: number;
  armsTtlSeconds?: number;
  locale?: 'auto' | 'en' | 'zh';
  siteName?: string;
  clock?: () => number;
  rng?: () => number;
  ipResolver?: (request: Request) => string;
  auditSink?: ((event: Record<string, unknown>) => void) | { append(event: Record<string, unknown>): unknown };
}

export class Gate {
  constructor(options: GateOptions);
  decide(request: Request): Promise<{ action: 'allow' | 'challenge' | 'deny' | 'rate-limit'; reason: string; difficulty?: number; ip?: string; bucket?: string }>;
  challenge(request: Request, decision: unknown): Promise<Response>;
  verify(request: Request): Promise<Response>;
  handleEndpoint(request: Request): Promise<Response | null>;
  statsJson(): Record<string, unknown>;
}

export interface FetchGate {
  gate: Gate;
  handler(request: Request, app?: (request: Request, ...extra: unknown[]) => Response | Promise<Response>, ...extra: unknown[]): Promise<Response>;
  wrap<F extends (request: Request, ...rest: any[]) => Response | Promise<Response>>(app: F): (request: Request, ...rest: Parameters<F> extends [Request, ...infer R] ? R : never[]) => Promise<Response>;
}

export function createFetchGate(options: GateOptions | Gate): FetchGate;
export function createNodeMiddleware(options: GateOptions | Gate): (req: any, res: any, next?: () => void) => Promise<void>;
export function createNodeHandler(options: GateOptions | Gate, app?: (req: any, res: any) => void): (req: any, res: any) => void;
export function createNextRouteHandlers(options: GateOptions | Gate): { GET: (request: Request) => Promise<Response>; POST: (request: Request) => Promise<Response> };
export function createHonoMiddleware(options: GateOptions | Gate): (c: any, next: () => Promise<void>) => Promise<unknown>;
export function createProxyServer(config: GateOptions & { gate?: Gate; upstream?: string; upstreams?: Record<string, string>; app?: (request: Request) => Response | Promise<Response>; maxBodyBytes?: number }): any;

export class MemoryStore implements Store {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, opts?: { nx?: boolean; ex?: number }): Promise<string | null>;
  del(key: string): Promise<unknown>;
  incr(key: string, exSeconds?: number): Promise<number>;
  applyOutcome(key: string, args: { baseArms: unknown; apply: (state: any) => any; ttlSeconds?: number }): Promise<any>;
}

export class RedisStore implements Store {
  constructor(opts: { url: string; token: string; fetchImpl?: typeof fetch; prefix?: string });
  get(key: string): Promise<string | null>;
  set(key: string, value: string, opts?: { nx?: boolean; ex?: number }): Promise<string | null>;
  del(key: string): Promise<unknown>;
  incr(key: string, exSeconds?: number): Promise<number>;
  applyOutcome(key: string, args: { baseArms: unknown; apply: (state: any) => any; ttlSeconds?: number }): Promise<any>;
}

export function sha256Hex(input: string): string;
export function solvePow(nonce: string, difficulty: number, options?: { maxIterations?: number; onProgress?: (ratio: number) => void }): string | null;
export function verifyPow(nonce: string, counter: string, difficulty: number): boolean;
export function renderChallengePage(input: { nonce: string; difficulty: number; verifyPath: string; locale?: string; siteName?: string }): string;
export function recommendDifficulty(features: GateFeatures, state: unknown, cfg: unknown, nowMs: number, rng: () => number): GateDecision;
export function normalizeAdaptive(input?: Record<string, unknown>): Record<string, unknown> & { base: number; min: number; max: number; enabled: boolean; shadow: boolean };
export function simulate(params?: { base?: 4 | 5 }): Array<Record<string, unknown>>;
export function formatSimTable(rows: Array<Record<string, unknown>>): string;

// ---- audit ----
export const GENESIS_HASH: string;
export function canonicalJson(value: unknown): string;
export function computeEntryHash(entry: Record<string, unknown>): string;
export function verifyAuditLog(input: Array<Record<string, unknown>> | string): { ok: boolean; count: number; badAt: number | null; reason: string | null };
export class MemoryAuditLog {
  entries: Array<Record<string, unknown>>;
  constructor(entries?: Array<Record<string, unknown>>);
  append(event: Record<string, unknown>): Record<string, unknown>;
  verify(): { ok: boolean; count: number; badAt: number | null; reason: string | null };
}
export class FileAuditLog {
  constructor(path: string, opts?: { fsModule?: unknown });
  append(event: Record<string, unknown>): Record<string, unknown>;
  readAll(): Array<Record<string, unknown>>;
  verify(): { ok: boolean; count: number; badAt: number | null; reason: string | null };
}
export function openFileAuditLog(path: string): Promise<FileAuditLog>;

// ---- agent ----
export const AGENT_GUARDRAILS: { version: number; allowedPaths: readonly string[]; limits: Record<string, { min: number; max: number; integer: boolean }> };
export function policyHash(policy: unknown): string;
export function hashGateOptions(options: unknown): string;
export function validateChange(gate: Record<string, unknown>, change: { path: string; from: unknown; to: unknown }): string | null;
export function analyze(policy: unknown, observations?: unknown): { findings: Array<{ code: string; severity: string; message: string; evidence?: unknown }> };
export function buildCandidates(policy: unknown, observations?: unknown, opts?: { minShadowBuckets?: number; minShadowHigher?: number }): Array<Record<string, unknown>>;
export function heuristicBrain(input: unknown): Promise<{ rationale: string }>;
export function createOpenAiBrain(opts: { url?: string; apiKey?: string; model?: string; fetchImpl?: typeof fetch; timeoutMs?: number }): (input: unknown) => Promise<{ selectedPaths: string[] | null; rationale: string | null; error?: string }>;
export function propose(policy: unknown, observations?: unknown, opts?: { now?: number; brain?: (input: unknown) => Promise<any>; brainName?: string; minShadowBuckets?: number; minShadowHigher?: number }): Promise<Record<string, any>>;
export function applyProposal(currentPolicy: unknown, proposal: Record<string, any>, opts?: { approve?: boolean; approvedBy?: string; now?: number }): { ok: boolean; error?: string; applied?: Array<{ path: string; from: unknown; to: unknown }>; policy?: unknown; basePolicyHash?: string; newPolicyHash?: string; approvedBy?: string; at?: number };
export function auditProposal(audit: { append(event: unknown): unknown } | null, proposal: Record<string, any>, opts?: { by?: string; at?: number }): unknown;
export function auditApplied(audit: { append(event: unknown): unknown } | null, result: Record<string, any>, proposal: Record<string, any> | null, opts?: { by?: string; at?: number }): unknown;

// ---- autonomy ----
export const DEFAULT_AUTONOMY: Record<string, unknown>;
export function normalizeAutonomy(input?: Record<string, unknown>): Record<string, any>;
export function defaultAgentState(): Record<string, any>;
export function normalizeAgentState(raw: unknown): Record<string, any>;
export function snapshotStats(stats: unknown): { challenged: number; passed: number; failed: number; rateLimited: number; allowed: number; denied: number } | null;
export function observationsFromAudit(entries: Array<Record<string, unknown>>): { stats: { allowed: number; challenged: number; passed: number; failed: number; denied: number; rateLimited: number } };
export function filterAutoApprovable(input: { proposal: Record<string, any>; state?: Record<string, any>; stats?: any; now?: number; auto?: Record<string, unknown> }): { ok: boolean; reason: string };
export function prepareAutonomousProposal(policy: unknown, proposal: Record<string, any>, ctx?: { state?: Record<string, any>; stats?: any; now?: number; auto?: Record<string, unknown> }): { ok: boolean; reason: string; proposal?: Record<string, any>; group?: Array<Record<string, unknown>> };
export function evaluateRollback(record: Record<string, any>, snapshot: Record<string, any> | null, auto?: Record<string, unknown>): { reason: string; metrics: Record<string, number> } | null;
export function createAutonomousAgent(deps: {
  loadPolicy: () => unknown | Promise<unknown>;
  savePolicy: (policy: unknown) => void | Promise<void>;
  audit: { append(event: Record<string, unknown>): unknown };
  fetchObservations: () => unknown | Promise<unknown>;
  notify?: (payload: Record<string, unknown>) => void | Promise<void>;
  now?: () => number;
  state?: unknown;
  auto?: Record<string, unknown>;
  brain?: ((input: unknown) => Promise<any>) | null;
  brainName?: string;
  dryRun?: boolean;
  policyLabel?: string;
  log?: (line: string) => void;
}): { step(): Promise<Record<string, any>>; getState(): Record<string, any>; setState(s: unknown): void; readonly auto: Record<string, any>; sleep(ms: number): Promise<void> };
export function runAutonomousLoop(agent: { step(): Promise<Record<string, any>> }, opts: { intervalMs: number; shouldStop?: () => boolean; onCycle?: (summary: Record<string, any>) => void; log?: (line: string) => void }): Promise<void>;
