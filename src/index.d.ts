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
