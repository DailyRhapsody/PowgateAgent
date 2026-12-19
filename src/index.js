export {
  Gate,
  parseCookies,
  normalizeIp,
  ipInCidr,
  ipSubnet,
  validateGateOptions,
  kPeerIp,
  ALLOWED_OPTIONS,
  hashGateOptions,
  DEFAULT_ALLOW_PATHS,
  DEFAULT_ALLOW_BOTS,
  DEFAULT_ALLOW_EXTENSIONS,
} from './gate.js';
export { sha256Hex, solvePow, verifyPow } from './sha256.js';
export { renderChallengePage, solverSource, pickLocale } from './challenge.js';
export { MemoryStore, RedisStore } from './store.js';
export {
  recommendDifficulty, applyOutcome, normalizeAdaptive, emptyArmsState,
  normalizeArmsState, expectedHashes, DEFAULT_ADAPTIVE,
} from './policy.js';
export {
  createFetchGate, createNodeMiddleware, createNodeHandler,
  createNextRouteHandlers, createHonoMiddleware,
} from './adapters.js';
export { createProxyServer } from './proxy.js';
export { simulate, formatSimTable, DEFAULT_POPULATIONS } from './sim.js';
export {
  GENESIS_HASH, canonicalJson, computeEntryHash, verifyAuditLog,
  MemoryAuditLog, FileAuditLog, openFileAuditLog,
} from './audit.js';
export {
  AGENT_GUARDRAILS, policyHash, validateChange, analyze, buildCandidates,
  heuristicBrain, createOpenAiBrain, propose, applyProposal,
  auditProposal, auditApplied,
} from './agent.js';
export {
  DEFAULT_AUTONOMY, normalizeAutonomy, defaultAgentState, normalizeAgentState,
  snapshotStats, observationsFromAudit, filterAutoApprovable, evaluateRollback,
  createAutonomousAgent, runAutonomousLoop, prepareAutonomousProposal,
} from './autonomy.js';
