// Cloudflare Worker example — fronts any origin (including shared hosting sites) via a Workers Route.
// Copy ../powgate-edge.mjs and ../solver-text.mjs into your Worker project (e.g. ./edge/).
//
// wrangler.toml:
//   name = "powgate-edge"
//   main = "src/index.js"
//   compatibility_date = "2026-12-01"
// Secrets: wrangler secret put POWGATE_SECRET | UPSTASH_URL | UPSTASH_TOKEN
import {
  createFetchGate, createUpstashStore, createChainedAuditSink,
} from '../powgate-edge.mjs';

let cached = null;

function getGate(env) {
  if (cached) return cached;
  cached = createFetchGate({
    secret: env.POWGATE_SECRET,
    difficulty: 4,
    siteName: 'example.com',
    clientIpHeader: 'cf-connecting-ip',
    store: env.UPSTASH_URL ? createUpstashStore({ url: env.UPSTASH_URL, token: env.UPSTASH_TOKEN }) : undefined,
    auditSink: createChainedAuditSink(async (event) => {
      // Ship to Workers Logpush / D1 / a queue; JSON line with seq/prev/hash.
      console.log(JSON.stringify(event));
    }),
  });
  return cached;
}

export default {
  async fetch(request, env, ctx) {
    const { wrap } = getGate(env);
    return wrap(() => fetch(request))(request, env, ctx);
  },
};
