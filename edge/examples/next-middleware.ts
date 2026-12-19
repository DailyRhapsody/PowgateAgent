// Next.js middleware example (App Router, Edge or Node runtime).
// Copy ../powgate-edge.mjs and ../solver-text.mjs into your project (e.g. ./edge/).
// Set POWGATE_SECRET in the deployment environment (>= 16 chars).
//
// No route handler is required: this middleware answers /__powgate/verify|stats|metrics itself
// as long as the matcher below does not exclude those paths.
import { NextResponse } from 'next/server';
import { createFetchGate } from '../powgate-edge.mjs';

const { wrap } = createFetchGate({
  secret: process.env.POWGATE_SECRET!,
  difficulty: 4,
  // Vercel / proxy header carrying the client IP. There is no socket peer in middleware;
  // if you leave this unset all visitors share the "unknown" bucket.
  clientIpHeader: 'x-forwarded-for',
  siteName: 'example.com',
  // For multiple Edge isolates, pass createUpstashStore({ url, token }) as `store`
  // and an auditSink (optionally wrapped with createChainedAuditSink) from here.
});

export const middleware = wrap(() => NextResponse.next());

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
