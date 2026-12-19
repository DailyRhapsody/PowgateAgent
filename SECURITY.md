# Security policy

## Reporting a vulnerability

Please report security issues privately via GitHub's "Report a vulnerability" button on the repository's Security tab (GitHub Security Advisories), or by opening an issue that describes the impact without exploit details. Do not include real secrets, tokens or user data.

We aim to acknowledge reports within 72 hours and to ship a fix or mitigation for confirmed high-impact issues as a patch release (see CHANGELOG.md).

## Scope

In scope: bypasses of the gate (challenge or verification logic, cookie signing, one-time seed nonce, IP/subnet binding), request smuggling or header trust bugs in the adapters/proxy, XSS in the challenge page, denial of service caused by unbounded resource use in the library.

Out of scope: limitations documented in README (PoW is a speed bump against JS-capable scrapers; `allowBots` matches User-Agent which is spoofable; POST/API endpoints are not gated; default `clientIpHeader: null` in fetch deployments shares the `unknown` bucket unless configured).

## Supported versions

Only the latest minor release receives security fixes.
