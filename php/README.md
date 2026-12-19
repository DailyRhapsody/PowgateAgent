# powgate for PHP

Single-file proof-of-work gate for PHP sites — shared hosting, WordPress, plain PHP apps. No dependencies beyond PHP ≥ 7.4 (ext-hash, core).

Same protocol as the Python and Rust implementations:

- `powgate_seed` / `powgate_pass` = `base64url(JSON) + "." + hex HMAC-SHA256(secret, "kind:"+body)`
- endpoints `/__powgate/verify`, `/__powgate/stats`, `/__powgate/metrics`
- same camelCase option names and defaults
- same challenge page (browser solver embedded in the single file)
- same hash-chained audit JSONL (`seq`, `prev`, `hash` over canonical JSON, 16-hex `ipHash`, no raw IPs, no query strings)

## Files

- `powgate.php` — the ready-to-use single file (generated from `powgate.template.php` + the shared `python/powgate/solver.js` by `node tools/build_assets.mjs`)
- `powgate.template.php` — source template; edit this, then run the build script
- `wordpress-mu-plugin.php` — drop into `wp-content/mu-plugins/powgate.php`
- `tests/test.php` — PHP unit checks (`php tests/test.php`)

## Plain PHP usage

```php
<?php
require __DIR__ . '/powgate.php';

$gate = new PowgateGate([
    'secret' => getenv('POWGATE_SECRET'),       // or set POWGATE_SECRET in the environment
    'difficulty' => 4,
    'adaptive' => ['enabled' => false, 'shadow' => true],
    'trustedProxies' => ['127.0.0.1', '::1'],    // behind nginx/Caddy on the same host
    'auditPath' => __DIR__ . '/../var/powgate-audit.jsonl',
    'storePath' => sys_get_temp_dir() . '/my-site-powgate-store.json',
    'siteName' => 'example.com',
]);

// 1) Answer /__powgate/* early, before any routing or framework bootstrap.
$gate->handleEndpointsAndExit();

// 2) Gate the page request. Null means "continue to the page".
$resp = $gate->check();
if ($resp !== null) {
    PowgateGate::send($resp);
    exit;
}

// ... your normal PHP page below
?>
```

`storePath` holds rate-limit/violation/one-time-nonce/shadow counters in a locked JSON file (APCu/Redis not required on shared hosting). On multi-server setups pass your own store object implementing `get($key)`, `set($key, $value, $nx, $ex)`, `incr($key, $ex)` (for example a Redis-backed one).

## WordPress (mu-plugin)

Copy `php/powgate.php` and `php/wordpress-mu-plugin.php` to `wp-content/mu-plugins/` (rename the latter to `powgate.php`, and put `powgate.php` in the same directory). Set in `wp-config.php`:

```php
define('POWGATE_SECRET', getenv('POWGATE_SECRET'));
define('POWGATE_CONFIG', [
    'difficulty' => 4,
    'allowPaths' => ['/wp-json/', '/wp-login.php', '/wp-admin/admin-ajax.php'],
    'trustedProxies' => ['127.0.0.1', '::1'],   // if behind nginx/Caddy
]);
```

The mu-plugin answers `/__powgate/verify|stats|metrics` immediately (before WordPress handles the request) and hooks `template_redirect` to challenge GET pages. `POST` requests (logins, comments, REST writes) pass through untouched. Wording: it is a speed bump against bulk HTML scraping, not a wall.

## Options

Same names as Python/Rust: `secret`, `difficulty`, `adaptive` (`enabled`, `shadow`, `base`, `max`, `violationsToEscalate`), `seedTtlMs`, `passTtlMs`, `bindSeedToSubnet`, `bindPassToSubnet`, `passCookie`, `seedCookie`, `verifyPath`, `statsPath`, `metricsPath`, `adminToken`, `protectHtmlOnly`, `allowPaths`, `denyPaths`, `allowBots`, `allowExtensions`, `allowIps`, `denyIps`, `trustedProxies`, `clientIpHeader`, `secureCookies`, `rateLimit`, `verifyRateLimit`, `violationWindowSeconds`, `locale`, `siteName`; PHP-only keys: `storePath`, `auditPath`, `store`.

Records `solveMs` on verify and `gate.challenge.abandon` (`timeout` / `give_up` reasons, counted as `abandoned` without a violation). Scope: fixed difficulty + per-IP violation escalation + shadow counters + stats/metrics persisted in the store. Thompson adaptive promotion and the autonomous agent stay in the Python implementation.

## Verification

`php tests/test.php` runs unit checks (including the timeout report path); the end-to-end run behind `php -S` (challenge → solve → verify → replay 400 → pass → forward → robots allowed → POST intact → stats) produced a 7-entry audit log that verified with the Python CLI (`PYTHONPATH=python python3 -m powgate agent verify --audit php-audit.jsonl` → `{"ok": true, "count": 7}`).
