<?php
/**
 * powgate — single-file proof-of-work gate for PHP sites (shared hosting, WordPress, any PHP app).
 *
 * Wire-compatible with the Python / Rust powgate implementations:
 *   powgate_seed / powgate_pass = base64url(JSON) . "." . hex HMAC-SHA256(secret, "kind:" + body)
 *   endpoints /__powgate/verify, /__powgate/stats, /__powgate/metrics; same option names and audit JSONL.
 *
 * Integration (any PHP app):
 *   require __DIR__ . '/powgate.php';
 *   $gate = new PowgateGate(['secret' => getenv('POWGATE_SECRET'), 'difficulty' => 4]);
 *   $gate->handleEndpointsAndExit();          // early, before routing: answers /__powgate/*
 *   $response = $gate->check();               // null = continue to your page; else array(status, headers, setCookies, body)
 *   if ($response) { PowgateGate::send($response); exit; }
 *
 * Requirements: PHP >= 7.4, ext-hash (core), writable temp dir for the default file store.
 */

class PowgateGate
{
    private $secret;
    private $difficulty;
    private $base;
    private $maxDiff;
    private $adaptiveEnabled;
    private $adaptiveShadow;
    private $violationsToEscalate;
    private $seedTtlMs;
    private $passTtlMs;
    private $bindSeedToSubnet;
    private $bindPassToSubnet;
    private $passCookie;
    private $seedCookie;
    private $verifyPath;
    private $statsPath;
    private $metricsPath;
    private $adminToken;
    private $protectHtmlOnly;
    private $allowPaths;
    private $denyPaths;
    private $allowBots;
    private $allowExtensions;
    private $allowIps;
    private $denyIps;
    private $trustedProxies;
    private $clientIpHeader;
    private $secureCookies;
    private $rateLimit;
    private $verifyRateLimit;
    private $violationWindowSeconds;
    private $locale;
    private $siteName;
    private $store;
    private $audit;
    private $policyHash;
    private $stats;

    public function __construct(array $options)
    {
        if (empty($options['secret']) && getenv('POWGATE_SECRET')) {
            $options['secret'] = getenv('POWGATE_SECRET');
        }
        $secret = isset($options['secret']) ? $options['secret'] : '';
        if (!is_string($secret) || strlen($secret) < 16) {
            throw new InvalidArgumentException('powgate: secret must be a string of at least 16 characters');
        }
        if (preg_match('/replace-with|change-me|use-env/i', $secret)) {
            throw new InvalidArgumentException('powgate: secret looks like a placeholder');
        }
        $this->secret = $secret;
        $this->difficulty = isset($options['difficulty']) ? (int) $options['difficulty'] : 4;
        $adaptive = isset($options['adaptive']) && is_array($options['adaptive']) ? $options['adaptive'] : [];
        $this->adaptiveEnabled = isset($adaptive['enabled']) && $adaptive['enabled'] === true;
        $this->adaptiveShadow = !(isset($adaptive['shadow']) && $adaptive['shadow'] === false);
        $this->base = isset($adaptive['base']) ? (int) $adaptive['base'] : $this->difficulty;
        $this->maxDiff = isset($adaptive['max']) ? (int) $adaptive['max'] : min(6, $this->base + 1);
        $this->violationsToEscalate = max(1, isset($adaptive['violationsToEscalate']) ? (int) $adaptive['violationsToEscalate'] : 2);

        $this->seedTtlMs = isset($options['seedTtlMs']) ? (int) $options['seedTtlMs'] : 300000;
        $this->passTtlMs = isset($options['passTtlMs']) ? (int) $options['passTtlMs'] : 604800000;
        $this->bindSeedToSubnet = !(isset($options['bindSeedToSubnet']) && $options['bindSeedToSubnet'] === false);
        $this->bindPassToSubnet = isset($options['bindPassToSubnet']) && $options['bindPassToSubnet'] === true;
        $this->passCookie = isset($options['passCookie']) ? $options['passCookie'] : 'powgate_pass';
        $this->seedCookie = isset($options['seedCookie']) ? $options['seedCookie'] : 'powgate_seed';
        $this->verifyPath = isset($options['verifyPath']) ? $options['verifyPath'] : '/__powgate/verify';
        $this->statsPath = isset($options['statsPath']) ? $options['statsPath'] : '/__powgate/stats';
        $this->metricsPath = isset($options['metricsPath']) ? $options['metricsPath'] : '/__powgate/metrics';
        $this->adminToken = isset($options['adminToken']) ? $options['adminToken'] : null;
        $this->protectHtmlOnly = !(isset($options['protectHtmlOnly']) && $options['protectHtmlOnly'] === false);
        $this->allowPaths = isset($options['allowPaths']) ? $options['allowPaths'] : [
            '/.well-known/', '/robots.txt', '/favicon.ico', '/favicon.svg', '/sitemap.xml', '/feed', '/rss',
            '/atom.xml', '/llms.txt', '/manifest.webmanifest', '/apple-touch-icon',
        ];
        $this->denyPaths = isset($options['denyPaths']) ? $options['denyPaths'] : [];
        $this->allowBots = array_map('strtolower', isset($options['allowBots']) ? $options['allowBots'] : [
            'googlebot', 'bingbot', 'duckduckbot', 'baiduspider', 'yandexbot', 'applebot', 'feedfetcher', 'feedly',
            'inoreader', 'netnewswire', 'newsblur', 'miniflux', 'telegrambot', 'slackbot', 'slack-imgproxy',
            'twitterbot', 'facebookexternalhit', 'linkedinbot', 'whatsapp', 'discordbot', 'pinterestbot', 'redditbot',
        ]);
        $this->allowExtensions = array_map('strtolower', isset($options['allowExtensions']) ? $options['allowExtensions'] : [
            '.css', '.js', '.mjs', '.map', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp', '.avif',
            '.woff', '.woff2', '.ttf', '.otf', '.mp4', '.webm', '.mp3', '.ogg', '.pdf', '.zip', '.gz', '.br',
            '.txt', '.xml', '.json', '.wasm',
        ]);
        $this->allowIps = isset($options['allowIps']) ? $options['allowIps'] : [];
        $this->denyIps = isset($options['denyIps']) ? $options['denyIps'] : [];
        $this->trustedProxies = isset($options['trustedProxies']) ? $options['trustedProxies'] : [];
        $this->clientIpHeader = isset($options['clientIpHeader']) ? strtolower($options['clientIpHeader']) : null;
        $this->secureCookies = isset($options['secureCookies']) ? $options['secureCookies'] : 'auto';
        $rl = array_key_exists('rateLimit', $options) ? $options['rateLimit'] : null;
        $this->rateLimit = $rl === false ? false : array_merge(['limit' => 120, 'windowMs' => 60000], is_array($rl) ? $rl : []);
        $vrl = array_key_exists('verifyRateLimit', $options) ? $options['verifyRateLimit'] : null;
        $this->verifyRateLimit = $vrl === false ? false : array_merge(['limit' => 20, 'windowMs' => 60000], is_array($vrl) ? $vrl : []);
        $this->violationWindowSeconds = isset($options['violationWindowSeconds']) ? (int) $options['violationWindowSeconds'] : 600;
        $this->locale = isset($options['locale']) ? $options['locale'] : 'auto';
        $this->siteName = isset($options['siteName']) ? $options['siteName'] : '';

        $storePath = isset($options['storePath']) ? $options['storePath'] : rtrim(sys_get_temp_dir(), '/') . '/powgate-store.json';
        $this->store = isset($options['store']) && is_object($options['store']) ? $options['store'] : new PowgateFileStore($storePath);
        $auditPath = isset($options['auditPath']) ? $options['auditPath'] : null;
        $this->audit = $auditPath ? new PowgateAuditLog($auditPath) : (isset($options['auditSink']) ? $options['auditSink'] : null);
        $this->stats = ['allowed' => 0, 'challenged' => 0, 'passed' => 0, 'failed' => 0, 'denied' => 0, 'rateLimited' => 0, 'abandoned' => 0, 'difficulties' => [], 'shadow' => []];

        $stable = $options;
        unset($stable['secret'], $stable['store'], $stable['auditPath'], $stable['auditSink'], $stable['storePath']);
        ksort($stable);
        $this->policyHash = hash('sha256', self::canonicalJson($stable));
    }

    // ---------- helpers ----------

    private static function b64urlEncode($s)
    {
        return rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
    }
    private static function b64urlDecode($s)
    {
        $pad = strlen($s) % 4 ? str_repeat('=', 4 - strlen($s) % 4) : '';
        return base64_decode(strtr($s, '-_', '+/') . $pad, true);
    }
    public static function canonicalJson($v)
    {
        if ($v === null) return 'null';
        if (is_bool($v)) return $v ? 'true' : 'false';
        if (is_int($v)) return (string) $v;
        if (is_float($v)) return floor($v) == $v ? (string) (int) $v : rtrim(rtrim(sprintf('%.10F', $v), '0'), '.');
        if (is_string($v)) return json_encode($v, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if (is_array($v)) {
            if (self::isList($v)) {
                $parts = [];
                foreach ($v as $x) $parts[] = self::canonicalJson($x);
                return '[' . implode(',', $parts) . ']';
            }
            ksort($v);
            $parts = [];
            foreach ($v as $k => $x) $parts[] = json_encode((string) $k, JSON_UNESCAPED_UNICODE) . ':' . self::canonicalJson($x);
            return '{' . implode(',', $parts) . '}';
        }
        if (is_object($v)) return self::canonicalJson((array) $v);
        return 'null';
    }
    private static function isList(array $a)
    {
        if (function_exists('array_is_list')) return array_is_list($a);
        $i = 0;
        foreach ($a as $k => $_) {
            if ($k !== $i++) return false;
        }
        return true;
    }
    private static function normalizeIp($raw)
    {
        $ip = trim((string) $raw);
        if (strpos($ip, '[') === 0 && substr($ip, -1) === ']') $ip = substr($ip, 1, -1);
        if (stripos($ip, '::ffff:') === 0 && strpos($ip, '.') !== false) {
            $bin = @inet_pton($ip);
            if ($bin !== false && strlen($bin) === 16 && substr($bin, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
                return inet_ntop(substr($bin, 12));
            }
            return substr($ip, 7);
        }
        return $ip;
    }
    public static function ipInCidr($ipRaw, $cidrRaw)
    {
        $ip = self::normalizeIp($ipRaw);
        $c = trim((string) $cidrRaw);
        $bits = null;
        if (strpos($c, '/') !== false) {
            list($c, $b) = explode('/', $c, 2);
            $bits = (int) $b;
        }
        $c = self::normalizeIp($c);
        $ipBin = @inet_pton($ip);
        $netBin = @inet_pton($c);
        if ($ipBin === false || $netBin === false || strlen($ipBin) !== strlen($netBin)) return false;
        $max = strlen($ipBin) * 8;
        if ($bits === null) $bits = $max;
        if ($bits < 0 || $bits > $max) return false;
        $full = intdiv($bits, 8);
        $rem = $bits % 8;
        if ($full && substr($ipBin, 0, $full) !== substr($netBin, 0, $full)) return false;
        if ($rem) {
            $mask = (0xff << (8 - $rem)) & 0xff;
            if ((ord($ipBin[$full]) & $mask) !== (ord($netBin[$full]) & $mask)) return false;
        }
        return true;
    }
    public static function ipSubnet($ipRaw)
    {
        $ip = self::normalizeIp($ipRaw);
        if ($ip === '' || $ip === 'unknown') return 'unknown';
        $bin = @inet_pton($ip);
        if ($bin === false) return 'unknown';
        if (strlen($bin) === 4) {
            $o = array_values(unpack('C4', $bin));
            return "v4:{$o[0]}.{$o[1]}.{$o[2]}.0/24";
        }
        $g = array_values(unpack('n8', $bin));
        return sprintf('v6:%x:%x:%x::/48', $g[0], $g[1], $g[2]);
    }
    private function hmac($kind, $data)
    {
        return hash_hmac('sha256', $kind . ':' . $data, $this->secret);
    }
    private function signToken($kind, array $payload)
    {
        $body = self::b64urlEncode(json_encode($payload, JSON_UNESCAPED_UNICODE));
        return $body . '.' . $this->hmac($kind, $body);
    }
    private function verifyToken($kind, $token)
    {
        if (!is_string($token) || strpos($token, '.') === false) return null;
        $i = strrpos($token, '.');
        $body = substr($token, 0, $i);
        $sig = substr($token, $i + 1);
        if (!hash_equals($this->hmac($kind, $body), $sig)) return null;
        $text = self::b64urlDecode($body);
        if ($text === false) return null;
        $p = json_decode($text, true);
        if (!is_array($p) || !isset($p['e']) || !is_numeric($p['e']) || $p['e'] <= self::nowMs()) return null;
        return $p;
    }
    private static function nowMs()
    {
        return (int) round(microtime(true) * 1000);
    }
    public function hashId($value)
    {
        return substr($this->hmac('id', $value), 0, 16);
    }
    private static function parseCookies($header)
    {
        $out = [];
        if (!$header) return $out;
        foreach (explode(';', $header) as $part) {
            $pos = strpos($part, '=');
            if ($pos === false) continue;
            $k = trim(substr($part, 0, $pos));
            if ($k === '' || isset($out[$k])) continue;
            $out[$k] = rawurldecode(trim(substr($part, $pos + 1)));
        }
        return $out;
    }
    private static function cookie($name, $value, $maxAge = null, $secure = false)
    {
        $s = $name . '=' . rawurlencode($value) . '; Path=/; SameSite=Lax; HttpOnly';
        if ($secure) $s .= '; Secure';
        if ($maxAge !== null) $s .= '; Max-Age=' . max(0, (int) $maxAge);
        return $s;
    }
    private static function jsonResponse(array $obj, $status = 200, array $headers = [])
    {
        $h = array_merge(['Content-Type' => 'application/json; charset=utf-8', 'Cache-Control' => 'no-store'], $headers);
        return ['status' => $status, 'headers' => $h, 'setCookies' => [], 'body' => json_encode($obj, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)];
    }
    private function bump($name, $ex = 2592000)
    {
        try {
            return $this->store->incr('st:' . $name, $ex);
        } catch (Throwable $e) {
            return null;
        }
    }

    private function shadowRecord($bucket, $diff, $reason)
    {
        try {
            $key = 'sh:' . $bucket;
            $raw = $this->store->get($key);
            $rec = $raw ? json_decode($raw, true) : null;
            if (!is_array($rec)) $rec = ['count' => 0, 'higher' => 0, 'reasons' => [], 'lastRec' => $this->base];
            $rec['count']++;
            if ($diff > $this->base) $rec['higher']++;
            $rec['reasons'][$reason] = (isset($rec['reasons'][$reason]) ? $rec['reasons'][$reason] : 0) + 1;
            $rec['lastRec'] = $diff;
            $this->store->set($key, json_encode($rec), false, 1209600);
            $idxRaw = $this->store->get('sh:index');
            $idx = $idxRaw ? json_decode($idxRaw, true) : [];
            if (!is_array($idx)) $idx = [];
            if (!in_array($bucket, $idx, true)) {
                if (count($idx) >= 5000) return;
                $idx[] = $bucket;
                $this->store->set('sh:index', json_encode($idx), false, 1209600);
            }
        } catch (Throwable $e) {
            // shadow observation must never break a request
        }
    }

    private function emit($type, array $payload)
    {
        if (!$this->audit) return;
        $event = array_merge(['ts' => self::nowMs(), 'type' => $type, 'policyHash' => $this->policyHash], $payload);
        try {
            if (is_object($this->audit) && method_exists($this->audit, 'append')) $this->audit->append($event);
            elseif (is_callable($this->audit)) call_user_func($this->audit, $event);
        } catch (Throwable $e) {
            // audit must never break a request
        }
    }

    // ---------- request context ----------

    private function resolveIp(array $req)
    {
        $headers = $req['headers'];
        if ($this->clientIpHeader) {
            $v = isset($headers[$this->clientIpHeader]) ? $headers[$this->clientIpHeader] : '';
            if ($v !== '') return self::normalizeIp(trim(explode(',', $v)[0]));
        }
        $peer = isset($req['peerIp']) ? self::normalizeIp($req['peerIp']) : null;
        if ($peer) return $peer;
        return 'unknown';
    }
    private function isSecure(array $req)
    {
        if ($this->secureCookies === true) return true;
        if ($this->secureCookies === false) return false;
        if (!empty($req['https']) || (isset($req['scheme']) && strtolower($req['scheme']) === 'https')) return true;
        if (!empty($req['peerIp'])) {
            $peer = self::normalizeIp($req['peerIp']);
            foreach ($this->trustedProxies as $c) {
                if (self::ipInCidr($peer, $c)) {
                    $proto = isset($req['headers']['x-forwarded-proto']) ? $req['headers']['x-forwarded-proto'] : '';
                    return strtolower(trim(explode(',', $proto)[0])) === 'https';
                }
            }
        }
        return false;
    }
    private static function pathAllowed(array $patterns, $path)
    {
        foreach ($patterns as $p) {
            if (substr($p, -1) === '*') {
                if (strpos($path, substr($p, 0, -1)) === 0) return true;
            } elseif (substr($p, -1) === '/') {
                if (strpos($path, $p) === 0) return true;
            } elseif ($path === $p) {
                return true;
            }
        }
        return false;
    }

    /**
     * Decide for a GET/HEAD page request.
     * Returns null to continue to the app, or a response array (challenge/deny/rate-limit).
     */
    public function decideRequest(array $req)
    {
        $path = $req['path'];
        $method = strtoupper($req['method']);
        $ip = $this->resolveIp($req);
        $finish = function ($action, $reason, $difficulty = null, $bucket = null) use ($ip, $method, $path) {
            $this->emit('gate.decision', [
                'ipHash' => $this->hashId($ip), 'bucket' => $bucket, 'action' => $action, 'reason' => $reason,
                'difficulty' => $difficulty, 'method' => $method, 'path' => $path,
            ]);
            return $action;
        };
        if ($method !== 'GET' && $method !== 'HEAD') { $finish('allow', 'method'); return null; }
        if (self::pathAllowed($this->allowPaths, $path)) { $finish('allow', 'allow-path'); return null; }
        if (self::pathAllowed($this->denyPaths, $path)) {
            $this->stats['denied']++; $this->bump('denied');
            $finish('deny', 'deny-path');
            return self::jsonResponse(['error' => 'forbidden'], 403);
        }
        foreach ($this->denyIps as $c) {
            if (self::ipInCidr($ip, $c)) {
                $this->stats['denied']++; $this->bump('denied');
                $finish('deny', 'deny-ip');
                return self::jsonResponse(['error' => 'forbidden'], 403);
            }
        }
        foreach ($this->allowIps as $c) {
            if (self::ipInCidr($ip, $c)) { $finish('allow', 'allow-ip'); return null; }
        }
        $cookies = isset($req['cookies']) ? $req['cookies'] : [];
        $pass = isset($cookies[$this->passCookie]) ? $this->verifyToken('pass', $cookies[$this->passCookie]) : null;
        if ($pass && (!$this->bindPassToSubnet || empty($pass['b']) || $pass['b'] === $this->hashId(self::ipSubnet($ip)))) {
            $finish('allow', 'pass');
            return null;
        }
        $ua = isset($req['headers']['user-agent']) ? strtolower($req['headers']['user-agent']) : '';
        if ($ua !== '') {
            foreach ($this->allowBots as $bot) {
                if (strpos($ua, $bot) !== false) { $finish('allow', 'bot-allow'); return null; }
            }
        }
        if ($this->protectHtmlOnly && strpos($path, '.') !== false && substr($path, -1) !== '/') {
            $ext = strtolower(substr($path, strrpos($path, '.')));
            if (in_array($ext, $this->allowExtensions, true)) { $finish('allow', 'static'); return null; }
        }
        $bucket = $this->hashId(self::ipSubnet($ip));
        if ($this->rateLimit !== false) {
            $key = 'rl:' . $this->hashId($ip);
            $count = $this->store->incr($key, (int) ceil($this->rateLimit['windowMs'] / 1000));
            if ($count > $this->rateLimit['limit']) {
                $this->stats['rateLimited']++; $this->bump('rateLimited');
                $finish('rate-limit', 'rate-limit', null, $bucket);
                return self::jsonResponse(['error' => 'too many requests'], 429, ['Retry-After' => (string) (int) ceil($this->rateLimit['windowMs'] / 1000)]);
            }
        }
        $violations = (int) ($this->store->get('viol:' . $this->hashId($ip)) ?: 0);
        $diff = $this->base;
        $reason = 'baseline';
        if ($violations >= $this->violationsToEscalate) { $diff = $this->maxDiff; $reason = 'violations'; }
        if ($this->adaptiveShadow) {
            $this->shadowRecord($bucket, $diff, $reason);
            $this->stats['challenged']++; $this->bump('challenged');
            $this->stats['difficulties'][$this->base] = (isset($this->stats['difficulties'][$this->base]) ? $this->stats['difficulties'][$this->base] : 0) + 1;
            $this->bump('d:' . $this->base);
            $finish('challenge', 'shadow', $this->base, $bucket);
            return $this->challengeResponse($req, $ip, $this->base);
        }
        $this->stats['challenged']++; $this->bump('challenged');
        $this->stats['difficulties'][$diff] = (isset($this->stats['difficulties'][$diff]) ? $this->stats['difficulties'][$diff] : 0) + 1;
        $this->bump('d:' . $diff);
        $finish('challenge', $this->adaptiveEnabled ? $reason : 'baseline', $diff, $bucket);
        return $this->challengeResponse($req, $ip, $diff);
    }

    private function challengeResponse(array $req, $ip, $difficulty)
    {
        $difficulty = max(2, min(6, (int) $difficulty));
        $nonce = bin2hex(random_bytes(12));
        $locale = $this->locale === 'auto' ? (preg_match('/^\s*zh\b/i', isset($req['headers']['accept-language']) ? $req['headers']['accept-language'] : '') ? 'zh' : 'en') : $this->locale;
        $html = self::renderPage($nonce, $difficulty, $this->verifyPath, $locale, $this->siteName, $this->solverSource());
        $payload = ['n' => $nonce, 'd' => $difficulty, 'e' => self::nowMs() + $this->seedTtlMs, 'b' => $this->bindSeedToSubnet ? $this->hashId(self::ipSubnet($ip)) : ''];
        $token = $this->signToken('seed', $payload);
        return [
            'status' => 200,
            'headers' => [
                'Content-Type' => 'text/html; charset=utf-8',
                'Cache-Control' => 'no-store',
                'X-Powgate-Difficulty' => (string) $difficulty,
                'Content-Security-Policy' => "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; img-src data:",
            ],
            'setCookies' => [self::cookie($this->seedCookie, $token, (int) ceil($this->seedTtlMs / 1000), $this->isSecure($req))],
            'body' => $html,
        ];
    }

    public function handleVerify(array $req)
    {
        $ip = $this->resolveIp($req);
        if ($this->verifyRateLimit !== false) {
            $count = $this->store->incr('vrl:' . $this->hashId($ip), (int) ceil($this->verifyRateLimit['windowMs'] / 1000));
            if ($count > $this->verifyRateLimit['limit']) {
                $this->emit('gate.verify', ['ipHash' => $this->hashId($ip), 'ok' => false, 'reason' => 'rate_limited']);
                return self::jsonResponse(['error' => 'too many attempts'], 429, ['Retry-After' => (string) (int) ceil($this->verifyRateLimit['windowMs'] / 1000)]);
            }
        }
        $cookies = isset($req['cookies']) ? $req['cookies'] : [];
        $seed = isset($cookies[$this->seedCookie]) ? $this->verifyToken('seed', $cookies[$this->seedCookie]) : null;
        if (!$seed) {
            $this->emit('gate.verify', ['ipHash' => $this->hashId($ip), 'ok' => false, 'reason' => 'seed_invalid']);
            return self::jsonResponse(['error' => 'seed invalid or expired', 'retry' => true], 400);
        }
        if ($this->bindSeedToSubnet && !empty($seed['b']) && $seed['b'] !== $this->hashId(self::ipSubnet($ip))) {
            $this->emit('gate.verify', ['ipHash' => $this->hashId($ip), 'ok' => false, 'reason' => 'seed_subnet_mismatch']);
            return self::jsonResponse(['error' => 'seed does not match network', 'retry' => true], 400);
        }
        $body = json_decode(isset($req['body']) ? $req['body'] : '', true);
        $report = is_array($body) && isset($body['report']) && in_array($body['report'], ['timeout', 'give_up'], true) ? $body['report'] : null;
        $solveMs = null;
        if (is_array($body) && isset($body['ms']) && is_numeric($body['ms'])) {
            $msv = (float) $body['ms'];
            if ($msv >= 0 && $msv <= 600000) $solveMs = (int) round($msv);
        }
        if ($report !== null) {
            $this->stats['abandoned'] = (isset($this->stats['abandoned']) ? $this->stats['abandoned'] : 0) + 1;
            $this->bump('abandoned');
            $payload = ['ipHash' => $this->hashId($ip), 'difficulty' => (int) $seed['d'], 'reason' => $report];
            if ($solveMs !== null) $payload['ms'] = $solveMs;
            $this->emit('gate.challenge.abandon', $payload);
            return self::jsonResponse(['recorded' => true], 200);
        }
        $counter = is_array($body) && isset($body['counter']) && is_string($body['counter']) ? $body['counter'] : '';
        $valid = $counter !== '' && strlen($counter) <= 32 && ctype_digit($counter)
            && strpos(hash('sha256', $seed['n'] . ':' . $counter), str_repeat('0', (int) $seed['d'])) === 0;
        if (!$valid) {
            $this->stats['failed']++; $this->bump('failed');
            $this->store->incr('viol:' . $this->hashId($ip), $this->violationWindowSeconds);
            $this->emit('gate.verify', ['ipHash' => $this->hashId($ip), 'ok' => false, 'reason' => 'invalid_proof', 'difficulty' => (int) $seed['d']]);
            return self::jsonResponse(['error' => 'invalid proof of work', 'difficulty' => (int) $seed['d']], 400);
        }
        $fresh = $this->store->set('used:' . $seed['n'], '1', true, max(300, (int) ceil($this->seedTtlMs / 1000)));
        if ($fresh === null) {
            $this->emit('gate.verify', ['ipHash' => $this->hashId($ip), 'ok' => false, 'reason' => 'replay']);
            return self::jsonResponse(['error' => 'seed already used', 'retry' => true], 400);
        }
        $this->stats['passed']++; $this->bump('passed');
        $verifyEvent = ['ipHash' => $this->hashId($ip), 'ok' => true, 'difficulty' => (int) $seed['d']];
        if ($solveMs !== null) $verifyEvent['solveMs'] = $solveMs;
        $this->emit('gate.verify', $verifyEvent);
        $passToken = $this->signToken('pass', ['e' => self::nowMs() + $this->passTtlMs, 'r' => bin2hex(random_bytes(8)), 'b' => $this->bindPassToSubnet ? $this->hashId(self::ipSubnet($ip)) : '']);
        $secure = $this->isSecure($req);
        $res = self::jsonResponse(['ok' => true], 200);
        $res['setCookies'] = [
            self::cookie($this->passCookie, $passToken, (int) ceil($this->passTtlMs / 1000), $secure),
            self::cookie($this->seedCookie, '', 0, $secure),
        ];
        return $res;
    }

    public function statsJson()
    {
        $get = function ($name) {
            try {
                $v = $this->store->get('st:' . $name);
                return $v === null ? 0 : (int) $v;
            } catch (Throwable $e) {
                return 0;
            }
        };
        $difficulties = [];
        for ($d = 2; $d <= 6; $d++) {
            $n = $get('d:' . $d);
            if ($n > 0) $difficulties[(string) $d] = $n;
        }
        $higher = 0;
        $reasons = [];
        $buckets = 0;
        try {
            $idxRaw = $this->store->get('sh:index');
            $idx = $idxRaw ? json_decode($idxRaw, true) : [];
            if (is_array($idx)) {
                $buckets = count($idx);
                foreach ($idx as $b) {
                    $raw = $this->store->get('sh:' . $b);
                    $rec = $raw ? json_decode($raw, true) : null;
                    if (!is_array($rec)) continue;
                    if ((isset($rec['lastRec']) ? $rec['lastRec'] : 0) > $this->base) $higher++;
                    foreach ((isset($rec['reasons']) ? $rec['reasons'] : []) as $k => $n) {
                        $reasons[$k] = (isset($reasons[$k]) ? $reasons[$k] : 0) + $n;
                    }
                }
            }
        } catch (Throwable $e) {
            // ignore store errors in stats
        }
        $mode = $this->adaptiveShadow ? 'shadow' : ($this->adaptiveEnabled ? 'adaptive' : 'fixed');
        return [
            'allowed' => $get('allowed'), 'challenged' => $get('challenged'),
            'passed' => $get('passed'), 'failed' => $get('failed'),
            'denied' => $get('denied'), 'rateLimited' => $get('rateLimited'),
            'abandoned' => $get('abandoned'),
            'difficulties' => (object) $difficulties,
            'mode' => $mode, 'baseDifficulty' => $this->base, 'policyHash' => $this->policyHash,
            'shadow' => ['buckets' => $buckets, 'higher' => $higher, 'reasons' => (object) $reasons],
        ];
    }

    public function handleEndpoint(array $req)
    {
        $path = $req['path'];
        if ($path === $this->verifyPath) {
            if (strtoupper($req['method']) !== 'POST') return self::jsonResponse(['error' => 'method not allowed'], 405);
            return $this->handleVerify($req);
        }
        if ($path === $this->statsPath || $path === $this->metricsPath) {
            if ($this->adminToken !== null) {
                $given = isset($req['headers']['x-powgate-token']) ? $req['headers']['x-powgate-token'] : '';
                if (!hash_equals($this->adminToken, $given)) return self::jsonResponse(['error' => 'unauthorized'], 401);
            }
            if ($path === $this->statsPath) return self::jsonResponse($this->statsJson());
            $s = $this->statsJson();
            $lines = [
                '# HELP powgate_allowed_total Requests allowed without challenge', '# TYPE powgate_allowed_total counter', 'powgate_allowed_total ' . $s['allowed'],
                '# HELP powgate_challenged_total Requests served the PoW challenge', '# TYPE powgate_challenged_total counter', 'powgate_challenged_total ' . $s['challenged'],
                '# HELP powgate_passed_total PoW verifications passed', '# TYPE powgate_passed_total counter', 'powgate_passed_total ' . $s['passed'],
                '# HELP powgate_failed_total PoW verifications failed', '# TYPE powgate_failed_total counter', 'powgate_failed_total ' . $s['failed'],
                '# HELP powgate_rate_limited_total Requests rejected by rate limit', '# TYPE powgate_rate_limited_total counter', 'powgate_rate_limited_total ' . $s['rateLimited'],
            ];
            foreach ((array) $s['difficulties'] as $d => $n) $lines[] = 'powgate_challenges_by_difficulty{difficulty="' . $d . '"} ' . $n;
            return ['status' => 200, 'headers' => ['Content-Type' => 'text/plain; version=0.0.4; charset=utf-8'], 'setCookies' => [], 'body' => implode("\n", $lines) . "\n"];
        }
        return null;
    }

    // ---------- public request helpers (globals-based) ----------

    public static function buildRequestFromGlobals()
    {
        $uri = isset($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '/';
        $path = parse_url($uri, PHP_URL_PATH);
        if ($path === null || $path === false || $path === '') $path = '/';
        $headers = [];
        foreach ($_SERVER as $k => $v) {
            if (strpos($k, 'HTTP_') === 0) {
                $headers[strtolower(str_replace('_', '-', substr($k, 5)))] = $v;
            } elseif ($k === 'CONTENT_TYPE') {
                $headers['content-type'] = $v;
            }
        }
        $cookies = [];
        foreach ($_COOKIE as $k => $v) $cookies[$k] = $v;
        $body = file_get_contents('php://input');
        $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (isset($_SERVER['SERVER_PORT']) && (int) $_SERVER['SERVER_PORT'] === 443);
        return [
            'method' => isset($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : 'GET',
            'path' => $path, 'headers' => $headers, 'cookies' => $cookies,
            'body' => $body === false ? '' : $body,
            'peerIp' => isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : null,
            'https' => $https, 'scheme' => $https ? 'https' : 'http',
        ];
    }

    /** Answer /__powgate/* and exit; call early (before routing / WordPress template loading). */
    public function handleEndpointsAndExit()
    {
        $req = self::buildRequestFromGlobals();
        if ($req['path'] !== $this->verifyPath && $req['path'] !== $this->statsPath && $req['path'] !== $this->metricsPath) return;
        $resp = $this->handleEndpoint($req);
        if ($resp) { self::send($resp); exit; }
    }

    /** Gate a page request: returns null to continue, or a response array to send. */
    public function check()
    {
        $req = self::buildRequestFromGlobals();
        if ($req['path'] !== $this->verifyPath && $req['path'] !== $this->statsPath && $req['path'] !== $this->metricsPath) {
            $resp = $this->decideRequest($req);
            if ($resp === null) { $this->stats['allowed']++; $this->bump('allowed'); }
            return $resp;
        }
        return null;
    }

    public static function send(array $resp)
    {
        http_response_code($resp['status']);
        foreach ($resp['headers'] as $k => $v) header($k . ': ' . $v, true);
        foreach ($resp['setCookies'] as $c) header('Set-Cookie: ' . $c, false);
        echo $resp['body'];
    }

    // ---------- challenge page ----------

    private function solverSource()
    {
        return <<<'POWGATE_JS'
(function () {
  var cfg = window.__POWGATE__ || {};
  var K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
  function sha256hex(s) {
    var i, j;
    var bytes = [];
    for (i = 0; i < s.length; i++) {
      var code = s.charCodeAt(i);
      if (code < 128) bytes.push(code);
      else if (code < 2048) { bytes.push(192 | (code >> 6), 128 | (code & 63)); }
      else { bytes.push(224 | (code >> 12), 128 | ((code >> 6) & 63), 128 | (code & 63)); }
    }
    var l = bytes.length;
    var total = ((l + 9 + 63) >> 6) << 6;
    var buf = new Uint8Array(total);
    for (i = 0; i < l; i++) buf[i] = bytes[i];
    buf[l] = 128;
    var dv = new DataView(buf.buffer);
    var bits = l * 8;
    dv.setUint32(total - 8, Math.floor(bits / 4294967296));
    dv.setUint32(total - 4, bits >>> 0);
    var h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
    var w = new Uint32Array(64);
    for (var off = 0; off < total; off += 64) {
      for (i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
      for (i = 16; i < 64; i++) {
        var a15 = w[i - 15], a2 = w[i - 2];
        var s0 = rotr(a15, 7) ^ rotr(a15, 18) ^ (a15 >>> 3);
        var s1 = rotr(a2, 17) ^ rotr(a2, 19) ^ (a2 >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      var a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
      for (i = 0; i < 64; i++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }
    var out = new Uint8Array(32);
    var odv = new DataView(out.buffer);
    odv.setUint32(0,h0); odv.setUint32(4,h1); odv.setUint32(8,h2); odv.setUint32(12,h3);
    odv.setUint32(16,h4); odv.setUint32(20,h5); odv.setUint32(24,h6); odv.setUint32(28,h7);
    var hex = '';
    for (i = 0; i < 32; i++) hex += (out[i] < 16 ? '0' : '') + out[i].toString(16);
    return hex;
  }

  var status = document.getElementById('pg-status');
  var bar = document.getElementById('pg-bar');
  var t = cfg.text || {};
  var prefix = new Array((cfg.difficulty | 0) + 1).join('0');
  var expected = Math.pow(16, cfg.difficulty | 0);
  var max = Math.max(500000, Math.round(expected * 8));
  var i = 0;
  var t0 = Date.now();
  function setStatus(msg) { if (status) status.textContent = msg; }
  function setBar(frac) { if (bar) bar.style.width = Math.max(4, Math.min(100, Math.round(frac * 100))) + '%'; }

  function fail(msg) { setStatus(msg); setBar(0); var b = document.getElementById('pg-retry'); if (b) b.style.display = 'inline-block'; }

  // Report friction (timeout / give-up) to the server so it can learn which difficulty is too costly for humans.
  function report(kind) {
    try {
      fetch(cfg.verify, {
        method: 'POST',
        credentials: 'same-origin',
        keepalive: true,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ report: kind, ms: Date.now() - t0 }),
      }).catch(function () {});
    } catch (e) {}
  }

  function submit(counter) {
    setStatus(t.retrying || '');
    var done = function (ok) {
      if (ok) { window.location.reload(); }
      else { fail(t.rejected || 'Verification failed'); }
    };
    try {
      fetch(cfg.verify, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ counter: counter, ms: Date.now() - t0 }),
      }).then(function (r) { done(r.ok); }).catch(function () { fail(t.network || 'Network error'); });
    } catch (e) { fail(t.network || 'Network error'); }
  }

  function tick() {
    var end = Math.min(max, i + 12000);
    for (; i < end; i++) {
      var c = String(i);
      if (sha256hex(cfg.nonce + ':' + c).indexOf(prefix) === 0) { submit(c); return; }
    }
    setBar(i / max);
    if (i >= max) { report('timeout'); fail(t.timeout || 'Timed out'); return; }
    setTimeout(tick, 0);
  }

  var retry = document.getElementById('pg-retry');
  if (retry) retry.addEventListener('click', function () { report('give_up'); setTimeout(function () { window.location.reload(); }, 120); });
  setStatus(t.working || '');
  setTimeout(tick, 30);
})();

POWGATE_JS;
    }

    public static function renderPage($nonce, $difficulty, $verifyPath, $locale, $siteName, $solver)
    {
        $loc = $locale === 'zh' ? 'zh' : 'en';
        $text = $loc === 'zh'
            ? ['title' => '稍等 — 正在校验浏览器', 'body' => '本站用一个轻量的工作量证明来拦住批量爬虫。计算在你的浏览器里完成，通常不到一秒。', 'working' => '正在校验浏览器…', 'retrying' => '正在重试…', 'timeout' => '用时超出预期，请刷新页面重试。', 'rejected' => '校验未通过，请刷新页面重试。', 'network' => '网络异常，请刷新页面重试。', 'retry' => '重试']
            : ['title' => 'One moment — checking your browser', 'body' => 'This site uses a small proof-of-work check to keep bulk scrapers out. It runs in your browser and usually takes under a second.', 'working' => 'Checking your browser…', 'retrying' => 'Retrying…', 'timeout' => 'This is taking longer than usual. Reload to try again.', 'rejected' => 'Verification failed. Reload to try again.', 'network' => 'Network error. Reload to try again.', 'retry' => 'Retry'];
        $e = function ($s) { return htmlspecialchars((string) $s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); };
        $cfg = ['nonce' => $nonce, 'difficulty' => $difficulty, 'verify' => $verifyPath, 'text' => ['working' => $text['working'], 'retrying' => $text['retrying'], 'timeout' => $text['timeout'], 'rejected' => $text['rejected'], 'network' => $text['network']]];
        $cfgJson = str_replace('<', '\\u003c', json_encode($cfg, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
        $title = $siteName !== '' ? $text['title'] . ' · ' . $siteName : $text['title'];
        return '<!doctype html>
<html lang="' . $loc . '">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>' . $e($title) . '</title>
<style>
:root{color-scheme:light dark}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;font:15px/1.6 system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;background:#f6f7f9;color:#1c1e21}
@media (prefers-color-scheme:dark){body{background:#0f1115;color:#e6e8eb}.card{background:#171a21;border-color:#2a2f3a!important}.track{background:#232833!important}}
.card{max-width:420px;width:100%;background:#fff;border:1px solid #e3e6ea;border-radius:14px;padding:28px 26px;text-align:center}
h1{font-size:17px;margin:0 0 10px;font-weight:600}
p{margin:0 0 18px;color:#6b7280;font-size:14px}
.track{height:6px;background:#eceff3;border-radius:99px;overflow:hidden;margin:16px 0 10px}
#pg-bar{height:100%;width:4%;background:#4f7cff;transition:width .2s ease}
#pg-status{font-size:13px;color:#6b7280;margin:0}
#pg-retry{display:none;margin-top:14px;padding:8px 16px;border-radius:8px;border:1px solid #cfd5dd;background:transparent;color:inherit;font:inherit;cursor:pointer}
</style>
</head>
<body>
<main class="card">
<h1>' . $e($text['title']) . '</h1>
<p>' . $e($text['body']) . '</p>
<div class="track"><div id="pg-bar"></div></div>
<p id="pg-status" role="status" aria-live="polite"></p>
<button id="pg-retry" type="button">' . $e($text['retry']) . '</button>
</main>
<script>window.__POWGATE__=' . $cfgJson . ';</script>
<script>' . $solver . '</script>
</body>
</html>';
    }
}

/** Simple locked JSON-file store with TTL (suitable for shared hosting / single server). */
class PowgateFileStore
{
    private $path;
    public function __construct($path)
    {
        $this->path = $path;
    }
    private function withLock(callable $fn)
    {
        $dir = dirname($this->path);
        if (!is_dir($dir)) @mkdir($dir, 0775, true);
        $fh = fopen($this->path, 'c+');
        if (!$fh) throw new RuntimeException('powgate store not writable: ' . $this->path);
        flock($fh, LOCK_EX);
        $raw = stream_get_contents($fh);
        $data = $raw ? json_decode($raw, true) : [];
        if (!is_array($data)) $data = [];
        $now = (int) round(microtime(true) * 1000);
        foreach ($data as $k => $rec) {
            if (!empty($rec['exp']) && $rec['exp'] <= $now) unset($data[$k]);
        }
        $result = $fn($data, $now);
        ftruncate($fh, 0);
        rewind($fh);
        fwrite($fh, json_encode($data));
        fflush($fh);
        flock($fh, LOCK_UN);
        fclose($fh);
        return $result;
    }
    public function get($key)
    {
        return $this->withLock(function (&$data) use ($key) {
            return isset($data[$key]) ? $data[$key]['value'] : null;
        });
    }
    public function set($key, $value, $nx = false, $ex = null)
    {
        return $this->withLock(function (&$data, $now) use ($key, $value, $nx, $ex) {
            if ($nx && isset($data[$key])) return null;
            $data[$key] = ['value' => (string) $value, 'exp' => $ex ? $now + $ex * 1000 : 0];
            return 'OK';
        });
    }
    public function incr($key, $ex = null)
    {
        return $this->withLock(function (&$data, $now) use ($key, $ex) {
            $cur = isset($data[$key]) ? (int) $data[$key]['value'] : 0;
            $exp = isset($data[$key]) && $data[$key]['exp'] ? $data[$key]['exp'] : ($ex ? $now + $ex * 1000 : 0);
            $data[$key] = ['value' => (string) ($cur + 1), 'exp' => $exp];
            return $cur + 1;
        });
    }
}

/** Hash-chained audit log (same JSONL format as the Python/Rust implementations). */
class PowgateAuditLog
{
    private $path;
    private $prev;
    private $count;
    public function __construct($path)
    {
        $this->path = $path;
        $this->prev = str_repeat('0', 64);
        $this->count = 0;
        if (is_file($path)) {
            $text = file_get_contents($path);
            $check = self::verifyText($text);
            if (!$check['ok']) throw new RuntimeException('audit log failed verification at entry ' . $check['badAt'] . ': ' . $check['reason']);
            $lines = array_values(array_filter(explode("\n", $text), function ($l) { return trim($l) !== ''; }));
            if ($lines) {
                $last = json_decode($lines[count($lines) - 1], true);
                $this->prev = $last['hash'];
                $this->count = count($lines);
            }
        }
    }
    public static function entryHash(array $entry)
    {
        unset($entry['hash']);
        return hash('sha256', PowgateGate::canonicalJson($entry));
    }
    public static function verifyText($text)
    {
        $prev = str_repeat('0', 64);
        $idx = 0;
        foreach (explode("\n", $text) as $line) {
            if (trim($line) === '') continue;
            $idx++;
            $e = json_decode($line, true);
            if (!is_array($e)) return ['ok' => false, 'count' => $idx, 'badAt' => $idx, 'reason' => 'entry is not valid JSON'];
            if (!isset($e['seq']) || (int) $e['seq'] !== $idx) return ['ok' => false, 'count' => $idx, 'badAt' => $idx, 'reason' => 'seq mismatch'];
            if (!isset($e['prev']) || $e['prev'] !== $prev) return ['ok' => false, 'count' => $idx, 'badAt' => $idx, 'reason' => 'prev hash mismatch'];
            $expected = self::entryHash($e);
            if (!isset($e['hash']) || $e['hash'] !== $expected) return ['ok' => false, 'count' => $idx, 'badAt' => $idx, 'reason' => 'entry hash mismatch (content was modified)'];
            $prev = $expected;
        }
        return ['ok' => true, 'count' => $idx, 'badAt' => null, 'reason' => null];
    }
    public function append(array $event)
    {
        $entry = array_merge(['seq' => $this->count + 1], $event, ['prev' => $this->prev]);
        if (!isset($entry['ts'])) $entry['ts'] = (int) round(microtime(true) * 1000);
        $entry['hash'] = self::entryHash($entry);
        $dir = dirname($this->path);
        if ($dir && !is_dir($dir)) @mkdir($dir, 0775, true);
        file_put_contents($this->path, json_encode($entry, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND | LOCK_EX);
        $this->prev = $entry['hash'];
        $this->count++;
        return $entry;
    }
    public function verify()
    {
        return self::verifyText(is_file($this->path) ? file_get_contents($this->path) : '');
    }
}
