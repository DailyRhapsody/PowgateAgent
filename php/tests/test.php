<?php
/**
 * PHP unit checks for php/powgate.php — run: php php/tests/test.php
 */
require __DIR__ . '/../powgate.php';

function check($cond, $msg)
{
    if (!$cond) {
        fwrite(STDERR, "FAIL: $msg\n");
        exit(1);
    }
}

// 1. canonical JSON (sorted keys, compact, UTF-8 kept)
check(PowgateGate::canonicalJson(['b' => 1, 'a' => ['y' => null, 'x' => true], 'c' => '中']) === '{"a":{"x":true,"y":null},"b":1,"c":"中"}', 'canonicalJson');

// 2. config validation
$threw = false;
try { new PowgateGate(['secret' => 'short']); } catch (InvalidArgumentException $e) { $threw = true; }
check($threw, 'short secret rejected');
$threw = false;
try { new PowgateGate(['secret' => 'replace-with-a-long-random-string']); } catch (InvalidArgumentException $e) { $threw = true; }
check($threw, 'placeholder secret rejected');

// 3. IP / CIDR
check(PowgateGate::ipInCidr('::ffff:10.1.2.3', '10.0.0.0/8') === true, 'mapped ipv4 cidr');
check(PowgateGate::ipInCidr('2001:db8:1:2::1', '2001:db8:1:2::/64') === true, 'ipv6 /64');
check(PowgateGate::ipInCidr('2001:db8:1:3::1', '2001:db8:1:2::/64') === false, 'ipv6 mismatch');
check(PowgateGate::ipSubnet('203.0.113.77') === 'v4:203.0.113.0/24', 'ipv4 subnet');

// 4. Gate flow
$dir = sys_get_temp_dir() . '/powgate-php-test-' . bin2hex(random_bytes(4));
mkdir($dir, 0775, true);
$secret = 'php-test-secret-0123456789abcdef';
$gate = new PowgateGate([
    'secret' => $secret, 'difficulty' => 2, 'rateLimit' => false,
    'adaptive' => ['enabled' => false, 'shadow' => true, 'base' => 2, 'max' => 3],
    'auditPath' => $dir . '/audit.jsonl', 'storePath' => $dir . '/store.json',
]);

$req = function ($method, $path, $headers = [], $cookies = [], $body = '') {
    return ['method' => $method, 'path' => $path, 'headers' => $headers, 'cookies' => $cookies, 'body' => $body, 'peerIp' => '203.0.113.7', 'https' => false, 'scheme' => 'http'];
};

// Accept header is not a bypass
foreach (['*/*', 'application/json', ''] as $accept) {
    $r = $gate->decideRequest($req('GET', '/private', ['accept' => $accept, 'user-agent' => 'Mozilla/5.0']));
    check(is_array($r) && $r['status'] === 200 && strpos($r['body'], 'pg-status') !== false, 'challenge for accept=' . $accept);
}
check($gate->decideRequest($req('GET', '/style.css', ['user-agent' => 'Mozilla/5.0'])) === null, 'static allowed');
check($gate->decideRequest($req('GET', '/robots.txt')) === null, 'robots allowed');
check($gate->decideRequest($req('POST', '/api/x')) === null, 'POST allowed');

$r = $gate->decideRequest($req('GET', '/private', ['accept' => 'text/html', 'user-agent' => 'Mozilla/5.0']));
check(is_array($r) && $r['status'] === 200, 'challenge response');
preg_match('/window\.__POWGATE__=(\{.*?\});<\/script>/s', $r['body'], $m);
$cfg = json_decode($m[1], true);
check(is_array($cfg) && $cfg['difficulty'] === 2, 'challenge config');
$seedHeader = $r['setCookies'][0];
$seedVal = explode(';', $seedHeader)[0];
$seed = explode('=', $seedVal, 2)[1];

$prefix = str_repeat('0', $cfg['difficulty']);
$counter = null;
for ($i = 0; $i < 2000000; $i++) {
    if (strpos(hash('sha256', $cfg['nonce'] . ':' . $i), $prefix) === 0) { $counter = (string) $i; break; }
}
check($counter !== null, 'solved');

$bad = $gate->handleVerify($req('POST', '/__powgate/verify', ['content-type' => 'application/json'], ['powgate_seed' => $seed], json_encode(['counter' => 'nope'])));
check($bad['status'] === 400, 'wrong counter 400');
$badJson = json_decode($bad['body'], true);
check(strpos($bad['body'], 'invalid proof of work') !== false, 'wrong counter error');

// Need a fresh seed (the failed attempt did not consume it; failures only count violations)
$good = $gate->handleVerify($req('POST', '/__powgate/verify', ['content-type' => 'application/json'], ['powgate_seed' => $seed], json_encode(['counter' => $counter])));
check($good['status'] === 200, 'valid proof 200: ' . $good['body']);
$passVal = null;
foreach ($good['setCookies'] as $c) {
    if (strpos($c, 'powgate_pass=') === 0) $passVal = explode('=', explode(';', $c)[0], 2)[1];
}
check($passVal !== null, 'pass cookie issued');
$replay = $gate->handleVerify($req('POST', '/__powgate/verify', ['content-type' => 'application/json'], ['powgate_seed' => $seed], json_encode(['counter' => $counter])));
check($replay['status'] === 400, 'replay rejected');
check($gate->decideRequest($req('GET', '/private', ['user-agent' => 'Mozilla/5.0'], ['powgate_pass' => $passVal])) === null, 'pass cookie allows');

// 5. endpoints + admin token
$unauth = $gate->handleEndpoint($req('GET', '/__powgate/stats'));
check($unauth['status'] === 200, 'stats 200 without token when adminToken unset');
$stats = json_decode($unauth['body'], true);
check($stats['mode'] === 'shadow' && strlen($stats['policyHash']) === 64, 'stats json');

// 5b. friction report (timeout) recorded without a violation
$r2 = $gate->decideRequest($req('GET', '/private', ['user-agent' => 'Mozilla/5.0']));
preg_match('/window\.__POWGATE__=(\{.*?\});<\/script>/s', $r2['body'], $m2);
$cfg2 = json_decode($m2[1], true);
$seed2 = explode('=', explode(';', $r2['setCookies'][0])[0], 2)[1];
$rep = $gate->handleVerify($req('POST', '/__powgate/verify', ['content-type' => 'application/json'], ['powgate_seed' => $seed2], json_encode(['report' => 'timeout', 'ms' => 4000])));
check($rep['status'] === 200 && json_decode($rep['body'], true)['recorded'] === true, 'report recorded');
$stats2 = json_decode($gate->handleEndpoint($req('GET', '/__powgate/stats'))['body'], true);
check($stats2['abandoned'] === 1, 'abandoned counted');
check(strpos(file_get_contents(__DIR__ . '/../powgate.php'), "report('timeout')") !== false, 'solver reports timeout');

// 6. audit chain + tamper detection
$audit = new PowgateAuditLog($dir . '/audit.jsonl');
$v = $audit->verify();
check($v['ok'] === true && $v['count'] >= 4, 'audit chain valid');
$text = file_get_contents($dir . '/audit.jsonl');
check(PowgateAuditLog::verifyText(str_replace('"counter"', '"counterchanged"', $text))['ok'] === true, 'untouched');
$tampered = preg_replace('/"difficulty":2/', '"difficulty":5', $text, 1);
check(PowgateAuditLog::verifyText($tampered)['ok'] === false, 'tamper detected');
check(strpos($text, '203.0.113.7') === false, 'no raw IP in audit');

// 7. rate limit (fresh gate, same IP)
$gate2 = new PowgateGate(['secret' => $secret, 'difficulty' => 2, 'rateLimit' => ['limit' => 1, 'windowMs' => 60000], 'storePath' => $dir . '/store2.json', 'adaptive' => ['shadow' => false]]);
$a = $gate2->decideRequest($req('GET', '/private', ['user-agent' => 'Mozilla/5.0'], [], '', ));
$b = $gate2->decideRequest($req('GET', '/private', ['user-agent' => 'Mozilla/5.0']));
check(is_array($a) && $a['status'] === 200, 'first allowed through challenge');
check(is_array($b) && $b['status'] === 429, 'second rate limited');

// cleanup
foreach (glob($dir . '/*') as $f) @unlink($f);
@rmdir($dir);
echo "PHP_UNIT_OK\n";
