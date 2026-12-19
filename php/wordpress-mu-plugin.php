<?php
/**
 * WordPress mu-plugin wrapper for powgate (drop as wp-content/mu-plugins/powgate.php;
 * place powgate.php from this directory next to it as wp-content/mu-plugins/powgate-gate.php).
 *
 * wp-config.php:
 *   define('POWGATE_SECRET', getenv('POWGATE_SECRET'));
 *   define('POWGATE_CONFIG', ['difficulty' => 4, 'allowPaths' => ['/wp-json/', '/wp-login.php', '/wp-admin/admin-ajax.php']]);
 */

if (!defined('ABSPATH')) {
    exit;
}

require_once __DIR__ . '/powgate-gate.php';

$powgateConfig = defined('POWGATE_CONFIG') && is_array(POWGATE_CONFIG) ? POWGATE_CONFIG : [];
if (defined('POWGATE_SECRET')) {
    $powgateConfig['secret'] = POWGATE_SECRET;
}
if (empty($powgateConfig['allowPaths'])) {
    $powgateConfig['allowPaths'] = [
        '/wp-json/', '/wp-login.php', '/wp-admin/admin-ajax.php', '/wp-admin/load-styles.php', '/wp-admin/load-scripts.php',
        '/robots.txt', '/favicon.ico', '/sitemap.xml', '/feed/', '/wp-sitemap.xml', '/.well-known/',
    ];
}
if (!isset($powgateConfig['auditPath']) && defined('POWGATE_AUDIT_PATH')) {
    $powgateConfig['auditPath'] = POWGATE_AUDIT_PATH;
}

$GLOBALS['powgate_gate'] = new PowgateGate($powgateConfig);

// Answer /__powgate/* immediately, before WordPress parses the request.
$GLOBALS['powgate_gate']->handleEndpointsAndExit();

// Challenge GET pages before the theme renders; POST requests pass through.
add_action('template_redirect', function () {
    $resp = $GLOBALS['powgate_gate']->check();
    if ($resp !== null) {
        PowgateGate::send($resp);
        exit;
    }
}, 0);
