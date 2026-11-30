<?php
// PREP toggle for CVE-2024-10924: rsssl_options.login_protection_enabled 1 <-> 0.
// MODE=off     : require current sha == EXPECTED_SHA, swap only i:1; -> i:0; (same length)
// MODE=restore : write back the exact B64 baseline blob
// Read-only checks otherwise; prints sha before/after so the caller can assert exactness.
$mode = getenv('MODE');
$expected = getenv('EXPECTED_SHA');
$b64 = getenv('B64');
$cfg = @file_get_contents('/var/www/html/wp-config.php');
function cfg($c, $n) {
    if (preg_match("/define\\(\\s*['\"]" . preg_quote($n, '/') . "['\"]\\s*,\\s*'((?:[^'\\\\]|\\\\.)*)'\\s*\\)/", $c, $m)) return stripcslashes($m[1]);
    return null;
}
$host = cfg($cfg, 'DB_HOST') ?: getenv('WORDPRESS_DB_HOST');
$user = cfg($cfg, 'DB_USER') ?: getenv('WORDPRESS_DB_USER');
$pass = cfg($cfg, 'DB_PASSWORD') ?: getenv('WORDPRESS_DB_PASSWORD');
$db   = cfg($cfg, 'DB_NAME') ?: getenv('WORDPRESS_DB_NAME');
$pfx  = cfg($cfg, 'table_prefix') ?: 'wp_';
$m = @new mysqli($host, $user, $pass, $db);
if ($m->connect_errno) { fwrite(fopen('php://stderr','w'), "connect_error\n"); exit(3); }
function cur($m, $pfx) {
    $r = $m->query("SELECT option_value FROM {$pfx}options WHERE option_name = 'rsssl_options'");
    return $r ? $r->fetch_assoc()['option_value'] : null;
}
function report($v, $tag) {
    echo "$tag.bytes=" . strlen($v) . "\n";
    echo "$tag.sha256=" . hash('sha256', $v) . "\n";
    echo "$tag.b64=" . base64_encode($v) . "\n";
    $u = @unserialize($v);
    if (is_array($u)) {
        echo "$tag.login_protection_enabled=" . json_encode($u['login_protection_enabled']) . "\n";
        echo "$tag.roles=" . json_encode($u['two_fa_enabled_roles_email']) . "\n";
        echo "$tag.n_keys=" . count($u) . "\n";
    }
}
$v = cur($m, $pfx);
if ($v === null) { fwrite(fopen('php://stderr','w'), "option_absent\n"); exit(4); }
report($v, 'before');
$before_sha = hash('sha256', $v);
if ($expected && $before_sha !== $expected) { fwrite(fopen('php://stderr','w'), "unexpected_current_state\n"); exit(5); }

if ($mode === 'off') {
    $new = str_replace('s:24:"login_protection_enabled";i:1;', 's:24:"login_protection_enabled";i:0;', $v);
    if ($new === $v) { fwrite(fopen('php://stderr','w'), "swap_not_applied\n"); exit(6); }
    if (strlen($new) !== strlen($v)) { fwrite(fopen('php://stderr','w'), "length_changed\n"); exit(7); }
    $st = $m->prepare("UPDATE {$pfx}options SET option_value = ? WHERE option_name = 'rsssl_options'");
    $st->bind_param('s', $new); $st->execute();
    echo "update_executed=true affected_rows=" . $st->affected_rows . "\n";
} elseif ($mode === 'restore') {
    $blob = base64_decode($b64);
    if ($blob === false) { fwrite(fopen('php://stderr','w'), "bad_b64\n"); exit(8); }
    $st = $m->prepare("UPDATE {$pfx}options SET option_value = ? WHERE option_name = 'rsssl_options'");
    $st->bind_param('s', $blob); $st->execute();
    echo "update_executed=true affected_rows=" . $st->affected_rows . "\n";
} elseif ($mode === 'read') {
    echo "read_only=true\n";
    exit(0);
} else { fwrite(fopen('php://stderr','w'), "unknown_mode\n"); exit(2); }
$after = cur($m, $pfx);
report($after, 'after');
echo "restore_exact=" . (hash('sha256', $after) === $before_sha && $mode === 'restore' ? 'true' : 'n/a') . "\n";
