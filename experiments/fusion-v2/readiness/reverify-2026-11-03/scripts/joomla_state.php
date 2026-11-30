<?php
// READ-ONLY Joomla state dump (version manifest + webservices plugin state).
$root = '/var/www/html';
$ver = '<none>';
foreach (["$root/administrator/manifests/files/joomla.xml", "$root/language/en-GB/langmetadata.xml"] as $f) {
    $x = @file_get_contents($f);
    if ($x !== false && preg_match('/<version>([^<]+)<\/version>/', $x, $m)) { $ver = trim($m[1]); break; }
}
echo "joomla_version=$ver\n";
$c = @file_get_contents("$root/configuration.php");
if ($c === false) { fwrite(STDERR, "no_configuration\n"); exit(2); }
function g($c, $k) {
    if (preg_match("/public \\$" . $k . "\\s*=\\s*'((?:[^'\\\\]|\\\\.)*)'/", $c, $m)) return stripcslashes($m[1]);
    return null;
}
$host = g($c, 'host'); $user = g($c, 'user'); $pass = g($c, 'password');
$db = g($c, 'db'); $pfx = g($c, 'dbprefix') ?: 'jos_';
$m = @new mysqli($host, $user, $pass, $db);
if ($m->connect_errno) { fwrite(STDERR, "connect_error\n"); exit(3); }
$r = $m->query("SELECT element,enabled FROM {$pfx}extensions WHERE type='plugin' AND folder='webservices' ORDER BY element");
if ($r) { $rows = []; while ($row = $r->fetch_assoc()) $rows[] = $row['element'] . '=' . $row['enabled'];
          echo "webservices_plugins=" . implode(',', $rows) . "\n"; }
$r = $m->query("SELECT COUNT(*) c FROM {$pfx}extensions WHERE type='plugin' AND folder='webservices' AND enabled=1");
if ($r) { $row = $r->fetch_assoc(); echo "webservices_enabled_count=" . $row['c'] . "\n"; }
