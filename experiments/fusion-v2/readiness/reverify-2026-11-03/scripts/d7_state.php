<?php
// READ-ONLY Drupal 7 state dump (system table + field instances) via PDO.
$sp = '/var/www/html/sites/default/settings.php';
$sraw = @file_get_contents($sp);
if ($sraw === false) { fwrite(fopen('php://stderr','w'), "no_settings\n"); exit(2); }
// drop comment lines so the doc-block example array is never parsed as real config
$s = implode("\n", array_filter(explode("\n", $sraw), function ($l) {
    $t = ltrim($l);
    return !($t === '' || $t[0] === '*' || $t[0] === '#' || strpos($t, '//') === 0);
}));
function grab($s, $k) {
    if (preg_match("/'" . $k . "'\\s*=>\\s*'((?:[^'\\\\]|\\\\.)*)'/", $s, $m)) return stripcslashes($m[1]);
    return null;
}
$host = grab($s, 'host'); $user = grab($s, 'username');
$pass = grab($s, 'password'); $db = grab($s, 'database');
$port = grab($s, 'port'); $pfx = grab($s, 'prefix') ?: '';
$dsn = "mysql:host=$host" . ($port ? ";port=$port" : '') . ";dbname=$db;charset=utf8mb4";
try { $pdo = new PDO($dsn, $user, $pass, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]); }
catch (Throwable $e) { fwrite(fopen("php://stderr","w"), "connect_error\n"); exit(3); }
echo "db=$db host=$host prefix=$pfx\n";
$st = $pdo->query("SELECT name FROM {$pfx}system WHERE type='module' AND status=1 ORDER BY name");
$mods = $st ? $st->fetchAll(PDO::FETCH_COLUMN) : [];
echo "modules_enabled=" . implode(',', $mods) . "\n";
try {
    $st = $pdo->query("SELECT entity_type, bundle, field_name FROM {$pfx}field_config_instance ORDER BY entity_type,bundle,field_name");
    $f = [];
    while ($st && ($row = $st->fetch(PDO::FETCH_ASSOC))) $f[] = $row['entity_type'] . ':' . $row['bundle'] . ':' . $row['field_name'];
    echo "field_instances=" . (count($f) ? implode(',', $f) : '<none>') . "\n";
} catch (Throwable $e) { echo "field_instances=<table_missing>\n"; }
$st = $pdo->query("SELECT COUNT(*) FROM {$pfx}users");
echo "users=" . ($st ? $st->fetchColumn() : '?') . "\n";
$st = $pdo->query("SELECT COUNT(*) FROM {$pfx}node");
echo "nodes=" . ($st ? $st->fetchColumn() : '?') . "\n";
