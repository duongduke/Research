<?php
// READ-ONLY Drupal 8/9 state dump (config table + node/field checks) via PDO.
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
    if (preg_match('/"' . $k . '"\\s*=>\\s*"((?:[^"\\\\]|\\\\.)*)"/', $s, $m)) return stripcslashes($m[1]);
    return null;
}
$host = grab($s, 'host'); $user = grab($s, 'username');
$pass = grab($s, 'password'); $db = grab($s, 'database');
$port = grab($s, 'port'); $pfx = grab($s, 'prefix') ?: '';
$dsn = "mysql:host=$host" . ($port ? ";port=$port" : '') . ";dbname=$db;charset=utf8mb4";
try { $pdo = new PDO($dsn, $user, $pass, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]); }
catch (Throwable $e) { fwrite(fopen("php://stderr","w"), "connect_error\n"); exit(3); }
echo "db=$db host=$host prefix=$pfx\n";
try {
    $st = $pdo->prepare("SELECT data FROM {$pfx}config WHERE name = 'core.extension'");
    $st->execute(); $row = $st->fetch(PDO::FETCH_ASSOC);
    if ($row) {
        $v = @unserialize($row['data']);
        if (is_array($v) && isset($v['module'])) {
            $mods = array_keys($v['module']); sort($mods);
            echo "modules_enabled=" . implode(',', $mods) . "\n";
        } else { echo "modules_enabled=<unparsed>\n"; }
    } else { echo "modules_enabled=<no_core_extension>\n"; }
} catch (Throwable $e) { echo "modules_enabled=<table_missing>\n"; }
foreach (['field.field.node.article.field_link', 'field.storage.node.field_link',
          'field.field.node.article.field_image', 'rest.settings'] as $name) {
    $st = $pdo->prepare("SELECT 1 FROM {$pfx}config WHERE name = ?");
    $st->execute([$name]);
    echo "config[$name]=" . ($st->fetch() ? 'present' : 'absent') . "\n";
}
$st = $pdo->query("SELECT name FROM {$pfx}config WHERE name LIKE 'field.field.node.%'");
$names = $st ? $st->fetchAll(PDO::FETCH_COLUMN) : [];
sort($names);
echo "node_field_instances=" . (count($names) ? implode(',', $names) : '<none>') . "\n";
$st = $pdo->query("SELECT COUNT(*) FROM {$pfx}node WHERE nid = 1");
echo "node1=" . ($st && $st->fetchColumn() > 0 ? 'exists' : 'absent') . "\n";
$st = $pdo->query("SELECT COUNT(*) FROM {$pfx}users");
echo "users=" . ($st ? $st->fetchColumn() : '?') . "\n";
