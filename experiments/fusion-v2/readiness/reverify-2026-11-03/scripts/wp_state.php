<?php
// READ-ONLY WordPress state dump (no writes, no cache flush, no option update).
// Usage: php wp_state.php [option_name ...]
// Reads DB creds from wp-config.php, then dumps requested wp_options rows
// (default: active_plugins, whl_page, rsssl_options) + installed plugin
// directory/version headers. Prints "unserialized" JSON for array values.
$cfgPath = '/var/www/html/wp-config.php';
$cfg = @file_get_contents($cfgPath);
if ($cfg === false) { fwrite(STDERR, "no_wp_config\n"); exit(2); }
function cfg($cfg, $name) {
    if (preg_match("/define\\(\\s*['\"]" . preg_quote($name, '/') . "['\"]\\s*,\\s*'((?:[^'\\\\]|\\\\.)*)'\\s*\\)/", $cfg, $m)) {
        return stripcslashes($m[1]);
    }
    return null;
}
$host = cfg($cfg, 'DB_HOST') ?: getenv('WORDPRESS_DB_HOST');
$user = cfg($cfg, 'DB_USER') ?: getenv('WORDPRESS_DB_USER');
$pass = cfg($cfg, 'DB_PASSWORD') ?: getenv('WORDPRESS_DB_PASSWORD');
$db   = cfg($cfg, 'DB_NAME') ?: getenv('WORDPRESS_DB_NAME');
$prefix = cfg($cfg, 'table_prefix') ?: 'wp_';
$m = @new mysqli($host, $user, $pass, $db);
if ($m->connect_errno) { fwrite(STDERR, "connect_error\n"); exit(3); }
echo "db=$db host=$host prefix=$prefix\n";
$opts = array_slice($argv, 1);
if (!$opts) { $opts = ['active_plugins', 'whl_page', 'rsssl_options']; }
foreach ($opts as $name) {
    $stmt = $m->prepare("SELECT option_value FROM {$prefix}options WHERE option_name = ?");
    $stmt->bind_param('s', $name);
    $stmt->execute();
    $res = $stmt->get_result();
    $row = $res ? $res->fetch_assoc() : null;
    if (!$row) { echo "option[$name]=<absent>\n"; continue; }
    $v = $row['option_value'];
    echo "option[$name].bytes=" . strlen($v) . "\n";
    echo "option[$name].sha256=" . hash('sha256', $v) . "\n";
    $u = @unserialize($v);
    if ($u !== false || $v === 'b:0;') {
        echo "option[$name].value=" . json_encode($u, JSON_UNESCAPED_SLASHES) . "\n";
    } else {
        echo "option[$name].value=RAW:" . substr($v, 0, 200) . "\n";
    }
}
// installed plugins: directory + Version header + readme Stable tag
$root = '/var/www/html/wp-content/plugins';
if (is_dir($root)) {
    foreach (scandir($root) as $d) {
        if ($d === '.' || $d === '..') continue;
        $dir = "$root/$d";
        if (!is_dir($dir)) continue;
        $ver = '<none>'; $stable = '<none>';
        foreach (glob("$dir/*.php") ?: [] as $f) {
            $head = @file_get_contents($f, false, null, 0, 8192);
            if ($head !== false && preg_match('/^[ \\t\\/*#@]*Version:\\s*(.+)$/mi', $head, $mm)) { $ver = trim($mm[1]); break; }
        }
        if (is_file("$dir/readme.txt")) {
            $rd = @file_get_contents("$dir/readme.txt", false, null, 0, 16384);
            if ($rd !== false && preg_match('/^Stable tag:\\s*(.+)$/mi', $rd, $mm)) { $stable = trim($mm[1]); }
        }
        echo "plugin[$d] version_header=$ver stable_tag=$stable\n";
    }
}
