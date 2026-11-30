<?php
// WP option tool for state PREP with exact snapshot/restore (no wp-cli needed).
// All operations are explicit and print before/after sha256; MODE=read does not write.
//
// Env:
//   MODE=read            read option (value blob, sha, unserialized JSON)
//   MODE=replace_json    replace the whole option value with JSON from SET_JSON
//   MODE=set_key         set one key (SET_KEY) inside an array option to SET_JSON value
//   MODE=restore         write back the exact blob from B64
//   MODE=delete          delete the option row
//   OPT=<option_name>  B64=<base64 of exact blob>  SET_JSON=<json>  SET_KEY=<key>
$opt = getenv('OPT');
$mode = getenv('MODE');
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
function read_opt($m, $pfx, $opt) {
    $st = $m->prepare("SELECT option_value FROM {$pfx}options WHERE option_name = ?");
    $st->bind_param('s', $opt); $st->execute(); $r = $st->get_result();
    $row = $r ? $r->fetch_assoc() : null;
    return $row ? $row['option_value'] : null;
}
function show($m, $pfx, $opt, $tag) {
    $v = read_opt($m, $pfx, $opt);
    if ($v === null) { echo "$tag=ABSENT\n"; return null; }
    echo "$tag.bytes=" . strlen($v) . "\n";
    echo "$tag.sha256=" . hash('sha256', $v) . "\n";
    echo "$tag.b64=" . base64_encode($v) . "\n";
    $u = @unserialize($v);
    if ($u !== false || $v === 'b:0;') echo "$tag.value=" . json_encode($u, JSON_UNESCAPED_SLASHES) . "\n";
    else echo "$tag.value=RAW:" . substr($v, 0, 200) . "\n";
    return $v;
}
switch ($mode) {
    case 'read':
        show($m, $pfx, $opt, 'before');
        break;
    case 'replace_json':
        show($m, $pfx, $opt, 'before');
        $new = serialize(json_decode(getenv('SET_JSON'), true));
        $st = $m->prepare("UPDATE {$pfx}options SET option_value = ? WHERE option_name = ?");
        $st->bind_param('ss', $new, $opt); $st->execute();
        echo "update_executed=true affected_rows=" . $st->affected_rows . "\n";
        show($m, $pfx, $opt, 'after');
        break;
    case 'set_key':
        show($m, $pfx, $opt, 'before');
        $cur = read_opt($m, $pfx, $opt);
        $arr = ($cur === null) ? [] : @unserialize($cur);
        if (!is_array($arr)) { fwrite(fopen('php://stderr','w'), "not_an_array\n"); exit(4); }
        $arr[getenv('SET_KEY')] = json_decode(getenv('SET_JSON'), true);
        $new = serialize($arr);
        $st = $m->prepare("UPDATE {$pfx}options SET option_value = ? WHERE option_name = ?");
        $st->bind_param('ss', $new, $opt); $st->execute();
        echo "update_executed=true affected_rows=" . $st->affected_rows . "\n";
        show($m, $pfx, $opt, 'after');
        break;
    case 'restore':
        $blob = base64_decode(getenv('B64'));
        $cur = read_opt($m, $pfx, $opt);
        if ($cur === null) {
            $st = $m->prepare("INSERT INTO {$pfx}options (option_name, option_value, autoload) VALUES (?, ?, 'yes')");
            $st->bind_param('ss', $opt, $blob); $st->execute();
            echo "insert_executed=true affected_rows=" . $st->affected_rows . "\n";
        } else {
            $st = $m->prepare("UPDATE {$pfx}options SET option_value = ? WHERE option_name = ?");
            $st->bind_param('ss', $blob, $opt); $st->execute();
            echo "update_executed=true affected_rows=" . $st->affected_rows . "\n";
        }
        show($m, $pfx, $opt, 'after');
        break;
    case 'delete':
        show($m, $pfx, $opt, 'before');
        $st = $m->prepare("DELETE FROM {$pfx}options WHERE option_name = ?");
        $st->bind_param('s', $opt); $st->execute();
        echo "delete_executed=true affected_rows=" . $st->affected_rows . "\n";
        show($m, $pfx, $opt, 'after');
        break;
    default:
        fwrite(fopen('php://stderr','w'), "unknown_mode\n"); exit(2);
}
