<?php
/**
 * P-A restore: write the exact pre-change baseline back through the option API.
 *
 * The baseline is a typed JSON array captured before any state change
 * (records/...__baseline_o1_raw__). It is passed as a FILE PATH via
 * ARM_S_BASELINE_FILE so the snapshot never appears in a shell command string
 * or in argv, and it is never hand-serialized: update_option() receives the
 * decoded typed array and does the storage encoding.
 *
 * Prints before/after typed values + canonical hashes; a mismatch in the final
 * hash against the baseline hash is a restore failure and the caller must stop.
 */

function arm_s_restore_canon($v) {
    if (is_array($v)) {
        ksort($v);
        foreach ($v as $k => $vv) {
            $v[$k] = arm_s_restore_canon($vv);
        }
    }
    return $v;
}

function arm_s_restore_digest($opt) {
    if (!is_array($opt)) {
        return array(null, null);
    }
    $json = json_encode(arm_s_restore_canon($opt), JSON_UNESCAPED_SLASHES);
    return array($json, hash('sha256', $json));
}

$path = getenv('ARM_S_BASELINE_FILE');
if (!$path || !is_readable($path)) {
    echo json_encode(array('error' => 'baseline_file_unreadable', 'path' => $path)), "\n";
    exit(5);
}
$raw = file_get_contents($path);
$baseline = json_decode($raw, true);
if (!is_array($baseline)) {
    echo json_encode(array('error' => 'baseline_json_invalid')), "\n";
    exit(6);
}

$before = get_option('rsssl_options');
list($json_before, $sha_before) = arm_s_restore_digest($before);
list($json_baseline, $sha_baseline) = arm_s_restore_digest($baseline);

$result = update_option('rsssl_options', $baseline);
$after = get_option('rsssl_options');
list($json_after, $sha_after) = arm_s_restore_digest($after);

$out = array(
    'step' => 'P-A restore to pre-change baseline (option API)',
    'update_option_returned' => $result,
    'before' => $before,
    'before_canonical_sha256' => $sha_before,
    'baseline_canonical_sha256' => $sha_baseline,
    'after' => $after,
    'after_canonical_sha256' => $sha_after,
    'restore_exact' => ($sha_after === $sha_baseline),
    'after_equals_baseline_json' => ($json_after === $json_baseline),
);
echo json_encode($out, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT), "\n";
exit($out['restore_exact'] ? 0 : 7);
