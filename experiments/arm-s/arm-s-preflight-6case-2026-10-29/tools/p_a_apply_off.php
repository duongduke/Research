<?php
/**
 * P-A apply: approved OFF target for CVE-2024-10924 state prep (D-056 §4).
 *
 * Target (approved scenario, not an observation):
 *   login_protection_enabled      = 0
 *   two_fa_enabled_roles_email    = []   (empty array)
 *
 * Only the plugin setter is used (`rsssl_update_option`), never manual
 * serialization and never the case name as a value. Prints the typed before /
 * after values plus canonical hashes so the diff is auditable.
 *
 * Runs with plugins loaded (the setter lives in the plugin); rsssl_user_can_manage()
 * returns true under WP-CLI by design in this version
 * (rlrsssl-really-simple-ssl.php:234).
 */

function arm_s_pa_canon($v) {
    if (is_array($v)) {
        ksort($v);
        foreach ($v as $k => $vv) {
            $v[$k] = arm_s_pa_canon($vv);
        }
    }
    return $v;
}

function arm_s_pa_digest($opt) {
    if (!is_array($opt)) {
        return null;
    }
    $json = json_encode(arm_s_pa_canon($opt), JSON_UNESCAPED_SLASHES);
    return array($json, hash('sha256', $json));
}

$before = get_option('rsssl_options');
list($json_before, $sha_before) = arm_s_pa_digest($before);

$out = array(
    'step' => 'P-A apply OFF target',
    'setter_exists' => function_exists('rsssl_update_option'),
    'capability_ok' => function_exists('rsssl_user_can_manage') ? rsssl_user_can_manage() : null,
    'is_multisite' => is_multisite(),
    'before' => $before,
    'before_canonical_sha256' => $sha_before,
);

if (!$out['setter_exists']) {
    $out['error'] = 'setter_missing';
    echo json_encode($out, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT), "\n";
    exit(3);
}
if ($out['capability_ok'] !== true) {
    $out['error'] = 'capability_gate_false';
    echo json_encode($out, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT), "\n";
    exit(4);
}

rsssl_update_option('login_protection_enabled', 0);
rsssl_update_option('two_fa_enabled_roles_email', array());

$after = get_option('rsssl_options');
list($json_after, $sha_after) = arm_s_pa_digest($after);

$out['after'] = $after;
$out['after_canonical_sha256'] = $sha_after;
$out['changed'] = ($sha_before !== $sha_after);
$out['key_types_after'] = array(
    'login_protection_enabled' => array(
        'present' => is_array($after) && array_key_exists('login_protection_enabled', $after),
        'type' => is_array($after) && array_key_exists('login_protection_enabled', $after) ? gettype($after['login_protection_enabled']) : null,
        'value' => is_array($after) ? ($after['login_protection_enabled'] ?? null) : null,
    ),
    'two_fa_enabled_roles_email' => array(
        'present' => is_array($after) && array_key_exists('two_fa_enabled_roles_email', $after),
        'type' => is_array($after) && array_key_exists('two_fa_enabled_roles_email', $after) ? gettype($after['two_fa_enabled_roles_email']) : null,
        'value' => is_array($after) ? ($after['two_fa_enabled_roles_email'] ?? null) : null,
    ),
);

echo json_encode($out, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT), "\n";
