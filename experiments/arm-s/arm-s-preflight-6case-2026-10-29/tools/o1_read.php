<?php
/**
 * O1 read (D-056: O1 is CORE for the three CVE-2024-10924 states).
 *
 * Prints the stored `rsssl_options` value with explicit presence/type/value for
 * the two keys of interest, the site scope, and a canonical typed JSON + sha256
 * of the whole option so before/after/restore can be compared byte-for-byte.
 *
 * Run with --skip-plugins --skip-themes: this reads the STORED option, not a
 * plugin-filtered effective value. That limitation is recorded in meta.json.
 */

function arm_s_ksort_recursive($v) {
    if (is_array($v)) {
        ksort($v);
        foreach ($v as $k => $vv) {
            $v[$k] = arm_s_ksort_recursive($vv);
        }
    }
    return $v;
}

global $wpdb;
$opt = get_option('rsssl_options');

$out = array(
    'is_multisite'      => is_multisite(),
    'options_table'     => $wpdb->options,
    'option_present'    => ($opt !== false),
    'option_php_type'   => gettype($opt),
    'read_mode'         => 'stored option via get_option(); plugins/themes skipped',
);

foreach (array('login_protection_enabled', 'two_fa_enabled_roles_email') as $key) {
    if (is_array($opt) && array_key_exists($key, $opt)) {
        $out['key_' . $key] = array(
            'present' => true,
            'type'    => gettype($opt[$key]),
            'value'   => $opt[$key],
        );
    } else {
        $out['key_' . $key] = array('present' => false, 'type' => null, 'value' => null);
    }
}

if (is_array($opt)) {
    $canonical = arm_s_ksort_recursive($opt);
    $json = json_encode($canonical, JSON_UNESCAPED_SLASHES);
    $out['canonical_json'] = $json;
    $out['canonical_json_sha256'] = hash('sha256', $json);
}

echo json_encode($out, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT), "\n";
