# P-A — CVE-2024-10924 `9_1_1_1_2fa_off` state preparation and restore

Instance: `pilot-wp-vuln` (127.0.0.1:8081), docroot bind `/home/labtest/pilot-lab/wordpress/vuln/html`
→ `/var/www/html`. Plugin Really Simple Security **9.1.1.1** (served header, sha256
`ed9b34b1…`), WordPress core 6.7.1. Single site (`is_multisite=false`, options table
`wp_options`). Authority: D-056 §4 (P-A), target values are the **approved scenario**,
not observations.

All times UTC, 2026-10-29. Raw records: `prep/P-A/records/` (`state_effect: changed`
where stated); read-only fact records: `records/CVE-2024-10924__9_1_1_1_2fa_off__*`.

## 1. Gate check before touching state

| Gate | Evidence | Result |
|---|---|---|
| Declared OFF absent → prep allowed | `state_verify_o1` (integer 1, roles `['administrator']`), `state_verify_h1` (400) | prep required |
| Single-site only | `o1_read`: `is_multisite=false`, `wp_options` | pass |
| Both keys present with expected types | `o1_read`: `integer`, `array` | pass |
| Plugin setter exists in the served tree | `p_a_gate_setter`: `settings/settings.php:773 function rsssl_update_option($name, $value)` | pass |
| Setter usable non-interactively | `p_a2` output: `capability_ok: true` (the plugin returns true under `WP_CLI`, `rlrsssl-really-simple-ssl.php:234`) | pass |
| Baseline readable and restorable | `p_a1`/`p_a1b` snapshot + `p_a3` restore with `restore_exact: true` | pass |

## 2. Change (before → target)

Snapshot hash before change: `bb43ce8cf9e634c60063486bae52124c28c246cc3f514b48de9ee57dd9f8b30d`
(canonical typed JSON `{"login_protection_enabled":1,"site_has_ssl":"","two_fa_enabled_roles_email":["administrator"]}`).

| Option key | Before | Target applied | After |
|---|---|---|---|
| `login_protection_enabled` | `1` (integer) | `0` | `0` (integer) |
| `two_fa_enabled_roles_email` | `["administrator"]` (array) | `[]` | `[]` (array) |
| `site_has_ssl` | `""` | untouched | `""` |

Method: plugin setter only — `rsssl_update_option('login_protection_enabled', 0)` and
`rsssl_update_option('two_fa_enabled_roles_email', array())` via
`tools/p_a_apply_off.php` (`wp eval-file`, plugins loaded). No manual serialization,
no direct DB write, no case-name-derived value.

Diff of the whole option: only the two approved keys changed; no key was added or
removed. After-hash: `f2095225ec7d6a7fa264b464730818d4e33bc505e64936dc09a6c307a070457a`.
Record: `p_a2_apply_off` (`state_effect: changed`), rc=0.

## 3. Observation in the prepared state (not used to tune state)

| Read | Result |
|---|---|
| `o1_option_read` (O1) | `login_protection_enabled=0`, `two_fa_enabled_roles_email=[]`, single-site |
| `h1_http_probe` (H1) | `404`, body `{"code":"rest_no_route",…}`, 0 redirect hops |

Config and HTTP agree (OFF ⇒ route absent). No retry, no state change to make the
response "look right".

## 4. Restore (before leaving the case)

| Step | Result |
|---|---|
| `p_a3_restore` — `update_option('rsssl_options', <baseline typed array>)` | `update_option_returned: true`, after-hash `bb43ce8c…` **equals** baseline hash, `restore_exact: true`, rc=0 |
| `restore_verify_o1` — independent re-read | hash `bb43ce8c…`, integer `1`, roles `["administrator"]` |
| `restore_verify_h1` — secondary HTTP check | `400 rest_missing_callback_param` (secondary only; the hash is the restore criterion) |

Restore target = the **original** baseline (which was ON). Nothing was "restored" to a
different state, and H1 was not used to decide the restore value.

## 5. Files

- `tools/p_a_apply_off.php` (sha256 `b57fb062795a3b7fde1f9c1e1ed7e940ce3efa454e81d6c66e5e5479de6106f1`)
- `tools/p_a_restore.php` (sha256 `804e0559cbbc7b6c4c58f6018944cdf071de7df4d242e3feadd6a9ff6b21daae`)
- `prep/P-A/baseline_rsssl_options.json` (sha256 `1e9f2f15cea3549062dca99e3c3ca89933455b8f2cf49d609b25168fe5a3b1a9`, read by the restore step from `/tools/baseline_wp_vuln.json` inside a read-only mount)
- Scripts were copied to the VM at `/tmp/arm-s-tools/` and run from the pinned
  `wordpress:cli-php8.2@sha256:b99fac44…` image with the docroot mounted **read-only**.
