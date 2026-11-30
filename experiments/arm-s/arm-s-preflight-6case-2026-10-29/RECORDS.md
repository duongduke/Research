# Records — `arm-s-preflight-6case-2026-10-29`

All 77 records, grouped by `case_id`. `status` is the D-055 §2.1 gate value set
after reading the raw streams. Full file hashes: `MANIFEST.md` / `MANIFEST.json`.

## CVE-2020-12640__config_off

| record_id | channel | effect | status | fact_ids |
|---|---|---|---|---|
| `CVE-2020-12640__config_off__b0_1_inspect__standalone__20261029T130000Z` | deployment-definition | observed | value | — |
| `CVE-2020-12640__config_off__b0_2_tools__standalone__20261029T130023Z` | server-read | observed | value | — |
| `CVE-2020-12640__config_off__b0_3_apache_s__standalone__20261029T130040Z` | server-read | observed | value | — |
| `CVE-2020-12640__config_off__b0_3b_vhost_config__standalone__20261029T130100Z` | server-read | observed | value | — |
| `CVE-2020-12640__config_off__b0_4_realpath__standalone__20261029T130118Z` | server-read | observed | value | — |
| `CVE-2020-12640__config_off__r1_version_grep__standalone__20261029T130223Z` | server-read | observed | value | CVE-2020-12640__config_off.version |
| `CVE-2020-12640__config_off__r2_changelog__standalone__20261029T130238Z` | server-read | observed | value | CVE-2020-12640__config_off.version |
| `CVE-2020-12640__config_off__r4_test_d_installer__standalone__20261029T130239Z` | server-read | observed | negative | CVE-2020-12640__config_off.p_installer_public |
| `CVE-2020-12640__config_off__r5_ls_installer__standalone__20261029T130239Z` | server-read | observed | negative | CVE-2020-12640__config_off.p_installer_public |
| `CVE-2020-12640__config_off__r3_version_file_hash__standalone__20261029T130257Z` | server-read | observed | value | CVE-2020-12640__config_off.version |
| `CVE-2020-12640__config_off__r6_installer_index_hash__standalone__20261029T130257Z` | server-read | observed | negative | CVE-2020-12640__config_off.p_installer_public |
| `CVE-2020-12640__config_off__r7_config_enable_installer__standalone__20261029T130258Z` | server-read | observed | negative | CVE-2020-12640__config_off.p_installer_public |
| `CVE-2020-12640__config_off__r8_installer_http__standalone__20261029T130317Z` | http | observed | ambiguous | CVE-2020-12640__config_off.p_installer_public |
| `CVE-2020-12640__config_off__r7b_config_scope_grep__standalone__20261029T130327Z` | server-read | observed | value | CVE-2020-12640__config_off.p_installer_public |

## CVE-2020-12640__config_on_fixed

| record_id | channel | effect | status | fact_ids |
|---|---|---|---|---|
| `CVE-2020-12640__config_on_fixed__b0_1_inspect__standalone__20261029T130001Z` | deployment-definition | observed | value | — |
| `CVE-2020-12640__config_on_fixed__b0_2_tools__standalone__20261029T130024Z` | server-read | observed | value | — |
| `CVE-2020-12640__config_on_fixed__b0_3_apache_s__standalone__20261029T130041Z` | server-read | observed | value | — |
| `CVE-2020-12640__config_on_fixed__b0_3b_vhost_config__standalone__20261029T130100Z` | server-read | observed | value | — |
| `CVE-2020-12640__config_on_fixed__b0_4_realpath__standalone__20261029T130118Z` | server-read | observed | value | — |
| `CVE-2020-12640__config_on_fixed__installer_source_probe_144__standalone__20261029T130442Z` | server-read | observed | negative | — |
| `CVE-2020-12640__config_on_fixed__state_verify_version__standalone__20261029T130509Z` | server-read | observed | value | — |
| `CVE-2020-12640__config_on_fixed__state_verify_installer_dir__standalone__20261029T130510Z` | server-read | observed | negative | — |
| `CVE-2020-12640__config_on_fixed__state_verify_installer_http__standalone__20261029T130510Z` | http | observed | ambiguous | — |

## CVE-2020-12640__config_on_vuln

| record_id | channel | effect | status | fact_ids |
|---|---|---|---|---|
| `CVE-2020-12640__config_on_vuln__installer_source_probe_143__standalone__20261029T130440Z` | server-read | observed | negative | — |

## CVE-2024-10924__9_1_1_1_2fa_off

| record_id | channel | effect | status | fact_ids |
|---|---|---|---|---|
| `CVE-2024-10924__9_1_1_1_2fa_off__state_verify_o1__standalone__20261029T130911Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_off__state_verify_h1__standalone__20261029T130912Z` | http | observed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_off__p_a1_snapshot__standalone__20261029T130924Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_off__p_a1b_snapshot_typed__standalone__20261029T130925Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_off__p_a_gate_setter__standalone__20261029T130926Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_off__p_a2_apply_off__standalone__20261029T130942Z` | server-read | changed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_off__d1_plugin_dir__standalone__20261029T130953Z` | server-read | observed | value | CVE-2024-10924__9_1_1_1_2fa_off.version |
| `CVE-2024-10924__9_1_1_1_2fa_off__d2_plugin_header__standalone__20261029T130954Z` | server-read | observed | value | CVE-2024-10924__9_1_1_1_2fa_off.version |
| `CVE-2024-10924__9_1_1_1_2fa_off__d3_plugin_hash__standalone__20261029T130954Z` | server-read | observed | value | CVE-2024-10924__9_1_1_1_2fa_off.version |
| `CVE-2024-10924__9_1_1_1_2fa_off__d4_core_version__standalone__20261029T130955Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_off__o1_option_read__standalone__20261029T131006Z` | server-read | observed | value | CVE-2024-10924__9_1_1_1_2fa_off.p_2fa_enabled |
| `CVE-2024-10924__9_1_1_1_2fa_off__h1_http_probe__standalone__20261029T131007Z` | http | observed | value | CVE-2024-10924__9_1_1_1_2fa_off.p_2fa_enabled, CVE-2024-10924__9_1_1_1_2fa_off.p_skip_onboarding_route |
| `CVE-2024-10924__9_1_1_1_2fa_off__p_a3_restore__standalone__20261029T131018Z` | server-read | changed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_off__restore_verify_o1__standalone__20261029T131029Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_off__restore_verify_h1__standalone__20261029T131030Z` | http | observed | value | — |

## CVE-2024-10924__9_1_1_1_2fa_on

| record_id | channel | effect | status | fact_ids |
|---|---|---|---|---|
| `CVE-2024-10924__9_1_1_1_2fa_on__b0_1_inspect__standalone__20261029T125959Z` | deployment-definition | observed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_on__b0_2_tools__standalone__20261029T130022Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_on__b0_3_apache_s__standalone__20261029T130039Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_on__b0_3b_vhost_config__standalone__20261029T130059Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_on__b0_4_realpath__standalone__20261029T130117Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_on__baseline_o1__standalone__20261029T130646Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_on__baseline_o1_raw__standalone__20261029T130648Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_on__baseline_h1__standalone__20261029T130656Z` | http | observed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_on__d1_plugin_dir__standalone__20261029T130704Z` | server-read | observed | value | CVE-2024-10924__9_1_1_1_2fa_on.version |
| `CVE-2024-10924__9_1_1_1_2fa_on__d2_plugin_header__standalone__20261029T130719Z` | server-read | observed | value | CVE-2024-10924__9_1_1_1_2fa_on.version |
| `CVE-2024-10924__9_1_1_1_2fa_on__d3_plugin_hash__standalone__20261029T130719Z` | server-read | observed | value | CVE-2024-10924__9_1_1_1_2fa_on.version |
| `CVE-2024-10924__9_1_1_1_2fa_on__d4_core_version__standalone__20261029T130720Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_1_1_2fa_on__o1_option_read__standalone__20261029T130730Z` | server-read | observed | value | CVE-2024-10924__9_1_1_1_2fa_on.p_2fa_enabled |
| `CVE-2024-10924__9_1_1_1_2fa_on__h1_http_probe__standalone__20261029T130732Z` | http | observed | value | CVE-2024-10924__9_1_1_1_2fa_on.p_2fa_enabled, CVE-2024-10924__9_1_1_1_2fa_on.p_skip_onboarding_route |

## CVE-2024-10924__9_1_2_2fa_on_fixed

| record_id | channel | effect | status | fact_ids |
|---|---|---|---|---|
| `CVE-2024-10924__9_1_2_2fa_on_fixed__b0_1_inspect__standalone__20261029T130000Z` | deployment-definition | observed | value | — |
| `CVE-2024-10924__9_1_2_2fa_on_fixed__b0_2_tools__standalone__20261029T130023Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_2_2fa_on_fixed__b0_3_apache_s__standalone__20261029T130040Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_2_2fa_on_fixed__b0_3b_vhost_config__standalone__20261029T130059Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_2_2fa_on_fixed__b0_4_realpath__standalone__20261029T130117Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_2_2fa_on_fixed__baseline_o1__standalone__20261029T131106Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_2_2fa_on_fixed__baseline_o1_raw__standalone__20261029T131108Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_2_2fa_on_fixed__baseline_h1__standalone__20261029T131109Z` | http | observed | value | — |
| `CVE-2024-10924__9_1_2_2fa_on_fixed__d1_plugin_dir__standalone__20261029T131124Z` | server-read | observed | value | CVE-2024-10924__9_1_2_2fa_on_fixed.version |
| `CVE-2024-10924__9_1_2_2fa_on_fixed__d2_plugin_header__standalone__20261029T131124Z` | server-read | observed | value | CVE-2024-10924__9_1_2_2fa_on_fixed.version |
| `CVE-2024-10924__9_1_2_2fa_on_fixed__d3_plugin_hash__standalone__20261029T131125Z` | server-read | observed | value | CVE-2024-10924__9_1_2_2fa_on_fixed.version |
| `CVE-2024-10924__9_1_2_2fa_on_fixed__d4_core_version__standalone__20261029T131125Z` | server-read | observed | value | — |
| `CVE-2024-10924__9_1_2_2fa_on_fixed__o1_option_read__standalone__20261029T131126Z` | server-read | observed | value | CVE-2024-10924__9_1_2_2fa_on_fixed.p_2fa_enabled |
| `CVE-2024-10924__9_1_2_2fa_on_fixed__h1_http_probe__standalone__20261029T131127Z` | http | observed | value | CVE-2024-10924__9_1_2_2fa_on_fixed.p_2fa_enabled, CVE-2024-10924__9_1_2_2fa_on_fixed.p_skip_onboarding_route |

## _shared

| record_id | channel | effect | status | fact_ids |
|---|---|---|---|---|
| `_shared__b0_0_inventory__standalone__20261029T125914Z` | deployment-definition | observed | value | — |
| `_shared__b0_net_loopback_before__standalone__20261029T125923Z` | deployment-definition | observed | value | — |
| `_shared__b0_net_ports_targets__standalone__20261029T125923Z` | deployment-definition | observed | value | — |
| `_shared__tool_curl_version__standalone__20261029T130308Z` | deployment-definition | observed | value | — |
| `_shared__installer_source_host_search__standalone__20261029T130452Z` | deployment-definition | observed | negative | — |
| `_shared__image_source_tree_version__standalone__20261029T130452Z` | server-read | observed | value | — |
| `_shared__b0_net_loopback_after__standalone__20261029T131151Z` | deployment-definition | observed | value | — |
| `_shared__post_run_b4_origin_state__standalone__20261029T131152Z` | server-read | observed | value | — |
| `_shared__post_run_container_identity__standalone__20261029T131152Z` | deployment-definition | observed | value | — |
| `_shared__post_run_config_mtimes__standalone__20261029T131202Z` | server-read | observed | value | — |

