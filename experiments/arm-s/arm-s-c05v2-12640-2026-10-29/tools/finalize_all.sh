#!/bin/bash
# Set D-055 §2.1 status on every record of this run, after reading the raw streams.
# One line per record: <record_id_glob_suffix> <status> <reason>
set -uo pipefail
cd "$(dirname "$0")/.."
F=tools/finalize.py

fin() { # dom status reason [extra...]
  local dom="$1" status="$2" reason="$3"; shift 3
  local rid
  rid=$(ls -d records/${dom} | head -1 | xargs -n1 basename)
  python3 "$F" --record-id "$rid" --status "$status" --reason "$reason" "$@" >/dev/null || echo "FAILED: $dom"
}

S=_shared__

fin "${S}b0_1_containers_pre__*" value "rc=0; docker ps -a inventory captured (61 containers on the host at baseline, far more than the 6 assumed by the draft recipe)"
fin "${S}b0_2_containers_inspect_pre__*" value "rc=0; per-container Name/Id/Image/StartedAt captured for every container; used as the restore baseline"
fin "${S}b0_3_net_volume_pre__*" value "rc=0; 13 networks / 32 volumes at baseline; no named volume is created by this run"
fin "${S}b0_4_listen_pre__*" value "rc=0; full listener list captured and 8851/8852 confirmed free before publishing"
fin "${S}b0_5_image_config__*" value "rc=0; Entrypoint=/docker-entrypoint.sh, Cmd=apache2-foreground, and 4 image-declared volume paths (/tmp/roundcube-temp, /var/roundcube/config, /var/roundcube/db, /var/www/html) recorded for both pinned images"
fin "${S}b0_6_tools_host__*" value "rc=0; all required host tools present (gpg 2.4.4, tar 1.35, curl 8.5.0, timeout, nc, getent, sha256sum, python3)"
fin "${S}b0_7_tools_images__*" value "rc=0; tool inventory inside both images; nc is MISSING in both (noted as tool_missing for the nc-based isolation probe); dist images ship without installer/ (rc=2 ls)"
fin "${S}redirect_gate_offline_test__*" value "rc=0; 23 offline assertions pass on the VM copy of the gate (same file hashes as the workspace copy) before any lab HTTP"
fin "${S}g1_1_fetch__*" value "rc=0; S1/S2/S4/S5 downloaded fresh in the run; sizes 7028284/862/7029864/862 bytes as expected"
fin "${S}g1_2_sha256_size__*" value "rc=0; SHA256 equals the reviewed S1/S4 values and the signature sizes match; hash is of this download, not an upstream-published digest"
fin "${S}g1_3_gpg_key__*" unavailable "network/DNS failure: curl rc=6 'Could not resolve host: keyserver.ubuntu.com'; no key was imported. This is a collection error, recorded as-is, not a negative about the signature"
fin "${S}g1_3b_gpg_key__*" value "rc=0; key fetched over IPv4 (8431 bytes, sha256 3c29e4b9...) and the imported key fingerprint equals the pinned F3E4C04BB3DB5D4215C45F7F5AB2BAA141C4F7D5 with the expected signing subkey"
fin "${S}g1_4_gpg_verify__*" value "rc=0 for both archives; 'Good signature' by subkey 8970E37A698AF775D87D590DC2946A9609CD56B4; uid trust is explicitly reported as not established out-of-band"
fin "${S}g1_5_archive_prefix__*" value "rc=0; each archive has exactly one top-level directory, zero absolute/traversal entries, zero entries outside it, and installer/ present"
fin "${S}g1_6_extract_ref__*" value "rc=0; ref143/ref144 extracted with --strip-components=1 into empty destinations; 3013 files each"
fin "${S}g1_7_ref_installer_tree__*" value "rc=0; installer tree-hash 08d79bf3... (1.4.3) and 68096863... (1.4.4) equal the reviewed table; per-file hashes and RCMAIL_VERSION/CHANGELOG agree"
fin "${S}prep_helper143__*" value "rc=0; helper ran with --network none and explicit /bin/sh entrypoint; container id captured via --cidfile; volume count unchanged (32 -> 32)"
fin "${S}prep_helper143_verify__*" value "rc=0; no config.inc.php, no sqlite/db file; diff -r --exclude=installer against ref143 is empty (3001 copied files = 3013 - 12 installer files)"
fin "${S}prep_helper144__*" value "rc=0; helper for 1.4.4 with --network none and explicit entrypoint; volume count unchanged; container id captured"
fin "${S}prep_helper144_verify__*" value "rc=0; no config/datastore; diff against ref144 excluding installer is empty"
fin "_shared__prep_config_stage__*" value "rc=0; two fixture configs staged; hashes 8d7fb5c6.../aa18afd2...; redacted view shows enable_installer=true, fake DSN, empty plugins, no marker/PoC"
fin "${S}prep_maint_install__*" value "rc=0 in the maintenance container; installer copied from the verified ref trees, tree ownership restored to labtest, config installed 33:33/640; installer index.php hashes equal the release values. Recorded deviation: see state_note"
fin "${S}prep_tree_final_verify__*" value "rc=0 for the checks that matter; served trees = release tree + exactly one added file (config/config.inc.php); installer tree-hash in the served tree equals the release tree-hash (diff rc=1 is only the expected 'Only in .../config' line)"
fin "${S}prep_net_create__*" value "rc=0; run bridge created (id 709cd746..., subnet 172.28.0.0/16, label rc12640.run) and initially empty"
fin "${S}retain_source_bundle__*" value "rc=0; archive/signature/key bytes copied outside RUN_ROOT and re-verified in place (Good signature both releases) so the run keeps a second copy"
fin "${S}cleanup_1_inspect__*" value "rc=0; ids equal the recorded cidfiles, run label/state labels match, bind sources are this RUN_ROOT, the three anonymous volumes per app are listed, run network holds only the two app containers"
fin "${S}cleanup_2_rm_apps__*" value "rc=0; both app containers removed with -fv; the six anonymous volume ids no longer exist (inspect rc=1 each); volume count back to 32; 8851/8852 free"
fin "${S}cleanup_3_net_rm__*" value "rc=0; run network removed and no longer inspectable; the 13 original networks remain"
fin "${S}cleanup_4_runroot_rm__*" value "rc=0; resolved path verified before deletion; RUN_ROOT and /tmp/rc12640-v2 gone; retained source bundle still present"
fin "${S}cleanup_5_post_inventory__*" value "rc=0; host inventory captured after cleanup for identity-by-identity comparison with the baseline"
fin "${S}cleanup_6_tools_scratch__*" value "rc=0; VM scratch copy of the collector scripts removed after hashing; only the source bundle is retained on the host"
fin "${S}b0_jar_independence__*" value "rc=0; six jars with six distinct PHPSESSID values; no measurement reused another measurement's session"
fin "${S}b0_net_loopback_app__*" value "rc=0; only 127.0.0.1:8851 and 127.0.0.1:8852 listen; PortBindings HostIp=127.0.0.1 for both containers"

# ---- per case
for pair in "CVE-2020-12640__config_on_vuln c143 8851" "CVE-2020-12640__config_on_fixed c144 8852"; do
  set -- $pair; cs=$1; short=$2; port=$3
  fin "${cs}__b0_app_up__*" value "rc=0; container started and running with explicit apache2-foreground entrypoint; published 127.0.0.1:${port}->80"
  fin "${cs}__b0_app_mounts__*" value "rc=0; mounts enumerated: one bind (RUN_ROOT tree -> /var/www/html) plus the three anonymous volumes created from the image-declared paths; host volume count 32 -> 38"
  fin "${cs}__b0_net_isolation__*" value "rc=0; the clone resolves neither b4-db nor b4-rc-1443 (getent rc=2) and the TCP probe to 172.24.0.3:3306 times out without connecting (bash /dev/tcp rc=124; curl -v 'Connection timed out'); nc is absent in the image (rc=127) so that probe is tool_missing, not evidence"
  fin "${cs}__b0_http_installer_step1__*" value "rc=0; B0 GET /installer/?_step=1 returned HTTP 200 in 1 request (no connection refused), inside the 20-request budget; app root was never requested"
  fin "${cs}__b0_config_hash_pre__*" unavailable "permission denied: the host user cannot read the 640 root:33 fixture config (sha256sum/grep rc!=0); the same measurement was repeated inside the container"
  fin "${cs}__b0_config_hash_pre_exec__*" value "rc=0; config sha256 recorded, enable_installer=true at line 8, php -l clean, docroot tree-hash recorded as the pre-measurement baseline"
  fin "${cs}__r1_version_grep__*" value "rc=0; define('RCMAIL_VERSION') found in the served docroot at program/include/iniset.php:23"
  fin "${cs}__r2_changelog__*" value "rc=0; CHANGELOG in the same served tree names the same release"
  fin "${cs}__r3_version_file_hash__*" value "rc=0; sha256 of the file carrying the version string recorded"
  fin "${cs}__r4_test_d_installer__*" value "rc=0 => installer directory present in the served docroot (rc=1 would have been a valid negative per D-055 §2.1)"
  fin "${cs}__r5_ls_installer__*" value "rc=0; installer listing read (12 files, world-readable, mtimes from the release)"
  fin "${cs}__r6_installer_index_hash__*" value "rc=0; installer/index.php sha256 equals the hash of the same file in the verified release archive"
  fin "${cs}__r7_config_enable_installer__*" value "rc=0; served config sets enable_installer=true (line 8); the two comment lines are the declared delta annotation"
  fin "${cs}__m1_installer_root__*" value "rc=0; 2 requests, 1 redirect: GET /installer/ -> 302 Location ./?_step=1, origin checked before the hop, hop 2 -> 200"
  fin "${cs}__m2_installer_step2__*" value "rc=0; 1 request: GET /installer/?_step=2 -> 200 with the step-2 form (fresh jar, no submit)"
  fin "${cs}__r8_config_hash_post__*" value "rc=0; config sha256 and docroot tree-hash identical to the pre-measurement values; no sqlite/db/log file in the docroot"
  fin "${cs}__b0_request_log__*" value "rc=0; access log shows 4 GET requests per clone and grep for POST/_step=3/_getconfig/_mergeconfig/GET / returns rc=1 (no hits)"
  fin "${cs}__prep_copy_installer__*" unavailable "permission denied: cp into the run-owned docroot failed (rc=1) because the copy-tree helper left the tree owned by the image build uid 501:80; the installer was installed by the recorded maintenance step instead"
  fin "${cs}__prep_copy_installer__*" unavailable "permission denied: same as the 1.4.3 clone - cp rc=1 (tree owned by 501:80 after the helper run); installed by the maintenance record instead"
done

echo "--- remaining PENDING_REVIEW:"
grep -rl "PENDING_REVIEW" records/*/meta.json 2>/dev/null || echo none
