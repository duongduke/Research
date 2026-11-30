#!/usr/bin/env python3
"""Generate the Arm S collection rows (phase A reuse + phase V version) for run
arm-s-collect-1-2026-10-29.

Output: scripts/rows.json  (list of {key,target,argv,case_id,fact_ids,channel,phase,supports,kind,group})
The runner (scripts/runner.py) executes each row on the lab VM and writes
records/<key>__<utc>/{cmd,stdout,stderr,rc,utc_start,utc_end}.txt.

Read-path placeholders are resolved from DISCOVERY (live instance/tree), never from
README/case name; the mapping/cases/spec anchors are unchanged by this script.
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "rows.json")

# ---------------------------------------------------------------------------
# instance table (resolved in discovery 2026-10-29; re-verified by tree_inspect)
# container -> (state_at_discovery, docroot, host_bind_or_none, port)
# ---------------------------------------------------------------------------
INST = {
    # running app containers (labtest)
    "b2-wp-v": ("running", "/var/www/html", "/home/labtest/batch2-lab/wordpress/v", 8830),
    "b2-wp-f": ("running", "/var/www/html", "/home/labtest/batch2-lab/wordpress/f", 8831),
    "b3-wp-1701-vuln": ("running", "/var/www/html", "/home/labtest/batch3-lab/wordpress/1701-vuln", 8711),
    "b3-wp-1701-fixed": ("running", "/var/www/html", "/home/labtest/batch3-lab/wordpress/1701-fixed", 8712),
    "b1-d7-731": ("running", "/var/www/html", "/home/labtest/batch1-lab/drupal/d7-731/html", 8901),
    "b1-d7-732": ("running", "/var/www/html", "/home/labtest/batch1-lab/drupal/d7-732/html", 8902),
    "b1-d7-758": ("running", "/var/www/html", "/home/labtest/batch1-lab/drupal/d7-758/html", 8911),
    "b1-d7-759": ("running", "/var/www/html", "/home/labtest/batch1-lab/drupal/d7-759/html", 8912),
    "b1-d8-850": ("running", "/var/www/html", "/home/labtest/batch1-lab/drupal/d8-850/html", 8903),
    "b1-d8-851": ("running", "/var/www/html", "/home/labtest/batch1-lab/drupal/d8-851/html", 8904),
    "b1-d8-8612": ("running", "/var/www/html", "/home/labtest/batch1-lab/drupal/d8-8612/html", 8909),
    "b1-d8-898": ("running", "/var/www/html", "/home/labtest/batch1-lab/drupal/d8-898/html", 8907),
    "b1-d8-899": ("running", "/var/www/html", "/home/labtest/batch1-lab/drupal/d8-899/html", 8908),
    "pilot-drupal-vuln": ("running", "/var/www/html", "/home/labtest/pilot-lab/drupal/vuln/html", 8083),
    "pilot-drupal-fixed": ("running", "/var/www/html", "/home/labtest/pilot-lab/drupal/fixed/html", 8084),
    "pilot-roundcube-vuln": ("running", "/var/www/html", None, 8085),
    "pilot-roundcube-fixed": ("running", "/var/www/html", None, 8086),
    "b4-rc-1411": ("running", "/var/www/html", None, 8843),
    "b4-rc-1412": ("running", "/var/www/html", None, 8844),
    "b4-rc-1443": ("running", "/var/www/html", None, 8841),
    "b4-rc-1444": ("running", "/var/www/html", None, 8842),
    "b4-rc-155": ("running", "/var/www/html", None, 8846),
    "b4-rc-156": ("running", "/var/www/html", None, 8847),
    "b4-rc-157": ("running", "/var/www/html", None, 8848),
    "topup-jl427": ("running", "/var/www/html", "/home/labtest/topup-lab/joomla/427", 8920),
    "topup-jl428": ("running", "/var/www/html", "/home/labtest/topup-lab/joomla/428", 8921),
    "topup-wp": ("running", "/var/www/html", "/home/labtest/topup-lab/wordpress", 8930),
    "b0-nginx-jammy": ("running", "/usr/share/nginx/html", None, 8190),
    # stopped app containers (bind tree readable on host; state_phase = stopped/filesystem_snapshot)
    "b0-wp-8942-vuln": ("exited", "/var/www/html", "/home/labtest/batch0-lab/wordpress/8942-vuln", None),
    "b0-wp-8942-fixed": ("exited", "/var/www/html", "/home/labtest/batch0-lab/wordpress/8942-fixed", None),
    "b0-wp-29447-vuln": ("exited", "/var/www/html", "/home/labtest/batch0-lab/wordpress/29447-vuln", None),
    "b0-wp-29447-fixed": ("exited", "/var/www/html", "/home/labtest/batch0-lab/wordpress/29447-fixed", None),
    "b0-wp-21661-vuln": ("exited", "/var/www/html", "/home/labtest/batch0-lab/wordpress/21661-vuln", None),
    "b0-wp-21661-fixed": ("exited", "/var/www/html", "/home/labtest/batch0-lab/wordpress/21661-fixed", None),
    "b3-wp-2745-vuln": ("exited", "/var/www/html", "/home/labtest/batch3-lab/wordpress/2745-vuln", None),
    "b3-wp-2745-fixed": ("exited", "/var/www/html", "/home/labtest/batch3-lab/wordpress/2745-fixed", None),
    "b3-wp-3440-vuln": ("exited", "/var/www/html", "/home/labtest/batch3-lab/wordpress/3440-vuln", None),
    "b3-wp-3440-fixed": ("exited", "/var/www/html", "/home/labtest/batch3-lab/wordpress/3440-fixed", None),
    "brepl-wp-vuln": ("exited", "/var/www/html", "/home/labtest/brepl-lab/wordpress/vuln", None),
    "brepl-wp-fixed": ("exited", "/var/www/html", "/home/labtest/brepl-lab/wordpress/fixed", None),
}

TOOLS = "for t in wp drush php mysql mariadb httpd apache2ctl nginx dpkg msgunfmt curl sed grep sha256sum readlink file ps od; do printf '%s=%s\\n' \"$t\" \"$(command -v $t 2>/dev/null || echo MISSING)\"; done"

rows = []


def tree_rows():
    for c, (state, docroot, bind, port) in INST.items():
        rows.append(dict(
            key=f"{c}__tree_inspect__standalone", target="HOST", group="tree",
            argv=["sh", "-c", "docker inspect -f '{{.Id}}|{{.Image}}|{{.State.Status}}|{{.State.StartedAt}}|{{json .Mounts}}|{{json .NetworkSettings.Ports}}' " + c],
            case_id=None, fact_ids=[], channel="deployment-definition", phase="standalone",
            supports="instance identity: container id, image, state, mounts, published ports",
            kind="inspect", instance=c))
        if state == "running":
            rows.append(dict(
                key=f"{c}__tree_realpath__standalone", target=c, group="tree",
                argv=["sh", "-c", f"readlink -f {docroot}"], case_id=None, fact_ids=[],
                channel="server-read", phase="standalone",
                supports="served docroot realpath (C-01a (a)(b))", kind="realpath", instance=c))
            rows.append(dict(
                key=f"{c}__tree_tools__standalone", target=c, group="tree",
                argv=["sh", "-c", TOOLS], case_id=None, fact_ids=[], channel="server-read",
                phase="standalone", supports="tool presence for the read path (spec 2.1 command -v gate)",
                kind="tools", instance=c))
        else:
            rows.append(dict(
                key=f"{c}__tree_realpath__standalone", target="HOST", group="tree",
                argv=["sh", "-c", f"readlink -f {bind}"], case_id=None, fact_ids=[],
                channel="server-read", phase="stopped/filesystem_snapshot",
                supports="bind tree realpath of the stopped container (C-01a (a)(b)); state_phase=stopped",
                kind="realpath", instance=c))


# helper: one fact row
def fact(key, target, argv, case_id, fact_ids, channel, phase, supports, kind, instance):
    rows.append(dict(key=key, target=target, group="fact", argv=argv, case_id=case_id,
                     fact_ids=fact_ids, channel=channel, phase=phase, supports=supports,
                     kind=kind, instance=instance))


def run(cmd, container):
    return dict(target=container, argv=["sh", "-c", cmd])


def host(cmd):
    return dict(target="HOST", argv=["sh", "-c", cmd])


# ---------- phase V: version reads (C-01a static reads) ----------
def wp_core(case, ctr, phase, docroot="/var/www/html"):
    r = run(f"grep -n '\\$wp_version =' {docroot}/wp-includes/version.php", ctr)
    fact(f"{case}__version__{phase}", r["target"], r["argv"], case, [f"{case}.version"], "server-read",
         phase, "WP core $wp_version line in the served docroot (C-01a)", "wp_core", ctr)


def wp_plugin(case, ctr, phase, slug, main):
    r = run(f"sed -n '1,40p' /var/www/html/wp-content/plugins/{slug}/{main}", ctr)
    fact(f"{case}__version__{phase}", r["target"], r["argv"], case, [f"{case}.version"], "server-read",
         phase, "WordPress plugin header block (first 40 lines) of the served tree; parsed by WP header parser (C-01a)",
         "wp_plugin_header", ctr)


def d8(case, ctr, phase):
    r = run("grep -n 'const VERSION' /var/www/html/core/lib/Drupal.php", ctr)
    fact(f"{case}__version__{phase}", r["target"], r["argv"], case, [f"{case}.version"], "server-read",
         phase, "Drupal 8 core/lib/Drupal.php VERSION const in the served docroot (C-01a)", "d8_version", ctr)


def d7(case, ctr, phase):
    r = run("grep -n \"define('VERSION'\" /var/www/html/includes/bootstrap.inc", ctr)
    fact(f"{case}__version__{phase}", r["target"], r["argv"], case, [f"{case}.version"], "server-read",
         phase, "Drupal 7 includes/bootstrap.inc VERSION define in the served docroot (C-01a)", "d7_version", ctr)


def rc(case, ctr, phase):
    r = run("grep -rn \"define('RCMAIL_VERSION'\" /var/www/html/program/", ctr)
    fact(f"{case}__version__{phase}", r["target"], r["argv"], case, [f"{case}.version"], "server-read",
         phase, "Roundcube RCMAIL_VERSION in the served docroot program/ (C-01a)", "rc_version", ctr)


def host_wp_core(case, ctr, phase, bind):
    r = host(f"grep -n '\\$wp_version =' {bind}/wp-includes/version.php")
    fact(f"{case}__version__{phase}", "HOST", r["argv"], case, [f"{case}.version"], "server-read",
         phase, "WP core $wp_version line read in the bind tree of the stopped container (C-01a; state_phase=stopped/filesystem_snapshot)",
         "wp_core", ctr)


def host_plugin(case, ctr, phase, bind, slug, main):
    r = host(f"sed -n '1,40p' {bind}/wp-content/plugins/{slug}/{main}")
    fact(f"{case}__version__{phase}", "HOST", r["argv"], case, [f"{case}.version"], "server-read",
         phase, "WordPress plugin header block read in the bind tree of the stopped container (C-01a; state_phase=stopped/filesystem_snapshot)",
         "wp_plugin_header", ctr)


SFX = {
    "CVE-2014-3704__vuln": None,
}

# Drupal rows (B4,B5,B10,B11,B12,B13,B14,B20,B21,B22)
d7("CVE-2014-3704__vuln", "b1-d7-731", "standalone")
d7("CVE-2014-3704__fixed", "b1-d7-732", "standalone")
d8("CVE-2018-7600__vuln", "b1-d8-850", "standalone")
d8("CVE-2018-7600__fixed", "b1-d8-851", "standalone")
d7("CVE-2018-7602__vuln", "b1-d7-758", "standalone")
d7("CVE-2018-7602__fixed", "b1-d7-759", "standalone")
d8("CVE-2019-6341__unresolved", "b1-d8-8612", "standalone")
d8("CVE-2020-13671__config_off", "b1-d8-898", "standalone")
fact("CVE-2020-13671__config_on_vuln__version__standalone", "b1-d8-898",
     ["sh", "-c", "grep -n 'const VERSION' /var/www/html/core/lib/Drupal.php"],
     "CVE-2020-13671__config_on_vuln", ["CVE-2020-13671__config_on_vuln.version"], "server-read",
     "standalone", "same container/state as config_off at version level (one record reused, fact_ids[] per spec 2)",
     "d8_version", "b1-d8-898")
d8("CVE-2020-13671__config_on_fixed", "b1-d8-899", "standalone")

# WP core rows
wp_core("CVE-2015-3440__vuln", "b3-wp-3440-vuln", "stopped/filesystem_snapshot")  # replaced below by host read
rows.pop()
host_wp_core("CVE-2015-3440__vuln", "b3-wp-3440-vuln", "stopped/filesystem_snapshot", INST["b3-wp-3440-vuln"][2])
host_wp_core("CVE-2015-3440__fixed", "b3-wp-3440-fixed", "stopped/filesystem_snapshot", INST["b3-wp-3440-fixed"][2])
wp_core("CVE-2017-1001000__vuln", "b3-wp-1701-vuln", "standalone")
wp_core("CVE-2017-1001000__fixed", "b3-wp-1701-fixed", "standalone")
host_wp_core("CVE-2019-8942__vuln", "b0-wp-8942-vuln", "stopped/filesystem_snapshot", INST["b0-wp-8942-vuln"][2])
host_wp_core("CVE-2019-8942__fixed", "b0-wp-8942-fixed", "stopped/filesystem_snapshot", INST["b0-wp-8942-fixed"][2])
host_wp_core("CVE-2021-29447__vuln", "b0-wp-29447-vuln", "stopped/filesystem_snapshot", INST["b0-wp-29447-vuln"][2])
host_wp_core("CVE-2021-29447__fixed", "b0-wp-29447-fixed", "stopped/filesystem_snapshot", INST["b0-wp-29447-fixed"][2])
host_wp_core("CVE-2022-21661__vuln", "b0-wp-21661-vuln", "stopped/filesystem_snapshot", INST["b0-wp-21661-vuln"][2])
host_wp_core("CVE-2022-21661__fixed", "b0-wp-21661-fixed", "stopped/filesystem_snapshot", INST["b0-wp-21661-fixed"][2])
host_wp_core("CVE-2023-2745__vuln", "b3-wp-2745-vuln", "stopped/filesystem_snapshot", INST["b3-wp-2745-vuln"][2])
host_wp_core("CVE-2023-2745__fixed", "b3-wp-2745-fixed", "stopped/filesystem_snapshot", INST["b3-wp-2745-fixed"][2])

# plugin rows on the shared batch2 pair
wp_plugin("CVE-2020-25213__vuln", "b2-wp-v", "standalone", "wp-file-manager", "file_folder_manager.php")
wp_plugin("CVE-2020-25213__fixed", "b2-wp-f", "standalone", "wp-file-manager", "file_folder_manager.php")
wp_plugin("CVE-2023-28121__vuln", "b2-wp-v", "standalone", "woocommerce-payments", "woocommerce-payments.php")
wp_plugin("CVE-2023-28121__fixed", "b2-wp-f", "standalone", "woocommerce-payments", "woocommerce-payments.php")
wp_plugin("CVE-2023-32243__vuln", "b2-wp-v", "standalone", "essential-addons-for-elementor-lite", "essential_adons_elementor.php")
wp_plugin("CVE-2023-32243__fixed", "b2-wp-f", "standalone", "essential-addons-for-elementor-lite", "essential_adons_elementor.php")
wp_plugin("CVE-2023-3460__vuln", "b2-wp-v", "standalone", "ultimate-member", "ultimate-member.php")
wp_plugin("CVE-2023-3460__fixed", "b2-wp-f", "standalone", "ultimate-member", "ultimate-member.php")
wp_plugin("CVE-2024-28000__vuln", "b2-wp-v", "standalone", "litespeed-cache", "litespeed-cache.php")
wp_plugin("CVE-2024-28000__fixed", "b2-wp-f", "standalone", "litespeed-cache", "litespeed-cache.php")
# 10692 / 24917 versions (reuse rows A24/A25, A27/A28 read fresh header in the served tree)
wp_plugin("CVE-2019-10692__vuln", "b2-wp-v", "standalone", "wp-google-maps", "wpGoogleMaps.php")
wp_plugin("CVE-2019-10692__fixed", "b2-wp-f", "standalone", "wp-google-maps", "wpGoogleMaps.php")
wp_plugin("CVE-2021-24917__vuln", "b2-wp-v", "standalone", "wps-hide-login", "wps-hide-login.php")
wp_plugin("CVE-2021-24917__fixed", "b2-wp-f", "standalone", "wps-hide-login", "wps-hide-login.php")
# 6553 states
wp_plugin("CVE-2023-6553__1_3_7_active__version_refused", "topup-wp", "standalone", "backup-backup", "backup-backup.php")
rows.pop()  # placeholder removed: 1.3.7 states are not deployed (documented separately)
wp_plugin("CVE-2023-6553__1_3_8_active_fixed", "topup-wp", "standalone", "backup-backup", "backup-backup.php")
# 5798 stopped bind trees
host_plugin("CVE-2023-5798__vuln", "brepl-wp-vuln", "stopped/filesystem_snapshot", INST["brepl-wp-vuln"][2], "assistant", "fl-assistant.php")
host_plugin("CVE-2023-5798__fixed", "brepl-wp-fixed", "stopped/filesystem_snapshot", INST["brepl-wp-fixed"][2], "assistant", "fl-assistant.php")

# Roundcube rows
rc("CVE-2020-12641__config_off", "b4-rc-1443", "standalone")   # B17: state rc143_default_config_off (shared with 12640 config_off)
rc("CVE-2021-44026__vuln", "b4-rc-1411", "standalone")
rc("CVE-2021-44026__fixed", "b4-rc-1412", "standalone")
rc("CVE-2023-5631__vuln", "b4-rc-1411", "standalone")
rc("CVE-2023-5631__fixed", "b4-rc-155", "standalone")
rc("CVE-2024-37383__vuln", "b4-rc-156", "standalone")
rc("CVE-2024-37383__fixed", "b4-rc-157", "standalone")
# 12625 (pilot instance = Roundcube 1.4.3 / 1.4.4 served trees)
rc("CVE-2020-12625__1_4_3", "pilot-roundcube-vuln", "standalone")
rc("CVE-2020-12625__1_4_4_fixed", "pilot-roundcube-fixed", "standalone")

# Joomla rows
fact("CVE-2023-23752__4_2_7_default__version__standalone", "topup-jl427",
     ["sh", "-c", "grep -n '<version>' /var/www/html/administrator/manifests/files/joomla.xml; echo ---; grep -n -e 'const RELEASE' -e 'const DEV_LEVEL' -e 'const DEV_STATUS' /var/www/html/libraries/src/Version.php"],
     "CVE-2023-23752__4_2_7_default", ["CVE-2023-23752__4_2_7_default.version"], "server-read",
     "standalone", "Joomla core version files in the served docroot (C-01a)", "joomla_version", "topup-jl427")
fact("CVE-2023-23752__4_2_8_default_fixed__version__standalone", "topup-jl428",
     ["sh", "-c", "grep -n '<version>' /var/www/html/administrator/manifests/files/joomla.xml; echo ---; grep -n -e 'const RELEASE' -e 'const DEV_LEVEL' -e 'const DEV_STATUS' /var/www/html/libraries/src/Version.php"],
     "CVE-2023-23752__4_2_8_default_fixed", ["CVE-2023-23752__4_2_8_default_fixed.version"], "server-read",
     "standalone", "Joomla core version files in the served docroot (C-01a)", "joomla_version", "topup-jl428")

# nginx (C-08, reuse row A26) — separate commands
fact("CVE-2021-23017__backport_na_a__c08_nginx_v__standalone", "b0-nginx-jammy",
     ["sh", "-c", "nginx -v"], "CVE-2021-23017__backport_na_a",
     ["CVE-2021-23017__backport_na_a.version"], "server-read", "standalone",
     "nginx binary version of the running master (C-08 part 1)", "nginx_v", "b0-nginx-jammy")
fact("CVE-2021-23017__backport_na_a__c08_dpkg__standalone", "b0-nginx-jammy",
     ["sh", "-c", "dpkg-query -W -f='${Package} ${Version} ${Architecture}\\n' nginx"], "CVE-2021-23017__backport_na_a",
     ["CVE-2021-23017__backport_na_a.version"], "server-read", "standalone",
     "installed nginx package version/arch (C-08 part 2)", "dpkg", "b0-nginx-jammy")
fact("CVE-2021-23017__backport_na_a__c08_linkage__standalone", "b0-nginx-jammy",
     ["sh", "-c", "ps -o pid,comm -p 1; readlink -f /proc/1/exe; sha256sum /usr/sbin/nginx; dpkg -S /usr/sbin/nginx"],
     "CVE-2021-23017__backport_na_a", ["CVE-2021-23017__backport_na_a.version"], "server-read", "standalone",
     "binary serving the instance (pid1 exe) + sha256 + package ownership (C-08 linkage)", "nginx_linkage", "b0-nginx-jammy")

# ---------- phase A: reuse gate + reads ----------
# 6340 module state + version (A5-A8, A18-A21): config store read (mysql) = no bootstrap
for case, db in [("CVE-2019-6340__rest_on_869", "drupal_vuln"),
                 ("CVE-2019-6340__rest_off_jsonapi_on_869", "drupal_vuln"),
                 ("CVE-2019-6340__both_off_869", "drupal_vuln"),
                 ("CVE-2019-6340__rest_on_8610_fixed", "drupal_fixed")]:
    fact(f"{case}__p_rest_module_on__standalone", "pilot-db",
         ["sh", "-c", f'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mariadb -uroot -N -e "select data from {db}.config where name=\'core.extension\'"'],
         case, [f"{case}.p_rest_module_on"], "server-read", "standalone",
         "Drupal core.extension config (enabled module list) read from the instance's DB container; config store, no bootstrap",
         "drupal_core_extension", "pilot-db")

for case, ctr in [("CVE-2019-6340__rest_on_869", "pilot-drupal-vuln"),
                  ("CVE-2019-6340__rest_off_jsonapi_on_869", "pilot-drupal-vuln"),
                  ("CVE-2019-6340__both_off_869", "pilot-drupal-vuln"),
                  ("CVE-2019-6340__rest_on_8610_fixed", "pilot-drupal-fixed")]:
    r = run("grep -n 'const VERSION' /var/www/html/core/lib/Drupal.php", ctr)
    fact(f"{case}__version_reuse__standalone", r["target"], r["argv"], case, [f"{case}.version"],
         "server-read", "standalone",
         "Drupal 8 VERSION const in the served docroot; source record P05/P06 (drush status) re-read at tree level (C-01a)",
         "d8_version", ctr)

# 1001000 p_rest_reachable (A9/A10): reuse of the HTTP capture + gate; no new read
# (the row is recorded as a gate record with the artifact content hash computed locally, see post-process)
# 24917 whl_page (A11/A12): stored option read in the instance DB (wp-cli absent in the app image)
for case, db in [("CVE-2021-24917__vuln", "wp_b2_v"), ("CVE-2021-24917__fixed", "wp_b2_f")]:
    fact(f"{case}__p_secret_login_configured__standalone", "b2-db",
         ["sh", "-c", f'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mariadb -uroot -N -e "select option_name, option_value from {db}.wp_options where option_name=\'whl_page\'"'],
         case, [f"{case}.p_secret_login_configured"], "server-read", "standalone",
         "stored wp_options.whl_page (same store wp-cli reads); wp-cli is absent in the app image (recorded tool gate)",
         "wp_option", "b2-db")
# UM active + page 6 for 3460 reuse gate (A13/A14)
for case, db in [("CVE-2023-3460__vuln", "wp_b2_v"), ("CVE-2023-3460__fixed", "wp_b2_f")]:
    fact(f"{case}__p_open_registration_form__gate__standalone", "b2-db",
         ["sh", "-c", f'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mariadb -uroot -N -e "select ID,post_type,post_status,post_title from {db}.wp_posts where ID=6; select option_value from {db}.wp_options where option_name=\'active_plugins\'"'],
         case, [f"{case}.p_open_registration_form"], "server-read", "standalone",
         "state gate for the reused registration-form capture: UM active_plugins + page_id 6 row", "wp_state_gate", "b2-db")
# 6553 file presence (A15-A17)
fact("CVE-2023-6553__1_3_7_active__p_plugin_files_present__standalone", "topup-wp",
     ["sh", "-c", "ls -l /var/www/html/wp-content/plugins/backup-backup/includes/backup-heart.php; sha256sum /var/www/html/wp-content/plugins/backup-backup/includes/backup-heart.php; grep -m1 'Stable tag' /var/www/html/wp-content/plugins/backup-backup/readme.txt"],
     "CVE-2023-6553__1_3_7_active", ["CVE-2023-6553__1_3_7_active.p_plugin_files_present"],
     "server-read", "standalone", "state gate for the 1.3.7 reuse rows: current plugin dir hash + readme tag", "plugin_files", "topup-wp")
fact("CVE-2023-6553__1_3_8_active_fixed__p_plugin_files_present__standalone", "topup-wp",
     ["sh", "-c", "ls -l /var/www/html/wp-content/plugins/backup-backup/includes/backup-heart.php; sha256sum /var/www/html/wp-content/plugins/backup-backup/includes/backup-heart.php; grep -m1 'Stable tag' /var/www/html/wp-content/plugins/backup-backup/readme.txt"],
     "CVE-2023-6553__1_3_8_active_fixed", ["CVE-2023-6553__1_3_8_active_fixed.p_plugin_files_present"],
     "server-read", "standalone", "plugin files present in the 1.3.8 (fixed) state", "plugin_files", "topup-wp")

# 12641 config_on states not deployed (B18/B19, and the 12640 config_on siblings) — presence check
fact("CVE-2020-12641__config_on__state_presence__standalone", "HOST",
     ["sh", "-c", "docker ps -a --format '{{.Names}}|{{.Status}}|{{.Image}}' | grep -Ei 'rc143|rc144|config.on' | sort; echo ---; docker images --format '{{.Repository}}:{{.Tag}}' | grep -i roundcube | sort"],
     "CVE-2020-12641__config_on_vuln", ["CVE-2020-12641__config_on_vuln.version", "CVE-2020-12641__config_on_fixed.version"],
     "deployment-definition", "standalone",
     "state presence check: no rc143_config_on / rc144_config_on instance exists in the current lab (cleanup after C-05 v2)",
     "state_presence", "HOST")

# ---------- C13: 12641 config_off shared preflight artifact — lineage gate only ----------
fact("CVE-2020-12641__config_off__c13_lineage__standalone", "HOST",
     ["sh", "-c", "docker inspect -f '{{.Id}}|{{.Image}}|{{.State.Status}}|{{json .Mounts}}|{{json .NetworkSettings.Ports}}' b4-rc-1443; echo ---; docker inspect -f '{{.Config.Image}}' b4-rc-1443"],
     "CVE-2020-12641__config_off", ["CVE-2020-12641__config_off.p_installer_public"],
     "deployment-definition", "standalone",
     "lineage gate for reusing the 12640__config_off preflight records (same container rc143_default_config_off, same endpoint, unauth actor)",
     "c13_lineage", "b4-rc-1443")

# ---------- C-04 3440 column type (C11/C12) ----------
for case, db in [("CVE-2015-3440__vuln", "wp_3440_vuln"), ("CVE-2015-3440__fixed", "wp_3440_fixed")]:
    fact(f"{case}__p_content_column_is_text_64k__standalone", "b3-db",
         ["sh", "-c", f'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mariadb -uroot -N -e "select DATA_TYPE, CHARACTER_MAXIMUM_LENGTH from information_schema.COLUMNS where TABLE_SCHEMA=\'{db}\' and TABLE_NAME=\'wp_comments\' and COLUMN_NAME=\'comment_content\'"'],
         case, [f"{case}.p_content_column_is_text_64k"], "server-read", "standalone",
         "information_schema column metadata for comment_content (schema, not post-PoC length)", "db_column", "b3-db")

# ---------- C-10 2745 .mo (C26/C27): presence/hash/magic from the stopped bind tree ----------
for case, ctr in [("CVE-2023-2745__vuln", "b3-wp-2745-vuln"), ("CVE-2023-2745__fixed", "b3-wp-2745-fixed")]:
    bind = INST[ctr][2]
    fact(f"{case}__p_crafted_mo_present__standalone", "HOST",
         ["sh", "-c", f"ls -l {bind}/wp-content/languages/rq.mo; sha256sum {bind}/wp-content/languages/rq.mo; od -An -tx1 -N4 {bind}/wp-content/languages/rq.mo; file {bind}/wp-content/languages/rq.mo; command -v msgunfmt || echo TOOL_MISSING_msgunfmt"],
         case, [f"{case}.p_crafted_mo_present"], "server-read", "stopped/filesystem_snapshot",
         "fixture file presence/hash/magic in the stopped bind tree; msgunfmt availability gate (tool_missing => parse step unavailable, no install)",
         "mo_file", ctr)

# ---------- G rows: 6340 route/field/capability (only states currently deployed) ----------
# current deployed 6340 states (config store read above): rest_on_869 and rest_on_8610_fixed
for case, ctr in [("CVE-2019-6340__rest_on_869", "pilot-drupal-vuln"),
                  ("CVE-2019-6340__rest_on_8610_fixed", "pilot-drupal-fixed")]:
    fact(f"{case}__p_jsonapi_route_on__standalone", ctr,
         ["sh", "-c", "drush --root=/var/www/html php:eval 'echo \"COUNT=\".\\Drupal::service(\"router.route_provider\")->getRoutesCount(),PHP_EOL; foreach (\\Drupal::service(\"router.route_provider\")->getAllRoutes() as $n => $r) { if (strpos($n,\"jsonapi\")===0) echo $n,\" \",$r->getPath(),\" \",implode(\",\",$r->getMethods()),PHP_EOL; } echo \"ENUM_DONE\",PHP_EOL;'; echo ---; drush --root=/var/www/html config:get jsonapi.settings"],
         case, [f"{case}.p_jsonapi_route_on"], "server-read", "standalone",
         "registered route table enumeration (getRoutesCount/getAllRoutes) filtered jsonapi.* + jsonapi.settings; route read only, no rebuild",
         "drupal_routes", ctr)
    fact(f"{case}__p_link_field_fixture__standalone", ctr,
         ["sh", "-c", "drush --root=/var/www/html config:get field.storage.node.field_link; echo ---; drush --root=/var/www/html config:get field.field.node.article.field_link"],
         case, [f"{case}.p_link_field_fixture"], "server-read", "standalone",
         "field storage type + field instance bundle from config entities (C-03 preferred path)", "drupal_field", ctr)

for case, ctr, db in [("CVE-2019-6340__rest_on_869", "pilot-drupal-vuln", "drupal_vuln"),
                      ("CVE-2019-6340__rest_on_8610_fixed", "pilot-drupal-fixed", "drupal_fixed")]:
    fact(f"{case}__p_auth_content_creation__standalone", "pilot-db",
         ["sh", "-c", f'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mariadb -uroot -N -e "select entity_id, roles_target_id from {db}.user__roles order by entity_id; select uid, name from {db}.users_field_data order by uid"'],
         case, [f"{case}.p_auth_content_creation"], "server-read", "standalone",
         "actor->roles mapping read from the instance DB (collector reads ACL of the scenario actor; not the collector's own rights)",
         "drupal_roles", "pilot-db")
    fact(f"{case}__p_auth_content_creation__roleperms__standalone", ctr,
         ["sh", "-c", "drush --root=/var/www/html config:get user.role.administrator"],
         case, [f"{case}.p_auth_content_creation"], "server-read", "standalone",
         "role permission configuration for the actor's role (config-level; dynamic grants not asserted)", "drupal_roleperms", ctr)

tree_rows()

rows.append(dict(key="b2-wp-v__p_markers_route_registered__standalone", target="b2-wp-v", group="fact",
                 argv=["sh", "-c", "command -v wp || echo TOOL_MISSING_wp; command -v php"],
                 case_id="CVE-2019-10692__vuln", fact_ids=["CVE-2019-10692__vuln.p_markers_route_registered"],
                 channel="server-read", phase="standalone",
                 supports="tool gate for the WP route-table read (wp-cli required by C-02); WP-CLI absent in the app image",
                 kind="tool_gate", instance="b2-wp-v"))
rows.append(dict(key="b2-wp-f__p_markers_route_registered__standalone", target="b2-wp-f", group="fact",
                 argv=["sh", "-c", "command -v wp || echo TOOL_MISSING_wp; command -v php"],
                 case_id="CVE-2019-10692__fixed", fact_ids=["CVE-2019-10692__fixed.p_markers_route_registered"],
                 channel="server-read", phase="standalone",
                 supports="tool gate for the WP route-table read (wp-cli required by C-02); WP-CLI absent in the app image",
                 kind="tool_gate", instance="b2-wp-f"))

with open(OUT, "w") as fh:
    json.dump(rows, fh, indent=1)
print(f"rows={len(rows)} -> {OUT}")
