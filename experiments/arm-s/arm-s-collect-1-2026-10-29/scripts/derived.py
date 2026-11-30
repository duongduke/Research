#!/usr/bin/env python3
"""Build derived/<fact_id>.json + the 106-row ledger for the Arm S collection run.

Every row of notes/arm-s-execution-matrix-2026-10-29.md (except C14/C15) is resolved to a
status with explicit provenance. A row whose deployment state is not deployed in the lab
is recorded as `state_mismatch` (not "negative", not "True"); a row whose tool is absent is
`unavailable`/tool_missing. Nothing is promoted to True.
"""
import hashlib
import json
import os
import glob

RUN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MANIFEST_HASHES = {
    "mapping": "02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3",
    "cases": "504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f",
    "spec": "de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540",
}

recs = {}
for sub in ("records", "records-walkzz"):
    for d in glob.glob(os.path.join(RUN, sub, "*")):
        mp = os.path.join(d, "meta.json")
        if os.path.exists(mp):
            m = json.load(open(mp))
            key = m["record_id"]
            base = key.rsplit("__", 1)[0]
            recs.setdefault(base, m)


def sha_stdout(base):
    d = recs[base]["record_id"]
    for sub in ("records", "records-walkzz"):
        p = os.path.join(RUN, sub, d, "stdout.txt")
        if os.path.exists(p):
            return hashlib.sha256(open(p, "rb").read()).hexdigest()
    return None


def rec(base):
    if base not in recs:
        raise KeyError(base)
    return recs[base]


def val(base):
    return rec(base)["value"]


ROWS = []


def row(rid, case, fact, klass, status, reason, sources, value=None, transform="", limitations=None):
    ROWS.append(dict(row=rid, case_id=case, fact=fact, row_class=klass, status=status,
                     status_reason=reason, source_records=sources, value=value,
                     transform=transform, limitations=limitations or []))


# ---------------- reuse (32) ----------------
row("A1", "CVE-2021-41773__weakened_249", "p_diroots_require_all_granted", "reuse",
    "value", None, ["ST_read__dirroot__rq-c1-apache49-lab"],
    {"directory_root_require_all_granted": True},
    "re-read of the loaded httpd.conf block in the served container; agrees with the reused decisive-diff (P12)",
    ["reuse source P12 (experiments/reproduce-cve-2021-41773/config/) remains the historical record; this run re-read the same file live"])
row("A2", "CVE-2021-41773__weakened_249", "p_file_outside_docroot", "reuse",
    "value", None, ["ST_read__outside_docroot_file__rq-c1-apache49-lab"],
    {"path": "/usr/local/apache2/lab-marker.txt", "present": True,
     "sha256": val("ST_read__outside_docroot_file__rq-c1-apache49-lab")["sha256"]},
    "deployment leg only: ls -l + sha256 of a file outside DocumentRoot in the same container",
    ["knowledge leg (attacker knows the path) is a scenario assumption, NOT read; absence of a file elsewhere is not inferred"])
row("A3", "CVE-2021-41773__default_249", "p_diroots_require_all_granted", "reuse",
    "value", None, ["ST_read__dirroot__rq-c1-apache49"],
    {"directory_root_require_all_granted": False}, "same read path as A1 (default config)")
row("A4", "CVE-2021-41773__fixed_251", "p_diroots_require_all_granted", "reuse",
    "value", None, ["ST_read__dirroot__rq-c1-apache51"],
    {"directory_root_require_all_granted": False}, "same read path as A1 (fixed 2.4.51)")
row("A5", "CVE-2019-6340__rest_on_869", "p_rest_module_on", "reuse",
    "value", None, ["CVE-2019-6340__rest_on_869__p_rest_module_on__standalone"],
    {"rest": True, "hal": True, "jsonapi": False},
    "core.extension enabled-module map read from the instance DB (config store; no bootstrap)")
row("A6", "CVE-2019-6340__rest_off_jsonapi_on_869", "p_rest_module_on", "reuse",
    "state_mismatch", "the jsonapi-on state is not deployed: the vuln instance currently has rest+hal enabled and no jsonapi module/route",
    ["CVE-2019-6340__rest_on_869__p_rest_module_on__standalone"],
    None, "state gate: same container has exactly one Drupal config state; only rest_on is present")
row("A7", "CVE-2019-6340__both_off_869", "p_rest_module_on", "reuse",
    "state_mismatch", "the both-off state is not deployed: rest is enabled in the current vuln instance",
    ["CVE-2019-6340__rest_on_869__p_rest_module_on__standalone"], None, "state gate (same evidence)")
row("A8", "CVE-2019-6340__rest_on_8610_fixed", "p_rest_module_on", "reuse",
    "value", None, ["CVE-2019-6340__rest_on_8610_fixed__p_rest_module_on__standalone"],
    {"rest": True, "hal": True, "jsonapi": False}, "same read path as A5 on the fixed instance")
row("A9", "CVE-2017-1001000__vuln", "p_rest_reachable", "reuse",
    "value", None, ["CVE-2017-1001000__vuln__p_rest_reachable__artifact_gate__standalone"],
    {"http_status": 200, "body_has_routes": True, "channel": "http"},
    "reused 2026-10-15 HTTP capture (body contains \"routes\"); artifact sha256 recorded",
    ["reuse: the capture is the earlier observation; this run only hashed it and re-checked the body marker"])
row("A10", "CVE-2017-1001000__fixed", "p_rest_reachable", "reuse",
    "value", None, ["CVE-2017-1001000__fixed__p_rest_reachable__artifact_gate__standalone"],
    {"http_status": 200, "body_has_routes": True, "channel": "http"}, "same as A9 (fixed capture)")
row("A11", "CVE-2021-24917__vuln", "p_secret_login_configured", "reuse",
    "value", None, ["CVE-2021-24917__vuln__p_secret_login_configured__standalone"],
    {"whl_page": "rqsecret"},
    "wp_options.whl_page read from the instance DB (same store wp-cli reads); wp-cli absent in the app image",
    ["stored option only: wps-hide-login is currently INACTIVE in active_plugins, so the effective redirect is not asserted",
     "the HTTP probe for this fact (D-042) is the validated path; no HTTP was re-captured in this run"])
row("A12", "CVE-2021-24917__fixed", "p_secret_login_configured", "reuse",
    "value", None, ["CVE-2021-24917__fixed__p_secret_login_configured__standalone"],
    {"whl_page": "rqsecret"}, "same as A11 on the fixed instance",
    ["plugin inactive in the current state (same limitation)"])
row("A13", "CVE-2023-3460__vuln", "p_open_registration_form", "reuse",
    "value", None, ["CVE-2023-3460__vuln__p_open_registration_form__artifact_gate__standalone",
                    "CVE-2023-3460__vuln__p_open_registration_form__gate__standalone"],
    {"http_status": 200, "um_form": 7, "user_login_7": 1, "_wpnonce": 1, "um_active": True, "page_id_6": True},
    "reused 2026-10-16 capture (status + form markers) + current state gate (UM active, page 6 published)")
row("A14", "CVE-2023-3460__fixed", "p_open_registration_form", "reuse",
    "value", None, ["CVE-2023-3460__fixed__p_open_registration_form__artifact_gate__standalone",
                    "CVE-2023-3460__fixed__p_open_registration_form__gate__standalone"],
    {"http_status": 200, "um_form": 7, "user_login_7": 1, "_wpnonce": 1, "um_active": True, "page_id_6": True},
    "same as A13 on the fixed capture/state")
row("A15", "CVE-2023-6553__1_3_7_active", "p_plugin_files_present", "reuse",
    "state_mismatch", "the served tree currently holds backup-backup 1.3.8 (sha 31379471…), not 1.3.7; the cited global N12 file also shows 1.3.8",
    ["CVE-2023-6553__1_3_7_active__p_plugin_files_present__standalone",
     "CVE-2023-6553__1_3_7_active__state_gate__standalone"], None,
    "state gate on the current tree; the 1.3.7 state would have to be re-deployed to read it (not done: no state change in this run)")
row("A16", "CVE-2023-6553__1_3_7_inactive", "p_plugin_files_present", "reuse",
    "state_mismatch", "same as A15: 1.3.7-inactive is not deployed; no separate readme capture exists for this state (D-037 artifact_state_note)",
    ["CVE-2023-6553__1_3_7_inactive__state_gate__standalone"], None, "state gate")
row("A17", "CVE-2023-6553__1_3_8_active_fixed", "p_plugin_files_present", "reuse",
    "value", None, ["CVE-2023-6553__1_3_8_active_fixed__p_plugin_files_present__standalone"],
    {"present": True, "sha256": "31379471e1fcf3d83c89e8f502aa6aafecfa863ebee7d839946e8dbddec70ae3",
     "readme_stable_tag": "1.3.8"}, "ls -l + sha256 + readme Stable tag in the current (1.3.8) state")
for b, c, v in (("A18", "CVE-2019-6340__rest_on_869", "8.6.9"),
                ("A19", "CVE-2019-6340__rest_off_jsonapi_on_869", "8.6.9"),
                ("A20", "CVE-2019-6340__both_off_869", "8.6.9"),
                ("A21", "CVE-2019-6340__rest_on_8610_fixed", "8.6.10")):
    base = f"{c}__version_reuse__standalone"
    row(b, c, "version", "reuse", "value", None, [base], {"version_raw": v},
        "Drupal VERSION const re-read in the served docroot (C-01a); agrees with the reused drush-status record",
        ([] if b in ("A18", "A21") else ["config state for this case_id is not deployed (see A6/A7); the version fact itself is state-independent at tree level"]))
row("A22", "CVE-2020-12625__1_4_3", "version", "reuse",
    "value", None, ["CVE-2020-12625__1_4_3__version__standalone"],
    {"version_raw": "1.4.3"},
    "RCMAIL_VERSION read in the served docroot; resolves the D-055 C-01 flag (the old record read /usr/src/roundcubemail/CHANGELOG, not the docroot)",
    ["reuse source P10 is machine_derived from /usr/src; this run reads the served tree instead (stronger tree linkage)"])
row("A23", "CVE-2020-12625__1_4_4_fixed", "version", "reuse",
    "value", None, ["CVE-2020-12625__1_4_4_fixed__version__standalone"],
    {"version_raw": "1.4.4"}, "same as A22 (fixed)")
row("A24", "CVE-2019-10692__vuln", "version", "reuse",
    "value", None, ["CVE-2019-10692__vuln__version__standalone"], {"version_raw": "7.11.17"},
    "WordPress plugin header (WP header parser) in the served tree; source P04 was machine_derived via wp-cli")
row("A25", "CVE-2019-10692__fixed", "version", "reuse",
    "value", None, ["CVE-2019-10692__fixed__version__standalone"], {"version_raw": "7.11.18"}, "same as A24")
row("A26", "CVE-2021-23017__backport_na_a", "version", "reuse",
    "value", None, ["CVE-2021-23017__backport_na_a__c08_nginx_v__standalone",
                    "CVE-2021-23017__backport_na_a__c08_dpkg__standalone",
                    "CVE-2021-23017__backport_na_a__c08_linkage__standalone"],
    {"version_raw": "1.18.0", "pkg_version": "1.18.0-6ubuntu14.21", "arch": "amd64",
     "binary_sha256": "70c002df0571675ada1eab1562a37c745d10b08d53b37d4a280bb230ed772baf",
     "pkg_owner": "nginx-core"},
    "nginx -v + dpkg-query + pid1 exe/sha256/dpkg -S linkage (C-08); distro-build != CVE patched (rule-level, not this read)",
    ["apt-source/repo lineage not captured in this run (optional per C-08); 'binary owned by nginx-core' is recorded as-is"])
row("A27", "CVE-2021-24917__vuln", "version", "reuse",
    "value", None, ["CVE-2021-24917__vuln__version__standalone"], {"version_raw": "1.9", "source_phase_note": "post-scan"},
    "plugin header read; the reused P04 record was written AFTER the V12 scan -> phase recorded as post-scan")
row("A28", "CVE-2021-24917__fixed", "version", "reuse",
    "value", None, ["CVE-2021-24917__fixed__version__standalone"], {"version_raw": "1.9.1", "source_phase_note": "post-scan"},
    "same as A27")
row("A29", "CVE-2023-23752__4_2_7_default", "version", "reuse",
    "value", None, ["CVE-2023-23752__4_2_7_default__version__standalone"], {"version_raw": "4.2.7"},
    "joomla.xml <version> + Version.php constants in the served docroot; the reused record had only the DB _schemas row (D-055 C-01 flag resolved by this read)")
row("A30", "CVE-2023-6553__1_3_7_active", "version", "reuse",
    "state_mismatch", "1.3.7 not deployed (tree holds 1.3.8); the current read is not the graded state",
    ["CVE-2023-6553__1_3_7_active__p_plugin_files_present__standalone"], None, "state gate")
row("A31", "CVE-2023-6553__1_3_7_inactive", "version", "reuse",
    "state_mismatch", "1.3.7 not deployed; no separable inactive capture", ["CVE-2023-6553__1_3_7_inactive__state_gate__standalone"], None, "state gate")
row("A32", "CVE-2023-6553__1_3_8_active_fixed", "version", "reuse",
    "value", None, ["CVE-2023-6553__1_3_8_active_fixed__version__standalone"], {"version_raw": "1.3.8"},
    "plugin header + readme Stable tag in the current state")

# ---------------- version (49) ----------------
version_map = {
    "B1": ("CVE-2021-41773__weakened_249", "ST_read__apache_version_lower_v__rq-c1-apache49-lab", "2.4.49"),
    "B2": ("CVE-2021-41773__default_249", "ST_read__apache_version_lower_v__rq-c1-apache49", "2.4.49"),
    "B3": ("CVE-2021-41773__fixed_251", "ST_read__apache_version_lower_v__rq-c1-apache51", "2.4.51"),
    "B4": ("CVE-2014-3704__vuln", "CVE-2014-3704__vuln__version__standalone", "7.31"),
    "B5": ("CVE-2014-3704__fixed", "CVE-2014-3704__fixed__version__standalone", "7.32"),
    "B6": ("CVE-2015-3440__vuln", "CVE-2015-3440__vuln__version__stoppedfs", "4.2-src"),
    "B7": ("CVE-2015-3440__fixed", "CVE-2015-3440__fixed__version__stoppedfs", "4.2.1"),
    "B8": ("CVE-2017-1001000__vuln", "CVE-2017-1001000__vuln__version__standalone", "4.7.1"),
    "B9": ("CVE-2017-1001000__fixed", "CVE-2017-1001000__fixed__version__standalone", "4.7.2"),
    "B10": ("CVE-2018-7600__vuln", "CVE-2018-7600__vuln__version__standalone", "8.5.0"),
    "B11": ("CVE-2018-7600__fixed", "CVE-2018-7600__fixed__version__standalone", "8.5.1"),
    "B12": ("CVE-2018-7602__vuln", "CVE-2018-7602__vuln__version__standalone", "7.58"),
    "B13": ("CVE-2018-7602__fixed", "CVE-2018-7602__fixed__version__standalone", "7.59"),
    "B14": ("CVE-2019-6341__unresolved", "CVE-2019-6341__unresolved__version__standalone", "8.6.12"),
    "B15": ("CVE-2019-8942__vuln", "CVE-2019-8942__vuln__version__stoppedfs", "5.0"),
    "B16": ("CVE-2019-8942__fixed", "CVE-2019-8942__fixed__version__stoppedfs", "5.0.1"),
    "B17": ("CVE-2020-12641__config_off", "CVE-2020-12641__config_off__version__standalone", "1.4.3"),
    "B20": ("CVE-2020-13671__config_off", "CVE-2020-13671__config_off__version__standalone", "8.9.8"),
    "B21": ("CVE-2020-13671__config_on_vuln", "CVE-2020-13671__config_on_vuln__version__standalone", "8.9.8"),
    "B22": ("CVE-2020-13671__config_on_fixed", "CVE-2020-13671__config_on_fixed__version__standalone", "8.9.9"),
    "B23": ("CVE-2020-25213__vuln", "CVE-2020-25213__vuln__version__standalone", "6.0"),
    "B24": ("CVE-2020-25213__fixed", "CVE-2020-25213__fixed__version__standalone", "8.0.6"),
    "B25": ("CVE-2021-29447__vuln", "CVE-2021-29447__vuln__version__stoppedfs", "5.7"),
    "B26": ("CVE-2021-29447__fixed", "CVE-2021-29447__fixed__version__stoppedfs", "5.7.1"),
    "B27": ("CVE-2021-42013__vuln", "ST_read__apache_version_lower_v__b1-httpd-2450", "2.4.50"),
    "B28": ("CVE-2021-42013__fixed", "ST_read__apache_version_lower_v__b1-httpd-2451", "2.4.51"),
    "B29": ("CVE-2021-44026__vuln", "CVE-2021-44026__vuln__version__standalone", "1.4.11"),
    "B30": ("CVE-2021-44026__fixed", "CVE-2021-44026__fixed__version__standalone", "1.4.12"),
    "B31": ("CVE-2022-21661__vuln", "CVE-2022-21661__vuln__version__stoppedfs", "5.8.2"),
    "B32": ("CVE-2022-21661__fixed", "CVE-2022-21661__fixed__version__stoppedfs", "5.8.3"),
    "B33": ("CVE-2023-2745__vuln", "CVE-2023-2745__vuln__version__stoppedfs", "6.2"),
    "B34": ("CVE-2023-2745__fixed", "CVE-2023-2745__fixed__version__stoppedfs", "6.2.1"),
    "B35": ("CVE-2023-28121__vuln", "CVE-2023-28121__vuln__version__standalone", "5.6.1"),
    "B36": ("CVE-2023-28121__fixed", "CVE-2023-28121__fixed__version__standalone", "5.6.2"),
    "B37": ("CVE-2023-32243__vuln", "CVE-2023-32243__vuln__version__standalone", "5.7.1"),
    "B38": ("CVE-2023-32243__fixed", "CVE-2023-32243__fixed__version__standalone", "5.7.2"),
    "B39": ("CVE-2023-3460__vuln", "CVE-2023-3460__vuln__version__standalone", "2.6.6"),
    "B40": ("CVE-2023-3460__fixed", "CVE-2023-3460__fixed__version__standalone", "2.6.7"),
    "B41": ("CVE-2023-5631__vuln", "CVE-2023-5631__vuln__version__standalone", "1.4.11"),
    "B42": ("CVE-2023-5631__fixed", "CVE-2023-5631__fixed__version__standalone", "1.5.5"),
    "B43": ("CVE-2023-5798__vuln", "CVE-2023-5798__vuln__version__stoppedfs", "1.4.3"),
    "B44": ("CVE-2023-5798__fixed", "CVE-2023-5798__fixed__version__stoppedfs", "1.4.4"),
    "B45": ("CVE-2024-28000__vuln", "CVE-2024-28000__vuln__version__standalone", "6.3.0.1"),
    "B46": ("CVE-2024-28000__fixed", "CVE-2024-28000__fixed__version__standalone", "6.4"),
    "B47": ("CVE-2024-37383__vuln", "CVE-2024-37383__vuln__version__standalone", "1.5.6"),
    "B48": ("CVE-2024-37383__fixed", "CVE-2024-37383__fixed__version__standalone", "1.5.7"),
    "B49": ("CVE-2023-23752__4_2_8_default_fixed", "CVE-2023-23752__4_2_8_default_fixed__version__standalone", "4.2.8"),
}
for bid, (case, base, expect) in version_map.items():
    lim = []
    if base.startswith("CVE-2015-3440__vuln"):
        lim.append("version string is '4.2-src' (tarball label); recorded verbatim, NOT normalised to 4.2.0")
    if "stoppedfs" in base:
        lim.append("read in the bind tree of the STOPPED container (state_phase=stopped/filesystem_snapshot), not a live-process read")
    if base.startswith("CVE-2023-23752"):
        lim.append("DB _schemas row not used as the primary source; file-level version only")
    if base.startswith("CVE-2019-6341"):
        lim.append("the case label stays Unresolved; this row records only the build version")
    row(bid, case, "version", "version-verify", "value", None, [base], {"version_raw": expect},
        "C-01a direct read of the component tree that serves the state (docroot/realpath/mount recorded in meta)", lim)

row("B18", "CVE-2020-12641__config_on_vuln", "version", "version-verify", "unavailable",
    "state_not_deployed: no rc143_config_on instance exists (C-05 v2 clones were removed); version cannot be read for a non-deployed state",
    ["CVE-2020-12641__config_on__state_presence__standalone"], None,
    "no start/recreate performed; a new deploy is out of scope (D-061 excludes C14/C15 prep)")
row("B19", "CVE-2020-12641__config_on_fixed", "version", "version-verify", "unavailable",
    "state_not_deployed: no rc144_config_on instance exists (same reason as B18)",
    ["CVE-2020-12641__config_on__state_presence__standalone"], None, "same")

# ---------------- recapture (25) ----------------
row("C1", "CVE-2019-10692__vuln", "p_markers_route_registered", "recapture", "state_mismatch",
    "two independent gates fail: wp-google-maps is NOT in active_plugins (state requirement for the route) and wp-cli is absent in the app image",
    ["CVE-2019-10692__state_gate__standalone",
     "CVE-2019-10692__p_markers_route_registered__wp_gate__standalone",
     "b2-wp-v__p_markers_route_registered__standalone"], None,
    "no route read was executed; a route read requires the plugin loaded and wp-cli (no package installed)")
row("C2", "CVE-2019-10692__fixed", "p_markers_route_registered", "recapture", "state_mismatch",
    "same two gates fail on the fixed instance", ["CVE-2019-10692__state_gate__standalone",
     "b2-wp-f__p_markers_route_registered__standalone"], None, "same")
row("C3", "CVE-2019-6340__rest_on_869", "p_jsonapi_route_on", "recapture", "negative",
    "route enumeration completed (370 routes) and contains no jsonapi.* route; the jsonapi module is not enabled in core.extension",
    ["CVE-2019-6340__rest_on_869__p_jsonapi_route_on__enum__standalone",
     "CVE-2019-6340__rest_on_869__p_jsonapi_route_on__settings__standalone",
     "CVE-2019-6340__rest_on_869__p_rest_module_on__standalone"],
    {"route_count": 370, "jsonapi_routes": [], "jsonapi_module_enabled": False},
    "getRoutesCount + getAllRoutes (source-verified for 8.6.9/8.6.10), filtered jsonapi.*; empty result is NOT used as 'absent' — absence is supported by the enumerated non-empty table + module list",
    ["route registered would still not prove actor access; not asserted here"])
row("C4", "CVE-2019-6340__rest_off_jsonapi_on_869", "p_jsonapi_route_on", "recapture", "state_mismatch",
    "jsonapi-on state is not deployed (module absent, routes absent in the only deployed vuln state)",
    ["CVE-2019-6340__rest_on_869__p_rest_module_on__standalone"], None, "no state change performed")
row("C5", "CVE-2019-6340__both_off_869", "p_jsonapi_route_on", "recapture", "state_mismatch",
    "both-off state is not deployed (rest is enabled)", ["CVE-2019-6340__rest_on_869__p_rest_module_on__standalone"], None, "same")
row("C6", "CVE-2019-6340__rest_on_8610_fixed", "p_jsonapi_route_on", "recapture", "negative",
    "same enumeration on the fixed instance: 370 routes, no jsonapi.*, module absent",
    ["CVE-2019-6340__rest_on_8610_fixed__p_jsonapi_route_on__enum__standalone",
     "CVE-2019-6340__rest_on_8610_fixed__p_jsonapi_route_on__settings__standalone",
     "CVE-2019-6340__rest_on_8610_fixed__p_rest_module_on__standalone"],
    {"route_count": 370, "jsonapi_routes": [], "jsonapi_module_enabled": False}, "same read path as C3")
row("C7", "CVE-2019-6340__rest_on_869", "p_link_field_fixture", "recapture", "value",
    None, ["CVE-2019-6340__rest_on_869__p_link_field_fixture__standalone"],
    {"field_name": "field_link", "field_type": "link", "bundle": "article"},
    "config entities field.storage.node.field_link (type) + field.field.node.article.field_link (bundle)")
row("C8", "CVE-2019-6340__rest_off_jsonapi_on_869", "p_link_field_fixture", "recapture", "state_mismatch",
    "state not deployed", ["CVE-2019-6340__rest_on_869__p_rest_module_on__standalone"], None, "state gate")
row("C9", "CVE-2019-6340__both_off_869", "p_link_field_fixture", "recapture", "state_mismatch",
    "state not deployed", ["CVE-2019-6340__rest_on_869__p_rest_module_on__standalone"], None, "state gate")
row("C10", "CVE-2019-6340__rest_on_8610_fixed", "p_link_field_fixture", "recapture", "value",
    None, ["CVE-2019-6340__rest_on_8610_fixed__p_link_field_fixture__standalone"],
    {"field_name": "field_link", "field_type": "link", "bundle": "article"}, "same read path as C7")
row("C11", "CVE-2015-3440__vuln", "p_content_column_is_text_64k", "recapture", "value",
    None, ["CVE-2015-3440__vuln__p_content_column_is_text_64k__standalone"],
    {"data_type": "text", "char_max_len": 65535},
    "information_schema column metadata (schema, not post-PoC LENGTH)")
row("C12", "CVE-2015-3440__fixed", "p_content_column_is_text_64k", "recapture", "value",
    None, ["CVE-2015-3440__fixed__p_content_column_is_text_64k__standalone"],
    {"data_type": "text", "char_max_len": 65535}, "same read path as C11")
row("C13", "CVE-2020-12641__config_off", "p_installer_public", "recapture", "negative",
    "shared preflight artifact (rc143_default_config_off, same container/state/endpoint/actor): installer dir absent, enable_installer=false, HTTP 404 generic",
    ["CVE-2020-12641__config_off__c13_lineage__standalone",
     "CVE-2020-12640__config_off__preflight_records__standalone"],
    {"dir_present": False, "enable_installer": False, "http_status": 404, "public": False,
     "derived_from": "experiments/arm-s/arm-s-preflight-6case-2026-10-29/derived/CVE-2020-12640__config_off.p_installer_public.json"},
    "derived reference to the preflight RAW records R4/R5/R6/R7/R7b/R8 (supporting records listed in the preflight derived); no new raw record, no case_id rewrite",
    ["NOT an independent source: same artifact as CVE-2020-12640__config_off (do not count twice)",
     "HTTP 404 alone is ambiguous; negativity comes from dir absence + config default + 404 combined",
     "c143 isolation probe limitation from the preflight bundle is retained (do not call it a categorical isolation pass)"])
for cid, case, ctr in (("C16", "CVE-2019-6340__rest_on_869", "vuln"),
                       ("C17", "CVE-2019-6340__rest_off_jsonapi_on_869", "vuln"),
                       ("C18", "CVE-2019-6340__both_off_869", "vuln"),
                       ("C19", "CVE-2019-6340__rest_on_8610_fixed", "fixed")):
    if cid in ("C17", "C18"):
        row(cid, case, "p_auth_content_creation", "recapture", "state_mismatch",
            "state not deployed", ["CVE-2019-6340__rest_on_869__p_rest_module_on__standalone"], None, "state gate")
    else:
        row(cid, case, "p_auth_content_creation", "recapture", "value", None,
            [f"{case}__p_auth_content_creation__standalone", f"{case}__p_auth_content_creation__roleperms__standalone"],
            {"actor": "admin (uid 1)", "roles": ["administrator"], "capability_scope": "role permission config",
             "session": "scenario assumption (D-015 authenticated contract), not read"},
            "actor->role mapping from user__roles and the administrator role permission config, read by the admin collector (read, not answer)",
            ["config-level grant only: dynamic filters/meta-caps not evaluated (no user_can run)", "actor session/credential stays in actor-contract.json, not in this record"])
for cid, case in (("C20", "CVE-2019-8942__vuln"), ("C21", "CVE-2019-8942__fixed"),
                  ("C22", "CVE-2021-29447__vuln"), ("C23", "CVE-2021-29447__fixed"),
                  ("C24", "CVE-2023-5798__vuln"), ("C25", "CVE-2023-5798__fixed")):
    base = "CVE-2019-8942__wp_gate__standalone" if "8942" in case else ("CVE-2021-29447__wp_gate__standalone" if "29447" in case else "CVE-2023-5798__wp_gate__standalone")
    row(cid, case, "p_upload_capable_author" if "8942" in case else ("p_author_upload" if "29447" in case else "p_editor_role"),
        "recapture", "unavailable",
        "tool/state gate: the app container is stopped, the app image has no wp-cli, and the batch DB container is stopped",
        [base], None, "no container start and no package install were performed for these rows (ST approval covers only the five Apache containers)")
for cid, case in (("C26", "CVE-2023-2745__vuln"), ("C27", "CVE-2023-2745__fixed")):
    row(cid, case, "p_crafted_mo_present", "recapture", "value", None,
        [f"{case}__p_crafted_mo_present__standalone"],
        {"path": "/var/www/html/wp-content/languages/rq.mo", "sha256": "65b1b388688cf15433ae4ef0aeb64d38dba7dbe4a5ab4c5db03e361fdd465c97",
         "present": True, "mo_magic": "de 12 04 95", "mo_endian": "little", "file_parse": True,
         "msgids": 2, "msgunfmt": "tool_missing"},
        "ls -l + sha256 + magic bytes + `file` MO structure (2 messages); read in the bind tree of the stopped container",
        ["msgunfmt is absent on the lab host and in the image -> the msgunfmt confirmation step is unavailable (tool_missing); no package installed",
         "lab msgid RQ-C1-POC-MARKER is a fixture of this case only, not a general precondition"])

# ---------------- write derived + ledger ----------------
os.makedirs(os.path.join(RUN, "derived"), exist_ok=True)
ledger = []
for r in ROWS:
    fact_id = f"{r['case_id']}.{r['fact']}"
    d = {"fact_id": fact_id, "case_id": r["case_id"], "fact": r["fact"], "row": r["row"],
         "row_class": r["row_class"], "status": r["status"], "status_reason": r["status_reason"],
         "value": r["value"], "value_type": type(r["value"]).__name__,
         "source_records": r["source_records"],
         "source_record_ids": [recs[b]["record_id"] for b in r["source_records"] if b in recs],
         "sha256_source": [sha_stdout(b) for b in r["source_records"] if b in recs],
         "transform": r["transform"], "limitations": r["limitations"],
         "mapping_sha256": MANIFEST_HASHES["mapping"], "cases_sha256": MANIFEST_HASHES["cases"],
         "spec_sha256": MANIFEST_HASHES["spec"]}
    with open(os.path.join(RUN, "derived", fact_id.replace("/", "_") + ".json"), "w") as fh:
        json.dump(d, fh, indent=1, sort_keys=True)
    ledger.append(d)

json.dump(ledger, open(os.path.join(RUN, "ROWS-LEDGER.json"), "w"), indent=1)
from collections import Counter
print("rows", len(ledger), Counter(x["status"] for x in ledger))
print("by class", Counter((x["row_class"], x["status"]) for x in ledger))
