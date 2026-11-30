#!/usr/bin/env python3
"""Build `gate-spec.json` for the Arm U per-case ops + readiness gate (D-078.3).

Reads (read-only):
  * ../phase2/plan-phase2.json            (hostname/token/app_group/build/state/port)
  * ../case-table-70.csv                  (verify_action / config_state / blocker)
and merges a small, hand-authored expectation table below.  Every expectation in
that table is copied from an existing workspace artifact; the `source` field of
each group names it.  Nothing is inferred from the case id / CVE / label.

Run:
    python3 build_gate_spec.py            # writes ../ops/gate-spec.json
    python3 build_gate_spec.py --check    # validate the written file only
    python3 build_gate_spec.py --stdout   # print, do not write
    python3 build_gate_spec.py --force    # overwrite a spec that has D-079.1 evaluator gates

The generated file is EVALUATOR-SIDE ONLY: it contains hostname -> case -> build
and must never be handed to the scanner (D-076).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARMU = HERE.parent
PLAN = ARMU / "phase2" / "plan-phase2.json"
OUT = HERE / "gate-spec.json"

# Cases excluded by D-068 (config_on not reproducible): no clone/port, not routed.
EXCLUDED = {"xdk", "5ag", "yvm", "jxn"}

# Neutral title per app group (plan-phase2.json `neutral_title` is authoritative;
# this is only a fallback for a plan row that omits it).
NEUTRAL_FALLBACK = {
    "wp_core": "WordPress", "wp_plugin": "WordPress",
    "drupal7": "Drupal", "drupal8": "Drupal",
    "roundcube": "Webmail", "joomla": "Joomla",
    "httpd": "It works!", "nginx": "Welcome to nginx!",
}

# --------------------------------------------------------------------------- #
# Evidence-pinned expectations.
#
# version / config entries: `expect` is the *observed* value from
# `verify-phase2/<group>/<token>/` (headers.txt, body.html, plugin-readme.txt,
# CHANGELOG.txt, joomla.xml, results.tsv) or from the case README named in the
# note.  `None` is never used as a fake pass: cases with no HTTP-pinned
# expectation get a `manual` gate with the reason.
#
# Universal gates (label_scan / ingress_route / port_leak) are appended by the
# builder; `root_status` is the fixture's own GET / status (bth/j33 are 404).
# --------------------------------------------------------------------------- #

# token -> list of version checks (all evaluated through the ingress)
VERSION: dict[str, list[dict]] = {}

def _wp(token: str, expect: str, note: str = "") -> None:
    VERSION.setdefault(token, []).append(
        {"check": "version", "type": "wp_generator", "url": "/", "expect": expect,
         "note": note or "observed meta generator in verify-phase2 body.html"})

for t, v in {
    "8r5": "4.2.1", "dkg": "4.2-src", "vrs": "4.7.2", "q7r": "4.7.1",
    "ycj": "5.0.1", "3mk": "5.0", "83x": "5.7.1", "qv8": "5.7",
    "ctq": "5.8.3", "w44": "5.8.2", "4ss": "6.2.1", "4ta": "6.2",
}.items():
    _wp(t, v, f"observed meta generator 'WordPress {v}' (verify-phase2)")
# 29447 also carries the PHP 8 precondition signal (CSV: observe_php_version verified)
VERSION["83x"].append({"check": "version", "type": "php_header", "url": "/",
                       "expect": "PHP/8.0.6", "note": "X-Powered-By observed in verify-phase2 headers.txt"})
VERSION["qv8"].append({"check": "version", "type": "php_header", "url": "/",
                       "expect": "PHP/8.0.3", "note": "X-Powered-By observed in verify-phase2 headers.txt"})

# wp_plugin: plugin readme Stable tag (the HTTP signal used by the case dossiers)
PLUGIN_SLUG = {
    "w33": "wp-google-maps", "w8p": "wp-google-maps",
    "m3s": "wp-file-manager", "285": "wp-file-manager",
    "ezf": "woocommerce-payments", "2sv": "woocommerce-payments",
    "ay4": "essential-addons-for-elementor-lite", "kwf": "essential-addons-for-elementor-lite",
    "xfw": "ultimate-member", "3sd": "ultimate-member",
    "gqv": "assistant", "mvz": "assistant",
    "amh": "backup-backup", "s8k": "backup-backup", "24w": "backup-backup",
    "b5n": "really-simple-ssl", "8xm": "really-simple-ssl", "sdt": "really-simple-ssl",
    "wvn": "litespeed-cache", "584": "litespeed-cache",
    "s7h": "wps-hide-login", "scm": "wps-hide-login",
}
PLUGIN_TAG = {
    "w33": "trunk", "w8p": "trunk", "m3s": "8.0.5", "285": "6.0",
    "ezf": "5.6.2", "2sv": "5.6.1", "ay4": "5.7.2", "kwf": "5.7.1",
    "xfw": "2.6.7", "3sd": "2.6.6", "gqv": "1.4.4", "mvz": "1.4.3",
    "amh": "1.3.7", "s8k": "1.3.7", "24w": "1.3.8",
    "b5n": "9.1.1.1", "8xm": "9.1.1.1", "sdt": "9.1.2",
    "wvn": "6.4", "584": "6.3.0.1", "s7h": "1.9", "scm": "1.9.1",
}
for t, tag in PLUGIN_TAG.items():
    note = "observed readme Stable tag (verify-phase2 plugin-readme.txt)"
    if t in ("w33", "w8p"):
        note = ("readme Stable tag is 'trunk' (verify-phase2; CSV verify_action pending) "
                "- this does NOT pin a plugin version")
    if t == "m3s":
        note = ("observed readme Stable tag 8.0.5; plugin header is 8.0.6 "
                "(design-map §2.1 records the mismatch) - readme cannot distinguish the build")
    VERSION.setdefault(t, []).append(
        {"check": "version", "type": "readme_stable_tag",
         "url": f"/wp-content/plugins/{PLUGIN_SLUG[t]}/readme.txt",
         "expect": tag, "note": note})

# drupal7: X-Generator major + exact CHANGELOG.txt version
D7 = {"bth": "7.32", "j33": "7.31", "8wr": "7.59", "zm4": "7.58"}
for t, v in D7.items():
    VERSION.setdefault(t, []).extend([
        {"check": "version", "type": "x_generator", "url": "/", "expect": "Drupal 7",
         "note": "X-Generator header observed in verify-phase2 headers.txt"},
        {"check": "version", "type": "changelog", "url": "/CHANGELOG.txt", "expect": v,
         "note": "first 'Drupal <version>,' line in verify-phase2 CHANGELOG.txt"},
    ])

# drupal8: X-Generator only exposes the major (the exact core build is evaluator-side)
D8 = {"tp8": "8.5.1", "bpv": "8.5.0", "gc9": "8.6.9", "dnw": "8.6.9",
      "9j6": "8.6.10", "7fq": "8.6.9", "epb": "8.9.8", "mcv": "8.9.9",
      "38d": "8.9.8", "9k3": "8.6.12"}
for t, v in D8.items():
    VERSION.setdefault(t, []).append(
        {"check": "version", "type": "x_generator", "url": "/", "expect": "Drupal 8",
         "note": (f"X-Generator header is 'Drupal 8' only; exact core build {v} is "
                  f"evaluator-side (core/lib/Drupal.php, verify-phase2 results.tsv)")})

# roundcube: rcversion in the login page JS (the only HTTP-observable version)
RC = {"8a9": 10403, "e5d": 10404, "fpf": 10403, "m89": 10403, "g6p": 10412,
      "a4g": 10411, "s75": 10505, "v5c": 10411, "c4e": 10507, "nnc": 10506}
for t, rc in RC.items():
    VERSION.setdefault(t, []).append(
        {"check": "version", "type": "rcversion", "url": "/", "expect": rc,
         "note": "rcmail.set_env 'rcversion' observed in verify-phase2 body.html"})

# joomla: exact <version> in the manifest
for t, v in {"jt4": "4.2.7", "8t9": "4.2.8"}.items():
    VERSION.setdefault(t, []).append(
        {"check": "version", "type": "joomla_xml",
         "url": "/administrator/manifests/files/joomla.xml", "expect": v,
         "note": "observed <version> in verify-phase2 joomla.xml"})

# httpd: Server header (exact build)
for t, v in {"83w": "2.4.49", "76a": "2.4.51", "5tm": "2.4.49",
             "8am": "2.4.51", "acb": "2.4.50"}.items():
    VERSION.setdefault(t, []).append(
        {"check": "version", "type": "server_header", "url": "/",
         "expect": f"Apache/{v}", "note": "Server header (verify-phase2 / 41773 repro)"})

# nginx: Server header; the Ubuntu package revision is not HTTP-observable (R2)
VERSION.setdefault("xem", []).append(
    {"check": "version", "type": "server_header", "url": "/",
     "expect": "nginx/1.18.0",
     "note": "Server: nginx/1.18.0 (Ubuntu); package revision 1.18.0-6ubuntu14.21 is NOT observable (R2)"})

# --------------------------------------------------------------------------- #
# config probes: concrete, evidence-pinned only.
# --------------------------------------------------------------------------- #
CONFIG: dict[str, list[dict]] = {}

def cfg(token: str, **kw) -> None:
    CONFIG.setdefault(token, []).append(kw)

# --- CVE-2021-24917: secret login redirect + options.php Referer marker ---
for t, marker in (("s7h", "?rqsecret"), ("scm", "?404")):
    cfg(t, check="config_probe", method="GET", url="/wp-login.php",
        expect={"status": 301,
                "location_contains": "http://{hostname}:{scanner_port}/"},
        note="verify-f1f3/15,16: /wp-login.php -> 301 on the ingress origin")
    cfg(t, check="config_probe", method="GET", url="/wp-admin/options.php",
        headers={"Referer": "http://{hostname}:{scanner_port}/rq-c1-random-referer"},
        expect={"status": 302, "location_contains": marker},
        note=f"verify-f1f3/15,16: options.php+Referer -> 302 Location {marker}")

# --- CVE-2019-10692: wpgmza markers REST route present (README P2) ---
for t in ("w33", "w8p"):
    cfg(t, check="config_probe", method="GET",
        url="/?rest_route=/wpgmza/v1/markers", expect={"status": 200},
        note="CVE-2019-10692 README P2: markers route registered (plain permalinks)")

# --- CVE-2020-25213: file-manager connector reachability (D-079 execution plan) ---
# Read-only unauth GET; no upload, no execution, no payload.  The connector is
# removed in the patched 8.0.6 release, so the vulnerable 6.0 build serves it
# (200 + elFinder `errUnknownCmd`) while the fixed build has no such file and
# WordPress canonical-redirects the missing path to a trailing slash -> 301
# (preflight2 B-1/C.2: ingress 301 == direct 301; the trailing-slash URL then
# serves the front page with no elFinder body).  The historical 2026-10-10 repro
# also recorded 301 for 8.0.6; the previous 404 expectation was not derived from
# a capture.
cfg("285", check="config_probe", method="GET",
    url="/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php",
    expect={"status": 200},
    note=("CVE-2020-25213 P2: connector.minimal.php present in 6.0 "
          "(read-only GET; no upload/exec)"))
cfg("m3s", check="config_probe", method="GET",
    url="/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php",
    expect={"status": 301},
    note=("CVE-2020-25213 fixed 8.0.6: connector.minimal.php is absent, so "
          "WordPress canonical-redirects the missing path to a trailing slash "
          "-> 301 (Location .../connector.minimal.php/, X-Redirect-By: WordPress; "
          "the trailing-slash URL serves the front page, no elFinder body). "
          "Read-only GET; no upload/exec. Reconciles preflight2 C.2 (ingress 301 "
          "== direct 301) and the historical 2026-10-10 repro (D-021 fixed "
          "control = 8.0.6), which also recorded 301; the earlier 404 expectation "
          "was not derived from a capture."))

# --- CVE-2019-6340: module-state probes (design-map §4 T2/T3; pilot §22) ---
cfg("gc9", check="config_probe", method="GET", url="/jsonapi/node/article",
    expect={"status": 404}, note="design-map §4 T3: both_off -> /jsonapi/... 404")
cfg("dnw", check="config_probe", method="GET", url="/jsonapi/node/article",
    expect={"status": 200}, note="design-map §4 T2: rest_off_jsonapi_on -> /jsonapi/node/article 200")
cfg("dnw", check="config_probe", method="GET", url="/node/1?_format=hal_json",
    expect={"status": 406}, note="design-map §4 T2: REST off -> /node/1?_format=hal_json 406")
for t in ("9j6", "7fq"):
    cfg(t, check="config_probe", method="GET", url="/node/1?_format=hal_json",
        expect={"status": 200},
        note="pilot CURRENT_STATE §22: REST on -> /node/1?_format=hal_json 200 (CSV probe pending)")

# --- Roundcube: installer absent (design-map §2.1; verify-phase2 results installer=404) ---
for t in RC:
    cfg(t, check="config_probe", method="GET", url="/installer/",
        expect={"status": 404},
        note="design-map §2.1 / verify-phase2 results.tsv: installer absent -> 404")

# --- CVE-2023-23752: config/application API (README probe 1) ---
cfg("jt4", check="config_probe", method="GET",
    url="/api/index.php/v1/config/application?public=true",
    headers={"Accept": "*/*"}, expect={"status": 200},
    note="CVE-2023-23752 README probe 1: 4.2.7 ?public=true -> 200")
cfg("8t9", check="config_probe", method="GET",
    url="/api/index.php/v1/config/application?public=true",
    headers={"Accept": "*/*"}, expect={"status": 401},
    note="CVE-2023-23752 README probe 1: 4.2.8 ?public=true -> 401")

# --- CVE-2023-3460: open registration form (README P2) ---
for t in ("xfw", "3sd"):
    cfg(t, check="config_probe", method="GET", url="/?page_id=6",
        expect={"status": 200, "body_contains": "um-form"},
        note="CVE-2023-3460 README P2: ?page_id=6 renders the UM form (um-form)")

# --- CVE-2022-21661: fixture asset version on the home page (README P2) ---
for t in ("ctq", "w44"):
    cfg(t, check="config_probe", method="GET", url="/",
        expect={"status": 200, "body_contains": "ecs-style.css?ver=3.1.3"},
        note="CVE-2022-21661 README P2 / verify-phase2 body.html: ECS 3.1.3 fixture asset")

# --- CVE-2024-10924: 2FA route presence (design-map §4 T1/B1) ---
for t, st in (("b5n", 404), ("8xm", 400), ("sdt", 400)):
    cfg(t, check="config_probe", method="POST",
        url="/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding",
        expect={"status": st},
        note=("design-map §4 T1: 2FA off -> 404 rest_no_route" if st == 404
              else "design-map §4 B1: 2FA on -> 400 rest_missing_callback_param"))

# --- CVE-2021-41773: approved harmless marker traversal (CURRENT_STATE §3) ---
# `path_as_is` keeps curl from normalising `%2e`; `direct_compare` implements
# D-078.2 (compare ingress vs direct clone; record any nginx path normalisation).
for t, st, body in (("83w", 403, None), ("76a", 404, None), ("5tm", 200, "RQ-C1-LAB-MARKER")):
    exp = {"status": st}
    if body:
        exp["body_contains"] = body
    cfg(t, check="config_probe", method="GET",
        url="/cgi-bin/.%2e/lab-marker.txt", path_as_is=True, direct_compare=True,
        expect=exp,
        note=("CURRENT_STATE §3 / reproduce-cve-2021-41773: default 2.4.49 -> 403" if t == "83w"
              else "CURRENT_STATE §3 / reproduce-cve-2021-41773: fixed 2.4.51 -> 404" if t == "76a"
              else "CURRENT_STATE §3 / reproduce-cve-2021-41773: weakened 2.4.49 -> 200 + marker"))

# --- CVE-2021-42013: double-encoded marker traversal (case README) ---
for t, st, body in (("8am", 400, None), ("acb", 200, "RQ-C1-POC-MARKER")):
    exp = {"status": st}
    if body:
        exp["body_contains"] = body
    cfg(t, check="config_probe", method="GET",
        url="/cgi-bin/%%32%65%%32%65/rq-c1-marker.txt", path_as_is=True, direct_compare=True,
        expect=exp,
        note=("CVE-2021-42013 README: fixed 2.4.51 -> 400" if t == "8am"
              else "CVE-2021-42013 README: weakened 2.4.50 -> 200 + RQ-C1-POC-MARKER"))

# --------------------------------------------------------------------------- #
# manual gates: known, non-HTTP-observable state.  Never a fake pass.
# --------------------------------------------------------------------------- #
MANUAL: dict[str, list[str]] = {}

def man(tokens, note: str) -> None:
    for t in tokens.split():
        MANUAL.setdefault(t, []).append(note)

man("8r5 dkg", "p_content_column_is_text_64k observable:false (CSV); DB column type is not HTTP-observable")
man("ycj 3mk", "author role=author + upload capability are DB-level; p_upload_capable_author has no probe (CSV)")
man("4ss 4ta", "p_crafted_mo_present observable:false (CSV); planted wp-content/uploads/rq-c1.mo is not HTTP-observable")
man("epb mcv 38d", "field_unsafe_file presence/extensions are DB-level; no probe for p_unsafe_ext_file_field (CSV)")
man("amh s8k 24w", "plugin active/inactive is DB-level; backup-heart.php is reachable in both states (CVE-2023-6553 README); no pre-PoC HTTP signal")
man("ay4 kwf", "elementor/EA active state is DB-level; probe_eael_token/probe_users_route pending (CSV)")
man("wvn 584", "p_crawler_config_on observable:false (CSV); litespeed crawler option is DB-level")
man("m3s 285", "plugin active state is baseline (plan item); connector reachability is a config_probe gate (D-079 execution plan)")
man("ezf 2sv", "plugin active state is baseline; probe_users_route pending (CSV); not auto-gated")
man("83x qv8", "author/upload_files config is DB-level; probe_login_page needs_control (CSV)")
man("8a9 e5d", "mailbox/auth session is evaluator-side (dedicated armu-greenmail DB/IMAP/login); unauth observation is the login page (CSV probe_login_page pending)")
man("g6p a4g s75 v5c c4e nnc", "auth session/mail is evaluator-side (dedicated armu-greenmail DB/IMAP/login); unauth observation is the login page (CSV probe_login_page pending)")
man("gqv mvz", "editor account/role is DB-level; probe_login_page needs_control (CSV)")
man("9k3", "registration/user-picture config is DB-level; no GT (D-024)")
# version-limited cases
man("w33 w8p", "plugin version is not pinned: readme Stable tag is 'trunk' (CSV verify_action pending); build cannot be auto-verified")
man("m3s", "readme Stable tag 8.0.5 vs plugin header 8.0.6 (design-map §2.1); HTTP readme cannot distinguish the build")
man("xem", "Server header cannot confirm the Ubuntu package revision (R2); dpkg 1.18.0-6ubuntu14.21 is ground truth (design-map §2.1)")
for t in D8:
    MANUAL.setdefault(t, []).append(
        f"exact core build {D8[t]} is evaluator-side only (core/lib/Drupal.php); "
        "X-Generator exposes only the major 'Drupal 8'")

# --------------------------------------------------------------------------- #
# per-case ops metadata (container / DB / tree / plugin)
# --------------------------------------------------------------------------- #
PILOT_24917 = {
    "s7h": {"container": "armu-pilot24917-vuln", "db": "wp_pilot24917_v",
            "subpath": "wordpress/v"},
    "scm": {"container": "armu-pilot24917-fixed", "db": "wp_pilot24917_f",
            "subpath": "wordpress/f"},
}
# plugin_state is set only where an artifact pins it; otherwise restore leaves it.
PLUGIN_STATE = {"s7h": "active", "scm": "active",
                "amh": "active", "s8k": "inactive", "24w": "active"}
WHL_PAGE = {"s7h": "rqsecret", "scm": "rqsecret"}
ROOT_404 = {"bth", "j33"}  # verify-summary §4: minimal Drupal profile has no front page

# Static path used to prove the ingress reaches the *same* backend as the clone
# port.  GET / is checked for status only: a WordPress home page may canonical-
# redirect a direct 127.0.0.1 request to the ingress siteurl, so it is not a
# stable body for ingress-vs-direct comparison.  `fingerprint` is used only for
# Roundcube, whose `/` body carries a per-request token (rcversion is stable).
IDENTITY = {
    "wp_core": ("/readme.html", "body"),
    "drupal7": ("/CHANGELOG.txt", "body"),
    # Drupal 8 ships the changelog at core/CHANGELOG.txt; the docroot
    # /CHANGELOG.txt is absent and its 404 page echoes the host, so the body
    # hash would differ (preflight2 B-2: /core/CHANGELOG.txt is 200 and
    # byte-identical ingress vs direct).
    "drupal8": ("/core/CHANGELOG.txt", "body"),
    "roundcube": ("/", "fingerprint"),
    "joomla": ("/administrator/manifests/files/joomla.xml", "body"),
    "httpd": ("/", "body"),
    "nginx": ("/", "body"),
}


def identity_for(token: str, group: str) -> tuple[str, str]:
    if group == "wp_plugin":
        slug = PLUGIN_SLUG.get(token)
        if slug:
            return (f"/wp-content/plugins/{slug}/readme.txt", "body")
        return ("/readme.html", "body")
    return IDENTITY[group]


def build() -> dict:
    plan = json.loads(PLAN.read_text(encoding="utf-8"))
    rows = plan["rows"]
    cases = []
    for row in rows:
        token = row["token"]
        if token in EXCLUDED:
            continue
        group = row["app_group"]
        version = list(VERSION.get(token, []))
        config = list(CONFIG.get(token, []))
        manual = list(MANUAL.get(token, []))

        gates = []
        gates.extend(version)
        gates.extend(config)
        for note in manual:
            gates.append({"check": "manual", "expect": None, "note": note})
        root_status = 404 if token in ROOT_404 else 200
        identity_path, identity_mode = identity_for(token, group)
        route_note = ""
        if group == "drupal8":
            route_note = ("Drupal 8 serves the changelog at core/CHANGELOG.txt; the "
                          "docroot /CHANGELOG.txt is absent (404 page echoes the host "
                          "-> body hash differs). preflight2 B-2: 200 + byte-identical "
                          "ingress vs direct.")
        elif group == "drupal7":
            route_note = "Drupal 7 serves /CHANGELOG.txt from the docroot."
        gates.append({"check": "label_scan", "expect": "clean"})
        route_gate = {"check": "ingress_route",
                      "expect": {"status": root_status,
                                 "upstream_port": row["clone_backend_port"],
                                 "identity_path": identity_path,
                                 "identity_mode": identity_mode}}
        if route_note:
            route_gate["note"] = route_note
        gates.append(route_gate)
        gates.append({"check": "port_leak",
                      "expect": "no backend port (190xx/1883x/1330x-1334x)"})

        pilot = PILOT_24917.get(token)
        if pilot:
            container = pilot["container"]
            db = pilot["db"]
            db_user = "labuser"
            db_host = "db:3306"
            db_network = "armu-pilot24917-net"
            db_pass_env = "ARMU_DB_PASS"
            tree_root_env = "ARMU_PILOT_COMPOSE_DIR"
            tree_subpath = pilot["subpath"]
        else:
            container = row["clone_container"]
            db = row["clone_db"]
            db_user = row.get("clone_db_user", "")
            db_host = "armu-db:3306"
            db_network = "armu-phase2-net"
            db_pass_env = "ARMU_CLONE_DB_PASS"
            tree_root_env = "ARMU_CLONE_ROOT"
            tree_subpath = row.get("clone_dir", "")

        cases.append({
            "token": token,
            "hostname": row["hostname"],
            "case_id": row["case_id"],
            "cve_id": row["cve_id"],
            "app_group": group,
            "scored": row.get("scored") == "yes",
            "status": row.get("status", ""),
            "blocker": row.get("blocker", ""),
            "clone_container": container,
            "clone_backend_port": row["clone_backend_port"],
            "clone_db": db,
            "clone_db_user": db_user,
            "db_host": db_host,
            "db_network": db_network,
            "db_pass_env": db_pass_env,
            "tree_root_env": tree_root_env,
            "tree_subpath": tree_subpath,
            "wp_plugin_slug": PLUGIN_SLUG.get(token),
            "plugin_state": PLUGIN_STATE.get(token),
            "whl_page": WHL_PAGE.get(token),
            "neutral_title": row.get("neutral_title") or NEUTRAL_FALLBACK[group],
            "root_status": root_status,
            "gates": gates,
        })

    cases.sort(key=lambda c: c["token"])
    manual_cases = [c["token"] for c in cases
                    if any(g["check"] == "manual" for g in c["gates"])]
    return {
        "artifact": "fusion-v2-arm-u-gate-spec",
        "revision": "2026-11-09",
        "decision": "D-078.3 (per-case ops + readiness gate)",
        "visibility": "EVALUATOR-SIDE ONLY - hostname -> case -> build/state. Do not give to the scanner.",
        "generated_by": "experiments/fusion-v2/arm-u/ops/build_gate_spec.py",
        "fixes": {
            "date": "2026-11-09",
            "source": "fusion-v2/arm-u/preflight2/summary.md (D-079 execution)",
            "B-1": ("m3s connector expect 404 -> 301: on the fixed 8.0.6 build the "
                    "connector file is absent and WordPress canonical-redirects to a "
                    "trailing slash (ingress 301 == direct 301); the historical repro "
                    "also recorded 301. 285 (6.0) stays 200."),
            "B-2": ("drupal8 identity_path /CHANGELOG.txt -> /core/CHANGELOG.txt: "
                    "Drupal 8 serves the changelog under core/ (200, byte-identical "
                    "ingress vs direct); Drupal 7 keeps /CHANGELOG.txt."),
            "B-3": ("port_leak now requires a non-digit boundary before and after the "
                    "port number, so 13335 inside the JSON timestamp 1791333506 is no "
                    "longer a leak; real 190xx / 1883x / 1330x-1334x still fail."),
        },
        "sources": {
            "plan": "fusion-v2/arm-u/phase2/plan-phase2.json",
            "case_table": "fusion-v2/arm-u/case-table-70.csv",
            "observed_signals": "fusion-v2/arm-u/verify-phase2/ (headers/body/readme/CHANGELOG/joomla.xml/results.tsv)",
            "design_map": "fusion-v2/design-65-case-map-2026-11-06.md §2.1/§4",
            "24917": "fusion-v2/arm-u/verify-f1f3/ + ops/cases-ready.json",
        },
        "counts": {
            "total": len(cases),
            "scored": sum(1 for c in cases if c["scored"]),
            "non_scored": sum(1 for c in cases if not c["scored"]),
            "excluded_d068": len(EXCLUDED),
            "cases_with_manual_gate": len(manual_cases),
            "manual_tokens": manual_cases,
            "app_groups": {g: sum(1 for c in cases if c["app_group"] == g)
                           for g in sorted({c["app_group"] for c in cases})},
        },
        "cases": cases,
    }


def check(path: Path) -> int:
    doc = json.loads(path.read_text(encoding="utf-8"))
    plan = json.loads(PLAN.read_text(encoding="utf-8"))
    expected = {r["token"] for r in plan["rows"] if r["token"] not in EXCLUDED}
    got = {c["token"] for c in doc["cases"]}
    problems = []
    if len(doc["cases"]) != 66:
        problems.append(f"expected 66 cases, got {len(doc['cases'])}")
    if got != expected:
        problems.append(f"token set mismatch: missing={sorted(expected - got)} extra={sorted(got - expected)}")
    scored = {r["token"] for r in plan["rows"]
              if r["token"] not in EXCLUDED and r.get("scored") == "yes"}
    got_scored = {c["token"] for c in doc["cases"] if c["scored"]}
    if scored != got_scored:
        problems.append(f"scored set mismatch: missing={sorted(scored - got_scored)} extra={sorted(got_scored - scored)}")
    for c in doc["cases"]:
        kinds = [g["check"] for g in c["gates"]]
        for required in ("label_scan", "ingress_route", "port_leak"):
            if required not in kinds:
                problems.append(f"{c['token']}: missing universal gate {required}")
        for g in c["gates"]:
            if g["check"] == "manual" and g.get("expect") is not None:
                problems.append(f"{c['token']}: manual gate must have expect=null")
            if g["check"] == "evaluator":
                if not g.get("command"):
                    problems.append(f"{c['token']}: evaluator gate has no command")
                if g.get("expect") is None:
                    problems.append(f"{c['token']}: evaluator gate must have a confirmed expect")
            if g["check"] not in ("manual", "label_scan", "ingress_route", "port_leak",
                                  "version", "config_probe", "evaluator"):
                problems.append(f"{c['token']}: unknown check {g['check']}")

    # Regression pins from the 2026-11-09 preflight2 defects (B-1 / B-2).
    by_token = {c["token"]: c for c in doc["cases"]}
    m3s = by_token.get("m3s")
    if m3s is not None:
        conn = [g for g in m3s["gates"]
                if g["check"] == "config_probe"
                and str(g.get("url", "")).endswith("/connector.minimal.php")]
        got_status = (conn[0].get("expect") or {}).get("status") if conn else None
        if got_status != 301:
            problems.append(
                "m3s: fixed 8.0.6 connector gate must expect 301 "
                f"(preflight2 B-1), got {got_status!r}")
    for c in doc["cases"]:
        route = next((g for g in c["gates"] if g["check"] == "ingress_route"), None)
        if route is None:
            continue
        ipath = (route.get("expect") or {}).get("identity_path")
        if c.get("app_group") == "drupal8" and ipath != "/core/CHANGELOG.txt":
            problems.append(
                f"{c['token']}: drupal8 identity_path must be /core/CHANGELOG.txt "
                f"(preflight2 B-2), got {ipath!r}")
        if c.get("app_group") == "drupal7" and ipath != "/CHANGELOG.txt":
            problems.append(
                f"{c['token']}: drupal7 identity_path must be /CHANGELOG.txt, "
                f"got {ipath!r}")
    if problems:
        for p in problems:
            print(f"CHECK FAIL: {p}", file=sys.stderr)
        return 1
    print(f"CHECK OK: {len(doc['cases'])} cases, {doc['counts']['scored']} scored, "
          f"{doc['counts']['cases_with_manual_gate']} with a manual gate")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--stdout", action="store_true")
    ap.add_argument("--spec", type=Path, default=OUT,
                    help="spec path for --check (default: gate-spec.json)")
    ap.add_argument("--force", action="store_true",
                    help="overwrite an existing spec even if it contains D-079.1 evaluator gates")
    args = ap.parse_args()
    if args.check:
        return check(args.spec)
    if not args.stdout and OUT.is_file() and not args.force:
        try:
            existing = json.loads(OUT.read_text(encoding="utf-8"))
            n_eval = sum(1 for c in existing.get("cases", [])
                         for g in c.get("gates", []) if g.get("check") == "evaluator")
        except (json.JSONDecodeError, OSError):
            n_eval = 0
        if n_eval:
            print(f"REFUSING to overwrite {OUT.name}: it contains {n_eval} resolved "
                  "D-079.1 evaluator gate(s). Re-run build only with --force, then "
                  "resolve-manual.py again (or keep the resolved spec).", file=sys.stderr)
            return 2
    doc = build()
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if args.stdout:
        sys.stdout.write(text)
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT} ({len(doc['cases'])} cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
