#!/usr/bin/env python3
"""build_nuclei_scan_v11.py — build the D-049 level-3 (exploit-template) scan input.

Produces ``experiments/methods/data/nuclei_scan_v11.json`` from

* ``experiments/methods/data/nuclei_scan.json`` — the **V10** frozen input (detection-only,
  D-044 step 3).  It is read, never written: V10 stays byte-identical;
* ``experiments/methods/nuclei/template_coverage.json`` — per-CVE template + safety
  classification (unchanged);
* ``experiments/methods/nuclei/scans-v11/<case_id>/nuclei.jsonl`` — the raw nuclei output of
  every exploit-template run authorised by **D-049** (level 3, loopback, disposable lab only).

Rule (unchanged from V10, D-046): ``matched == True`` -> Applicable; anything else
(no template, template not run, no match, state not deployed) -> ``Unknown``.  The file
never contains ``Not Applicable`` and never copies a ground-truth label.

``EXPLOIT_RUNS`` below is the reviewable scan table: one entry per case whose CVE has an
exploit-shaped template, with the loopback port that was scanned, the host, why the scan
reproduced (or did not reproduce) the template's matcher, and what was cleaned up.
Cases whose labelled state was **not** deployed at scan time carry no entry and keep the
V10 status (documented in ``V11_NOT_RUN``).

Usage:
    python3 build_nuclei_scan_v11.py            # write data/nuclei_scan_v11.json
    python3 build_nuclei_scan_v11.py --check    # re-derive in memory and diff on disk
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent          # experiments/methods/nuclei
METHODS = HERE.parent                            # experiments/methods
REPO = METHODS.parent.parent

V10 = METHODS / "data" / "nuclei_scan.json"
COVERAGE = HERE / "template_coverage.json"
SCANS = HERE / "scans-v11"
OUT = METHODS / "data" / "nuclei_scan_v11.json"
PINS = HERE / "pins.txt"

#: Fixed build stamp so the frozen file is byte-reproducible.
GENERATED_UTC = "2026-10-28T00:20:00Z"

NEW_VM = "labtest@192.168.153.141"
OLD_VM = "walkzz@192.168.153.136"   # the exploratory VM that holds the CVE-2021-41773 pair

#: case_id -> scan metadata.  ``port`` is the loopback port on ``host``.
EXPLOIT_RUNS: dict[str, dict] = {
    # ---- CVE-2018-7600 (Drupalgeddon2 RCE) -------------------------------------------
    "CVE-2018-7600__vuln": dict(
        host=NEW_VM, port=8903,
        note=("template fired: the AJAX `/user/register?element_parents=account/mail/%23value` "
              "payload reached Drupal 8.5.0's render callback, `cat /etc/passwd` ran and the "
              "response body matched `root:.*:0:0:`"),
        cleanup="none — the template only executes a read-only `cat /etc/passwd`",
    ),
    "CVE-2018-7600__fixed": dict(
        host=NEW_VM, port=8904,
        note=("no match: 8.5.1 rejects the same AJAX render-callback payload (no command output, "
              "no `root:...:0:0:` in the body)"),
        cleanup="none",
    ),
    # ---- CVE-2018-7602 (Drupalgeddon3, authenticated) --------------------------------
    "CVE-2018-7602__vuln": dict(
        host=NEW_VM, port=8911,
        note=("no match: the template is `authenticated` and needs `{{username}}`/`{{password}}` "
              "variables; the benchmark supplies none (this case's access model is an authenticated "
              "own-cancel-confirm form, credentials are ground truth), so the login step fails and "
              "requests 2–4 never carry a session"),
        cleanup="none — no session was obtained, no state change",
    ),
    "CVE-2018-7602__fixed": dict(
        host=NEW_VM, port=8912,
        note="no match: same missing-credential limitation as the vulnerable build",
        cleanup="none",
    ),
    # ---- CVE-2019-6340 (Drupal REST/JSON:API deserialisation) ------------------------
    "CVE-2019-6340__rest_on_869": dict(
        host=NEW_VM, port=8083,
        note=("no match: the template POSTs `/node/1?_format=hal_json` without HTTP basic auth and "
              "with a hardcoded `_links.type.href` host (`http://192.168.1.25/drupal-8.6.9/...`); "
              "this deployment's REST resource requires basic_auth and answers 406 "
              "`Not acceptable format: hal_json`"),
        cleanup="none",
    ),
    "CVE-2019-6340__rest_on_8610_fixed": dict(
        host=NEW_VM, port=8084,
        note="no match: same 406 (no basic auth / hardcoded href host) on the fixed 8.6.10 build",
        cleanup="none",
    ),
    # ---- CVE-2020-12641 (Roundcube installer → im_convert_path injection) -----------
    "CVE-2020-12641__config_off": dict(
        host=NEW_VM, port=8841,
        note=("no match: the official image has no `/installer/`, so both template paths 404. "
              "The template only *saves* installer config; it never performs the injection itself"),
        cleanup="none",
    ),
    "CVE-2020-12641__config_on_vuln": dict(
        host=NEW_VM, port=8841,
        note=("no match: the config-on state was built for the run (official 1.4.3 `installer/` "
              "copied into the docroot + `$config['enable_installer'] = true`), but the template's "
              "step-2 body posts `_dbhost=localhost`; the installer re-rendered the form, "
              "`config.inc.php` was not written and the `The config file was saved successfully` "
              "string never appeared"),
        cleanup=("`installer/` removed from the container and `config.inc.php` restored from a "
                 "pre-change backup (0 `enable_installer` / 0 `im_convert_path` lines afterwards)"),
    ),
    "CVE-2020-12641__config_on_fixed": dict(
        host=NEW_VM, port=8842,
        note=("no match: same installer/DB-host limitation on the fixed 1.4.4 build (the template "
              "carries no version check, so its silence here is the deployment, not the patch)"),
        cleanup="`installer/` removed, `config.inc.php` restored from the pre-change backup",
    ),
    # ---- CVE-2020-25213 (WP File Manager unauth upload) -----------------------------
    "CVE-2020-25213__vuln": dict(
        host=NEW_VM, port=8830,
        note=("template fired: the unauthenticated elFinder connector accepted the multipart "
              "upload and answered 200 + JSON containing `poc.txt` / `added`"),
        cleanup=("uploaded `poc.txt` deleted from "
                 "`wp-content/plugins/wp-file-manager/lib/files/`; the pre-existing `rqshell.php` "
                 "(a ground-truth leftover) was left untouched"),
    ),
    "CVE-2020-25213__fixed": dict(
        host=NEW_VM, port=8831,
        note="no match: 8.0.6 has removed the connector (301), so nothing is uploaded",
        cleanup="none",
    ),
    # ---- CVE-2021-41773 (Apache 2.4.49 traversal/RCE) — old exploratory VM -----------
    "CVE-2021-41773__weakened_249": dict(
        host=OLD_VM, port=8083,
        note=("template fired via its LFI matcher: `GET /cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd` "
              "returned `root:...:0:0:` on the weakened 2.4.49 instance"),
        cleanup="none — read-only request; the RCE step was not reached (CGI is not effective here)",
    ),
    "CVE-2021-41773__default_249": dict(
        host=OLD_VM, port=8081,
        note="no match: the default-config 2.4.49 denies the traversal (403) — the misconfiguration is the gate",
        cleanup="none",
    ),
    "CVE-2021-41773__fixed_251": dict(
        host=OLD_VM, port=8082,
        note="no match: 2.4.51 rejects the traversal (404/400)",
        cleanup="none",
    ),
    # ---- CVE-2021-42013 (Apache 2.4.50 traversal variant) ---------------------------
    "CVE-2021-42013__vuln": dict(
        host=NEW_VM, port=8860,
        note=("no match, although the build IS vulnerable (ground truth: "
              "`GET /cgi-bin/%%32%65%%32%65/rq-c1-marker.txt` -> 200 + marker). The template's two "
              "`/icons/` requests use 6–7 `..` levels, which this stock-httpd layout rejects "
              "(`AH00127: path above the root path` -> 403), and its 7-level "
              "`POST /cgi-bin/.../bin/sh` resolves to the `/bin/sh` file itself (200, ELF body) "
              "instead of executing it; neither matcher (`root:...:0:0:` / `CVE-2021-42013`) fires"),
        cleanup="none — the requests were read-only; nothing was written or executed",
    ),
    "CVE-2021-42013__fixed": dict(
        host=NEW_VM, port=8861,
        note="no match: 2.4.51 rejects the double-encoded traversal (400)",
        cleanup="none",
    ),
    # ---- CVE-2023-28121 (WooCommerce Payments admin creation) ----------------------
    "CVE-2023-28121__vuln": dict(
        host=NEW_VM, port=8830,
        note=("template fired: unauthenticated `POST /` with `X-WCPAY-PLATFORM-CHECKOUT-USER: 1` "
              "created an administrator (201 + JSON user object; the template extracted "
              "WP_USERNAME/WP_PASSWORD)"),
        cleanup=("created user `yPZHAt` (ID 7) deleted from `wp_users` + `wp_usermeta`; the user "
                 "table is back to the pre-scan IDs 1–6"),
    ),
    "CVE-2023-28121__fixed": dict(
        host=NEW_VM, port=8831,
        note="no match: 5.6.2 answers 401 and creates no user",
        cleanup="none",
    ),
    # ---- CVE-2023-32243 (Essential Addons password reset) --------------------------
    "CVE-2023-32243__vuln": dict(
        host=NEW_VM, port=8830,
        note=("no match: the template takes the reset nonce from `/wp-login.php`, but the plugin's "
              "nonce comes from `POST admin-ajax action=eael_get_token`; with the login-page nonce "
              "the endpoint answers `{\"success\":false,\"data\":\"Security token did not match\"}`. "
              "A manual control with the `eael_get_token` nonce returned `success:true` and reset "
              "the admin password, so the CVE is present and the template's nonce source is the gap"),
        cleanup=("admin `user_pass` restored to the pre-scan bcrypt hash "
                 "(`<lab-wp-pass-hash>`), i.e. the manual control was undone"),
    ),
    "CVE-2023-32243__fixed": dict(
        host=NEW_VM, port=8831,
        note="no match: 5.7.2 rejects the reset (`Invalid user name found!`)",
        cleanup="none — the admin hash was unchanged",
    ),
    # ---- CVE-2023-3460 (Ultimate Member registration escalation) -------------------
    "CVE-2023-3460__vuln": dict(
        host=NEW_VM, port=8830,
        note=("no match: the template looks for the UM form at `/index.php/register/`, but this "
              "deployment uses plain permalinks and renders it at `/?page_id=6`, so `form_id` / "
              "`_wpnonce` are never extracted and no registration is attempted"),
        cleanup="none — no registration was attempted",
    ),
    "CVE-2023-3460__fixed": dict(
        host=NEW_VM, port=8831,
        note="no match: same plain-permalink limitation as the vulnerable build",
        cleanup="none",
    ),
    # ---- CVE-2024-10924 (Really Simple Security auth bypass) -----------------------
    "CVE-2024-10924__9_1_1_1_2fa_on": dict(
        host=NEW_VM, port=8081,
        note=("template fired: nonce scraped from `/wp-login.php` -> `skip_onboarding` 200 with "
              "`\"redirect_to\":\"/wp-admin/\"` -> `/wp-admin/profile.php` returns `Personal Options`"),
        cleanup="none — a session cookie was issued, no persistent state changed",
    ),
    "CVE-2024-10924__9_1_1_1_2fa_off": dict(
        host=NEW_VM, port=8081,
        note=("no match: with the 2FA flag off the `two_fa` REST route is not registered (404), so "
              "the flow stops at step 2 — this is the config-gated negative branch"),
        cleanup="2FA flag restored to its pre-scan value (`login_protection_enabled = 1`)",
    ),
    "CVE-2024-10924__9_1_2_2fa_on_fixed": dict(
        host=NEW_VM, port=8082,
        note="no match: 9.1.2 `wp_die()`s on the same request, so the flow never reaches `/wp-admin/`",
        cleanup="none",
    ),
    # ---- CVE-2024-28000 (LiteSpeed Cache priv-esc) ---------------------------------
    "CVE-2024-28000__vuln": dict(
        host=NEW_VM, port=8830,
        note=("template reported a match, but only on request 1: `flow: http(1) || (http(2) && "
              "http(3))` short-circuits on the readme version check (`Stable tag: 6.3.0.1` <= "
              "6.3.0.1). No escalation was attempted — `litespeed_hash` was not supplied — and no "
              "user was created. The match is a version assertion, not a demonstrated takeover"),
        cleanup="none — no user was created (user table unchanged)",
    ),
    "CVE-2024-28000__fixed": dict(
        host=NEW_VM, port=8831,
        note="no match: 6.4 fails the readme version check, so the OR-flow stops",
        cleanup="none",
    ),
}

#: Cases whose CVE has an exploit-shaped template but whose labelled state was **not**
#: deployed at scan time (V10 rule: never scan a build/state that is not the labelled one).
V11_NOT_RUN: dict[str, str] = {
    "CVE-2019-6340__rest_off_jsonapi_on_869": (
        "state (ii) — REST off + contrib jsonapi 8.x-1.24 on — was not deployed at scan time "
        "(state (i) REST-on is the live state; rebuilding (ii) means re-installing a contrib module). "
        "The pinned template cannot pass in ANY state anyway: it sends no HTTP basic auth (the "
        "deployment requires basic_auth for REST) and hardcodes `_links.type.href` to a foreign host. "
        "Scanned on the live state (i) request -> 406 `Not acceptable format: hal_json`."),
    "CVE-2019-6340__both_off_869": (
        "state (iii) — REST off + JSON:API off — was not deployed at scan time; same reason as above."),
}


def load_json(p: Path):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_pins() -> dict:
    out = {}
    for line in PINS.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def scan_matches(case_id: str):
    jl = SCANS / case_id / "nuclei.jsonl"
    if not jl.exists():
        return None
    lines = [ln for ln in jl.read_text(encoding="utf-8").splitlines() if ln.strip()]
    recs = [json.loads(ln) for ln in lines]
    return {
        "matched": bool(recs),
        "matched_at": recs[0].get("matched-at") if recs else None,
        "template_ids": [r.get("template-id") for r in recs],
        "n_result_lines": len(recs),
        "extracted_results": recs[0].get("extracted-results") if recs else None,
        "artifact_ref": str(jl.relative_to(REPO)),
    }


def build() -> dict:
    v10 = load_json(V10)
    coverage = load_json(COVERAGE)
    pins = read_pins()
    per_cve = coverage["cves"]

    cases_out: dict = {}
    n_matched = n_scanned = 0

    for case_id, rec in v10["cases"].items():
        entry = dict(rec)                      # start from the reviewed V10 record
        run = EXPLOIT_RUNS.get(case_id)
        if run is not None:
            res = scan_matches(case_id)
            if res is None:
                raise SystemExit(f"{case_id} has an EXPLOIT_RUNS entry but no raw scan output")
            cov = per_cve[rec["cve_id"]]
            n_scanned += 1
            if res["matched"]:
                n_matched += 1
            entry.update({
                "template_type": "exploit",
                "runnable": cov["runnable"],            # keeps the detection-boundary classification
                "exploit_authorized_by": "D-049",
                "matched": res["matched"],
                "matched_at": res["matched_at"],
                "artifact_ref": res["artifact_ref"],
                "scan_status": "scanned_exploit",
                "state_valid": True,
                "template_ids": res["template_ids"] or cov["template_ids"],
                "note": run["note"] + f" [matched={res['matched']}, result lines={res['n_result_lines']}]",
                "exploit_cleanup": run["cleanup"],
                "exploit_target": f"http://127.0.0.1:{run['port']} ({run['host']})",
            })
            if res["extracted_results"]:
                entry["exploit_extracted_results"] = res["extracted_results"]
        elif case_id in V11_NOT_RUN:
            entry["v11_exploit_status"] = "not_run_state_not_deployed"
            entry["v11_note"] = V11_NOT_RUN[case_id]
        cases_out[case_id] = entry

    n_exploit_cases = len(EXPLOIT_RUNS) + len(V11_NOT_RUN)
    out = {
        "schema": "rq-c1/nuclei-scan/2",
        "generated_utc": GENERATED_UTC,
        "purpose": (
            "Frozen input for the D-049 **level-3** variant of the `nuclei_only` baseline: V10 "
            "(detection-only) extended with the 12 exploit-shaped public templates run against the "
            "project's own disposable loopback lab. `matched == true` -> Applicable; everything else "
            "-> Unknown. This measures the exploit scanner's CEILING on the lab; it is not an "
            "assessment of a real target and the research conclusion stays level-2 (D-008)."
        ),
        "rule": {
            "matched_true": "Applicable",
            "matched_false_or_no_template_or_not_run": "Unknown",
            "never_emits": "Not Applicable",
        },
        "base_input": {
            "path": "experiments/methods/data/nuclei_scan.json",
            "sha256": sha256_file(V10),
            "note": "V10 (detection-only, D-044 step 3) is read, never written; every record here "
                    "starts from its V10 counterpart",
        },
        "scanner": {
            "name": "ProjectDiscovery nuclei",
            "version": pins.get("nuclei_version"),
            "binary_sha256": pins.get("nuclei_binary_sha256"),
            "release_zip": pins.get("release_zip"),
            "release_zip_sha256": pins.get("release_zip_sha256"),
            "templates_commit": coverage["templates_commit"],
            "templates_tarball_sha256": pins.get("templates_tarball_sha256"),
            "templates_source": pins.get("templates_source"),
            "templates_snapshot_sha256": coverage["templates_snapshot_sha256"],
            "scan_flags": ["-jsonl", "-nc", "-duc", "-ni", "-nh", "-timeout 10", "-retries 1", "-rl 5", "-stats=false"],
            "safety_boundary": (
                "targets = http://127.0.0.1:<port> on the project's own lab VMs only; the 12 "
                "exploit-shaped templates are authorised by D-049 for this disposable lab; -ni "
                "disables interactsh (no OOB callbacks); -nh disables the httpx preflight; every "
                "state change (plugin activation, 2FA flag, installer presence, drupal module state) "
                "was reverted after the scan"
            ),
        },
        "coverage": dict(v10["coverage"], **{
            "n_cves_with_exploit_template": 12,
            "n_cases_with_exploit_template": n_exploit_cases,
            "n_cases_exploit_scanned": n_scanned,
            "n_cases_exploit_matched": n_matched,
            "n_cases_exploit_not_run_state_not_deployed": len(V11_NOT_RUN),
        }),
        "run": {
            "n_cases": len(cases_out),
            "n_cases_scanned_v10_detection": v10["run"]["n_cases_scanned"],
            "n_cases_scanned_v11_exploit": n_scanned,
            "n_cases_scanned_total": v10["run"]["n_cases_scanned"] + n_scanned,
            "n_cases_matched_v10_detection": v10["run"]["n_cases_matched"],
            "n_cases_matched_v11_exploit": n_matched,
            "n_cases_matched_total": v10["run"]["n_cases_matched"] + n_matched,
        },
        "cases": cases_out,
    }
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="re-derive and compare with the file on disk")
    args = ap.parse_args(argv)
    doc = build()
    text = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
    if args.check:
        if not OUT.exists():
            print(f"MISSING {OUT}")
            return 1
        if OUT.read_text(encoding="utf-8") != text:
            print(f"DRIFT: {OUT} differs from a fresh build")
            return 1
        print(f"OK {OUT} ({doc['run']['n_cases']} cases, "
              f"{doc['run']['n_cases_matched_total']} matched total)")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(json.dumps({"out": str(OUT.relative_to(REPO)), "sha256": sha256_file(OUT),
                      "run": doc["run"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
