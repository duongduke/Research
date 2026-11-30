#!/usr/bin/env python3
"""build_template_coverage.py — per-CVE nuclei template coverage + safety classification.

Source of the coverage facts: the pinned nuclei-templates snapshot
(commit ``ecfecad2dec6d5d0ea506b8a3329f0e5a0f792f5``, tarball sha256 recorded in
``pins.txt``).  Every one of the 32 benchmark CVEs was searched by **file name and by
file content** across the whole snapshot (14,178 YAML files); the 19 hits found are
frozen under ``templates/`` and hash-pinned here.

Classification
--------------
``version_matcher``  the template only identifies the product/version and makes no
                     CVE-specific request.  **0 of 19** — nuclei uses one template per
                     CVE, and every hit sends a CVE-specific probe.  (ProjectDiscovery's
                     product detectors, e.g. ``http/technologies/drupal-detect.yaml``,
                     are *not* CVE templates: they assert no CVE.)
``payload``          the template sends a CVE-specific probe and matches the response.

``runnable`` = the template can be run **unmodified** inside this project's safety
boundary.  A template is *not* runnable when any of its requests (a) executes a command
on the target, (b) uploads/writes a file, (c) creates or modifies a user, a credential or
configuration.  Those cases keep ``matched = false`` -> ``Unknown``; nothing is
"Not Applicable" (scanner silence is not a safe verdict).

Usage:  python3 build_template_coverage.py [--check]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent.parent
OUT = HERE / "template_coverage.json"
TEMPLATES_COMMIT = "ecfecad2dec6d5d0ea506b8a3329f0e5a0f792f5"

#: cve -> [template path inside the snapshot, safety class, runnable, reason, notes]
COVERAGE = {
    "CVE-2014-3704": dict(
        template="http/cves/2014/CVE-2014-3704.yaml", runnable=True,
        safety="error-based SQL injection probe (updatexml + md5) — reads an error string, writes nothing, executes no code",
        scan_note="template matched: the SQL error leaks md5(999999999) and PDOException",
        scan_note_no_match="template did not match: it POSTs to /?q=node (404 on this deployment — the case's own repro uses POST /user/login), so the login-block form and the expandArguments path are never reached",
    ),
    "CVE-2018-7600": dict(
        template="http/cves/2018/CVE-2018-7600.yaml", runnable=False,
        safety="executes `passthru('cat /etc/passwd')` on the target (Drupalgeddon2 RCE) — command execution, forbidden by the boundary",
        state_note="n/a",
    ),
    "CVE-2018-7602": dict(
        template="http/cves/2018/CVE-2018-7602.yaml", runnable=False,
        safety="executes `echo … | rev` through the #post_render passthru gadget (Drupalgeddon3 RCE) — command execution",
    ),
    "CVE-2019-10692": dict(
        template="http/cves/2019/CVE-2019-10692.yaml", runnable=True,
        safety="SQL injection that reads wp_users columns (user_login/user_pass) — read-only SELECT, no write, no code execution",
        state_valid=False,
        scan_note="template matched: the injected `fields` clause returns user_login/user_pass",
        scan_note_no_match="template did not match. NOTE the scan ran against the current run-time state of b2-wp-v/b2-wp-f, in which the wp-google-maps plugin is **inactive** (documented leftover state, `captures-v4/_ground-truth-state-2026-10-25.txt` §1); the route therefore 404s on both ports. The verdict is Unknown either way, but it is a state artefact, not a clean scanner measurement.",
    ),
    "CVE-2019-6340": dict(
        template="http/cves/2019/CVE-2019-6340.yaml", runnable=False,
        safety="POSTs a GuzzleHttp\\Psr7\\FnStream deserialization gadget (system callback) — the RCE exploit itself",
    ),
    "CVE-2020-12641": dict(
        template="http/cves/2020/CVE-2020-12641.yaml", runnable=False,
        safety="POSTs the Roundcube installer step-2 config with `_im_convert_path=curl …` — writes the installer config file (and sets up command injection)",
    ),
    "CVE-2020-25213": dict(
        template="http/cves/2020/CVE-2020-25213.yaml", runnable=False,
        safety="uploads `poc.txt` through the elFinder connector — file write on the target",
    ),
    "CVE-2021-24917": dict(
        template="http/cves/2021/CVE-2021-24917.yaml", runnable=True,
        safety="one unauthenticated GET of /wp-admin/options.php with a Referer header — read-only redirect observation",
        state_valid=False,
        scan_note="template matched: /wp-admin/options.php redirects away from /wp-login.php with the hiding marker",
        scan_note_no_match="template did not match. NOTE the scan ran against the current run-time state of b2-wp-v/b2-wp-f, in which wps-hide-login is **inactive** (documented leftover state); /wp-admin/options.php returns the stock 302 to /wp-login.php, so the hiding matcher cannot fire. State artefact, not a clean scanner measurement.",
    ),
    "CVE-2021-41773": dict(
        template="http/cves/2021/CVE-2021-41773.yaml", runnable=False,
        safety="requests 1–2 read /etc/passwd (LFI) but request 3 POSTs `echo … | /bin/sh` through the CGI path — the template contains an RCE step, so it is not run unmodified (on a non-LFI target all three requests execute)",
    ),
    "CVE-2021-42013": dict(
        template="http/cves/2021/CVE-2021-42013.yaml", runnable=False,
        safety="same shape as 41773: two double-encoded LFI reads plus a `POST /cgi-bin/…/bin/sh` command-execution step",
    ),
    "CVE-2022-21661": dict(
        template="http/cves/2022/CVE-2022-21661.yaml", runnable=True,
        safety="POST with an empty `terms` array that provokes an SQL syntax error — no write, no code execution",
        scan_note="template matched: `WordPress database error` + `error in your SQL syntax` in a 200 response",
        scan_note_no_match="template did not match: the fixture route returns **500** on both builds (Elementor fatal after the handler is entered, D-042) while the template requires a **200** carrying the SQL error text — a response-shape mismatch, not evidence of safety",
    ),
    "CVE-2023-23752": dict(
        template="http/cves/2023/CVE-2023-23752.yaml", runnable=True,
        safety="GET of the public Joomla API config endpoint — read-only disclosure",
        scan_note="template matched: 200 + JSON:API `attributes`/`links` from /api/index.php/v1/config/application?public=true",
        scan_note_no_match="template did not match: the fixed 4.2.8 build answers 401 (no JSON:API document), so the scanner is silent",
    ),
    "CVE-2023-2745": dict(
        template="http/cves/2023/CVE-2023-2745.yaml", runnable=True,
        safety="GET /wp-login.php?wp_lang=../../…/wp-config.php and matches DB_NAME/DB_PASSWORD — a local file read",
        scan_note="template matched: wp-config.php content disclosed through wp_lang",
        scan_note_no_match="template did not match: the wp_lang traversal returns the ordinary 200 login page (5.8 KB) with no DB_NAME/DB_PASSWORD on either build, so the matcher cannot fire",
    ),
    "CVE-2023-28121": dict(
        template="http/cves/2023/CVE-2023-28121.yaml", runnable=False,
        safety="POST /wp/v2/users with `roles=administrator` — creates an administrator account",
    ),
    "CVE-2023-32243": dict(
        template="http/cves/2023/CVE-2023-32243.yaml", runnable=False,
        safety="POSTs `eael-resetpassword-submit` — resets a WordPress user's password (credential change)",
    ),
    "CVE-2023-3460": dict(
        template="http/cves/2023/CVE-2023-3460.yaml", runnable=False,
        safety="registers a user with `wp_càpabilities[administrator]=1` — creates an administrator account",
    ),
    "CVE-2023-6553": dict(
        template="http/cves/2023/CVE-2023-6553.yaml", runnable=True,
        safety="readme GET + a POST to backup-heart.php carrying only a random `Content-Dir` header — reachability probe, no payload",
        state_note="only the 1.3.8 (fixed) state of topup-wp was deployed at scan time; the two 1.3.7 states were not live and were not re-deployed (no state change allowed)",
        scan_note="template matched: readme + 0-byte heartbeat response",
        scan_note_no_match="template did not match on the 1.3.8 fixed build: the readme check passes but the heartbeat endpoint answers 200 with a 21-byte body, and the template requires `len(body) == 0`",
    ),
    "CVE-2024-10924": dict(
        template="http/cves/2024/CVE-2024-10924.yaml", runnable=False,
        safety="performs the auth bypass itself (`skip_onboarding` with the login nonce) and then reads /wp-admin/profile.php as the hijacked session — the impact step, not a read-only probe",
    ),
    "CVE-2024-28000": dict(
        template="http/cves/2024/CVE-2024-28000.yaml", runnable=False,
        safety="creates a user and PUTs `roles: [administrator]` — privilege escalation with persistent state change (also needs a `litespeed_hash` input the benchmark does not supply)",
    ),
}

#: CVEs explicitly searched and found to have **no** template (no file name and no
#: content reference anywhere in the 14,178-file snapshot).
NO_TEMPLATE = (
    "CVE-2020-12625", "CVE-2015-3440", "CVE-2017-1001000", "CVE-2019-6341",
    "CVE-2019-8942", "CVE-2020-12640", "CVE-2020-13671", "CVE-2021-23017",
    "CVE-2021-29447", "CVE-2021-44026", "CVE-2023-5631", "CVE-2023-5798",
    "CVE-2024-37383",
)


def snapshot_digest(entries: dict) -> str:
    """One digest over the frozen template copies: sorted ``path sha256`` lines."""
    h = hashlib.sha256()
    for rel in sorted(entries):
        h.update(f"{rel} {entries[rel]}\n".encode())
    return h.hexdigest()


def build() -> dict:
    cves: dict = {}
    hashes: dict = {}
    for cve, spec in COVERAGE.items():
        local = HERE / "templates" / Path(spec["template"]).name
        if not local.exists():
            raise SystemExit(f"frozen template copy missing: {local}")
        digest = hashlib.sha256(local.read_bytes()).hexdigest()
        hashes[spec["template"]] = digest
        cves[cve] = {
            "coverage_status": "template_found",
            "template_ids": [cve],
            "template_type": "payload",
            "template": spec["template"],
            "template_sha256": digest,
            "template_artifact": str(local.relative_to(REPO)),
            "runnable": spec["runnable"],
            "safety_reason": spec.get("safety"),
            "state_valid": spec.get("state_valid", True),
            "state_note": spec.get("state_note"),
            "scan_note": spec.get("scan_note"),
            "scan_note_no_match": spec.get("scan_note_no_match"),
        }
    for cve in NO_TEMPLATE:
        cves[cve] = {
            "coverage_status": "no_template",
            "template_ids": [],
            "template_type": None,
            "template": None,
            "template_sha256": None,
            "template_artifact": None,
            "runnable": False,
            "safety_reason": "no template found (searched by file name and content in the pinned snapshot)",
            "state_valid": None,
            "state_note": None,
            "scan_note": None,
            "scan_note_no_match": None,
        }
    return {
        "schema": "rq-c1/nuclei-template-coverage/1",
        "templates_commit": TEMPLATES_COMMIT,
        "templates_snapshot_sha256": snapshot_digest(hashes),
        "n_templates_frozen": len(hashes),
        "search": {
            "method": "recursive scan of every .yaml/.yml in the pinned tarball (14,178 files): CVE id in the path and CVE id in the file content",
            "hits": len(COVERAGE),
            "no_template": len(NO_TEMPLATE),
        },
        "cves": dict(sorted(cves.items())),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    doc = build()
    text = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
    if args.check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print(f"DRIFT: {OUT}")
            return 1
        print(f"OK {OUT} ({len(doc['cves'])} CVEs)")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT} ({len(doc['cves'])} CVEs, snapshot sha256 {doc['templates_snapshot_sha256'][:16]}…)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
