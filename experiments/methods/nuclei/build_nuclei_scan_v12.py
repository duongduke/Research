#!/usr/bin/env python3
"""build_nuclei_scan_v12.py — build the D-050 V12 (declared-state-corrected) scan input.

Produces ``experiments/methods/data/nuclei_scan_v12.json`` from the **V11** frozen input
(``data/nuclei_scan_v11.json``, sha256 ``75f2d4a5…``).  V11 is read, never written.

Scope (D-050 / ``reviews/Phe_duyet_scope_Nuclei_V12_2026-10-28.md``): exactly **11**
template-case scans over four existing CVEs —

* CVE-2019-10692  ``__vuln`` / ``__fixed``            (plugin state repaired, rescan)
* CVE-2021-24917  ``__vuln`` / ``__fixed``            (plugin state repaired, rescan)
* CVE-2023-6553   ``__1_3_7_active`` / ``__1_3_7_inactive`` (deployed + scanned)
                  ``__1_3_8_active_fixed``            (rerun control)
* CVE-2019-6340   ``__rest_off_jsonapi_on_869`` / ``__both_off_869`` (states restored)
                  ``__rest_on_869`` / ``__rest_on_8610_fixed`` (rerun controls)

All other 59 records are inherited **verbatim** from V11 (asserted below).  The rule is
unchanged: ``matched == True`` -> Applicable; everything else -> Unknown; never
``Not Applicable``.

The scan table embeds only the **measured** observation per case; ``matched`` and
``matched_at`` are read from the raw ``nuclei.jsonl``, and ``state_valid`` is only set when
the per-case ``_state-before.txt`` says ``STATE_VALID: true``.  The builder fails rather
than inventing a result.

Usage:
    python3 build_nuclei_scan_v12.py            # write data/nuclei_scan_v12.json
    python3 build_nuclei_scan_v12.py --check    # re-derive in memory and diff on disk
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent          # experiments/methods/nuclei
METHODS = HERE.parent                            # experiments/methods
REPO = METHODS.parent.parent

V11 = METHODS / "data" / "nuclei_scan_v11.json"
V11_SHA = "75f2d4a5a3dffe6637e7014480122bcefae946e2c6a424492c21476c638b3b61"
SCANS = HERE / "scans-v12"
OUT = METHODS / "data" / "nuclei_scan_v12.json"
PINS = HERE / "pins.txt"

#: Fixed build stamp so the frozen file is byte-reproducible.
GENERATED_UTC = "2026-10-28T11:00:00Z"

HOST = "labtest@192.168.153.141"

#: The 11 D-050 scans.  ``observation`` is what was *measured*; ``state_key`` is the
#: deployment state that was validated before the scan; ``expected_matched`` is asserted
#: against the raw JSONL (no hand-typed verdict can pass).
D050: dict[str, dict] = {
    # ---- CVE-2019-10692 (WP Google Maps SQLi) ---------------------------------------
    "CVE-2019-10692__vuln": dict(
        port=8830, container="b2-wp-v",
        state_key="wp-google-maps 7.11.17 active, default config",
        observation=("GET /?rest_route=/wpgmza/v1/markers&filter={}&fields=* from wp_users-- - "
                     "-> 200 application/json, 1647-byte body; the injected `fields` clause returned "
                     "the wp_users columns (user_login/user_pass/user_nicename present)"),
        matcher=("word(user_login,user_pass,user_nicename) AND header(application/json) AND status 200 "
                 "-> all matched"),
        expected_matched=True,
        cleanup="none (read-only SELECT; no files/users written)",
    ),
    "CVE-2019-10692__fixed": dict(
        port=8831, container="b2-wp-f",
        state_key="wp-google-maps 7.11.18 active, default config",
        observation=("GET /?rest_route=/wpgmza/v1/markers&filter={}&fields=* from wp_users-- - "
                     "-> 200 application/json, 250-byte body; the injected `fields` clause was ignored "
                     "(normal marker JSON only)"),
        matcher="word matcher fails (no user_login/user_pass/user_nicename keys) -> no match",
        expected_matched=False,
        cleanup="none",
    ),
    # ---- CVE-2021-24917 (WPS Hide Login disclosure) ---------------------------------
    "CVE-2021-24917__vuln": dict(
        port=8830, container="b2-wp-v",
        state_key="wps-hide-login 1.9 active, whl_page=rqsecret",
        observation=("GET /wp-admin/options.php with Referer: something -> 302, Location "
                     "`http://127.0.0.1:8830/?rqsecret&redirect_to=%2Fwp-admin%2Fsomething&reauth=1` "
                     "(the secret login slug is disclosed)"),
        matcher=("dsl !contains(location,'wp-login.php') AND word(header "
                 "'redirect_to=%2Fwp-admin%2Fsomething&reauth=1') -> both matched"),
        expected_matched=True,
        cleanup="none (no session, no state change)",
    ),
    "CVE-2021-24917__fixed": dict(
        port=8831, container="b2-wp-f",
        state_key="wps-hide-login 1.9.1 active, whl_page=rqsecret",
        observation=("GET /wp-admin/options.php with Referer: something -> 302, Location "
                     "`http://127.0.0.1:8831/?404` (secret not disclosed)"),
        matcher="dsl passes, word matcher fails (no redirect_to=…&reauth=1) -> no match",
        expected_matched=False,
        cleanup="none",
    ),
    # ---- CVE-2023-6553 (Backup Migration include) -----------------------------------
    "CVE-2023-6553__1_3_7_active": dict(
        port=8930, container="topup-wp",
        state_key="backup-backup 1.3.7 active (backup-heart.php sha256 8796fcf2…)",
        observation=("GET /wp-content/plugins/backup-backup/readme.txt -> 200 (Stable tag: 1.3.7); "
                     "POST /wp-content/plugins/backup-backup/includes/backup-heart.php with "
                     "Content-Dir: <random 10 chars> -> 200, chunked, client-visible body length 0 "
                     "(Apache logged 288 B but the connection closed before the body; PHP logged "
                     "`require_once(<random>includes/bypasser.php): Failed to open stream`, i.e. the "
                     "include failed and nothing executed)"),
        matcher=("internal readme matcher passes; second matcher len(body)==0 AND status==200 AND "
                 "!contains('Incorrect parameters') -> matched"),
        expected_matched=True,
        cleanup=("none — the template's random Content-Dir causes a failed include; no marker file, "
                 "no code executed (marker absent after the scan)"),
    ),
    "CVE-2023-6553__1_3_7_inactive": dict(
        port=8930, container="topup-wp",
        state_key="backup-backup 1.3.7 inactive, plugin files present (sha256 8796fcf2…)",
        observation=("GET readme.txt -> 200 (Stable tag: 1.3.7); POST backup-heart.php with "
                     "Content-Dir: <random> -> 200, chunked, client-visible body length 0 (same "
                     "failed-include behaviour as the active state; activation is not a precondition)"),
        matcher="same two-request flow as the active state -> matched",
        expected_matched=True,
        cleanup="none — plugin left inactive with files present during the scan; no marker",
    ),
    "CVE-2023-6553__1_3_8_active_fixed": dict(
        port=8930, container="topup-wp",
        state_key="backup-backup 1.3.8 active (backup-heart.php sha256 31379471…)",
        observation=("GET readme.txt -> 200 (Stable tag: 1.3.8); POST backup-heart.php with "
                     "Content-Dir: <random> -> 200, 21-byte body `Incorrect parameters.` "
                     "(filterChainFix() die())"),
        matcher="second matcher fails (len(body) != 0 and body contains 'Incorrect parameters') -> no match",
        expected_matched=False,
        cleanup="none",
    ),
    # ---- CVE-2019-6340 (Drupal REST/JSON:API) ---------------------------------------
    "CVE-2019-6340__rest_off_jsonapi_on_869": dict(
        port=8083, container="pilot-drupal-vuln",
        state_key=("Drupal 8.6.9, REST module off, contrib jsonapi 8.x-1.24 on "
                   "(/jsonapi/node/article -> 200)"),
        observation=("POST /node/1?_format=hal_json with the template's body -> 406 Not Acceptable, "
                     "45-byte body `{\"message\":\"Not acceptable format: hal_json\"}`. The same 406/"
                     "45 B is returned in the REST-on state and in the both-off state, so this "
                     "response is produced by format negotiation on the `_format=hal_json` request, "
                     "not by the REST resource"),
        matcher="status 200 + body words uid=/gid=/groups= not present -> no match",
        expected_matched=False,
        cleanup="none (no marker, no node created)",
    ),
    "CVE-2019-6340__both_off_869": dict(
        port=8083, container="pilot-drupal-vuln",
        state_key="Drupal 8.6.9, REST off and JSON:API off (/jsonapi/node/article -> 404)",
        observation=("POST /node/1?_format=hal_json -> 406 Not Acceptable, 45-byte body "
                     "`{\"message\":\"Not acceptable format: hal_json\"}` (identical to the "
                     "REST-off/JSON:API-on and REST-on states)"),
        matcher="no match (status/body matchers fail)",
        expected_matched=False,
        cleanup="none",
    ),
    "CVE-2019-6340__rest_on_869": dict(
        port=8083, container="pilot-drupal-vuln",
        state_key=("Drupal 8.6.9, REST on (rest/serialization/hal/basic_auth), "
                   "rest.resource.entity.node status=true formats=[hal_json] authentication=[basic_auth]"),
        observation=("POST /node/1?_format=hal_json (no HTTP basic auth, no Content-Type/Accept "
                     "hal_json) -> 406 Not Acceptable, 45-byte body `Not acceptable format: hal_json`. "
                     "A separate diagnostic probe with Content-Type+Accept application/hal+json and an "
                     "empty JSON body returned the same 406, while GET /node/1?_format=hal_json "
                     "returned 200 — so the request is rejected at POST format negotiation before the "
                     "REST write path; the contribution of the missing basic_auth and of the hardcoded "
                     "`_links.type.href` cannot be separated from this observation alone"),
        matcher="no match",
        expected_matched=False,
        cleanup="none",
    ),
    "CVE-2019-6340__rest_on_8610_fixed": dict(
        port=8084, container="pilot-drupal-fixed",
        state_key=("Drupal 8.6.10, REST on (rest/serialization/hal/basic_auth), same "
                   "rest.resource.entity.node configuration"),
        observation=("POST /node/1?_format=hal_json -> 406 Not Acceptable, 45-byte body "
                     "`{\"message\":\"Not acceptable format: hal_json\"}` (same as the 8.6.9 state)"),
        matcher="no match",
        expected_matched=False,
        cleanup="none",
    ),
}

#: Case IDs in the accepted D-050 scope — asserted as the *only* records that may differ.
SCOPED = tuple(D050)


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


def scan_utc(case_id: str) -> str:
    """The ``scan_utc:`` stamp written by the scan driver into ``case-meta.txt``."""
    for line in (SCANS / case_id / "case-meta.txt").read_text(encoding="utf-8").splitlines():
        if line.startswith("scan_utc: "):
            return line.split(": ", 1)[1].strip()
    raise SystemExit(f"{case_id}: case-meta.txt has no scan_utc")


def scan_result(case_id: str) -> dict:
    d = SCANS / case_id
    jl = d / "nuclei.jsonl"
    rc = (d / "rc.txt").read_text(encoding="utf-8").strip()
    state = (d / "_state-before.txt").read_text(encoding="utf-8")
    if not jl.exists():
        raise SystemExit(f"{case_id}: missing raw nuclei.jsonl")
    if rc != "0":
        raise SystemExit(f"{case_id}: nuclei exit code {rc!r} != 0")
    if "STATE_VALID: true" not in state:
        raise SystemExit(f"{case_id}: _state-before.txt does not say STATE_VALID: true")
    recs = [json.loads(ln) for ln in jl.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return {
        "matched": bool(recs),
        "matched_at": recs[0].get("matched-at") if recs else None,
        "template_ids": [r.get("template-id") for r in recs] or None,
        "n_result_lines": len(recs),
        "artifact_ref": str(jl.relative_to(REPO)),
        "state_valid": True,
    }


def build() -> dict:
    v11 = load_json(V11)
    if sha256_file(V11) != V11_SHA:
        raise SystemExit(f"V11 input hash mismatch: {sha256_file(V11)}")
    pins = read_pins()

    cases_out: dict = {}
    n_new = n_matched = 0
    previously_scanned = 0
    for case_id, rec in v11["cases"].items():
        entry = dict(rec)                       # inherit the reviewed V11 record
        spec = D050.get(case_id)
        if spec is None:
            cases_out[case_id] = entry
            continue
        res = scan_result(case_id)
        if res["matched"] != spec["expected_matched"]:
            raise SystemExit(f"{case_id}: raw JSONL matched={res['matched']} but the scan table "
                             f"declares {spec['expected_matched']}")
        n_new += 1
        n_matched += int(res["matched"])
        if rec.get("artifact_ref"):
            previously_scanned += 1
        cve = rec["cve_id"]
        entry.update({
            "matched": res["matched"],
            "matched_at": res["matched_at"],
            "artifact_ref": res["artifact_ref"],
            "scan_status": "scanned_v12_state_validated",
            "state_valid": True,
            "note": f"{spec['observation']}. Matcher: {spec['matcher']}. "
                    f"[matched={res['matched']}, result lines={res['n_result_lines']}; "
                    f"D-050 V12 rescan, state validated before the scan]",
            "d050_v12": {
                "authorized_by": "D-050",
                "scan_utc": scan_utc(case_id),
                "target": f"http://127.0.0.1:{spec['port']} ({HOST})",
                "container": spec["container"],
                "state_key": spec["state_key"],
                "state_validated_before_scan": True,
                "state_evidence": f"experiments/methods/nuclei/scans-v12/{case_id}/_state-before.txt",
                "evidence_dir": f"experiments/methods/nuclei/scans-v12/{case_id}",
                "http_observation": spec["observation"],
                "matcher_outcome": spec["matcher"],
                "cleanup": spec["cleanup"],
            },
        })
        if res["template_ids"]:
            entry["template_ids"] = res["template_ids"]
        # D-049 marked only the exploit-shaped template runs with template_type='exploit';
        # the same CVE-2019-6340 template is exploit-shaped in all four restored states.
        if cve == "CVE-2019-6340":
            entry["template_type"] = "exploit"
            entry["runnable"] = True
        cases_out[case_id] = entry

    # --- the accepted invariant: only the 11 scoped records may differ from V11 ---------
    changed = [cid for cid in v11["cases"] if v11["cases"][cid] != cases_out[cid]]
    if sorted(changed) != sorted(SCOPED):
        raise SystemExit(f"records changed outside the D-050 scope: "
                         f"{sorted(set(changed) - set(SCOPED))} / missing {sorted(set(SCOPED) - set(changed))}")

    unique_scanned = sum(1 for r in cases_out.values() if r.get("artifact_ref"))
    total_matched = sum(1 for r in cases_out.values() if r.get("matched") is True)

    out = {
        "schema": "rq-c1/nuclei-scan/2",
        "generated_utc": GENERATED_UTC,
        "purpose": (
            "Frozen input for **V12** (D-050): the V11 scanner records with **exactly 11** "
            "template-case scans re-run after restoring each case's declared deployment state "
            "(plugin active/inactive, plugin version, Drupal REST/JSON:API modules and REST "
            "resource config) and validated before the scan.  This corrects *measurement* gaps "
            "in V11; it is **not** an engine-ceiling measurement, adds no template, credential, "
            "payload, nonce/href/path edit or permission change, and adds no new CVE or case. "
            "`matched == true` -> Applicable; everything else -> Unknown."
        ),
        "rule": {
            "matched_true": "Applicable",
            "matched_false_or_no_template_or_not_run": "Unknown",
            "never_emits": "Not Applicable",
        },
        "base_input": {
            "path": "experiments/methods/data/nuclei_scan_v11.json",
            "sha256": V11_SHA,
            "note": ("V11 (D-049) is read, never written; the 59 cases outside the D-050 scope are "
                     "inherited verbatim (asserted by the builder), the 11 scoped records are replaced "
                     "with the V12 measurement"),
        },
        "scanner": dict(v11["scanner"], **{
            "evidence_recording_flags": ["-sresp", "-srd <case>/rr"],
            "evidence_recording_note": (
                "D-050 §4 allows adding logging when it changes no request or check. `-sresp` only "
                "writes the request/response pairs nuclei already handles to the case directory; the "
                "frozen scan flags are unchanged. Server-side Apache access-log lines are stored next "
                "to it as independent corroboration."
            ),
        }),
        "coverage": dict(v11["coverage"], **{
            "v12": {
                "authorized_by": "D-050",
                "n_cases_scanned": n_new,
                "n_cases_first_time_scanned": n_new - previously_scanned,
                "n_cases_rerun_controls": previously_scanned,
                "n_cases_matched": n_matched,
                "n_cases_state_valid": n_new,
                "n_cases_not_run": 0,
                "scoped_case_ids": list(SCOPED),
                "note": ("11 scans, 4 of them first-time executions of a previously unscanned state; "
                         "the 7 reruns are not counted as new coverage"),
            },
        }),
        "run": {
            "n_cases": len(cases_out),
            "n_cases_scanned_v12": n_new,
            "n_cases_first_time_scanned_v12": n_new - previously_scanned,
            "n_cases_matched_v12": n_matched,
            "n_cases_matched_total": total_matched,
            "n_cases_with_scan_artifact_total": unique_scanned,
            "n_cases_scanned_v11_total": sum(1 for r in v11["cases"].values() if r.get("artifact_ref")),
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
        print(f"OK {OUT} ({doc['run']['n_cases']} cases, {doc['run']['n_cases_matched_total']} matched total)")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(json.dumps({"out": str(OUT.relative_to(REPO)), "sha256": sha256_file(OUT),
                      "run": doc["run"]}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
