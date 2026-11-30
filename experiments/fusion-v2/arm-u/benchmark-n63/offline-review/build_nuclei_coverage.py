#!/usr/bin/env python3
"""OFFLINE, READ-ONLY: join the Nuclei V12 detections (nuclei_only baseline) to
the Fusion v2 live N=63 run and to the Fusion v2 contract inventory.

Inputs (read only):
  * ``experiments/methods/data/nuclei_scan_v12.json``      — per-case scanner record
  * ``experiments/fusion-v2/baseline/baseline-v1-n65/metrics.json`` — nuclei_only TP
  * ``experiments/fusion-v2/arm-u/benchmark-n63/predictions-n63.json`` — frozen v1 baselines on N=63
  * ``arm-u/benchmark-n63/fusion-v2-live/runs/<token>/assess-report.json`` — live v2 verdict
  * ``experiments/methods/nuclei/templates/<CVE>.yaml``    — matcher transcription (curated below)

Output: ``nuclei-v12-vs-fusion-v2.json``.

``matcher_proves`` is a hand transcription of each template's decisive matcher
branch (read from the YAML); it is not inferred from the CVE title.
"""

from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[4]  # .../do_an_tot_nghiep
METHODS = REPO / "experiments" / "methods"
FUSION = REPO / "experiments" / "fusion-v2"

#: curated transcription of the decisive matcher branch per template (read from
#: experiments/methods/nuclei/templates/<id>.yaml at review time)
MATCHERS = {
    "CVE-2021-41773": {
        "branch": "or(word 'CVE-2021-41773-POC', regex 'root:.*:0:0:')",
        "proves": ("the traversal path returned /etc/passwd content (LFI matcher) OR the "
                   "marker string was echoed; the OR means a match does not prove RCE"),
        "assertion_equivalent": "p_diroots_require_all_granted + p_file_outside_docroot (both observable:false)",
    },
    "CVE-2024-10924": {
        "branch": "3-request flow: nonce from /wp-login.php -> POST skip_onboarding -> GET /wp-admin/profile.php word 'Personal Options' AND content_type text/html",
        "proves": ("an unauthenticated session reached /wp-admin/profile.php with 'Personal Options' — "
                   "i.e. the 2FA skip-onboarding route was live and the auth bypass fired"),
        "assertion_equivalent": "p_2fa_enabled + p_skip_onboarding_route",
    },
    "CVE-2018-7600": {
        "branch": "and(regex 'root:.*:0:0:', status 200)",
        "proves": "the AJAX render-callback payload executed `cat /etc/passwd` (RCE effect)",
        "assertion_equivalent": "p_user_register_ajax_wrapper (+ the unsanitised render sink, a build fact)",
    },
    "CVE-2019-10692": {
        "branch": "and(word_all 'user_login','user_pass','user_nicename'; header application/json; status 200)",
        "proves": "the injected `fields` clause returned wp_users columns (SQL injection effect)",
        "assertion_equivalent": "p_markers_route_registered (+ p_fields_not_sanitised, a build fact)",
    },
    "CVE-2020-25213": {
        "branch": "and(word_all 'poc.txt','added'; header application/json; status 200)",
        "proves": "the unauthenticated elFinder connector accepted a multipart upload (upload accepted, not execution)",
        "assertion_equivalent": "p_connector_reachable (+ p_upload_writable_no_block)",
    },
    "CVE-2021-24917": {
        "branch": "and(dsl !contains(lower(location),'wp-login.php'); word header 'redirect_to=%2Fwp-admin%2Fsomething&reauth=1')",
        "proves": ("a 3xx away from /wp-login.php whose Location discloses the secret login slug "
                   "(the referer bypass leaked the hidden login path)"),
        "assertion_equivalent": "p_secret_login_configured (but stricter: requires the slug in Location)",
    },
    "CVE-2023-28121": {
        "branch": "and(word_all '\"registered_date\":','\"username\":','\"email\":'; header application/json; status 201)",
        "proves": "an unauthenticated request created an administrator account (privilege escalation effect)",
        "assertion_equivalent": "p_woocommerce_active + p_known_admin_id (+ trusted-header build fact)",
    },
    "CVE-2024-28000": {
        "branch": "flow http(1) || (http(2) && http(3)): readme version <= 6.3.0.1 short-circuits",
        "proves": ("only that the readme Stable tag is <= 6.3.0.1 — a VERSION assertion; no hash was "
                   "supplied and no administrator was created"),
        "assertion_equivalent": "p_version_observed only (B); NOT p_crawler_config_on / p_nopriv_async_handler",
    },
    "CVE-2023-23752": {
        "branch": "and(word_all '\"links\":','\"attributes\":'; header json; status 200)",
        "proves": "the unauthenticated JSON:API config endpoint returned the application config object",
        "assertion_equivalent": "p_config_object_readable",
    },
    "CVE-2023-6553": {
        "branch": "readme gate (status 200 + body 'Backup Migration') then POST backup-heart.php: and(len(body)==0, status 200, !contains(body,'Incorrect parameters'))",
        "proves": ("the plugin files are reachable and the sink answers 200 with an empty client-visible "
                   "body — a reachability/sink signature, not an RCE effect"),
        "assertion_equivalent": "p_plugin_files_present",
    },
}

#: Fusion v2 nuclei contract inventory (config/evidence-contracts-nuclei.json)
FUSION_NUCLEI_CONTRACTS = {"nuclei_24917": "CVE-2021-24917"}


def main():
    scan = json.loads((METHODS / "data" / "nuclei_scan_v12.json").read_text(encoding="utf-8"))
    metrics = json.loads((FUSION / "baseline" / "baseline-v1-n65" / "metrics.json").read_text(encoding="utf-8"))
    preds = json.loads((HERE.parent / "predictions-n63.json").read_text(encoding="utf-8"))["methods"]
    trace = json.loads((HERE / "tool-trace-63.json").read_text(encoding="utf-8"))
    by_case = {row["case_id"]: row for row in trace["rows"]}

    tp_n65 = metrics["methods"]["nuclei_only"]["case_ids"]["TP"]
    tp_n63 = [c for c, v in preds["nuclei_only"].items() if v == "Applicable"]

    rows = []
    for case_id in tp_n63:
        rec = scan["cases"].get(case_id) or {}
        cve = rec.get("cve_id")
        tid = (rec.get("template_ids") or [None])[0]
        m = MATCHERS.get(tid) or {}
        live = by_case.get(case_id) or {}
        rows.append({
            "case_id": case_id,
            "token": live.get("token"),
            "cve_id": cve,
            "template_id": tid,
            "template_type": rec.get("template_type"),
            "runnable_in_d10_strict_boundary": rec.get("runnable"),
            "scan_status": rec.get("scan_status"),
            "matched_at": rec.get("matched_at"),
            "matcher_branch": m.get("branch"),
            "matcher_proves": m.get("proves"),
            "assertion_equivalent": m.get("assertion_equivalent"),
            "fusion_v2_nuclei_contract": next((c for c, cv in FUSION_NUCLEI_CONTRACTS.items() if cv == cve), None),
            "in_pinned_tool_scope": cve == "CVE-2021-24917",
            "fusion_v2_live_prediction": live.get("prediction"),
            "fusion_v2_live_run_status": live.get("run_status"),
            "fusion_v2_live_stop_reason": live.get("stop_reason"),
            "fusion_v2_live_B": live.get("B"),
            "v1_fusion_prediction": preds["fusion"].get(case_id),
            "v1_advisory_observed_prediction": preds["advisory_observed"].get(case_id),
        })

    payload = {
        "generated_by": "offline-review/build_nuclei_coverage.py (read-only)",
        "sources": {
            "scan": "experiments/methods/data/nuclei_scan_v12.json",
            "metrics_n65": "experiments/fusion-v2/baseline/baseline-v1-n65/metrics.json",
            "predictions_n63": "experiments/fusion-v2/arm-u/benchmark-n63/predictions-n63.json",
            "live_trace": "offline-review/tool-trace-63.json",
        },
        "nuclei_only_tp_n65": tp_n65,
        "nuclei_only_tp_n63": tp_n63,
        "n_tp_n65": len(tp_n65),
        "n_tp_n63": len(tp_n63),
        "excluded_from_n63_but_in_n65_tp": [c for c in tp_n65 if c not in tp_n63],
        "shared_tp_with_fusion_v2_live": [r["case_id"] for r in rows
                                          if r["fusion_v2_live_prediction"] == "Applicable"],
        "nuclei_only_tp_not_detected_by_fusion_v2_live": [r["case_id"] for r in rows
                                                         if r["fusion_v2_live_prediction"] != "Applicable"],
        "fusion_v2_live_tp_not_in_nuclei_tp": [
            row["case_id"] for row in trace["rows"]
            if row["prediction"] == "Applicable" and row["case_id"] not in tp_n63
        ],
        "rows": rows,
    }
    (HERE / "nuclei-v12-vs-fusion-v2.json").write_text(
        json.dumps(payload, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in payload.items() if k != "rows"}, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
