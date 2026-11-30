"""build_n63.py — Arm U N=63 freeze manifest + re-score of the six frozen v1 baselines.

Evaluator-side, offline, deterministic. Decision: **D-080 (ACCEPTED 2026-11-09)**.

This script does **not** run any method and does **not** touch the lab. It:

1. Reads the frozen 63-case PASS set (`arm-u/verify-gate65/final-63-pass.tsv`).
2. Joins it with the evaluator-side gate spec (`arm-u/ops/gate-spec.json`),
   the Phase-2 plan (`arm-u/phase2/plan-phase2.json`) and the frozen case
   labels (`experiments/methods/data/cases.json`).
3. Filters the frozen D-068 v1 baseline predictions
   (`baseline/baseline-v1-n65/predictions.json`, sha256 763f047c…) to the same
   63 case IDs and recomputes confusion/scores with the **frozen**
   `experiments/methods/metrics.py` (D-026/D-027 R5 convention).
4. Writes:
     baselines-n63-metrics.json     # N=63 metric blocks (same shape as D-069)
     predictions-n63.json           # filtered vectors + provenance (audit trail)
     baselines-n63.md               # one-row-per-method table
     freeze-manifest-n63-2026-11-09.json

Read-only inputs (never written):
  * baseline/baseline-v1-n65/{predictions,metrics}.json
  * benchmark-freeze-manifest.json (D-069) / benchmark-freeze-manifest-fix-v1.json
  * experiments/methods/data/cases.json, experiments/methods/metrics.py
  * arm-u/ops/gate-spec.json, arm-u/phase2/plan-phase2.json,
    arm-u/hostname-map-70.json, arm-u/case-table-70.csv,
    arm-u/verify-gate65/final-63-pass.tsv + evidence/

Usage:
    python3 experiments/fusion-v2/arm-u/benchmark-n63/build_n63.py
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

FUSION_ROOT = Path(__file__).resolve().parents[2]      # experiments/fusion-v2
ARM_U = FUSION_ROOT / "arm-u"
REPO = FUSION_ROOT.parents[1]                          # workspace root
METHODS_DIR = REPO / "experiments" / "methods"

for _p in (REPO, FUSION_ROOT, METHODS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import metrics  # noqa: E402  (experiments/methods/metrics.py — frozen input)

OUT_DIR = Path(__file__).resolve().parent

FINAL_63 = ARM_U / "verify-gate65" / "final-63-pass.tsv"
GATE_SPEC = ARM_U / "ops" / "gate-spec.json"
PLAN = ARM_U / "phase2" / "plan-phase2.json"
HOSTNAME_MAP = ARM_U / "hostname-map-70.json"
CASE_TABLE = ARM_U / "case-table-70.csv"
CASES = METHODS_DIR / "data" / "cases.json"
METRICS_PY = METHODS_DIR / "metrics.py"
BASELINE_PRED = FUSION_ROOT / "baseline" / "baseline-v1-n65" / "predictions.json"
BASELINE_METRICS = FUSION_ROOT / "baseline" / "baseline-v1-n65" / "metrics.json"
D069_MANIFEST = FUSION_ROOT / "benchmark-freeze-manifest.json"
D069_FIX = FUSION_ROOT / "benchmark-freeze-manifest-fix-v1.json"

GATE_LOGS = ARM_U / "verify-gate65" / "logs"
EVIDENCE = ARM_U / "verify-gate65" / "evidence"

EXCLUDED_42013 = {
    "CVE-2021-42013__vuln": {
        "token": "acb",
        "cve_id": "CVE-2021-42013",
        "hostname": "case-acb.lab.test",
        "clone_container": "armu-acb",
        "clone_backend_port": 19036,
        "evidence": "experiments/fusion-v2/arm-u/verify-gate65/evidence/acb-42013-encodings.txt",
    },
    "CVE-2021-42013__fixed": {
        "token": "8am",
        "cve_id": "CVE-2021-42013",
        "hostname": "case-8am.lab.test",
        "clone_container": "armu-8am",
        "clone_backend_port": 19035,
        "evidence": "experiments/fusion-v2/arm-u/verify-gate65/evidence/8am-42013-fixed.txt",
    },
}

EXCLUSION_REASON = (
    "nginx rejects the double-encoded %%32%65 traversal at URI parse time "
    "(400 before proxying); the only encoding that reproduces CVE-2021-42013 on "
    "Apache is not observable through the shared ingress, so the D-078.2 "
    "marker-equivalence check fails (ingress response != direct-Apache response). "
    "Excluded as pending-equivalence / not_run by D-080; the historical D-069 "
    "label is kept as reference and is NOT applied to this cohort."
)

METHOD_ORDER = [
    "cpe_only",
    "advisory_only",
    "patch_only",
    "advisory_observed",
    "fusion",
    "nuclei_only",
]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def rel(path: Path) -> str:
    return str(path.resolve().relative_to(REPO))


def main() -> int:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # ------------------------------------------------------------------ inputs
    input_hashes = {
        "final_63_pass_tsv": {"path": rel(FINAL_63), "sha256": sha256_file(FINAL_63)},
        "gate_spec": {"path": rel(GATE_SPEC), "sha256": sha256_file(GATE_SPEC)},
        "plan_phase2": {"path": rel(PLAN), "sha256": sha256_file(PLAN)},
        "hostname_map_70": {"path": rel(HOSTNAME_MAP), "sha256": sha256_file(HOSTNAME_MAP)},
        "case_table_70_csv": {"path": rel(CASE_TABLE), "sha256": sha256_file(CASE_TABLE)},
        "cases_json": {"path": rel(CASES), "sha256": sha256_file(CASES)},
        "metrics_py": {"path": rel(METRICS_PY), "sha256": sha256_file(METRICS_PY)},
        "baseline_v1_n65_predictions": {"path": rel(BASELINE_PRED), "sha256": sha256_file(BASELINE_PRED)},
        "baseline_v1_n65_metrics": {"path": rel(BASELINE_METRICS), "sha256": sha256_file(BASELINE_METRICS)},
        "d069_manifest": {"path": rel(D069_MANIFEST), "sha256": sha256_file(D069_MANIFEST)},
        "d069_manifest_fix_v1": {"path": rel(D069_FIX), "sha256": sha256_file(D069_FIX)},
        "gate_runner": {"path": rel(ARM_U / "ops" / "case-gate.sh"), "sha256": sha256_file(ARM_U / "ops" / "case-gate.sh")},
    }

    # 1. frozen 63-case PASS set
    with FINAL_63.open(newline="", encoding="utf-8") as fh:
        pass_rows = list(csv.DictReader(fh, delimiter="\t"))
    assert len(pass_rows) == 63, f"final-63-pass.tsv: {len(pass_rows)} rows (expected 63)"
    tokens = [r["token"] for r in pass_rows]
    case_ids = [r["case_id"] for r in pass_rows]
    assert len(set(tokens)) == 63, "final-63-pass.tsv: duplicate token"
    assert len(set(case_ids)) == 63, "final-63-pass.tsv: duplicate case_id"
    assert all(r["PASS"] == "PASS" for r in pass_rows), "final-63-pass.tsv: a row is not PASS"
    assert not any(cid.startswith("CVE-2021-42013__") for cid in case_ids), \
        "CVE-2021-42013 must not be in the 63-case cohort"
    assert "CVE-2019-6341__unresolved" not in case_ids, \
        "the non-scored unresolved case must not be in the 63-case cohort"

    # 2. evaluator-side joins
    gate_spec = load_json(GATE_SPEC)
    gate_by_token = {c["token"]: c for c in gate_spec["cases"]}
    plan = load_json(PLAN)
    plan_by_token = {r["token"]: r for r in plan["rows"]}
    host_map = load_json(HOSTNAME_MAP)
    host_by_case = {e["case_id"]: e for e in host_map["entries"]}
    cases_doc = load_json(CASES)
    case_by_id = {c["case_id"]: c for c in cases_doc["cases"]}

    missing = [t for t in tokens if t not in gate_by_token or t not in plan_by_token]
    assert not missing, f"tokens missing from gate-spec/plan: {missing}"
    missing = [cid for cid in case_ids if cid not in case_by_id]
    assert not missing, f"case_ids missing from cases.json: {missing}"

    # 3. metric cases (labels come only from cases.json; no relabeling)
    metric_cases = []
    for row in pass_rows:
        cid = row["case_id"]
        case = dict(case_by_id[cid])
        label = case.get("ground_truth_label")
        assert label in ("Applicable", "Not Applicable"), f"{cid}: label {label!r}"
        metric_cases.append(case)

    label_hist = {}
    for c in metric_cases:
        label_hist[c["ground_truth_label"]] = label_hist.get(c["ground_truth_label"], 0) + 1
    assert label_hist == {"Applicable": 29, "Not Applicable": 34}, label_hist

    # 4. frozen baseline predictions, filtered to the 63 IDs
    baseline = load_json(BASELINE_PRED)
    per_method_63 = {}
    dropped = {}
    for method, preds in baseline["methods"].items():
        filtered = {cid: preds[cid] for cid in case_ids}
        dropped[method] = sorted(set(preds) - set(case_ids))
        per_method_63[method] = filtered
    assert set(per_method_63) == set(METHOD_ORDER), sorted(per_method_63)
    expected_dropped = sorted(
        ["CVE-2021-42013__vuln", "CVE-2021-42013__fixed", "CVE-2019-6341__unresolved"]
    )
    for method, ids in dropped.items():
        assert ids == expected_dropped, f"{method}: dropped {ids}"

    # 5. recompute with the frozen metrics module (identical convention to D-069)
    result = metrics.evaluate(per_method_63, metric_cases)
    assert result["n_cases"] == 63
    assert result["n_unique_cves"] == 30, result["n_unique_cves"]
    for method in METHOD_ORDER:
        block = result["methods"][method]
        conf = block["confusion"]
        assert block["scores"]["N"] == 63, f"{method}: N={block['scores']['N']}"
        assert sum(conf.values()) == 63
        assert conf["U_A"] + conf["U_N"] == block["scores"]["n_abstained"]

    # 6. D-069 N=65 reference (copied, clearly labelled; not re-scored here)
    d069 = load_json(BASELINE_METRICS)
    d069_ref = {}
    for method in METHOD_ORDER:
        b = d069["methods"][method]
        d069_ref[method] = {
            "confusion": b["confusion"],
            "scores": b["scores"],
        }

    # 7. write filtered predictions (audit trail)
    preds_out = {
        "artifact": "Arm U N=63 filtered v1 baseline predictions (D-080)",
        "unit": "case",
        "description": (
            "Frozen D-068 v1 baseline verdicts filtered to the 63-case shared-ingress "
            "cohort. Verdicts are byte-identical to baseline-v1-n65/predictions.json; "
            "only CVE-2021-42013__vuln, CVE-2021-42013__fixed and the non-scored "
            "CVE-2019-6341__unresolved are dropped."
        ),
        "generated_at_utc": generated_at,
        "generated_by": "experiments/fusion-v2/arm-u/benchmark-n63/build_n63.py",
        "source": {
            "predictions": input_hashes["baseline_v1_n65_predictions"],
            "cases": input_hashes["cases_json"],
            "final_63_pass_tsv": input_hashes["final_63_pass_tsv"],
            "dropped_case_ids": expected_dropped,
        },
        "methods": {m: per_method_63[m] for m in METHOD_ORDER},
    }
    pred_text = json.dumps(preds_out, indent=1, sort_keys=True) + "\n"
    (OUT_DIR / "predictions-n63.json").write_text(pred_text, encoding="utf-8")

    # 8. write metrics (same shape as D-069 metrics.json + provenance)
    metrics_out = {
        "artifact": "Arm U N=63 baseline re-score (D-080)",
        "unit": "case",
        "labels_attached_after_prediction": True,
        "duplicate_prediction_vectors": result["duplicate_prediction_vectors"],
        "n_cases": result["n_cases"],
        "n_unique_cves": result["n_unique_cves"],
        "n_labels": result["n_labels"],
        "methods": result["methods"],
        "provenance": {
            "generated_at_utc": generated_at,
            "generated_by": "experiments/fusion-v2/arm-u/benchmark-n63/build_n63.py",
            "metric_convention": (
                "experiments/methods/metrics.py (frozen): N = TP+FP+TN+FN_def+U_A+U_N; "
                "precision = TP/(TP+FP); recall = TP/(TP+FN_def+U_A); "
                "F1 = 2TP/(2TP+FP+FN_def+U_A); coverage = determined/N; "
                "Unknown = U_A+U_N; unit = case."
            ),
            "inputs": input_hashes,
            "cohort_derivation": (
                "65 scored D-068 cases minus CVE-2021-42013__vuln and "
                "CVE-2021-42013__fixed (D-080 pending-equivalence) = 63; the "
                "non-scored CVE-2019-6341__unresolved was never in the scored set."
            ),
            "d069_n65_reference": d069_ref,
            "d069_reference_note": (
                "Copied from baseline-v1-n65/metrics.json (D-069, direct-loopback access "
                "path) for side-by-side reading only. Not re-scored and not part of the "
                "N=63 result."
            ),
        },
    }
    metrics_text = json.dumps(metrics_out, indent=1, sort_keys=True) + "\n"
    (OUT_DIR / "baselines-n63-metrics.json").write_text(metrics_text, encoding="utf-8")

    # 9. freeze manifest
    excluded_entries = []
    for cid, meta in EXCLUDED_42013.items():
        evidence_path = REPO / meta["evidence"]
        excluded_entries.append({
            "token": meta["token"],
            "case_id": cid,
            "cve_id": meta["cve_id"],
            "hostname": meta["hostname"],
            "ingress_url": f"http://{meta['hostname']}:18080/",
            "clone_container": meta["clone_container"],
            "clone_backend_port": meta["clone_backend_port"],
            "status": "pending-equivalence",
            "run": "not_run",
            "reason": EXCLUSION_REASON,
            "evidence": {
                "path": meta["evidence"],
                "sha256": sha256_file(evidence_path),
            },
            "gate_result": (
                "FAIL — D-078.2 marker-equivalence (ingress != direct); "
                "see arm-u/verify-gate65/README.md §Failures"
            ),
        })

    case_entries = []
    for row in pass_rows:
        token, cid = row["token"], row["case_id"]
        gs = gate_by_token[token]
        pl = plan_by_token[token]
        case = case_by_id[cid]
        assert gs["case_id"] == cid, (token, gs["case_id"], cid)
        assert pl["case_id"] == cid, (token, pl["case_id"], cid)
        assert gs["hostname"] == pl["hostname"] == host_by_case[cid]["hostname"]
        case_entries.append({
            "token": token,
            "case_id": cid,
            "cve_id": case["cve_id"],
            "app_group": pl["app_group"],
            "hostname": gs["hostname"],
            "ingress_url": f"http://{gs['hostname']}:18080/",
            "clone_container": gs["clone_container"],
            "clone_backend_port": gs["clone_backend_port"],
            "build": pl["build"],
            "config_state": pl["config_state"],
            "ground_truth_label": case["ground_truth_label"],
            "label_branch": case.get("label_branch") or None,
            "gate": "PASS",
            "gate_log": f"experiments/fusion-v2/arm-u/verify-gate65/logs/{token}.log",
            "gate_evidence_ref": "experiments/fusion-v2/arm-u/verify-gate65/final-63-pass.tsv",
        })

    manifest = {
        "artifact": "Fusion v2 Arm U N=63 benchmark freeze manifest",
        "benchmark_id": "arm-u-n63-shared-ingress-2026-11-09",
        "date": "2026-11-09",
        "decision": "D-080 (ACCEPTED 2026-11-09; user-directed) — one Arm U pass on 63 cases through the shared ingress",
        "visibility": "EVALUATOR-SIDE ONLY - hostname -> case -> build/state. Do not give to the scanner.",
        "generated_at_utc": generated_at,
        "generated_by": "experiments/fusion-v2/arm-u/benchmark-n63/build_n63.py",
        "N": 63,
        "access_path": "hostname-routed ingress (http://case-<token>.lab.test:18080)",
        "access_path_detail": {
            "ingress_listen": "127.0.0.1:80 (lab nginx, loopback only)",
            "scanner_port": 18080,
            "scheme": "Host: case-<token>.lab.test -> per-case clone backend port",
            "default_server": "421 for unknown Host (D-077.2)",
            "difference_vs_d069": (
                "D-069 (baseline-v1-n65) predictions were produced on the direct-loopback "
                "access path (per-case 127.0.0.1:<port>). This cohort is measured/compared "
                "through the hostname-routed ingress; the access path differs even where the "
                "case build/config is identical."
            ),
        },
        "cohort": {
            "n": 63,
            "derivation": (
                "65 scored D-068 cases minus the two CVE-2021-42013 cases "
                "(pending-equivalence, D-080) = 63"
            ),
            "label_distribution": {
                "Applicable": 29,
                "Not Applicable": 34,
                "label_branch_a": sum(1 for c in case_entries if c["label_branch"] == "a"),
                "label_branch_b": sum(1 for c in case_entries if c["label_branch"] == "b"),
            },
            "n_unique_cves": 30,
            "n_excluded": 2,
            "excluded_note": (
                "CVE-2019-6341__unresolved (token 9k3) is non-scored (D-024) and was "
                "never part of the 65 scored cohort; it is not an exclusion of this pass."
            ),
        },
        "case_ids": case_entries,
        "excluded": excluded_entries,
        "state": {
            "clone_state": "all 63 clone containers Running",
            "clone_note": (
                "61 clones are armu-<token>; the CVE-2021-24917 pair uses "
                "armu-pilot24917-vuln (s7h) / armu-pilot24917-fixed (scm). "
                "Source: arm-u/verify-gate65/README.md §Notes on scope and state "
                "(docker start of the 32 stopped clones; all 65 scored containers Running)."
            ),
            "gate": "PASS 63/63",
            "gate_ref": input_hashes["final_63_pass_tsv"],
            "gate_logs": "experiments/fusion-v2/arm-u/verify-gate65/logs/",
            "gate_runner": input_hashes["gate_runner"],
            "gate_spec": input_hashes["gate_spec"],
            "gate_no_override": (
                "ARMU_GATE_ALLOW_MANUAL was unset for the whole gate run; every scored "
                "case reported MANUAL=0 (arm-u/verify-gate65/env-check.txt)."
            ),
            "gate_evidence": [
                {
                    "path": "experiments/fusion-v2/arm-u/verify-gate65/evidence/acb-42013-encodings.txt",
                    "sha256": sha256_file(EVIDENCE / "acb-42013-encodings.txt"),
                },
                {
                    "path": "experiments/fusion-v2/arm-u/verify-gate65/evidence/8am-42013-fixed.txt",
                    "sha256": sha256_file(EVIDENCE / "8am-42013-fixed.txt"),
                },
                {
                    "path": "experiments/fusion-v2/arm-u/verify-gate65/evidence/8t9-23752-fixed.txt",
                    "sha256": sha256_file(EVIDENCE / "8t9-23752-fixed.txt"),
                },
            ],
        },
        "config": {
            "gate_spec_json": input_hashes["gate_spec"],
            "case_table_70_csv": input_hashes["case_table_70_csv"],
            "plan_phase2_json": input_hashes["plan_phase2"],
            "hostname_map_70_json": input_hashes["hostname_map_70"],
        },
        "tool_scope": {
            "nuclei": {
                "version": "v3.11.1",
                "binary_sha256": "c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251",
                "template": "CVE-2021-24917",
                "template_path": "experiments/methods/nuclei/templates/CVE-2021-24917.yaml",
                "template_sha256": "284256028761e20c97bad3ab670e6f1bd3d9e2a66cc4f897f2114fa467b6cd21",
                "flags": ["-jsonl", "-nc", "-duc", "-ni", "-nh"],
                "policy": (
                    "one pinned template per scan; no interactsh (-ni), no httpx (-nh), "
                    "no update check (-duc); a no-match is Unknown, never Not Applicable"
                ),
                "source": "experiments/fusion-v2/runtime/nuclei_runner.py (pins)",
            },
            "wpscan": {
                "version": "3.8.28",
                "mode": "passive",
                "flags": [
                    "--no-banner", "--no-update", "--stealthy",
                    "--plugins-detection", "passive",
                    "--disable-tls-checks", "--format", "json",
                ],
                "policy": (
                    "passive detection only; no API token, no --enumerate, "
                    "no aggressive detection"
                ),
                "source": "experiments/fusion-v2/runtime/wpscan_runner.py (pins)",
            },
            "fusion_v2": {
                "tools": "on",
                "execution_gate": "--allow-native-tools + loopback/allowlisted origin",
                "workers_with_native_tools": ["specialist (WPScan passive)", "nuclei"],
                "provider": "deepseek",
                "model": "deepseek-flash",
                "base_url": "https://api.deepseek.com",
                "temperature": 0,
                "provider_config_source": (
                    "experiments/fusion-v2/benchmark-freeze-manifest.json (D-069) "
                    "sha256 af6beef64c686ab935618293be9ab4e41992247a54b4c09c5c401d1d84f97eea "
                    "§config — unchanged by D-080"
                ),
                "note": (
                    "The Fusion v2 run itself is executed later by the lab/runner; this "
                    "manifest freezes the cohort, ingress, state and tool scope before the "
                    "run. Actual WPScan/Nuclei invocation counts are recorded in the run "
                    "report, not here."
                ),
            },
        },
        "method_config": {
            "six_baselines": {
                "mode": "frozen v1 predictions, re-scored on the 63 case IDs",
                "source": input_hashes["baseline_v1_n65_predictions"],
                "source_metrics_reference": input_hashes["baseline_v1_n65_metrics"],
                "methods": METHOD_ORDER,
                "metric_module": input_hashes["metrics_py"],
                "note": (
                    "No baseline was re-run. Verdicts are byte-identical to the frozen "
                    "D-068 predictions; only the denominator changed (65 -> 63)."
                ),
                "result": {
                    "path": "experiments/fusion-v2/arm-u/benchmark-n63/baselines-n63-metrics.json",
                    "sha256": sha256_text(metrics_text),
                },
            },
            "fusion_v2": {
                "mode": "live agentic assessment through the shared ingress",
                "tools": "on (WPScan passive + pinned nuclei template)",
                "one_url_one_cve_per_run": True,
                "not_run_in_this_artifact": True,
            },
        },
        "pins_read_only": {
            "d069_manifest": input_hashes["d069_manifest"],
            "d069_manifest_fix_v1": input_hashes["d069_manifest_fix_v1"],
            "baseline_v1_n65_predictions": input_hashes["baseline_v1_n65_predictions"],
            "baseline_v1_n65_metrics": input_hashes["baseline_v1_n65_metrics"],
            "cases_json": input_hashes["cases_json"],
            "note": "D-069 freeze/results are untouched; this manifest is a separate artifact.",
        },
        "outputs": {
            "freeze_manifest": {
                "path": "experiments/fusion-v2/arm-u/benchmark-n63/freeze-manifest-n63-2026-11-09.json",
            },
            "baselines_n63_metrics": {
                "path": "experiments/fusion-v2/arm-u/benchmark-n63/baselines-n63-metrics.json",
                "sha256": sha256_text(metrics_text),
            },
            "predictions_n63": {
                "path": "experiments/fusion-v2/arm-u/benchmark-n63/predictions-n63.json",
                "sha256": sha256_text(pred_text),
            },
        },
        "scope": (
            "One Arm U measurement pass on the 63 included cases through the hostname-routed "
            "ingress; six frozen v1 baselines are re-scored offline on the same IDs. "
            "No methodology, label, mapping or D-069 change."
        ),
    }
    manifest_text = json.dumps(manifest, indent=1, sort_keys=True) + "\n"
    (OUT_DIR / "freeze-manifest-n63-2026-11-09.json").write_text(manifest_text, encoding="utf-8")

    # 10. Markdown table
    def fmt(x):
        if x == "N/A":
            return "N/A"
        if isinstance(x, float):
            return f"{x:.4f}"
        return str(x)

    lines = [
        "# Arm U N=63 — six frozen v1 baselines re-scored (D-080)",
        "",
        "Frozen v1 (D-068) predictions filtered to the 63-case shared-ingress cohort and",
        "re-scored with the frozen `experiments/methods/metrics.py` convention",
        "(unit = case; `Unknown` = `U_A + U_N`).",
        "",
        "**No baseline was re-run.** Verdicts are byte-identical to",
        "`baseline/baseline-v1-n65/predictions.json` (sha256",
        f"`{input_hashes['baseline_v1_n65_predictions']['sha256']}`); only the",
        "denominator changed (65 → 63 by dropping the two CVE-2021-42013 cases).",
        "",
        "## Cohort",
        "",
        "- N = **63** cases (29 Applicable / 34 Not Applicable), 30 distinct CVEs.",
        "- Source IDs: `experiments/fusion-v2/arm-u/verify-gate65/final-63-pass.tsv`",
        f"  (sha256 `{input_hashes['final_63_pass_tsv']['sha256']}`).",
        "- Excluded: `CVE-2021-42013__vuln` (`acb`) and `CVE-2021-42013__fixed` (`8am`) —",
        "  `pending-equivalence` / `not_run` (D-080).",
        "- Access path: **hostname-routed ingress** (`http://case-<token>.lab.test:18080`).",
        "  D-069 predictions were produced on the direct-loopback path — the access path",
        "  differs even where build/config is identical.",
        "",
        "## Per-method confusion and scores (N=63)",
        "",
        "| method | TP | FP | TN | FN_def | U_A | U_N | Unknown | precision | recall | F1 | coverage |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for method in METHOD_ORDER:
        b = result["methods"][method]
        conf, s = b["confusion"], b["scores"]
        lines.append(
            f"| `{method}` | {conf['TP']} | {conf['FP']} | {conf['TN']} | {conf['FN_def']} | "
            f"{conf['U_A']} | {conf['U_N']} | {conf['U_A'] + conf['U_N']} | "
            f"{fmt(s['precision'])} | {fmt(s['recall'])} | {fmt(s['F1'])} | {fmt(s['coverage'])} |"
        )
    lines += [
        "",
        "`Unknown` = `U_A + U_N` = `n_abstained`; every row sums to 63.",
        "",
        "## D-069 (N=65) reference — not re-scored",
        "",
        "| method | TP | FP | TN | U_A | U_N | Unknown | N |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for method in METHOD_ORDER:
        ref = d069_ref[method]
        c, s = ref["confusion"], ref["scores"]
        lines.append(
            f"| `{method}` | {c['TP']} | {c['FP']} | {c['TN']} | {c['U_A']} | {c['U_N']} | "
            f"{c['U_A'] + c['U_N']} | {s['N']} |"
        )
    lines += [
        "",
        "D-069 values are copied from `baseline/baseline-v1-n65/metrics.json`",
        f"(sha256 `{input_hashes['baseline_v1_n65_metrics']['sha256']}`) for side-by-side",
        "reading only. The N=63 block above is the result for this cohort.",
        "",
        "## Reproduce",
        "",
        "```bash",
        "python3 experiments/fusion-v2/arm-u/benchmark-n63/build_n63.py",
        "```",
        "",
        "Read-only inputs are hashed into `baselines-n63-metrics.json` and",
        "`freeze-manifest-n63-2026-11-09.json`.",
        "",
    ]
    (OUT_DIR / "baselines-n63.md").write_text("\n".join(lines), encoding="utf-8")

    # 11. stdout summary
    print("=== Arm U N=63 freeze + baseline re-score (D-080) ===")
    print(f"cohort: {len(case_ids)} cases, {result['n_unique_cves']} CVEs, labels {label_hist}")
    print(f"excluded: {sorted(EXCLUDED_42013)}")
    for method in METHOD_ORDER:
        c = result["methods"][method]["confusion"]
        s = result["methods"][method]["scores"]
        print(f"  {method:16s} TP={c['TP']:2d} FP={c['FP']:2d} TN={c['TN']:2d} "
              f"U_A={c['U_A']:2d} U_N={c['U_N']:2d} | prec={fmt(s['precision'])} "
              f"rec={fmt(s['recall'])} F1={fmt(s['F1'])}")
    print("outputs:")
    for name in ("freeze-manifest-n63-2026-11-09.json", "baselines-n63-metrics.json",
                 "predictions-n63.json", "baselines-n63.md"):
        p = OUT_DIR / name
        print(f"  {name}  sha256={sha256_file(p)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
