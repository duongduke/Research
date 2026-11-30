"""Offline review reproductions; no network, lab, benchmark or source mutation.

Run from any directory: python -B <this file>
Synthetic responses are generated here; these are not new benchmark results.
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
FUSION = REPO / "experiments/fusion-v2"
sys.path.insert(0, str(FUSION))

import cli
from adapters.live import LiveAdapter, load_live_contracts
from rules import claims
from rules.verifier import _contract_verdict
from runtime.ledger import now_utc
from runtime.raw_manifest import RawManifest
from runtime.transport import FakeTransport, TransportResponse
from schemas import Claim, Observation


def compare_excerpt(check_id, body):
    adapter = object.__new__(LiveAdapter)
    adapter.max_chars = 8000
    contract = load_live_contracts()[check_id]
    response = TransportResponse(200, "OK", {}, body)
    excerpt, metadata = adapter._excerpt(response, "http://127.0.0.1:8830", contract)
    raw = adapter._raw_text("GET", "http://127.0.0.1:8830", {}, None, response)
    raw_response = raw.split("--- response ---\n", 1)[1]
    return {
        "check_id": check_id,
        "raw_contract": _contract_verdict(raw_response, contract),
        "excerpt_contract": _contract_verdict(excerpt, contract),
        "excerpt_bytes": len(excerpt.encode("utf-8")),
        "truncated": metadata["truncated"],
        "windows": metadata["windows"],
    }


def incomplete_claim():
    services = cli.Services()
    case_id = "CVE-2023-6553__1_3_7_active"
    assessment_id = services.bridge.assessment_id(case_id)
    knowledge = services.knowledge.get("CVE-2023-6553")
    request = services.bridge.assessment_request(assessment_id, allowed_paths=["/"])
    scratch = (REPO / "tmp").resolve()
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="review-fix-v1-", dir=scratch) as temp:
        # Validate the resolved temporary target before its automatic cleanup.
        assert Path(temp).resolve().is_relative_to(scratch)
        manifest = RawManifest("review-fix-v1", repo_root=REPO)
        transport = FakeTransport(default_response={
            "status": 200, "reason": "OK", "headers": {"Content-Length": "63"},
            "body": b"", "complete": False, "declared_content_length": 63,
            "received_bytes": 0,
            "incomplete_reason": "IncompleteRead(0 bytes read, 63 more expected)",
        })
        adapter = LiveAdapter(
            bridge=services.bridge, knowledge=services.knowledge, transport=transport,
            target_config={case_id: {"base_url": "http://127.0.0.1:8930"}},
            raw_dir=Path(temp) / "raw", raw_manifest=manifest,
            evidence_contracts=services.live_contracts, repo_root=REPO,
        )
        outcome = adapter.lookup(assessment_id, "probe_direct_file_reachable")
        record = outcome["records"][0]
        observation = Observation(
            observation_id="obs-review-fix-v1", run_id="review-fix-v1",
            assessment_id=assessment_id, task_id="task-review-fix-v1",
            target_id=request.target_id, component="backup-backup",
            cve_id=knowledge.cve_id, actor_scope=request.actor_scope,
            timestamp=now_utc(),
            tool="fake-live", tool_version="review",
            check_id="probe_direct_file_reachable", execution_status="ok",
            artifact_refs=[record["artifact_ref"]],
            artifact_hashes=[record["artifact_sha256"]],
            acquisition_mode="live", result=record,
        )
        proposal = Claim(
            claim_id="claim-review-fix-v1", run_id="review-fix-v1",
            assessment_id=assessment_id, assertion_id="p_plugin_files_present",
            value="True", evidence_refs=[observation.observation_id],
            source_group="live:probe_direct_file_reachable",
            scope=claims.scope_for(request, knowledge.cve_id), acceptance="pending",
            reason="Synthetic model proposal: HTTP 200 and zero received bytes",
            details={"check_id": observation.check_id,
                     "excerpt_sha256": record["excerpt_sha256"]},
        )
        accepted = claims.accept(
            proposal, knowledge=knowledge, request=request,
            observations={observation.observation_id: observation},
            raw_manifest=manifest, evidence_contracts=services.live_contracts,
        )
        return {
            "synthetic_model_proposal": True,
            "adapter_status": outcome["status"],
            "response_complete": record["response_complete"],
            "received_bytes": record["received_bytes"],
            "declared_content_length": record["declared_content_length"],
            "has_incomplete_marker": "response incomplete" in record["excerpt"],
            "executable_contract": services.live_contracts.get(observation.check_id),
            "observation_errors": observation.validate(),
            "claim_errors": proposal.validate(),
            "accepted_value": accepted.value,
            "acceptance": accepted.acceptance,
            "reason": accepted.reason,
            "contract_checks": accepted.details["verification"]["checks"].get("contract"),
        }


def version_and_attribution():
    import csv
    import build_attribution_7delta as builder

    freeze_path = FUSION / "benchmark-freeze-manifest.json"
    freeze = json.loads(freeze_path.read_text(encoding="utf-8"))
    mismatches = []
    for rel, entry in freeze["files"].items():
        path = REPO / rel.replace("\\", "/")
        actual = hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None
        if actual != entry["sha256"]:
            mismatches.append({"path": rel, "expected": entry["sha256"], "actual": actual})
    old = json.loads(builder.OUT_JSON.read_text(encoding="utf-8"))
    rebuilt = json.loads(json.dumps(builder.build(old["generated_at_utc"])))
    with (FUSION / "campaign-2026-11-03/case-table.csv").open(
        encoding="utf-8", newline=""
    ) as handle:
        rows = list(csv.DictReader(handle))
    planner = [row["case_id"] for row in rows for rep in (1, 2, 3)
               if row[f"r{rep}_stop_reason"] == "planner-stop-error"]
    baseline = json.loads((FUSION / "baseline/baseline-v1-n65/predictions.json").read_text())
    return {
        "freeze_sha256": hashlib.sha256(freeze_path.read_bytes()).hexdigest(),
        "n_frozen_files": len(freeze["files"]),
        "frozen_file_mismatches": mismatches,
        "v3_backup_sha256": hashlib.sha256(
            (FUSION / "config/evidence-contracts-live-v3.json").read_bytes()
        ).hexdigest(),
        "v4_sha256": hashlib.sha256(
            (FUSION / "config/evidence-contracts-live.json").read_bytes()
        ).hexdigest(),
        "attribution_entries": len(rebuilt["entries"]),
        "attribution_summary_matches": old["summary"] == rebuilt["summary"],
        "attribution_primary_counts": dict(Counter(
            entry["primary_defect"] for entry in rebuilt["entries"])),
        "attribution_primary_defects_match": all(
            a["primary_defect"] == b["primary_defect"]
            for a, b in zip(old["entries"], rebuilt["entries"])
        ),
        "planner_stop_count": len(planner),
        "planner_by_cve": dict(Counter(case.split("__")[0] for case in planner)),
        "planner_cases_all_baseline_unknown": all(
            baseline["methods"]["fusion"][case] == "Unknown" for case in planner
        ),
    }


generator_body = (
    "A" * 9000 + 'content="other"' + "B" * 6000 + "WordPress blog" + "C" * 9000
    + '<meta name="generator" content="WordPress 5.8.2" />' + "D" * 20000
)
um_body = '<body class="page-id-6">' + "A" * 19000
for marker in ("HTTP/1.1", "<body", "page-id-6", "um-form", "user_login-7", "_wpnonce"):
    um_body += " " + marker + " " + "B" * 2490

report = {
    "artifact": "Synthetic offline review reproductions, not benchmark results",
    "incomplete_claim": incomplete_claim(),
    "repeated_anchors": compare_excerpt("observe_wp_generator", generator_body),
    "oversized_merged_window": compare_excerpt("probe_um_register_form", um_body),
    "version_and_attribution": version_and_attribution(),
    "full_pytest": "Not rerun: local Python 3.12 has no pytest module",
}
output = REPO / "reviews/artifacts/fusion-v2-fix-v1-2026-11-03/audit.json"
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(report, ensure_ascii=False, indent=2))
