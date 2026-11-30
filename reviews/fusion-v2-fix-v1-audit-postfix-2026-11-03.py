"""Post-fix audit for Fusion v2 fix-v1 — F1/F2/F3 (D-070 §8), offline only.

Same three synthetic reproductions as ``reviews/fusion-v2-fix-v1-audit-2026-11-03.py``
(the bodies and the claim construction are copied verbatim from it), plus the
extra F1 shapes and the F2 verifier gate.  No network, no lab, no DeepSeek, no
benchmark: only ``FakeTransport``, the real ``claims.accept`` path and the raw
captures already in the workspace.

Output (a NEW path; the review's ``audit.json`` is never overwritten):
``reviews/artifacts/fusion-v2-fix-v1-postfix-2026-11-03/audit-postfix.json``.

These responses are synthetic.  They are not benchmark results, not a new FP/FN
measurement and not evidence about a live target.
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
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

# --------------------------------------------------------------------------- #
# synthetic bodies — copied verbatim from the review script
# --------------------------------------------------------------------------- #
generator_body = (
    "A" * 9000 + 'content="other"' + "B" * 6000 + "WordPress blog" + "C" * 9000
    + '<meta name="generator" content="WordPress 5.8.2" />' + "D" * 20000
)
um_body = '<body class="page-id-6">' + "A" * 19000
for marker in ("HTTP/1.1", "<body", "page-id-6", "um-form", "user_login-7", "_wpnonce"):
    um_body += " " + marker + " " + "B" * 2490

#: F2 "absent on a big page": page-id-6 in the head, no form marker anywhere.
#: ``false_when`` matches here (200 + page-id-6 + no um-form), but the view is
#: truncated, so absence inside it is not evidence of absence.
um_body_absent = '<body class="page-id-6">' + "A" * 20000


def compare_excerpt(check_id, body):
    """Raw vs excerpt contract verdict for one synthetic response."""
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
        "coverage_incomplete": metadata["coverage_incomplete"],
        "coverage_gaps": metadata["coverage_gaps"],
        "windows": metadata["windows"],
    }


RESPONSES = {
    # (D-070 §8 F1 test matrix)
    "complete_empty": {
        "status": 200, "reason": "OK", "headers": {"Content-Length": "0"},
        "body": b"", "complete": True, "declared_content_length": 0, "received_bytes": 0,
        "incomplete_reason": None,
    },
    "incomplete_empty": {
        "status": 200, "reason": "OK", "headers": {"Content-Length": "63"},
        "body": b"", "complete": False, "declared_content_length": 63, "received_bytes": 0,
        "incomplete_reason": "IncompleteRead(0 bytes read, 63 more expected)",
    },
    "partial_nonempty": {
        "status": 200, "reason": "OK", "headers": {"Content-Length": "120"},
        "body": b"<html><body>partial", "complete": False,
        "declared_content_length": 120, "received_bytes": 20,
        "incomplete_reason": "IncompleteRead(20 bytes read, 100 more expected)",
    },
    "rewritten_200": {
        "status": 200, "reason": "OK", "headers": {"Content-Length": "35"},
        "body": b"<html><body>soft 404 rewrite</body></html>",
        "complete": True, "declared_content_length": 35, "received_bytes": 35,
        "incomplete_reason": None,
    },
}


def _adapter(services, temp, response):
    case_id = "CVE-2023-6553__1_3_7_active"
    manifest = RawManifest("review-fix-v1-postfix", repo_root=REPO)
    adapter = LiveAdapter(
        bridge=services.bridge, knowledge=services.knowledge,
        transport=FakeTransport(default_response=response),
        target_config={case_id: {"base_url": "http://127.0.0.1:8930"}},
        raw_dir=Path(temp) / "raw", raw_manifest=manifest,
        evidence_contracts=services.live_contracts, repo_root=REPO,
    )
    return case_id, adapter, manifest


def _accept(services, case_id, check_id, assertion_id, value, record, manifest, run_id):
    assessment_id = services.bridge.assessment_id(case_id)
    knowledge = services.knowledge.get(services.bridge.case_view(assessment_id)["cve_id"])
    request = services.bridge.assessment_request(assessment_id, allowed_paths=["/"])
    observation = Observation(
        observation_id=f"obs-{run_id}", run_id=run_id,
        assessment_id=assessment_id, task_id=f"task-{run_id}",
        target_id=request.target_id, component=knowledge.component if hasattr(knowledge, "component") else None,
        cve_id=knowledge.cve_id, actor_scope=request.actor_scope, timestamp=now_utc(),
        tool="fake-live", tool_version="review", check_id=check_id, execution_status="ok",
        artifact_refs=[record["artifact_ref"]], artifact_hashes=[record["artifact_sha256"]],
        acquisition_mode="live", result=record,
    )
    proposal = Claim(
        claim_id=f"claim-{run_id}", run_id=run_id, assessment_id=assessment_id,
        assertion_id=assertion_id, value=value,
        evidence_refs=[observation.observation_id],
        source_group=f"live:{check_id}",
        scope=claims.scope_for(request, knowledge.cve_id), acceptance="pending",
        reason="Synthetic model proposal (post-fix audit)",
        details={"check_id": check_id, "excerpt_sha256": record["excerpt_sha256"]},
    )
    accepted = claims.accept(
        proposal, knowledge=knowledge, request=request,
        observations={observation.observation_id: observation},
        raw_manifest=manifest, evidence_contracts=services.live_contracts,
    )
    verification = accepted.details["verification"]
    return {
        "accepted_value": accepted.value,
        "acceptance": accepted.acceptance,
        "reason": accepted.reason,
        "checks": {key: verification["checks"].get(key)
                   for key in ("g7", "completeness", "contract", "view_coverage")},
    }


def incomplete_claim():
    """F1: the review's reproduction, for each response shape."""
    services = cli.Services()
    out = {}
    scratch = (REPO / "tmp").resolve()
    scratch.mkdir(exist_ok=True)
    for name, response in RESPONSES.items():
        with tempfile.TemporaryDirectory(prefix="postfix-f1-", dir=scratch) as temp:
            assert Path(temp).resolve().is_relative_to(scratch)
            case_id, adapter, manifest = _adapter(services, temp, response)
            assessment_id = services.bridge.assessment_id(case_id)
            outcome = adapter.lookup(assessment_id, "probe_direct_file_reachable")
            record = outcome["records"][0]
            accepted = _accept(services, case_id, "probe_direct_file_reachable",
                               "p_plugin_files_present", "True", record, manifest,
                               f"postfix-f1-{name}")
            out[name] = {
                "synthetic_model_proposal": True,
                "adapter_status": outcome["status"],
                "response_complete": record["response_complete"],
                "received_bytes": record["received_bytes"],
                "declared_content_length": record["declared_content_length"],
                "has_incomplete_marker": "response incomplete" in record["excerpt"],
                "executable_contract": services.live_contracts.get("probe_direct_file_reachable"),
                "body_required": services.live_contracts.requires_body(
                    "probe_direct_file_reachable"),
                **accepted,
            }
    return out


def header_only_claim_from_partial_response():
    """F1: a header/status-only check keeps its value on an incomplete response."""
    services = cli.Services()
    case_id = "CVE-2021-41773__weakened_249"
    response = {
        "status": 200, "reason": "OK",
        "headers": {"Server": "Apache/2.4.49", "Content-Length": "500"},
        "body": b"<html>", "complete": False,
        "declared_content_length": 500, "received_bytes": 6,
        "incomplete_reason": "IncompleteRead(6 bytes read, 494 more expected)",
    }
    scratch = (REPO / "tmp").resolve()
    with tempfile.TemporaryDirectory(prefix="postfix-f1h-", dir=scratch) as temp:
        manifest = RawManifest("review-fix-v1-postfix", repo_root=REPO)
        adapter = LiveAdapter(
            bridge=services.bridge, knowledge=services.knowledge,
            transport=FakeTransport(default_response=response),
            target_config={case_id: {"base_url": "http://127.0.0.1:8083"}},
            raw_dir=Path(temp) / "raw", raw_manifest=manifest,
            evidence_contracts=services.live_contracts, repo_root=REPO,
        )
        assessment_id = services.bridge.assessment_id(case_id)
        outcome = adapter.lookup(assessment_id, "observe_server_header")
        record = outcome["records"][0]
        accepted = _accept(services, case_id, "observe_server_header",
                           "p_version_observed", "True", record, manifest,
                           "postfix-f1-header")
        return {
            "check_id": "observe_server_header",
            "response_complete": record["response_complete"],
            "body_required": services.live_contracts.requires_body("observe_server_header"),
            **accepted,
        }


def um_claim(value, body, run_id):
    """F2: a UM claim from the synthetic view."""
    services = cli.Services()
    case_id = "CVE-2023-3460__vuln"
    scratch = (REPO / "tmp").resolve()
    with tempfile.TemporaryDirectory(prefix="postfix-f2-", dir=scratch) as temp:
        manifest = RawManifest("review-fix-v1-postfix", repo_root=REPO)
        adapter = LiveAdapter(
            bridge=services.bridge, knowledge=services.knowledge,
            transport=FakeTransport(default_response={
                "status": 200, "reason": "OK",
                "headers": {"Content-Type": "text/html; charset=UTF-8"},
                "body": body,
            }),
            target_config={case_id: {"base_url": "http://127.0.0.1:8830"}},
            raw_dir=Path(temp) / "raw", raw_manifest=manifest,
            evidence_contracts=services.live_contracts, repo_root=REPO,
        )
        assessment_id = services.bridge.assessment_id(case_id)
        outcome = adapter.lookup(assessment_id, "probe_um_register_form")
        record = outcome["records"][0]
        verdict = _contract_verdict(record["excerpt"], services.live_contracts["probe_um_register_form"])
        accepted = _accept(services, case_id, "probe_um_register_form",
                           "p_open_registration_form", value, record, manifest, run_id)
        return {
            "claim_value": value,
            "truncated": record["truncated"],
            "coverage_incomplete": record["coverage_incomplete"],
            "coverage_gaps": record["coverage_gaps"],
            "excerpt_contract": verdict,
            "excerpt_bytes": len(record["excerpt"].encode("utf-8")),
            **accepted,
        }


def coverage_flag_demo():
    """F2: the packer reports coverage_incomplete when it cannot keep every anchor.

    Ten contract anchors (one per synthetic pattern literal) spread over ~40 kB:
    more anchors than ``MAX_MATCH_WINDOWS`` at any radius, so the packer keeps the
    highest-priority ones and names the omitted slices.
    """
    import adapters.live as live_module

    body = "A" * 9000 + "".join(f" token{index:02d}-marker " + "Z" * 6000 for index in range(10))
    full = "HTTP/1.1 200 OK\n\n" + body
    patterns = [f"(?s)token{index:02d}-marker" for index in range(10)]
    head_end, windows, gaps = live_module._signal_windows(full, 8000, patterns)
    return {
        "n_patterns": len(patterns),
        "n_anchors": len(live_module._pattern_anchors(full, 8000, patterns)),
        "n_windows": len(windows),
        "n_gaps": len(gaps),
        "coverage_incomplete": bool(gaps),
        "kept_bytes": live_module._windows_bytes(full, windows),
        "max_window_bytes": live_module.MAX_WINDOW_BYTES,
        "max_windows": live_module.MAX_MATCH_WINDOWS,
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
    from collections import Counter
    return {
        "freeze_sha256": hashlib.sha256(freeze_path.read_bytes()).hexdigest(),
        "n_frozen_files": len(freeze["files"]),
        "frozen_file_mismatches": mismatches,
        "v3_backup_sha256": hashlib.sha256(
            (FUSION / "config/evidence-contracts-live-v3.json").read_bytes()
        ).hexdigest(),
        "v4_backup_sha256": hashlib.sha256(
            (FUSION / "config/evidence-contracts-live-v4.json").read_bytes()
        ).hexdigest(),
        "v5_sha256": hashlib.sha256(
            (FUSION / "config/evidence-contracts-live.json").read_bytes()
        ).hexdigest(),
        "attribution_entries": len(rebuilt["entries"]),
        "attribution_summary_matches": old["summary"] == rebuilt["summary"],
        "attribution_primary_counts": dict(Counter(
            entry["primary_defect"] for entry in rebuilt["entries"])),
        "planner_stop_count": len(planner),
        "planner_cases_all_baseline_unknown": all(
            baseline["methods"]["fusion"][case] == "Unknown" for case in planner
        ),
    }


report = {
    "artifact": "Synthetic offline post-fix reproductions (F1/F2/F3); not benchmark results",
    "review_script": "reviews/fusion-v2-fix-v1-audit-2026-11-03.py (bodies + claim "
                     "construction copied verbatim)",
    "F1_incomplete_claim": incomplete_claim(),
    "F1_header_only_from_partial": header_only_claim_from_partial_response(),
    "F2_oversized_merged_window": compare_excerpt("probe_um_register_form", um_body),
    "F2_um_claim_true": um_claim("True", um_body, "postfix-f2-true"),
    "F2_um_claim_false_from_truncated_view": um_claim(
        "False", um_body_absent, "postfix-f2-false"),
    "F2_coverage_flag": coverage_flag_demo(),
    "F3_repeated_anchors": compare_excerpt("observe_wp_generator", generator_body),
    "version_and_attribution": version_and_attribution(),
}
output = REPO / "reviews/artifacts/fusion-v2-fix-v1-postfix-2026-11-03/audit-postfix.json"
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(report, ensure_ascii=False, indent=2))
