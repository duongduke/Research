"""Offline follow-up of fix-v1 completeness and absence gates.

Synthetic HTTP responses, actual Services/LiveAdapter/claims.accept, no socket
or provider. Temporary raw captures are hashed and verified, then removed.
This is an acceptance-path diagnostic, not a live LLM result or benchmark.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path


REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "experiments" / "fusion-v2"))

import cli
from adapters.live import LiveAdapter
from rules import claims
from rules.verifier import _contract_verdict
from runtime.raw_manifest import RawManifest
from runtime.transport import FakeTransport
from schemas import Claim, Observation


def run(services, name, case_id, check_id, assertion, value, response):
    assessment_id = services.bridge.assessment_id(case_id)
    case_view = services.bridge.case_view(assessment_id)
    knowledge = services.knowledge.get(case_view["cve_id"])
    request = services.bridge.assessment_request(assessment_id, allowed_paths=["/"])
    with tempfile.TemporaryDirectory(prefix="review-gate-", dir=REPO / "tmp") as temp:
        manifest = RawManifest(name, repo_root=REPO)
        adapter = LiveAdapter(
            bridge=services.bridge,
            knowledge=services.knowledge,
            transport=FakeTransport(default_response=response),
            target_config={case_id: {"base_url": "http://127.0.0.1:8930"}},
            raw_dir=Path(temp) / "raw",
            raw_manifest=manifest,
            evidence_contracts=services.live_contracts,
            repo_root=REPO,
        )
        result = adapter.lookup(assessment_id, check_id)
        record = result["records"][0]
        observation = Observation(
            observation_id="obs-" + name,
            run_id=name,
            assessment_id=assessment_id,
            task_id="task-" + name,
            target_id=request.target_id,
            component=case_view.get("component"),
            cve_id=knowledge.cve_id,
            actor_scope=request.actor_scope,
            timestamp="2026-11-04T00:00:00Z",
            tool="fake-live",
            tool_version="review",
            check_id=check_id,
            execution_status="ok",
            artifact_refs=[record["artifact_ref"]],
            artifact_hashes=[record["artifact_sha256"]],
            acquisition_mode="live",
            result=record,
        )
        proposal = Claim(
            claim_id="claim-" + name,
            run_id=name,
            assessment_id=assessment_id,
            assertion_id=assertion,
            value=value,
            evidence_refs=[observation.observation_id],
            source_group="live:" + check_id,
            scope=claims.scope_for(request, knowledge.cve_id),
            acceptance="pending",
            reason="synthetic proposal",
            details={"check_id": check_id, "excerpt_sha256": record["excerpt_sha256"]},
        )
        accepted = claims.accept(
            proposal,
            knowledge=knowledge,
            request=request,
            observations={observation.observation_id: observation},
            raw_manifest=manifest,
            evidence_contracts=services.live_contracts,
        )
        contract = services.live_contracts.get(check_id)
        out = {
            "name": name,
            "case_id": case_id,
            "check_id": check_id,
            "adapter_status": result["status"],
            "observation_errors": observation.validate(),
            "claim_errors": proposal.validate(),
            "response_complete": record["response_complete"],
            "received_bytes": record["received_bytes"],
            "truncated": record["truncated"],
            "coverage_incomplete": record["coverage_incomplete"],
            "proposed": value,
            "accepted_value": accepted.value,
            "acceptance": accepted.acceptance,
            "reason": accepted.reason,
            "contract_present": bool(contract),
            "software_checks": accepted.details["verification"]["checks"],
        }
        # These source paths belong to the temporary synthetic capture and would
        # vary on each run. Retain hashes/results but avoid stale path claims.
        for view in out["software_checks"].get("evidence_view") or []:
            view["artifact_ref"] = "<temporary synthetic capture; verified then removed>"
        if contract:
            out["view_contract"] = _contract_verdict(record["excerpt"], contract)
        return out


def main():
    services = cli.Services()
    results = []
    case_id = "CVE-2023-6553__1_3_7_active"
    check_id = "probe_direct_file_reachable"
    for name, response in [
        ("incomplete-empty", {"status": 200, "body": b"",
                              "headers": {"Content-Length": "63"},
                              "complete": False, "declared_content_length": 63,
                              "received_bytes": 0}),
        ("complete-empty", {"status": 200, "body": b"",
                            "headers": {"Content-Length": "0"}, "complete": True}),
        ("complete-rewrite", {"status": 200,
                              "body": b"<html>soft 404 / frontend rewrite</html>",
                              "headers": {"Content-Type": "text/html"}, "complete": True}),
    ]:
        results.append(run(services, name, case_id, check_id,
                           "p_plugin_files_present", "True", response))

    asset = '<script src="/wp-content/plugins/ele-custom-skin/assets/js/ecs.js?ver=3.1.4"></script>'
    for name, body in [("short-false-witness", asset),
                       ("long-false-witness", asset + "A" * 25000)]:
        results.append(run(
            services, name, "CVE-2022-21661__vuln", "observe_fixture_asset_version",
            "p_trigger_plugin_present", "False", {"status": 200, "body": body.encode(),
                "headers": {"Content-Type": "text/html"}, "complete": True},
        ))

    document = {
        "kind": "synthetic offline acceptance-path diagnostic; no live LLM inference",
        "contract_version": services.live_contracts.meta.get("version"),
        "results": results,
    }
    output = Path(__file__).with_name("audit.json")
    output.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(output)
    for item in results:
        print(item["name"], item["accepted_value"], item["acceptance"])


if __name__ == "__main__":
    main()
