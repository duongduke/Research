"""In-memory verifier/ledger reproduction; no model, socket or binary."""

import argparse
import hashlib
import json
from pathlib import Path
import sys
import types
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "experiments/fusion-v2"))

import cli
from schemas import Claim, Observation
from rules.claims import accept, scope_key_for
from rules.conclusion import assertion_ids_for, b_from_version_claim
from runtime.ledger import Ledger
from runtime.template_draft import with_draft_contracts


def reproduce():
    services = cli.Services()
    cve = "CVE-2017-1001000"
    knowledge = services.knowledge.get(cve)
    case = cli._synthetic_case_view(services, cve, "http://127.0.0.1:8830/")
    check = "draft_2017_1001000_version"
    assertion = "p_version_observed"
    contract = {
        "extract": {"patterns": [r"(4\.7\.1)"], "group": 1},
        "true_when": {"pattern": r"^4\.7\.1$", "on": "extracted"},
        "false_when": None, "ambiguity_when": None, "version_from": "extracted",
    }
    addition = {**contract, "maps_to": assertion, "validation_status": "verified",
                "request": {"method": "GET", "path": "/"}}
    contracts = with_draft_contracts(
        services.live_contracts, contracts={check: contract},
        probe_additions={cve: {check: addition}}, meta={},
    )
    request = types.SimpleNamespace(assessment_id="asm-review", target_id="target-review",
                                    access_model="U", actor_scope="unauth")
    scope = {"assessment_id": request.assessment_id, "target_id": request.target_id,
             "cve_id": cve, "access_model": "U", "actor_scope": "unauth"}
    scope_key = scope_key_for(scope)
    results = []
    for body in ["4.7.1", "Drupal 4.7.1", "WordPress 4.7.1"]:
        excerpt = "HTTP/1.1 200 OK\n\n" + body
        digest = hashlib.sha256(excerpt.encode()).hexdigest()
        observation = Observation(
            observation_id="obs-review", run_id="run-review", assessment_id=request.assessment_id,
            task_id="task-review", target_id=request.target_id, component="core", cve_id=cve,
            actor_scope="unauth", timestamp="2026-11-12T00:00:00Z", tool="derived-http",
            tool_version="review", check_id=check, execution_status="ok", artifact_refs=["memory-capture"],
            artifact_hashes=[digest], acquisition_mode="live",
            result={"condition_id": assertion, "excerpt": excerpt,
                    "excerpt_sha256": digest, "response_complete": True},
        )
        claim = Claim(
            claim_id="claim-review", run_id="run-review", assessment_id=request.assessment_id,
            assertion_id=assertion, value="True", evidence_refs=[observation.observation_id],
            source_group="derived-http", scope=scope, acceptance="pending", reason="version token observed",
            details={"check_id": check, "excerpt_sha256": digest}, version="4.7.1",
        )
        accepted = accept(
            claim, knowledge=knowledge, request=request,
            observations={observation.observation_id: observation},
            artifact_verifier=lambda ref, sha: ref == "memory-capture" and sha == digest,
            evidence_contracts=contracts,
        )
        ledger = Ledger("run-review", request.assessment_id)
        ledger.init_assertions(assertion_ids_for(knowledge), assessment_id=request.assessment_id,
                               cve_id=cve, scope_key=scope_key)
        ledger.record_observation(observation)
        record = ledger.record_claim(accepted, cve_id=cve, scope_key=scope_key)
        ledger.apply_claim(accepted, cve_id=cve, scope_key=scope_key, evidence=[],
                           claim_record_id=record["record_id"])
        result = b_from_version_claim(
            ledger=ledger, knowledge=knowledge, methods_case=case, ctx=services.ctx,
            assessment_id=request.assessment_id, cve_id=cve, scope_key=scope_key,
        )
        results.append({
            "body": body, "claim_acceptance": accepted.acceptance, "claim_value": accepted.value,
            "version_product": accepted.version_product,
            "identity_in_claim": accepted.details.get("identity_text"),
            "g7": accepted.details["verification"]["checks"].get("g7"),
            "B": result["B"], "identified": result["identified"],
            "identity_created_by_conclusion": result["evidence"]["e5"].get("identity_text"),
        })
    return {"offline_only": True, "no_network_or_binary": True,
            "proves": "accepted version claim -> B/identity; no path claim or final Applicable in this reproduction",
            "results": results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    with patch("socket.socket", side_effect=AssertionError("network forbidden during review")):
        result = reproduce()
    rendered = json.dumps(result, ensure_ascii=True, indent=2, default=str) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    print(rendered)
