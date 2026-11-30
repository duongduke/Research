"""Schema + claim acceptance: parse-OK is not semantics (design §12.2/§12.3)."""

from __future__ import annotations

import pytest

from rules import claims
from schemas import (
    Claim,
    CVEKnowledge,
    Decision,
    Observation,
    SchemaError,
)

DUMMY_HASH = "a" * 64


def _request_and_knowledge(services, case_id="CVE-2024-10924__9_1_1_1_2fa_on"):
    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    knowledge = services.knowledge.get(cve_id)
    request = services.bridge.assessment_request(assessment_id, allowed_paths=["/"])
    return assessment_id, cve_id, knowledge, request


def _scope(request, cve_id):
    return claims.scope_for(request, cve_id)


def _observation(request, cve_id, *, check_id, condition_id, status="ok", predicate=True,
                 artifact_ref="artifact://dummy", digest=DUMMY_HASH):
    refs = [artifact_ref] if status == "ok" else []
    hashes = [digest] if status == "ok" else []
    return Observation(
        observation_id="obs-test",
        run_id="run-test",
        assessment_id=request.assessment_id,
        task_id="task-test",
        target_id=request.target_id,
        component="test",
        cve_id=cve_id,
        actor_scope=request.actor_scope,
        timestamp="2026-10-31T00:00:00Z",
        tool="test",
        tool_version="0",
        check_id=check_id,
        execution_status=status,
        artifact_refs=refs,
        artifact_hashes=hashes,
        acquisition_mode="replay",
        result={"condition_id": condition_id, "predicate_value": predicate if status == "ok" else None},
    )


def _claim(request, cve_id, assertion_id, value, evidence_refs):
    return Claim(
        claim_id="claim-test",
        run_id="run-test",
        assessment_id=request.assessment_id,
        assertion_id=assertion_id,
        value=value,
        evidence_refs=evidence_refs,
        source_group="test",
        scope=_scope(request, cve_id),
        acceptance="pending",
        reason="test claim",
    )


def test_all_schema_objects_round_trip(services):
    import cli

    report = cli._schema_selfcheck(services.knowledge)
    assert report["ok"], report["errors"]
    assert report["n_cves_loaded"] == 32


def test_claim_without_evidence_is_rejected(services):
    _, cve_id, knowledge, request = _request_and_knowledge(services)
    claim = _claim(request, cve_id, "p_version_observed", "True", [])
    assert claim.validate(), "a claim without evidence must fail schema validation"
    decided = claims.accept(claim, knowledge=knowledge, request=request, observations={})
    assert decided.acceptance == "rejected"
    assert "schema" in decided.reason


def test_fabricated_evidence_ref_is_rejected(services):
    _, cve_id, knowledge, request = _request_and_knowledge(services)
    claim = _claim(request, cve_id, "p_version_observed", "True", ["obs-does-not-exist"])
    decided = claims.accept(claim, knowledge=knowledge, request=request, observations={},
                            artifact_verifier=lambda ref, digest: True)
    assert decided.acceptance == "rejected"
    assert "fabricated" in decided.reason


def test_artifact_hash_mismatch_is_rejected(services):
    _, cve_id, knowledge, request = _request_and_knowledge(services)
    observation = _observation(request, cve_id, check_id="observe_plugin_asset_version",
                               condition_id="p_version_observed")
    claim = _claim(request, cve_id, "p_version_observed", "True", [observation.observation_id])
    decided = claims.accept(claim, knowledge=knowledge, request=request,
                            observations={observation.observation_id: observation},
                            artifact_verifier=lambda ref, digest: False)
    assert decided.acceptance == "rejected"
    assert "hash" in decided.reason


def test_scope_mismatch_is_rejected(services):
    _, cve_id, knowledge, request = _request_and_knowledge(services)
    observation = _observation(request, cve_id, check_id="observe_plugin_asset_version",
                               condition_id="p_version_observed")
    claim = _claim(request, cve_id, "p_version_observed", "True", [observation.observation_id])
    claim.scope["actor_scope"] = "auth:editor"
    decided = claims.accept(claim, knowledge=knowledge, request=request,
                            observations={observation.observation_id: observation},
                            artifact_verifier=lambda ref, digest: True)
    assert decided.acceptance == "rejected"
    assert "scope mismatch" in decided.reason


def test_incomplete_scope_is_partial_and_cannot_yield_true(services):
    _, cve_id, knowledge, request = _request_and_knowledge(services)
    observation = _observation(request, cve_id, check_id="observe_plugin_asset_version",
                               condition_id="p_version_observed")
    claim = _claim(request, cve_id, "p_version_observed", "True", [observation.observation_id])
    claim.scope.pop("actor_scope")
    decided = claims.accept(claim, knowledge=knowledge, request=request,
                            observations={observation.observation_id: observation},
                            artifact_verifier=lambda ref, digest: True)
    assert decided.acceptance == "partial"
    assert decided.value == "Unknown"


def test_tool_error_observation_cannot_carry_predicate_or_support_true(services):
    _, cve_id, knowledge, request = _request_and_knowledge(services)
    bad = _observation(request, cve_id, check_id="probe_two_fa_route", condition_id="p_2fa_enabled",
                       status="tool_error", predicate=None)
    bad.result["predicate_value"] = True  # parse-OK but semantically invalid
    assert any("predicate_value" in error for error in bad.validate())
    # even if a worker insists, a decisive claim from a failed execution is rejected
    observation = _observation(request, cve_id, check_id="probe_two_fa_route",
                               condition_id="p_2fa_enabled", status="tool_error", predicate=None)
    claim = _claim(request, cve_id, "p_2fa_enabled", "True", [observation.observation_id])
    decided = claims.accept(claim, knowledge=knowledge, request=request,
                            observations={observation.observation_id: observation},
                            artifact_verifier=lambda ref, digest: True)
    assert decided.acceptance == "rejected"
    assert decided.value == "Unknown"


def test_g7_pending_probe_degrades_to_unknown(services):
    # CVE-2019-6340's probe_rest_route is `pending` in the frozen mapping.
    _, cve_id, knowledge, request = _request_and_knowledge(services, "CVE-2019-6340__rest_on_869")
    contract = knowledge.interpretation_contracts["probes"]["probe_rest_route"]
    assert contract["validation_status"] == "pending"
    observation = _observation(request, cve_id, check_id="probe_rest_route",
                               condition_id=contract["maps_to"], predicate=True)
    claim = _claim(request, cve_id, contract["maps_to"], "True", [observation.observation_id])
    decided = claims.accept(claim, knowledge=knowledge, request=request,
                            observations={observation.observation_id: observation},
                            artifact_verifier=lambda ref, digest: True)
    assert decided.acceptance == "pending"
    assert decided.value == "Unknown"
    assert "G7" in decided.reason


def test_claim_contradicting_replayed_predicate_is_rejected(services):
    _, cve_id, knowledge, request = _request_and_knowledge(services)
    observation = _observation(request, cve_id, check_id="observe_plugin_asset_version",
                               condition_id="p_version_observed", predicate=True)
    claim = _claim(request, cve_id, "p_version_observed", "False", [observation.observation_id])
    decided = claims.accept(claim, knowledge=knowledge, request=request,
                            observations={observation.observation_id: observation},
                            artifact_verifier=lambda ref, digest: True)
    assert decided.acceptance == "rejected"
    assert "contradicts" in decided.reason


def test_knowledge_hash_detects_tampering(services):
    knowledge = services.knowledge.get("CVE-2024-10924")
    payload = knowledge.to_dict()
    payload["conditions"]["p_injected"] = {"kind": "precondition", "observable": True}
    tampered = CVEKnowledge.from_dict(payload)
    errors = tampered.validate()
    assert any("hash" in error for error in errors)


def test_decision_schema_rejects_invalid_prediction(services):
    decision = Decision(
        decision_id="dec-x", run_id="run-x", assessment_id="asm-x", cve_id="CVE-2024-10924",
        B="Unknown", P_i=[{"path_id": "p", "value": "Unknown"}], prediction="Maybe",
        decisive_evidence=[], unresolved_claims=[], stop_reason="x", run_status="partial",
        timestamp="2026-10-31T00:00:00Z",
    )
    errors = decision.validate()
    assert any("prediction" in error for error in errors)


def test_from_dict_missing_required_field_raises():
    with pytest.raises(SchemaError):
        Claim.from_dict({"claim_id": "only-one-field"})
