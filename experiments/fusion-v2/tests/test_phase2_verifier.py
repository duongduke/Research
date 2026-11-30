"""Phase 2 verifier: evidence/hash/scope/G7/dependency/conflict."""

from __future__ import annotations

from rules import claims
from runtime.raw_manifest import RawManifest
from schemas import Claim, Observation

REAL_ARTIFACT = "experiments/pilot-3cve/artifacts/http-verification.txt"


def _request_knowledge(services, case_id="CVE-2024-10924__9_1_1_1_2fa_on"):
    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    return assessment_id, cve_id, services.knowledge.get(cve_id), services.bridge.assessment_request(
        assessment_id, allowed_paths=["/"]
    )


def _observation(request, cve_id, *, check_id="observe_plugin_asset_version",
                 condition_id="p_version_observed", digest, status="ok", predicate=True,
                 excerpt=None, excerpt_sha=None):
    return Observation(
        observation_id="obs-v", run_id="run-v", assessment_id=request.assessment_id,
        task_id="task-v", target_id=request.target_id, component="test", cve_id=cve_id,
        actor_scope=request.actor_scope, timestamp="2026-11-01T00:00:00Z",
        tool="evidence-replay", tool_version="0", check_id=check_id,
        execution_status=status, artifact_refs=[REAL_ARTIFACT] if status == "ok" else [],
        artifact_hashes=[digest] if status == "ok" else [], acquisition_mode="evidence_replay",
        result={"condition_id": condition_id,
                "predicate_value": predicate if status == "ok" and excerpt is None else None,
                "excerpt": excerpt, "excerpt_sha256": excerpt_sha},
    )


def _claim(request, cve_id, assertion, value, refs, *, check_id="observe_plugin_asset_version",
           details=None, claim_id="claim-v"):
    return Claim(
        claim_id=claim_id, run_id="run-v", assessment_id=request.assessment_id,
        assertion_id=assertion, value=value, evidence_refs=refs, source_group="test",
        scope={"assessment_id": request.assessment_id, "target_id": request.target_id,
               "cve_id": cve_id, "access_model": request.access_model,
               "actor_scope": request.actor_scope},
        acceptance="pending", reason="test", details={"check_id": check_id, **(details or {})},
    )


def test_fabricated_ref_is_rejected(services):
    _, cve_id, knowledge, request = _request_knowledge(services)
    decided = claims.accept(_claim(request, cve_id, "p_version_observed", "True", ["obs-missing"]),
                            knowledge=knowledge, request=request, observations={})
    assert decided.acceptance == "rejected"
    assert "fabricated" in decided.reason


def test_hash_mismatch_is_rejected(services):
    _, cve_id, knowledge, request = _request_knowledge(services)
    observation = _observation(request, cve_id, digest="a" * 64)
    decided = claims.accept(
        _claim(request, cve_id, "p_version_observed", "True", [observation.observation_id]),
        knowledge=knowledge, request=request, observations={observation.observation_id: observation},
        artifact_verifier=lambda ref, digest: False,
    )
    assert decided.acceptance == "rejected"
    assert "hash" in decided.reason


def test_raw_manifest_hash_match_and_tamper(services):
    _, cve_id, knowledge, request = _request_knowledge(services)
    manifest = RawManifest("run-v")
    digest = manifest.sha256(REAL_ARTIFACT, source="test")
    observation = _observation(request, cve_id, digest=digest)
    decided = claims.accept(
        _claim(request, cve_id, "p_version_observed", "True", [observation.observation_id]),
        knowledge=knowledge, request=request, observations={observation.observation_id: observation},
        raw_manifest=manifest,
    )
    assert decided.acceptance == "accepted"
    tampered = _observation(request, cve_id, digest="b" * 64)
    rejected = claims.accept(
        _claim(request, cve_id, "p_version_observed", "True", [tampered.observation_id], claim_id="claim-t"),
        knowledge=knowledge, request=request, observations={tampered.observation_id: tampered},
        raw_manifest=manifest,
    )
    assert rejected.acceptance == "rejected"


def test_g7_pending_is_not_accepted_as_true(services):
    _, cve_id, knowledge, request = _request_knowledge(services, "CVE-2019-6340__rest_on_869")
    contract = knowledge.interpretation_contracts["probes"]["probe_rest_route"]
    observation = _observation(
        request, cve_id, check_id="probe_rest_route", condition_id=contract["maps_to"],
        digest="c" * 64, predicate=True,
    )
    decided = claims.accept(
        _claim(request, cve_id, contract["maps_to"], "True", [observation.observation_id],
               check_id="probe_rest_route"),
        knowledge=knowledge, request=request, observations={observation.observation_id: observation},
        artifact_verifier=lambda ref, digest: True,
    )
    assert decided.acceptance == "pending"
    assert decided.value == "Unknown"


def test_same_readme_claims_are_not_independent(services):
    _, cve_id, knowledge, request = _request_knowledge(services, "CVE-2023-3460__vuln")
    groups = {"observe_plugin_readme_version": "same-readme:plugin_readme"}
    first_obs = _observation(request, cve_id, check_id="observe_plugin_readme_version",
                             digest="d" * 64, predicate=True)
    first = claims.accept(
        _claim(request, cve_id, "p_version_observed", "True", [first_obs.observation_id],
               check_id="observe_plugin_readme_version", claim_id="claim-first"),
        knowledge=knowledge, request=request, observations={first_obs.observation_id: first_obs},
        artifact_verifier=lambda ref, digest: True,
        source_dependency_groups=groups,
    )
    assert first.details["verification"]["independent"] is True
    second_obs = _observation(request, cve_id, check_id="observe_plugin_readme_version",
                              digest="e" * 64, predicate=True)
    second = claims.accept(
        _claim(request, cve_id, "p_version_observed", "True", [second_obs.observation_id],
               check_id="observe_plugin_readme_version", claim_id="claim-second"),
        knowledge=knowledge, request=request, observations={second_obs.observation_id: second_obs},
        artifact_verifier=lambda ref, digest: True,
        source_dependency_groups=groups,
        existing_claims=[first.to_dict()],
    )
    assert second.acceptance == "accepted"
    assert second.details["verification"]["independent"] is False
    assert second.details["verification"]["dependency_group"] == "same-readme:plugin_readme"


def test_verifier_reports_conflict_without_overwriting(services):
    _, cve_id, knowledge, request = _request_knowledge(services)
    existing = _claim(request, cve_id, "p_version_observed", "True", ["obs-a"], claim_id="claim-a")
    existing.acceptance = "accepted"
    obs = _observation(request, cve_id, digest="f" * 64, predicate=True)
    decided = claims.accept(
        _claim(request, cve_id, "p_version_observed", "False", [obs.observation_id], claim_id="claim-b"),
        knowledge=knowledge, request=request, observations={obs.observation_id: obs},
        artifact_verifier=lambda ref, digest: True,
        existing_claims=[existing.to_dict()],
    )
    # the observation says True, so the False claim is contradicted; the verifier
    # still reports the conflict with the existing accepted claim for the ledger.
    assert decided.acceptance == "rejected"
    assert decided.details["verification"]["checks"]["conflict"]["conflict"] is True
    assert decided.details["verification"]["conflicting_claims"][0]["claim_id"] == "claim-a"
