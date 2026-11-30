"""Phase 3: verifier evidence view/contract + version disagreement."""

from __future__ import annotations

from rules import claims, conclusion
from runtime.ledger import Ledger
from schemas import Claim, Observation

REAL_ARTIFACT = "experiments/topup-2026-10-17/cases/CVE-2023-23752/artifacts/428/GET-api-config-application_public-true.raw.txt"


def _request_knowledge(services, case_id="CVE-2023-23752__4_2_8_default_fixed"):
    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    return assessment_id, cve_id, services.knowledge.get(cve_id), services.bridge.assessment_request(
        assessment_id, allowed_paths=["/"]
    )


def _observation(request, cve_id, *, excerpt, digest, check_id="probe_config_application_public",
                 condition_id="p_config_object_readable"):
    import hashlib

    return Observation(
        observation_id="obs-contract", run_id="run-contract", assessment_id=request.assessment_id,
        task_id="task-contract", target_id=request.target_id, component="test", cve_id=cve_id,
        actor_scope=request.actor_scope, timestamp="2026-11-01T00:00:00Z",
        tool="evidence-replay", tool_version="0", check_id=check_id,
        execution_status="ok", artifact_refs=[REAL_ARTIFACT], artifact_hashes=[digest],
        acquisition_mode="evidence_replay",
        result={"condition_id": condition_id, "excerpt": excerpt,
                "excerpt_sha256": hashlib.sha256(excerpt.encode()).hexdigest()},
    )


def _claim(request, cve_id, value, ref, *, check_id="probe_config_application_public",
           assertion="p_config_object_readable", details=None):
    return Claim(
        claim_id="claim-contract", run_id="run-contract", assessment_id=request.assessment_id,
        assertion_id=assertion, value=value, evidence_refs=[ref], source_group="test",
        scope={"assessment_id": request.assessment_id, "target_id": request.target_id,
               "cve_id": cve_id, "access_model": request.access_model,
               "actor_scope": request.actor_scope},
        acceptance="pending", reason="test", details={"check_id": check_id, **(details or {})},
    )


def test_claim_true_but_excerpt_matches_false_when_is_rejected(services):
    _, cve_id, knowledge, request = _request_knowledge(services)
    excerpt = "HTTP/1.1 401 Unauthorized\nContent-Type: application/json\n\n{\"errors\":[]}"
    obs = _observation(request, cve_id, excerpt=excerpt, digest="a" * 64)
    claim = _claim(request, cve_id, "True", obs.observation_id,
                   details={"excerpt_sha256": obs.result["excerpt_sha256"]})
    decided = claims.accept(
        claim, knowledge=knowledge, request=request,
        observations={obs.observation_id: obs},
        artifact_verifier=lambda ref, digest: True,
        evidence_contracts=services.evidence.contracts,
    )
    assert decided.acceptance in ("rejected", "partial")
    assert decided.value == "Unknown"
    assert "contract contradiction" in decided.reason
    view = decided.details["verification"]["checks"]["evidence_view"][0]
    assert view["artifact_ref"] == REAL_ARTIFACT
    assert view["artifact_sha256"] == "a" * 64
    assert view["contract"]["false_when"]


def test_claim_false_but_excerpt_matches_true_when_is_rejected(services):
    _, cve_id, knowledge, request = _request_knowledge(services, "CVE-2023-23752__4_2_7_default")
    excerpt = 'HTTP/1.1 200 OK\n\n{"data":[{"attributes":{"dbprefix":"jos_","sitename":"x"}}]}'
    obs = _observation(request, cve_id, excerpt=excerpt, digest="b" * 64)
    claim = _claim(request, cve_id, "False", obs.observation_id,
                   details={"excerpt_sha256": obs.result["excerpt_sha256"]})
    decided = claims.accept(
        claim, knowledge=knowledge, request=request,
        observations={obs.observation_id: obs},
        artifact_verifier=lambda ref, digest: True,
        evidence_contracts=services.evidence.contracts,
    )
    assert decided.acceptance in ("rejected", "partial")
    assert decided.value == "Unknown"
    assert "contract contradiction" in decided.reason


def _version_claim(version, claim_id, scope):
    return Claim(
        claim_id=claim_id, run_id="run-version", assessment_id="asm-version",
        assertion_id="p_version_observed", value="True", evidence_refs=["obs-v"],
        source_group="test", scope=scope, acceptance="accepted", reason="test",
        details={"check_id": "observe_plugin_asset_version", "version": version},
    )


def test_two_different_version_tokens_same_scope_conflict():
    scope = {"assessment_id": "asm-version", "target_id": "tgt-version",
             "cve_id": "CVE-2024-10924", "access_model": "U", "actor_scope": "unauth",
             "component": "Really Simple Security"}
    ledger = Ledger("run-version", assessment_id="asm-version")
    ledger.init_assertions(["p_version_observed"], assessment_id="asm-version",
                           cve_id="CVE-2024-10924", scope_key="s")
    for version, claim_id in (("9.1.1.1", "v1"), ("9.1.2", "v2")):
        claim = _version_claim(version, claim_id, scope)
        ledger.record_claim(claim, cve_id="CVE-2024-10924", scope_key="s", assessment_id="asm-version")
        ledger.apply_claim(claim, cve_id="CVE-2024-10924", scope_key="s", evidence=[],
                           assessment_id="asm-version")
    state = ledger.assertion_state("asm-version", "CVE-2024-10924", "s")["p_version_observed"]
    assert state["value"] == "Unknown" and state["conflict"] is True
    versions = {c.get("version") for c in state["conflicts"]}
    assert versions == {"9.1.1.1", "9.1.2"}
    assert len([r for r in ledger.records if r["kind"] == "claim"]) == 2


def test_verifier_reports_version_disagreement(services):
    _, cve_id, knowledge, request = _request_knowledge(services, "CVE-2024-10924__9_1_1_1_2fa_on")
    existing = _version_claim("9.1.1.1", "v-existing", {
        "assessment_id": request.assessment_id, "target_id": request.target_id,
        "cve_id": cve_id, "access_model": request.access_model,
        "actor_scope": request.actor_scope, "component": "Really Simple Security",
    })
    existing.acceptance = "accepted"
    excerpt = "plugin asset ver -> ver=9.1.2"
    import hashlib

    obs = Observation(
        observation_id="obs-v2", run_id="run-v2", assessment_id=request.assessment_id,
        task_id="task-v2", target_id=request.target_id, component="Really Simple Security",
        cve_id=cve_id, actor_scope=request.actor_scope, timestamp="2026-11-01T00:00:00Z",
        tool="evidence-replay", tool_version="0", check_id="observe_plugin_asset_version",
        execution_status="ok", artifact_refs=["experiments/pilot-3cve/artifacts/http-verification.txt"],
        artifact_hashes=["c" * 64], acquisition_mode="evidence_replay",
        result={"condition_id": "p_version_observed", "excerpt": excerpt,
                "excerpt_sha256": hashlib.sha256(excerpt.encode()).hexdigest()},
    )
    claim = Claim(
        claim_id="v-new", run_id="run-v2", assessment_id=request.assessment_id,
        assertion_id="p_version_observed", value="True", evidence_refs=["obs-v2"],
        source_group="test",
        scope={"assessment_id": request.assessment_id, "target_id": request.target_id,
               "cve_id": cve_id, "access_model": request.access_model,
               "actor_scope": request.actor_scope, "component": "Really Simple Security"},
        acceptance="pending", reason="test",
        details={"check_id": "observe_plugin_asset_version", "version": "9.1.2",
                 "excerpt_sha256": obs.result["excerpt_sha256"]},
    )
    decided = claims.accept(
        claim, knowledge=knowledge, request=request,
        observations={obs.observation_id: obs}, artifact_verifier=lambda ref, digest: True,
        evidence_contracts=services.evidence.contracts,
        existing_claims=[existing.to_dict()],
    )
    assert decided.details["verification"]["checks"]["version_disagreement"]
    assert decided.details["verification"]["conflict"] is True


def _version_observation(request, cve_id, excerpt, digest="e" * 64):
    import hashlib

    return Observation(
        observation_id="obs-version", run_id="run-version", assessment_id=request.assessment_id,
        task_id="task-version", target_id=request.target_id, component="Really Simple Security",
        cve_id=cve_id, actor_scope=request.actor_scope, timestamp="2026-11-01T00:00:00Z",
        tool="evidence-replay", tool_version="0", check_id="observe_plugin_asset_version",
        execution_status="ok",
        artifact_refs=["experiments/pilot-3cve/artifacts/http-verification.txt"],
        artifact_hashes=[digest], acquisition_mode="evidence_replay",
        result={"condition_id": "p_version_observed", "excerpt": excerpt,
                "excerpt_sha256": hashlib.sha256(excerpt.encode()).hexdigest()},
    )


def _version_claim_for(request, cve_id, obs, version=None, value="True"):
    return Claim(
        claim_id="claim-version", run_id="run-version", assessment_id=request.assessment_id,
        assertion_id="p_version_observed", value=value, evidence_refs=[obs.observation_id],
        source_group="test",
        scope={"assessment_id": request.assessment_id, "target_id": request.target_id,
               "cve_id": cve_id, "access_model": request.access_model,
               "actor_scope": request.actor_scope, "component": "Really Simple Security"},
        acceptance="pending", reason="test",
        details={"check_id": "observe_plugin_asset_version",
                 "excerpt_sha256": obs.result["excerpt_sha256"]},
        version=version,
    )


def test_verifier_feeds_extracted_version_into_claim(services):
    _, cve_id, knowledge, request = _request_knowledge(services, "CVE-2024-10924__9_1_1_1_2fa_on")
    obs = _version_observation(request, cve_id, "plugin asset ver -> ver=9.1.1.1")
    claim = _version_claim_for(request, cve_id, obs, version=None)
    decided = claims.accept(
        claim, knowledge=knowledge, request=request,
        observations={obs.observation_id: obs}, artifact_verifier=lambda ref, digest: True,
        evidence_contracts=services.evidence.contracts,
    )
    assert decided.acceptance == "accepted"
    assert decided.version == "9.1.1.1"
    assert decided.details["version"] == "9.1.1.1"


def test_version_claim_without_structured_version_leaves_b_unknown(services):
    from rules import conclusion
    from runtime.ledger import Ledger

    assessment_id = services.bridge.assessment_id("CVE-2024-10924__9_1_1_1_2fa_on")
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    knowledge = services.knowledge.get(cve_id)
    ledger = Ledger("run-missing-version", assessment_id=assessment_id)
    ledger.init_assertions(["p_version_observed"], assessment_id=assessment_id,
                           cve_id=cve_id, scope_key="s")
    claim = Claim(
        claim_id="claim-no-version", run_id="run-missing-version", assessment_id=assessment_id,
        assertion_id="p_version_observed", value="True", evidence_refs=["obs-x"],
        source_group="test", scope={"assessment_id": assessment_id, "target_id": "tgt",
                                    "cve_id": cve_id, "access_model": "U",
                                    "actor_scope": "unauth"},
        acceptance="accepted", reason="true but no structured version",
    )
    ledger.record_claim(claim, cve_id=cve_id, scope_key="s", assessment_id=assessment_id)
    ledger.apply_claim(claim, cve_id=cve_id, scope_key="s", evidence=[], assessment_id=assessment_id)
    case = services.replay.case_for(assessment_id)
    derived = conclusion.b_from_version_claim(
        ledger=ledger, knowledge=knowledge, methods_case=case, ctx=services.ctx,
        assessment_id=assessment_id, cve_id=cve_id, scope_key="s",
    )
    assert derived["B"] is conclusion.v1_methods.UNKNOWN
    assert "no accepted version claim" in " ".join(derived["b_reasons"])


def test_fabricated_version_is_rejected(services):
    _, cve_id, knowledge, request = _request_knowledge(services, "CVE-2024-10924__9_1_1_1_2fa_on")
    obs = _version_observation(request, cve_id, "plugin asset ver -> ver=9.1.1.1")
    claim = _version_claim_for(request, cve_id, obs, version="9.9.9")
    decided = claims.accept(
        claim, knowledge=knowledge, request=request,
        observations={obs.observation_id: obs}, artifact_verifier=lambda ref, digest: True,
        evidence_contracts=services.evidence.contracts,
    )
    assert decided.acceptance in ("rejected", "partial")
    assert decided.value == "Unknown"
    assert "does not match" in decided.reason


def test_extracted_version_flows_through_ledger_to_b(services):
    from rules import conclusion
    from runtime.ledger import Ledger

    case_id = "CVE-2024-10924__9_1_1_1_2fa_on"
    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    knowledge = services.knowledge.get(cve_id)
    request = services.bridge.assessment_request(assessment_id, allowed_paths=["/"])
    obs = _version_observation(request, cve_id, "plugin asset ver -> ver=9.1.1.1")
    claim = _version_claim_for(request, cve_id, obs, version=None)
    decided = claims.accept(
        claim, knowledge=knowledge, request=request,
        observations={obs.observation_id: obs}, artifact_verifier=lambda ref, digest: True,
        evidence_contracts=services.evidence.contracts,
    )
    assert decided.version == "9.1.1.1"
    scope_key = "scope"
    ledger = Ledger("run-flow", assessment_id=assessment_id)
    ledger.init_assertions(["p_version_observed"], assessment_id=assessment_id,
                           cve_id=cve_id, scope_key=scope_key)
    ledger.record_claim(decided, cve_id=cve_id, scope_key=scope_key, assessment_id=assessment_id)
    ledger.apply_claim(decided, cve_id=cve_id, scope_key=scope_key, evidence=[],
                       assessment_id=assessment_id)
    case = services.replay.case_for(assessment_id)
    derived = conclusion.b_from_version_claim(
        ledger=ledger, knowledge=knowledge, methods_case=case, ctx=services.ctx,
        assessment_id=assessment_id, cve_id=cve_id, scope_key=scope_key,
    )
    assert derived["B"] is True
    assert derived["evidence"]["e5"]["version"] == "9.1.1.1"
