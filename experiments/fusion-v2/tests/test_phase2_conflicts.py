"""Phase 2: conflict finalization + shared conditions across paths."""

from __future__ import annotations

from rules import conclusion
from runtime.ledger import Ledger
from schemas import Claim


def _scope(cve="CVE-2021-41773"):
    return {
        "assessment_id": "asm-conflict",
        "target_id": "tgt-conflict",
        "cve_id": cve,
        "access_model": "U",
        "actor_scope": "unauth",
        "target_state": {"target_id": "tgt-conflict"},
    }


def _claim(assertion, value, scope, cid):
    return Claim(
        claim_id=cid, run_id="run-conflict", assessment_id="asm-conflict",
        assertion_id=assertion, value=value, evidence_refs=["obs-fake"],
        source_group="test", scope=scope, acceptance="accepted", reason=f"test {value}",
    )


def _ledger_with(assertion="p_diroots_require_all_granted", cve="CVE-2021-41773", scope_key="s1"):
    ledger = Ledger("run-conflict", assessment_id="asm-conflict")
    ledger.init_assertions([assertion], assessment_id="asm-conflict", cve_id=cve, scope_key=scope_key)
    return ledger


def _apply(ledger, claim, cve="CVE-2021-41773", scope_key="s1"):
    ledger.record_claim(claim, cve_id=cve, scope_key=scope_key, assessment_id="asm-conflict")
    ledger.apply_claim(claim, cve_id=cve, scope_key=scope_key, evidence=[],
                       assessment_id="asm-conflict")


def test_two_opposite_accepted_claims_make_assertion_unknown_with_both_kept():
    ledger = _ledger_with()
    scope = _scope()
    _apply(ledger, _claim("p_diroots_require_all_granted", "True", scope, "c-true"))
    _apply(ledger, _claim("p_diroots_require_all_granted", "False", scope, "c-false"))
    state = ledger.assertion_state("asm-conflict", "CVE-2021-41773", "s1")
    entry = state["p_diroots_require_all_granted"]
    assert entry["value"] == "Unknown"
    assert entry["conflict"] is True
    assert {c["claim_id"] for c in entry["conflicts"]} == {"c-true", "c-false"}
    # both claim records are still present (append-only, no overwrite)
    claim_ids = [r["payload"]["claim_id"] for r in ledger.records if r["kind"] == "claim"]
    assert "c-true" in claim_ids and "c-false" in claim_ids
    conflicts = ledger.conflicts("asm-conflict", "CVE-2021-41773", "s1")
    assert conflicts and conflicts[0]["assertion_id"] == "p_diroots_require_all_granted"


def test_different_scope_is_not_a_conflict():
    ledger = _ledger_with(scope_key="s1")
    scope1 = _scope()
    scope2 = dict(scope1)
    scope2["actor_scope"] = "auth:author"
    _apply(ledger, _claim("p_diroots_require_all_granted", "True", scope1, "c1"), scope_key="s1")
    _apply(ledger, _claim("p_diroots_require_all_granted", "False", scope2, "c2"), scope_key="s2")
    s1 = ledger.assertion_state("asm-conflict", "CVE-2021-41773", "s1")["p_diroots_require_all_granted"]
    s2 = ledger.assertion_state("asm-conflict", "CVE-2021-41773", "s2")["p_diroots_require_all_granted"]
    assert s1["value"] == "True" and s1["conflict"] is False
    assert s2["value"] == "False" and s2["conflict"] is False
    assert ledger.conflicts("asm-conflict", "CVE-2021-41773", "s1") == []


def test_conflict_on_non_decisive_assertion_does_not_block_na_a(run_case, services):
    decision, out, request, knowledge = run_case("CVE-2021-41773__fixed_251")
    ledger = out["ledger"]
    assessment_id = decision.assessment_id
    version_rec = next(
        r for r in ledger.records
        if r["kind"] == "claim" and r.get("assessment_id") == assessment_id
    )
    scope = version_rec["payload"]["scope"]
    scope_key = version_rec["payload"]["scope_key"]
    cve_id = decision.cve_id
    for value, cid in (("True", "p-true"), ("False", "p-false")):
        claim = Claim(
            claim_id=cid, run_id=ledger.run_id, assessment_id=assessment_id,
            assertion_id="p_diroots_require_all_granted", value=value,
            evidence_refs=["obs-fake"], source_group="test", scope=scope,
            acceptance="accepted", reason=f"test {value}",
        )
        ledger.record_claim(claim, cve_id=cve_id, scope_key=scope_key, assessment_id=assessment_id)
        ledger.apply_claim(claim, cve_id=cve_id, scope_key=scope_key, evidence=[],
                           assessment_id=assessment_id)
    conflicts = ledger.conflicts(assessment_id, cve_id, scope_key)
    assert conflicts and conflicts[0]["assertion_id"] == "p_diroots_require_all_granted"
    methods_case = services.replay.case_for(assessment_id)
    result = conclusion.conclude_from_ledger(
        methods_case=methods_case, ctx=services.ctx, ledger=ledger, knowledge=knowledge,
        assessment_id=assessment_id, cve_id=cve_id, scope_key=scope_key,
    )
    assert result["prediction"] == "Not Applicable"
    assert conclusion.is_decisive(result, conflicts) is True
    assert "conflict" in " ".join(result["reasons"]).lower()

    from runtime.coordinator import Coordinator
    from runtime.executor import Executor
    coordinator = Coordinator(
        request=request, knowledge=knowledge, ledger=ledger, providers=services.providers,
        executor=Executor(request, services.replay, ledger.run_id, mode="offline"),
        replay_adapter=services.replay, methods_ctx=services.ctx, bridge=services.bridge,
    )
    finalized = coordinator._finalize(result, "enough-evidence", "completed")
    assert finalized.decision.prediction == "Not Applicable"
    assert finalized.decision.conflicts and \
        finalized.decision.conflicts[0]["assertion_id"] == "p_diroots_require_all_granted"


def test_conflict_on_b_blocks_an_applicable_verdict():
    result = {"prediction": "Applicable", "reasons": [], "evidence": {"P_i": [{"path_id": "p", "P_i": "True", "conditions": []}]}}
    assert conclusion.is_decisive(result, [{"assertion_id": "B"}]) is False


def test_shared_conditions_are_one_assertion_per_condition(services):
    knowledge = services.knowledge.get("CVE-2019-6340")
    ids = conclusion.assertion_ids_for(knowledge)
    assert ids.count("p_link_field_fixture") == 1
    assert ids.count("p_auth_content_creation") == 1
    paths = {p["id"]: p["all_of"] for p in knowledge.paths}
    assert "p_link_field_fixture" in paths["path_rest"]
    assert "p_link_field_fixture" in paths["path_jsonapi"]
    assert "p_auth_content_creation" in paths["path_rest"]
    assert "p_auth_content_creation" in paths["path_jsonapi"]

    ledger = Ledger("run-shared", assessment_id="asm-shared")
    ledger.init_assertions(ids, assessment_id="asm-shared", cve_id="CVE-2019-6340", scope_key="s")
    records = [r for r in ledger.records if r["kind"] == "assertion"]
    counts = {}
    for record in records:
        assertion_id = record["payload"]["assertion_id"]
        counts[assertion_id] = counts.get(assertion_id, 0) + 1
    assert counts["p_link_field_fixture"] == 1
    assert counts["p_auth_content_creation"] == 1
    state = ledger.assertion_state("asm-shared", "CVE-2019-6340", "s")
    assert len([k for k in state if k in ("p_link_field_fixture", "p_auth_content_creation")]) == 2
