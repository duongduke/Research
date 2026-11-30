"""Ledger: append-only records, lineage and supersedes (spec §4)."""

from __future__ import annotations

from runtime.ledger import Ledger


def test_assertion_updates_append_with_supersedes_and_keep_history():
    ledger = Ledger("run-l", assessment_id="asm-l")
    ledger.init_assertions(["B"])
    first = ledger.records[-1]
    assert first["payload"]["value"] == "Unknown"
    ledger.update_assertion("B", "True", [{"claim_id": "c1"}], "accepted", "evidence accepted", claim_record_id="c1")
    second = ledger.records[-1]
    assert second["payload"]["supersedes"] == first["record_id"]
    ledger.update_assertion("B", "False", [{"claim_id": "c2"}], "accepted", "re-interpretation", claim_record_id="c2")
    third = ledger.records[-1]
    assert third["payload"]["supersedes"] == second["record_id"]
    # the earlier records are still present and unchanged
    assert ledger.records[0]["payload"]["value"] == "Unknown"
    assert ledger.records[1]["payload"]["value"] == "True"
    assert ledger.assertion_state()["B"]["value"] == "False"


def test_claim_lineage_points_at_its_observation_record():
    from schemas import Claim, Observation

    ledger = Ledger("run-l", assessment_id="asm-l")
    observation = Observation(
        observation_id="obs-l", run_id="run-l", assessment_id="asm-l", task_id="task-l",
        target_id="tgt-l", component="c", cve_id="CVE-2024-10924", actor_scope="unauth",
        timestamp="2026-10-31T00:00:00Z", tool="replay", tool_version="0", check_id="probe_l",
        execution_status="no_match", artifact_refs=[], artifact_hashes=[], acquisition_mode="replay",
        result={"predicate_value": None},
    )
    obs_record = ledger.record_observation(observation)
    claim = Claim(
        claim_id="claim-l", run_id="run-l", assessment_id="asm-l", assertion_id="p_2fa_enabled",
        value="Unknown", evidence_refs=["obs-l"], source_group="replay", scope={"assessment_id": "asm-l"},
        acceptance="partial", reason="no match",
    )
    claim_record = ledger.record_claim(claim)
    assert obs_record["record_id"] in claim_record["parents"]
