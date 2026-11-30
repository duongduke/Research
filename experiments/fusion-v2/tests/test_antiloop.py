"""Anti-loop: a repeated fingerprint without a new accepted claim -> no-progress."""

from __future__ import annotations

import json

from provider.base import MockProvider
from runtime.ledger import Ledger
from schemas import Claim, task_fingerprint


def _claim(acceptance="accepted", value="Unknown"):
    return Claim(
        claim_id="claim-x", run_id="run-x", assessment_id="asm-x", assertion_id="p_version_observed",
        value=value, evidence_refs=["obs-x"], source_group="test",
        scope={"assessment_id": "asm-x", "target_id": "tgt-x", "cve_id": "CVE-2024-10924",
               "access_model": "U", "actor_scope": "unauth"},
        acceptance=acceptance, reason="test",
    )


def test_ledger_rejects_repeat_without_new_accepted_claim():
    ledger = Ledger("run-x", assessment_id="asm-x")
    fingerprint = task_fingerprint("recon", "probe_x", {"path": "/"}, {"target_id": "tgt-x"}, {"cve_id": "CVE-2024-10924"})
    assert ledger.fingerprint_seen(fingerprint) is False
    ledger.mark_fingerprint(fingerprint, "task-x")
    assert ledger.should_reject_repeat(fingerprint)["reject"] is True
    # a claim produced by the *same* check does not make an identical repeat useful
    ledger.record_claim(_claim(), task_fingerprint=fingerprint)
    assert ledger.should_reject_repeat(fingerprint)["reject"] is True
    # new evidence from another check makes a targeted recheck permissible
    ledger.record_claim(_claim(acceptance="accepted", value="True"), task_fingerprint="other-fingerprint")
    assert ledger.should_reject_repeat(fingerprint)["reject"] is False


class RepeatingCoordinator(MockProvider):
    """Always proposes the first task of the first plan (a deliberate loop)."""

    def __init__(self):
        super().__init__("coordinator")
        self.first_task_id = None

    def complete(self, messages, tools=None, json_mode=False):
        context = {}
        for message in reversed(list(messages)):
            if message.get("role") == "user":
                context = json.loads(message["content"])
                break
        candidates = context.get("candidate_tasks") or []
        if self.first_task_id is None and candidates:
            self.first_task_id = candidates[0]["task_id"]
        return json.dumps({
            "kind": "plan",
            "stop": False,
            "task_id": self.first_task_id,
            "discriminating_question": "repeat the same task",
            "why_useful": "deliberate loop for the anti-loop test",
        })


def test_repeated_task_stops_with_no_progress(run_case, services):
    providers = dict(services.providers)
    providers["coordinator"] = RepeatingCoordinator()
    decision, result, _, _ = run_case("CVE-2024-10924__9_1_1_1_2fa_on", providers=providers)
    assert decision.stop_reason == "no-progress"
    assert decision.prediction == "Unknown"
    assert decision.run_status == "partial"
    assert any(event.get("event") == "no_progress" for event in result.get("diagnostics", []))
    ledger = result["ledger"]
    assert any(record["kind"] == "no_progress" for record in ledger.records)
