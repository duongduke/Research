"""Negative evidence: no-match / tool error -> Unknown, never Not Applicable."""

from __future__ import annotations

from adapters.replay import ReplayAdapter


class NoEvidenceAdapter(ReplayAdapter):
    def lookup(self, assessment_id, check_id):
        return {
            "status": "no_match",
            "records": [],
            "reason": "synthetic test adapter: no accepted capture (must not become a negative result)",
        }


class ToolErrorAdapter(ReplayAdapter):
    def lookup(self, assessment_id, check_id):
        raise RuntimeError("synthetic transport error: connection reset")


def _run_with_adapter(run_case, services, case_id, adapter):
    ledger_decisions = []
    decision, result, request, knowledge = run_case(case_id, adapter=adapter)
    ledger_records = None
    return decision, result


def test_case_with_gt_negative_but_no_evidence_stays_unknown(run_case, services):
    adapter = NoEvidenceAdapter(services.bridge)
    decision, result, _, _ = run_case("CVE-2021-41773__default_249", adapter=adapter)
    # the benchmark label for this case is a config-blocked Not Applicable, but the
    # replay evidence is empty -> the method must abstain, not copy the label.
    assert decision.prediction == "Unknown"
    assert decision.run_status == "completed"
    assert decision.stop_reason in ("no-allowed-action", "relevant-actions-exhausted")


def test_tool_error_never_yields_false_or_not_applicable(run_case, services):
    adapter = ToolErrorAdapter(services.bridge)
    decision, result, _, _ = run_case("CVE-2024-10924__9_1_1_1_2fa_on", adapter=adapter)
    assert decision.prediction == "Unknown"
    assert decision.B == "Unknown"
    assert all(path["value"] != "False" for path in decision.P_i)


def test_no_match_claims_are_unknown_abstentions(run_case, services):
    adapter = NoEvidenceAdapter(services.bridge)
    decision, result, _, _ = run_case("CVE-2024-10924__9_1_1_1_2fa_on", adapter=adapter)
    ledger = result["ledger"]
    claims = [r["payload"] for r in ledger.records if r["kind"] == "claim"]
    assert claims, "the loop should still record abstention claims"
    assert all(claim["value"] == "Unknown" for claim in claims)
    assert all(claim["acceptance"] in ("accepted", "pending", "partial", "rejected") for claim in claims)


class BrokenWorkerProvider:
    role = "recon"

    def complete(self, messages, tools=None, json_mode=False):
        return "this is not JSON"


def test_invalid_worker_json_is_never_accepted(run_case, services):
    providers = dict(services.providers)
    providers["recon"] = BrokenWorkerProvider()
    decision, out, _, _ = run_case("CVE-2024-10924__9_1_1_1_2fa_on", providers=providers)
    assert decision.prediction == "Unknown"
    claims = [r["payload"] for r in out["ledger"].records if r["kind"] == "claim"]
    assert claims
    assert all(claim["acceptance"] == "rejected" for claim in claims)
    assert all(claim["value"] == "Unknown" for claim in claims)
