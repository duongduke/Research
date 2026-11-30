"""Phase 43 — a stop is only a "planner-stop-error" when a *decidable* check is left.

Pre-fix symptom (d095b N=63, token ``mvz`` = ``CVE-2023-5798__vuln``):

    run_status=partial, stop_reason=planner-stop-error
    diagnostics: event=planner_stop_error,
                 reason="planner stopped despite untried decisive checks; ..."
                 decisive_untried_checks=[{check_id: probe_login_page,
                                           assertions: [p_editor_role]}]

The planner was offered ``probe_login_page`` and stopped with a grounded reason:
that contract has **no safe ``true_when``** for ``p_editor_role`` ("a login form
does not expose the role") and its ``validation_status`` is ``needs_control``.
The verifier's G7 gate keeps any claim from a non-``verified`` probe at Unknown
(``rules/verifier.py``), so the check can never supply a decisive gate.

The defect is therefore in the *classification*: ``_decisive_candidates`` only
checked "the assertion is undecided and B is not False", so it called an
undecidable probe decisive, fed it back to the planner, and — after the bounded
re-plan — mislabelled an honest "no allowed action can decide this" stop as
``planner-stop-error`` (and forced ``run_status=partial``).  The verdict itself
(Unknown) was correct and is unchanged: nothing here promotes or fabricates
evidence.

All tests are offline (mock planner/worker, no network, no binary).
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from adapters.benchmark import DEFAULT_CATALOG_VERSION
from provider.base import MockProvider
from runtime.coordinator import Coordinator
from runtime.executor import Executor
from runtime.ledger import Ledger

FUSION_ROOT = Path(__file__).resolve().parents[1]

CASE_MVZ = "CVE-2023-5798__vuln"
LOGIN_CHECK = "probe_login_page"
LOGIN_CONDITION = "p_editor_role"

CASE_10924 = "CVE-2024-10924__9_1_1_1_2fa_on"
VERIFIED_CHECK = "observe_plugin_asset_version"
IDENTITY_CONDITION = "p_version_observed"


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _result(*, identified=False, B=None, paths=None, undecided=None):
    return {
        "prediction": "Unknown",
        "evidence": {
            "tier1_identity": {"identified": identified},
            "B": B,
            "P_i": paths or [],
            "undecided_conditions": undecided or [],
        },
    }


def _make_coordinator(services, case_id: str, providers=None, run_id="phase43-run"):
    """Build a Coordinator like the ``run_case`` fixture but keep the handle."""
    import cli

    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    knowledge = services.knowledge.get(cve_id)
    request = services.bridge.assessment_request(
        assessment_id, allowed_paths=cli._allowed_paths(knowledge),
        catalog_version=DEFAULT_CATALOG_VERSION,
    )
    coordinator = Coordinator(
        request=request,
        knowledge=knowledge,
        ledger=Ledger(run_id),
        providers=providers or services.providers,
        executor=Executor(request, services.replay, run_id, mode="offline"),
        replay_adapter=services.replay,
        methods_ctx=services.ctx,
        bridge=services.bridge,
    )
    # inert seam: no template research / drafter in this unit
    coordinator._maybe_research_template = lambda: None
    return coordinator


class AlwaysStop(MockProvider):
    """A planner that persistently stops with a prose reason (the mvz shape)."""

    def __init__(self, reason: str):
        super().__init__("coordinator")
        self.reason = reason
        self.calls = 0

    def complete(self, messages, tools=None, json_mode=False):
        self.calls += 1
        return json.dumps({"kind": "plan", "stop": True, "stop_reason": self.reason})


# --------------------------------------------------------------------------- #
# 1. the decidability predicate
# --------------------------------------------------------------------------- #
def test_probe_can_decide_only_for_a_verified_probe():
    assert Coordinator._probe_can_decide({"validation_status": "verified"}) is True
    assert Coordinator._probe_can_decide({"validation": {"status": "verified"}}) is True
    assert Coordinator._probe_can_decide({"validation_status": "needs_control"}) is False
    assert Coordinator._probe_can_decide({"validation_status": "pending"}) is False
    assert Coordinator._probe_can_decide({}) is False


def test_mvz_login_probe_is_not_a_decisive_check(services):
    """The real mapping contract: needs_control, no safe true_when for the role."""
    coordinator = _make_coordinator(services, CASE_MVZ)
    contract = coordinator._probe_contracts()[LOGIN_CHECK]
    assert contract["maps_to"] == LOGIN_CONDITION
    assert contract["validation_status"] == "needs_control"
    assert contract["interpret"]["true_when"].startswith("không có true_when")

    task = coordinator._task_for(LOGIN_CHECK, LOGIN_CONDITION)
    result = _result(identified=False, B=None, undecided=[LOGIN_CONDITION])

    # legacy (structural) behaviour called it decisive — this is what produced the
    # false planner-stop-error; the contract-aware call must not.
    assert Coordinator._decisive_candidates([task], result) == [task]
    assert Coordinator._decisive_candidates(
        [task], result, contracts=coordinator._probe_contracts()) == []


def test_mvz_verified_identity_probe_stays_decisive(services):
    coordinator = _make_coordinator(services, CASE_MVZ)
    task = coordinator._task_for("probe_home_no_assistant_version", "p_version_observed")
    result = _result(identified=False, B=None, undecided=["p_version_observed"])
    contracts = coordinator._probe_contracts()
    assert contracts["probe_home_no_assistant_version"]["validation_status"] == "verified"
    assert Coordinator._decisive_candidates([task], result, contracts=contracts) == [task]


# --------------------------------------------------------------------------- #
# 2. integration — the mvz stop is exhaustion, not a stop-decision error
# --------------------------------------------------------------------------- #
def test_stop_with_only_an_undecidable_probe_is_exhaustion(services):
    providers = dict(services.providers)
    coordinator = _make_coordinator(services, CASE_MVZ, providers=providers)
    task = coordinator._task_for(LOGIN_CHECK, LOGIN_CONDITION)
    coordinator._attempt = lambda: _result(
        identified=False, B=None, undecided=[LOGIN_CONDITION],
        paths=[{"path_id": "path_image_proxy_ssrf", "P_i": "Unknown",
                "conditions": [{"condition": LOGIN_CONDITION, "value": "Unknown"}]}],
    )
    coordinator._candidate_tasks = lambda: [task]

    planner = AlwaysStop("probe_login_page cannot decide p_editor_role")
    providers["coordinator"] = planner

    out = coordinator.run()
    decision = out.decision

    assert planner.calls == 1  # no wasted re-plan for an undecidable check
    assert decision.stop_reason == "no-allowed-action"
    assert decision.prediction == "Unknown"
    assert decision.run_status == "completed"
    assert not any(e.get("event") == "planner_stop_error" for e in out["diagnostics"])
    accepted = [e for e in out["diagnostics"] if e.get("event") == "planner_stop_accepted"]
    assert len(accepted) == 1
    # the model's own words are preserved as a diagnostic, not used as stop_reason
    assert accepted[0]["planner_stop_reason"] == "probe_login_page cannot decide p_editor_role"
    assert accepted[0]["candidates"][0]["check_id"] == LOGIN_CHECK
    assert accepted[0]["candidates"][0]["validation_status"] == "needs_control"
    # no verdict was self-assigned
    assert coordinator._rounds == 0
    assert coordinator._identity_decided(coordinator._assertion_state()) is False


# --------------------------------------------------------------------------- #
# 3. control — a decidable check left untried is still a planner stop error
# --------------------------------------------------------------------------- #
def test_stop_with_an_untried_verified_check_still_errors(services):
    providers = dict(services.providers)
    coordinator = _make_coordinator(services, CASE_10924, providers=providers)
    task = coordinator._task_for(VERIFIED_CHECK, IDENTITY_CONDITION)
    assert coordinator._probe_contracts()[VERIFIED_CHECK]["validation_status"] == "verified"
    coordinator._attempt = lambda: _result(identified=False, B=None, undecided=[])
    coordinator._candidate_tasks = lambda: [task]

    planner = AlwaysStop("no-progress")
    providers["coordinator"] = planner

    out = coordinator.run()
    decision = out.decision

    assert planner.calls == 2  # 1 initial + 1 bounded re-plan with feedback
    assert decision.stop_reason == "planner-stop-error"
    assert decision.run_status == "partial"
    errors = [e for e in out["diagnostics"] if e.get("event") == "planner_stop_error"]
    assert len(errors) == 1
    assert errors[0]["decisive_untried_checks"][0]["check_id"] == VERIFIED_CHECK


# --------------------------------------------------------------------------- #
# 4. real-artifact control: the saved mvz run is the pre-fix symptom
# --------------------------------------------------------------------------- #
D095B = (FUSION_ROOT / "arm-u" / "benchmark-n63" / "n63-final-d095b-2026-11-17"
         / "phase2-v2")


@pytest.mark.skipif(not (D095B / "v2-on" / "runs" / "mvz").is_dir(),
                    reason="saved d095b mvz run not in this checkout")
def test_saved_mvz_report_shows_the_prefix_symptom():
    report = json.loads((D095B / "v2-on" / "runs" / "mvz" / "assess-report.json")
                        .read_text(encoding="utf-8"))
    assert report["stop_reason"] == "planner-stop-error"
    diag = next(d for d in report["diagnostics"] if d.get("event") == "planner_stop_error")
    untried = diag["decisive_untried_checks"]
    assert [c["check_id"] for c in untried] == [LOGIN_CHECK]
    assert untried[0]["assertions"] == [LOGIN_CONDITION]
    # the planner's own (grounded) refusal is in the saved API trace
    attempts = [json.loads(line) for line in
                (D095B / "v2-on" / "runs" / "mvz" / "api-attempts.jsonl")
                .read_text(encoding="utf-8").splitlines() if line.strip()]
    coordinator_texts = [a.get("content_redacted") or "" for a in attempts
                         if a.get("role") == "coordinator"]
    assert any("cannot decide p_editor_role" in text for text in coordinator_texts)
