"""Phase 45 — D-101 §1: ``run_status`` = "kết luận khi đủ bằng chứng".

Pre-fix symptom (d095b N=63, token ``24w`` = ``CVE-2023-6553__1_3_8_active_fixed``,
profile ``v2-on-nogen``):

    prediction = "Not Applicable"   (B=False from version 1.3.8)
    run_status = "error"            (a *parallel nuclei-branch role* failed)

``scorer/score_v2_profiles.py`` scores any ``error``/``partial`` run as ``Unknown``
(``NEGATIVE_RUN_STATUS``), so a correct decisive verdict was thrown away and a TN
was lost.  Root cause: ``_finalize`` forced ``run_status="error"`` on
``_infra_error`` *before* looking at the verdict, and ``_final_status`` checked
``_infra_error`` first.

D-101 semantics (this file):

* decisive verdict (``prediction != "Unknown"``) -> ``completed``, regardless of
  ``_infra_error`` — conclude on sufficient evidence, do not require every branch
  to finish;
* ``error`` only when the verdict is genuinely ``Unknown`` **and** an
  infrastructure/provider failure occurred;
* ``partial`` only for an ``Unknown`` verdict with a tool error / non-clean stop;
* the failure itself is **never dropped**: ``_infra_error`` stays set and
  ``_finalize`` appends an ``infra_error_after_decisive_verdict`` diagnostic that
  also carries the branch errors.

All tests are offline: mock providers + the frozen replay corpus, no network, no
binary, no lab.
"""

from __future__ import annotations

from adapters.benchmark import DEFAULT_CATALOG_VERSION
from adapters.replay import ReplayAdapter
from runtime.coordinator import Coordinator
from runtime.executor import Executor
from runtime.ledger import Ledger

#: the case whose mock-provider replay concludes ``Applicable`` (decisive).
CASE_DECISIVE = "CVE-2024-10924__9_1_1_1_2fa_on"
#: any case is fine for the "no accepted evidence -> Unknown" shape.
CASE_UNKNOWN = "CVE-2021-41773__default_249"

DECISIVE = {"prediction": "Applicable", "evidence": {"B": True, "P_i": []}}
DECISIVE_NA = {"prediction": "Not Applicable", "evidence": {"B": False, "P_i": []}}
UNKNOWN = {"prediction": "Unknown", "evidence": {"B": None, "P_i": []}}


class NoEvidenceAdapter(ReplayAdapter):
    """Synthetic adapter: every lookup is a no_match -> the verdict must be Unknown."""

    def lookup(self, assessment_id, check_id):
        return {
            "status": "no_match",
            "records": [],
            "reason": "synthetic test adapter: no accepted capture (must stay Unknown)",
        }


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _make_coordinator(services, case_id: str, providers=None, adapter=None,
                      run_id="phase45-run"):
    """Build a Coordinator but keep the handle (so state can be inspected)."""
    import cli

    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    knowledge = services.knowledge.get(cve_id)
    request = services.bridge.assessment_request(
        assessment_id, allowed_paths=cli._allowed_paths(knowledge),
        catalog_version=DEFAULT_CATALOG_VERSION,
    )
    adapter = adapter or services.replay
    coordinator = Coordinator(
        request=request,
        knowledge=knowledge,
        ledger=Ledger(run_id),
        providers=providers or services.providers,
        executor=Executor(request, adapter, run_id, mode="offline"),
        replay_adapter=adapter,
        methods_ctx=services.ctx,
        bridge=services.bridge,
    )
    # inert seam: no template research / drafter in these units
    coordinator._maybe_research_template = lambda: None
    return coordinator


def _fail_a_branch(coordinator: Coordinator) -> None:
    """Simulate the D-093 parallel nuclei branch failing after the recon verdict."""
    coordinator._infra_error = True
    coordinator._branch_errors.append({
        "branch": "nuclei",
        "reason": "provider error: finish_reason=length (synthetic)",
    })


def _run_with_branch_failure(services, case_id: str, adapter=None):
    coordinator = _make_coordinator(services, case_id, adapter=adapter)
    # ``_maybe_research_template`` runs right before the recon loop in
    # ``_run_sequential``: flagging the infra error there models "a sibling
    # branch failed while the decisive recon verdict was being formed".
    coordinator._maybe_research_template = lambda: _fail_a_branch(coordinator)
    out = coordinator.run()
    return coordinator, out


# --------------------------------------------------------------------------- #
# 1. the pure status decisions
# --------------------------------------------------------------------------- #
def test_decisive_verdict_is_completed_despite_the_infrastructure_error(services):
    coordinator = _make_coordinator(services, CASE_UNKNOWN)
    coordinator._infra_error = True

    assert coordinator._final_status(DECISIVE, "enough-evidence") == "completed"
    assert coordinator._final_status(DECISIVE_NA, "provider-error") == "completed"
    # even a non-clean stop reason cannot downgrade a decisive verdict
    assert coordinator._final_status(DECISIVE_NA, "unresolved-conflict") == "completed"


def test_unknown_verdict_is_error_when_a_branch_failed(services):
    coordinator = _make_coordinator(services, CASE_UNKNOWN)
    coordinator._infra_error = True

    assert coordinator._final_status(UNKNOWN, "provider-error") == "error"


def test_unknown_verdict_is_partial_on_a_tool_error(services):
    coordinator = _make_coordinator(services, CASE_UNKNOWN)
    coordinator._tool_errors = 1

    assert coordinator._final_status(UNKNOWN, "no-progress") == "partial"
    coordinator._tool_errors = 0
    assert coordinator._final_status(UNKNOWN, "planner-stop-error") == "partial"
    # a clean Unknown stop stays completed (unchanged behaviour)
    assert coordinator._final_status(UNKNOWN, "no-allowed-action") == "completed"


# --------------------------------------------------------------------------- #
# 2. integration — a decisive run keeps its verdict and stays "completed"
# --------------------------------------------------------------------------- #
def test_decisive_run_stays_completed_and_the_failure_stays_visible(services):
    coordinator, out = _run_with_branch_failure(services, CASE_DECISIVE)
    decision = out.decision

    assert decision.prediction == "Applicable"      # the verdict is untouched
    assert decision.run_status == "completed"       # was "error" before D-101
    # the failure is preserved, not masked
    assert coordinator._infra_error is True
    events = [e for e in out["diagnostics"]
              if e.get("event") == "infra_error_after_decisive_verdict"]
    assert len(events) == 1
    assert events[0]["prediction"] == "Applicable"
    assert events[0]["run_status"] == "completed"
    assert events[0]["branch_errors"][0]["branch"] == "nuclei"


def test_the_24w_shape_not_applicable_keeps_its_negative_verdict(services):
    """The d095b ``24w`` shape: a decisive *negative* + a failed nuclei branch.

    ``24w`` = ``CVE-2023-6553__1_3_8_active_fixed``, raw ``Not Applicable``
    (B=False via the 1.3.8 version) with ``run_status=error`` from the nuclei
    branch.  The ledger entry below is a **synthetic test claim** (like the
    anti-loop unit's ``_claim``): it only lets ``_finalize`` build a valid
    decisive decision, it is not evidence about any real case.
    """
    coordinator = _make_coordinator(services, CASE_DECISIVE)

    def seed_then_fail():
        _fail_a_branch(coordinator)
        coordinator.ledger.update_assertion(
            "p_version_observed", "True", evidence=[], acceptance="accepted",
            reason="synthetic test claim (24w shape): version 1.3.8 observed",
            assessment_id=coordinator.assessment_id, cve_id=coordinator.cve_id,
            scope_key=coordinator.scope_key,
        )

    coordinator._maybe_research_template = seed_then_fail
    # the decisive negative verdict the 24w run actually reached
    coordinator._run_loop = lambda exclude_provider=None, branch="recon": dict(DECISIVE_NA)

    out = coordinator.run()
    assert out.decision.prediction == "Not Applicable"
    assert out.decision.run_status == "completed"
    assert coordinator._infra_error is True
    assert any(e.get("event") == "infra_error_after_decisive_verdict"
               for e in out["diagnostics"])


# --------------------------------------------------------------------------- #
# 3. integration — an undecided run is still downgraded
# --------------------------------------------------------------------------- #
def test_unknown_run_is_downgraded_to_error_and_gets_no_override_diagnostic(services):
    adapter = NoEvidenceAdapter(services.bridge)
    coordinator, out = _run_with_branch_failure(services, CASE_UNKNOWN, adapter=adapter)
    decision = out.decision

    assert decision.prediction == "Unknown"
    assert decision.run_status == "error"
    assert coordinator._infra_error is True
    assert not any(e.get("event") == "infra_error_after_decisive_verdict"
                   for e in out["diagnostics"])
