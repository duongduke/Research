"""Phase 11 — planner synced with the conclusion engine + stop-decision validation (D-066).

Offline only: no network, no real DeepSeek call.  The planner now receives
``conclusion_state`` and a stop request is checked against the decisive gates
(identity E5 / undecided path conditions) before it is honoured.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

from adapters.benchmark import DEFAULT_CATALOG_VERSION
from provider.base import MockProvider
from runtime.coordinator import Coordinator
from runtime.executor import Executor
from runtime.ledger import Ledger

CASE_ID = "CVE-2024-10924__9_1_1_1_2fa_on"
IDENTITY_CHECK = "observe_plugin_asset_version"
IDENTITY_CONDITION = "p_version_observed"


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _result(*, identified=False, B=None, paths=None, undecided=None, prediction="Unknown"):
    return {
        "prediction": prediction,
        "evidence": {
            "tier1_identity": {"identified": identified},
            "B": B,
            "P_i": paths or [],
            "undecided_conditions": undecided or [],
        },
    }


def _candidate(assertion, task_id="task-x", check_id="check-x"):
    return SimpleNamespace(task_id=task_id, check_id=check_id, assertions=[assertion])


def _make_coordinator(services, case_id=CASE_ID, providers=None, run_id="phase11-run"):
    """Build a Coordinator exactly like the ``run_case`` fixture, but keep the handle."""
    import cli

    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    knowledge = services.knowledge.get(cve_id)
    request = services.bridge.assessment_request(
        assessment_id, allowed_paths=cli._allowed_paths(knowledge), catalog_version=DEFAULT_CATALOG_VERSION
    )
    ledger = Ledger(run_id)
    coordinator = Coordinator(
        request=request,
        knowledge=knowledge,
        ledger=ledger,
        providers=providers or services.providers,
        executor=Executor(request, services.replay, run_id, mode="offline"),
        replay_adapter=services.replay,
        methods_ctx=services.ctx,
        bridge=services.bridge,
    )
    return coordinator, request, knowledge


class StopThenPick(MockProvider):
    """First plan stops; the re-plan (with feedback) picks the candidate task."""

    def __init__(self, task_id: str):
        super().__init__("coordinator")
        self.task_id = task_id
        self.calls = 0
        self.payloads = []

    def complete(self, messages, tools=None, json_mode=False):
        self.calls += 1
        context = {}
        for message in reversed(list(messages)):
            if message.get("role") == "user":
                context = json.loads(message["content"])
                break
        self.payloads.append(context)
        if self.calls == 1:
            return json.dumps({"kind": "plan", "stop": True, "stop_reason": "no-progress"})
        return json.dumps({
            "kind": "plan",
            "stop": False,
            "task_id": self.task_id,
            "discriminating_question": "identity probe",
            "why_useful": "identity is a gate for every conclusion other than Unknown",
        })


class AlwaysStop(MockProvider):
    """Persistently requests stop even after the decisive-gate feedback."""

    def __init__(self):
        super().__init__("coordinator")
        self.calls = 0

    def complete(self, messages, tools=None, json_mode=False):
        self.calls += 1
        return json.dumps({"kind": "plan", "stop": True, "stop_reason": "no-progress"})


class UnknownWorker(MockProvider):
    """Worker that runs but reports no evidence (Unknown), never True/False."""

    def __init__(self, role: str):
        super().__init__(role)

    def complete(self, messages, tools=None, json_mode=False):
        context = {}
        for message in reversed(list(messages)):
            if message.get("role") == "user":
                context = json.loads(message["content"])
                break
        return json.dumps({
            "kind": "claim",
            "assertion_id": context.get("assertion_id"),
            "value": "Unknown",
            "evidence_refs": [],
            "source_group": "test:no-new-evidence",
            "reason": "the probe ran but produced no deciding evidence",
        })


# --------------------------------------------------------------------------- #
# 1. unit — conclusion view
# --------------------------------------------------------------------------- #
def test_conclusion_view_reports_missing_identity_and_paths():
    path = {
        "path_id": "path_x",
        "P_i": "Unknown",
        "conditions": [
            {"condition": "p_a", "value": "True"},
            {"condition": "p_b", "value": "Unknown"},
            {"condition": "p_c", "value": "False"},
        ],
    }
    coordinator = object.__new__(Coordinator)
    coordinator.scheduler_mode = "sequential"
    coordinator._assertion_state = lambda: {}
    view = coordinator._conclusion_view(
        _result(identified=False, B=None, paths=[path], undecided=["p_b"])
    )

    assert view["prediction"] == "Unknown"
    assert view["B"] == "Unknown"
    assert view["product_identified"] is False
    assert view["identity_missing"] is True
    assert view["scope_determined"] is True
    assert view["paths"] == [{
        "path_id": "path_x",
        "P_i": "Unknown",
        "undecided": ["p_b"],
        "false": ["p_c"],
    }]
    assert view["undecided_conditions"] == ["p_b"]


# --------------------------------------------------------------------------- #
# 2. unit — decisive candidates
# --------------------------------------------------------------------------- #
def test_identity_check_is_decisive_while_identity_missing():
    task = _candidate(IDENTITY_CONDITION)
    result = _result(identified=False, undecided=[])
    assert Coordinator._decisive_candidates([task], result) == [task]


def test_path_condition_not_decisive_when_identity_known_and_b_false():
    task = _candidate("p_2fa_enabled")
    result = _result(identified=True, B=False, undecided=["p_2fa_enabled"],
                     paths=[{"path_id": "p1", "P_i": "Unknown", "conditions": []}])
    assert Coordinator._decisive_candidates([task], result) == []


def test_undecided_path_condition_is_decisive_while_b_not_false():
    task = _candidate("p_2fa_enabled")
    result = _result(identified=True, B=True, undecided=["p_2fa_enabled"])
    assert Coordinator._decisive_candidates([task], result) == [task]

    # B sentinel other than False behaves the same way (Unknown build)
    result_unknown = _result(identified=True, B=None, undecided=["p_2fa_enabled"])
    assert Coordinator._decisive_candidates([task], result_unknown) == [task]


# --------------------------------------------------------------------------- #
# 3. integration — an early stop is re-planned once
# --------------------------------------------------------------------------- #
def test_early_stop_is_replanned_before_the_task_is_run(services):
    providers = dict(services.providers)
    coordinator, _, _ = _make_coordinator(services, providers=providers)
    task = coordinator._task_for(IDENTITY_CHECK, IDENTITY_CONDITION)
    coordinator._attempt = lambda: _result(identified=False, undecided=[])

    planner = StopThenPick(task.task_id)
    providers["coordinator"] = planner

    state = {"calls": 0}

    def candidates():
        state["calls"] += 1
        return [task] if state["calls"] == 1 else []

    coordinator._candidate_tasks = candidates

    out = coordinator.run()
    decision = out.decision

    assert planner.calls == 2  # stop + one bounded re-plan
    assert "feedback" not in planner.payloads[0]
    assert planner.payloads[1]["feedback"]["decisive_untried_checks"][0]["task_id"] == task.task_id
    assert planner.payloads[1]["feedback"]["identity_missing"] is True
    # conclusion_state is part of every plan payload
    assert planner.payloads[0]["conclusion_state"]["identity_missing"] is True
    assert not any(event.get("event") == "planner_stop_error" for event in out["diagnostics"])
    assert decision.stop_reason != "planner-stop-error"


# --------------------------------------------------------------------------- #
# 4. integration — persistent stop is a planner-stop-error, not "exhausted"
# --------------------------------------------------------------------------- #
def test_persistent_stop_records_planner_stop_error(services):
    providers = dict(services.providers)
    coordinator, _, _ = _make_coordinator(services, providers=providers)
    task = coordinator._task_for(IDENTITY_CHECK, IDENTITY_CONDITION)
    coordinator._attempt = lambda: _result(identified=False, undecided=[])

    planner = AlwaysStop()
    providers["coordinator"] = planner
    coordinator._candidate_tasks = lambda: [task]

    out = coordinator.run()
    decision = out.decision

    assert planner.calls == 2  # bounded: 1 initial + 1 re-plan
    assert decision.stop_reason == "planner-stop-error"
    assert decision.prediction == "Unknown"
    assert decision.run_status == "partial"
    assert coordinator._rounds == 0  # no task was executed / no verdict self-assigned
    errors = [e for e in out["diagnostics"] if e.get("event") == "planner_stop_error"]
    assert len(errors) == 1
    assert errors[0]["decisive_untried_checks"][0]["assertions"] == [IDENTITY_CONDITION]
    assert errors[0]["conclusion_state"]["identity_missing"] is True
    # identity is still undecided; the runtime did not assign it
    assert coordinator._identity_decided(coordinator._assertion_state()) is False


# --------------------------------------------------------------------------- #
# 5. integration — no allowed identity probe -> honest no-allowed-action
# --------------------------------------------------------------------------- #
def test_no_candidate_identity_probe_stops_without_assigning_identity(services):
    providers = dict(services.providers)
    coordinator, _, _ = _make_coordinator(services, providers=providers)
    coordinator._attempt = lambda: _result(identified=False, undecided=[])
    coordinator._candidate_tasks = lambda: []

    out = coordinator.run()
    decision = out.decision

    assert decision.stop_reason == "no-allowed-action"
    assert decision.prediction == "Unknown"
    assert coordinator._rounds == 0
    assert coordinator._identity_decided(coordinator._assertion_state()) is False
    assert not any(event.get("event") == "planner_stop_error" for event in out["diagnostics"])


# --------------------------------------------------------------------------- #
# 6. integration — the probe runs but yields no evidence: still Unknown
# --------------------------------------------------------------------------- #
def test_probe_without_evidence_leaves_identity_missing(services):
    providers = dict(services.providers)
    coordinator, _, _ = _make_coordinator(services, providers=providers)
    task = coordinator._task_for(IDENTITY_CHECK, IDENTITY_CONDITION)
    coordinator._attempt = lambda: _result(identified=False, undecided=[])

    providers["recon"] = UnknownWorker("recon")
    state = {"calls": 0}

    def candidates():
        state["calls"] += 1
        return [task] if state["calls"] == 1 else []

    coordinator._candidate_tasks = candidates

    out = coordinator.run()
    decision = out.decision

    assert coordinator._rounds == 1  # the probe did run
    assert decision.stop_reason == "no-allowed-action"
    assert decision.prediction == "Unknown"
    assert coordinator._identity_decided(coordinator._assertion_state()) is False
    assert not any(event.get("event") == "planner_stop_error" for event in out["diagnostics"])


# --------------------------------------------------------------------------- #
# 7. live-report taxonomy carries the planner decision error
# --------------------------------------------------------------------------- #
def test_cli_taxonomy_classifies_planner_stop_error():
    import cli

    assert "planner_stop_error" in cli._PROVIDER_ERROR_EVENTS
    assert "planner_stop_error" in cli._LIVE_ERROR_TAXONOMY
    assert cli._classify_provider_error("anything", [], event="planner_stop_error") == "planner_stop_error"
