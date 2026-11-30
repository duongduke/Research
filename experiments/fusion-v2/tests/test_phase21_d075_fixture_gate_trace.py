"""Phase 21 — D-075 follow-up: fixture-only draft gate + split dispatch trace.

Everything here is offline: mock providers, a deterministic fake transport replaying
**saved** captures, the saved V12 nuclei fixture.  No socket, no nuclei/WPScan
binary, no DeepSeek call and no lab state.

Coverage:

* **Task 1 — a fixture draft is fixture-only.**  A gate-passed *fixture* draft (a
  hand-written YAML with no nuclei projection) may only be scheduled/merged on
  ``--transport fake``.  On ``--transport http`` it is still looked up and gated in
  the trace but stays ``pending``: no contract, no planner candidate and **no
  request** is sent from it.  (D-082 F3 added a second, *admitted* native route for a
  model-authored candidate whose pinned YAML/hash/allowlist agree — see
  ``test_phase23_d082_f1f3_regressions.py``.)
* **Task 2 — six separate dispatch states.**  ``candidate``, ``planner_chose``,
  ``binary_attempt``, ``binary_result``, ``fixture_run``, ``draft_http`` are
  recorded separately, and ``nuclei_called`` counts **only** a native binary
  invocation (never a fixture replay and never a draft HTTP probe).

No predicate value, label, B or prediction is asserted to change: only trace
fields are exercised.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import types
from pathlib import Path
from urllib.parse import urlsplit

import pytest

import cli
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter
from runtime.assess import nuclei_trace
from runtime.coordinator import (
    RUNNER_FIXTURE,
    RUNNER_HTTP_ADAPTER,
    RUNNER_SUBPROCESS,
    Coordinator,
)
from runtime.nuclei_catalog import (
    DRAFT_LIVE_TRANSPORT_REASON,
    STATUS_APPROVED,
    STATUS_MISSING,
    build_nuclei_plan,
)
from runtime.nuclei_runner import FixtureNucleiRunner, SubprocessNucleiRunner
from runtime.raw_manifest import RawManifest
from runtime.template_draft import parse_capture
from runtime.transport import FakeTransport

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
URL = "http://127.0.0.1:8830"

DRAFTS_DIR = FUSION_ROOT / "config" / "template-drafts"
FIXTURES = DRAFTS_DIR / "fixtures"
LIVE_RUNS = FUSION_ROOT / "arm-u" / "benchmark-n63" / "fusion-v2-live" / "runs"
VULN_CAPTURE = FIXTURES / "CVE-2017-1001000__vuln__observe_wp_generator-0.txt"
REST_CAPTURE = LIVE_RUNS / "q7r" / "raw" / "asm-f6ef15054786099fd5502488" / "probe_rest_root-0.txt"

DRAFT_CVE = "CVE-2017-1001000"
DRAFT_CHECK = "draft_2017_1001000_version"
REST_CHECK = "probe_rest_root"
NUCLEI_CHECK = "nuclei_24917"
APPROVED_CVE = "CVE-2021-24917"


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
class _PreferredPlanner(MockProvider):
    """Deterministic planner: take the first preferred check that is a candidate."""

    role = "coordinator"

    def __init__(self, preference):
        self.preference = list(preference)

    def _coordinator(self, ctx: dict) -> dict:
        candidates = ctx.get("candidate_tasks") or []
        if not candidates:
            return {"kind": "plan", "stop": True, "stop_reason": "no-candidate-task"}
        chosen = None
        for check_id in self.preference:
            chosen = next((item for item in candidates if item.get("check_id") == check_id), None)
            if chosen:
                break
        chosen = chosen or candidates[0]
        return {
            "kind": "plan", "stop": False,
            "task_id": chosen.get("task_id"),
            "discriminating_question": chosen.get("discriminating_question"),
            "why_useful": chosen.get("why_useful"),
        }


class _RecordingPlanner(_PreferredPlanner):
    """Preferred planner that keeps every candidate list the coordinator offered."""

    def __init__(self, preference):
        super().__init__(preference)
        self.candidate_lists = []

    def _coordinator(self, ctx: dict) -> dict:
        self.candidate_lists.append(
            [item.get("check_id") for item in (ctx.get("candidate_tasks") or [])]
        )
        return super()._coordinator(ctx)


class _NeverCalledRunner:
    """Binary-runner stand-in that must never be invoked (no binary, no socket)."""

    is_live = True
    name = "nuclei-subprocess-stub"
    version = "stub"

    def __init__(self):
        self.calls = []

    def run(self, **kwargs):  # pragma: no cover - the assertion is the point
        self.calls.append(dict(kwargs))
        raise AssertionError("the native nuclei runner must not be invoked in this test")


class _BinaryStandIn(FixtureNucleiRunner):
    """Saved-scan runner **relabelled** as the native runner (accounting test only).

    ``run()`` is unchanged: the evidence is still the saved V12 fixture and the
    observation keeps ``source="nuclei-fixture"``.  Only the runner object's
    ``name``/``is_live`` change, which is what the coordinator's dispatch
    accounting reads.  No binary is executed.
    """

    is_live = True
    name = "nuclei-subprocess-stand-in"


def _args(tmp_path, **overrides) -> argparse.Namespace:
    values = dict(
        url=URL, cve=DRAFT_CVE, provider="mock", transport="fake",
        tools="on", allow_native_tools=False, nuclei_binary=None, wpscan_binary=None,
        case_id=None, fake_responses=None, run_id="test-d075-phase21",
        out=str(tmp_path / "run"), config=str(cli.DEFAULT_CONFIG), timeout=5.0,
        draft_fixture_dir=str(DRAFTS_DIR), draft_sources_root=None,
    )
    values.update(overrides)
    return argparse.Namespace(**values)


def _capture_response(path: Path) -> dict:
    parsed = parse_capture(path.read_text(encoding="utf-8"))
    return {"status": parsed["status"], "headers": parsed["headers"], "body": parsed["body"]}


def _run(services, args, preference, *, responses=None, planner=None, nuclei_runner=None):
    contracts = cli._assess_contracts(services, bool(args.tools != "off"))
    providers = {role: MockProvider(role) for role in ("coordinator", "verifier")}
    providers["coordinator"] = planner or _PreferredPlanner(preference)
    for role in ("recon", "nuclei", "specialist"):
        providers[role] = MockContractInterpreter(role, contracts)
    with contextlib.redirect_stdout(io.StringIO()):
        return cli._run_assess(
            args,
            providers=providers,
            transport=FakeTransport(responses=responses or {}),
            nuclei_runner=nuclei_runner,
        )


def _draft_responses() -> dict:
    return {
        f"GET {URL}/": _capture_response(VULN_CAPTURE),
        f"GET {URL}/?rest_route=/": _capture_response(REST_CAPTURE),
    }


def _is_root_get(record: dict) -> bool:
    """The draft's own request: ``GET /`` with no query string."""
    parts = urlsplit(str(record.get("url") or ""))
    return str(record.get("method")).upper() == "GET" and parts.path == "/" and not parts.query


# --------------------------------------------------------------------------- #
# Task 1 — the plan is transport-gated (unit)
# --------------------------------------------------------------------------- #
def _draft_plan(services, transport):
    return build_nuclei_plan(
        cve_id=DRAFT_CVE,
        knowledge=services.knowledge.get(DRAFT_CVE),
        case_view=services.bridge.case_view(
            services.bridge.assessment_id(f"{DRAFT_CVE}__vuln")
        ),
        evidence_contracts=cli._assess_contracts(services, True),
        enabled=True,
        transport=transport,
        drafts_dir=DRAFTS_DIR,
    )


def test_a_fixture_draft_is_executable_only_on_a_fixture_transport(services):
    fixture = _draft_plan(services, "fake")
    assert fixture["transport"] == "fake"
    assert fixture["status"] == STATUS_MISSING
    assert fixture["draft"]["gate"]["verdict"] == "passed"
    assert fixture["scheduled"] is True
    assert fixture["scheduled_check"] == DRAFT_CHECK
    assert set(fixture["contracts"]) == {DRAFT_CHECK}
    assert set(fixture["probe_additions"][DRAFT_CVE]) == {DRAFT_CHECK}
    assert fixture["draft_execution"]["state"] == "scheduled"

    live = _draft_plan(services, "http")
    assert live["transport"] == "http"
    # the lookup + gate verdict are still traced ...
    assert live["status"] == STATUS_MISSING
    assert live["lookup"] is not None
    assert live["draft"]["gate"]["verdict"] == "passed"
    # ... but the draft is NOT executable there
    assert live["scheduled"] is False
    assert live["scheduled_check"] is None
    assert live["contracts"] == {}
    assert live["probe_additions"] == {}
    assert live["draft_execution"]["state"] == "pending"
    # D-082 F3: the reason is now the *admission* decision, not a blanket
    # "fixture-only": this plan has a live transport but the fixture draft carries no
    # nuclei projection, so the pinned artifact the binary would run cannot be
    # verified and no native action is created.
    admission = live["admission"]
    assert admission["state"] in ("refused", "pending")
    assert admission["native_action"] is None
    assert admission["executed"] is False
    assert any("pinned template artifact" in blocker for blocker in admission["blockers"])
    assert live["reason"] == live["draft_execution"]["reason"]
    assert "no native admission" in live["reason"]


@pytest.mark.parametrize("transport", ["http", "carrier-pigeon", ""])
def test_an_unrecognised_transport_fails_closed_for_drafts(services, transport):
    plan = _draft_plan(services, transport)
    assert plan["scheduled"] is False
    assert plan["contracts"] == {} and plan["probe_additions"] == {}


def test_the_transport_gate_does_not_block_the_approved_template(services):
    plan = build_nuclei_plan(
        cve_id=APPROVED_CVE,
        knowledge=services.knowledge.get(APPROVED_CVE),
        case_view=services.bridge.case_view(
            services.bridge.assessment_id(f"{APPROVED_CVE}__vuln")
        ),
        evidence_contracts=cli._assess_contracts(services, True),
        enabled=True,
        transport="http",
    )
    assert plan["status"] == STATUS_APPROVED
    assert plan["scheduled"] is True
    assert plan["scheduled_check"] == NUCLEI_CHECK
    assert plan["draft_execution"] is None


# --------------------------------------------------------------------------- #
# Task 1 — regression through the real assess path (http mode, no network)
# --------------------------------------------------------------------------- #
def test_http_transport_keeps_the_draft_pending_and_sends_no_draft_request(tmp_path, services):
    """The D-075 gate: a passed draft must not become a live HTTP probe.

    The draft's own request is ``GET /`` — the *same* surface as the existing
    ``observe_wp_generator`` recon probe, so "no request to ``/``" cannot be the
    criterion (recon legitimately reads that page).  The criterion used here is
    that the draft is never a task: the fake transport records one request per
    executed task in dispatch order, and every request must belong to a
    non-draft check.
    """
    planner = _RecordingPlanner([DRAFT_CHECK, REST_CHECK])
    runner = _NeverCalledRunner()
    transport = FakeTransport(responses=_draft_responses())
    args = _args(
        tmp_path, transport="http", tools="on", allow_native_tools=True,
        case_id=f"{DRAFT_CVE}__vuln", run_id="test-d075-http-gate",
    )
    with contextlib.redirect_stdout(io.StringIO()):
        report = cli._run_assess(
            args,
            providers={
                "coordinator": planner,
                "verifier": MockProvider("verifier"),
                "recon": MockContractInterpreter("recon", cli._assess_contracts(services, True)),
                "nuclei": MockContractInterpreter("nuclei", cli._assess_contracts(services, True)),
                "specialist": MockContractInterpreter("specialist", cli._assess_contracts(services, True)),
            },
            transport=transport,
            nuclei_runner=runner,
        )

    trace = report["nuclei_trace"]
    assert trace["transport"] == "http"
    # the draft is still looked up and gated ...
    assert trace["catalog_lookup"]["status"] == STATUS_MISSING
    assert trace["draft"]["gate"]["verdict"] == "passed"
    # ... but it stays pending and is never a candidate / never scheduled
    assert trace["draft"]["execution_state"] == "pending"
    # D-082 F3: the run holds native scope here (http + allow-native-tools), yet the
    # candidate is still not admitted: its pinned YAML cannot be verified, so no
    # native action exists and the draft never becomes a task.
    assert trace["admission"]["state"] in ("refused", "pending")
    assert trace["admission"]["executed"] is False
    assert any("pinned template artifact" in blocker
               for blocker in trace["admission"]["blockers"])
    assert "no native admission" in trace["draft"]["execution_reason"]
    assert trace["candidate"]["nuclei_candidate"] is False
    assert trace["scheduled"]["nuclei_scheduled"] is False
    assert "no native admission" in trace["scheduled"]["reason"]
    assert report["contracts"]["draft_overlay"] is None

    # the planner was never offered the draft
    assert planner.candidate_lists, "the planner should have been asked at least once"
    offered = {check for candidates in planner.candidate_lists for check in candidates}
    assert DRAFT_CHECK not in offered
    assert not any(str(check).startswith("draft_") for check in offered)

    # no draft task ran, no binary was invoked, no draft request was sent
    executed = [step["check_id"] for step in report["steps"]]
    assert executed and not any(str(check).startswith("draft_") for check in executed)
    assert DRAFT_CHECK not in report["tool_sequence"]
    assert trace["planner_chose"]["chosen"] is False
    assert trace["binary_attempt"]["attempted"] is False
    assert trace["draft_http"]["ran"] is False
    assert trace["called"]["called"] is False
    assert runner.calls == []

    # one fake-transport request per executed task, in dispatch order: the draft
    # added no request at all, and the only GET / came from the recon probe
    assert len(transport.requests) == len(executed)
    owners = [(check, record) for check, record in zip(executed, transport.requests)]
    root_owners = [check for check, record in owners if _is_root_get(record)]
    assert root_owners == ["observe_wp_generator"]
    assert transport.request_count() >= 1

    # the version evidence comes from the existing recon probe, not from a draft
    version_checks = {item["check_id"] for item in report["version_claims"]}
    assert "observe_wp_generator" in version_checks
    assert DRAFT_CHECK not in version_checks
    assert report["B"] == "True"
    assert report["prediction"] == "Applicable"


def test_fixture_transport_still_runs_the_gate_passed_draft(tmp_path, services):
    """Control: the previous behaviour is unchanged on ``--transport fake``."""
    planner = _RecordingPlanner([DRAFT_CHECK, REST_CHECK])
    transport = FakeTransport(responses=_draft_responses())
    args = _args(tmp_path, transport="fake", case_id=f"{DRAFT_CVE}__vuln",
                 run_id="test-d075-fake-control")
    with contextlib.redirect_stdout(io.StringIO()):
        report = cli._run_assess(
            args,
            providers={
                "coordinator": planner,
                "verifier": MockProvider("verifier"),
                "recon": MockContractInterpreter("recon", cli._assess_contracts(services, True)),
                "nuclei": MockContractInterpreter("nuclei", cli._assess_contracts(services, True)),
                "specialist": MockContractInterpreter("specialist", cli._assess_contracts(services, True)),
            },
            transport=transport,
        )

    trace = report["nuclei_trace"]
    assert trace["transport"] == "fake"
    assert trace["candidate"]["nuclei_candidate"] is True
    assert trace["candidate"]["source"] == "draft-gate"
    assert trace["scheduled"]["nuclei_scheduled"] is True
    assert trace["scheduled"]["checks"] == [DRAFT_CHECK]
    assert trace["draft"]["execution_state"] == "scheduled"
    assert report["contracts"]["draft_overlay"]["checks"] == [DRAFT_CHECK]

    assert DRAFT_CHECK in report["tool_sequence"]
    # D-093 §A: the draft check is owned by the Nuclei branch; the planner is not
    # offered it and still runs the recon checks concurrently.
    assert not any(DRAFT_CHECK in candidates for candidates in planner.candidate_lists)
    assert trace["planner_chose"]["selected_by"] == "nuclei-branch"
    # the draft really ran — as an HTTP probe, not as a binary
    assert trace["planner_chose"]["chosen"] is True
    assert trace["draft_http"]["ran"] is True
    assert trace["draft_http"]["checks"] == [DRAFT_CHECK]
    assert trace["called"]["dispatched"] is True
    assert trace["called"]["called"] is False
    assert trace["binary_attempt"]["attempted"] is False
    assert trace["fixture_run"]["ran"] is False
    assert any(_is_root_get(record) for record in transport.requests)

    assert report["B"] == "True"
    assert report["prediction"] == "Applicable"


# --------------------------------------------------------------------------- #
# Task 2 — nuclei_called counts only the binary
# --------------------------------------------------------------------------- #
def test_runner_kind_classifies_the_three_execution_surfaces(services):
    fixture = FixtureNucleiRunner(services.bridge, manifest=RawManifest("test-runner-kind"))
    binary = SubprocessNucleiRunner(
        bridge=services.bridge, manifest=RawManifest("test-runner-kind"), verify_binary=False,
    )

    def view(runner):
        return types.SimpleNamespace(replay=types.SimpleNamespace(runner=runner))

    assert Coordinator._nuclei_runner_kind(view(fixture), NUCLEI_CHECK) == RUNNER_FIXTURE
    assert Coordinator._nuclei_runner_kind(view(binary), NUCLEI_CHECK) == RUNNER_SUBPROCESS
    # a draft is routed as a read-only recon probe even when a binary runner exists
    assert Coordinator._nuclei_runner_kind(view(binary), DRAFT_CHECK) == RUNNER_HTTP_ADAPTER
    # non-template checks and a missing runner are not template executions
    assert Coordinator._nuclei_runner_kind(view(binary), REST_CHECK) is None
    assert Coordinator._nuclei_runner_kind(
        types.SimpleNamespace(replay=types.SimpleNamespace()), NUCLEI_CHECK
    ) is None


def test_fixture_replay_does_not_count_as_a_nuclei_call(tmp_path, services):
    args = _args(tmp_path, cve=APPROVED_CVE, case_id=f"{APPROVED_CVE}__vuln",
                 run_id="test-d075-fixture-not-binary")
    report = _run(services, args, [NUCLEI_CHECK])

    trace = report["nuclei_trace"]
    assert trace["fixture_run"]["ran"] is True
    assert trace["binary_attempt"]["attempted"] is False
    assert trace["binary_result"]["n"] == 0
    assert trace["called"]["called"] is False
    assert trace["called"]["dispatched"] is True
    assert report["prediction"] == "Applicable"


def test_binary_classification_is_the_only_thing_that_sets_nuclei_called(tmp_path, services):
    """Accounting only: the saved fixture finding is relabelled as a binary run."""
    runner = _BinaryStandIn(services.bridge, manifest=RawManifest("test-d075-binary-standin"))
    args = _args(tmp_path, cve=APPROVED_CVE, case_id=f"{APPROVED_CVE}__vuln",
                 run_id="test-d075-binary-count")
    report = _run(services, args, [NUCLEI_CHECK], nuclei_runner=runner)

    trace = report["nuclei_trace"]
    assert trace["planner_chose"]["chosen"] is True
    assert trace["binary_attempt"]["attempted"] is True
    assert trace["binary_attempt"]["checks"] == [NUCLEI_CHECK]
    assert trace["binary_result"]["n"] == 1
    assert trace["binary_result"]["results"] == ["match"]
    assert trace["fixture_run"]["ran"] is False
    assert trace["called"]["called"] is True
    assert trace["called"]["checks"] == [NUCLEI_CHECK]
    # the evidence itself is still the saved fixture — only the runner label differs
    assert trace["called"]["records"][0]["source"] == "nuclei-fixture"
    assert trace["called"]["records"][0]["runner"] == RUNNER_SUBPROCESS
    assert report["prediction"] == "Applicable"


def test_nuclei_trace_separates_every_dispatch_state():
    """The view keeps the six states apart on synthetic records (no run needed)."""
    assessment = "asm-test"

    def record(kind, seq, **payload):
        return {"kind": kind, "seq": seq, "assessment_id": assessment, "payload": payload}

    records = [
        record("catalog_lookup", 1, status="approved", transport="fake"),
        record("nuclei_candidate", 2, nuclei_candidate=True, check_id=NUCLEI_CHECK,
               source="approved-overlay"),
        record("nuclei_scheduled", 3, nuclei_scheduled=True, checks=[NUCLEI_CHECK]),
        record("nuclei_planner_chose", 4, nuclei_planner_chose=True, check_id=NUCLEI_CHECK),
        record("nuclei_binary_attempt", 5, nuclei_binary_attempt=True, check_id=NUCLEI_CHECK),
        record("nuclei_binary_result", 6, nuclei_binary_result=True, check_id=NUCLEI_CHECK,
               outcome="no_match", execution_status="ok", observed=False),
        record("nuclei_called", 7, nuclei_called=True, dispatched=True, check_id=NUCLEI_CHECK,
               execution_status="ok", runner=RUNNER_SUBPROCESS, source="nuclei-live"),
        record("nuclei_no_match", 8, nuclei_no_match=True, check_id=NUCLEI_CHECK, value="Unknown"),
    ]
    view = nuclei_trace(records, assessment)

    assert view["transport"] == "fake"
    assert view["candidate"]["nuclei_candidate"] is True
    assert view["planner_chose"]["chosen"] is True
    assert view["binary_attempt"]["attempted"] is True
    assert view["binary_result"]["results"] == ["no_match"]
    assert view["called"]["called"] is True
    assert view["fixture_run"]["ran"] is False
    assert view["draft_http"]["ran"] is False
    assert len(view["no_match"]) == 1
    kinds = [item["kind"] for item in view["sequence"]]
    assert kinds == [
        "catalog_lookup", "nuclei_candidate", "nuclei_scheduled", "nuclei_planner_chose",
        "nuclei_binary_attempt", "nuclei_binary_result", "nuclei_called", "nuclei_no_match",
    ]


def test_fixture_and_draft_http_states_never_set_the_binary_count():
    assessment = "asm-test-2"

    def record(kind, seq, **payload):
        return {"kind": kind, "seq": seq, "assessment_id": assessment, "payload": payload}

    records = [
        record("catalog_lookup", 1, status="missing", transport="fake"),
        record("nuclei_scheduled", 2, nuclei_scheduled=True, checks=[DRAFT_CHECK]),
        record("nuclei_fixture_run", 3, nuclei_fixture_run=True, check_id=NUCLEI_CHECK,
               outcome="match", execution_status="ok", observed=True),
        record("nuclei_draft_http", 4, nuclei_draft_http=True, check_id=DRAFT_CHECK,
               outcome="match", execution_status="ok", observed=True),
        record("nuclei_called", 5, nuclei_called=False, dispatched=True, check_id=DRAFT_CHECK,
               execution_status="ok", runner=RUNNER_HTTP_ADAPTER, source="live-http:200"),
    ]
    view = nuclei_trace(records, assessment)

    assert view["fixture_run"]["ran"] is True
    assert view["draft_http"]["ran"] is True
    assert view["binary_attempt"]["attempted"] is False
    assert view["called"]["called"] is False          # no binary call
    assert view["called"]["checks"] == []
    assert view["called"]["dispatched"] is True       # but the draft did run
    assert view["called"]["dispatched_checks"] == [DRAFT_CHECK]
