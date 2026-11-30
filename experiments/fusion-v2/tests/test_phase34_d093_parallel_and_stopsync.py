"""Phase 34 — D-093: true parallel initial branches, stop/impact sync, integration fixes.

Offline only: mock providers, ``FakeTransport``, a stub ``subprocess.run`` and
the saved V12 fixtures.  No socket, no nuclei/WPScan binary, no DeepSeek call.

Coverage (D-093 §5):
  1. the Recon and Nuclei branch runtimes actually overlap (barrier + timing);
  2. a slow branch does not block the other;
  3. out-of-order arrivals are verified and the run does not finalize before a
     running decisive task arrives;
  4. ``impact_confirmed`` is a decisive candidate (the planner cannot skip it);
  5. no-match / tool-error / rejected claim / contradiction are kept;
  6. the trace separates candidate -> scheduled -> process started -> process
     exited -> parsed -> claim accepted/rejected, and a binary that launched but
     failed to parse is still ``nuclei_called=true``.
Plus the verified D-093 §D fixes: 6553 multi-request raw binding and 28000
version branch -> B (not impact).  The D-093 default-OFF 25213 upload-success
profile is superseded by D-094: the tightened witness is the contract's own
``true_when`` and no runtime override exists.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import re
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import cli
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter
from adapters.nuclei import load_nuclei_contracts
from runtime import profiles
from runtime.coordinator import (
    Coordinator,
    SCHEDULER_PARALLEL,
    SCHEDULER_SEQUENTIAL,
)
from runtime.nuclei_runner import SubprocessNucleiRunner
from runtime.raw_manifest import RawManifest
from runtime.transport import FakeTransport
from rules.conclusion import IMPACT_CONFIRMED, apply_impact_confirmed
from rules.verifier import _impact_check_ids

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
TEMPLATES = REPO / "experiments" / "methods" / "nuclei" / "templates"

URL = "http://127.0.0.1:8830"

CASE_7600_VULN = "CVE-2018-7600__vuln"
CASE_24917_VULN = "CVE-2021-24917__vuln"
CASE_28000_VULN = "CVE-2024-28000__vuln"
CASE_6553_VULN = "CVE-2023-6553__1_3_7_active"

CHECK_7600 = "nuclei_2018_7600"
CHECK_24917 = "nuclei_24917"
CHECK_28000 = "nuclei_2024_28000"
CHECK_6553 = "nuclei_2023_6553"
README_CHECK = "observe_plugin_readme_version"

FAKE_RESPONSES = {
    f"GET {URL}/wp-content/plugins/wps-hide-login/readme.txt": {
        "status": 200, "headers": {"Content-Type": "text/plain"},
        "body": "=== WPS Hide Login ===\nStable tag: 1.9\n",
    },
}

_REAL_COORDINATOR = cli.Coordinator


# --------------------------------------------------------------------------- #
# fixtures: planners, transports, runners
# --------------------------------------------------------------------------- #
class _PreferredPlanner(MockProvider):
    """Deterministic planner: take the first preference that is a candidate."""

    role = "coordinator"

    def __init__(self, preference, *, on_plan=None):
        self.preference = list(preference)
        self.on_plan = on_plan
        self.candidate_lists = []

    def _coordinator(self, ctx: dict) -> dict:
        if self.on_plan is not None:
            self.on_plan(ctx)
        candidates = ctx.get("candidate_tasks") or []
        self.candidate_lists.append([item.get("check_id") for item in candidates])
        if not candidates:
            return {"kind": "plan", "stop": True, "stop_reason": "no-candidate-task"}
        chosen = None
        for check_id in self.preference:
            chosen = next((item for item in candidates if item.get("check_id") == check_id), None)
            if chosen:
                break
        chosen = chosen or candidates[0]
        return {
            "kind": "plan", "stop": False, "task_id": chosen.get("task_id"),
            "discriminating_question": chosen.get("discriminating_question"),
            "why_useful": chosen.get("why_useful"),
        }


class _StopPlanner(MockProvider):
    """A planner that insists on stopping (bounded feedback then planner-stop-error)."""

    role = "coordinator"

    def __init__(self, on_plan=None):
        self.on_plan = on_plan
        self.calls = 0

    def _coordinator(self, ctx: dict) -> dict:
        self.calls += 1
        if self.on_plan is not None:
            self.on_plan(ctx)
        return {"kind": "plan", "stop": True, "stop_reason": "synthetic-planner-stop"}


class _BarrierTransport(FakeTransport):
    """Triggers a shared barrier once when the Recon branch sends its first request."""

    def __init__(self, barrier, **kwargs):
        super().__init__(**kwargs)
        self.barrier = barrier
        self._waited = False
        self.on_request = self._arrive

    def _arrive(self, record):
        if self._waited:
            return
        self._waited = True
        self.barrier.wait(timeout=10)


class _WaitOnEventThenReplay:
    """Wrap a binary runner: wait for an event, then run the pinned path.

    ``is_live=True`` because the wrapped object is the real
    ``SubprocessNucleiRunner`` with a stub process: a launched process counts as a
    tool call (D-093 §D1).
    """

    is_live = True
    name = "nuclei-stub-subprocess-wait"
    version = "v3.11.1"

    def __init__(self, inner, event, *, delay=0.0):
        self.inner = inner
        self.event = event
        self.delay = delay
        self.started = threading.Event()
        self.finished = threading.Event()

    def run(self, **kwargs):
        self.started.set()
        self.event.wait(timeout=10)
        if self.delay:
            time.sleep(self.delay)
        try:
            return self.inner.run(**kwargs)
        finally:
            self.finished.set()

    def case_for(self, assessment_id):
        return self.inner.case_for(assessment_id)

    def has_case(self, assessment_id):
        return self.inner.has_case(assessment_id)


class _BarrierReplay:
    """Wrap a fixture runner and wait on the shared barrier before replaying."""

    is_live = False
    name = "nuclei-barrier-fixture"
    version = "v3.11.1"

    def __init__(self, inner, barrier):
        self.inner = inner
        self.barrier = barrier

    def run(self, **kwargs):
        self.barrier.wait(timeout=10)
        return self.inner.run(**kwargs)

    def case_for(self, assessment_id):
        return self.inner.case_for(assessment_id)

    def has_case(self, assessment_id):
        return self.inner.has_case(assessment_id)


class _SlowFixtureRunner:
    """Wrap a fixture runner with a small delay (proves the other branch proceeds)."""

    is_live = False
    name = "nuclei-slow-fixture"
    version = "v3.11.1"

    def __init__(self, inner, delay=0.4):
        self.inner = inner
        self.delay = delay

    def run(self, **kwargs):
        time.sleep(self.delay)
        return self.inner.run(**kwargs)

    def case_for(self, assessment_id):
        return self.inner.case_for(assessment_id)

    def has_case(self, assessment_id):
        return self.inner.has_case(assessment_id)


class _StubBinaryRunner(SubprocessNucleiRunner):
    """The real subprocess runner's gate/parse code with a stub binary process.

    ``is_live`` is True: a launched process counts as a tool call (``nuclei_called``),
    which is what D-093 §D1 requires even when a later parse fails.
    """

    is_live = True
    name = "nuclei-stub-subprocess"


def _dump(target_url: str, tag: str, request: str, status: str, headers, body: str,
          *, content_length=None) -> str:
    lines = [f"{name}: {value}" for name, value in headers]
    if content_length is not None:
        lines.append(f"Content-Length: {content_length}")
    return (
        f"[{tag}] Dumped HTTP request for {target_url}\n\n\n{request}\n\n\n"
        f"[{tag}] Dumped HTTP response {target_url}\n\n{status}\n"
        + "\n".join(lines)
        + "\n\n" + body + "\n"
    )


def _match_jsonl(cve_id: str, matched_at: str, target_url: str = URL) -> str:
    return json.dumps({
        "template-id": cve_id, "matcher-status": True,
        "matched-at": matched_at, "url": target_url,
        "response": "HTTP/1.1 200 OK\n",
    }) + "\n"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _binary_runner(tmp_path: Path, template_name: str, cve_id: str, *, run_id: str,
                   dumps=(), jsonl: str = "", returncode: int = 0,
                   wrapper=None) -> SubprocessNucleiRunner:
    template_path = TEMPLATES / template_name
    digest = _sha256_bytes(template_path.read_bytes())

    def fake_subprocess(argv, **kwargs):
        out = Path(argv[argv.index("-o") + 1])
        rr = Path(argv[argv.index("-srd") + 1]) / "http"
        rr.mkdir(parents=True, exist_ok=True)
        for index, text in enumerate(dumps):
            (rr / f"dump-{index:02d}.txt").write_text(text, encoding="utf-8")
        out.write_text(jsonl, encoding="utf-8")

        class _Result:
            pass

        result = _Result()
        result.returncode = returncode
        return result

    runner = _StubBinaryRunner(
        manifest=RawManifest(run_id, repo_root=REPO), template_path=template_path,
        template_sha256=digest, template_id=cve_id, subprocess_runner=fake_subprocess,
        workdir=tmp_path / "tools", verify_binary=False, run_id=run_id,
        pinned_stock=True,
    )
    if wrapper is not None:
        return wrapper(runner)
    return runner


def _args(tmp_path: Path, *, cve: str, case_id: str, run_id: str, tools="on") -> argparse.Namespace:
    return argparse.Namespace(
        url=URL, cve=cve, provider="mock", transport="fake", tools=tools,
        allow_native_tools=False, nuclei_binary=None, wpscan_binary=None,
        case_id=case_id, fake_responses=None, run_id=run_id,
        out=str(tmp_path / run_id), config=str(cli.DEFAULT_CONFIG), timeout=5.0,
        draft_fixture_dir=None, draft_sources_root=None,
    )


def _providers(services, contracts, planner):
    providers = {
        "coordinator": planner,
        "verifier": MockProvider("verifier"),
    }
    for role in ("recon", "nuclei", "specialist"):
        providers[role] = MockContractInterpreter(role, contracts)
    return providers


def _assess(services, tmp_path: Path, *, cve: str, case_id: str, run_id: str,
            planner, runner=None, transport=None, monkeypatch) -> tuple:
    contracts = cli._assess_contracts(services, True)
    captured: dict = {}

    class _CapturingCoordinator(_REAL_COORDINATOR):
        def run(self):
            out = super().run()
            captured["out"] = out
            return out

    monkeypatch.setattr(cli, "Coordinator", _CapturingCoordinator)
    args = _args(tmp_path, cve=cve, case_id=case_id, run_id=run_id)
    with contextlib.redirect_stdout(io.StringIO()):
        report = cli._run_assess(
            args, providers=_providers(services, contracts, planner),
            transport=transport or FakeTransport(responses={}),
            nuclei_runner=runner,
        )
    return report, captured.get("out")


def _ledger_records(out) -> list:
    return [record for record in out["ledger"].records
            if record.get("assessment_id") == out.decision.assessment_id]


def _record_seq(out, predicate) -> int:
    for record in _ledger_records(out):
        if predicate(record):
            return record["seq"]
    raise AssertionError("record not found")


def _step(report, check_id: str) -> dict:
    return next(step for step in report["steps"] if step["check_id"] == check_id)


# --------------------------------------------------------------------------- #
# 1 + 2. real overlap and a slow branch that does not block the other
# --------------------------------------------------------------------------- #
def test_recon_and_nuclei_runtimes_actually_overlap(tmp_path, services, monkeypatch):
    from runtime.nuclei_runner import FixtureNucleiRunner

    barrier = threading.Barrier(2, timeout=10)
    inner = FixtureNucleiRunner(services.bridge, manifest=RawManifest("p34-overlap"))
    runner = _BarrierReplay(inner, barrier)
    report, out = _assess(
        services, tmp_path, cve="CVE-2021-24917", case_id=CASE_24917_VULN,
        run_id="p34-overlap", planner=_PreferredPlanner([README_CHECK]),
        runner=runner,
        transport=_BarrierTransport(barrier, responses=FAKE_RESPONSES),
        monkeypatch=monkeypatch,
    )

    assert report["ok"] is True, report.get("reason")
    assert report["scheduler"]["mode"] == SCHEDULER_PARALLEL
    # neither branch waited for the other: both reached the barrier and finished
    assert barrier.broken is False
    assert report["scheduler"]["runtimes_overlap"] is True
    started = {item["branch"]: item.get("thread") for item in report["scheduler"]["records"]
               if item.get("kind") == "branch_started"}
    assert started.get("recon") != started.get("nuclei")
    assert report["nuclei_trace"]["branch"]["dispatch"] == SCHEDULER_PARALLEL
    assert report["scheduler"]["coordination"] == []      # read-only pair: no serialization


def test_slow_branch_does_not_block_the_fast_branch(tmp_path, services, monkeypatch):
    from runtime.nuclei_runner import FixtureNucleiRunner

    inner = FixtureNucleiRunner(services.bridge, manifest=RawManifest("p34-slow"))
    slow = _SlowFixtureRunner(inner, delay=0.6)
    report, out = _assess(
        services, tmp_path, cve="CVE-2021-24917", case_id=CASE_24917_VULN,
        run_id="p34-slow", planner=_PreferredPlanner([README_CHECK]),
        runner=slow, transport=FakeTransport(responses=FAKE_RESPONSES),
        monkeypatch=monkeypatch,
    )

    assert report["ok"] is True
    # a Recon observation was written while the Nuclei branch was still running
    nuclei_finished_seq = _record_seq(
        out, lambda record: record["kind"] == "branch_finished"
        and record["payload"].get("branch") == "nuclei",
    )
    recon_observations = [
        record for record in _ledger_records(out)
        if record["kind"] == "observation"
        and record["payload"].get("check_id") == README_CHECK
    ]
    assert recon_observations
    assert [r for r in recon_observations if r["seq"] < nuclei_finished_seq]
    assert recon_observations[-1]["seq"] < nuclei_finished_seq
    # and the nuclei result still arrived
    assert report["nuclei_trace"]["called"]["dispatched"] is True


# --------------------------------------------------------------------------- #
# 3. out-of-order arrival: a running decisive task is never dropped
# --------------------------------------------------------------------------- #
def test_running_decisive_task_is_not_dropped_when_recon_stops_first(
    tmp_path, services, monkeypatch
):
    recon_planned = threading.Event()
    body = ("<!DOCTYPE html>\n<p>uid=0(root) gid=0(root) groups=0(root)</p>\n"
            "<p>root:x:0:0:root:/root:/bin/bash</p>\n")
    dump = _dump(
        URL + "/user/register", "CVE-2018-7600",
        "POST /user/register?element_parents=account/mail/%23value&ajax_form=1"
        "&_wrapper_format=drupal_ajax HTTP/1.1\nHost: 127.0.0.1:8830",
        "HTTP/1.1 200 OK", [("Content-Type", "text/html")], body,
    )
    runner = _binary_runner(
        tmp_path, "CVE-2018-7600.yaml", "CVE-2018-7600", run_id="p34-ooo",
        dumps=[dump],
        jsonl=_match_jsonl("CVE-2018-7600", URL + "/user/register"),
        wrapper=lambda inner: _WaitOnEventThenReplay(inner, recon_planned),
    )
    planner = _StopPlanner(on_plan=lambda ctx: recon_planned.set())

    report, out = _assess(
        services, tmp_path, cve="CVE-2018-7600", case_id=CASE_7600_VULN,
        run_id="p34-ooo", planner=planner, runner=runner,
        monkeypatch=monkeypatch,
    )

    # Recon stopped before the Nuclei result arrived, yet the final verdict uses it.
    assert report["prediction"] == "Applicable"
    assert out["result"]["evidence"]["evidence_basis"] == "confirmed"
    nuclei_claim_seq = _record_seq(
        out, lambda record: record["kind"] == "claim"
        and record["payload"].get("assertion_id") == IMPACT_CONFIRMED
        and record["payload"].get("value") == "True",
    )
    decision_seq = _record_seq(out, lambda record: record["kind"] == "decision")
    assert nuclei_claim_seq < decision_seq          # the result arrived and was reconciled
    assert out["decision"].prediction == "Applicable"
    # the branch is in the trace even though the planner had already stopped
    assert report["nuclei_trace"]["called"]["called"] is True
    # the POST template is state-changing: the single operation is coordinated and
    # its dependency/reason recorded, without serializing the whole pair
    coordination = report["scheduler"]["coordination"]
    assert any(item.get("kind") == "state_change" and item.get("branch") == "nuclei"
               for item in coordination)
    assert any("single operation" in (item.get("reason") or "") for item in coordination)
    assert report["scheduler"]["runtimes_overlap"] is True


# --------------------------------------------------------------------------- #
# 4. impact_confirmed is decisive: the planner cannot stop past it
# --------------------------------------------------------------------------- #
def test_impact_confirmed_is_a_decisive_candidate():
    result = {
        "prediction": "Unknown",
        "evidence": {"B": None, "tier1_identity": {"identified": False},
                     "undecided_conditions": ["p_route"]},
    }
    impact_task = SimpleNamespace(task_id="t-impact", check_id="nuclei_x",
                                  assertions=[IMPACT_CONFIRMED])
    identity_task = SimpleNamespace(task_id="t-id", check_id="observe_version",
                                    assertions=["p_version_observed"])
    decisive = Coordinator._decisive_candidates([impact_task, identity_task], result)
    assert impact_task in decisive
    assert identity_task in decisive
    # the feedback names both paths and does not claim identity gates everything
    feedback = Coordinator._stop_feedback(decisive, result)
    assert any(item["assertions"] == [IMPACT_CONFIRMED]
               for item in feedback["decisive_untried_checks"])
    assert "confirmed impact" in feedback["note"]
    assert "identity" in feedback["note"]


def test_conclusion_state_reports_the_confirmed_impact_path():
    coordinator = object.__new__(Coordinator)
    coordinator.scheduler_mode = SCHEDULER_PARALLEL
    coordinator._assertion_state = lambda: {
        IMPACT_CONFIRMED: {"value": "Unknown", "acceptance": None},
    }
    view = coordinator._conclusion_view({
        "prediction": "Unknown",
        "evidence": {"B": None, "tier1_identity": {"identified": False}, "P_i": []},
    })
    assert view["impact_confirmed"]["assertion"] == IMPACT_CONFIRMED
    assert view["impact_confirmed"]["decisive_when_undecided"] is True
    assert any("confirmed impact" in path for path in view["conclusion_paths"])


# --------------------------------------------------------------------------- #
# 5. no-match / tool-error / rejected claim / contradiction are kept
# --------------------------------------------------------------------------- #
def test_no_match_and_tool_error_are_kept(tmp_path, services, monkeypatch):
    # (a) a scanned no-match is an accepted Unknown claim, never False
    non_match = _dump(
        URL + "/user/register", "CVE-2018-7600",
        "POST /user/register HTTP/1.1\nHost: 127.0.0.1:8830",
        "HTTP/1.1 200 OK", [("Content-Type", "text/html")],
        "<html><body>form validation failed</body></html>",
    )
    runner = _binary_runner(tmp_path, "CVE-2018-7600.yaml", "CVE-2018-7600",
                            run_id="p34-nomatch", dumps=[non_match], jsonl="")
    report, out = _assess(
        services, tmp_path, cve="CVE-2018-7600", case_id=CASE_7600_VULN,
        run_id="p34-nomatch", planner=_PreferredPlanner([CHECK_7600]),
        runner=runner, monkeypatch=monkeypatch,
    )
    step = _step(report, CHECK_7600)
    assert step["claims"][0]["value"] == "Unknown"
    assert step["claims"][0]["acceptance"] == "accepted"
    assert report["nuclei_trace"]["no_match"][0]["value"] == "Unknown"

    # (b) a tool error is its own state, and the failed attempt stays in the ledger
    class _FailingRunner:
        is_live = False
        name = "nuclei-failed"
        version = "v3.11.1"

        def run(self, **kwargs):
            from runtime.nuclei_runner import NucleiRunnerError
            raise NucleiRunnerError("pinned runner failed before a capture")

    report2, out2 = _assess(
        services, tmp_path / "err", cve="CVE-2018-7600", case_id=CASE_7600_VULN,
        run_id="p34-toolerr", planner=_PreferredPlanner([CHECK_7600]),
        runner=_FailingRunner(), monkeypatch=monkeypatch,
    )
    step = _step(report2, CHECK_7600)
    assert step["observations"][0]["execution_status"] == "tool_error"
    assert report2["nuclei_trace"]["runner_error"]["n"] == 1
    assert any(record["kind"] == "observation" for record in _ledger_records(out2))


def test_rejected_claim_is_kept(tmp_path, services, monkeypatch):
    class _BadNucleiWorker(MockProvider):
        role = "nuclei"

        def _nuclei(self, ctx):
            return {"kind": "not-a-claim"}

        def complete(self, messages, tools=None, json_mode=False):
            return json.dumps({"kind": "not-a-claim"})

    runner = _binary_runner(tmp_path, "CVE-2018-7600.yaml", "CVE-2018-7600",
                            run_id="p34-reject", dumps=[], jsonl="")
    contracts = cli._assess_contracts(services, True)
    providers = _providers(services, contracts, _PreferredPlanner([CHECK_7600]))
    providers["nuclei"] = _BadNucleiWorker("nuclei")

    captured: dict = {}

    class _CapturingCoordinator(_REAL_COORDINATOR):
        def run(self):
            out = super().run()
            captured["out"] = out
            return out

    monkeypatch.setattr(cli, "Coordinator", _CapturingCoordinator)
    with contextlib.redirect_stdout(io.StringIO()):
        report = cli._run_assess(
            _args(tmp_path, cve="CVE-2018-7600", case_id=CASE_7600_VULN,
                  run_id="p34-reject"),
            providers=providers, transport=FakeTransport(responses={}),
            nuclei_runner=runner,
        )
    claims = [record["payload"] for record in _ledger_records(captured["out"])
              if record["kind"] == "claim"
              and record["payload"].get("assertion_id") == IMPACT_CONFIRMED]
    assert claims and claims[0]["acceptance"] == "rejected"
    assert "invalid-worker-output" in claims[0]["reason"]
    assert claims[0]["value"] == "Unknown"


def test_contradiction_is_recorded_not_dropped():
    inferred = {
        "prediction": "Not Applicable",
        "reasons": ["inferred: version outside the affected range"],
        "evidence": {"B": False, "b_reasons": ["version 9.9.9 is outside"]},
    }
    impact = {"confirmed": True, "claims": ["c1"], "observations": ["o1"],
              "reason": "synthetic accepted effect"}
    result = apply_impact_confirmed(inferred, impact)
    assert result["prediction"] == "Unknown"
    contradiction = result["evidence_contradiction"]
    assert contradiction["kind"] == "version_vs_impact"
    assert contradiction["version"]["B"] is False
    assert contradiction["impact_confirmed"]["claims"] == ["c1"]
    # both sides are kept in the reasons, not silently resolved
    assert any("evidence contradiction" in reason for reason in result["reasons"])
    assert any("inferred path (kept" in reason for reason in result["reasons"])


# --------------------------------------------------------------------------- #
# 6. trace stages + launched-but-parse-failed is still a tool call
# --------------------------------------------------------------------------- #
def test_trace_separates_stages_and_counts_a_launched_parse_failure(
    tmp_path, services, monkeypatch
):
    runner = _binary_runner(tmp_path, "CVE-2018-7600.yaml", "CVE-2018-7600",
                            run_id="p34-parse", dumps=["this is not an nuclei rr dump\n"],
                            jsonl="")
    report, out = _assess(
        services, tmp_path, cve="CVE-2018-7600", case_id=CASE_7600_VULN,
        run_id="p34-parse", planner=_PreferredPlanner([CHECK_7600]),
        runner=runner, monkeypatch=monkeypatch,
    )

    trace = report["nuclei_trace"]
    kinds = [item["kind"] for item in trace["sequence"]]
    ordered = ["nuclei_candidate", "nuclei_scheduled", "nuclei_process_started",
               "nuclei_process_exited", "nuclei_parsed", "nuclei_claim"]
    positions = [kinds.index(kind) for kind in ordered]
    assert positions == sorted(positions)
    assert trace["process_started"]["started"] is True
    assert trace["parsed"]["n"] == 1 and trace["parsed"]["records"][0]["parse_ok"] is False
    assert trace["claims"]["n"] == 1
    record = trace["called"]["records"][0]
    assert record["launched"] is True
    assert record["nuclei_called"] is True      # launched is the tool call (D-093 §D1)
    assert record["dispatched"] is False        # no observation was produced
    assert record["stage"] == "parse"
    assert record["exit_code"] == 0
    # the failure stays a claim/observation, never a no-match
    assert trace["no_match"] == []


# --------------------------------------------------------------------------- #
# D-093 §D1 — 6553 stock multi-request raw binding (runner-level control;
# D-103: the catalog now schedules the DERIVED single-request impact artifact,
# so this test pins the stock artifact directly to keep the §D1 binding code
# covered, and the contract-level result is asserted accordingly)
# --------------------------------------------------------------------------- #
def test_6553_binds_the_match_to_its_own_exchange(tmp_path, services, monkeypatch):
    cve = "CVE-2023-6553"
    readme = _dump(
        URL + "/wp-content/plugins/backup-backup/readme.txt", cve,
        "GET /wp-content/plugins/backup-backup/readme.txt HTTP/1.1\nHost: 127.0.0.1:8830",
        "HTTP/1.1 200 OK", [("Content-Type", "text/plain")],
        "=== Backup Migration ===\nStable tag: 1.3.7\n",
    )
    sink = _dump(
        URL + "/wp-content/plugins/backup-backup/includes/backup-heart.php", cve,
        "POST /wp-content/plugins/backup-backup/includes/backup-heart.php HTTP/1.1\n"
        "Host: 127.0.0.1:8830\nContent-Dir: abc",
        "HTTP/1.1 200 OK", [("Content-Type", "text/html")], "", content_length=0,
    )
    # nuclei writes both exchanges into ONE dump file (the real failure shape)
    runner = _binary_runner(
        tmp_path, "CVE-2023-6553.yaml", cve, run_id="p34-6553",
        dumps=[readme + "\n" + sink],
        jsonl=_match_jsonl(
            cve, URL + "/wp-content/plugins/backup-backup/includes/backup-heart.php"),
    )
    finding = runner.run(target_url=URL, template_id=cve, assessment_id="asm-6553")
    multi = finding["multi_response"]
    assert multi["matched"]["exchange"] == 2
    assert multi["matched"]["method"] == "POST"
    assert multi["matched"]["path"].endswith("/includes/backup-heart.php")
    assert [item["exchange"] for item in multi["binding"]] == [1, 2]
    assert multi["binding"][0]["raw_sha256"] != multi["binding"][1]["raw_sha256"]
    assert multi["matched"]["raw_sha256"] == multi["binding"][1]["raw_sha256"]
    assert multi["deciding_exchange"] == 2
    assert multi["dump_errors"] == []

    report, out = _assess(
        services, tmp_path, cve=cve, case_id=CASE_6553_VULN,
        run_id="p34-6553", planner=_PreferredPlanner([CHECK_6553]),
        runner=runner, monkeypatch=monkeypatch,
    )
    step = _step(report, CHECK_6553)
    assert step["observations"][0]["execution_status"] != "tool_error"
    assert report["nuclei_trace"]["runner_error"]["n"] == 0


# --------------------------------------------------------------------------- #
# D-093 §D2 — 28000 version branch is a version/B channel, never impact
# --------------------------------------------------------------------------- #
def test_28000_version_branch_is_routed_to_B(tmp_path, services, monkeypatch):
    cve = "CVE-2024-28000"
    readme = "=== LiteSpeed Cache ===\nStable tag: 6.3.0.1\nRequires at least: 5.3\n"
    dump = _dump(
        URL + "/wp-content/plugins/litespeed-cache/readme.txt", cve,
        "GET /wp-content/plugins/litespeed-cache/readme.txt HTTP/1.1\n"
        "Host: 127.0.0.1:8830", "HTTP/1.1 200 OK",
        [("Content-Type", "text/plain")], readme,
    )
    runner = _binary_runner(
        tmp_path, "CVE-2024-28000.yaml", cve, run_id="p34-28000", dumps=[dump],
        jsonl=_match_jsonl(cve, URL + "/wp-content/plugins/litespeed-cache/readme.txt"),
    )
    report, out = _assess(
        services, tmp_path, cve=cve, case_id=CASE_28000_VULN,
        run_id="p34-28000", planner=_PreferredPlanner([CHECK_28000]),
        runner=runner, monkeypatch=monkeypatch,
    )
    version = next(item for item in report["version_claims"]
                   if item["check_id"] == CHECK_28000)
    assert version["value"] == "True" and version["version"] == "6.3.0.1"
    assert version["raw_refs"] and version["raw_hashes"]
    assert report["B"] == "True"                      # version -> B
    assert IMPACT_CONFIRMED not in out["result"]["evidence"]   # never impact
    assert _impact_check_ids(load_nuclei_contracts(), cve_id=cve) == {CHECK_28000}
    # the impact claim stays Unknown (the privesc branch did not run)
    impact_claims = [record["payload"] for record in _ledger_records(out)
                     if record["kind"] == "claim"
                     and record["payload"].get("assertion_id") == IMPACT_CONFIRMED]
    assert all(claim["value"] == "Unknown" for claim in impact_claims)


# --------------------------------------------------------------------------- #
# D-094 — the 25213 upload-success witness lives in the contract (no profile)
# --------------------------------------------------------------------------- #
def test_25213_upload_success_witness_is_the_contract_pattern():
    """D-094: the tightened witness is the contract's own ``true_when``.

    The D-093 env-gated ``FUSION_V2_UPLOAD_SUCCESS_PROFILE`` override is gone:
    there is no second pattern the runtime could apply, so the contract JSON is
    the single source of truth.
    """
    import re

    pattern = load_nuclei_contracts()["nuclei_2020_25213"]["true_when"]["pattern"]
    # it requires a non-empty `added` array ...
    assert '"added"' in pattern and r"\[\s*\{" in pattern
    # ... and rejects the failed-upload error tokens
    assert "errUploadFile" in pattern and "errPerm" in pattern
    assert "(?!" in pattern

    failed = (
        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n\r\n"
        '{"added":[],"warning":["errUploadFile","poc.txt","errPerm"],"removed":[]}'
    )
    genuine = (
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
        '{"added":[{"name":"poc.txt","hash":"l1_cG9jLnR4dA","size":8}],'
        '"warning":[],"removed":[]}'
    )
    assert re.search(pattern, failed, re.MULTILINE) is None
    assert re.search(pattern, genuine, re.MULTILINE) is not None
    # the loose witness the old matcher used can no longer decide the check
    assert "poc\\.txt" not in pattern

    # no env-gated override module API survives; cli only reports provenance
    assert not hasattr(profiles, "upload_success_contract")
    assert not hasattr(profiles, "UPLOAD_SUCCESS_PROFILE_ENV")
    notes = profiles.profile_notes()
    assert notes[0]["runtime_override"] is False
    assert notes[0]["applied_by"] == "config/evidence-contracts-nuclei.json"


# --------------------------------------------------------------------------- #
# mode availability: sequential is the default and clearly labelled
# --------------------------------------------------------------------------- #
def test_sequential_mode_is_available_and_labelled():
    import inspect

    signature = inspect.signature(Coordinator.__init__)
    assert signature.parameters["scheduler_mode"].default == SCHEDULER_SEQUENTIAL
    assert SCHEDULER_SEQUENTIAL == "sequential" and SCHEDULER_PARALLEL == "parallel"
    coordinator = object.__new__(Coordinator)
    coordinator._branch_records = []
    coordinator._branch_started = {}
    coordinator._branch_finished = {}
    coordinator._coordination_records = []
    coordinator._request_dedupe_records = []
    coordinator.scheduler_mode = SCHEDULER_SEQUENTIAL
    report = coordinator._scheduler_report()
    assert report["mode"] == SCHEDULER_SEQUENTIAL
    assert report["runtimes_overlap"] is False
    assert "no branch runs concurrently" in report["note"]
