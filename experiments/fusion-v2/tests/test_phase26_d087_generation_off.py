"""Phase 26 — D-087 §2/§4 offline regressions: real ``--generation off`` + funnel.

Everything here is **offline**: mock providers, a fake transport replaying stored
captures, the mock drafter (and a tripwire drafter that must never be called).
No model call, no nuclei binary, no socket, no lab.

Coverage:

1. **generation off is a real branch.**  With the drafter key/model env vars
   PRESENT (and a drafter provider injected), ``--generation off`` on a
   ``missing`` catalog CVE (CVE-2017-1001000) never calls the drafter: the
   drafter-provider factory and ``draft_template`` are tripwired, the branch is
   recorded ``skipped`` / ``not-scheduled`` and ``nuclei_called`` stays false.
2. **the drafter is not even constructed** when generation is off (D-087 §2
   wording "before the drafter is ever built/consulted").
3. **control:** generation on still takes the draft path (drafted -> gate passed
   -> scheduled), so the off branch is not a behaviour change by default.
4. **funnel reporting (D-087 §4):** the per-assessment ``generation_funnel``
   block has the stable stage/terminal names, distinguishes
   ``generation_disabled`` from ``provider_error``/``grammar_error``/
   ``insufficient_sources``, and the deterministic aggregator counts terminals
   per CVE and for the cohort.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import shutil
from pathlib import Path

import cli
import d097_support
import runtime.coordinator as coordinator_module
import runtime.template_research as template_research
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter
from runtime.generation_funnel import (
    GENERATION_FUNNEL_SCHEMA,
    TERMINALS,
    aggregate_funnels,
    build_generation_funnel,
)
from runtime.template_research import (
    DRAFTER_KEY_ENV,
    DRAFTER_MODEL_ENV,
    DRAFTER_ROLE,
    MockTemplateDrafter,
)
from runtime.transport import FakeTransport

FUSION_ROOT = Path(__file__).resolve().parents[1]
URL = "http://127.0.0.1:8830"
DRAFT_CVE = "CVE-2017-1001000"           # catalog status: missing
DRAFT_CHECK = "draft_2017_1001000_version"
DRAFTS_DIR = FUSION_ROOT / "config" / "template-drafts"
FIXTURES = DRAFTS_DIR / "fixtures"
VULN_CAPTURE = FIXTURES / "CVE-2017-1001000__vuln__observe_wp_generator-0.txt"


# --------------------------------------------------------------------------- #
# offline helpers (same seam the D-082/D-085/D-086 tests use)
# --------------------------------------------------------------------------- #
class _Planner(MockProvider):
    """Deterministic planner: take the first preferred candidate it was offered."""

    role = "coordinator"

    def __init__(self, preference):
        self.preference = list(preference)
        self.candidate_lists = []

    def _coordinator(self, ctx: dict) -> dict:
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


class _TripwireDrafter:
    """A drafter that fails the test if it is ever consulted."""

    role = DRAFTER_ROLE
    name = "tripwire-drafter"
    model = "tripwire-drafter-v1"

    def __init__(self):
        self.calls = 0

    def complete(self, messages, tools=None, json_mode=False) -> str:
        self.calls += 1
        raise AssertionError("the drafter must not be called when generation is off")


def _args(tmp_path, **overrides) -> argparse.Namespace:
    values = dict(
        url=URL, cve=DRAFT_CVE, provider="mock", transport="fake",
        tools="on", allow_native_tools=False, nuclei_binary=None, wpscan_binary=None,
        case_id=None, fake_responses=None, run_id="test-phase26",
        out=str(tmp_path / "run"), config=str(cli.DEFAULT_CONFIG), timeout=5.0,
        draft_fixture_dir=None, draft_sources_root=None, generation="on",
        validation_controls_dir=None, draft_surfaces_root=None,
    )
    values.update(overrides)
    return argparse.Namespace(**values)


def _capture_response(path: Path) -> dict:
    from runtime.template_draft import parse_capture

    parsed = parse_capture(Path(path).read_text(encoding="utf-8"))
    return {"status": parsed["status"], "headers": parsed["headers"], "body": parsed["body"]}


def _draft_fixture_dir(tmp_path: Path) -> Path:
    """Only the evaluator fixture registry — never a hand-written draft YAML."""
    directory = tmp_path / "draft-fixtures"
    directory.mkdir(parents=True, exist_ok=True)
    shutil.copy(DRAFTS_DIR / "fixture-registry.json", directory / "fixture-registry.json")
    return directory


def _d097_material(tmp_path: Path, *, kind: str = "capture") -> dict:
    """Synthetic observation packet + typed control registry (D-097 test double)."""
    packet = d097_support.write_packet(tmp_path / "d097-packet", cve_id=DRAFT_CVE)
    controls = d097_support.write_controls(tmp_path / "d097-controls", cve_id=DRAFT_CVE,
                                           kind=kind)
    registry = d097_support.write_control_registry(tmp_path / "validation-controls", controls)
    return {"packet": packet, "controls": controls, "registry": registry,
            "sources_root": str(packet["root"]), "controls_dir": str(registry.parent)}


def _run_assess(services, args, preference, *, responses=None, drafter=None):
    contracts = cli._assess_contracts(services, bool(str(args.tools) != "off"))
    providers = {
        "coordinator": _Planner(preference),
        "verifier": MockProvider("verifier"),
    }
    for role in ("recon", "nuclei", "specialist"):
        providers[role] = MockContractInterpreter(role, contracts)
    if drafter is not None:
        providers[DRAFTER_ROLE] = drafter
    with contextlib.redirect_stdout(io.StringIO()):
        return cli._run_assess(
            args, providers=providers, transport=FakeTransport(responses=responses or {}),
        )


def _boom(*args, **kwargs):
    raise AssertionError("the model-generation branch must not be reached when generation is off")


# --------------------------------------------------------------------------- #
# 1. generation off: the drafter is never called (with key/model present)
# --------------------------------------------------------------------------- #
def test_generation_off_never_calls_the_drafter(monkeypatch, tmp_path, services):
    """D-087 §2: off is a real branch, not a missing-key simulation."""
    monkeypatch.setenv(DRAFTER_KEY_ENV, "key-present-in-env")
    monkeypatch.setenv(DRAFTER_MODEL_ENV, "model-present-in-env")
    monkeypatch.setattr(template_research, "drafter_provider", _boom)
    monkeypatch.setattr(template_research, "draft_template", _boom)
    monkeypatch.setattr(coordinator_module, "draft_template", _boom)

    tripwire = _TripwireDrafter()
    args = _args(tmp_path, tools="on", generation="off",
                 draft_fixture_dir=str(_draft_fixture_dir(tmp_path)),
                 run_id="test-phase26-off")
    responses = {f"GET {URL}/": _capture_response(VULN_CAPTURE)}
    report = _run_assess(services, args, ["observe_wp_generator"],
                         responses=responses, drafter=tripwire)

    # the tripwire was not consulted at all, and the run still completed
    assert tripwire.calls == 0
    assert report["ok"] is True

    # the branch is recorded as an explicit, planned skip — never as pending-on-key
    research = report["draft_research"]
    assert research["state"] == "skipped"
    assert research["generation_disabled"] is True
    assert research["model_called"] is False
    assert research["provider_available"] is True       # a provider existed and was not used
    assert any("generation disabled" in reason for reason in research["reasons"])
    assert not any("DRAFTER_API_KEY" in reason or "DRAFTER_MODEL" in reason
                   for reason in research["reasons"])

    trace = report["nuclei_trace"]
    assert trace["missing"]["nuclei_missing"] is True
    assert trace["missing"]["draft_found"] is False
    assert trace["scheduled"]["nuclei_scheduled"] is False
    assert trace["scheduled"]["draft_execution"]["state"] == "not-scheduled"
    assert trace["called"]["called"] is False
    assert trace["draft"]["gate"]["verdict"] == "not-scheduled"

    # the report says which switch decided the branch
    assert report["generation"]["enabled"] is False
    assert report["generation"]["flag"] == "--generation off"


def test_the_plan_does_not_require_generation_when_the_flag_is_off(services):
    """The planner branch itself (not the coordinator) drops ``draft_research.required``."""
    from runtime.nuclei_catalog import build_nuclei_plan

    knowledge = services.knowledge.get(DRAFT_CVE)
    case_view = services.bridge.case_view(services.bridge.assessment_id(f"{DRAFT_CVE}__vuln"))
    plan = build_nuclei_plan(
        cve_id=DRAFT_CVE, knowledge=knowledge, case_view=case_view,
        evidence_contracts=cli._assess_contracts(services, True), enabled=True,
        transport="fake", generation_enabled=False,
    )
    assert plan["status"] == "missing"
    assert plan["draft_research"]["required"] is False
    assert plan["draft_research"]["state"] == "skipped"
    assert plan["draft"]["found"] is False and plan["draft"]["required"] is False
    assert plan["draft"]["gate"]["verdict"] == "not-scheduled"
    assert plan["draft_execution"]["state"] == "not-scheduled"
    assert plan["scheduled"] is False
    assert plan["generation"]["enabled"] is False

    # default (on) keeps the D-082 §2 contract byte-for-byte
    default = build_nuclei_plan(
        cve_id=DRAFT_CVE, knowledge=knowledge, case_view=case_view,
        evidence_contracts=cli._assess_contracts(services, True), enabled=True,
        transport="fake",
    )
    assert default["draft_research"]["required"] is True
    assert default["draft_research"]["role"] == DRAFTER_ROLE
    assert "generation" not in default


# --------------------------------------------------------------------------- #
# 2. generation off: the drafter provider is not constructed
# --------------------------------------------------------------------------- #
def test_generation_off_does_not_build_the_drafter_provider(monkeypatch, services):
    calls = []

    def spy(**kwargs):
        calls.append(kwargs)
        return object(), None

    monkeypatch.setattr(template_research, "drafter_provider", spy)
    monkeypatch.setattr(
        cli, "resolve_role_providers",
        lambda **kwargs: {role: MockProvider(role) for role in
                          ("coordinator", "recon", "nuclei", "specialist", "verifier")},
    )
    contracts = cli._assess_contracts(services, False)
    config = Path(cli.DEFAULT_CONFIG)

    providers, reason = cli._assess_providers(
        "deepseek", services, contracts, config, generation_enabled=False,
    )
    assert calls == []
    assert DRAFTER_ROLE not in providers
    assert "generation disabled" in reason

    providers, reason = cli._assess_providers(
        "deepseek", services, contracts, config, generation_enabled=True,
    )
    assert len(calls) == 1
    assert DRAFTER_ROLE in providers and reason is None

    mock_providers, mock_reason = cli._assess_providers(
        "mock", services, contracts, config, generation_enabled=False,
    )
    assert DRAFTER_ROLE not in mock_providers
    assert "generation disabled" in mock_reason


# --------------------------------------------------------------------------- #
# 3. control: generation on still takes the draft path
# --------------------------------------------------------------------------- #
def test_generation_on_still_drafts_gates_and_schedules(tmp_path, services):
    drafter = MockTemplateDrafter()
    material = _d097_material(tmp_path)
    args = _args(tmp_path, tools="on", generation="on",
                 draft_fixture_dir=str(_draft_fixture_dir(tmp_path)),
                 draft_sources_root=material["sources_root"],
                 validation_controls_dir=material["controls_dir"],
                 run_id="test-phase26-on")
    responses = {f"GET {URL}/": _capture_response(VULN_CAPTURE)}
    report = _run_assess(services, args, [DRAFT_CHECK, "observe_wp_generator"],
                         responses=responses, drafter=drafter)

    assert drafter.calls, "generation on must consult the (mock) drafter"
    research = report["draft_research"]
    assert research["state"] == "drafted", research.get("reasons")
    trace = report["nuclei_trace"]
    assert trace["draft"]["gate"]["verdict"] == "passed"
    assert trace["scheduled"]["nuclei_scheduled"] is True
    assert trace["candidate"]["source"] == "draft-gate"
    assert report["generation"]["enabled"] is True

    funnel = report["generation_funnel"]
    assert funnel["generation_enabled"] is True
    assert funnel["stages"]["generation_disabled"] is False
    assert funnel["stages"]["model_called"] is True
    assert funnel["stages"]["draft_emitted"] is True
    assert funnel["stages"]["model_declined"] is False
    assert funnel["stages"]["schema_valid"] is True
    assert funnel["stages"]["validation_passed"] is True
    assert funnel["terminal_state"] in ("not_dispatched", "claim_accepted",
                                        "claim_unknown", "executed"), funnel


# --------------------------------------------------------------------------- #
# 4. funnel reporting (D-087 §4)
# --------------------------------------------------------------------------- #
def test_the_funnel_distinguishes_generation_disabled_from_provider_error():
    base = dict(cve_id=DRAFT_CVE, catalog_status="missing", generation_enabled=False,
                plan={}, nuclei_trace={}, steps=[])
    disabled = build_generation_funnel(
        **base,
        draft_research={"state": "skipped", "generation_disabled": True,
                        "model_called": False, "source_sufficient": True,
                        "reasons": ["generation disabled (--generation off)"]},
    )
    assert disabled["schema"] == GENERATION_FUNNEL_SCHEMA
    assert set(disabled["stages"]) == set(TERMINALS)
    assert disabled["stages"]["missing"] is True
    assert disabled["stages"]["sufficient_sources"] is True
    assert disabled["stages"]["generation_disabled"] is True
    assert disabled["stages"]["model_called"] is False
    assert disabled["stages"]["provider_error"] is False
    assert disabled["stages"]["grammar_error"] is False
    assert disabled["stages"]["insufficient_sources"] is False
    assert disabled["terminal_state"] == "generation_disabled"
    assert disabled["reason_tag"] is None
    assert "generation disabled" in disabled["reason"]

    not_configured = build_generation_funnel(
        **{**base, "generation_enabled": True},
        draft_research={"state": "pending", "reasons": [
            "FUSION_V2_DRAFTER_MODEL is not set (no hidden default model)"]},
    )
    assert not_configured["stages"]["generation_disabled"] is False
    assert not_configured["stages"]["provider_error"] is True
    assert not_configured["terminal_state"] == "provider_error"
    assert not_configured["detail"]["provider_error_kind"] == "not_configured"

    insufficient = build_generation_funnel(
        **{**base, "generation_enabled": True},
        draft_research={"state": "pending", "source_sufficient": False,
                        "reasons": ["no real advisory page is stored"]},
    )
    assert insufficient["stages"]["insufficient_sources"] is True
    assert insufficient["stages"]["model_called"] is False
    assert insufficient["stages"]["provider_error"] is False
    assert insufficient["terminal_state"] == "insufficient_sources"

    grammar = build_generation_funnel(
        **{**base, "generation_enabled": True},
        draft_research={
            "state": "pending",
            "provenance": {"source_sufficient": True, "schema_errors": ["rq_c1.match is required"]},
            "draft_attempts": [{"kind": "initial", "state": "schema_error_exhausted",
                                "parse_state": "unparsable"}],
            "reasons": ["draft_schema: still invalid after 1 schema repair pass(es)"],
        },
    )
    assert grammar["stages"]["model_called"] is True
    assert grammar["stages"]["grammar_error"] is True
    assert grammar["stages"]["schema_valid"] is False
    assert grammar["stages"]["schema_invalid"] is False  # nothing to validate
    assert grammar["stages"]["draft_emitted"] is False
    assert grammar["terminal_state"] == "grammar_error"


def test_reason_tags_name_the_blocking_cause():
    """``missing_fixture`` / ``scope_block`` / ``planner_skip`` are causes, not stages."""
    drafted = {
        "state": "drafted",
        "provenance": {"source_sufficient": True},
        "draft_attempts": [{"kind": "initial", "state": "drafted", "parse_state": "drafted"}],
    }
    gate_rejected = build_generation_funnel(
        cve_id=DRAFT_CVE, catalog_status="missing", generation_enabled=True,
        draft_research=drafted,
        nuclei_trace={"draft": {"sha256": "a" * 64, "gate": {
            "verdict": "pending", "checks": [{"name": "fixture_positive", "ok": False}],
            "reasons": ["fixture_positive: no match fixture declared (offline gate needs one)"],
        }}},
    )
    assert gate_rejected["stages"]["validation_rejected"] is True
    assert gate_rejected["terminal_state"] == "validation_rejected"
    assert gate_rejected["reason_tag"] == "missing_fixture"
    assert "missing_fixture" in gate_rejected["reason_tags"]

    scope_blocked = build_generation_funnel(
        cve_id=DRAFT_CVE, catalog_status="missing", generation_enabled=True,
        draft_research=drafted,
        nuclei_trace={
            "draft": {"sha256": "a" * 64, "gate": {"verdict": "passed",
                                                   "checks": [{"name": "x", "ok": True}]}},
            "admission": {"state": "refused", "blockers": [
                "request_allowlist: candidate path '/x' is not in the run's request allowlist"]},
            "scheduled": {"nuclei_scheduled": False},
        },
    )
    assert scope_blocked["stages"]["admission_rejected"] is True
    assert scope_blocked["stages"]["not_dispatched"] is True
    assert scope_blocked["terminal_state"] == "not_dispatched"
    assert scope_blocked["reason_tag"] == "scope_block"

    planner_skipped = build_generation_funnel(
        cve_id=DRAFT_CVE, catalog_status="missing", generation_enabled=True,
        draft_research=drafted,
        nuclei_trace={
            "draft": {"sha256": "a" * 64, "gate": {"verdict": "passed",
                                                   "checks": [{"name": "x", "ok": True}]}},
            "admission": {"state": "admitted"},
            "scheduled": {"nuclei_scheduled": True, "check_id": DRAFT_CHECK},
            "candidate": {"nuclei_candidate": True, "check_id": DRAFT_CHECK},
            "planner_chose": {"chosen": False},
            "called": {"called": False, "dispatched": False, "records": []},
        },
    )
    assert planner_skipped["stages"]["validation_passed"] is True
    assert planner_skipped["stages"]["admitted"] is True
    assert planner_skipped["stages"]["not_dispatched"] is True
    assert planner_skipped["terminal_state"] == "not_dispatched"
    assert planner_skipped["reason_tag"] == "planner_skip"


def test_the_funnel_is_emitted_for_a_non_missing_cve_as_not_applicable():
    funnel = build_generation_funnel(
        cve_id="CVE-2021-24917", catalog_status="approved", generation_enabled=True,
    )
    assert funnel["applies"] is False
    assert funnel["terminal_state"] == "not_applicable"
    assert all(value is False for value in funnel["stages"].values())


def test_the_aggregator_counts_terminals_per_cve_and_for_the_cohort(tmp_path, services):
    """A deterministic per-CVE + cohort breakdown of the same funnel blocks."""
    off_args = _args(tmp_path / "off", tools="on", generation="off",
                     draft_fixture_dir=str(_draft_fixture_dir(tmp_path / "off")),
                     run_id="test-phase26-agg-off")
    off_report = _run_assess(
        services, off_args, ["observe_wp_generator"],
        responses={f"GET {URL}/": _capture_response(VULN_CAPTURE)},
        drafter=_TripwireDrafter(),
    )

    on_material = _d097_material(tmp_path / "on")
    on_args = _args(tmp_path / "on", tools="on", generation="on",
                    draft_fixture_dir=str(_draft_fixture_dir(tmp_path / "on")),
                    draft_sources_root=on_material["sources_root"],
                    validation_controls_dir=on_material["controls_dir"],
                    run_id="test-phase26-agg-on")
    on_report = _run_assess(
        services, on_args, [DRAFT_CHECK, "observe_wp_generator"],
        responses={f"GET {URL}/": _capture_response(VULN_CAPTURE)},
        drafter=MockTemplateDrafter(),
    )

    aggregate = aggregate_funnels(
        [off_report["generation_funnel"], on_report["generation_funnel"]],
        cohort_label="phase26-offline",
    )
    assert aggregate["n_assessments"] == 2
    assert aggregate["n_missing_catalog"] == 2
    bucket = aggregate["per_cve"][DRAFT_CVE]
    assert bucket["n_assessments"] == 2
    assert bucket["catalog_statuses"] == {"missing": 2}
    assert bucket["terminal_counts"]["generation_disabled"] == 1
    assert bucket["terminal_counts"]["insufficient_sources"] == 0
    # every terminal key is present in the cohort block (0 when never reached)
    assert set(aggregate["cohort"]["terminal_counts"]) >= set(TERMINALS)
    assert sum(aggregate["cohort"]["terminal_counts"].values()) == 2
    assert aggregate["cohort"]["terminal_counts"]["generation_disabled"] == 1
    assert aggregate["cohort"]["terminal_counts"]["insufficient_sources"] == 0
    # the on-run reached deeper than the disabled branch
    assert aggregate["cohort"]["stage_counts"]["model_called"] == 1
    assert aggregate["cohort"]["stage_counts"]["generation_disabled"] == 1


def test_the_offline_aggregator_script_reads_a_runs_directory(tmp_path):
    """The script wrapper discovers reports, skips (not zeroes) a report without a funnel."""
    script = (FUSION_ROOT / "arm-u" / "benchmark-n63" / "offline-review"
              / "aggregate_generation_funnel.py")
    spec = importlib.util.spec_from_file_location("aggregate_generation_funnel_phase26", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    disabled = build_generation_funnel(
        cve_id=DRAFT_CVE, catalog_status="missing", generation_enabled=False,
        draft_research={"state": "skipped", "generation_disabled": True,
                        "model_called": False, "source_sufficient": True},
    )
    provider_error = build_generation_funnel(
        cve_id=DRAFT_CVE, catalog_status="missing", generation_enabled=True,
        draft_research={"state": "pending", "source_sufficient": True,
                        "reasons": ["FUSION_V2_DRAFTER_MODEL is not set"]},
    )
    runs = tmp_path / "runs"
    for name, funnel in (("a", disabled), ("b", provider_error)):
        directory = runs / name
        directory.mkdir(parents=True)
        (directory / "assess-report.json").write_text(
            json.dumps({"generation_funnel": funnel}), encoding="utf-8")
    without = runs / "c"
    without.mkdir()
    (without / "assess-report.json").write_text("{}", encoding="utf-8")
    out = tmp_path / "aggregate.json"

    with contextlib.redirect_stdout(io.StringIO()):
        rc = module.main(["--runs", str(runs), "--out", str(out), "--cohort", "phase26"])
    assert rc == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["n_assessments"] == 2
    assert payload["n_missing_catalog"] == 2
    assert payload["reports_without_funnel"] == [str(without / "assess-report.json")]
    assert payload["cohort"]["terminal_counts"]["generation_disabled"] == 1
    assert payload["cohort"]["terminal_counts"]["provider_error"] == 1
    assert payload["per_cve"][DRAFT_CVE]["n_assessments"] == 2
    assert payload["per_cve"][DRAFT_CVE]["catalog_statuses"] == {"missing": 2}
