"""Phase 22 — D-082 flow completion (offline).

Everything here is offline: mock providers (including the **mock** drafter), a
deterministic fake transport replaying saved captures, the saved V12 fixture, and
**replayed native captures** (no binary is executed, no socket, no DeepSeek call).

Coverage (D-082 §1-§6):

1. ``no_match`` — the stored native ``case-scm`` capture (empty ``nuclei.jsonl`` +
   ``302 -> /?404`` raw dump) is replayed through adapter -> worker -> verifier ->
   ledger: the nuclei claim stays **Unknown** (never False) and
   ``nuclei_no_match`` is recorded.  This is a REPLAY of a capture that was
   produced earlier; it is NOT a new end-to-end native round.
2. ``missing`` + a model-authored draft (mock) -> gate -> candidate -> claim.
3. ``missing`` + pending (model reports no in-scope check, and a stored-source
   gap detected by the runtime) -> precise reason, nothing scheduled.
4. ``out_of_scope`` — a policy-blocked template creates no candidate.
5. ``approved`` — the pinned 24917 template, replayed from the stored native
   ``case-s7h`` capture (match) and from the V12 fixture.
6. ``tool_error`` — a failing runner becomes a tool_error observation with
   Unknown, and the failed attempt stays in the ledger.

Also covered: the live-execution gate (and every point at which it refuses),
general runner pins per candidate, the four evidence kinds in the trace, the
WPScan dispatch rule (wired contract, never the eligibility field), and the
URL+CVE vs case-id separation.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import shutil
from pathlib import Path

import pytest
import yaml

import cli
import d097_support
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter
from runtime.assess import nuclei_trace, wpscan_candidate_capability
from runtime.coordinator import (
    RUNNER_FIXTURE,
    RUNNER_HTTP_ADAPTER,
    Coordinator,
)
from runtime.nuclei_catalog import STATUS_APPROVED, STATUS_MISSING, STATUS_OUT_OF_SCOPE, build_nuclei_plan
from runtime.nuclei_execution import (
    EVIDENCE_BINARY,
    EVIDENCE_DERIVED_PROBE,
    EVIDENCE_FIXTURE,
    EVIDENCE_TEMPLATE,
    LIVE_SCOPE_BLOCKER,
    gate_execution,
)
from runtime.nuclei_runner import (
    BINARY_SHA256,
    FixtureNucleiRunner,
    NativeCaptureNucleiRunner,
    NucleiPolicyError,
    NucleiRunnerError,
    SubprocessNucleiRunner,
    TEMPLATE_ID,
    TEMPLATE_SHA256,
    build_argv,
    check_argv_policy,
)
from runtime.raw_manifest import RawManifest
from runtime.template_draft import parse_capture
from runtime.template_research import (
    DRAFTER_ROLE,
    MockTemplateDrafter,
    build_drafter_messages,
    collect_sources,
    draft_template,
    drafter_provider,
    nuclei_template_projection,
    parse_drafter_output,
)
from runtime.transport import FakeTransport

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
URL = "http://127.0.0.1:8830"

DRAFTS_DIR = FUSION_ROOT / "config" / "template-drafts"
FIXTURES = DRAFTS_DIR / "fixtures"
LIVE_RUNS = FUSION_ROOT / "arm-u" / "benchmark-n63" / "fusion-v2-live" / "runs"
NATIVE_ROOT = FUSION_ROOT / "arm-u" / "benchmark-n63" / "offline-review" / "D075-native-24917"
NATIVE_SCM = (
    NATIVE_ROOT / "fixed-schedule" / "case-scm" / "nuclei-fixed-24917-case-scm"
    / "assessment-fixed-schedule" / "attempt-01"
)
NATIVE_S7H = (
    NATIVE_ROOT / "fixed-schedule" / "case-s7h" / "nuclei-fixed-24917-case-s7h"
    / "assessment-fixed-schedule" / "attempt-01"
)
NATIVE_PINS = {
    "template_id": TEMPLATE_ID,
    "template_sha256": TEMPLATE_SHA256,
    "template_rel": "http/cves/2021/CVE-2021-24917.yaml",
    "nuclei_binary_sha256": BINARY_SHA256,
    "templates_commit": "ecfecad2dec6d5d0ea506b8a3329f0e5a0f792f5",
}
VULN_CAPTURE = FIXTURES / "CVE-2017-1001000__vuln__observe_wp_generator-0.txt"
CONTROL_CAPTURE = FIXTURES / "CVE-2017-1001000__fixed__observe_wp_generator-0.txt"
REST_CAPTURE = LIVE_RUNS / "q7r" / "raw" / "asm-f6ef15054786099fd5502488" / "probe_rest_root-0.txt"

NUCLEI_CHECK = "nuclei_24917"
WPSCAN_CHECK = "wpscan_24917_version"
DRAFT_CHECK = "draft_2017_1001000_version"
APPROVED_CVE = "CVE-2021-24917"
DRAFT_CVE = "CVE-2017-1001000"
PENDING_CVE = "CVE-2020-13671"  # catalog=missing, draft branch


def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class _PreferredPlanner(MockProvider):
    """Deterministic planner: take the first preferred check that is a candidate."""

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


class _FailingNucleiRunner:
    """A runner that fails before producing any observation (tool_error branch)."""

    is_live = False
    name = "nuclei-fixture"
    version = "v3.11.1"

    def __init__(self, message="saved scan is missing for this case"):
        self.message = message
        self.calls = []

    def run(self, **kwargs):
        self.calls.append(kwargs)
        raise NucleiRunnerError(self.message)


def _args(tmp_path, **overrides) -> argparse.Namespace:
    values = dict(
        url=URL, cve=APPROVED_CVE, provider="mock", transport="fake",
        tools="on", allow_native_tools=False, nuclei_binary=None, wpscan_binary=None,
        case_id=None, fake_responses=None, run_id="test-d082",
        out=str(tmp_path / "run"), config=str(cli.DEFAULT_CONFIG), timeout=5.0,
        draft_fixture_dir=None, draft_sources_root=None,
        validation_controls_dir=None, draft_surfaces_root=None,
    )
    values.update(overrides)
    return argparse.Namespace(**values)


def _d097_material(tmp_path: Path, *, cve_id: str = "CVE-2017-1001000",
                   kind: str = "capture") -> dict:
    """Synthetic observation packet + typed control registry (D-097 test double).

    D-097 §2/§4 split three inputs that used to be one directory: the static-draft
    lookup (``--draft-fixture-dir``), the observation packet (sources + surfaces)
    and the trusted validator's control registry (``--validation-controls-dir``).
    The packet/controls written here are **test fixtures**, never collected data.
    """
    packet = d097_support.write_packet(tmp_path / "d097-packet", cve_id=cve_id)
    controls = d097_support.write_controls(tmp_path / "d097-controls", cve_id=cve_id,
                                           kind=kind)
    registry = d097_support.write_control_registry(tmp_path / "validation-controls",
                                                   controls)
    return {"packet": packet, "controls": controls, "registry": registry,
            "sources_root": str(packet["root"]),
            "controls_dir": str(registry.parent)}


def _capture_response(path: Path) -> dict:
    parsed = parse_capture(Path(path).read_text(encoding="utf-8"))
    return {"status": parsed["status"], "headers": parsed["headers"], "body": parsed["body"]}


def _draft_fixture_dir(tmp_path: Path) -> Path:
    """A fixture dir with ONLY the fixture registry (no hand-written draft YAML)."""
    directory = tmp_path / "draft-fixtures"
    directory.mkdir(parents=True, exist_ok=True)
    shutil.copy(DRAFTS_DIR / "fixture-registry.json", directory / "fixture-registry.json")
    return directory


def _sources_root(tmp_path: Path, cve_id: str, *, include_advisory: bool = True) -> Path:
    """A stored-public-source root for one CVE (optionally missing the advisory)."""
    root = tmp_path / "sources"
    directory = root / cve_id
    directory.mkdir(parents=True, exist_ok=True)
    cohort = REPO / "data" / "public-snapshot" / cve_id
    if not cohort.is_dir():
        cohort = REPO / "data" / "public-snapshot-2026-10-17" / cve_id
    for name in ("nvd.json", "cpe.json"):
        shutil.copy(cohort / name, directory / name)
    if include_advisory:
        advisory = next(iter(sorted(cohort.glob("advisory.*"))), None)
        if advisory is not None:
            shutil.copy(advisory, directory / advisory.name)
    return root


def _providers(services, contracts, planner, drafter=None):
    providers = {
        "coordinator": planner,
        "verifier": MockProvider("verifier"),
    }
    for role in ("recon", "nuclei", "specialist"):
        providers[role] = MockContractInterpreter(role, contracts)
    if drafter is not None:
        providers[DRAFTER_ROLE] = drafter
    return providers


def _run(services, args, preference, *, responses=None, planner=None, drafter=None,
         nuclei_runner=None):
    contracts = cli._assess_contracts(services, bool(args.tools != "off"))
    with contextlib.redirect_stdout(io.StringIO()):
        return cli._run_assess(
            args,
            providers=_providers(services, contracts, planner or _PreferredPlanner(preference),
                                 drafter=drafter),
            transport=FakeTransport(responses=responses or {}),
            nuclei_runner=nuclei_runner,
        )


def _native_runner(services, capture_dir: Path, case_id: str, run_id: str):
    return NativeCaptureNucleiRunner(
        services.bridge, capture_dir=capture_dir, pins=NATIVE_PINS, case_id=case_id,
        manifest=RawManifest(run_id),
    )


def _step(report, check_id):
    return next(step for step in report["steps"] if step["check_id"] == check_id)


# --------------------------------------------------------------------------- #
# 1. no_match — replay of the stored native scm capture
# --------------------------------------------------------------------------- #
def test_native_scm_capture_replay_keeps_the_nuclei_claim_unknown(tmp_path, services):
    """REPLAY of the stored native ``case-scm`` capture (not a new native round).

    The capture itself is evidence that a real binary ran earlier: its
    ``nuclei.jsonl`` is empty and the raw dump is ``302 -> /?404``.  Here it is
    replayed through the existing fixture path; no binary is executed.
    """
    assert (NATIVE_SCM / "nuclei.jsonl").stat().st_size == 0
    raw_dump = next((NATIVE_SCM / "rr" / "http").glob("*.txt"))
    raw_sha = _sha256(raw_dump)

    runner = _native_runner(services, NATIVE_SCM, f"{APPROVED_CVE}__fixed", "test-d082-nomatch")
    args = _args(tmp_path, cve=APPROVED_CVE, case_id=f"{APPROVED_CVE}__fixed",
                 run_id="test-d082-nomatch")
    report = _run(services, args, [NUCLEI_CHECK, WPSCAN_CHECK], nuclei_runner=runner)

    trace = report["nuclei_trace"]
    # the native capture is served as a fixture replay: no binary, no call
    assert trace["fixture_run"]["ran"] is True
    assert trace["fixture_run"]["checks"] == [NUCLEI_CHECK]
    assert trace["binary_attempt"]["attempted"] is False
    assert trace["called"]["called"] is False
    assert trace["called"]["dispatched"] is True
    record = trace["called"]["records"][0]
    assert record["source"] == "nuclei-native-capture"

    # the claim is Unknown (one-sided), never False
    claim = _step(report, NUCLEI_CHECK)["claims"][0]
    assert claim["value"] == "Unknown"
    assert claim["value"] != "False"
    assert claim["acceptance"] == "accepted"
    assert _step(report, NUCLEI_CHECK)["verifier"]["acceptance"] == "accepted"

    # nuclei_no_match recorded with the Unknown value and the capture's own hash
    no_match = trace["no_match"]
    assert len(no_match) == 1
    assert no_match[0]["check_id"] == NUCLEI_CHECK
    assert no_match[0]["value"] == "Unknown"
    step = _step(report, NUCLEI_CHECK)
    assert raw_dump.name in step["observations"][0]["artifact_refs"][0]
    assert step["observations"][0]["artifact_hashes"] == [raw_sha]

    # the verdict comes from the version claim (B=False), not from a false matcher
    assert report["B"] == "False"
    assert report["prediction"] == "Not Applicable"


def test_native_s7h_capture_replay_matches_and_reaches_applicable(tmp_path, services):
    """Control polarity: the stored native ``case-s7h`` match capture."""
    runner = _native_runner(services, NATIVE_S7H, f"{APPROVED_CVE}__vuln", "test-d082-match")
    args = _args(tmp_path, cve=APPROVED_CVE, case_id=f"{APPROVED_CVE}__vuln",
                 run_id="test-d082-match")
    report = _run(services, args, [NUCLEI_CHECK, WPSCAN_CHECK], nuclei_runner=runner)

    claim = _step(report, NUCLEI_CHECK)["claims"][0]
    assert claim["value"] == "True"
    assert claim["acceptance"] == "accepted"
    assert report["nuclei_trace"]["no_match"] == []
    assert report["prediction"] == "Applicable"
    # still a replay: no binary call is counted
    assert report["nuclei_trace"]["called"]["called"] is False


def test_native_capture_pins_are_enforced(services):
    bad_pins = dict(NATIVE_PINS, template_sha256="0" * 64)
    with pytest.raises(NucleiRunnerError, match="does not match the pin"):
        NativeCaptureNucleiRunner(
            services.bridge, capture_dir=NATIVE_SCM, pins=bad_pins,
            case_id=f"{APPROVED_CVE}__fixed",
        )
    with pytest.raises(NucleiRunnerError, match="incomplete"):
        NativeCaptureNucleiRunner(
            services.bridge, capture_dir=NATIVE_SCM, pins={"template_id": TEMPLATE_ID},
            case_id=f"{APPROVED_CVE}__fixed",
        )


# --------------------------------------------------------------------------- #
# 2. missing + model-authored draft (mock) -> gate -> candidate -> claim
# --------------------------------------------------------------------------- #
def test_model_authored_draft_passes_the_gate_and_becomes_a_candidate(tmp_path, services):
    """The draft is authored by the **mock** drafter (offline test double).

    D-097: the branch is goal-directed, so the run needs an observation packet
    (sources + a verified surface) and the trusted validator's typed controls.
    Both are synthetic test fixtures here, never collected evidence.
    """
    fixture_dir = _draft_fixture_dir(tmp_path)
    material = _d097_material(tmp_path)
    planner = _PreferredPlanner([DRAFT_CHECK, "probe_rest_root"])
    responses = {
        f"GET {URL}/": _capture_response(VULN_CAPTURE),
        f"GET {URL}/?rest_route=/": _capture_response(REST_CAPTURE),
    }
    args = _args(tmp_path, cve=DRAFT_CVE, case_id=f"{DRAFT_CVE}__vuln",
                 draft_fixture_dir=str(fixture_dir),
                 draft_sources_root=material["sources_root"],
                 validation_controls_dir=material["controls_dir"],
                 run_id="test-d082-model-draft")
    report = _run(services, args, [DRAFT_CHECK], responses=responses,
                  drafter=MockTemplateDrafter())

    trace = report["nuclei_trace"]
    research = trace["draft_research"]
    assert research["state"] == "drafted"
    assert research["target_contacted"] is False
    assert research["observation_created"] is False
    assert research["provider"] == "mock-drafter"
    assert research["not_a_real_model"] is True
    assert research["prompt_sha256"] and research["prompt_chars"] > 0
    # provenance: sources + hashes + the generated template + its request/matcher
    kinds = {item["kind"] for item in research["source_artifacts"]}
    assert {"advisory", "nvd", "cpe"} <= kinds
    assert all(len(item["sha256"]) == 64 for item in research["source_artifacts"])
    assert research["yaml_sha256"] and research["template_sha256"]
    assert research["request"]["method"] == "GET"
    assert research["assertion"] == "p_version_observed"
    assert research["matcher"]

    # generated artefacts live in the run dir, never in config/template-drafts
    for key in ("draft", "template"):
        written = research["written"][key]["path"]
        assert written.startswith(str(tmp_path / "run"))
        assert _sha256(Path(written)) == research["written"][key]["sha256"]

    assert trace["draft"]["gate"]["verdict"] == "passed"
    assert trace["scheduled"]["nuclei_scheduled"] is True
    assert trace["scheduled"]["checks"] == [DRAFT_CHECK]
    assert trace["candidate"]["source"] == "draft-gate"
    assert trace["candidate"]["template_origin"] == "model"
    assert trace["candidate"]["evidence_types"] == [
        EVIDENCE_TEMPLATE, EVIDENCE_DERIVED_PROBE, EVIDENCE_FIXTURE,
    ]
    assert trace["draft_http"]["checks"] == [DRAFT_CHECK]
    assert trace["called"]["called"] is False  # never a binary call

    version = next(item for item in report["version_claims"] if item["check_id"] == DRAFT_CHECK)
    assert version["value"] == "True" and version["version"] == "4.7.1"
    assert version["acceptance"] == "accepted"
    # the verifier handled each arriving result before the next planner round
    for step in report["steps"]:
        assert step["claims"], step["check_id"]
        assert step["verifier"]["acceptance"] in ("accepted", "rejected", "partial")
    assert report["prediction"] == "Applicable"


def test_the_model_cannot_supply_its_own_fixtures(tmp_path, services):
    """A model-declared ``fixtures``/``controls`` block is discarded; the trusted set wins."""
    material = _d097_material(tmp_path)

    class _FixtureInjectingDrafter(MockTemplateDrafter):
        def complete(self, messages, tools=None, json_mode=False) -> str:
            answer = json.loads(super().complete(messages, tools, json_mode))
            document = yaml.safe_load(answer["yaml"])
            document["rq_c1"]["fixtures"] = {
                "positive": {"path": "/etc/passwd", "sha256": "0" * 64, "expect": "match"},
                "control": {"path": "/etc/passwd", "sha256": "0" * 64, "expect": "no_match"},
            }
            document["rq_c1"]["controls"] = {
                "claim_kind": "version",
                "controls": {"affected": {"path": "/etc/passwd", "sha256": "0" * 64,
                                          "kind": "capture", "expect_version": "9.9.9"}},
            }
            return json.dumps({"kind": "template_draft",
                               "yaml": yaml.safe_dump(document, sort_keys=False)})

    result = draft_template(
        DRAFT_CVE, provider=_FixtureInjectingDrafter(),
        knowledge=services.knowledge.get(DRAFT_CVE),
        source_roots=[material["sources_root"]],
        draft_dir=tmp_path / "drafts", controls=material["controls"],
    )
    assert result["state"] == "drafted"
    written = yaml.safe_load(Path(result["written"]["draft"]["path"]).read_text())
    # the trusted control set replaced the model's block, and nothing it named survives
    assert written["rq_c1"]["controls"] == material["controls"]
    assert "fixtures" not in written["rq_c1"]
    assert "/etc/passwd" not in json.dumps(written)
    assert "9.9.9" not in json.dumps(written)


def test_drafter_prompt_carries_no_ground_truth_material(tmp_path, services):
    """Description sufficiency and observation support are separate (D-097 §2)."""
    # the real stored packet describes the CVE but documents no observation surface
    stored = collect_sources(DRAFT_CVE)
    assert stored["has_cve_description"] is True
    assert stored["has_supported_observation"] is False
    assert stored["sufficient"] is False
    assert any("observation" in reason for reason in stored["reasons"])

    material = _d097_material(tmp_path)
    sources = collect_sources(DRAFT_CVE, source_roots=[material["sources_root"]])
    assert sources["has_supported_observation"] is True
    messages = build_drafter_messages(DRAFT_CVE, sources, services.knowledge.get(DRAFT_CVE))
    assert messages[0]["role"] == "system"
    payload = json.loads(messages[1]["content"])
    text = json.dumps(payload["sources"], ensure_ascii=False).lower()
    for forbidden in ("not applicable", "unresolved", "verdict", "prediction",
                      "__vuln", "__fixed", "ground truth", "ground-truth"):
        assert forbidden not in text, forbidden
    # the case README is sanitised: no label/reproduction status line survives
    assert "built + labelled" not in sources["brief"]["case_readme"].lower()
    assert "built + labeled" not in sources["brief"]["case_readme"].lower()
    assert "vuln_build" not in text and "fixed_build" not in text
    # D-097 §2: the goal is typed, and it names the FACT (not the target's answer)
    goal = payload["observation_goal"]
    assert goal["goal_kind"] == "component_version"
    assert goal["channel"] == "p_version_observed"
    goal_text = json.dumps(goal, ensure_ascii=False).lower()
    for forbidden in ("case-q7r", "__vuln", "__fixed", "fixed_version", "expected value"):
        assert forbidden not in goal_text, forbidden
    assert not [key for key in goal if "expected" in key or key == "observe"]
    # the public affected/fixed RANGE is legitimate input; the target's own version,
    # its build label and the probe design are not.
    assert "case-q7r" not in json.dumps(payload, ensure_ascii=False)
    assert "Precondition table" not in json.dumps(payload, ensure_ascii=False)


def test_the_case_readme_never_prompts_with_the_target_probe_design():
    """D-097 §2: the README is a reproduction record; its probe table is stripped."""
    stored = collect_sources(DRAFT_CVE)
    readme = stored["brief"]["case_readme"]
    for forbidden in ("Precondition table", "GET /", "generator content",
                      "fixed_version", "affected_range"):
        assert forbidden.lower() not in readme.lower(), forbidden


def test_the_nuclei_projection_drops_the_runtime_contract():
    document = yaml.safe_load(json.loads(MockTemplateDrafter().complete(
        build_drafter_messages(DRAFT_CVE, collect_sources(DRAFT_CVE))
    ))["yaml"])
    projection = yaml.safe_load(nuclei_template_projection(document))
    assert set(projection) == {"id", "info", "http"}
    assert "rq_c1" not in projection


def test_parse_drafter_output_rejects_empty_and_pending_without_reason():
    with pytest.raises(Exception):
        parse_drafter_output("")
    with pytest.raises(Exception, match="without a reason"):
        parse_drafter_output(json.dumps({"kind": "template_draft", "state": "pending"}))


def test_drafter_provider_never_falls_back(monkeypatch):
    for name in ("FUSION_V2_DEEPSEEK_DRAFTER_API_KEY", "FUSION_V2_DRAFTER_MODEL"):
        monkeypatch.delenv(name, raising=False)
    provider, reason = drafter_provider(environ={})
    assert provider is None
    assert "FUSION_V2_DRAFTER_MODEL" in reason


# --------------------------------------------------------------------------- #
# 3. missing + pending
# --------------------------------------------------------------------------- #
def test_missing_branch_pending_when_the_runtime_finds_no_advisory_source(tmp_path, services):
    """A stored-source gap is detected by the runtime, not by the model."""
    root = _sources_root(tmp_path, PENDING_CVE, include_advisory=False)

    class _NeverCalledDrafter(MockTemplateDrafter):
        def complete(self, messages, tools=None, json_mode=False) -> str:  # pragma: no cover
            raise AssertionError("the model must not be called when the sources are insufficient")

    result = draft_template(
        PENDING_CVE, provider=_NeverCalledDrafter(), knowledge=services.knowledge.get(PENDING_CVE),
        source_roots=[root], include_case_readme=False, draft_dir=tmp_path / "drafts",
    )
    assert result["state"] == "pending"
    assert any("advisory" in reason for reason in result["reasons"])
    assert result["provenance"]["source_sufficient"] is False
    assert result["document"] is None


def test_missing_branch_pending_through_the_assess_path(tmp_path, services):
    root = _sources_root(tmp_path, PENDING_CVE, include_advisory=False)
    args = _args(tmp_path, cve=PENDING_CVE, case_id=None, draft_sources_root=str(root),
                 run_id="test-d082-pending")
    planner = _PreferredPlanner([])
    report = _run(services, args, [], planner=planner, drafter=MockTemplateDrafter())

    assert report["ok"] is True
    trace = report["nuclei_trace"]
    assert trace["catalog_lookup"]["status"] == STATUS_MISSING
    assert trace["missing"]["nuclei_missing"] is True
    assert trace["draft_research"]["state"] == "pending"
    assert any("advisory" in reason for reason in trace["draft_research"]["reasons"])
    assert trace["scheduled"]["nuclei_scheduled"] is False
    assert trace["draft"]["check_id"] is None
    assert trace["draft"]["gate"]["verdict"] == "pending"
    assert not any(str(item).startswith("draft_") for item in report["tool_sequence"])


def test_missing_branch_pending_when_the_model_reports_no_in_scope_check(tmp_path, services):
    reason = ("the stored advisory describes an authenticated file-upload impact; no "
              "unauthenticated read-only HTTP check is available in D-067 scope")
    material = _d097_material(tmp_path, cve_id=PENDING_CVE)
    drafter = MockTemplateDrafter(pending={PENDING_CVE: reason})
    args = _args(tmp_path, cve=PENDING_CVE, case_id=None,
                 draft_sources_root=material["sources_root"],
                 validation_controls_dir=material["controls_dir"],
                 run_id="test-d082-model-pending")
    report = _run(services, args, [], drafter=drafter)

    trace = report["nuclei_trace"]
    assert trace["draft_research"]["state"] == "pending"
    assert reason in trace["draft_research"]["reasons"]
    assert trace["scheduled"]["nuclei_scheduled"] is False
    assert report["ok"] is True
    # D-097 §1: a valid pending envelope is a model DECLINE, not a generated draft
    assert report["generation_funnel"]["stages"]["model_declined"] is True
    assert report["generation_funnel"]["stages"]["draft_emitted"] is False


def test_missing_branch_pending_without_a_drafter_provider(tmp_path, services):
    args = _args(tmp_path, cve=PENDING_CVE, case_id=None,
                 run_id="test-d082-no-drafter")
    report = _run(services, args, [], drafter=None)
    trace = report["nuclei_trace"]
    assert trace["draft_research"]["state"] == "pending"
    assert any("no drafter provider" in reason for reason in trace["draft_research"]["reasons"])
    assert report["ok"] is True


# --------------------------------------------------------------------------- #
# 4. out_of_scope
# --------------------------------------------------------------------------- #
def test_out_of_scope_template_creates_no_candidate(tmp_path, services):
    # CVE-2018-7602 is the blocked template after D-091 (authenticated, D-067);
    # CVE-2018-7600 is approved since the same correction.
    args = _args(tmp_path, cve="CVE-2018-7602", case_id="CVE-2018-7602__vuln",
                 run_id="test-d082-oos")
    report = _run(services, args, [], drafter=MockTemplateDrafter())
    trace = report["nuclei_trace"]
    assert trace["catalog_lookup"]["status"] == STATUS_OUT_OF_SCOPE
    assert trace["out_of_scope"]["nuclei_out_of_scope"] is True
    assert trace["scheduled"]["nuclei_scheduled"] is False
    assert trace["draft_research"] is None  # no drafted branch is opened
    assert not any(str(item).startswith(("nuclei_", "draft_")) for item in report["tool_sequence"])


# --------------------------------------------------------------------------- #
# 5. approved
# --------------------------------------------------------------------------- #
def test_approved_branch_is_the_pinned_template_with_binary_evidence_type(tmp_path, services):
    args = _args(tmp_path, cve=APPROVED_CVE, case_id=f"{APPROVED_CVE}__vuln",
                 run_id="test-d082-approved")
    report = _run(services, args, [NUCLEI_CHECK])
    trace = report["nuclei_trace"]
    assert trace["catalog_lookup"]["status"] == STATUS_APPROVED
    assert trace["candidate"]["source"] == "approved-overlay"
    assert trace["candidate"]["template_origin"] == "pinned"
    # the saved V12 scan is a fixture replay here, so the evidence kind is fixture
    assert trace["candidate"]["evidence_types"] == [EVIDENCE_FIXTURE]
    assert trace["fixture_run"]["ran"] is True
    assert report["prediction"] == "Applicable"


# --------------------------------------------------------------------------- #
# 6. tool_error
# --------------------------------------------------------------------------- #
def test_tool_error_keeps_the_attempt_and_the_claim_unknown(tmp_path, services):
    runner = _FailingNucleiRunner()
    args = _args(tmp_path, cve=APPROVED_CVE, case_id=f"{APPROVED_CVE}__vuln",
                 run_id="test-d082-tool-error")
    report = _run(services, args, [NUCLEI_CHECK], nuclei_runner=runner)

    assert runner.calls, "the runner must have been invoked once"
    trace = report["nuclei_trace"]
    assert trace["fixture_run"]["ran"] is False
    assert trace["binary_attempt"]["attempted"] is False
    assert trace["no_match"] == []
    record = trace["called"]["records"][0]
    assert record["execution_status"] == "tool_error"
    assert record["dispatched"] is False
    assert record["nuclei_called"] is False

    step = _step(report, NUCLEI_CHECK)
    assert step["observations"][0]["execution_status"] == "tool_error"
    assert step["claims"][0]["value"] == "Unknown"
    # the failed attempt is not deleted from the ledger
    records = (Path(report["out_dir"]) / "ledger.jsonl").read_text().splitlines()
    kinds = [json.loads(line)["kind"] for line in records]
    assert "observation" in kinds and "nuclei_called" in kinds
    assert report["run_status"] == "partial"


# --------------------------------------------------------------------------- #
# runner generalisation + live-execution gate (D-082 §3)
# --------------------------------------------------------------------------- #
def test_subprocess_runner_accepts_a_per_candidate_template(tmp_path, services):
    """No hard-coded 24917: a candidate template/sha/id is accepted as given."""
    projection = tmp_path / "template-candidate.yaml"
    projection.write_text("id: CVE-2017-1001000-version-draft\ninfo: {name: x, severity: info}\nhttp: []\n")
    digest = _sha256(projection)

    runner = SubprocessNucleiRunner(
        bridge=services.bridge, verify_binary=False, manifest=RawManifest("test-candidate"),
        template_path=projection, template_sha256=digest,
        template_id="CVE-2017-1001000-version-draft",
    )
    assert runner.template_id == "CVE-2017-1001000-version-draft"
    argv = build_argv(
        binary=Path("/nonexistent/nuclei"), target_url=f"{URL}/", template_path=projection,
        jsonl_out=tmp_path / "out.jsonl", rr_dir=tmp_path / "rr",
    )
    policy = check_argv_policy(argv, template_sha256=digest, allowed_origin=URL)
    assert policy["templates"][0]["sha256"] == digest
    # a different template id is refused instead of being silently executed
    with pytest.raises(NucleiRunnerError, match="does not match the pinned template"):
        runner.run(target_url=f"{URL}/", template_id=TEMPLATE_ID, assessment_id="asm-x")
    # with a wrong sha the argv policy refuses the candidate
    with pytest.raises(NucleiPolicyError, match="sha256"):
        check_argv_policy(argv, template_sha256="0" * 64, allowed_origin=URL)


def test_default_24917_runner_keeps_the_repository_pin(services):
    runner = SubprocessNucleiRunner(bridge=services.bridge, verify_binary=False)
    assert runner.template_id == TEMPLATE_ID
    assert runner.template_sha256 == TEMPLATE_SHA256
    fixture = FixtureNucleiRunner(services.bridge, manifest=RawManifest("test-default-fixture"))
    assert fixture.template_sha256 == TEMPLATE_SHA256
    assert fixture.template_id is None  # case-meta decides for the saved-scan runner


def _draft_candidate(tmp_path, services, *, mutate=None):
    """A gated (or mutated) model draft result, as the coordinator builds it.

    D-097: the candidate is goal-directed, so the call needs a (synthetic) source
    packet with a verified observation surface and the trusted control set.
    """
    material = _d097_material(tmp_path)
    result = draft_template(
        DRAFT_CVE, provider=MockTemplateDrafter(), knowledge=services.knowledge.get(DRAFT_CVE),
        source_roots=[material["sources_root"]], draft_dir=tmp_path / "drafts",
        controls=material["controls"],
    )
    assert result["state"] == "drafted"
    if mutate is not None:
        path = Path(result["written"]["draft"]["path"])
        document = yaml.safe_load(path.read_text())
        mutate(document)
        path.write_text(yaml.safe_dump(document, sort_keys=False))
        result["written"]["draft"]["sha256"] = _sha256(path)
    return result


def test_execution_gate_approves_an_eligible_draft_but_never_grants_live(tmp_path, services):
    result = _draft_candidate(tmp_path, services)
    case_view = services.bridge.case_view(
        services.bridge.assessment_id(f"{DRAFT_CVE}__vuln")
    )
    gate = gate_execution(
        kind="draft", cve_id=DRAFT_CVE, transport="fake", target_url=URL,
        draft_result={**result, "cve_id": DRAFT_CVE,
                      "path": result["written"]["draft"]["path"]},
        template_path=result["written"]["template"]["path"],
        template_sha256=result["written"]["template"]["sha256"],
        template_id=result["template_id"], knowledge=services.knowledge.get(DRAFT_CVE),
        case_view=case_view, repo_root=REPO, live_scope_approved=False,
    )
    assert gate["verdict"] == "pending"          # only the live scope is missing now
    assert [item["name"] for item in gate["checks"] if item["ok"]] == [
        "yaml_schema", "request_artifact", "cve_product", "request_read_only", "auth_scope",
        "matcher_read_only", "assertion_mapping", "controls_claim_kind",
        "claim_version_extraction",
        "pinned_template", "request_policy", "target_origin",
    ]
    assert gate["live_authorized"] is False
    assert gate["blockers"] == [f"live_scope: {LIVE_SCOPE_BLOCKER}"]
    assert gate["out_of_scope"] == []
    assert gate["evidence_types"] == [EVIDENCE_TEMPLATE, EVIDENCE_DERIVED_PROBE, EVIDENCE_FIXTURE]

    live = gate_execution(
        kind="draft", cve_id=DRAFT_CVE, transport="http", target_url=URL,
        draft_result=result, template_path=result["written"]["template"]["path"],
        template_sha256=result["written"]["template"]["sha256"],
        template_id=result["template_id"], knowledge=services.knowledge.get(DRAFT_CVE),
        repo_root=REPO, live_scope_approved=True,
    )
    assert live["verdict"] == "approved"
    assert live["live_authorized"] is True   # only the caller's explicit scope unlocks it
    assert EVIDENCE_BINARY in live["evidence_types"]


@pytest.mark.parametrize("name,mutate,expected", [
    ("state-changing request",
     lambda doc: (doc["http"][0].update({"method": "POST", "body": "x=1"}),
                  doc["rq_c1"].update({"request_class": "state_change"})),
     "request_read_only"),
    ("CGI/RCE path",
     lambda doc: (doc["http"][0].update({"path": ["{{BaseURL}}/cgi-bin/x?cmd=id"]}),
                  doc["rq_c1"].update({"match": "status == 200"})),
     "request_read_only"),
    ("credential header",
     lambda doc: doc["http"][0]["headers"].append("Authorization: Bearer x"),
     "request_read_only"),
    ("authenticated scope",
     lambda doc: doc["rq_c1"].update({"access_model": "auth(Editor+)"}),
     "auth_scope"),
    ("mapping edit (assertion not on a path)",
     lambda doc: doc["rq_c1"].update({"assertion": "p_attacker_invented", "assertion_kind": "state"}),
     "assertion_mapping"),
])
def test_execution_gate_refuses_every_out_of_scope_candidate(
    tmp_path, services, name, mutate, expected
):
    result = _draft_candidate(tmp_path, services, mutate=mutate)
    gate = gate_execution(
        kind="draft", cve_id=DRAFT_CVE, transport="http", target_url=URL,
        draft_result={**result, "cve_id": DRAFT_CVE,
                      "path": result["written"]["draft"]["path"]},
        template_path=result["written"]["template"]["path"],
        template_sha256=result["written"]["template"]["sha256"],
        template_id=result["template_id"], knowledge=services.knowledge.get(DRAFT_CVE),
        repo_root=REPO, live_scope_approved=True,   # even with an approved scope
    )
    assert gate["verdict"] == "pending", name
    assert gate["live_authorized"] is False, name
    assert gate["out_of_scope"], name
    assert any(expected in item for item in gate["out_of_scope"]), (name, gate["out_of_scope"])


def test_execution_gate_rejects_a_non_loopback_target(tmp_path, services):
    result = _draft_candidate(tmp_path, services)
    gate = gate_execution(
        kind="draft", cve_id=DRAFT_CVE, transport="http", target_url="http://example.com",
        draft_result=result, template_path=result["written"]["template"]["path"],
        template_sha256=result["written"]["template"]["sha256"],
        template_id=result["template_id"], knowledge=services.knowledge.get(DRAFT_CVE),
        repo_root=REPO, live_scope_approved=True,
    )
    assert gate["verdict"] == "pending"
    assert gate["live_authorized"] is False
    assert any("loopback" in blocker for blocker in gate["blockers"])


def test_execution_gate_rejects_a_path_outside_the_run_allowlist(tmp_path, services):
    result = _draft_candidate(tmp_path, services)
    gate = gate_execution(
        kind="draft", cve_id=DRAFT_CVE, transport="http", target_url=URL,
        draft_result=result, template_path=result["written"]["template"]["path"],
        template_sha256=result["written"]["template"]["sha256"],
        template_id=result["template_id"], knowledge=services.knowledge.get(DRAFT_CVE),
        repo_root=REPO, live_scope_approved=True,
        request_path="/a-path-the-run-never-declared", allowed_paths=["/"],
    )
    assert gate["verdict"] == "pending"
    assert gate["live_authorized"] is False
    assert any("request_allowlist" in item for item in gate["out_of_scope"])
    assert any("widen the frozen request scope" in item for item in gate["out_of_scope"])


# --------------------------------------------------------------------------- #
# D-082 §4 — orchestration
# --------------------------------------------------------------------------- #
def test_catalog_branch_is_initialised_independently_of_recon(tmp_path, services):
    args = _args(tmp_path, cve=APPROVED_CVE, case_id=f"{APPROVED_CVE}__vuln",
                 run_id="test-d082-branch")
    report = _run(services, args, [NUCLEI_CHECK])
    branch = report["nuclei_trace"]["branch"]
    assert branch["initialised_independently"] is True
    assert branch["parallel_initialisation"] is True
    # D-093 §A: the normal assessment path runs the branches concurrently; the
    # sequential mode remains available (and labelled) for offline replay.
    assert branch["dispatch"] == "parallel"
    assert "concurrently" in branch["dispatch_note"]
    assert report["scheduler"]["mode"] == "parallel"
    assert report["scheduler"]["runtimes_overlap"] is True
    # the initialisation record precedes the first dispatch
    kinds = [item["kind"] for item in report["nuclei_trace"]["sequence"]]
    assert kinds.index("nuclei_branch") < kinds.index("nuclei_planner_chose")


def test_wpscan_candidate_requires_a_wired_contract(services):
    approved_view = services.bridge.case_view(
        services.bridge.assessment_id(f"{APPROVED_CVE}__vuln")
    )
    contracts = cli._assess_contracts(services, True)
    wired = wpscan_candidate_capability(approved_view, contracts)
    assert wired["contract_wired"] is True
    assert wired["checks"] == [WPSCAN_CHECK]
    assert wired["candidate"] is True

    # same WordPress-plugin product, but no wpscan_* contract in the run
    plugin_view = services.bridge.case_view(
        services.bridge.assessment_id("CVE-2023-3460__vuln")
    )
    unwired = wpscan_candidate_capability(plugin_view, cli._assess_contracts(services, False))
    assert unwired["product_is_wordpress_plugin"] is True
    assert unwired["contract_wired"] is False
    assert unwired["candidate"] is False
    assert any("no wpscan_* contract" in reason for reason in unwired["reasons"])

    decided = wpscan_candidate_capability(
        approved_view, contracts, decided_assertions={"p_version_observed": "True"},
    )
    assert decided["candidate"] is False
    assert any("already decided" in reason for reason in decided["reasons"])


def test_report_marks_the_eligibility_field_as_non_dispatch(tmp_path, services):
    args = _args(tmp_path, cve=APPROVED_CVE, case_id=f"{APPROVED_CVE}__vuln",
                 run_id="test-d082-tools-block")
    report = _run(services, args, [NUCLEI_CHECK])
    wpscan = report["tools"]["wpscan"]
    assert "eligibility" in wpscan and "dispatch" in wpscan
    assert wpscan["dispatch"]["contract_wired"] is True
    assert report["tools"]["nuclei"]["candidate"]["template_origin"] == "pinned"
    assert report["tools"]["nuclei"]["candidate"]["execution_gate"]["live_authorized"] is False


# --------------------------------------------------------------------------- #
# D-082 §5 — URL+CVE input vs evaluator case id
# --------------------------------------------------------------------------- #
def test_no_case_id_never_borrows_a_benchmark_case(tmp_path, services):
    known = {case["case_id"] for case in services.cases}
    args = _args(tmp_path, cve=APPROVED_CVE, case_id=None, tools="off",
                 run_id="test-d082-input")
    report = _run(services, args, [])

    assert report["case_metadata_source"] == "synthetic-url-cve"
    assert report["case_id"].startswith("input-")
    assert report["case_id"] not in known
    # the old default picked the alphabetically first case -> "...__fixed"
    assert not report["case_id"].endswith("__fixed")


def test_synthetic_case_view_comes_from_public_knowledge(services):
    view = cli._synthetic_case_view(services, APPROVED_CVE, URL)
    assert view["cve_id"] == APPROVED_CVE
    assert view["product_key"]
    assert view["cpe_vendor_product"]
    assert view["identity_tokens"]
    assert view["access_model"] == "unauth"
    assert view["_source"].startswith("CVE knowledge")


def test_explicit_case_id_is_still_the_evaluator_selector(tmp_path, services):
    args = _args(tmp_path, cve=APPROVED_CVE, case_id=f"{APPROVED_CVE}__fixed",
                 run_id="test-d082-explicit-case")
    report = _run(services, args, [NUCLEI_CHECK])
    assert report["case_metadata_source"] == "benchmark-case"
    assert report["case_id"] == f"{APPROVED_CVE}__fixed"
    assert report["prediction"] == "Not Applicable"


def test_assess_case_id_returns_a_source_and_rejects_a_case_from_another_cve(services):
    case_id, source = cli._assess_case_id(services, APPROVED_CVE, None, url=URL)
    assert source == "synthetic-url-cve" and case_id.startswith("input-")
    with pytest.raises(ValueError, match="belongs to"):
        cli._assess_case_id(services, APPROVED_CVE, f"{DRAFT_CVE}__vuln", url=URL)


def test_cli_assess_with_url_and_cve_only_assigns_no_benchmark_case(tmp_path, capsys):
    """Regression: `assess --url X --cve Y` must not pick a `__fixed` case."""
    out = tmp_path / "cli-run"
    rc = cli.main([
        "assess", "--url", URL, "--cve", APPROVED_CVE, "--provider", "mock",
        "--transport", "fake", "--tools", "off", "--out", str(out),
        "--run-id", "test-d082-cli",
    ])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["case_metadata_source"] == "synthetic-url-cve"
    assert report["case_id"].startswith("input-")
    assert not report["case_id"].endswith("__fixed")
    assert report["prediction"] in ("Applicable", "Not Applicable", "Unknown")


# --------------------------------------------------------------------------- #
# catalog / fixture separation (D-082 §2)
# --------------------------------------------------------------------------- #
def test_a_missing_entry_needs_the_model_branch_unless_a_fixture_is_supplied(services):
    knowledge = services.knowledge.get(DRAFT_CVE)
    case_view = services.bridge.case_view(
        services.bridge.assessment_id(f"{DRAFT_CVE}__vuln")
    )
    plain = build_nuclei_plan(
        cve_id=DRAFT_CVE, knowledge=knowledge, case_view=case_view,
        evidence_contracts=cli._assess_contracts(services, True), enabled=True,
        transport="fake",
    )
    assert plain["status"] == STATUS_MISSING
    assert plain["draft"]["found"] is False
    assert plain["draft_research"]["required"] is True
    assert plain["draft_research"]["role"] == DRAFTER_ROLE
    assert plain["scheduled"] is False

    explicit = build_nuclei_plan(
        cve_id=DRAFT_CVE, knowledge=knowledge, case_view=case_view,
        evidence_contracts=cli._assess_contracts(services, True), enabled=True,
        transport="fake", drafts_dir=DRAFTS_DIR,
    )
    assert explicit["draft"]["found"] is True
    assert explicit["scheduled"] is True


def test_only_a_pending_draft_plan_path_leaves_a_reason(services):
    """A fixture draft that fails the gate records its reasons and nothing runs."""
    plane = build_nuclei_plan(
        cve_id="CVE-2023-5798", knowledge=services.knowledge.get("CVE-2023-5798"),
        case_view=services.bridge.case_view(
            services.bridge.assessment_id("CVE-2023-5798__vuln")),
        evidence_contracts=cli._assess_contracts(services, True), enabled=True,
        transport="fake", drafts_dir=DRAFTS_DIR,
    )
    assert plane["draft"]["gate"]["verdict"] == "pending"
    assert plane["scheduled"] is False
    assert plane["draft_execution"]["state"] == "pending"
