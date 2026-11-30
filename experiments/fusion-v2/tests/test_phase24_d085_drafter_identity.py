"""Phase 24 — D-085 §1/§2 offline regressions: drafter schema-repair + synthetic identity.

Everything here is **offline**: the mock drafter (now scripted for a 2-turn repair),
mock providers, a fake HTTP transport replaying stored captures.  No model call, no
nuclei binary, no socket.

Coverage:

1. **schema before fixtures (D-085 §1)** — a draft missing ``rq_c1`` is a *schema*
   error with a concrete error list, produced before any evaluator fixture is
   injected.
2. **exactly one repair** — the runtime sends the prior output + the schema errors
   back once; a compliant second answer reaches the unchanged gate; a second
   non-compliant answer stays ``pending`` with the reasons and no second repair.
3. **a valid model ``pending`` is kept** as pending (no repair, no crash).
4. **synthetic identity (D-085 §2)** — URL+CVE (no ``--case-id``) no longer carries
   the ``public-snapshot`` family placeholder, so ``e5`` can identify the deployed
   product/version from the accepted HTTP evidence (``B=True`` from recon); with no
   identity token or a wrong product token the target is *not* identified and ``B``
   stays ``Unknown``.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import shutil
from pathlib import Path

import pytest
import yaml

from runtime import yaml_safe

import cli
import d097_support
import methods as v1_methods
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter
from runtime.template_draft import gate_draft, load_draft
from runtime.template_research import (
    DRAFTER_ROLE,
    MAX_SCHEMA_REPAIRS,
    MockTemplateDrafter,
    build_drafter_messages,
    collect_sources,
    draft_template,
    is_schema_repair_turn,
    validate_draft_schema,
)
from runtime.transport import FakeTransport

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
URL = "http://127.0.0.1:8830"

DRAFTS_DIR = FUSION_ROOT / "config" / "template-drafts"
FIXTURES = DRAFTS_DIR / "fixtures"
LIVE_RUNS = FUSION_ROOT / "arm-u" / "benchmark-n63" / "fusion-v2-live" / "runs"
DRAFT_CVE = "CVE-2017-1001000"
DRAFT_CHECK = "draft_2017_1001000_version"
DRAFT_ID = "CVE-2017-1001000-version-draft"
VULN_CAPTURE = FIXTURES / "CVE-2017-1001000__vuln__observe_wp_generator-0.txt"
CONTROL_CAPTURE = FIXTURES / "CVE-2017-1001000__fixed__observe_wp_generator-0.txt"
REST_CAPTURE = LIVE_RUNS / "q7r" / "raw" / "asm-f6ef15054786099fd5502488" / "probe_rest_root-0.txt"


# --------------------------------------------------------------------------- #
# offline helpers (mock providers + fake transport; no model, no socket)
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


def _args(tmp_path, **overrides) -> argparse.Namespace:
    values = dict(
        url=URL, cve=DRAFT_CVE, provider="mock", transport="fake",
        tools="off", allow_native_tools=False, nuclei_binary=None, wpscan_binary=None,
        case_id=None, fake_responses=None, run_id="test-phase24",
        out=str(tmp_path / "run"), config=str(cli.DEFAULT_CONFIG), timeout=5.0,
        draft_fixture_dir=None, draft_sources_root=None,
        validation_controls_dir=None, draft_surfaces_root=None,
    )
    values.update(overrides)
    return argparse.Namespace(**values)


def _capture_response(path: Path) -> dict:
    from runtime.template_draft import parse_capture

    parsed = parse_capture(Path(path).read_text(encoding="utf-8"))
    return {"status": parsed["status"], "headers": parsed["headers"], "body": parsed["body"]}


def _fixture_registry() -> dict:
    return json.loads((DRAFTS_DIR / "fixture-registry.json").read_text(encoding="utf-8"))[DRAFT_CVE]


def _d097_material(tmp_path: Path, *, kind: str = "capture") -> dict:
    """Synthetic observation packet + typed control registry (D-097 test double)."""
    packet = d097_support.write_packet(tmp_path / "d097-packet", cve_id=DRAFT_CVE)
    controls = d097_support.write_controls(tmp_path / "d097-controls", cve_id=DRAFT_CVE,
                                           kind=kind)
    registry = d097_support.write_control_registry(tmp_path / "validation-controls", controls)
    return {"packet": packet, "controls": controls, "registry": registry,
            "sources_root": str(packet["root"]), "controls_dir": str(registry.parent)}


def _draft_fixture_dir(tmp_path: Path) -> Path:
    """Only the fixture registry — no hand-written draft YAML (D-082 §2 / D-083)."""
    directory = tmp_path / "draft-fixtures"
    directory.mkdir(parents=True, exist_ok=True)
    shutil.copy(DRAFTS_DIR / "fixture-registry.json", directory / "fixture-registry.json")
    return directory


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


# --------------------------------------------------------------------------- #
# drafter outputs used by the tests (the mock's own shape, mutated)
# --------------------------------------------------------------------------- #
def _compliant_answer() -> str:
    """The mock drafter's own compliant answer, in the D-097 goal-directed shape."""
    from runtime.template_research import mock_goal_document

    goal = {
        "goal_kind": "component_version",
        "channel": "p_version_observed",
        "assertion": "p_version_observed",
        "component": "wordpress:wordpress",
        "surfaces": [{"surface_id": "product_generator_meta"}],
    }
    return json.dumps({"kind": "template_draft",
                       "yaml": yaml_safe.dump_yaml(mock_goal_document(goal, DRAFT_CVE))})


def _document() -> dict:
    return yaml.safe_load(json.loads(_compliant_answer())["yaml"])


def _answer_without_rq_c1() -> str:
    document = _document()
    document.pop("rq_c1")
    return json.dumps({"kind": "template_draft",
                       "yaml": yaml.safe_dump(document, sort_keys=False)})


def _answer_without_match() -> str:
    document = _document()
    document["rq_c1"].pop("match")
    return json.dumps({"kind": "template_draft",
                       "yaml": yaml.safe_dump(document, sort_keys=False)})


def _draft(services, drafter, tmp_path, **kwargs):
    material = _d097_material(tmp_path)
    return draft_template(
        DRAFT_CVE, provider=drafter, knowledge=services.knowledge.get(DRAFT_CVE),
        source_roots=[material["sources_root"]],
        draft_dir=kwargs.pop("draft_dir", tmp_path / "drafts"),
        controls=kwargs.pop("controls", material["controls"]), **kwargs,
    )


def _case_view(services, case_id=f"{DRAFT_CVE}__vuln"):
    return services.bridge.case_view(services.bridge.assessment_id(case_id))


# --------------------------------------------------------------------------- #
# 1. schema validation happens before any fixture is injected
# --------------------------------------------------------------------------- #
def test_schema_errors_are_named_and_do_not_depend_on_fixtures():
    document = _document()
    assert validate_draft_schema(document, cve_id=DRAFT_CVE) == []

    without_rq = dict(document)
    without_rq.pop("rq_c1")
    errors = validate_draft_schema(without_rq, cve_id=DRAFT_CVE)
    assert len(errors) == 1 and "rq_c1" in errors[0]

    without_match = json.loads(json.dumps(document))
    without_match["rq_c1"].pop("match")
    errors = validate_draft_schema(without_match, cve_id=DRAFT_CVE)
    assert errors == ["rq_c1.match is required (evidence contract)"]

    empty_tokens = json.loads(json.dumps(document))
    empty_tokens["rq_c1"]["product_tokens"] = []
    assert any("product_tokens" in item for item in validate_draft_schema(empty_tokens))

    # schema validation never reads the evaluator's fixtures
    assert "fixtures" not in json.dumps(validate_draft_schema(without_rq))


def test_transport_retries_are_counted_separately_from_schema_repairs(tmp_path, services):
    """D-085 §1: ``transport_retries`` is the provider-layer counter, not the repair."""

    class _RetryingDrafter(MockTemplateDrafter):
        """Mock that also exposes the DeepSeek provider's ``attempts`` instrumentation."""

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.attempts = []

        def complete(self, messages, tools=None, json_mode=False) -> str:
            # one retried transient failure per call, then the successful attempt
            self.attempts.append({"attempt": 1, "retried": True,
                                  "error_kind": "transport_error"})
            self.attempts.append({"attempt": 2, "retried": False})
            return super().complete(messages, tools=tools, json_mode=json_mode)

    single = _draft(services, _RetryingDrafter(), tmp_path / "one")
    assert single["schema_repairs"] == 0
    assert single["transport_retries"] == 1

    repaired = _draft(services, _RetryingDrafter(
        scripted={DRAFT_CVE: [_answer_without_rq_c1(), _compliant_answer()]},
    ), tmp_path / "two")
    assert repaired["schema_repairs"] == 1
    assert repaired["transport_retries"] == 2      # one per provider call, never merged


def test_the_prompt_states_the_mandatory_schema():
    payload = json.loads(build_drafter_messages(DRAFT_CVE, collect_sources(DRAFT_CVE))[1]["content"])
    assert payload["required_top_level"] == ["id", "info", "http", "rq_c1"]
    assert set(payload["required_rq_c1"]) == {
        "check_id", "cve_id", "access_model", "request_class", "assertion",
        "assertion_kind", "match", "product_tokens",
    }
    system = build_drafter_messages(DRAFT_CVE, collect_sources(DRAFT_CVE))[0]["content"]
    assert "rq_c1" in system and "mandatory" in system.lower()


# --------------------------------------------------------------------------- #
# 2. one repair recovers the contract; the unchanged gate then passes
# --------------------------------------------------------------------------- #
def test_one_repair_recovers_a_missing_rq_c1_and_the_gate_passes(tmp_path, services):
    drafter = MockTemplateDrafter(scripted={DRAFT_CVE: [_answer_without_rq_c1(),
                                                        _compliant_answer()]})
    result = _draft(services, drafter, tmp_path)

    assert result["state"] == "drafted", result["reasons"]
    assert result["schema_repairs"] == 1
    assert result["transport_retries"] == 0
    attempts = result["provenance"]["attempts"]
    assert [item["kind"] for item in attempts] == ["initial", "schema_repair"]
    assert attempts[0]["schema_errors"] and "rq_c1" in attempts[0]["schema_errors"][0]
    assert attempts[1]["schema_errors"] == []
    assert attempts[0]["raw_sha256"] != attempts[1]["raw_sha256"]
    assert all(len(item["prompt_sha256"]) == 64 for item in attempts)
    assert all(item["raw_text"] for item in attempts)

    # the repair turn = the original messages + the prior output + the errors only
    assert drafter.calls[1]["kind"] == "schema_repair"
    assert is_schema_repair_turn(drafter.calls[1]["messages"]) is True
    assert is_schema_repair_turn(drafter.calls[0]["messages"]) is False
    repair_messages = drafter.calls[1]["messages"]
    assert repair_messages[-2]["role"] == "assistant"
    assert repair_messages[-2]["content"] == attempts[0]["raw_text"]
    feedback = json.loads(repair_messages[-1]["content"])
    assert feedback["schema_errors"] == attempts[0]["schema_errors"]
    assert feedback["required_top_level"] == ["id", "info", "http", "rq_c1"]
    # no ground truth, no control capture, no fixture path, no verdict in the feedback
    feedback_text = json.dumps(feedback).lower()
    for forbidden in ("__vuln", "__fixed", "not applicable", "unresolved", "4.7.2",
                      "fixtures", "control capture", "sha256"):
        assert forbidden not in feedback_text, forbidden

    # the gate runs on the FINAL artifact written after the repair (unchanged gate)
    draft = load_draft(Path(result["written"]["draft"]["path"]))
    assert draft["sha256"] == result["written"]["draft"]["sha256"]
    assert draft["document"]["rq_c1"]["check_id"] == DRAFT_CHECK
    gate = gate_draft(draft, cve_id=DRAFT_CVE, knowledge=services.knowledge.get(DRAFT_CVE),
                      case_view=_case_view(services))
    assert gate["verdict"] == "passed", gate["reasons"]


def test_the_repair_reaches_the_gate_through_the_assess_path(tmp_path, services):
    """End-to-end (offline): the model's first answer is repaired, then gated/scheduled."""
    drafter = MockTemplateDrafter(scripted={DRAFT_CVE: [_answer_without_rq_c1(),
                                                        _compliant_answer()]})
    material = _d097_material(tmp_path)
    args = _args(tmp_path, cve=DRAFT_CVE, case_id=None, tools="on",
                 draft_fixture_dir=str(_draft_fixture_dir(tmp_path)),
                 draft_sources_root=material["sources_root"],
                 validation_controls_dir=material["controls_dir"],
                 run_id="test-phase24-repair-e2e")
    responses = {
        f"GET {URL}/": _capture_response(VULN_CAPTURE),
        f"GET {URL}/?rest_route=/": _capture_response(REST_CAPTURE),
    }
    report = _run_assess(services, args, [DRAFT_CHECK, "probe_rest_root"],
                         responses=responses, drafter=drafter)

    trace = report["nuclei_trace"]
    research = report["draft_research"]
    assert research["state"] == "drafted", research.get("reasons")
    assert research["schema_repairs"] == 1
    assert research["transport_retries"] == 0
    assert [item["kind"] for item in research["draft_attempts"]] == ["initial", "schema_repair"]
    assert trace["draft"]["gate"]["verdict"] == "passed", trace["draft"]["gate"]["reasons"]
    assert trace["scheduled"]["nuclei_scheduled"] is True
    assert trace["candidate"]["source"] == "draft-gate"
    assert trace["candidate"]["template_origin"] == "model"
    # the repair did not fabricate the contract: the fields are the model's own
    version = next(item for item in report["version_claims"] if item["check_id"] == DRAFT_CHECK)
    assert version["value"] == "True" and version["version"] == "4.7.1"
    # only one repair turn was spent (initial + repair = 2 model calls)
    assert [call["kind"] for call in drafter.calls] == ["initial", "schema_repair"]


# --------------------------------------------------------------------------- #
# 3. an exhausted repair stays pending; a valid model pending is kept
# --------------------------------------------------------------------------- #
def test_a_repair_that_is_still_invalid_keeps_the_branch_pending(tmp_path, services):
    drafter = MockTemplateDrafter(scripted={DRAFT_CVE: [_answer_without_rq_c1(),
                                                        _answer_without_match()]})
    result = _draft(services, drafter, tmp_path)

    assert result["state"] == "pending"
    assert result["document"] is None
    assert result["written"] == {}
    assert result["schema_repairs"] == MAX_SCHEMA_REPAIRS == 1
    assert len(drafter.calls) == 2, "exactly one repair pass, never a second one"
    assert any("still invalid after 1 schema repair" in reason for reason in result["reasons"])
    assert any("rq_c1.match is required" in reason for reason in result["reasons"])
    attempts = result["provenance"]["attempts"]
    assert len(attempts) == 2
    assert attempts[-1]["state"] == "schema_error_exhausted"
    # nothing was written to the run's draft directory
    assert not list((tmp_path / "drafts").glob("*.yaml"))


def test_an_exhausted_repair_keeps_the_assess_branch_pending(tmp_path, services):
    """The D-083 outcome (contract missing) no longer crashes the run: it is pending."""
    drafter = MockTemplateDrafter(scripted={DRAFT_CVE: [_answer_without_rq_c1(),
                                                        _answer_without_rq_c1()]})
    material = _d097_material(tmp_path)
    args = _args(tmp_path, cve=DRAFT_CVE, case_id=None, tools="on",
                 draft_sources_root=material["sources_root"],
                 validation_controls_dir=material["controls_dir"],
                 run_id="test-phase24-repair-exhausted")
    report = _run_assess(services, args, [], drafter=drafter)

    research = report["draft_research"]
    assert research["state"] == "pending"
    assert research["schema_repairs"] == 1
    assert any("rq_c1" in reason for reason in research["reasons"])
    assert [item["kind"] for item in research["draft_attempts"]] == ["initial", "schema_repair"]
    assert report["ok"] is True
    trace = report["nuclei_trace"]
    assert trace["scheduled"]["nuclei_scheduled"] is False
    assert trace["draft"]["gate"]["verdict"] == "pending"
    assert not any(str(item).startswith("draft_") for item in report["tool_sequence"])


def test_a_valid_model_pending_is_kept_without_any_repair(tmp_path, services):
    reason = ("the stored advisory describes an authenticated file-upload impact; no "
              "unauthenticated read-only HTTP check is in D-067 scope")
    drafter = MockTemplateDrafter(pending={DRAFT_CVE: reason})
    result = _draft(services, drafter, tmp_path)

    assert result["state"] == "pending"
    assert result["reasons"] == [reason]
    assert result["schema_repairs"] == 0
    assert result["transport_retries"] == 0
    assert result["document"] is None
    assert len(drafter.calls) == 1 and drafter.calls[0]["kind"] == "initial"
    assert result["provenance"]["attempts"][0]["parse_state"] == "pending"


def test_a_valid_model_pending_is_kept_through_the_assess_path(tmp_path, services):
    reason = "no unauthenticated read-only check is described by the stored sources"
    material = _d097_material(tmp_path)
    args = _args(tmp_path, cve=DRAFT_CVE, case_id=None, tools="on",
                 draft_sources_root=material["sources_root"],
                 validation_controls_dir=material["controls_dir"],
                 run_id="test-phase24-model-pending")
    report = _run_assess(services, args, [], drafter=MockTemplateDrafter(pending={DRAFT_CVE: reason}))

    research = report["draft_research"]
    assert research["state"] == "pending"
    assert research["reasons"] == [reason]
    assert research["schema_repairs"] == 0
    assert report["ok"] is True
    assert report["nuclei_trace"]["scheduled"]["nuclei_scheduled"] is False


# --------------------------------------------------------------------------- #
# 4. synthetic identity (D-085 §2)
# --------------------------------------------------------------------------- #
def test_the_synthetic_view_has_no_identity_family_placeholder(services):
    view = cli._synthetic_case_view(services, DRAFT_CVE, URL)
    assert view["cve_id"] == DRAFT_CVE
    assert view["identity_family"] is None          # no borrowed "public-snapshot" family
    assert view["identity_tokens"]                  # CPE still says WHICH product to look for
    assert view["_source"].startswith("CVE knowledge")


def test_url_plus_cve_identifies_the_product_and_version_from_http_evidence(tmp_path, services):
    """D-083 finding 2: without ``--case-id`` B used to be Unknown because of the family."""
    args = _args(tmp_path, cve=DRAFT_CVE, case_id=None, tools="off",
                 run_id="test-phase24-identity")
    responses = {f"GET {URL}/": _capture_response(VULN_CAPTURE)}
    report = _run_assess(services, args, ["observe_wp_generator"], responses=responses)

    assert report["case_metadata_source"] == "synthetic-url-cve"
    assert report["case_id"].startswith("input-")
    claim = next(item for item in report["version_claims"]
                 if item["check_id"] == "observe_wp_generator")
    assert claim["acceptance"] == "accepted"
    assert claim["value"] == "True" and claim["version"] == "4.7.1"
    assert claim["raw_refs"] and claim["raw_hashes"]
    assert report["B"] == "True"
    assert "product_identified=True" in report["reason"]


def _identity_case(services, tokens):
    view = cli._synthetic_case_view(services, DRAFT_CVE, URL)
    view = dict(view)
    view["identity_tokens"] = list(tokens)
    return view


def _fusion_with_evidence(services, case, *, identity_text, version="4.7.1"):
    """Run the frozen ``methods.fusion`` on the synthetic case + one HTTP observation."""
    observation = {
        "probe_id": "observe_wp_generator",
        "condition_id": "p_version_observed",
        "kind": "build",
        "validation_status": "verified",
        "observed": True,
        "artifact_ref": "test fixture capture (offline)",
        "version": version,
        "version_status": "observed",
        "identity_text": identity_text,
        "predicate_value": True,
        "predicate_reason": "accepted HTTP observation",
    }
    context = v1_methods.Context(
        services.ctx.mapping, services.ctx.snapshot, services.ctx.advisory_ranges,
        {case["case_id"]: {"observations": [observation], "unobserved": []}},
        {case["case_id"]: dict(case)},
        services.ctx.patch_ranges, services.ctx.nuclei_scan,
        nuclei_scan_version=services.ctx.nuclei_scan_version,
    )
    return v1_methods.fusion(case, context)


def test_no_identity_token_means_the_target_is_not_identified(services):
    case = _identity_case(services, tokens=[])
    result = _fusion_with_evidence(services, case, identity_text='content="WordPress 4.7.1"')
    assert result["evidence"]["e5"]["identified"] is False
    assert result["evidence"]["B"] is not True
    assert result["prediction"] == "Unknown"


def test_a_wrong_product_token_does_not_identify_the_target(services):
    case = _identity_case(services, tokens=["drupal"])
    result = _fusion_with_evidence(services, case, identity_text='content="WordPress 4.7.1"')
    assert result["evidence"]["e5"]["identified"] is False
    assert result["evidence"]["B"] is not True
    assert result["prediction"] == "Unknown"


def test_the_matching_product_token_identifies_the_observed_build(services):
    case = _identity_case(services, tokens=["wordpress"])
    result = _fusion_with_evidence(services, case, identity_text='content="WordPress 4.7.1"')
    assert result["evidence"]["e5"]["identified"] is True
    assert result["evidence"]["e5"]["version"] == "4.7.1"
    assert result["evidence"]["B"] is True
