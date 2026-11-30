"""Phase 49 — the two fixes from the 2026-11-23 targeted measure (OFFLINE).

Two defects were measured on the D-105/D-106 targeted re-measure
(``arm-u/benchmark-n63/offline-review/TARGETED-MEASURE-D105-D106-2026-11-23.md``):

1. **§4.1 — the generation funnel contradicted the draft record.** The coordinator
   works on its own copy of the catalog plan (``dict(nuclei_plan)``) and records
   ``generation_trigger`` on that copy, while ``cli.py`` built the funnel from the
   pre-run dict.  All four CVE-2019-6340 reports therefore said
   ``generation_funnel.applies=false / not_applicable`` while ``draft_research`` in
   the *same* report said ``branch=model-research-condition``, ``state=drafted``
   (4 real model calls, 4 drafts).  Fixed at both ends: the report reads the plan
   the run used, and the funnel falls back to the trigger echoed on the draft
   record.  On the ``approved`` branch the funnel is also scoped to the generated
   *condition candidate*, never to the pinned template that keeps its schedule.

2. **§5.1 — the excerpt hid the decisive token of a prose probe.** The frozen
   mapping declares ``probe_comment_form`` (CVE-2015-3440) in *prose*
   (``interpret.true_when``: "…'commentform' hoặc textarea[name=comment]"), so
   ``_anchor_patterns`` has no pattern to place a signal window on and the view is
   the 8,000-char head.  The token sits at byte 78,574 of an 81,417-byte body (D-105
   control capture).  Fixed with a **bounded per-(CVE, check) budget** declared in
   ``config/excerpt-budgets.json`` — the global default and the anchor windows are
   unchanged.  At the time of that round this did **not** make CVE-2015-3440
   decidable: ``p_content_column_is_text_64k`` was still ``observable: false`` in
   the frozen mapping.  That separate mapping decision is D-107 (2026-11-23), which
   added and then promoted the bounded comment probe — see
   ``tests/test_phase50_3440_content_column.py``; nothing in *this* file depends on
   that condition's status.

Offline only: mock providers, ``FakeTransport``, synthetic funnel records, the
committed D-105 control capture.  No API, lab, SSH, docker, nuclei, benchmark.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
from pathlib import Path

import pytest

import cli
from adapters.live import (
    DEFAULT_MAX_CHARS,
    EXCERPT_BUDGETS_PATH,
    MAX_EXCERPT_CHARS_CEILING,
    LiveAdapter,
    load_excerpt_budgets,
)
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter
from runtime.generation_funnel import build_generation_funnel
from runtime.raw_manifest import RawManifest
from runtime.template_research import DRAFTER_ROLE, MockTemplateDrafter
from runtime.transport import FakeTransport

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

URL = "http://127.0.0.1:8830"
CVE_6340 = "CVE-2019-6340"
CASE_6340 = "CVE-2019-6340__rest_on_869"
PINNED_6340 = "nuclei_2019_6340"
JSONAPI_CONDITION = "p_jsonapi_route_on"

CVE_3440 = "CVE-2015-3440"
CASE_3440 = "CVE-2015-3440__vuln"
CHECK_COMMENT_FORM = "probe_comment_form"
COMMENT_FORM_BUDGET = 96000

CONTROLS_D105 = (FUSION_ROOT / "arm-u" / "benchmark-n63" / "offline-review"
                 / "controls-d105" / "captures" / CVE_3440)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _args(tmp_path, **overrides) -> argparse.Namespace:
    values = dict(
        url=URL, cve=CVE_6340, provider="mock", transport="fake",
        tools="on", allow_native_tools=False, nuclei_binary=None, wpscan_binary=None,
        case_id=CASE_6340, fake_responses=None, run_id="test-phase49",
        out=str(tmp_path / "run"), config=str(cli.DEFAULT_CONFIG), timeout=5.0,
        draft_fixture_dir=None, draft_sources_root=None,
        validation_controls_dir=None, draft_surfaces_root=None, generation="on",
    )
    values.update(overrides)
    return argparse.Namespace(**values)


def _run_assess(tmp_path, **overrides) -> dict:
    """One offline assessment (mock providers, fake transport, no target contact)."""
    args = _args(tmp_path, **overrides)
    system = cli.Services(raw_manifest=cli.RawManifest(args.run_id))
    contracts = cli._assess_contracts(system, True)
    providers = {"coordinator": MockProvider("coordinator"),
                 "verifier": MockProvider("verifier")}
    for role in ("recon", "nuclei", "specialist"):
        providers[role] = MockContractInterpreter(role, contracts)
    providers[DRAFTER_ROLE] = MockTemplateDrafter()
    with contextlib.redirect_stdout(io.StringIO()):
        return cli._run_assess(args, providers=providers,
                               transport=FakeTransport(responses={}))


def _live_adapter(services, tmp_path, case_id, response, *, budgets=None):
    manifest = RawManifest("phase49-live", repo_root=REPO)
    loaded = load_excerpt_budgets()
    return LiveAdapter(
        bridge=services.bridge,
        knowledge=services.knowledge,
        transport=FakeTransport(default_response=response),
        target_config={case_id: {"base_url": URL}},
        raw_dir=tmp_path / "raw",
        raw_manifest=manifest,
        evidence_contracts=services.live_contracts,
        repo_root=REPO,
        excerpt_budgets=(loaded["budgets"] if budgets is None else budgets),
        excerpt_budgets_meta=loaded["meta"],
    )


def _html_response(path: Path) -> dict:
    return {"status": 200, "reason": "OK",
            "headers": {"Content-Type": "text/html; charset=UTF-8"},
            "body": path.read_bytes()}


def _draft_record(**overrides) -> dict:
    """A ``draft_research`` record as the coordinator writes it (D-106 branch)."""
    record = {
        "kind": "draft_research",
        "cve_id": CVE_6340,
        "branch": "model-research-condition",
        "condition": JSONAPI_CONDITION,
        "state": "drafted",
        "reasons": [],
        "source_sufficient": True,
        "has_cve_description": True,
        "has_supported_observation": True,
        "generation_trigger": {
            "branch": "approved-pending-condition",
            "decision": "D-106",
            "condition": JSONAPI_CONDITION,
            "candidates": ["p_rest_module_on", JSONAPI_CONDITION],
            "blocked_by_existing_check": [],
            "surfaces": ["drupal8_jsonapi_collection_route"],
            "state": "drafted",
            "published": False,
        },
        "schema_repairs": 0,
        "transport_retries": 0,
        "draft_attempts": [{"attempt": 1, "kind": "initial", "state": "drafted",
                            "parse_state": "drafted", "schema_errors": []}],
        "provenance": {"source_sufficient": True, "schema_errors": []},
    }
    record.update(overrides)
    return record


# --------------------------------------------------------------------------- #
# Fix 1 (a) — an approved-condition generation that drafts IS applicable
# --------------------------------------------------------------------------- #
def test_an_approved_case_that_drafts_reports_applies_true_not_not_applicable(
        tmp_path, monkeypatch):
    """The measured 6340 shape: a real model call + draft, reported as a branch.

    Before the fix this report said ``applies: false`` / ``terminal_state:
    not_applicable`` while ``draft_research`` in the same report recorded
    ``model-research-condition`` + ``drafted`` (4/4 cases of the targeted measure).

    2026-11-24 status note: the frozen mapping now carries ``probe_jsonapi_route``
    as ``verified`` (D-105 protocol amendment), so D-106 clause (c) closes this
    generation branch for the real 6340 packet — ``test_the_real_mapping_now_closes_
    the_6340_generation_branch`` pins that.  This test pins the REPORTING path for
    the shape it was written for, so it restores the pre-amendment "cannot decide"
    status for one probe for the duration of the run (documented simulation; the
    frozen mapping file is not touched).
    """
    import runtime.coordinator as coordinator_module

    original = coordinator_module.Coordinator._probe_can_decide

    def pre_amendment(contract):
        if (contract or {}).get("check_id") == "probe_jsonapi_route":
            return False
        return original(contract)

    monkeypatch.setattr(coordinator_module.Coordinator, "_probe_can_decide",
                        staticmethod(pre_amendment))
    report = _run_assess(tmp_path)

    research = report["draft_research"]
    assert research is not None
    assert research["branch"] == "model-research-condition"
    assert research["state"] == "drafted"
    # the surface the drafter was aimed at carries the per-surface JSON:API media
    # type through the loader into the payload (the 406 root cause, 2026-11-23).
    assert research["condition"] == JSONAPI_CONDITION
    sent = research["observation_goal"]["surfaces"][0]
    assert sent["surface_id"] == "drupal8_jsonapi_collection_route"
    assert sent["accept"] == "application/vnd.api+json"

    funnel = report["generation_funnel"]
    assert funnel["applies"] is True
    assert funnel["catalog_status"] == "approved"
    assert funnel["terminal_state"] != "not_applicable"
    assert funnel["stages"]["missing"] is False
    assert funnel["detail"]["branch"] == "approved-pending-condition"
    assert funnel["detail"]["generation_trigger"]["condition"] == JSONAPI_CONDITION
    # the model really ran and really emitted a document
    assert funnel["stages"]["model_called"] is True
    assert funnel["stages"]["draft_emitted"] is True
    assert funnel["stages"]["schema_valid"] is True

    # the funnel is scoped to the drafted candidate, never to the pinned template
    # that keeps its own schedule (D-106) and contributes an unrelated Unknown claim.
    assert funnel["detail"]["check_id"] != PINNED_6340
    assert funnel["detail"]["check_id"] == report["nuclei_trace"]["draft"]["check_id"]

    # the chain stops where it actually stopped: the offline gate needs a control
    # pair (lab work), so nothing was admitted/dispatched and no claim follows.
    gate_passed = report["nuclei_trace"]["draft"]["gate"]["verdict"] == "passed"
    if not gate_passed:
        assert funnel["terminal_state"] == "validation_rejected"
        assert funnel["stages"]["validation_rejected"] is True
        assert funnel["reason_tag"] in ("missing_fixture", "controls_unavailable")
    else:
        assert funnel["terminal_state"] in ("admitted", "admission_rejected", "not_dispatched")


def test_the_real_mapping_now_closes_the_6340_generation_branch(tmp_path):
    """2026-11-24: a verified mapping check supersedes generation for this condition.

    `probe_jsonapi_route` is `verified` after the CVE-2019-6340 amendment, so D-106
    clause (c) sees a DECIDING check and no branch opens: no draft, no model call.
    The funnel must record the closed branch with its own reason, not "not_applicable"
    by accident.
    """
    report = _run_assess(tmp_path, run_id="test-phase49-closed")

    assert report["draft_research"] is None
    funnel = report["generation_funnel"]
    assert funnel["applies"] is False
    assert funnel["catalog_status"] == "approved"
    assert funnel["stages"]["model_called"] is False
    assert funnel["stages"]["draft_emitted"] is False
    # the report is consistent (the pre-fix contradiction was applies:false while
    # draft_research reported `drafted`); the closed branch carries its own note
    assert funnel["terminal_state"] == "not_applicable"
    assert "no D-106 condition trigger applies" in funnel["detail"]["note"]
    # the approved entry keeps its pinned template/schedule regardless
    assert report["nuclei_trace"]["scheduled"]["nuclei_scheduled"] is True


def test_a_pre_run_plan_still_reports_the_branch_the_draft_record_proves():
    """Root cause guard: the record the funnel already receives carries the trigger.

    A caller that hands over the *pre-run* plan (no ``generation_trigger``, the
    ``cli.py`` behaviour before this fix) must still report the branch that ran —
    the two blocks of one report may never contradict each other.
    """
    funnel = build_generation_funnel(
        cve_id=CVE_6340, catalog_status="approved", generation_enabled=True,
        plan={"status": "approved"},           # pre-run plan: no run-time key
        draft_research=_draft_record(),
    )
    assert funnel["applies"] is True
    assert funnel["detail"]["generation_trigger_source"] == "draft_research"
    assert funnel["detail"]["generation_trigger"]["condition"] == JSONAPI_CONDITION
    assert funnel["stages"]["model_called"] is True
    assert funnel["stages"]["draft_emitted"] is True

    # and when neither the plan nor the record carries a trigger, the historical
    # `not_applicable` answer is unchanged (no branch is invented)
    none = build_generation_funnel(
        cve_id=CVE_6340, catalog_status="approved", generation_enabled=True,
        plan={"status": "approved"},
        draft_research={"state": "pending", "source_sufficient": True},
    )
    assert none["applies"] is False
    assert none["terminal_state"] == "not_applicable"
    assert "generation_trigger_source" not in none["detail"]


def test_an_admitted_and_dispatched_condition_candidate_reports_its_own_stages():
    check = "draft_2019_6340_jsonapi"
    plan = {
        "status": "approved",
        "generation_trigger": {"branch": "approved-pending-condition",
                               "condition": JSONAPI_CONDITION,
                               "state": "drafted", "published": True},
        "condition_draft": {
            "scheduled_check": check,
            "scheduled": False,
            "admission": {"state": "admitted", "admission_id": "adm-6340", "blockers": []},
            "draft_execution": {"reason": "published as an additive recon contract"},
        },
    }
    trace = {
        "draft": {"check_id": check, "sha256": "a" * 64,
                  "gate": {"verdict": "passed", "checks": ["schema"], "reasons": []},
                  "attestation": {"trusted": True, "claim_kind": "condition"}},
        "scheduled": {"check_id": PINNED_6340, "nuclei_scheduled": True},
        "called": {"called": True, "checks": [check], "dispatched": True,
                   "dispatched_checks": [check]},
        "planner_chose": {"chosen": True, "checks": [check]},
    }
    steps = [{"check_id": check,
              "claims": [{"value": "True", "acceptance": "accepted",
                          "reason": "the JSON:API entry point answered 200"}]}]
    funnel = build_generation_funnel(
        cve_id=CVE_6340, catalog_status="approved", generation_enabled=True,
        plan=plan, draft_research=_draft_record(), nuclei_trace=trace, steps=steps,
    )
    assert funnel["applies"] is True
    assert funnel["detail"]["generation_trigger_source"] == "plan"
    assert funnel["detail"]["check_id"] == check
    for stage in ("model_called", "draft_emitted", "schema_valid",
                  "validation_passed", "admitted", "executed", "claim_accepted"):
        assert funnel["stages"][stage] is True, stage
    assert funnel["terminal_state"] == "claim_accepted"
    assert funnel["detail"]["admission_state"] == "admitted"


def test_a_dispatched_pinned_template_is_not_credited_to_the_generated_candidate():
    """D-106: the approved entry keeps its schedule — that is not the draft's dispatch."""
    check = "draft_2019_6340_jsonapi"
    plan = {
        "status": "approved",
        "generation_trigger": {"branch": "approved-pending-condition",
                               "condition": JSONAPI_CONDITION},
        "condition_draft": {"scheduled_check": check, "scheduled": False,
                            "draft_execution": {"reason": "no trusted control set -> pending"}},
    }
    trace = {
        "draft": {"check_id": check, "sha256": "b" * 64,
                  "gate": {"verdict": "passed", "checks": ["schema"], "reasons": []},
                  "attestation": {"trusted": False, "claim_kind": "condition"}},
        # the *pinned* template is the thing that was scheduled, chosen and called
        "scheduled": {"check_id": PINNED_6340, "nuclei_scheduled": True},
        "called": {"called": True, "checks": [PINNED_6340], "dispatched": True,
                   "dispatched_checks": [PINNED_6340]},
        "planner_chose": {"chosen": True, "checks": [PINNED_6340]},
    }
    steps = [{"check_id": PINNED_6340,
              "claims": [{"value": "Unknown", "acceptance": "accepted",
                          "reason": "pinned template no-match stays one-sided"}]}]
    funnel = build_generation_funnel(
        cve_id=CVE_6340, catalog_status="approved", generation_enabled=True,
        plan=plan, draft_research=_draft_record(), nuclei_trace=trace, steps=steps,
    )
    assert funnel["detail"]["check_id"] == check
    assert funnel["stages"]["validation_passed"] is True
    assert funnel["stages"]["admitted"] is False
    assert funnel["stages"]["executed"] is False
    assert funnel["stages"]["claim_accepted"] is False
    assert funnel["stages"]["claim_unknown"] is False
    assert funnel["terminal_state"] == "not_dispatched"
    assert "control set" in (funnel["reason"] or "")


# --------------------------------------------------------------------------- #
# Fix 2 — the bounded per-(CVE, check) excerpt budget
# --------------------------------------------------------------------------- #
def test_the_comment_form_budget_is_declared_bounded_and_justified():
    loaded = load_excerpt_budgets()
    assert loaded["meta"]["loaded"] is True
    assert loaded["meta"]["schema"] == "fusion-v2/excerpt-budgets-1"
    assert loaded["meta"]["sha256"]
    # D-113 (2026-11-26) added the authenticated 7602 session-probe budget; the
    # D-105 3440 comment-form budget is unchanged.
    assert loaded["budgets"] == {
        (CVE_3440, CHECK_COMMENT_FORM): COMMENT_FORM_BUDGET,
        ("CVE-2018-7602", "probe_authenticated_session"): 16000,
    }
    document = json.loads(EXCERPT_BUDGETS_PATH.read_text(encoding="utf-8"))
    entry = document["budgets"][0]
    assert entry["max_chars"] > DEFAULT_MAX_CHARS           # widens, never narrows
    assert entry["max_chars"] <= MAX_EXCERPT_CHARS_CEILING  # still bounded
    rationale = entry["rationale"]
    rationale = rationale if isinstance(rationale, str) else " ".join(rationale)
    assert "commentform" in rationale and "78,574" in rationale


def test_the_declared_budget_puts_the_comment_form_token_in_the_view(services, tmp_path):
    """The control capture that validated the check now fits the view it is judged on."""
    capture = CONTROLS_D105 / "01-comments-open" / "response.body"
    assert capture.exists(), "the D-105 control capture is committed evidence"
    body = capture.read_bytes()
    assert len(body) > DEFAULT_MAX_CHARS
    assert body.find(b"commentform") > DEFAULT_MAX_CHARS   # past the global head

    adapter = _live_adapter(services, tmp_path, CASE_3440, _html_response(capture))
    outcome = adapter.lookup(services.bridge.assessment_id(CASE_3440), CHECK_COMMENT_FORM)
    record = outcome["records"][0]
    assert outcome["status"] == "ok"
    assert record["excerpt_max_chars"] == COMMENT_FORM_BUDGET
    assert "commentform" in record["excerpt"]
    assert 'name="comment"' in record["excerpt"]
    assert record["truncated"] is False                    # the whole page is the view
    assert record["coverage_incomplete"] is False
    # the raw artifact is still the evidence; the view is traceable to it
    assert Path(record["artifact_ref"]).exists()
    assert record["excerpt_length"] > DEFAULT_MAX_CHARS


def test_the_negated_control_stays_fully_visible_too(services, tmp_path):
    """Comments closed: the absence is real (no truncation) — never a false absence."""
    capture = CONTROLS_D105 / "02-comments-closed" / "response.body"
    assert capture.exists()
    body = capture.read_bytes()
    assert b"commentform" not in body
    adapter = _live_adapter(services, tmp_path, CASE_3440, _html_response(capture))
    record = adapter.lookup(services.bridge.assessment_id(CASE_3440),
                            CHECK_COMMENT_FORM)["records"][0]
    assert record["truncated"] is False
    assert "commentform" not in record["excerpt"]
    assert "Comments are closed" in record["excerpt"]


def test_every_other_probe_keeps_the_global_cap(services, tmp_path):
    capture = CONTROLS_D105 / "01-comments-open" / "response.body"
    adapter = _live_adapter(services, tmp_path, CASE_3440, _html_response(capture))
    # same CVE, another probe; another CVE, same probe id
    assert adapter.excerpt_max_chars(CVE_3440, "observe_wp_generator") == DEFAULT_MAX_CHARS
    assert adapter.excerpt_max_chars("CVE-2020-12625", CHECK_COMMENT_FORM) == DEFAULT_MAX_CHARS
    record = adapter.lookup(services.bridge.assessment_id(CASE_3440),
                            "observe_wp_generator")["records"][0]
    # the un-budgeted view is exactly the historical one: 8,000-char head, truncated
    assert record["excerpt_max_chars"] == DEFAULT_MAX_CHARS
    assert record["truncated"] is True
    assert "commentform" not in record["excerpt"]
    assert "excerpt truncated" in record["excerpt"]


def test_without_the_declaration_the_view_is_unchanged(services, tmp_path):
    """No declared budget -> the historical 8,000-char head (the fix is not global)."""
    capture = CONTROLS_D105 / "01-comments-open" / "response.body"
    adapter = _live_adapter(services, tmp_path, CASE_3440, _html_response(capture),
                            budgets={})
    assert adapter.excerpt_max_chars(CVE_3440, CHECK_COMMENT_FORM) == DEFAULT_MAX_CHARS
    record = adapter.lookup(services.bridge.assessment_id(CASE_3440),
                            CHECK_COMMENT_FORM)["records"][0]
    assert record["excerpt_max_chars"] == DEFAULT_MAX_CHARS
    assert record["truncated"] is True
    assert "commentform" not in record["excerpt"]


@pytest.mark.parametrize("document, message", [
    ({"schema": "fusion-v2/excerpt-budgets-1", "budgets": [
        {"cve_id": CVE_3440, "check_id": CHECK_COMMENT_FORM, "max_chars": 4000,
         "rationale": "narrower"}]}, "may only widen"),
    ({"schema": "fusion-v2/excerpt-budgets-1", "budgets": [
        {"cve_id": CVE_3440, "check_id": CHECK_COMMENT_FORM,
         "max_chars": MAX_EXCERPT_CHARS_CEILING + 1, "rationale": "too big"}]}, "ceiling"),
    ({"schema": "fusion-v2/excerpt-budgets-1", "budgets": [
        {"cve_id": CVE_3440, "check_id": CHECK_COMMENT_FORM, "max_chars": 9000}]},
     "needs a rationale"),
    ({"schema": "fusion-v2/excerpt-budgets-1", "budgets": [
        {"cve_id": CVE_3440, "check_id": CHECK_COMMENT_FORM, "max_chars": 9000,
         "rationale": "x", "max_char": 9000}]}, "unknown excerpt budget key"),
    ({"schema": "fusion-v2/excerpt-budgets-1", "budgets": [
        {"cve_id": CVE_3440, "check_id": CHECK_COMMENT_FORM, "max_chars": 9000,
         "rationale": "x"},
        {"cve_id": CVE_3440, "check_id": CHECK_COMMENT_FORM, "max_chars": 12000,
         "rationale": "y"}]}, "duplicate"),
    ({"schema": "fusion-v2/wrong-schema", "budgets": []}, "schema"),
])
def test_the_budget_loader_rejects_a_widening_typo(tmp_path, document, message):
    path = tmp_path / "excerpt-budgets.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ValueError) as excinfo:
        load_excerpt_budgets(path)
    assert message in str(excinfo.value)


def test_a_missing_budget_file_means_no_overrides(tmp_path):
    loaded = load_excerpt_budgets(tmp_path / "absent.json")
    assert loaded["budgets"] == {}
    assert loaded["meta"]["loaded"] is False
    assert loaded["meta"]["n"] == 0
    assert DEFAULT_MAX_CHARS == 8000
