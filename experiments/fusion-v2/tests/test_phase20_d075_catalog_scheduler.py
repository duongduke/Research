"""Phase 20 — D-075 offline: catalog -> scheduler -> draft -> gate -> dispatch -> verdict.

Everything here is offline: mock providers, a deterministic fake transport replaying
**saved** captures, the saved V12 nuclei fixture, and a YAML draft authored by hand
(no model).  No socket, no nuclei/WPScan binary, no DeepSeek call and no lab state.

Coverage (spec §1-§4):
  (1) catalog: 32 cohort entries, counts 1 approved / 18 out_of_scope / 13 missing
      at the D-075 milestone (D-091/D-092 corrected it to 17/2/13 in chunk 2; the
      assertions below are the current catalog, and the out-of-scope example is 7602);
  (2) branch A (approved): CVE-2021-24917 -> nuclei_24917 scheduled + called ->
      verifier -> Applicable / NA-a, with `nuclei_called` separate from
      `nuclei_scheduled`;
  (3) branch B (missing + valid draft): CVE-2017-1001000 version draft -> gate
      passed on positive + control capture -> executed -> p_version_observed;
  (4) branch B (missing + pending draft): CVE-2023-5798 -> gate refuses (auth /
      impact probe) -> pending + reasons, no crash;
  (5) out_of_scope: CVE-2018-7602 -> reason recorded, no candidate;
  (6) no_match: 24917 fixed -> template ran, claim Unknown (never False).
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
from pathlib import Path

import pytest
import yaml

import cli
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter
from runtime.nuclei_catalog import (
    STATUS_APPROVED,
    STATUS_MISSING,
    STATUS_OUT_OF_SCOPE,
    build_nuclei_plan,
    classify,
    load_catalog,
    lookup,
)
from runtime.template_draft import (
    DEFAULT_DRAFTS_DIR,
    evaluate_match,
    gate_draft,
    load_draft,
    parse_capture,
    with_draft_contracts,
)
from runtime.transport import FakeTransport

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
URL = "http://127.0.0.1:8830"

DRAFTS_DIR = FUSION_ROOT / "config" / "template-drafts"
FIXTURES = DRAFTS_DIR / "fixtures"
LIVE_RUNS = FUSION_ROOT / "arm-u" / "benchmark-n63" / "fusion-v2-live" / "runs"
VULN_CAPTURE = FIXTURES / "CVE-2017-1001000__vuln__observe_wp_generator-0.txt"
CONTROL_CAPTURE = FIXTURES / "CVE-2017-1001000__fixed__observe_wp_generator-0.txt"
REST_CAPTURE = LIVE_RUNS / "q7r" / "raw" / "asm-f6ef15054786099fd5502488" / "probe_rest_root-0.txt"

NUCLEI_CHECK = "nuclei_24917"
WPSCAN_CHECK = "wpscan_24917_version"
DRAFT_CHECK = "draft_2017_1001000_version"
REDIRECT_CHECK = "probe_secret_login_redirect"

COHORT = "experiments/methods/data/cases.json"


def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


#: frozen anchors — this milestone must not move any of them
ANCHORS = {
    "notes/collector-mapping-30cve.md":
        "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d",
    "experiments/fusion-v2/config/evidence-contracts.json":
        "d4f691c4107fda8ef47ada61cf7210319e115eead7ba7d7186c0bf58a0d726ab",
    "experiments/fusion-v2/config/evidence-contracts-live.json":
        "82f7f7e74c995ee26db1f2ad92da12d0286f50203351aac82e04d370734261bd",
    # D-092 (2026-11-15) amended the overlay: 17 checks (14 impact_confirmed, the two
    # existing config/reachability assertions and 24917).  D-094 (2026-11-17) tightened
    # the 25213 upload-success witness and moved its G7 status to pending; the freeze
    # chunk rebuilds the campaign manifest for this hash.  D-103 (2026-11-20) moved
    # 6553 to impact_confirmed on the derived impact artifact (one `id`).
    # D-104 (2026-11-22) promoted 6553's impact validation_status pending -> verified.
    # D-109 (2026-11-24): CVE-2019-6340's nuclei check + probe addition now pin the
    # DERIVED hal_json template (same body/matcher, + Content-Type/Accept
    # application/hal+json); the pinned hash moved, every other check is untouched.
    "experiments/fusion-v2/config/evidence-contracts-nuclei.json":
        "70d157b73b2b9451dbc693a91286bc9fee63e57c004babf8cb74aa4662e94cf0",
    "experiments/methods/nuclei/templates/CVE-2021-24917.yaml":
        "284256028761e20c97bad3ab670e6f1bd3d9e2a66cc4f897f2114fa467b6cd21",
    "experiments/fusion-v2/arm-u/benchmark-n63/freeze-manifest-n63-2026-11-09.json":
        "0728dc9efffb2db1eddaadc8b5eeb221619af9a83a6a8e8387a61c726270b551",
}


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


class _StopPlanner(MockProvider):
    """Planner that always stops (used to prove scheduled != called)."""

    role = "coordinator"

    def _coordinator(self, ctx: dict) -> dict:
        return {"kind": "plan", "stop": True, "stop_reason": "stop-before-tools"}


def _args(tmp_path, **overrides) -> argparse.Namespace:
    values = dict(
        url=URL, cve="CVE-2021-24917", provider="mock", transport="fake",
        tools="on", allow_native_tools=False, nuclei_binary=None, wpscan_binary=None,
        case_id=None, fake_responses=None, run_id="test-d075",
        out=str(tmp_path / "run"), config=str(cli.DEFAULT_CONFIG), timeout=5.0,
        # D-082 §2: fixture drafts are opt-in offline material; the runtime no
        # longer reads config/template-drafts on its own.
        draft_fixture_dir=str(DRAFTS_DIR), draft_sources_root=None,
    )
    values.update(overrides)
    return argparse.Namespace(**values)


def _capture_response(path: Path) -> dict:
    """Turn a saved raw capture into one FakeTransport response dict."""
    parsed = parse_capture(path.read_text(encoding="utf-8"))
    return {"status": parsed["status"], "headers": parsed["headers"], "body": parsed["body"]}


def _planned_contracts(services, *, cve_id: str, case_id: str, enabled: bool = True,
                       transport: str = "fake"):
    """Mirror cli's in-memory draft merge so mock providers see the draft check."""
    knowledge = services.knowledge.get(cve_id)
    contracts = cli._assess_contracts(services, enabled)
    plan = build_nuclei_plan(
        cve_id=cve_id,
        knowledge=knowledge,
        case_view=services.bridge.case_view(services.bridge.assessment_id(case_id)),
        evidence_contracts=contracts,
        enabled=enabled,
        transport=transport,
        drafts_dir=DRAFTS_DIR,
    )
    if plan.get("contracts"):
        contracts = with_draft_contracts(
            contracts,
            contracts=plan.get("contracts") or {},
            probe_additions=plan.get("probe_additions") or {},
            meta={"draft_overlay": {"checks": sorted(plan.get("contracts") or {})}},
        )
    return contracts, plan


def _run(services, args, preference, *, responses=None, planner=None):
    contracts, _plan = _planned_contracts(
        services, cve_id=args.cve, case_id=args.case_id, enabled=bool(args.tools != "off"),
        transport=str(getattr(args, "transport", None) or "http"),
    )
    providers = {role: MockProvider(role) for role in ("coordinator", "verifier")}
    providers["coordinator"] = planner or _PreferredPlanner(preference)
    for role in ("recon", "nuclei", "specialist"):
        providers[role] = MockContractInterpreter(role, contracts)
    with contextlib.redirect_stdout(io.StringIO()):
        return cli._run_assess(
            args,
            providers=providers,
            transport=FakeTransport(responses=responses or {}),
        )


def _step(report, check_id):
    return next(step for step in report["steps"] if step["check_id"] == check_id)


# --------------------------------------------------------------------------- #
# 1. catalog data
# --------------------------------------------------------------------------- #
def test_frozen_anchors_are_untouched():
    for relative, expected in ANCHORS.items():
        assert _sha256(REPO / relative) == expected, relative


def test_catalog_covers_the_32_cve_cohort_with_reviewed_counts():
    catalog = load_catalog()
    cases = json.loads((REPO / COHORT).read_text(encoding="utf-8"))["cases"]
    cohort = {case["cve_id"] for case in cases}

    assert len(catalog.entries) == 32
    assert set(catalog.entries) == cohort
    # D-091/D-092: the 15 runnable templates moved out_of_scope -> approved (32243 via
    # the gate allowance, 41773 via the derived LFI-only artifact); 7602 and 42013 stay out.
    assert catalog.counts() == {STATUS_APPROVED: 17, STATUS_OUT_OF_SCOPE: 2, STATUS_MISSING: 13}
    assert catalog.provenance()["frozen"] is True
    assert catalog.provenance()["frozen_at"] == "2026-11-12"
    assert catalog.provenance()["sha256"] == _sha256(
        FUSION_ROOT / "config" / "nuclei-template-catalog.json"
    )


def test_catalog_entry_fields_are_complete_and_consistent():
    catalog = load_catalog()
    for cve_id, entry in catalog.entries.items():
        assert set(("status", "template_id", "assertion", "contract_check_id", "reason")) <= set(entry)
        assert entry["cve_id"] == cve_id
        if entry["status"] == STATUS_APPROVED:
            assert entry["template_id"] and entry["assertion"] and entry["contract_check_id"]
            assert entry["contract_check_id"].startswith("nuclei_")
        if entry["status"] == STATUS_OUT_OF_SCOPE:
            assert entry["reason"].strip()
        if entry["status"] == STATUS_MISSING:
            assert entry["template_id"] is None


def test_lookup_and_classify_the_three_branches():
    assert classify("CVE-2021-24917") == STATUS_APPROVED
    approved = lookup("CVE-2021-24917")
    assert approved["contract_check_id"] == NUCLEI_CHECK
    assert approved["assertion"] == "p_secret_login_configured"

    # a blocked template stays out of scope: 7602 needs authentication (D-067)
    assert classify("CVE-2018-7602") == STATUS_OUT_OF_SCOPE
    assert "authenticated" in lookup("CVE-2018-7602")["reason"].lower()
    # the D-049/D-050 authorized template is approved now (D-091)
    assert classify("CVE-2018-7600") == STATUS_APPROVED

    assert classify("CVE-2017-1001000") == STATUS_MISSING
    assert lookup("CVE-2017-1001000")["template_id"] is None

    assert classify("CVE-2099-99999") == "unknown"
    assert lookup("CVE-2099-99999") is None


# --------------------------------------------------------------------------- #
# 2. branch A — approved template (CVE-2021-24917)
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("case_id,expected", [
    ("CVE-2021-24917__vuln", "Applicable"),
    ("CVE-2021-24917__fixed", "Not Applicable"),
])
def test_approved_branch_schedules_calls_and_reaches_a_verdict(
    tmp_path, services, case_id, expected
):
    args = _args(tmp_path, case_id=case_id, cve="CVE-2021-24917",
                 run_id=f"test-d075-approved-{case_id.split('__')[-1]}")
    report = _run(services, args, [NUCLEI_CHECK, WPSCAN_CHECK])

    trace = report["nuclei_trace"]
    assert trace["catalog_lookup"]["status"] == STATUS_APPROVED
    assert trace["catalog_lookup"]["contract_check_id"] == NUCLEI_CHECK
    assert trace["candidate"]["nuclei_candidate"] is True
    assert trace["candidate"]["source"] == "approved-overlay"
    assert trace["scheduled"]["nuclei_scheduled"] is True
    assert trace["scheduled"]["checks"] == [NUCLEI_CHECK]
    # D-075 follow-up: the offline fixture runner is NOT the native binary, so it
    # is recorded as fixture_run; `called.called` (binary-only) stays False while
    # `called.dispatched` keeps the "the check really ran" reading.
    assert trace["planner_chose"]["chosen"] is True
    assert trace["planner_chose"]["checks"] == [NUCLEI_CHECK]
    assert trace["called"]["called"] is False
    assert trace["called"]["checks"] == []
    assert trace["called"]["dispatched"] is True
    assert trace["called"]["dispatched_checks"] == [NUCLEI_CHECK]
    assert trace["fixture_run"]["ran"] is True
    assert trace["fixture_run"]["checks"] == [NUCLEI_CHECK]
    assert trace["binary_attempt"]["attempted"] is False
    assert trace["binary_result"]["n"] == 0
    assert trace["draft_http"]["ran"] is False
    assert trace["out_of_scope"] is None and trace["missing"] is None

    assert report["prediction"] == expected
    assert report["tool_sequence"][0] == NUCLEI_CHECK
    # the trace order is lookup -> candidate -> scheduled -> dispatch (binary/fixture)
    kinds = [item["kind"] for item in trace["sequence"]]
    assert kinds.index("catalog_lookup") < kinds.index("nuclei_candidate") \
        < kinds.index("nuclei_scheduled") < kinds.index("nuclei_planner_chose") \
        < kinds.index("nuclei_fixture_run") < kinds.index("nuclei_called")


def test_no_match_on_the_fixed_build_is_unknown_not_false(tmp_path, services):
    args = _args(tmp_path, case_id="CVE-2021-24917__fixed", cve="CVE-2021-24917",
                 run_id="test-d075-nomatch")
    report = _run(services, args, [NUCLEI_CHECK, WPSCAN_CHECK])

    step = _step(report, NUCLEI_CHECK)
    claim = step["claims"][0]
    assert claim["value"] == "Unknown"
    assert claim["value"] != "False"
    assert claim["acceptance"] == "accepted"
    assert step["verifier"]["acceptance"] == "accepted"

    no_match = report["nuclei_trace"]["no_match"]
    assert len(no_match) == 1
    assert no_match[0]["check_id"] == NUCLEI_CHECK
    assert no_match[0]["value"] == "Unknown"
    # the verdict is a version negative, not a "matcher said False" negative
    assert report["prediction"] == "Not Applicable"
    assert report["B"] == "False"


def test_scheduled_is_not_the_same_as_called(tmp_path, services):
    """D-093: the Nuclei branch dispatches a scheduled check without the planner.

    ``called.called`` stays False because the offline fixture runner is not the
    native binary; ``dispatched`` is True because the branch actually ran it.
    """
    args = _args(tmp_path, case_id="CVE-2021-24917__vuln", cve="CVE-2021-24917",
                 run_id="test-d075-scheduled-only")
    report = _run(services, args, [NUCLEI_CHECK], planner=_StopPlanner("coordinator"))

    trace = report["nuclei_trace"]
    assert trace["scheduled"]["nuclei_scheduled"] is True
    assert trace["called"]["called"] is False
    assert trace["called"]["dispatched"] is True
    assert trace["called"]["dispatched_checks"] == [NUCLEI_CHECK]
    # the branch owns the dispatch: no planner-selected reason is required
    assert trace["planner_chose"]["selected_by"] == "nuclei-branch"
    assert NUCLEI_CHECK in report["tool_sequence"]


def test_tools_off_records_the_lookup_but_does_not_schedule(tmp_path, services):
    args = _args(tmp_path, case_id="CVE-2021-24917__vuln", cve="CVE-2021-24917",
                 tools="off", run_id="test-d075-tools-off")
    report = _run(services, args, [NUCLEI_CHECK, REDIRECT_CHECK])

    trace = report["nuclei_trace"]
    assert trace["catalog_lookup"]["status"] == STATUS_APPROVED
    assert trace["scheduled"]["nuclei_scheduled"] is False
    assert "tool flag off" in trace["scheduled"]["reason"]
    assert trace["called"]["called"] is False
    assert NUCLEI_CHECK not in report["tool_sequence"]


# --------------------------------------------------------------------------- #
# 3. branch B — missing template with a valid draft (CVE-2017-1001000)
# --------------------------------------------------------------------------- #
def test_valid_draft_passes_the_gate_then_runs_and_claims_the_version(tmp_path, services):
    args = _args(tmp_path, case_id="CVE-2017-1001000__vuln", cve="CVE-2017-1001000",
                 run_id="test-d075-draft-pass")
    responses = {
        f"GET {URL}/": _capture_response(VULN_CAPTURE),
        f"GET {URL}/?rest_route=/": _capture_response(REST_CAPTURE),
    }
    report = _run(services, args, [DRAFT_CHECK, "probe_rest_root"], responses=responses)

    trace = report["nuclei_trace"]
    assert trace["catalog_lookup"]["status"] == STATUS_MISSING
    assert trace["missing"]["nuclei_missing"] is True
    assert trace["draft"]["gate"]["verdict"] == "passed"
    assert trace["draft"]["match_to_assertion"] == {
        "match": "status == 200 && contains(body, 'content=\"WordPress 4.7.1\"')",
        "assertion": "p_version_observed",
        "kind": "version",
    }
    assert trace["draft"]["sha256"] == _sha256(
        DRAFTS_DIR / "CVE-2017-1001000.yaml"
    )
    assert trace["scheduled"]["nuclei_scheduled"] is True
    assert trace["scheduled"]["checks"] == [DRAFT_CHECK]
    # the draft is served by the HTTP adapter (state 6), not by the nuclei binary
    assert trace["planner_chose"]["chosen"] is True
    assert trace["called"]["called"] is False
    assert trace["called"]["dispatched"] is True
    assert trace["draft_http"]["ran"] is True
    assert trace["draft_http"]["checks"] == [DRAFT_CHECK]
    assert trace["fixture_run"]["ran"] is False
    assert trace["binary_attempt"]["attempted"] is False

    # the draft check actually ran and its claim is the version evidence
    assert DRAFT_CHECK in report["tool_sequence"]
    version = next(item for item in report["version_claims"] if item["check_id"] == DRAFT_CHECK)
    assert version["value"] == "True"
    assert version["version"] == "4.7.1"
    assert version["acceptance"] == "accepted"
    assert version["raw_refs"], "the draft observation must cite its raw artifact"

    assert report["B"] == "True"
    assert report["prediction"] == "Applicable"
    assert report["contracts"]["draft_overlay"]["checks"] == [DRAFT_CHECK]


def test_draft_control_capture_does_not_fire(tmp_path, services):
    """The fixed build's own capture: the draft matcher must not match it."""
    args = _args(tmp_path, case_id="CVE-2017-1001000__fixed", cve="CVE-2017-1001000",
                 run_id="test-d075-draft-control")
    responses = {
        f"GET {URL}/": _capture_response(CONTROL_CAPTURE),
        f"GET {URL}/?rest_route=/": _capture_response(REST_CAPTURE),
    }
    report = _run(services, args, [DRAFT_CHECK, "probe_rest_root"], responses=responses)

    trace = report["nuclei_trace"]
    assert trace["draft"]["gate"]["verdict"] == "passed"      # validated on the stored pair
    step = _step(report, DRAFT_CHECK)
    assert step["claims"][0]["value"] == "Unknown"            # not False
    no_match = trace["no_match"]
    assert len(no_match) == 1 and no_match[0]["check_id"] == DRAFT_CHECK
    assert no_match[0]["value"] == "Unknown"
    assert report["prediction"] == "Not Applicable"           # B=False from 4.7.2
    assert report["B"] == "False"


# --------------------------------------------------------------------------- #
# 4. branch B — missing template with a pending draft (CVE-2023-5798)
# --------------------------------------------------------------------------- #
def test_pending_draft_is_recorded_with_reasons_and_does_not_crash(tmp_path, services):
    args = _args(tmp_path, case_id="CVE-2023-5798__vuln", cve="CVE-2023-5798",
                 run_id="test-d075-draft-pending")
    report = _run(services, args, [])

    assert report["ok"] is True
    trace = report["nuclei_trace"]
    assert trace["catalog_lookup"]["status"] == STATUS_MISSING
    assert trace["draft"]["gate"]["verdict"] == "pending"
    assert trace["scheduled"]["nuclei_scheduled"] is False
    assert "pending" in trace["scheduled"]["reason"]

    reasons = " | ".join(trace["draft"]["gate"]["reasons"])
    assert "auth_scope" in reasons and "D-067" in reasons
    assert "request_read_only" in reasons
    assert trace["draft"]["gate"]["uses_target_evidence"] is False
    assert "draft_2023_5798_ssrf" not in report["tool_sequence"]


# --------------------------------------------------------------------------- #
# 5. out_of_scope (CVE-2018-7602 — authenticated, D-067)
# --------------------------------------------------------------------------- #
def test_out_of_scope_records_the_reason_and_creates_no_candidate(tmp_path, services):
    args = _args(tmp_path, case_id="CVE-2018-7602__vuln", cve="CVE-2018-7602",
                 run_id="test-d075-out-of-scope")
    report = _run(services, args, ["probe_config_application_public"])

    trace = report["nuclei_trace"]
    assert trace["catalog_lookup"]["status"] == STATUS_OUT_OF_SCOPE
    assert trace["out_of_scope"]["nuclei_out_of_scope"] is True
    assert "authenticated" in trace["out_of_scope"]["reason"].lower()
    assert trace["scheduled"]["nuclei_scheduled"] is False
    assert trace["draft"] is None
    assert not any(str(item).startswith(("nuclei_", "draft_")) for item in report["tool_sequence"])


# --------------------------------------------------------------------------- #
# 6. gate unit checks on mutated drafts
# --------------------------------------------------------------------------- #
def _write_mutant(tmp_path: Path, mutate) -> Path:
    document = yaml.safe_load((DRAFTS_DIR / "CVE-2017-1001000.yaml").read_text(encoding="utf-8"))
    mutate(document)
    path = tmp_path / "mutant.yaml"
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return path


def _gate(tmp_path, services, mutate):
    path = _write_mutant(tmp_path, mutate)
    draft = load_draft(path)
    return gate_draft(
        draft, cve_id="CVE-2017-1001000",
        knowledge=services.knowledge.get("CVE-2017-1001000"),
        case_view=services.bridge.case_view(
            services.bridge.assessment_id("CVE-2017-1001000__vuln")
        ),
    )


def _failed(gate: dict) -> set:
    return {item["name"] for item in gate["checks"] if not item["ok"]}


def test_gate_rejects_state_changing_requests(tmp_path, services):
    def mutate(document):
        document["http"][0]["method"] = "POST"
        document["http"][0]["body"] = "cmd=id"
        document["http"][0]["path"] = ["{{BaseURL}}/cgi-bin/check"]

    gate = _gate(tmp_path, services, mutate)
    assert gate["verdict"] == "pending"
    assert "request_read_only" in _failed(gate)


def test_gate_rejects_an_over_broad_matcher_via_the_control_fixture(tmp_path, services):
    def mutate(document):
        document["rq_c1"]["match"] = "status == 200 && contains(body, 'WordPress 4.7')"
        document["http"][0]["matchers"][1]["dsl"] = [document["rq_c1"]["match"]]

    gate = _gate(tmp_path, services, mutate)
    assert gate["verdict"] == "pending"
    assert "fixture_control" in _failed(gate)


def test_gate_rejects_a_tampered_fixture(tmp_path, services):
    target = tmp_path / VULN_CAPTURE.name
    target.write_bytes(VULN_CAPTURE.read_bytes().replace(b"4.7.1", b"4.9.9"))

    def mutate(document):
        document["rq_c1"]["fixtures"]["positive"]["path"] = str(target)

    gate = _gate(tmp_path, services, mutate)
    assert gate["verdict"] == "pending"
    assert "fixture_positive" in _failed(gate)
    detail = next(item for item in gate["checks"] if item["name"] == "fixture_positive")
    assert "sha256" in detail["reason"]


def test_gate_rejects_a_version_matcher_that_claims_a_precondition(tmp_path, services):
    def mutate(document):
        document["rq_c1"]["assertion"] = "p_rest_reachable"

    gate = _gate(tmp_path, services, mutate)
    assert gate["verdict"] == "pending"
    assert "assertion_mapping" in _failed(gate)


def test_matcher_evaluator_is_a_small_safe_subset():
    assert evaluate_match("status == 200 && contains(body, 'x')", status=200, body="axb") is True
    assert evaluate_match("status == 200 && contains(body, 'x')", status=404, body="axb") is False
    assert evaluate_match("!contains(tolower(body), 'secret')", status=200, body="PUBLIC") is True
    assert evaluate_match("regex(body, 'v=1\\.2')", status=200, body="p?v=1.2") is True
    with pytest.raises(Exception):
        evaluate_match("status == 200 && __import__('os').system('id')", status=200, body="")
