"""Phase 39 — D-097 generated-path revision (OFFLINE).

D-097 §1–§6 authorises a revision of the *generated* template path.  Everything
here is offline: mock providers/drafters, a fake HTTP transport, synthetic packets
and synthetic controls written into ``tmp_path``.  No API call, no lab, no SSH, no
docker, no benchmark, no pilot, no N=63 re-run.

Coverage map (D-097 §n → test):

1. **Generation accounting.** A ``state=pending`` JSON envelope is
   ``model_declined`` — never ``draft_emitted`` and never the old
   ``output_valid``; the d095b 23 assessments re-count as ``7 + 11 + 5``.
2. **Evidence-goal-directed drafting.** The drafter receives a typed goal + a
   verified surface packet; `source_sufficient` separates
   ``has_cve_description`` from ``has_supported_observation``; a fresh model draft
   is pinned → trust-validated → admitted with the *same* candidate hash, and a
   pre-built YAML cannot stand in for the model.
3. **Claim-type oracle.** identity rejects a wrong product; a version extractor
   must return each release's own correct version (affected AND fixed); a
   condition is judged on its positive/negative state; an effect needs a genuine
   witness (and a real capture).
4. **Channel B interface.** A generated version fact feeds B only with HTTP product
   binding; a version fact never sets ``P_i``; with the mapping's version predicate
   absent it routes to the generated channel and does not become ``p_version_observed``.
5. **Trusted validation separated.** A control captured for a different effective
   request is rejected; the validator registry is not the static-draft lookup.
6. **Unknown semantics.** A known version without any ``P_i`` stays ``Unknown``.
7. **No leak / no frozen edit.** Control bytes, labels and expected values never
   reach the prompt, the repair feedback or the attestation; the frozen mapping and
   the d095b manifest are byte-identical.
8. **Drafter provider audit.** A transient timeout retries once and then succeeds
   (no schema repair consumed); an exhausted retry is ``pending`` with a
   ``transport_timeout`` kind and ``transport_retries != schema_repairs``.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path

import pytest

import cli
import d097_support
from provider.base import MockProvider
from provider.deepseek import DeepseekProvider, DeepseekTransportError
from provider.interpreter import MockContractInterpreter
from runtime.coordinator import Coordinator
from runtime.template_draft import (
    CLAIM_ORACLE_VERSION,
    CONTROL_SET_SCHEMA,
    DEFAULT_CONTROLS_DIR,
    candidate_sha256,
    evaluate_draft_for_plan,
    find_control_set,
    gate_draft,
)
from runtime.template_research import (
    DRAFTER_KEY_ENV,
    DRAFTER_MODEL_ENV,
    DRAFTER_ROLE,
    DRAFTER_SYSTEM,
    MockTemplateDrafter,
    build_drafter_messages,
    classify_provider_error,
    collect_sources,
    draft_template,
    drafter_request_settings,
    mock_goal_document,
    validate_draft_schema,
    validate_source_references,
)
from runtime.generation_funnel import (
    GENERATION_FUNNEL_SCHEMA,
    OUTPUT_CLASSES,
    build_generation_funnel,
    classify_output,
)
from runtime.observation_goal import GENERATED_VERSION_CHANNEL, VERSION_CHANNEL
from runtime.transport import FakeTransport

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
d097 = d097_support

URL = "http://127.0.0.1:8830"
DRAFT_CVE = "CVE-2017-1001000"
IDENTITY_CVE = "CVE-2020-13671"          # observable p_product_drupal8 (identity)
CONDITION_CVE = "CVE-2015-3440"          # observable p_comments_open_on_post (on a path)
DRAFT_CHECK = "draft_2017_1001000_version"
DRAFT_ID = "CVE-2017-1001000-version-draft"

DRAFTS_DIR = FUSION_ROOT / "config" / "template-drafts"
FIXTURES = DRAFTS_DIR / "fixtures"
VULN_CAPTURE = FIXTURES / "CVE-2017-1001000__vuln__observe_wp_generator-0.txt"
FUNNEL_FIXTURE = FUSION_ROOT / "tests" / "fixtures" / "d097" / "d095b-generation-funnel-inputs.json"
D095B_RAW = (FUSION_ROOT / "arm-u" / "benchmark-n63" / "n63-final-d095b-2026-11-17"
             / "phase2-v2" / "v2-on" / "runs")
D095B_MANIFEST = (FUSION_ROOT / "arm-u" / "benchmark-n63"
                  / "freeze-manifest-n63-campaign-d095b-2026-11-17.json")
MAPPING = REPO / "notes" / "collector-mapping-30cve.md"
MAPPING_SHA256 = "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d"


def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _capture_response(path: Path) -> dict:
    from runtime.template_draft import parse_capture

    parsed = parse_capture(Path(path).read_text(encoding="utf-8"))
    return {"status": parsed["status"], "headers": parsed["headers"], "body": parsed["body"]}


def _material(tmp_path: Path, *, cve_id: str = DRAFT_CVE, kind: str = "capture",
              claim_kind: str = "version", product: str = "WordPress",
              decoy_product: str = "Drupal") -> dict:
    packet = d097.write_packet(tmp_path / "packet", cve_id=cve_id)
    controls = d097.write_controls(tmp_path / "controls", cve_id=cve_id,
                                   claim_kind=claim_kind, kind=kind,
                                   product=product, decoy_product=decoy_product)
    registry = d097.write_control_registry(tmp_path / "validation-controls", controls)
    return {"packet": packet, "controls": controls, "registry": registry,
            "sources_root": str(packet["root"]), "controls_dir": str(registry.parent)}


def _args(tmp_path, **overrides) -> argparse.Namespace:
    values = dict(
        url=URL, cve=DRAFT_CVE, provider="mock", transport="fake",
        tools="on", allow_native_tools=False, nuclei_binary=None, wpscan_binary=None,
        case_id=None, fake_responses=None, run_id="test-d097",
        out=str(tmp_path / "run"), config=str(cli.DEFAULT_CONFIG), timeout=5.0,
        draft_fixture_dir=None, draft_sources_root=None,
        validation_controls_dir=None, draft_surfaces_root=None, generation="on",
    )
    values.update(overrides)
    return argparse.Namespace(**values)


class _Planner(MockProvider):
    role = "coordinator"

    def __init__(self, preference):
        self.preference = list(preference)

    def _coordinator(self, ctx: dict) -> dict:
        candidates = ctx.get("candidate_tasks") or []
        if not candidates:
            return {"kind": "plan", "stop": True, "stop_reason": "no-candidate-task"}
        chosen = next((item for item in candidates
                       if item.get("check_id") in self.preference), None) or candidates[0]
        return {"kind": "plan", "stop": False, "task_id": chosen.get("task_id"),
                "discriminating_question": chosen.get("discriminating_question"),
                "why_useful": chosen.get("why_useful")}


class _CountingDrafter(MockTemplateDrafter):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.n_calls = 0

    def complete(self, messages, tools=None, json_mode=False) -> str:
        self.n_calls += 1
        return super().complete(messages, tools=tools, json_mode=json_mode)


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
# 1. generation accounting (D-097 §1)
# --------------------------------------------------------------------------- #
def test_pending_envelope_is_a_model_decline_not_a_draft():
    """A ``state=pending`` JSON envelope has no YAML: it is ``model_declined``."""
    row = {
        "state": "pending",
        "reasons": ["no unauthenticated read-only check is available for this goal"],
        "provenance": {"source_sufficient": True},
        "draft_attempts": [{"attempt": 1, "kind": "initial", "state": "pending",
                            "parse_state": "pending", "schema_errors": []}],
    }
    output_class, reason = classify_output(row, row["draft_attempts"], row["provenance"])
    assert output_class == "model_declined"
    assert reason == row["reasons"][0]

    funnel = build_generation_funnel(cve_id=DRAFT_CVE, catalog_status="missing",
                                     generation_enabled=True, draft_research=row)
    assert funnel["stages"]["model_declined"] is True
    assert funnel["stages"]["draft_emitted"] is False
    assert funnel["stages"]["schema_valid"] is False
    assert funnel["stages"]["validation_passed"] is False
    assert funnel["terminal_state"] == "model_declined"
    assert "output_valid" not in funnel["stages"]
    assert funnel["legacy"]["output_valid"] is False
    assert funnel["stage_reasons"]["output"] == row["reasons"][0]

    # every attempt/counter is preserved
    assert funnel["detail"]["n_draft_attempts"] == 1
    assert funnel["detail"]["schema_repairs"] == 0


def test_d095b_fixture_recounts_as_seven_drafts_eleven_declines_five_provider_errors():
    fixture = json.loads(FUNNEL_FIXTURE.read_text(encoding="utf-8"))
    rows = fixture["rows"]
    assert fixture["n_rows"] == len(rows) == 23

    classes = {"draft_emitted": 0, "model_declined": 0, "provider_error": 0, "grammar_error": 0}
    terminals = {}
    for row in rows:
        research = row["draft_research"]
        provenance = {"source_sufficient": research.get("source_sufficient"),
                      "schema_repairs": research.get("schema_repairs", 0),
                      "transport_retries": research.get("transport_retries", 0),
                      "provider_error": research.get("provider_error")}
        output_class, _ = classify_output(research, research.get("draft_attempts"),
                                          provenance)
        classes[output_class] += 1
        funnel = build_generation_funnel(
            cve_id=row["cve_id"], catalog_status=row["catalog_status"],
            generation_enabled=bool(row["generation_enabled"]),
            plan={"draft": {"gate": row["gate"], "sha256": "a" * 64}},
            draft_research={**research, "provenance": provenance},
            nuclei_trace={"draft": {"sha256": "a" * 64, "gate": row["gate"]},
                          "admission": {"state": row["admission"]},
                          "called": {"called": row["called"],
                                     "dispatched": row["dispatched"]}},
        )
        terminals[funnel["terminal_state"]] = terminals.get(funnel["terminal_state"], 0) + 1

    # D-097 §1: 23 calls = 7 real YAML + 11 pending-no-YAML + 5 provider errors
    assert classes == {"draft_emitted": 7, "model_declined": 11,
                       "provider_error": 5, "grammar_error": 0}
    assert sum(classes.values()) == 23
    assert terminals == {"validation_rejected": 7, "model_declined": 11,
                         "provider_error": 5}
    # NOT the old reading: 18 "output_valid" would count 11 declines as drafts
    assert classes["draft_emitted"] + classes["model_declined"] == 18
    assert vouched_rows_have_yaml(rows) == 7
    # the 11 declines never reached the gate and never produced an artifact
    for row in rows:
        research = row["draft_research"]
        if (research.get("draft_attempts") or [{}])[-1].get("parse_state") == "pending":
            assert row["gate"]["verdict"] in (None, "pending")
            assert row["d095b_terminal_state"] == "output_valid"  # the OLD label


def vouched_rows_have_yaml(rows) -> int:
    """The d095b rows whose final attempt parsed a real document (7)."""
    return sum(1 for row in rows
               if (row["draft_research"].get("draft_attempts") or [{}])[-1].get("parse_state")
               == "drafted")


@pytest.mark.skipif(not D095B_RAW.is_dir(), reason="d095b raw run directory not present")
def test_the_fixture_matches_the_saved_d095b_reports():
    """Re-verify the extraction against the raw reports (read-only)."""
    fixture = json.loads(FUNNEL_FIXTURE.read_text(encoding="utf-8"))
    for row in fixture["rows"]:
        report = json.loads((FUSION_ROOT / row["source_report"]).read_text(encoding="utf-8"))
        assert report["cve_id"] == row["cve_id"]
        assert (report.get("generation_funnel") or {}).get("terminal_state") == \
            row["d095b_terminal_state"]
        assert (row["source_report_sha256"] ==
                hashlib.sha256((FUSION_ROOT / row["source_report"]).read_bytes()).hexdigest())


# --------------------------------------------------------------------------- #
# 2. evidence-goal-directed drafting + trusted validation + admission
# --------------------------------------------------------------------------- #
def test_description_is_not_an_observation_goal_directed_sources(tmp_path):
    stored = collect_sources(DRAFT_CVE)
    assert stored["has_cve_description"] is True
    assert stored["has_supported_observation"] is False
    assert stored["sufficient"] is False

    material = _material(tmp_path)
    sources = collect_sources(DRAFT_CVE, source_roots=[material["sources_root"]])
    assert sources["has_supported_observation"] is True and sources["sufficient"] is True
    surfaces = sources["observation_surfaces"]["surfaces"]
    assert [item["surface_id"] for item in surfaces] == ["product_generator_meta"]
    # each kept surface is backed by a verbatim quote of the packet, by role
    assert set(surfaces[0]["evidence_roles"]) == {"endpoint", "response_signal"}

    # a surface whose quote is not in the artifact is dropped, never "repaired"
    broken = json.loads((material["packet"]["surfaces_path"]).read_text())
    broken["surfaces"][0]["evidence"][0]["quote"] = "a quote that is not in the artifact"
    material["packet"]["surfaces_path"].write_text(json.dumps(broken))
    dropped = collect_sources(DRAFT_CVE, source_roots=[material["sources_root"]])
    assert dropped["has_supported_observation"] is False
    assert any("verbatim" in item["reason"]
               for item in dropped["observation_surfaces"]["dropped"])


def test_fresh_model_draft_is_pinned_validated_and_admitted_without_a_static_bypass(
        tmp_path, services):
    material = _material(tmp_path)
    drafter = _CountingDrafter()
    # a pre-built YAML with the SAME CVE sits in the validator registry directory and
    # in an old-style fixture directory: neither may replace the model's candidate.
    decoy = (DRAFTS_DIR / "CVE-2017-1001000.yaml").read_text(encoding="utf-8")
    (material["registry"].parent / "draft-CVE-2017-1001000.yaml").write_text(
        decoy.replace("CVE-2017-1001000-version", "CVE-2017-1001000-static-decoy"))
    fixture_dir = tmp_path / "old-fixture-dir"
    fixture_dir.mkdir(parents=True, exist_ok=True)
    (fixture_dir / "fixture-registry.json").write_text(
        (DRAFTS_DIR / "fixture-registry.json").read_text(encoding="utf-8"))

    args = _args(tmp_path, case_id=f"{DRAFT_CVE}__vuln",
                 draft_fixture_dir=str(fixture_dir),
                 draft_sources_root=material["sources_root"],
                 validation_controls_dir=material["controls_dir"],
                 run_id="test-d097-fresh")
    report = _run_assess(services, args, [DRAFT_CHECK],
                         responses={f"GET {URL}/": _capture_response(VULN_CAPTURE)},
                         drafter=drafter)

    # 1. the real model was invoked, exactly once, and it is named as the origin
    assert drafter.n_calls == 1
    research = report["draft_research"]
    assert research["provider"] == "mock-drafter" and research["not_a_real_model"] is True
    assert research["state"] == "drafted"
    assert report["nuclei_trace"]["candidate"]["template_origin"] == "model"
    assert report["nuclei_trace"]["draft"]["check_id"] == DRAFT_CHECK

    # 2. the pinned candidate is the model's document (not the static decoy)
    written = Path(research["written"]["draft"]["path"])
    from runtime.yaml_safe import load_yaml_bytes
    candidate_document = load_yaml_bytes(written.read_bytes())
    assert candidate_document["id"] == DRAFT_ID
    assert "static-decoy" not in json.dumps(candidate_document)
    assert research["yaml_sha256"] == _sha256(written)

    # 3. validation is bound to that candidate and only that candidate
    gate = report["nuclei_trace"]["draft"]["gate"]
    assert gate["verdict"] == "passed"
    attestation = report["nuclei_trace"]["draft"]["attestation"]
    assert attestation["protocol"] == CLAIM_ORACLE_VERSION
    assert attestation["claim_kind"] == "version"
    assert attestation["candidate_sha256"] == candidate_sha256(candidate_document)
    assert attestation["trusted"] is True and attestation["scope"] == "attested"
    assert attestation["control_kinds"] == ["capture"]

    # 4. admission keeps the exact candidate/template hashes.  This run has no
    #    native scope (fake transport, no --allow-native-tools), so the descriptor is
    #    `pending`; the hash binding is still recorded and nothing is executed.
    admission = report["nuclei_trace"]["admission"]
    assert admission["state"] == "pending"
    assert admission["executed"] is False
    assert admission["template_sha256"] == research["template_sha256"]
    assert admission["profile_complete"] is False
    assert not any(str(name).startswith("validation_attestation")
                   for name in admission["blockers"])
    assert report["generation_funnel"]["stages"]["validation_passed"] is True
    assert report["generation_funnel"]["detail"]["attested"] is True

    # 5. with an approved native scope the same candidate IS admitted, and the
    #    admission names exactly this candidate/template/attestation.
    from runtime.nuclei_admission import admit_draft_candidate, native_scope_profile
    from runtime.template_draft import load_draft

    loaded = load_draft(written)
    full_gate = gate_draft(loaded, cve_id=DRAFT_CVE,
                           knowledge=services.knowledge.get(DRAFT_CVE), repo_root=REPO)
    assert full_gate["verdict"] == "passed"
    assert full_gate["attestation"] == attestation
    profile = native_scope_profile(transport="http", target_url=URL, allowed_paths=["/"],
                                   access_model="U", actor_scope="unauth",
                                   live_scope_approved=True)
    granted = admit_draft_candidate(
        profile=profile,
        draft={"path": str(written), "sha256": loaded["sha256"], "check_id": DRAFT_CHECK,
               "template_id": research["template_id"],
               "match_to_assertion": {"assertion": "p_version_observed", "kind": "version"}},
        gate=full_gate,
        template_path=research["written"]["template"]["path"],
        template_sha256=research["template_sha256"],
        template_id=research["template_id"],
        cve_id=DRAFT_CVE,
        repo_root=REPO,
    )
    assert granted["state"] == "admitted", granted["blockers"]
    assert granted["native_action"]["template_sha256"] == research["template_sha256"]
    assert granted["native_action"]["attestation_sha256"]
    assert granted["native_action"]["validation_scope"] == "attested"
    assert granted["executed"] is False


def test_the_validator_registry_is_not_the_static_draft_lookup(tmp_path, services):
    """D-097 §4: the control registry can never supply the candidate."""
    material = _material(tmp_path)
    # a complete, passing control set for the CVE, but NO model provider and no draft
    args = _args(tmp_path, case_id=None, generation="off",
                 draft_sources_root=material["sources_root"],
                 validation_controls_dir=material["controls_dir"],
                 run_id="test-d097-registry-only")
    report = _run_assess(services, args, [], drafter=None)
    research = report["draft_research"]
    assert research["state"] == "skipped"          # generation off, not a fixture pass
    assert report["nuclei_trace"]["candidate"]["check_id"] is None
    assert report["generation_funnel"]["stages"]["draft_emitted"] is False
    # the default registry is a directory of its own, never config/template-drafts
    assert DEFAULT_CONTROLS_DIR != DRAFTS_DIR
    assert "template-drafts" not in str(DEFAULT_CONTROLS_DIR)


# --------------------------------------------------------------------------- #
# 3. claim-type-aware oracle (D-097 §3)
# --------------------------------------------------------------------------- #
def _gate(document: dict, *, cve_id: str = DRAFT_CVE, knowledge, case_view=None):
    return gate_draft({"document": document}, cve_id=cve_id, knowledge=knowledge,
                      case_view=case_view, repo_root=REPO)


def _version_document(**overrides) -> dict:
    goal = {"goal_kind": "component_version", "channel": VERSION_CHANNEL,
            "assertion": VERSION_CHANNEL, "component": "wordpress:wordpress",
            "surfaces": [{"surface_id": "product_generator_meta"}]}
    document = mock_goal_document(goal, DRAFT_CVE)
    rq = document["rq_c1"]
    rq.update(overrides.pop("rq", {}))
    return document


def test_version_extractor_must_return_each_release_own_version(tmp_path, services):
    material = _material(tmp_path)
    knowledge = services.knowledge.get(DRAFT_CVE)
    controls = {"schema": CONTROL_SET_SCHEMA, "cve_id": DRAFT_CVE, "claim_kind": "version",
                "controls": material["controls"]["controls"]}

    good = _version_document()
    gate = gate_draft({"document": {**good, "rq_c1": {**good["rq_c1"],
                                                      "controls": controls}}},
                      cve_id=DRAFT_CVE, knowledge=knowledge, repo_root=REPO)
    assert gate["verdict"] == "passed", gate["reasons"]
    assert gate["controls"]["affected"]["version_matches_declared"] is True
    assert gate["controls"]["fixed"]["version_matches_declared"] is True
    # a version claim can never be an impact path predicate
    assert "p_version_observed" not in {
        condition for path in knowledge.paths for condition in path["all_of"]}

    # a template that only knows the affected release is rejected on the fixed one
    blind = _version_document(rq={"match": "status == 200 && contains(body, 'WordPress 4.7.1')",
                                  "extract": r'content="WordPress (4\.7\.1)"',
                                  "contract": {"true_when": {"pattern": r"^4\.7\.1$",
                                                             "on": "extracted"}}})
    blind_gate = gate_draft({"document": {**blind, "rq_c1": {**blind["rq_c1"],
                                                            "controls": controls}}},
                            cve_id=DRAFT_CVE, knowledge=knowledge, repo_root=REPO)
    assert blind_gate["verdict"] == "pending"
    failed = {item["name"]: item for item in blind_gate["checks"] if not item["ok"]}
    assert "claim_version_extraction" in failed
    assert "fixed" in failed["claim_version_extraction"]["reason"]
    assert "stay false on a patched build" not in DRAFTER_SYSTEM


def test_identity_claim_rejects_a_wrong_product_decoy(tmp_path, services):
    material = _material(tmp_path, cve_id=IDENTITY_CVE, claim_kind="identity",
                         product="Drupal", decoy_product="WordPress")
    knowledge = services.knowledge.get(IDENTITY_CVE)
    controls = {"schema": CONTROL_SET_SCHEMA, "cve_id": IDENTITY_CVE,
                "claim_kind": "identity",
                "controls": material["controls"]["controls"]}
    goal = {"goal_kind": "identity", "channel": "p_product_drupal8",
            "assertion": "p_product_drupal8", "component": "drupal",
            "surfaces": [{"surface_id": "product_generator_meta"}]}
    document = mock_goal_document(goal, IDENTITY_CVE)
    document["rq_c1"]["controls"] = controls
    gate = gate_draft({"document": document}, cve_id=IDENTITY_CVE, knowledge=knowledge,
                      repo_root=REPO)
    assert gate["verdict"] == "passed", gate["reasons"]
    assert gate["controls"]["wrong_product"]["claim_value"] != "True"

    # a matcher that fires on any 200 (product presence, not identity) is refused
    overbroad = copy.deepcopy(document)
    overbroad["rq_c1"]["match"] = "status == 200"
    for matcher in overbroad["http"][0]["matchers"]:
        if matcher.get("type") == "dsl":
            matcher["dsl"] = ["status == 200"]
    overbroad["rq_c1"]["contract"]["true_when"] = {"pattern": "HTTP/1\\.1 200", "on": "excerpt"}
    bad = gate_draft({"document": overbroad}, cve_id=IDENTITY_CVE, knowledge=knowledge,
                     repo_root=REPO)
    assert bad["verdict"] == "pending"
    assert any("wrong-product" in item["reason"] for item in bad["checks"] if not item["ok"])


def test_condition_claim_is_judged_on_its_own_positive_negative_state(tmp_path, services):
    material = _material(tmp_path, cve_id=CONDITION_CVE, claim_kind="state")
    knowledge = services.knowledge.get(CONDITION_CVE)
    controls = {"schema": CONTROL_SET_SCHEMA, "cve_id": CONDITION_CVE,
                "claim_kind": "state", "controls": material["controls"]["controls"]}
    goal = {"goal_kind": "condition", "channel": "p_comments_open_on_post",
            "assertion": "p_comments_open_on_post", "component": "wordpress",
            "surfaces": [{"surface_id": "product_generator_meta"}]}
    document = mock_goal_document(goal, CONDITION_CVE)
    document["rq_c1"]["controls"] = controls
    gate = gate_draft({"document": document}, cve_id=CONDITION_CVE, knowledge=knowledge,
                      repo_root=REPO)
    assert gate["verdict"] == "passed", gate["reasons"]
    assert gate["controls"]["negative"]["claim_value"] != "True"

    # a matcher that cannot tell the negative state apart is refused
    blind = copy.deepcopy(document)
    blind["rq_c1"]["match"] = "status == 200"
    for matcher in blind["http"][0]["matchers"]:
        if matcher.get("type") == "dsl":
            matcher["dsl"] = ["status == 200"]
    blind["rq_c1"]["contract"]["true_when"] = {"pattern": "HTTP/1\\.1 200", "on": "excerpt"}
    bad = gate_draft({"document": blind}, cve_id=CONDITION_CVE, knowledge=knowledge,
                     repo_root=REPO)
    assert bad["verdict"] == "pending"
    assert any("condition-negative" in item["reason"]
               for item in bad["checks"] if not item["ok"])


def test_effect_claim_needs_a_genuine_witness_and_a_real_capture(tmp_path, services):
    knowledge = services.knowledge.get(CONDITION_CVE)
    goal = {"goal_kind": "effect", "channel": "p_comments_open_on_post",
            "assertion": "p_comments_open_on_post", "component": "wordpress",
            "surfaces": [{"surface_id": "product_generator_meta"}]}
    document = mock_goal_document(goal, CONDITION_CVE)
    assert document["rq_c1"]["assertion_kind"] == "impact"

    synthetic = _material(tmp_path / "synthetic", cve_id=CONDITION_CVE,
                          claim_kind="impact", kind="synthetic")
    document["rq_c1"]["controls"] = {"schema": CONTROL_SET_SCHEMA,
                                     "cve_id": CONDITION_CVE, "claim_kind": "impact",
                                     "controls": synthetic["controls"]["controls"]}
    refused = gate_draft({"document": document}, cve_id=CONDITION_CVE, knowledge=knowledge,
                         repo_root=REPO)
    assert refused["verdict"] == "pending"
    assert any("synthetic" in item["reason"] for item in refused["checks"] if not item["ok"])

    real = _material(tmp_path / "capture", cve_id=CONDITION_CVE,
                     claim_kind="impact", kind="capture")
    document["rq_c1"]["controls"]["controls"] = real["controls"]["controls"]
    passed = gate_draft({"document": document}, cve_id=CONDITION_CVE, knowledge=knowledge,
                        repo_root=REPO)
    assert passed["verdict"] == "passed", passed["reasons"]
    assert passed["attestation"]["trusted"] is True


# --------------------------------------------------------------------------- #
# 4. channel B interface (D-097 §3)
# --------------------------------------------------------------------------- #
def _version_claim_report(services, tmp_path, *, body: str, run_id: str):
    material = _material(tmp_path)
    args = _args(tmp_path, case_id=None, draft_sources_root=material["sources_root"],
                 validation_controls_dir=material["controls_dir"], run_id=run_id)
    contracts = cli._assess_contracts(services, True)
    providers = {
        "coordinator": _Planner([DRAFT_CHECK]),
        "verifier": MockProvider("verifier"),
    }
    for role in ("recon", "nuclei", "specialist"):
        providers[role] = MockContractInterpreter(role, contracts)
    providers[DRAFTER_ROLE] = MockTemplateDrafter()
    with contextlib.redirect_stdout(io.StringIO()):
        return cli._run_assess(
            args, providers=providers,
            transport=FakeTransport(responses={f"GET {URL}/": {
                "status": 200,
                "headers": {"Content-Type": "text/html"},
                "body": body,
            }}),
        )


def test_generated_version_fact_feeds_b_only_with_http_product_binding(tmp_path, services):
    bound = _version_claim_report(
        services, tmp_path / "bound",
        body='<html><head><meta name="generator" content="WordPress 4.7.1">'
             "</head><body>blog</body></html>",
        run_id="test-d097-b-bound")
    version = next(item for item in bound["version_claims"] if item["check_id"] == DRAFT_CHECK)
    assert version["value"] == "True" and version["version"] == "4.7.1"
    assert bound["B"] == "True"
    # version alone never becomes an impact predicate: no path is True
    assert "True" not in bound["P_i"]
    assert bound["prediction"] == "Unknown"

    unbound = _version_claim_report(
        services, tmp_path / "unbound",
        body='<html><body><p>build 4.7.1</p></body></html>',
        run_id="test-d097-b-unbound")
    assert unbound["B"] == "Unknown"
    assert "True" not in unbound["P_i"]
    assert unbound["prediction"] == "Unknown"


def test_a_version_fact_without_a_mapping_predicate_uses_the_generated_channel():
    """D-097 §3 guard: no ``p_version_observed`` ⇒ a NEW channel, not a mapping edit."""
    from adapters.knowledge import KnowledgeAdapter
    from runtime.observation_goal import select_observation_goal

    knowledge = KnowledgeAdapter().get(IDENTITY_CVE)   # mapping has no p_version_observed
    assert VERSION_CHANNEL not in knowledge.conditions
    surfaces = {"surfaces": [{"surface_id": "s1", "goal_kinds": ["component_version"],
                              "evidence_roles": ["endpoint", "response_signal"]}]}
    goal = select_observation_goal(knowledge, cve_id=IDENTITY_CVE, surfaces=surfaces)
    assert goal["goal_kind"] == "component_version"
    assert goal["channel"] == GENERATED_VERSION_CHANNEL
    assert goal["channel_is_mapping_predicate"] is False
    assert GENERATED_VERSION_CHANNEL not in knowledge.conditions
    assert "p_version_observed" not in knowledge.conditions

    # the gate accepts the generated channel on that mapping ...
    document = mock_goal_document(goal, IDENTITY_CVE)
    assert document["rq_c1"]["assertion"] == GENERATED_VERSION_CHANNEL
    gate = gate_draft({"document": document}, cve_id=IDENTITY_CVE, knowledge=knowledge,
                      repo_root=REPO)
    mapping_check = next(item for item in gate["checks"]
                         if item["name"] == "assertion_mapping")
    assert mapping_check["ok"] is True, mapping_check["reason"]

    # ... and refuses to use it when the mapping DOES declare p_version_observed
    wp = KnowledgeAdapter().get(DRAFT_CVE)
    wrong_channel = mock_goal_document(
        {"goal_kind": "component_version", "channel": GENERATED_VERSION_CHANNEL,
         "assertion": GENERATED_VERSION_CHANNEL, "component": "wordpress:wordpress",
         "surfaces": [{"surface_id": "product_generator_meta"}]}, DRAFT_CVE)
    refused = gate_draft({"document": wrong_channel}, cve_id=DRAFT_CVE, knowledge=wp,
                         repo_root=REPO)
    assert any("must use it instead of the generated channel" in item["reason"]
               for item in refused["checks"] if not item["ok"])


# --------------------------------------------------------------------------- #
# 5. trusted validation: request equivalence + control completeness
# --------------------------------------------------------------------------- #
def test_a_control_captured_for_a_different_request_is_rejected(tmp_path, services):
    material = _material(tmp_path)
    knowledge = services.knowledge.get(DRAFT_CVE)
    controls = copy.deepcopy(material["controls"])
    controls["controls"]["fixed"]["request"]["path"] = "/index.php"
    document = _version_document()
    document["rq_c1"]["controls"] = controls
    gate = gate_draft({"document": document}, cve_id=DRAFT_CVE, knowledge=knowledge,
                      repo_root=REPO)
    assert gate["verdict"] == "pending"
    failed = {item["name"]: item["reason"] for item in gate["checks"] if not item["ok"]}
    assert "controls_available" in failed
    assert "fixed" in failed["controls_available"] and "/index.php" in failed["controls_available"]
    assert gate["attestation"]["verdict_ok"] is False


def test_missing_or_incomplete_controls_report_controls_unavailable(tmp_path, services):
    knowledge = services.knowledge.get(DRAFT_CVE)
    document = _version_document()
    document["rq_c1"]["controls"] = {"schema": CONTROL_SET_SCHEMA, "cve_id": DRAFT_CVE,
                                     "claim_kind": "version", "controls": {}}
    gate = gate_draft({"document": document}, cve_id=DRAFT_CVE, knowledge=knowledge,
                      repo_root=REPO)
    assert gate["verdict"] == "pending"
    assert gate["oracle"]["controls_unavailable"] is True
    reason = next(item["reason"] for item in gate["checks"] if not item["ok"])
    assert "controls_unavailable" in reason and "No capture is fabricated" in reason
    assert gate["attestation"]["trusted"] is False

    # a control without provenance / pin is refused, not silently trusted
    material = _material(tmp_path)
    unpinned = copy.deepcopy(material["controls"])
    unpinned["controls"]["affected"].pop("provenance")
    unpinned["controls"]["affected"].pop("sha256")
    document["rq_c1"]["controls"] = unpinned
    bad = gate_draft({"document": document}, cve_id=DRAFT_CVE, knowledge=knowledge,
                     repo_root=REPO)
    assert bad["verdict"] == "pending"
    assert any("provenance" in item["reason"] or "sha256" in item["reason"]
               for item in bad["checks"] if not item["ok"])


def test_the_control_registry_loader_is_scoped_and_honest(tmp_path):
    material = _material(tmp_path)
    found = find_control_set(DRAFT_CVE, Path(material["controls_dir"]))
    assert found["found"] is True and found["sha256"]
    assert found["control_set"]["cve_id"] == DRAFT_CVE
    missing = find_control_set("CVE-1999-9999", Path(material["controls_dir"]))
    assert missing["found"] is False and "trusted registry" in missing["reason"]
    # the repository default registry exists as a directory of its own (empty docs)
    assert DEFAULT_CONTROLS_DIR.name == "validation-controls"


# --------------------------------------------------------------------------- #
# 6. Unknown semantics
# --------------------------------------------------------------------------- #
def test_a_known_version_without_p_i_is_still_unknown(tmp_path, services):
    report = _version_claim_report(
        services, tmp_path,
        body='<html><head><meta name="generator" content="WordPress 4.7.1">'
             "</head><body>blog</body></html>",
        run_id="test-d097-unknown")
    assert report["B"] == "True"
    assert "True" not in report["P_i"]
    assert report["prediction"] == "Unknown"
    assert any("impact" in str(item.get("needed_evidence", "")).lower()
               for item in report["missing"]) or report["missing"]


# --------------------------------------------------------------------------- #
# 7. no leak, no frozen edit
# --------------------------------------------------------------------------- #
def test_no_control_bytes_or_labels_reach_the_prompt_repair_or_attestation(
        tmp_path, services):
    material = _material(tmp_path)
    # make every control byte identifiable
    for name, control in material["controls"]["controls"].items():
        path = Path(control["path"])
        marker = f"RQ-C1-CONTROL-MARKER-{name.upper()}"
        text = path.read_text(encoding="utf-8").replace(
            "</html>", f"<!--{marker}--></html>")
        path.write_text(text, encoding="utf-8")
        control["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()

    sources = collect_sources(DRAFT_CVE, source_roots=[material["sources_root"]])
    messages = build_drafter_messages(DRAFT_CVE, sources,
                                      services.knowledge.get(DRAFT_CVE))
    payload = json.loads(messages[1]["content"])
    # the SYSTEM prompt and the policy block *state* the prohibitions; the DATA
    # sections (public sources + typed goal) must not carry the prohibited material.
    prompt_text = json.dumps({"sources": payload["sources"],
                              "observation_goal": payload["observation_goal"]},
                             ensure_ascii=False).lower()
    for marker in ("CONTROL-MARKER", "RQ-C1-CONTROL"):
        assert marker not in json.dumps(messages, ensure_ascii=False)
    for forbidden in ("__vuln", "__fixed", "ground truth", "ground-truth", "verdict",
                      "prediction", "not applicable", "case-q7r"):
        assert forbidden not in prompt_text, forbidden

    # the repair feedback carries schema errors only
    from runtime.template_research import _schema_repair_messages

    repair = _schema_repair_messages(messages, "{\"kind\":\"template_draft\"}",
                                     ["rq_c1.match is required"],
                                     goal={"goal_kind": "component_version",
                                           "assertion": VERSION_CHANNEL,
                                           "surfaces": [{"surface_id": "product_generator_meta"}]})
    repair_text = json.dumps(repair[-1], ensure_ascii=False)
    assert "CONTROL-MARKER" not in repair_text
    assert "4.7.2" not in repair_text and "4.7.1" not in repair_text
    assert "sha256" not in repair_text.lower()
    # the prior (public-source) payload is carried for context, not the controls
    assert "CONTROL-MARKER" not in json.dumps(repair, ensure_ascii=False)

    # the attestation binds hashes only
    document = _version_document()
    document["rq_c1"]["controls"] = material["controls"]
    gate = gate_draft({"document": document}, cve_id=DRAFT_CVE,
                      knowledge=services.knowledge.get(DRAFT_CVE), repo_root=REPO)
    attestation_text = json.dumps(gate["attestation"], ensure_ascii=False)
    assert "CONTROL-MARKER" not in attestation_text
    assert "WordPress" not in attestation_text
    assert set(gate["attestation"]) >= {
        "candidate_sha256", "template_sha256", "contract_sha256", "request_sha256",
        "control_set_sha256", "protocol", "trusted", "scope"}
    assert gate["attestation"]["emits_control_bytes"] is False
    assert gate["attestation"]["emits_ground_truth"] is False
    # the gate's own detail never carries the extracted token
    assert "4.7.1" not in json.dumps(gate["controls"], ensure_ascii=False)


def test_the_frozen_mapping_and_the_d095b_manifest_are_untouched():
    assert MAPPING.is_file()
    assert _sha256(MAPPING) == MAPPING_SHA256, (
        "the frozen collector mapping must not be edited by the generated path")
    assert D095B_MANIFEST.is_file()
    assert _sha256(D095B_MANIFEST) == (
        "9a3b8203475d534eb71e7fe0680ed01aab79e5f909af89ec6a37de5c8aff84e5")


def test_source_references_are_checked_not_invented(tmp_path, services):
    material = _material(tmp_path)
    sources = collect_sources(DRAFT_CVE, source_roots=[material["sources_root"]])
    surfaces = sources["observation_surfaces"]
    assert validate_source_references(
        [{"surface_id": "product_generator_meta"}], surfaces=surfaces) == []
    problems = validate_source_references([{"surface_id": "made_up_surface"}],
                                          surfaces=surfaces)
    assert problems and "not a verified surface" in problems[0]
    # a quote that is not verbatim is refused
    artifact = material["packet"]["artifact_rel"]
    problems = validate_source_references(
        [{"surface_id": "product_generator_meta",
          "artifact": artifact, "quote": "not in the file"}], surfaces=surfaces)
    assert any("verbatim" in item for item in problems)


# --------------------------------------------------------------------------- #
# 8. drafter provider-error audit + fix (D-097 §6)
# --------------------------------------------------------------------------- #
class _SeqTransport:
    """Canned DeepSeek responses / raised errors, one per call (no socket)."""

    def __init__(self, items):
        self.items = list(items)
        self.calls = 0
        self.bodies = []
        self.timeouts = []

    def __call__(self, url, headers, body, timeout):
        self.calls += 1
        self.bodies.append(json.loads(body.decode("utf-8")))
        self.timeouts.append(timeout)
        item = self.items.pop(0)
        if isinstance(item, BaseException):
            raise item
        return 200, json.dumps({
            "choices": [{"message": {"content": item}, "finish_reason": "stop"}],
        }).encode()


def _provider(transport, *, settings=None):
    return DeepseekProvider(
        DRAFTER_ROLE,
        environ={DRAFTER_KEY_ENV: "key-0123456789",
                 DRAFTER_MODEL_ENV: "model-under-test"},
        key_env=DRAFTER_KEY_ENV,
        model_env=DRAFTER_MODEL_ENV,
        transport=transport,
        preserve_invalid_output=True,
        request_settings=drafter_request_settings(settings),
    )


def _answer() -> str:
    goal = {"goal_kind": "component_version", "channel": VERSION_CHANNEL,
            "assertion": VERSION_CHANNEL, "component": "wordpress:wordpress",
            "surfaces": [{"surface_id": "product_generator_meta"}]}
    from runtime.yaml_safe import dump_yaml

    return json.dumps({"kind": "template_draft",
                       "yaml": dump_yaml(mock_goal_document(goal, DRAFT_CVE))})


def test_a_transient_timeout_retries_once_and_succeeds_without_a_schema_repair(tmp_path, services):
    material = _material(tmp_path)
    transport = _SeqTransport([DeepseekTransportError("DeepSeek transport error: TimeoutError: "
                                                      "The read operation timed out"),
                               _answer()])
    provider = _provider(transport)
    result = draft_template(DRAFT_CVE, provider=provider,
                            knowledge=services.knowledge.get(DRAFT_CVE),
                            source_roots=[material["sources_root"]],
                            controls=material["controls"], draft_dir=tmp_path / "drafts")
    assert result["state"] == "drafted", result["reasons"]
    assert result["transport_retries"] == 1
    assert result["schema_repairs"] == 0
    assert [item["kind"] for item in result["attempts"]] == ["initial"]
    assert transport.calls == 2                      # the provider retried once
    assert provider.attempts[0]["retried"] is True
    assert provider.attempts[1]["retried"] is False
    # the one explicit budget change of this revision is pinned in the settings
    assert transport.timeouts == [120.0, 120.0]


def test_an_exhausted_retry_is_pending_with_a_precise_kind(tmp_path, services):
    material = _material(tmp_path)
    timeout = DeepseekTransportError("DeepSeek transport error: TimeoutError: "
                                     "The read operation timed out")
    transport = _SeqTransport([timeout, timeout])
    provider = _provider(transport)
    result = draft_template(DRAFT_CVE, provider=provider,
                            knowledge=services.knowledge.get(DRAFT_CVE),
                            source_roots=[material["sources_root"]],
                            controls=material["controls"], draft_dir=tmp_path / "drafts")
    assert result["state"] == "pending"
    assert result["transport_retries"] == 1
    assert result["schema_repairs"] == 0
    assert result["provenance"]["provider_error_kind"] == "transport_timeout"
    assert result["attempts"][-1]["provider_error_kind"] == "transport_timeout"
    assert transport.calls == 2
    assert "never a fabricated" not in " ".join(result["reasons"])
    assert any("provider error" in reason for reason in result["reasons"])


@pytest.mark.parametrize("message,expected", [
    ("DeepSeek transport error: TimeoutError: The read operation timed out",
     "transport_timeout"),
    ("DeepSeek transport error: ConnectionResetError: reset", "transport_error"),
    ("DeepSeek HTTP 503: upstream", "http_error"),
    ("DeepSeek returned empty content for role 'drafter' after 2 attempt(s) (no tool calls)",
     "empty_content"),
    ("DeepSeek returned an incomplete response for role 'drafter' after 2 attempt(s): "
     "finish_reason='length'", "incomplete_length"),
    ("DeepSeek returned invalid JSON content for role 'drafter' after 2 attempt(s) "
     "(HTTP 200): Expecting value", "invalid_model_output"),
])
def test_provider_errors_are_classified_by_cause(message, expected):
    assert classify_provider_error(Exception(message))[0] == expected


def test_the_transport_failure_kind_distinguishes_timeout_from_other_transport_errors():
    timeout = DeepseekTransportError("DeepSeek transport error: TimeoutError: "
                                     "The read operation timed out")
    reset = DeepseekTransportError("DeepSeek transport error: ConnectionResetError: reset")
    assert classify_provider_error(timeout)[0] == "transport_timeout"
    assert classify_provider_error(reset)[0] == "transport_error"
