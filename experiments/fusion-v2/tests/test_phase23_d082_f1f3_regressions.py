"""Phase 23 — D-082 review findings F1/F2/F3 as offline regressions.

The independent review (``reviews/Ra_soat_D082_va_cau_hinh_do_2026-11-11.md``)
reproduced three defects with mock providers and a fake subprocess callback.  This
file turns each reproduction into a regression that runs through the **real**
execution path:

* **F1** — the gate verified ``http[0]`` only, so a second HTTP block, a ``raw``
  request or a native matcher that disagreed with ``rq_c1.match`` still passed and
  ``gate_execution`` still returned ``approved``/``live_authorized=True``.  The gate
  now validates the whole request artifact *and* the pinned YAML the binary would
  receive, and it evaluates the native matchers (status/word/regex/dsl, AND/OR)
  together with ``rq_c1.match`` on the same response.
* **F2** — ``SubprocessNucleiRunner.run`` cross-checked every candidate against the
  24917 matcher constants and kept a header-only excerpt, so a body-matching
  template reported ``matcher_status=True`` with ``evidence_inconsistent=True`` and
  lost the body token.  The raw-side matcher and the evidence view now come from the
  candidate's own pinned YAML.
* **F3** — ``live_scope_approved`` was hard-wired ``False`` and a gate-passed draft
  was fixture-only, with a runner fixed to the 24917 defaults.  Admission is now an
  explicit decision (scope profile + gate + pinned artifact + request allowlist)
  that produces a *native action* naming the candidate's YAML/hash/id, and the
  runner is bound to it.

Everything is offline: mock providers (including the **mock** drafter), a fake HTTP
transport replaying saved captures, and a **fake subprocess callback** that writes a
JSONL file + a raw dump.  No socket, no real binary, no model call.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import shutil
import types
from pathlib import Path

import pytest
import yaml

import cli
import d097_support
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter
from runtime.coordinator import RUNNER_HTTP_ADAPTER, RUNNER_SUBPROCESS, Coordinator
from runtime.nuclei_admission import admit_draft_candidate, native_scope_profile
from runtime.nuclei_matchers import (
    evaluate_native_matchers,
    template_needs_body,
    validate_http_artifact,
)
from runtime.nuclei_execution import (
    EVIDENCE_BINARY,
    EVIDENCE_TEMPLATE,
    gate_execution,
)
from runtime.nuclei_runner import SubprocessNucleiRunner
from runtime.raw_manifest import RawManifest
from runtime.template_draft import gate_draft, load_draft, parse_capture
from runtime.template_research import (
    DRAFTER_ROLE,
    MockTemplateDrafter,
    draft_template,
    nuclei_template_projection,
)
from runtime.transport import FakeTransport

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
URL = "http://127.0.0.1:8830"
DRAFTS_DIR = FUSION_ROOT / "config" / "template-drafts"
FIXTURES = DRAFTS_DIR / "fixtures"
DRAFT_CVE = "CVE-2017-1001000"
DRAFT_CHECK = "draft_2017_1001000_version"
DRAFT_ID = "CVE-2017-1001000-version-draft"
VULN_CAPTURE = FIXTURES / "CVE-2017-1001000__vuln__observe_wp_generator-0.txt"
CONTROL_CAPTURE = FIXTURES / "CVE-2017-1001000__fixed__observe_wp_generator-0.txt"


def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _case_view(services, case_id=f"{DRAFT_CVE}__vuln"):
    return services.bridge.case_view(services.bridge.assessment_id(case_id))


def _load_draft_document() -> dict:
    return yaml.safe_load((DRAFTS_DIR / f"{DRAFT_CVE}.yaml").read_text(encoding="utf-8"))


def _gate(services, document: dict) -> dict:
    draft = {"document": document, "path": DRAFTS_DIR / f"{DRAFT_CVE}.yaml", "sha256": "0" * 64}
    return gate_draft(
        draft, cve_id=DRAFT_CVE, knowledge=services.knowledge.get(DRAFT_CVE),
        case_view=_case_view(services),
    )


def _failed(gate: dict) -> set:
    return {item["name"] for item in gate["checks"] if not item["ok"]}


def _check(gate: dict, name: str) -> dict:
    return next(item for item in gate["checks"] if item["name"] == name)


# --------------------------------------------------------------------------- #
# F1 — the gate must verify the artifact the binary receives
# --------------------------------------------------------------------------- #
def test_the_unmodified_draft_still_passes(services):
    gate = _gate(services, _load_draft_document())
    assert gate["verdict"] == "passed", gate["reasons"]
    assert "request_artifact" in {item["name"] for item in gate["checks"]}


def test_gate_refuses_a_second_http_block(services):
    """Review repro ``extra_post``: a second POST block used to pass untouched."""
    document = _load_draft_document()
    document["http"].append({
        "method": "POST", "path": ["{{BaseURL}}/must-not-run"], "body": "audit-only",
        "matchers": [{"type": "status", "status": [200]}],
    })
    gate = _gate(services, document)
    assert gate["verdict"] == "pending"
    assert "request_artifact" in _failed(gate)
    reason = _check(gate, "request_artifact")["reason"]
    assert "2 http blocks" in reason and "un-checked" in reason


def test_gate_refuses_a_raw_request(services):
    """Review repro ``raw_post_added``: a raw request line is not verified at all."""
    document = _load_draft_document()
    document["http"][0]["raw"] = ["POST /must-not-run HTTP/1.1\nHost: {{Hostname}}\n\naudit-only"]
    gate = _gate(services, document)
    assert gate["verdict"] == "pending"
    assert "request_artifact" in _failed(gate)
    assert "http[0].raw is refused" in _check(gate, "request_artifact")["reason"]


@pytest.mark.parametrize("option,value", [
    ("redirects", True),
    ("host-redirects", True),
    ("stop-at-first-match", True),
    ("attack", "batteringram"),
    ("payloads", {"x": ["1"]}),
    ("cookie-reuse", True),
    ("some-future-option", 1),
])
def test_gate_refuses_options_it_does_not_evaluate(services, option, value):
    """Anything the gate does not understand is a refusal, never a silent drop."""
    document = _load_draft_document()
    document["http"][0][option] = value
    gate = _gate(services, document)
    assert gate["verdict"] == "pending"
    assert "request_artifact" in _failed(gate)
    assert option in _check(gate, "request_artifact")["reason"]


def test_gate_refuses_a_template_level_key_the_projection_would_drop(services):
    """``flow`` orchestrates requests but never reaches the binary (F1: no silent drop)."""
    document = _load_draft_document()
    document["flow"] = "http(1) && http(2)"
    gate = _gate(services, document)
    assert gate["verdict"] == "pending"
    assert "top-level key 'flow'" in _check(gate, "request_artifact")["reason"]


def test_gate_refuses_more_than_one_request_path(services):
    document = _load_draft_document()
    document["http"][0]["path"] = ["{{BaseURL}}/", "{{BaseURL}}/second"]
    gate = _gate(services, document)
    assert gate["verdict"] == "pending"
    assert "2 request paths" in _check(gate, "request_artifact")["reason"]


def test_gate_refuses_a_matcher_option_it_does_not_evaluate(services):
    document = _load_draft_document()
    document["http"][0]["matchers"][1]["size"] = 1024
    gate = _gate(services, document)
    assert gate["verdict"] == "pending"
    assert "matchers[1].size" in _check(gate, "request_artifact")["reason"]


def test_gate_requires_an_explicit_matchers_condition_with_several_matchers(services):
    document = _load_draft_document()
    document["http"][0].pop("matchers-condition")
    gate = _gate(services, document)
    assert gate["verdict"] == "pending"
    assert "matchers-condition is missing" in _check(gate, "request_artifact")["reason"]


def test_native_matcher_disagreeing_with_the_claim_keeps_the_gate_pending(services):
    """Review repro ``native_matcher_disagrees``: status 599 + the old claim regex."""
    document = _load_draft_document()
    document["http"][0]["matchers"] = [{"type": "status", "status": [599]}]
    gate = _gate(services, document)
    assert gate["verdict"] == "pending"
    assert "fixture_positive" in _failed(gate)
    detail = _check(gate, "fixture_positive")["reason"]
    assert "native=False" in detail and "declared-match=True" in detail
    positive = gate["fixtures"]["positive"]
    assert positive["native_matched"] is False and positive["claim_value"] == "True"


def test_fixture_check_reads_both_channels_from_the_same_response(services):
    gate = _gate(services, _load_draft_document())
    positive = gate["fixtures"]["positive"]
    control = gate["fixtures"]["control"]
    assert positive["native_matched"] is True and positive["claim_value"] == "True"
    assert control["native_matched"] is False and control["claim_value"] != "True"
    assert positive["native_branch"] == "status:pass,dsl:pass"
    assert control["native_branch"] == "status:pass,dsl:fail"
    assert positive["sha256"] == _sha256(VULN_CAPTURE)


def test_the_gate_honours_the_matchers_condition(services):
    """``matchers-condition: or`` makes the control capture match -> refused."""
    document = _load_draft_document()
    document["http"][0]["matchers-condition"] = "or"
    gate = _gate(services, document)
    assert gate["verdict"] == "pending"
    assert "fixture_control" in _failed(gate)
    assert gate["fixtures"]["control"]["native_matched"] is True
    document["http"][0]["matchers-condition"] = "and"
    assert _gate(services, document)["verdict"] == "passed"


def test_native_evaluator_supports_word_part_and_negative():
    matchers = [
        {"type": "word", "part": "header", "words": ["X-Marker: yes"]},
        {"type": "word", "part": "body", "words": ["nope"], "negative": True},
    ]
    result = evaluate_native_matchers(
        matchers, status=200, body="hello", headers=[("X-Marker", "yes")], condition="and",
    )
    assert result["matched"] is True
    assert result["branch"] == "word#0:pass,word#1:pass"
    assert template_needs_body(matchers) is True
    assert template_needs_body([{"type": "status", "status": [200]}]) is False


def _candidate(tmp_path, services) -> dict:
    material = _d097_material(tmp_path)
    result = draft_template(
        DRAFT_CVE, provider=MockTemplateDrafter(), knowledge=services.knowledge.get(DRAFT_CVE),
        source_roots=[material["sources_root"]], draft_dir=tmp_path / "drafts",
        controls=material["controls"],
    )
    assert result["state"] == "drafted"
    return result


def _gate_execution(tmp_path, services, candidate, *, live_scope=True, template=None,
                    draft_path=None):
    template = template or candidate["written"]["template"]
    return gate_execution(
        kind="draft", cve_id=DRAFT_CVE, transport="http", target_url=URL,
        draft_result={"cve_id": DRAFT_CVE,
                      "path": draft_path or candidate["written"]["draft"]["path"],
                      "match_to_assertion": {"assertion": "p_version_observed",
                                             "kind": "version"}},
        template_path=template["path"], template_sha256=template["sha256"],
        template_id=candidate["template_id"], knowledge=services.knowledge.get(DRAFT_CVE),
        case_view=_case_view(services), repo_root=REPO, live_scope_approved=live_scope,
    )


def test_execution_gate_refuses_a_pinned_yaml_that_differs_from_the_gated_draft(
    tmp_path, services
):
    """The gate now checks the ``-t`` artifact, not the declared request."""
    candidate = _candidate(tmp_path, services)
    document = yaml.safe_load(Path(candidate["written"]["draft"]["path"]).read_text())
    document["http"][0]["path"] = ["{{BaseURL}}/smuggled"]
    smuggled = tmp_path / "smuggled-projection.yaml"
    smuggled.write_text(nuclei_template_projection(document), encoding="utf-8")
    gate = _gate_execution(
        tmp_path, services, candidate,
        template={"path": str(smuggled), "sha256": _sha256(smuggled)},
    )
    assert gate["verdict"] == "pending"
    assert gate["live_authorized"] is False
    assert _check(gate, "pinned_template")["ok"] is False
    assert "differs from the gated draft" in _check(gate, "pinned_template")["reason"]


def test_execution_gate_refuses_a_pinned_yaml_with_a_wrong_hash(tmp_path, services):
    candidate = _candidate(tmp_path, services)
    template = dict(candidate["written"]["template"])
    template["sha256"] = "0" * 64
    gate = _gate_execution(tmp_path, services, candidate, template=template)
    assert gate["verdict"] == "pending"
    assert "does not match the declared pin" in _check(gate, "pinned_template")["reason"]


# --------------------------------------------------------------------------- #
# F2 — the runner must use the candidate's own matcher + evidence view
# --------------------------------------------------------------------------- #
def _fake_subprocess(*, template_id: str, body: str, matched: bool, corrupt: bool = False,
                     status: int = 200):
    """A fake ``subprocess.run`` writing one JSONL record + one raw dump.

    ``matched`` controls the JSONL ``matcher-status``; ``corrupt`` writes a match
    record for a response that does **not** satisfy the template (the JSONL/raw
    disagreement the verifier must keep Unknown).
    """
    calls = {"argv": []}

    def run(argv, **kwargs):
        calls["argv"].append(list(argv))
        target = argv[argv.index("-u") + 1]
        out = Path(argv[argv.index("-o") + 1])
        rr_dir = Path(argv[argv.index("-srd") + 1]) / "http"
        rr_dir.mkdir(parents=True, exist_ok=True)
        response = (
            f"HTTP/1.1 {status} " + ("OK" if status == 200 else "Not Found") + "\n"
            "Content-Length: " + str(len(body.encode())) + "\n\n" + body
        )
        matched_at = target if target.endswith("/") else target + "/"
        if matched or corrupt:
            out.write_text(json.dumps({
                "template-id": template_id, "matcher-status": True,
                "url": target, "matched-at": matched_at, "response": response,
            }) + "\n", encoding="utf-8")
        else:
            out.write_text("", encoding="utf-8")
        dump = (
            f"[{template_id}] Dumped HTTP request for {target}\n"
            "GET / HTTP/1.1\nHost: 127.0.0.1:8830\n\n"
            f"[{template_id}] Dumped HTTP response for {target}\n" + response
        )
        (rr_dir / "capture.txt").write_text(dump, encoding="utf-8")
        return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    return run, calls


def _body_template(tmp_path: Path, *, template_id: str = DRAFT_ID) -> dict:
    path = tmp_path / "body-candidate.yaml"
    path.write_text(
        "id: " + template_id + "\ninfo: {name: harmless, severity: info}\n"
        "http:\n  - method: GET\n    path: [\"{{BaseURL}}/\"]\n"
        "    matchers-condition: and\n"
        "    matchers:\n"
        "      - type: status\n        status: [200]\n"
        "      - type: word\n        words: [\"WordPress 4.7.1\"]\n",
        encoding="utf-8",
    )
    return {"path": str(path), "sha256": _sha256(path)}


def _runner(tmp_path, services, template: dict, subprocess_runner, template_id=DRAFT_ID):
    return SubprocessNucleiRunner(
        services.bridge, manifest=RawManifest("test-phase23", repo_root=tmp_path),
        repo_root=tmp_path, verify_binary=False,
        template_path=Path(template["path"]), template_sha256=template["sha256"],
        template_id=template_id, subprocess_runner=subprocess_runner,
        workdir=tmp_path / "runs", allowed_origin=URL,
    )


def test_runner_keeps_the_body_signal_and_agrees_with_the_jsonl(tmp_path, services):
    """Review repro: a body word matcher used to yield ``dsl:pass,word:fail``."""
    body = '<meta name="generator" content="WordPress 4.7.1">'
    template = _body_template(tmp_path)
    fake, calls = _fake_subprocess(template_id=DRAFT_ID, body=body, matched=True)
    runner = _runner(tmp_path, services, template, fake)
    finding = runner.run(target_url=f"{URL}/", template_id=DRAFT_ID, assessment_id="asm-x")

    assert finding["matcher_status"] is True
    assert finding["evidence_inconsistent"] is False
    assert finding["matcher_branch"] == "status:pass,word:pass"
    assert "WordPress 4.7.1" in finding["excerpt"]
    assert finding["evidence_view"]["requires_body"] is True
    assert finding["evidence_view"]["parts"] == ["status", "header", "body"]
    assert finding["response_complete"] is True
    assert finding["received_bytes"] == len(body.encode())
    assert finding["raw_sha256"] and Path(finding["raw_ref"]).name == "capture.txt"
    assert calls["argv"][0][calls["argv"][0].index("-t") + 1] == str(Path(template["path"]))
    # the manifest knows the excerpt it recorded
    assert finding["excerpt_sha256"]


def test_runner_no_match_is_an_observation_not_an_error(tmp_path, services):
    body = '<meta name="generator" content="WordPress 4.7.2">'
    template = _body_template(tmp_path)
    fake, _calls = _fake_subprocess(template_id=DRAFT_ID, body=body, matched=False)
    runner = _runner(tmp_path, services, template, fake)
    finding = runner.run(target_url=f"{URL}/", template_id=DRAFT_ID, assessment_id="asm-y")

    assert finding["matcher_status"] is False
    assert finding["matcher_branch"] == "status:pass,word:fail"
    assert finding["evidence_inconsistent"] is False
    assert finding["response_status"] == 200
    # the response is still evidence: the body stays in the view
    assert "WordPress 4.7.2" in finding["excerpt"]


def test_runner_flags_a_jsonl_raw_disagreement_and_the_verifier_keeps_it_unknown(
    tmp_path, services
):
    """F2(3): the inconsistency gate is never disabled to make a test pass."""
    body = '<meta name="generator" content="WordPress 4.7.2">'   # does NOT match
    template = _body_template(tmp_path)
    fake, _calls = _fake_subprocess(template_id=DRAFT_ID, body=body, matched=True, corrupt=True)
    runner = _runner(tmp_path, services, template, fake)
    finding = runner.run(target_url=f"{URL}/", template_id=DRAFT_ID, assessment_id="asm-z")

    assert finding["matcher_status"] is True
    assert finding["evidence_inconsistent"] is True
    assert "disagree" in finding["evidence_inconsistency_reason"]
    assert finding["matcher_artifact"]["raw_match"] is False


def test_runner_refuses_a_template_swapped_after_binding(tmp_path, services):
    """A candidate YAML changed between binding and the run never executes."""
    body = '<meta name="generator" content="WordPress 4.7.1">'
    template = _body_template(tmp_path)
    fake, _calls = _fake_subprocess(template_id=DRAFT_ID, body=body, matched=True)
    runner = _runner(tmp_path, services, template, fake)
    Path(template["path"]).write_text(
        Path(template["path"]).read_text().replace("4.7.1", "4.9.9"), encoding="utf-8"
    )
    # the argv policy refuses the swapped file before anything is executed
    with pytest.raises(Exception, match="does not match the pin"):
        runner.run(target_url=f"{URL}/", template_id=DRAFT_ID, assessment_id="asm-swap")


def test_the_runner_also_revalidates_the_candidate_after_the_scan(tmp_path, services):
    """Second line of defence: the artifact is re-read and re-verified afterwards."""
    body = '<meta name="generator" content="WordPress 4.7.1">'
    template = _body_template(tmp_path)
    fake, _calls = _fake_subprocess(template_id=DRAFT_ID, body=body, matched=True)
    runner = _runner(tmp_path, services, template, fake)

    def swapping(argv, **kwargs):
        result = fake(argv, **kwargs)
        # simulate a write to the template *during* the scan (after the argv check)
        Path(template["path"]).write_text("id: swapped\nhttp: []\n", encoding="utf-8")
        return result

    runner.subprocess_runner = swapping
    with pytest.raises(Exception, match="pinned candidate template cannot be used"):
        runner.run(target_url=f"{URL}/", template_id=DRAFT_ID, assessment_id="asm-swap2")


# --------------------------------------------------------------------------- #
# F3 — admission + native routing (no flag flipping)
# --------------------------------------------------------------------------- #
def _profile(**overrides) -> dict:
    values = dict(
        transport="http", target_url=URL, allowed_paths=["/"], access_model="U",
        actor_scope="unauth", live_scope_approved=True,
    )
    values.update(overrides)
    return native_scope_profile(**values)


def _candidate_inputs(tmp_path, services):
    candidate = _candidate(tmp_path, services)
    draft = load_draft(Path(candidate["written"]["draft"]["path"]))
    gate = gate_draft(
        draft, cve_id=DRAFT_CVE, knowledge=services.knowledge.get(DRAFT_CVE),
        case_view=_case_view(services),
    )
    assert gate["verdict"] == "passed", gate["reasons"]
    plan_draft = {
        "path": candidate["written"]["draft"]["path"],
        "sha256": draft["sha256"],
        "template_id": candidate["template_id"],
        "check_id": DRAFT_CHECK,
        "match_to_assertion": {"assertion": "p_version_observed", "kind": "version"},
    }
    return candidate, gate, plan_draft


def _admit(services, candidate, gate, plan_draft, profile, template=None):
    template = template or candidate["written"]["template"]
    return admit_draft_candidate(
        profile=profile, draft=plan_draft, gate=gate,
        template_path=template["path"], template_sha256=template["sha256"],
        template_id=candidate["template_id"], cve_id=DRAFT_CVE, repo_root=REPO,
    )


def test_admission_creates_a_native_action_for_the_candidate(tmp_path, services):
    candidate, gate, plan_draft = _candidate_inputs(tmp_path, services)
    admission = _admit(services, candidate, gate, plan_draft, _profile())

    assert admission["state"] == "admitted"
    assert admission["executed"] is False
    action = admission["native_action"]
    assert action["kind"] == "nuclei-native"
    assert action["template_id"] == DRAFT_ID
    assert action["template_sha256"] == candidate["written"]["template"]["sha256"]
    assert action["template_path"] == candidate["written"]["template"]["path"]
    assert action["request"]["method"] == "GET" and action["request"]["path"] == "/"
    assert action["assertion"] == "p_version_observed"
    assert action["runner"] == "subprocess-nuclei"
    assert action["evidence_types"] == ["template", "binary"]
    assert action["executed"] is False
    assert action["argv_preview"][action["argv_preview"].index("-t") + 1] == action["template_path"]
    assert action["argv_policy"]["target_origin"] == URL
    assert admission["admission_id"] and admission["profile"]["complete"] is True


def test_admission_is_pending_without_scope_even_when_the_gate_passed(tmp_path, services):
    candidate, gate, plan_draft = _candidate_inputs(tmp_path, services)
    admission = _admit(services, candidate, gate, plan_draft,
                       _profile(live_scope_approved=False))
    assert admission["state"] == "pending"
    assert admission["native_action"] is None
    assert any("no approved native lab scope" in blocker for blocker in admission["blockers"])

    fixture = _admit(services, candidate, gate, plan_draft, _profile(transport="fake"))
    assert fixture["state"] == "pending" and fixture["native_action"] is None
    assert any("does not reach a real target" in blocker for blocker in fixture["blockers"])

    remote = _admit(services, candidate, gate, plan_draft,
                    _profile(target_url="http://192.0.2.10"))
    assert remote["state"] == "pending" and remote["native_action"] is None
    assert any("loopback" in blocker for blocker in remote["blockers"])


def test_admission_is_refused_with_scope_but_no_passed_gate(tmp_path, services):
    candidate, gate, plan_draft = _candidate_inputs(tmp_path, services)
    refused_gate = {"verdict": "pending", "reasons": ["fixture_positive: native matcher failed"]}
    admission = _admit(services, candidate, refused_gate, plan_draft, _profile())
    assert admission["state"] == "refused"
    assert admission["native_action"] is None
    assert any("draft_gate" in blocker for blocker in admission["blockers"])


def test_admission_is_refused_when_the_path_is_outside_the_allowlist(tmp_path, services):
    candidate, gate, plan_draft = _candidate_inputs(tmp_path, services)
    admission = _admit(services, candidate, gate, plan_draft,
                       _profile(allowed_paths=["/wp-login.php"]))
    assert admission["state"] == "refused"
    assert admission["native_action"] is None
    assert any("widen the frozen request scope" in blocker for blocker in admission["blockers"])


def test_admission_is_refused_when_the_pinned_yaml_changed(tmp_path, services):
    candidate, gate, plan_draft = _candidate_inputs(tmp_path, services)
    template = dict(candidate["written"]["template"])
    template["sha256"] = "0" * 64
    admission = _admit(services, candidate, gate, plan_draft, _profile(), template=template)
    assert admission["state"] == "refused"
    assert admission["native_action"] is None
    assert any("pinned_artifact" in blocker for blocker in admission["blockers"])


def test_only_an_admitted_draft_is_routed_to_the_native_runner():
    """Routing is keyed on the admitted check id, not on the draft prefix."""
    runner = types.SimpleNamespace(is_live=True, name="nuclei-subprocess")
    view = types.SimpleNamespace(replay=types.SimpleNamespace(runner=runner))
    assert Coordinator._nuclei_runner_kind(view, DRAFT_CHECK) == RUNNER_HTTP_ADAPTER
    view._native_checks = {DRAFT_CHECK}
    assert Coordinator._nuclei_runner_kind(view, DRAFT_CHECK) == RUNNER_SUBPROCESS
    # a fixture runner cannot serve a native action
    view.replay = types.SimpleNamespace(runner=types.SimpleNamespace(is_live=False))
    assert Coordinator._nuclei_runner_kind(view, DRAFT_CHECK) == RUNNER_HTTP_ADAPTER


# --------------------------------------------------------------------------- #
# F3 — end to end: model draft -> admission -> native runner -> ledger
# --------------------------------------------------------------------------- #
class _Planner(MockProvider):
    role = "coordinator"

    def __init__(self, preference):
        self.preference = list(preference)

    def _coordinator(self, ctx: dict) -> dict:
        candidates = ctx.get("candidate_tasks") or []
        if not candidates:
            return {"kind": "plan", "stop": True, "stop_reason": "no-candidate-task"}
        chosen = next((item for item in candidates
                       if item.get("check_id") in self.preference), None)
        chosen = chosen or candidates[0]
        return {"kind": "plan", "stop": False, "task_id": chosen.get("task_id"),
                "discriminating_question": chosen.get("discriminating_question"),
                "why_useful": chosen.get("why_useful")}


def _args(tmp_path, **overrides) -> argparse.Namespace:
    values = dict(
        url=URL, cve=DRAFT_CVE, provider="mock", transport="http",
        tools="on", allow_native_tools=True, nuclei_binary=None, wpscan_binary=None,
        case_id=f"{DRAFT_CVE}__vuln", fake_responses=None, run_id="test-phase23-native",
        out=str(tmp_path / "run"), config=str(cli.DEFAULT_CONFIG), timeout=5.0,
        draft_fixture_dir=None, draft_sources_root=None,
        validation_controls_dir=None, draft_surfaces_root=None,
    )
    values.update(overrides)
    return argparse.Namespace(**values)


def _d097_material(tmp_path: Path, *, cve_id: str = DRAFT_CVE,
                   kind: str = "capture") -> dict:
    """Synthetic observation packet + typed control registry (D-097 test double)."""
    packet = d097_support.write_packet(tmp_path / "d097-packet", cve_id=cve_id)
    controls = d097_support.write_controls(tmp_path / "d097-controls", cve_id=cve_id,
                                           kind=kind)
    registry = d097_support.write_control_registry(tmp_path / "validation-controls",
                                                   controls)
    return {"packet": packet, "controls": controls, "registry": registry,
            "sources_root": str(packet["root"]),
            "controls_dir": str(registry.parent)}


def _draft_fixture_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "draft-fixtures"
    directory.mkdir(parents=True, exist_ok=True)
    shutil.copy(DRAFTS_DIR / "fixture-registry.json", directory / "fixture-registry.json")
    return directory


def _capture_response(path: Path) -> dict:
    parsed = parse_capture(Path(path).read_text(encoding="utf-8"))
    return {"status": parsed["status"], "headers": parsed["headers"], "body": parsed["body"]}


def _run_assess(tmp_path, services, *, subprocess_runner, run_id="test-phase23-native"):
    contracts = cli._assess_contracts(services, True)
    providers = {
        "coordinator": _Planner([DRAFT_CHECK]),
        "verifier": MockProvider("verifier"),
    }
    for role in ("recon", "nuclei", "specialist"):
        providers[role] = MockContractInterpreter(role, contracts)
    providers[DRAFTER_ROLE] = MockTemplateDrafter()
    runner = SubprocessNucleiRunner(
        services.bridge, manifest=RawManifest(run_id), verify_binary=False,
        subprocess_runner=subprocess_runner, workdir=tmp_path / "tools",
        run_id=run_id, allowed_origin=URL,
    )
    material = _d097_material(tmp_path)
    args = _args(tmp_path, run_id=run_id, draft_fixture_dir=str(_draft_fixture_dir(tmp_path)),
                 draft_sources_root=material["sources_root"],
                 validation_controls_dir=material["controls_dir"])
    with contextlib.redirect_stdout(io.StringIO()):
        report = cli._run_assess(
            args, providers=providers,
            transport=FakeTransport(responses={f"GET {URL}/": _capture_response(VULN_CAPTURE)}),
            nuclei_runner=runner,
        )
    return report, runner


def test_admitted_candidate_runs_the_pinned_yaml_through_the_native_runner(
    tmp_path, services
):
    body = '<meta name="generator" content="WordPress 4.7.1">'
    fake, calls = _fake_subprocess(template_id=DRAFT_ID, body=body, matched=True)
    report, runner = _run_assess(tmp_path, services, subprocess_runner=fake)

    trace = report["nuclei_trace"]
    # 1. the admission record is explicit and executed nothing
    admission = trace["admission"]
    assert admission["state"] == "admitted"
    assert admission["executed"] is False
    assert admission["admission_id"]
    assert admission["template_id"] == DRAFT_ID
    assert admission["template_sha256"]
    assert admission["profile_complete"] is True

    # 2. the runner was bound to the candidate, not to the 24917 defaults
    assert runner.template_id == DRAFT_ID
    assert runner.template_sha256 == admission["template_sha256"]
    assert Path(runner.template_path).name == f"template-{DRAFT_CVE}.yaml"
    argv = calls["argv"][0]
    assert argv[argv.index("-t") + 1] == str(runner.template_path)

    # 3. routing + evidence kinds: template + binary, never a derived HTTP probe
    assert trace["scheduled"]["runner"] == RUNNER_SUBPROCESS
    assert trace["scheduled"]["evidence_types"] == [EVIDENCE_TEMPLATE, EVIDENCE_BINARY]
    assert trace["binary_attempt"]["attempted"] is True
    assert trace["called"]["called"] is True
    assert trace["draft_http"]["ran"] is False

    # 4. the claim the worker could decide comes from the body the runner kept
    version = next(item for item in report["version_claims"] if item["check_id"] == DRAFT_CHECK)
    assert version["value"] == "True" and version["version"] == "4.7.1"
    # the version observation decides B; no impact-path probe ran in this test, so
    # the honest verdict stays Unknown (a release token is not an impact path).
    assert report["B"] == "True"
    assert report["prediction"] == "Unknown"
    assert report["tools"]["nuclei"]["template_id"] == DRAFT_ID
    assert report["tools"]["nuclei"]["template_sha256"] == admission["template_sha256"]
    binding = report["tools"]["nuclei"]["runner_binding"]
    assert binding["bound_to"] == "candidate"
    assert binding["admission_id"] == admission["admission_id"]


def test_a_no_match_native_run_keeps_the_claim_unknown(tmp_path, services):
    body = '<meta name="generator" content="WordPress 4.7.2">'
    fake, _calls = _fake_subprocess(template_id=DRAFT_ID, body=body, matched=False)
    report, _runner = _run_assess(
        tmp_path, services, subprocess_runner=fake, run_id="test-phase23-nomatch",
    )
    trace = report["nuclei_trace"]
    assert trace["admission"]["state"] == "admitted"
    assert trace["called"]["called"] is True
    step = next(item for item in report["steps"] if item["check_id"] == DRAFT_CHECK)
    assert step["claims"][0]["value"] == "Unknown"      # no-match is not False
    assert trace["no_match"] and trace["no_match"][0]["value"] == "Unknown"


def test_an_inconsistent_native_run_keeps_the_claim_unknown_end_to_end(tmp_path, services):
    """A JSONL match the raw response does not support never becomes Applicable.

    The body still carries the release token (so the claim layer alone *would* say
    True), but the raw response is a 404, which fails the template's status matcher.
    The two channels disagree; the verifier must downgrade the decisive claim.
    """
    body = '<meta name="generator" content="WordPress 4.7.1">'
    fake, _calls = _fake_subprocess(template_id=DRAFT_ID, body=body, matched=True,
                                    status=404)
    report, _runner = _run_assess(
        tmp_path, services, subprocess_runner=fake, run_id="test-phase23-inconsistent",
    )
    records = [json.loads(line) for line in
               (Path(report["out_dir"]) / "ledger.jsonl").read_text().splitlines()]
    observation = next(record["payload"] for record in records
                       if record["kind"] == "observation"
                       and record["payload"].get("check_id") == DRAFT_CHECK)
    assert observation["result"]["nuclei"]["evidence_inconsistent"] is True
    step = next(item for item in report["steps"] if item["check_id"] == DRAFT_CHECK)
    assert step["claims"][0]["value"] == "Unknown"
    assert step["verifier"]["acceptance"] == "partial"
    assert report["prediction"] != "Applicable"


def test_a_draft_without_native_scope_stays_pending(tmp_path, services):
    """Same candidate, no --allow-native-tools: no action, nothing scheduled."""
    body = '<meta name="generator" content="WordPress 4.7.1">'
    fake, calls = _fake_subprocess(template_id=DRAFT_ID, body=body, matched=True)
    contracts = cli._assess_contracts(services, True)
    providers = {
        "coordinator": _Planner([DRAFT_CHECK]),
        "verifier": MockProvider("verifier"),
    }
    for role in ("recon", "nuclei", "specialist"):
        providers[role] = MockContractInterpreter(role, contracts)
    providers[DRAFTER_ROLE] = MockTemplateDrafter()
    runner = SubprocessNucleiRunner(
        services.bridge, manifest=RawManifest("test-phase23-noscope"), verify_binary=False,
        subprocess_runner=fake, workdir=tmp_path / "tools",
        run_id="test-phase23-noscope", allowed_origin=URL,
    )
    args = _args(
        tmp_path, run_id="test-phase23-noscope", allow_native_tools=False,
        draft_fixture_dir=str(_draft_fixture_dir(tmp_path)),
    )
    with contextlib.redirect_stdout(io.StringIO()):
        report = cli._run_assess(
            args, providers=providers,
            transport=FakeTransport(responses={f"GET {URL}/": _capture_response(VULN_CAPTURE)}),
            nuclei_runner=runner,
        )
    # D-074 guard: native tools on the live transport need the explicit flag, so the
    # run stops before any candidate/admission exists - nothing is executed.
    assert report["ok"] is False and report["rc"] == 2
    assert "--allow-native-tools" in report["error"]
    assert "nuclei_trace" not in report
    assert calls["argv"] == []
