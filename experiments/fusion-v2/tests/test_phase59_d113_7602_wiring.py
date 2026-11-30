"""Phase 59 — D-113: 7602 wiring (boolean version→B, planner schedule, excerpt budget).

D-113 (ACCEPTED 2026-11-26) fixes the three mechanism gaps that kept CVE-2018-7602
`Unknown` in GĐ4 P4 even though both signals worked:

1. **``p_core_version_lt_759`` → B.** ``B`` used to be derivable only from a version
   *string* claim (``p_version_observed``-style), which Drupal 7 does not expose.  The
   mapping now annotates the boolean condition with ``is_version_condition: true`` and
   ``version_condition_of: p_product_drupal7``; the conclusion engine reads the
   annotation (no CVE id in the code) and derives
   ``B = p_product_drupal7 ∧ p_core_version_lt_759`` (7.58 → True, 7.59 → False).
2. **The planner schedules it.**  The condition is neither an identity id nor a
   ``paths.all_of`` member, so neither existing branch asked for it; it is now added
   by name while it is undecided, and treated as decisive while ``B`` is undeclared.
3. **The session-probe excerpt budget.**  ``probe_authenticated_session`` is prose-only,
   so the 8,000-char head stopped before ``form_id=user_cancel_confirm_form``; a
   bounded per-(CVE, probe) budget (16,000) now keeps the decisive token in view.

The fixtures are the **measured** captures: the preflight pair
``gd4-preflight-2026-11-25/7602-d7/`` (CHANGELOG 7.58/7.59, the auth confirm form, the
X-Generator pair) and, for the budget, the same capture the P4 run used.  No lab, no
socket, no model call: the ledger is driven directly and the HTTP layer is only used
to build an excerpt from the saved bytes.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
PREFLIGHT = (FUSION_ROOT / "arm-u" / "benchmark-n63" / "offline-review"
             / "gd4-preflight-2026-11-25" / "7602-d7")
CHANGELOG_758 = PREFLIGHT / "7602-d758-06-CHANGELOG.txt.http.txt"
CHANGELOG_759 = PREFLIGHT / "7602-d759-06-CHANGELOG.txt.http.txt"
SESSION_CAPTURE = PREFLIGHT / "7602-d758-04-auth-user-1-cancel.http.txt"
XGEN_758 = PREFLIGHT / "7602-d758-07-root-xgenerator.http.txt"
XGEN_759 = PREFLIGHT / "7602-d759-07-root-xgenerator.http.txt"

if str(FUSION_ROOT) not in sys.path:
    sys.path.insert(0, str(FUSION_ROOT))

import cli  # noqa: E402
from adapters.benchmark import DEFAULT_CATALOG_VERSION  # noqa: E402
from adapters.knowledge import KnowledgeAdapter  # noqa: E402
from adapters.live import LiveAdapter, load_excerpt_budgets  # noqa: E402
from rules import conclusion as conclusion_rules  # noqa: E402
from runtime.coordinator import Coordinator  # noqa: E402
from runtime.executor import Executor  # noqa: E402
from runtime.ledger import Ledger  # noqa: E402
from runtime.raw_manifest import RawManifest  # noqa: E402
from runtime.transport import TransportResponse  # noqa: E402
from schemas import Claim  # noqa: E402

CVE = "CVE-2018-7602"
CASE_VULN = "CVE-2018-7602__vuln"
CASE_FIXED = "CVE-2018-7602__fixed"
VERSION_CONDITION = "p_core_version_lt_759"
IDENTITY_CONDITION = "p_product_drupal7"
SESSION_CONDITION = "p_authenticated_session"
CHANGELOG_PROBE = "observe_changelog_version"
SESSION_PROBE = "probe_authenticated_session"
AID = "asm-d113-7602"
SCOPE = "s1"


# --------------------------------------------------------------------------- #
# helpers — measured captures drive the claims
# --------------------------------------------------------------------------- #
def _response_text(path: Path) -> str:
    text = path.read_text(encoding="utf-8", errors="replace")
    marker = "### response\n"
    assert marker in text, path
    return text.split(marker, 1)[1]


def _response_body(path: Path) -> str:
    response = _response_text(path).replace("\r\n", "\n")
    return response.partition("\n\n")[2]


def _changelog_version(path: Path) -> int:
    """The numeric D7 minor line 2 of the CHANGELOG capture (e.g. 58 / 59)."""
    import re

    first_lines = _response_body(path).splitlines()[:6]
    for line in first_lines:
        match = re.search(r"Drupal 7\.(\d+)", line)
        if match:
            return int(match.group(1))
    raise AssertionError(f"no Drupal 7.<xx> token in {path}")


def _scope() -> dict:
    return {"assessment_id": AID, "target_id": "tgt-d113", "cve_id": CVE,
            "access_model": "auth", "actor_scope": "uid1"}


def _accept(ledger: Ledger, assertion_id: str, value: str,
            assessment_id: str = AID, scope_key: str = SCOPE,
            cve_id: str = CVE) -> None:
    claim = Claim(
        claim_id=f"claim-{assertion_id}-{value}", run_id="run-d113",
        assessment_id=assessment_id, assertion_id=assertion_id, value=value,
        evidence_refs=[f"obs-{assertion_id}"], source_group="test",
        scope=_scope(), acceptance="accepted",
        reason=f"{assertion_id} = {value} (measured capture fixture)",
    )
    ledger.record_claim(claim, cve_id=cve_id, scope_key=scope_key, assessment_id=assessment_id)
    ledger.apply_claim(claim, cve_id=cve_id, scope_key=scope_key,
                       evidence=[{"claim_id": claim.claim_id,
                                  "observation_id": f"obs-{assertion_id}"}],
                       assessment_id=assessment_id)


def _ledger(identity: bool, changelog_line: int | None, session: bool) -> Ledger:
    ledger = Ledger("run-d113", assessment_id=AID)
    ledger.init_assertions(
        [IDENTITY_CONDITION, VERSION_CONDITION, SESSION_CONDITION],
        assessment_id=AID, cve_id=CVE, scope_key=SCOPE)
    if identity:
        _accept(ledger, IDENTITY_CONDITION, "True")
    if changelog_line is not None:
        _accept(ledger, VERSION_CONDITION, "True" if changelog_line < 59 else "False")
    if session:
        _accept(ledger, SESSION_CONDITION, "True")
    return ledger


def _conclude(services, ledger: Ledger, *, b_deriver=conclusion_rules.b_from_version_claim):
    knowledge = services.knowledge.get(CVE)
    case = next(item for item in services.cases if item["case_id"] == CASE_VULN)
    return conclusion_rules.conclude_from_ledger(
        methods_case=case, ctx=services.ctx, ledger=ledger, knowledge=knowledge,
        assessment_id=AID, cve_id=CVE, scope_key=SCOPE,
        b_deriver=b_deriver, evidence_contracts=services.live_contracts,
    )


# --------------------------------------------------------------------------- #
# 1. the mapping annotation + the identity probe promotion
# --------------------------------------------------------------------------- #
def test_the_mapping_annotates_the_boolean_version_condition():
    knowledge = KnowledgeAdapter().get(CVE)
    condition = knowledge.conditions[VERSION_CONDITION]
    assert condition["kind"] == "build"
    assert condition["observable"] is True
    assert condition["is_version_condition"] is True
    assert condition["version_condition_of"] == IDENTITY_CONDITION
    # the annotation is the only new field: every other 7602 condition is unannotated
    for cond_id, spec in knowledge.conditions.items():
        if cond_id != VERSION_CONDITION:
            assert spec["is_version_condition"] is False, cond_id
            assert spec["version_condition_of"] is None, cond_id
    # no other CVE of the benchmark carries the annotation
    adapter = KnowledgeAdapter()
    for cve_id in adapter.cve_ids():
        if cve_id == CVE:
            continue
        for cond_id, spec in adapter.get(cve_id).conditions.items():
            assert not spec.get("is_version_condition"), (cve_id, cond_id)
    # the conclusion path is unchanged (annotation is not a conclusion-rule change)
    assert knowledge.paths[0]["all_of"] == [SESSION_CONDITION]
    # and B is tracked, so the ledger records the claim
    ids = conclusion_rules.assertion_ids_for(knowledge)
    assert "B" in ids and VERSION_CONDITION in ids and IDENTITY_CONDITION in ids


def test_the_identity_probe_is_verified_on_the_case_control_pair():
    knowledge = KnowledgeAdapter().get(CVE)
    probe = knowledge.interpretation_contracts["probes"]["observe_xgenerator_drupal"]
    assert probe["validation_status"] == "verified"
    assert probe["maps_to"] == IDENTITY_CONDITION
    for capture in (XGEN_758, XGEN_759):
        text = capture.read_text(encoding="utf-8")
        assert "X-Generator: Drupal 7" in text
        assert "X-Generator: Drupal 7." not in text      # family only, no minor


# --------------------------------------------------------------------------- #
# 2. B wiring: the boolean condition decides the build verdict
# --------------------------------------------------------------------------- #
def test_b_is_true_on_758_and_false_on_759_from_the_measured_changelogs(services):
    line_758 = _changelog_version(CHANGELOG_758)
    line_759 = _changelog_version(CHANGELOG_759)
    assert (line_758, line_759) == (58, 59)          # fixtures are the measured pair

    vulnerable = _conclude(services, _ledger(True, line_758, session=True))
    assert vulnerable["evidence"]["B"] is True
    assert vulnerable["prediction"] == "Applicable"

    fixed = _conclude(services, _ledger(True, line_759, session=True))
    assert fixed["evidence"]["B"] is False
    assert fixed["prediction"] == "Not Applicable"


def test_the_identity_condition_is_required_for_b(services):
    """``B = identity ∧ condition``: without the identity the build stays Unknown."""
    out = _conclude(services, _ledger(False, 58, session=True))
    assert out["evidence"]["B"] in ("Unknown", None)
    assert out["prediction"] == "Unknown"
    # the deriver records WHY B was withheld (fail-closed, explicit)
    b_reasons = " ".join(out["evidence"].get("b_reasons") or [])
    assert "identity" in b_reasons.lower()

    # control: when the identity IS accepted the same claim decides B
    assert _conclude(services, _ledger(True, 58, session=True))["evidence"]["B"] is True


def test_b_without_the_annotation_is_not_derived(services):
    """Mutation: the same claims with the annotation removed leave B Unknown."""
    knowledge = services.knowledge.get(CVE)
    stripped = type(knowledge)(**{**knowledge.__dict__})
    stripped.conditions = {
        cond_id: ({**spec, "is_version_condition": False, "version_condition_of": None}
                  if cond_id == VERSION_CONDITION else spec)
        for cond_id, spec in knowledge.conditions.items()}

    case = next(item for item in services.cases if item["case_id"] == CASE_VULN)
    derived = conclusion_rules.b_from_version_claim(
        ledger=_ledger(True, 58, session=True), knowledge=stripped, methods_case=case,
        ctx=services.ctx, assessment_id=AID, cve_id=CVE, scope_key=SCOPE,
        evidence_contracts=services.live_contracts)
    assert derived["B"] in ("Unknown", None)
    assert any("no accepted version claim" in reason for reason in derived["b_reasons"])


def test_a_conflicting_version_condition_stays_unknown(services):
    ledger = _ledger(True, 58, session=True)
    conflict = Claim(
        claim_id="claim-changelog-conflict", run_id="run-d113", assessment_id=AID,
        assertion_id=VERSION_CONDITION, value="False", evidence_refs=["obs-other"],
        source_group="test", scope=_scope(), acceptance="accepted",
        reason="contradicting capture",
    )
    ledger.record_claim(conflict, cve_id=CVE, scope_key=SCOPE, assessment_id=AID)
    ledger.apply_claim(conflict, cve_id=CVE, scope_key=SCOPE, evidence=[], assessment_id=AID)
    out = _conclude(services, ledger)
    assert out["evidence"]["B"] in ("Unknown", None)


# --------------------------------------------------------------------------- #
# 3. the planner schedules the version probe
# --------------------------------------------------------------------------- #
def _coordinator(services, case_id: str = CASE_VULN):
    knowledge = services.knowledge.get(CVE)
    aid = services.bridge.assessment_id(case_id)
    request = services.bridge.assessment_request(
        aid, allowed_paths=cli._allowed_paths(knowledge),
        catalog_version=DEFAULT_CATALOG_VERSION)
    ledger = Ledger("run-d113-planner", assessment_id=aid)
    coord = Coordinator(
        request=request, knowledge=knowledge, ledger=ledger,
        providers={"coordinator": None}, executor=Executor(request, services.replay,
                                                           "run-d113-planner", mode="offline"),
        replay_adapter=services.replay, methods_ctx=services.ctx, bridge=services.bridge,
    )
    return coord


def test_the_planner_asks_for_the_version_probe_while_b_is_unknown(services):
    coord = _coordinator(services)
    tasks = coord._candidate_tasks()
    checks = [task.check_id for task in tasks]
    assert CHANGELOG_PROBE in checks, checks
    # the identity probe is asked for too (identity is still undecided)
    assert "observe_xgenerator_drupal" in checks
    task = next(t for t in tasks if t.check_id == CHANGELOG_PROBE)
    assert VERSION_CONDITION in task.assertions

    # and it counts as decisive: the planner must not stop while it is un-run
    empty = _ledger(False, None, session=False)
    result = _conclude(services, empty)
    decisive = Coordinator._decisive_candidates(
        tasks, result, contracts=coord._probe_contracts())
    assert CHANGELOG_PROBE in [t.check_id for t in decisive]


def test_the_version_probe_is_not_asked_for_once_its_claim_is_accepted(services):
    coord = _coordinator(services)
    # the coordinator's ledger is the one `_candidate_tasks` reads
    _accept(coord.ledger, IDENTITY_CONDITION, "True", coord.assessment_id,
            coord.scope_key, coord.cve_id)
    _accept(coord.ledger, VERSION_CONDITION, "True", coord.assessment_id,
            coord.scope_key, coord.cve_id)
    checks = [task.check_id for task in coord._candidate_tasks()]
    assert CHANGELOG_PROBE not in checks


def test_without_the_annotation_the_planner_never_asks_for_it(services):
    """Mutation: strip the annotation from the knowledge view → no task."""
    coord = _coordinator(services)
    coord.knowledge.conditions[VERSION_CONDITION]["is_version_condition"] = False
    checks = [task.check_id for task in coord._candidate_tasks()]
    assert CHANGELOG_PROBE not in checks


# --------------------------------------------------------------------------- #
# 4. the bounded excerpt budget keeps the decisive form token in view
# --------------------------------------------------------------------------- #
def _session_response() -> TransportResponse:
    response = _response_text(SESSION_CAPTURE).replace("\r\n", "\n")
    head, _, body = response.partition("\n\n")
    lines = head.splitlines()
    status = lines[0].split(" ", 2)          # HTTP/1.1 200 OK
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()
    return TransportResponse(status=int(status[1]), reason=status[2] if len(status) > 2 else "",
                             headers=headers, raw_headers={k: v for k, v in headers.items()},
                             body=body.encode("utf-8"))


def _adapter(services, tmp_path):
    budgets = load_excerpt_budgets()
    return LiveAdapter(
        bridge=services.bridge, knowledge=services.knowledge,
        transport=None, target_config={}, raw_dir=tmp_path / "raw",
        raw_manifest=RawManifest("phase59", repo_root=REPO),
        evidence_contracts=services.live_contracts, repo_root=REPO,
        excerpt_budgets=budgets["budgets"], excerpt_budgets_meta=budgets["meta"],
    )


def test_the_budget_keeps_the_confirm_form_token_in_view(services, tmp_path):
    budgets = load_excerpt_budgets()
    key = (CVE, SESSION_PROBE)
    assert budgets["budgets"][key] == 16000
    entry = next(item for item in budgets["meta"]["entries"]
                 if (item["cve_id"], item["check_id"]) == key)
    assert entry["max_chars"] == 16000
    # measured rationale, not a guess
    document = json.loads((FUSION_ROOT / "config" / "excerpt-budgets.json")
                          .read_text(encoding="utf-8"))
    rationale = next(item["rationale"] for item in document["budgets"]
                     if item["cve_id"] == CVE and item["check_id"] == SESSION_PROBE)
    text = " ".join(rationale)
    assert "11,717" in text and "12,222" in text

    adapter = _adapter(services, tmp_path)
    response = _session_response()
    assert b"user_cancel_confirm_form" in response.body

    default_view, meta_default = adapter._excerpt(response, "http://127.0.0.1:1/user/1/cancel",
                                                 contract={}, max_chars=8000)
    assert "user_cancel_confirm_form" not in default_view
    assert meta_default["truncated"] is True

    wide, meta_wide = adapter._excerpt(
        response, "http://127.0.0.1:1/user/1/cancel", contract={},
        max_chars=adapter.excerpt_max_chars(CVE, SESSION_PROBE))
    assert "user_cancel_confirm_form" in wide
    assert "form_build_id" in wide
    assert meta_wide["max_chars"] == 16000
    # the probe's own budget is the only one affected for this CVE
    assert adapter.excerpt_max_chars(CVE, CHANGELOG_PROBE) == adapter.max_chars
    assert adapter.excerpt_max_chars("CVE-2015-3440", "probe_comment_form") == 96000
