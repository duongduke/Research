"""Phase 14 (D-070 §8 Fix 2) — oversized window spans are split, not dropped.

The review of fix-v1 (2026-11-03) reproduced a P1 defect: when the merged anchor
span exceeded ``MAX_WINDOW_BYTES`` the whole span was dropped (``windows=[]``), so
a synthetic UM page whose **raw** text matched ``true_when`` produced an excerpt
that matched ``false_when`` — a false absence created by the view itself.

What is tested here:

* the oversized merged span is split into per-anchor windows, every witness
  token survives, and the total window bytes stay under the budget;
* when the budget cannot hold every anchor the view is flagged
  ``coverage_incomplete`` (+ the omitted offsets), it is not silently truncated;
* the verifier refuses an **absence-based** conclusion (False, or a True claim
  contradicted by ``false_when``) from a truncated/coverage-incomplete view and
  downgrades it to Unknown; a positive match stays valid evidence;
* header/status-only checks are not affected by view truncation.

Offline only: ``FakeTransport``, no socket, no provider.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import adapters.live as live_module
from adapters.live import LiveAdapter
from rules import claims
from rules.verifier import _contract_verdict, _contract_verdict as verifier_verdict
from runtime.ledger import now_utc
from runtime.raw_manifest import RawManifest
from runtime.transport import FakeTransport
from schemas import Claim, Observation

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

#: The review's synthetic UM body (markers ~2500 chars apart, past the head).
UM_BODY = '<body class="page-id-6">' + "A" * 19000
for _marker in ("HTTP/1.1", "<body", "page-id-6", "um-form", "user_login-7", "_wpnonce"):
    UM_BODY += " " + _marker + " " + "B" * 2490

#: page-id-6 in the head and no form marker anywhere: ``false_when`` matches, but
#: only because the (truncated) view does not contain the rest of the page.
UM_BODY_ABSENT = '<body class="page-id-6">' + "A" * 20000


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _adapter(services, tmp_path, case_id, response, base_url):
    manifest = RawManifest("phase14-f2", repo_root=REPO)
    adapter = LiveAdapter(
        bridge=services.bridge, knowledge=services.knowledge,
        transport=FakeTransport(default_response=response),
        target_config={case_id: {"base_url": base_url}},
        raw_dir=tmp_path / "raw", raw_manifest=manifest,
        evidence_contracts=services.live_contracts, repo_root=REPO,
    )
    return adapter, manifest


def _claim(services, case_id, check_id, assertion_id, value, record, run_id, manifest):
    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    knowledge = services.knowledge.get(cve_id)
    request = services.bridge.assessment_request(assessment_id, allowed_paths=["/"])
    observation = Observation(
        observation_id=f"obs-{run_id}", run_id=run_id, assessment_id=assessment_id,
        task_id=f"task-{run_id}", target_id=request.target_id,
        component=services.bridge.case_view(assessment_id).get("component"),
        cve_id=knowledge.cve_id, actor_scope=request.actor_scope,
        timestamp=now_utc(), tool="fake-live", tool_version="phase14-f2",
        check_id=check_id, execution_status="ok",
        artifact_refs=[record["artifact_ref"]], artifact_hashes=[record["artifact_sha256"]],
        acquisition_mode="live", result=record,
    )
    proposal = Claim(
        claim_id=f"claim-{run_id}", run_id=run_id, assessment_id=assessment_id,
        assertion_id=assertion_id, value=value,
        evidence_refs=[observation.observation_id], source_group=f"live:{check_id}",
        scope=claims.scope_for(request, knowledge.cve_id), acceptance="pending",
        reason="synthetic model proposal",
        details={"check_id": check_id, "excerpt_sha256": record["excerpt_sha256"]},
    )
    return claims.accept(
        proposal, knowledge=knowledge, request=request,
        observations={observation.observation_id: observation},
        raw_manifest=manifest, evidence_contracts=services.live_contracts,
    )


def _run(services, tmp_path, case_id, check_id, assertion_id, value, body, run_id,
         headers=None):
    base_url = "http://127.0.0.1:8830"
    response = {"status": 200, "reason": "OK",
                "headers": headers or {"Content-Type": "text/html; charset=UTF-8"},
                "body": body}
    adapter, manifest = _adapter(services, tmp_path, case_id, response, base_url)
    outcome = adapter.lookup(services.bridge.assessment_id(case_id), check_id)
    record = outcome["records"][0]
    accepted = _claim(services, case_id, check_id, assertion_id, value, record,
                      run_id, manifest)
    return accepted, record, manifest


# --------------------------------------------------------------------------- #
# the review's reproduction
# --------------------------------------------------------------------------- #
def test_oversized_merged_span_is_split_and_keeps_every_witness(services, tmp_path):
    accepted, record, _manifest = _run(
        services, tmp_path, "CVE-2023-3460__vuln", "probe_um_register_form",
        "p_open_registration_form", "True", UM_BODY, "f2-oversized",
    )
    excerpt = record["excerpt"]
    for marker in ("um-form", "user_login-7", "_wpnonce"):
        assert marker in excerpt, marker

    verdict = _contract_verdict(excerpt, services.live_contracts["probe_um_register_form"])
    assert verdict["true_match"] is True
    assert verdict["false_match"] is False

    assert record["truncated"] is True
    assert record["coverage_incomplete"] is False
    assert len(record["excerpt_windows"]) > 1, "the merged span must be split"
    kept = sum(window["length"] for window in record["excerpt_windows"])
    assert kept <= live_module.MAX_WINDOW_BYTES
    # every window points at bytes that really contain the witness
    raw = Path(record["artifact_ref"]).read_bytes()
    for window in record["excerpt_windows"]:
        assert raw[window["raw_offset"]:window["raw_offset"] + window["length"]]

    assert accepted.value == "True"
    assert accepted.acceptance == "accepted"


def test_the_old_single_span_would_have_exceeded_the_budget():
    """The merged span is genuinely too big: the split is required, not cosmetic."""
    full = "HTTP/1.1 200 OK\n\n" + UM_BODY
    anchors = live_module._pattern_anchors(
        full, 8000, live_module._anchor_patterns(
            live_module.load_live_contracts()["probe_um_register_form"]))
    head, merged = live_module._windows_for(
        full, 8000, sorted(anchors, key=lambda item: (item[2], item[0])),
        live_module.MATCH_WINDOW_RADIUS, live_module.MATCH_WINDOW_MERGE_GAP)
    assert len(merged) == 1
    assert live_module._windows_bytes(full, merged) > live_module.MAX_WINDOW_BYTES


def test_coverage_incomplete_is_flagged_when_the_budget_cannot_hold_every_anchor():
    body = "A" * 9000 + "".join(f" token{index:02d}-marker " + "Z" * 6000 for index in range(10))
    full = "HTTP/1.1 200 OK\n\n" + body
    patterns = [f"(?s)token{index:02d}-marker" for index in range(10)]

    head_end, windows, gaps = live_module._signal_windows(full, 8000, patterns)

    assert len(windows) == live_module.MAX_MATCH_WINDOWS
    assert gaps, "the anchors that did not fit must be reported"
    assert live_module._windows_bytes(full, windows) <= live_module.MAX_WINDOW_BYTES
    # each reported gap really holds one of the omitted anchors
    for start, end in gaps:
        assert "token" in full[start:end]


def test_excerpt_meta_carries_the_coverage_flag_and_offsets():
    body = "A" * 9000 + "".join(f" token{index:02d}-marker " + "Z" * 6000 for index in range(10))
    adapter = object.__new__(LiveAdapter)
    adapter.max_chars = 8000
    contract = {
        "extract": {"patterns": [f"(?s)token{index:02d}-marker" for index in range(10)],
                    "group": 0},
    }
    from runtime.transport import TransportResponse
    response = TransportResponse(200, "OK", {}, body)
    excerpt, meta = adapter._excerpt(response, "http://127.0.0.1:8830", contract)

    assert meta["coverage_incomplete"] is True
    assert meta["coverage_gaps"]
    assert "excerpt coverage incomplete" in excerpt
    for gap in meta["coverage_gaps"]:
        assert isinstance(gap["raw_offset"], int) and gap["length"] > 0


# --------------------------------------------------------------------------- #
# verifier: absence in a cut view is not evidence of absence
# --------------------------------------------------------------------------- #
def test_false_claim_from_a_truncated_view_is_downgraded_to_unknown(services, tmp_path):
    accepted, record, _manifest = _run(
        services, tmp_path, "CVE-2023-3460__vuln", "probe_um_register_form",
        "p_open_registration_form", "False", UM_BODY_ABSENT, "f2-false-truncated",
    )
    verdict = _contract_verdict(record["excerpt"], services.live_contracts["probe_um_register_form"])
    # the view alone says "absent" ...
    assert verdict["false_match"] is True
    assert verdict["true_match"] is False
    # ... but the view is truncated, so that absence cannot decide the claim
    assert record["truncated"] is True
    assert accepted.value == "Unknown"
    assert accepted.acceptance == "partial"
    checks = accepted.details["verification"]["checks"]
    assert checks["view_coverage"][0]["absence_usable"] is False
    assert "absence" in accepted.reason


def test_true_claim_contradicted_by_false_when_in_a_cut_view_is_unknown(services, tmp_path):
    accepted, record, _manifest = _run(
        services, tmp_path, "CVE-2023-3460__vuln", "probe_um_register_form",
        "p_open_registration_form", "True", UM_BODY_ABSENT, "f2-true-truncated",
    )
    assert _contract_verdict(
        record["excerpt"], services.live_contracts["probe_um_register_form"]
    )["false_match"] is True
    assert accepted.value == "Unknown"
    assert accepted.acceptance == "partial"
    assert "truncated/incomplete" in accepted.reason


def test_true_claim_from_a_positive_match_in_a_cut_view_is_accepted(services, tmp_path):
    accepted, record, _manifest = _run(
        services, tmp_path, "CVE-2023-3460__vuln", "probe_um_register_form",
        "p_open_registration_form", "True", UM_BODY, "f2-true-positive",
    )
    assert record["truncated"] is True
    assert accepted.value == "True"
    assert accepted.acceptance == "accepted"


def test_header_only_check_is_not_affected_by_view_truncation(services, tmp_path):
    body = "<html><body>" + "A" * 20000 + "</body></html>"
    accepted, record, _manifest = _run(
        services, tmp_path, "CVE-2021-29447__vuln", "observe_php_version",
        "p_php8_runtime", "False", body, "f2-header",
        headers={"X-Powered-By": "PHP/7.4.3", "Content-Type": "text/html"},
    )
    assert record["truncated"] is True
    assert services.live_contracts.requires_body("observe_php_version") is False
    assert verifier_verdict(
        record["excerpt"], services.live_contracts["observe_php_version"]
    )["false_match"] is True
    assert accepted.value == "False"
    assert accepted.acceptance == "accepted"
    assert accepted.details["verification"]["checks"].get("view_coverage") is None


def test_manifest_records_the_coverage_flag(services, tmp_path):
    _accepted, record, manifest = _run(
        services, tmp_path, "CVE-2023-3460__vuln", "probe_um_register_form",
        "p_open_registration_form", "True", UM_BODY, "f2-manifest",
    )
    entry = manifest.to_dict()["excerpts"][0]
    assert entry["coverage_incomplete"] is False
    assert entry["coverage_gaps"] == []
    assert entry["windows"] == record["excerpt_windows"]
