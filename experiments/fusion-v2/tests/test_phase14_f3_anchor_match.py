"""Phase 14 (D-070 §8 Fix 3) — the anchor is the contract regex's real match.

The review of fix-v1 (2026-11-03) reproduced a P2 defect: ``_signal_windows``
placed its window on the **first literal run** of a contract pattern, so a page
that merely contained ``content="other"`` ~9000 chars in (and ``WordPress blog``
~15000) lost the real generator meta at ~24000: the raw text extracted ``5.8.2``
while the excerpt extracted nothing.

What is tested here:

* the window is placed on ``re.search(pattern, full)`` — the contract's own match
  — and literal runs are only search hints;
* the real match wins even when a decoy literal occurs earlier;
* a zero-width lookahead verdict pattern (``(?s)HTTP/1.1 200\\b(?=.*?token)``) still
  contributes its literal hints, and a document-wide verdict match is not used as
  an anchor (its span says nothing about where the token is);
* verdict patterns evaluated on the *extracted token* never place a window;
* the contract verdict on the excerpt now equals the verdict on the raw text.

Offline only: ``FakeTransport``, no socket, no provider.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import adapters.live as live_module
from adapters.live import LiveAdapter, _anchor_patterns, _pattern_anchors
from rules import claims
from rules.verifier import _contract_verdict
from runtime.ledger import now_utc
from runtime.raw_manifest import RawManifest
from runtime.transport import FakeTransport, TransportResponse
from schemas import Claim, Observation

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

#: The review's synthetic body: decoys before the real generator meta.
GENERATOR_BODY = (
    "A" * 9000 + 'content="other"' + "B" * 6000 + "WordPress blog" + "C" * 9000
    + '<meta name="generator" content="WordPress 5.8.2" />' + "D" * 20000
)
REAL_TOKEN = 'content="WordPress 5.8.2"'


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _excerpt_of(body, contract, max_chars=8000):
    adapter = object.__new__(LiveAdapter)
    adapter.max_chars = max_chars
    response = TransportResponse(200, "OK", {}, body)
    excerpt, meta = adapter._excerpt(response, "http://127.0.0.1:8830", contract)
    raw = adapter._raw_text("GET", "http://127.0.0.1:8830", {}, None, response)
    return excerpt, meta, raw.split("--- response ---\n", 1)[1]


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
        timestamp=now_utc(), tool="fake-live", tool_version="phase14-f3",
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


# --------------------------------------------------------------------------- #
# the review's reproduction
# --------------------------------------------------------------------------- #
def test_repeated_anchors_keep_the_real_generator_version(services, tmp_path):
    case_id = "CVE-2022-21661__vuln"
    base_url = "http://127.0.0.1:8131"
    manifest = RawManifest("phase14-f3", repo_root=REPO)
    adapter = LiveAdapter(
        bridge=services.bridge, knowledge=services.knowledge,
        transport=FakeTransport(default_response={
            "status": 200, "reason": "OK",
            "headers": {"Content-Type": "text/html; charset=UTF-8"},
            "body": GENERATOR_BODY,
        }),
        target_config={case_id: {"base_url": base_url}},
        raw_dir=tmp_path / "raw", raw_manifest=manifest,
        evidence_contracts=services.live_contracts, repo_root=REPO,
    )
    outcome = adapter.lookup(services.bridge.assessment_id(case_id), "observe_wp_generator")
    record = outcome["records"][0]
    excerpt = record["excerpt"]

    assert REAL_TOKEN in excerpt
    verdict = _contract_verdict(excerpt, services.live_contracts["observe_wp_generator"])
    assert verdict["extracted"] == "5.8.2"
    assert verdict["true_match"] is True

    # the window points at the bytes that really hold the token
    raw = Path(record["artifact_ref"]).read_bytes()
    windows = record["excerpt_windows"]
    assert windows
    assert any(REAL_TOKEN.encode() in raw[w["raw_offset"]:w["raw_offset"] + w["length"]]
               for w in windows)

    accepted = _claim(services, case_id, "observe_wp_generator", "p_version_observed",
                      "True", record, "f3-generator", manifest)
    assert accepted.value == "True"
    assert accepted.acceptance == "accepted"
    assert accepted.version == "5.8.2"


def test_contract_regex_match_is_the_first_anchor(services):
    contract = services.live_contracts["observe_wp_generator"]
    full = "HTTP/1.1 200 OK\n\n" + GENERATOR_BODY
    anchors = _pattern_anchors(full, 8000, _anchor_patterns(contract))
    ranks = [rank for _start, _end, rank in anchors]
    assert 0 in ranks, "the contract's own match must be an anchor"
    # rank 0 (real match) is ordered before every literal hint
    ordered = sorted(anchors, key=lambda item: (item[2], item[0]))
    assert ordered[0][2] == 0
    real_start, real_end, _rank = ordered[0]
    assert REAL_TOKEN in full[real_start - 40:real_end + 40]
    # the decoy literals are still kept as hints (ambiguity is preserved)
    assert any(full[start:end] == "content=" for start, end, rank in anchors if rank == 1)


def test_zero_width_lookahead_verdict_pattern_falls_back_to_literal_hints(services):
    contract = services.live_contracts["probe_um_register_form"]
    body = '<body class="page-id-6">' + "A" * 19000 + " um-form user_login-7 _wpnonce "
    full = "HTTP/1.1 200 OK\n\n" + body
    anchors = _pattern_anchors(full, 8000, _anchor_patterns(contract))
    hints = {full[start:end] for start, end, rank in anchors if rank == 1}
    assert {"um-form", "user_login-7", "_wpnonce"} <= hints


def test_document_wide_verdict_match_is_not_used_as_an_anchor(services):
    contract = services.live_contracts["probe_rest_root"]
    body = "A" * 20000 + '{"routes": {}}' 
    full = "HTTP/1.1 200 OK\n\n" + body
    anchors = _pattern_anchors(full, 8000, _anchor_patterns(contract))
    assert anchors, "the literal hint for the token must still be placed"
    assert all(rank == 1 for _start, _end, rank in anchors)
    assert any(full[start:end] == '"routes"' for start, end, rank in anchors)


def test_verdict_patterns_on_the_extracted_token_never_place_a_window(services):
    contract = services.live_contracts["observe_wp_generator"]
    patterns = _anchor_patterns(contract)
    assert "content=[\"']WordPress ([0-9][0-9A-Za-z.\\-]*)[\"']" in patterns
    # ``true_when`` is evaluated on the extracted token (on: extracted)
    assert "^[0-9][0-9A-Za-z.\\-]*$" not in patterns
    # ... while _contract_patterns (used elsewhere) still reports it
    assert "^[0-9][0-9A-Za-z.\\-]*$" in live_module._contract_patterns(contract)


def test_excerpt_verdict_equals_the_raw_verdict_for_the_repeated_anchor_body(services):
    contract = services.live_contracts["observe_wp_generator"]
    excerpt, meta, raw_text = _excerpt_of(GENERATOR_BODY, contract)
    assert meta["truncated"] is True
    assert meta["coverage_incomplete"] is False
    assert _contract_verdict(excerpt, contract) == _contract_verdict(raw_text, contract)
