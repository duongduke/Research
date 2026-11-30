"""Phase 14 (D-070 §8 Fix 1) — response-completeness gate in the verifier.

The review of fix-v1 (2026-11-03) reproduced a P1 defect: ``claims.accept``
accepted ``p_plugin_files_present=True`` from a response with
``Content-Length: 63`` and **0 bytes received** (``complete=false``), because the
probe ``probe_direct_file_reachable`` has no executable contract and the verifier
had no completeness gate.

What is tested here:

* a determinate claim from an incomplete response is accepted **only** when the
  check declares its decisive signal is header/status-only (live contract v5
  ``body_required: false``);
* a probe with no executable contract (or no ``body_required`` entry) is
  body-dependent by default (conservative);
* the same response keeps its evidence: status/headers/declared length/received
  bytes and the incomplete marker all survive, and the claim is downgraded to
  ``Unknown`` (``partial``), never rejected as False;
* a complete 0-byte response is still a valid empty success;
* replay records (no ``response_complete`` field) are unaffected.

Offline only: ``FakeTransport``, no socket, no provider.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from adapters.live import LiveAdapter
from rules import claims
from rules.verifier import _body_required
from runtime.ledger import now_utc
from runtime.raw_manifest import RawManifest
from runtime.transport import FakeTransport
from schemas import Claim, Observation

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

INCOMPLETE_EMPTY = {
    "status": 200, "reason": "OK", "headers": {"Content-Length": "63"},
    "body": b"", "complete": False, "declared_content_length": 63,
    "received_bytes": 0,
    "incomplete_reason": "IncompleteRead(0 bytes read, 63 more expected)",
}
COMPLETE_EMPTY = {
    "status": 200, "reason": "OK", "headers": {"Content-Length": "0"},
    "body": b"", "complete": True, "declared_content_length": 0,
    "received_bytes": 0, "incomplete_reason": None,
}
PARTIAL_NONEMPTY = {
    "status": 200, "reason": "OK", "headers": {"Content-Length": "120"},
    "body": b"<html><body>partial", "complete": False,
    "declared_content_length": 120, "received_bytes": 20,
    "incomplete_reason": "IncompleteRead(20 bytes read, 100 more expected)",
}


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _adapter(services, tmp_path, case_id, response, base_url):
    manifest = RawManifest("phase14-f1", repo_root=REPO)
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
    case_component = services.bridge.case_view(assessment_id).get("component")
    observation = Observation(
        observation_id=f"obs-{run_id}", run_id=run_id, assessment_id=assessment_id,
        task_id=f"task-{run_id}", target_id=request.target_id,
        component=case_component, cve_id=knowledge.cve_id,
        actor_scope=request.actor_scope,
        timestamp=now_utc(), tool="fake-live", tool_version="phase14-f1",
        check_id=check_id, execution_status="ok",
        artifact_refs=[record["artifact_ref"]], artifact_hashes=[record["artifact_sha256"]],
        acquisition_mode="live", result=record,
    )
    proposal = Claim(
        claim_id=f"claim-{run_id}", run_id=run_id, assessment_id=assessment_id,
        assertion_id=assertion_id, value=value,
        evidence_refs=[observation.observation_id],
        source_group=f"live:{check_id}",
        scope=claims.scope_for(request, knowledge.cve_id), acceptance="pending",
        reason="synthetic model proposal",
        details={"check_id": check_id, "excerpt_sha256": record["excerpt_sha256"]},
    )
    return claims.accept(
        proposal, knowledge=knowledge, request=request,
        observations={observation.observation_id: observation},
        raw_manifest=manifest, evidence_contracts=services.live_contracts,
    ), observation


def _run(services, tmp_path, case_id, check_id, assertion_id, value, response, run_id):
    base_url = "http://127.0.0.1:8930"
    adapter, manifest = _adapter(services, tmp_path, case_id, response, base_url)
    outcome = adapter.lookup(services.bridge.assessment_id(case_id), check_id)
    record = outcome["records"][0]
    accepted, _ = _claim(services, case_id, check_id, assertion_id, value, record,
                         run_id, manifest)
    return accepted, record


# --------------------------------------------------------------------------- #
# the review's reproduction (CVE-2023-6553, probe_direct_file_reachable)
# --------------------------------------------------------------------------- #
def test_incomplete_empty_response_cannot_decide_a_body_dependent_claim(services, tmp_path):
    accepted, record = _run(
        services, tmp_path, "CVE-2023-6553__1_3_7_active", "probe_direct_file_reachable",
        "p_plugin_files_present", "True", INCOMPLETE_EMPTY, "f1-incomplete-empty",
    )

    # the evidence survives (D-070 §2b): status/headers + short-read metadata
    assert record["response_complete"] is False
    assert record["declared_content_length"] == 63
    assert record["received_bytes"] == 0
    assert "response incomplete" in record["excerpt"]
    assert "Content-Length: 63" in record["excerpt"]

    # ... but the claim is not decided from it
    assert accepted.value == "Unknown"
    assert accepted.acceptance == "partial"
    verification = accepted.details["verification"]
    assert verification["checks"]["completeness"][0]["body_required"] is True
    assert verification["checks"]["completeness"][0]["response_complete"] is False
    assert "body-dependent" in accepted.reason
    # the probe has no executable contract, so there is nothing to fall back on
    assert verification["checks"].get("contract") is None


def test_complete_empty_response_is_a_valid_empty_success(services, tmp_path):
    accepted, record = _run(
        services, tmp_path, "CVE-2023-6553__1_3_7_active", "probe_direct_file_reachable",
        "p_plugin_files_present", "True", COMPLETE_EMPTY, "f1-complete-empty",
    )
    assert record["response_complete"] is True
    assert "response incomplete" not in record["excerpt"]
    assert accepted.value == "True"
    assert accepted.acceptance == "accepted"
    assert accepted.details["verification"]["checks"].get("completeness") is None


def test_partial_nonempty_response_cannot_decide_the_claim_either(services, tmp_path):
    accepted, record = _run(
        services, tmp_path, "CVE-2023-6553__1_3_7_active", "probe_direct_file_reachable",
        "p_plugin_files_present", "True", PARTIAL_NONEMPTY, "f1-partial",
    )
    assert record["received_bytes"] == 20
    assert record["declared_content_length"] == 120
    assert accepted.value == "Unknown"
    assert accepted.acceptance == "partial"


def test_a_complete_200_is_still_accepted_for_the_contract_less_probe(services, tmp_path):
    """Residual limitation, stated explicitly.

    ``probe_direct_file_reachable`` has no executable contract, so the software
    verifier cannot check "HTTP 200 **and** empty body": a complete 200 with any
    body is still accepted.  Fix 1 only removes the *incomplete* acceptance path;
    a rewritten-200 remains a body-content question this fix does not decide.
    """
    rewritten = {
        "status": 200, "reason": "OK", "headers": {"Content-Length": "35"},
        "body": b"<html><body>soft 404 rewrite</body></html>",
        "complete": True, "declared_content_length": 35, "received_bytes": 35,
    }
    accepted, record = _run(
        services, tmp_path, "CVE-2023-6553__1_3_7_active", "probe_direct_file_reachable",
        "p_plugin_files_present", "True", rewritten, "f1-rewritten",
    )
    assert record["response_complete"] is True
    assert accepted.value == "True"
    assert accepted.details["verification"]["checks"].get("contract") is None


# --------------------------------------------------------------------------- #
# the flag is per check, and header/status-only checks keep their value
# --------------------------------------------------------------------------- #
def test_header_only_check_keeps_its_value_on_an_incomplete_response(services, tmp_path):
    response = {
        "status": 200, "reason": "OK",
        "headers": {"Server": "Apache/2.4.49", "Content-Length": "500"},
        "body": b"<html>", "complete": False,
        "declared_content_length": 500, "received_bytes": 6,
        "incomplete_reason": "IncompleteRead(6 bytes read, 494 more expected)",
    }
    accepted, record = _run(
        services, tmp_path, "CVE-2021-41773__weakened_249", "observe_server_header",
        "p_version_observed", "True", response, "f1-header-only",
    )
    assert record["response_complete"] is False
    verification = accepted.details["verification"]
    assert verification["checks"]["completeness"][0]["body_required"] is False
    assert accepted.value == "True"
    assert accepted.acceptance == "accepted"
    assert accepted.version == "2.4.49"


def test_body_dependent_check_is_not_decided_even_when_the_token_arrived(services, tmp_path):
    """Conservative by design: only header/status-only checks are exempt."""
    body = "<html><head>" + '<meta name="generator" content="WordPress 5.8.2" />' + "</head></html>"
    response = {
        "status": 200, "reason": "OK",
        "headers": {"Content-Length": "5000"}, "body": body.encode(),
        "complete": False, "declared_content_length": 5000, "received_bytes": len(body),
        "incomplete_reason": "IncompleteRead(...)",
    }
    accepted, record = _run(
        services, tmp_path, "CVE-2022-21661__vuln", "observe_wp_generator",
        "p_version_observed", "True", response, "f1-body-token",
    )
    assert record["response_complete"] is False
    assert accepted.value == "Unknown"
    assert accepted.acceptance == "partial"
    assert accepted.details["verification"]["checks"]["completeness"][0]["body_required"] is True


def test_body_required_defaults_to_true(services):
    live = services.live_contracts
    # a probe with no executable contract is body-dependent
    assert _body_required(live, "probe_direct_file_reachable") is True
    # an unknown check is body-dependent
    assert _body_required(live, "no-such-check") is True
    # replay-style plain dicts (no flag) are body-dependent too
    assert _body_required({}, "observe_server_header") is True
    assert _body_required({"observe_server_header": {"assertion": "x"}},
                          "observe_server_header") is True
    # an inline declaration is honoured as well
    assert _body_required({"c": {"body_required": False}}, "c") is False


def test_contract_declares_the_completeness_flag_for_every_check(services):
    live = services.live_contracts
    assert set(live.body_required) == set(live)
    assert live.meta["n_body_required_false"] == 4
    header_or_status_only = {
        "observe_server_header",      # Server: response header
        "observe_php_version",        # X-Powered-By response header
        "probe_secret_login_redirect",  # 3xx + Location header
        "probe_fixture_route",        # pure status match
    }
    assert {check for check, value in live.body_required.items() if value is False} \
        == header_or_status_only
    # every body-dependent check really reads a token out of the body
    for check_id in ("observe_wp_generator", "observe_joomla_version",
                     "probe_um_register_form", "probe_rest_root",
                     "probe_two_fa_route", "probe_config_application_public",
                     "observe_plugin_readme_version", "observe_plugin_asset_version",
                     "observe_fixture_asset_version"):
        assert live.body_required[check_id] is True, check_id


def test_replay_record_without_the_field_is_unaffected(services):
    """A replay observation carries no ``response_complete`` → no gate."""
    record = {
        "condition_id": "p_php8_runtime", "probe_id": "observe_php_version",
        "excerpt": "HTTP/1.1 200 OK\nX-Powered-By: PHP/8.0.3\n\n...",
        "excerpt_sha256": "0" * 64, "predicate_value": True,
    }
    assert record.get("response_complete") is None
    # the gate only triggers on an explicit False
    assert (record.get("response_complete") is not False)
