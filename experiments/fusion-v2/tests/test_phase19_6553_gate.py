"""Phase 19 (offline, 2026-11-10) — complete-empty gate for CVE-2023-6553
``probe_direct_file_reachable``, exercised through the real verifier.

Why this file exists
--------------------
Phase 18 tested the trial overlay's *excerpt* contract by calling
``rules.verifier._contract_verdict`` directly.  That left one hole open, and the
phase-18 boundary test pins it: ``LiveAdapter._excerpt`` ends with ``.strip()``,
so a **chunked, whitespace-only** body (``b"\\n"``) produces an excerpt that is
indistinguishable from a genuinely empty one, and the ``true_when`` regex
therefore matches.  The authoritative emptiness fact (``received_bytes == 0``)
lives in the observation metadata, not in the excerpt.

This phase adds **gate H** to ``rules/verifier.py::verify``: when a check
declares ``empty_body_required`` (per-check flag, mirroring ``body_required``), a
``True`` value is accepted only when the observation metadata shows, at the same
time:

1. **the right endpoint** — no recorded redirect to a different endpoint, and,
   when the record carries a request path, that path is the expected one;
2. **HTTP 200** (status taken from metadata: ``status`` / ``response_status`` /
   ``nuclei.response_status`` / the adapter's ``live-http:<code>`` source tag);
3. **the response was read completely** — ``response_complete is True``;
   ``None``/missing is *not* acceptance evidence;
4. **the body was 0 bytes before excerpting** — ``received_bytes == 0`` with no
   non-zero declared ``Content-Length``.  This is what catches the chunked
   whitespace-only body that the excerpt cannot see.

Any unmet or unrecorded condition leaves the claim **Unknown** (``partial``);
the contract is one-sided (``false_when`` is null), so no gate outcome can ever
produce ``False``.

Cases (all through ``rules.verifier.verify``, assertion ``p_plugin_files_present``)
-------------------------------------------------------------------------------
===========================  ==================================================  =========
case                         observation metadata                                verdict
===========================  ==================================================  =========
(1) valid empty              200, complete, 0 B, right request path            True (accepted)
(2) chunked whitespace       200, complete, received_bytes=2 (``b"\\n"``)        Unknown
(3) metadata missing         200, complete/bytes not recorded                    Unknown
(4) rewrite 200              200, complete, received_bytes=49,717               Unknown
(5) 0/63 (D-080 ingress)     200, complete=False, 0 of 63 declared bytes       Unknown
(6) redirect elsewhere       200, complete, 0 B, redirect to ``/wp-login.php``  Unknown
===========================  ==================================================  =========

Scope / safety
--------------
OFFLINE. No socket, no scanner, no provider, no lab state.  No frozen document
is edited: the live contract v5 (``bf2ddee0…``), the replay contract
(``d4f691c4…``), the nuclei overlay (``27029d9e…``), the mapping
(``5c611094…`` after the 2026-11-24 amendment), the pinned template and the D-080 freeze (``0728dc9e…``) are
re-hashed here.  Only the derived *trial* overlay
(``evidence-contracts-6553-trial.json``, not frozen, not loaded by the runtime)
declares the new flag, and only because this test passes its ``checks`` to
``verify()`` explicitly.

Honest limits (see also the overlay's ``known_limits``)
-------------------------------------------------------
* **Endpoint identity is only as good as the recorded fields.**  A live record
  carries no request path (the live adapter keeps it in provenance, not in the
  observation result) and leaves ``redirect_followed=None`` even when it followed
  a redirect hop.  The gate therefore checks the endpoint only from fields that
  are present (``request_path`` / ``request_url`` / ``url`` /
  ``redirect_followed`` / ``redirect_target``); when none is present it records
  ``endpoint.limit`` instead of failing, and case (1) is accepted with that
  limitation recorded.  Adding a request-path field to the adapters is out of
  scope for this offline round.
* The gate is **offline only**: the runtime does not load the trial overlay or
  the flag, so the normal path still behaves as before (the phase-14 F1 gate
  rejects ``response_complete=false``, and a complete rewritten 200 is still
  accepted there).  Wiring it in is D-081's job.
* The synthetic observations below are shaped exactly like the fields
  ``adapters/live.py`` writes into a record; they were not produced by a fresh
  request.
"""

from __future__ import annotations

import hashlib
import json
import types
from pathlib import Path

import pytest

from adapters.live import DEFAULT_MAX_CHARS, LiveAdapter
from rules import claims
from rules import verifier
from rules.verifier import _contract_verdict, _empty_body_required
from runtime.ledger import now_utc
from runtime.transport import TransportResponse
from schemas import Claim, Observation

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
OVERLAY_DIR = FUSION_ROOT / "arm-u" / "benchmark-n63" / "offline-review" / "6553-verifier"
OVERLAY = OVERLAY_DIR / "evidence-contracts-6553-trial.json"

CHECK_ID = "probe_direct_file_reachable"
ASSERTION = "p_plugin_files_present"
CASE_ID = "CVE-2023-6553__1_3_7_active"
EXPECTED_PATH = "/wp-content/plugins/backup-backup/includes/backup-heart.php"
TARGET_URL = "http://127.0.0.1:8930" + EXPECTED_PATH
FRONT_PAGE = b"<!DOCTYPE html>\n<html><head><title>site</title></head><body>home</body></html>"

#: Recorded anchors of the frozen documents this round must NOT touch.
FROZEN_SHA256 = {
    FUSION_ROOT / "config" / "evidence-contracts-live.json":
        "82f7f7e74c995ee26db1f2ad92da12d0286f50203351aac82e04d370734261bd",
    FUSION_ROOT / "config" / "evidence-contracts.json":
        "d4f691c4107fda8ef47ada61cf7210319e115eead7ba7d7186c0bf58a0d726ab",
    # D-094 (2026-11-17): tightened the 25213 upload-success witness (both locations)
    # D-103 (2026-11-20): 6553 moved from p_plugin_files_present (reachability) to
    # impact_confirmed on the derived impact artifact (one `id`, sha-scoped)
    # D-104 (2026-11-22): 6553 impact validation_status promoted pending -> verified
    # D-109 (2026-11-24): CVE-2019-6340's nuclei check + probe addition now pin the
    # DERIVED hal_json template (same body/matcher, + Content-Type/Accept
    # application/hal+json); the pinned hash moved, every other check is untouched.
    FUSION_ROOT / "config" / "evidence-contracts-nuclei.json":
        "70d157b73b2b9451dbc693a91286bc9fee63e57c004babf8cb74aa4662e94cf0",
    REPO / "notes" / "collector-mapping-30cve.md":
        "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d",
    FUSION_ROOT / "arm-u" / "benchmark-n63" / "freeze-manifest-n63-2026-11-09.json":
        "0728dc9efffb2db1eddaadc8b5eeb221619af9a83a6a8e8387a61c726270b551",
}


# --------------------------------------------------------------------------- #
# helpers: build observations the way the live adapter does
# --------------------------------------------------------------------------- #
def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _overlay() -> dict:
    return json.loads(OVERLAY.read_text(encoding="utf-8"))


def _trial_checks() -> dict:
    """The overlay's ``checks`` mapping — exactly what a caller would pass in."""
    return _overlay()["checks"]


def _excerpt(response: TransportResponse) -> str:
    """Build the excerpt exactly as the live adapter does (Fix-1 layout)."""
    probe = types.SimpleNamespace(max_chars=DEFAULT_MAX_CHARS)
    text, _meta = LiveAdapter._excerpt(probe, response, TARGET_URL, None, 0)
    return text


def _record(response: TransportResponse, **overrides) -> dict:
    """Observation result shaped like ``LiveAdapter.lookup`` output.

    ``predicate_value=True`` stands for "the worker concluded True from the
    excerpt" — the exact failure mode gate H has to catch for the chunked
    whitespace body (its excerpt matches ``true_when``).
    """
    excerpt = _excerpt(response)
    record = {
        "condition_id": ASSERTION,
        "probe_id": CHECK_ID,
        "predicate_value": True,
        "excerpt": excerpt,
        "excerpt_sha256": hashlib.sha256(excerpt.encode("utf-8")).hexdigest(),
        "truncated": False,
        "coverage_incomplete": False,
        "response_complete": response.complete,
        "declared_content_length": response.declared_content_length,
        "received_bytes": response.received_bytes,
        "incomplete_reason": response.incomplete_reason,
        "redirect_followed": None,
        "redirect_target": None,
        "source": f"live-http:{response.status}",
        "evidence_mode": "live",
    }
    record.update(overrides)
    return record


def _empty_200(*, chunked: bool = True) -> TransportResponse:
    headers = {"Date": "Tue, 10 Nov 2026 10:02:38 GMT",
               "Server": "Apache/2.4.62 (Debian)",
               "Content-Type": "text/html; charset=UTF-8"}
    if chunked:
        headers["Transfer-Encoding"] = "chunked"
    else:
        headers["Content-Length"] = "0"
    return TransportResponse(
        status=200, reason="OK", raw_headers=headers, body=b"", url=TARGET_URL,
        declared_content_length=None if chunked else 0, received_bytes=0, complete=True,
    )


# --------------------------------------------------------------------------- #
# the six cases as pure observation records
# --------------------------------------------------------------------------- #
def case_valid_empty() -> dict:
    return _record(_empty_200(), request_path=EXPECTED_PATH)


def case_chunked_whitespace() -> dict:
    response = TransportResponse(
        status=200, reason="OK",
        raw_headers={"Date": "Tue, 10 Nov 2026 10:02:38 GMT",
                     "Server": "Apache/2.4.62 (Debian)",
                     "Transfer-Encoding": "chunked",
                     "Content-Type": "text/html; charset=UTF-8"},
        body=b"\n", url=TARGET_URL, declared_content_length=None,
        received_bytes=2, complete=True,
    )
    return _record(response, request_path=EXPECTED_PATH)


def case_metadata_missing() -> dict:
    record = case_valid_empty()
    record["received_bytes"] = None
    record["response_complete"] = None
    return record


def case_rewrite_200() -> dict:
    response = TransportResponse(
        status=200, reason="OK",
        raw_headers={"Date": "Tue, 10 Nov 2026 10:02:38 GMT",
                     "Server": "Apache/2.4.62 (Debian)",
                     "Content-Type": "text/html; charset=UTF-8"},
        body=FRONT_PAGE, url=TARGET_URL,
        declared_content_length=49717, received_bytes=49717, complete=True,
    )
    return _record(response, request_path=EXPECTED_PATH)


def case_zero_of_63() -> dict:
    response = TransportResponse(
        status=200, reason="OK",
        raw_headers={"Date": "Tue, 10 Nov 2026 10:02:38 GMT",
                     "Server": "Apache/2.4.62 (Debian)",
                     "Content-Type": "text/html; charset=UTF-8",
                     "Content-Length": "63"},
        body=b"", url=TARGET_URL, declared_content_length=63, received_bytes=0,
        complete=False,
        incomplete_reason="IncompleteRead(0 bytes read, 63 more expected)",
    )
    return _record(response, request_path=EXPECTED_PATH)


def case_redirect_elsewhere() -> dict:
    return _record(
        _empty_200(), request_path=EXPECTED_PATH,
        redirect_followed=True,
        redirect_target=TARGET_URL.replace(EXPECTED_PATH, "/wp-login.php?redirect_to=%2F"),
        redirect_status=301,
        redirect_target_origin="http://127.0.0.1:8930",
    )


ALL_CASES = {
    "1-valid-empty": case_valid_empty,
    "2-chunked-whitespace": case_chunked_whitespace,
    "3-metadata-missing": case_metadata_missing,
    "4-rewrite-200": case_rewrite_200,
    "5-zero-of-63": case_zero_of_63,
    "6-redirect-elsewhere": case_redirect_elsewhere,
}


def _verify(services, record: dict, *, value: str = "True",
            contract_checks: dict | None = None, run_id: str = "phase19"):
    """Call the real ``rules.verifier.verify`` for one synthetic observation."""
    assessment_id = services.bridge.assessment_id(CASE_ID)
    case = services.bridge.case_view(assessment_id)
    knowledge = services.knowledge.get(case["cve_id"])
    request = services.bridge.assessment_request(assessment_id, allowed_paths=["/"])
    observation = Observation(
        observation_id=f"obs-{run_id}", run_id=run_id, assessment_id=assessment_id,
        task_id=f"task-{run_id}", target_id=request.target_id,
        component=case.get("component"), cve_id=knowledge.cve_id,
        actor_scope=request.actor_scope, timestamp=now_utc(),
        tool="fake-live", tool_version="phase19-gate",
        check_id=CHECK_ID, execution_status="ok",
        artifact_refs=["artifacts/backup-heart.raw.txt"],
        artifact_hashes=["a" * 64], acquisition_mode="live", result=record,
    )
    claim = Claim(
        claim_id=f"claim-{run_id}", run_id=run_id, assessment_id=assessment_id,
        assertion_id=ASSERTION, value=value,
        evidence_refs=[observation.observation_id],
        source_group=f"live:{CHECK_ID}",
        scope=claims.scope_for(request, knowledge.cve_id), acceptance="pending",
        reason="phase19 synthetic proposal",
        details={"check_id": CHECK_ID, "excerpt_sha256": record.get("excerpt_sha256")},
    )
    return verifier.verify(
        claim, knowledge=knowledge, request=request,
        observations={observation.observation_id: observation},
        artifact_verifier=lambda ref, digest: True,
        evidence_contracts=_trial_checks() if contract_checks is None else contract_checks,
    )


# --------------------------------------------------------------------------- #
# the flag is explicit, additive, and the frozen anchors are untouched
# --------------------------------------------------------------------------- #
def test_gate_is_declared_by_the_trial_overlay_only():
    doc = _overlay()
    assert doc["runtime_integration"]["loaded_by_runtime"] is False
    assert doc["checks"][CHECK_ID]["empty_body_required"] is True
    assert doc["checks"][CHECK_ID]["expected_path"] == EXPECTED_PATH
    assert doc["empty_body_required"] == {CHECK_ID: True}

    # the verifier reads the flag from a plain contract dict and from a map
    checks = _trial_checks()
    assert _empty_body_required(checks, CHECK_ID) is True
    assert _empty_body_required({"empty_body_required": {CHECK_ID: True}}, CHECK_ID) is True
    # ... and it is off unless declared (v5 and every other check)
    assert _empty_body_required({}, CHECK_ID) is False
    assert _empty_body_required(checks, "observe_plugin_readme_version") is False

    live = json.loads(
        (FUSION_ROOT / "config" / "evidence-contracts-live.json").read_text("utf-8")
    )
    assert CHECK_ID not in live["checks"]
    assert CHECK_ID not in (live.get("empty_body_required") or {})


def test_every_frozen_anchor_still_matches_disk():
    for path, digest in FROZEN_SHA256.items():
        assert path.exists(), path
        assert _sha256_file(path) == digest, f"frozen input changed: {path}"


# --------------------------------------------------------------------------- #
# (1) the only accepted True: complete, empty, 200, right endpoint
# --------------------------------------------------------------------------- #
def test_1_valid_empty_body_is_accepted_true(services):
    record = case_valid_empty()
    result = _verify(services, record)

    assert result.acceptance == "accepted"
    assert result.value == "True"
    signature = result.checks["empty_body"][0]
    assert signature["ok"] is True
    assert signature["status"] == 200
    assert signature["response_complete"] is True
    assert signature["received_bytes"] == 0
    assert signature["endpoint"]["checked"] is True
    assert signature["endpoint"]["source"] == "request_path"
    assert signature["failures"] == []


# --------------------------------------------------------------------------- #
# (2) the case this round exists for: chunked + whitespace-only body
# --------------------------------------------------------------------------- #
def test_2_chunked_whitespace_body_is_downgraded_to_unknown(services):
    record = case_chunked_whitespace()

    # the excerpt really looks empty after strip(), and the phase-18 regex accepts it
    assert record["received_bytes"] == 2
    assert record["excerpt"].rstrip().endswith("Content-Type: text/html; charset=UTF-8")
    verdict = _contract_verdict(record["excerpt"], _trial_checks()[CHECK_ID])
    assert verdict["true_match"] is True, "pre-condition: the excerpt layer alone would accept"

    result = _verify(services, record)
    assert result.acceptance == "partial"
    assert result.value == "Unknown"
    signature = result.checks["empty_body"][0]
    assert signature["ok"] is False
    assert signature["received_bytes"] == 2
    assert any("not 0 bytes" in failure for failure in signature["failures"])


# --------------------------------------------------------------------------- #
# (3) metadata that is not recorded cannot establish emptiness
# --------------------------------------------------------------------------- #
def test_3_missing_metadata_is_unknown(services):
    record = case_metadata_missing()
    result = _verify(services, record)

    assert result.acceptance == "partial"
    assert result.value == "Unknown"
    failures = result.checks["empty_body"][0]["failures"]
    assert any("received_bytes is not recorded" in failure for failure in failures)
    assert any("response_complete=None" in failure for failure in failures)


def test_3b_missing_status_metadata_is_unknown_too(services):
    record = case_valid_empty()
    record.pop("source")  # the only status carrier left in this synthetic record
    result = _verify(services, record)

    assert result.acceptance == "partial"
    assert result.value == "Unknown"
    failures = result.checks["empty_body"][0]["failures"]
    assert any("HTTP status is not recorded" in failure for failure in failures)


# --------------------------------------------------------------------------- #
# (4) 200 + rewrite page: non-empty body, never True
# --------------------------------------------------------------------------- #
def test_4_rewrite_200_is_unknown(services):
    record = case_rewrite_200()
    result = _verify(services, record)

    assert result.acceptance == "partial"
    assert result.value == "Unknown"
    signature = result.checks["empty_body"][0]
    assert signature["received_bytes"] == 49717
    assert any("49717" in failure for failure in signature["failures"])


# --------------------------------------------------------------------------- #
# (5) the D-080 ingress signature: 200 + 0 of 63 declared bytes
# --------------------------------------------------------------------------- #
def test_5_zero_of_63_bytes_is_unknown(services):
    record = case_zero_of_63()
    result = _verify(services, record)

    assert result.acceptance == "partial"
    assert result.value == "Unknown"
    # the pre-existing F1 completeness gate fires first (body-dependent check)
    assert "completeness" in result.checks
    assert result.checks["completeness"][0]["body_required"] is True
    assert "body-dependent" in result.reason


# --------------------------------------------------------------------------- #
# (6) a followed redirect to another endpoint breaks the signature
# --------------------------------------------------------------------------- #
def test_6_redirect_to_another_endpoint_is_unknown(services):
    record = case_redirect_elsewhere()
    result = _verify(services, record)

    assert result.acceptance == "partial"
    assert result.value == "Unknown"
    endpoint = result.checks["empty_body"][0]["endpoint"]
    assert endpoint["checked"] is True
    assert endpoint["redirect_followed"] is True
    failures = result.checks["empty_body"][0]["failures"]
    assert any("redirect target" in failure and "not the expected endpoint" in failure
               for failure in failures)


# --------------------------------------------------------------------------- #
# global assertion: exactly one accepted True, and never False
# --------------------------------------------------------------------------- #
def test_only_case_1_is_true_and_no_case_is_ever_false(services):
    outcomes = {}
    for name, build in ALL_CASES.items():
        result = _verify(services, build(), run_id=f"phase19-{name}")
        outcomes[name] = (result.acceptance, result.value)

    assert "False" not in {value for _acceptance, value in outcomes.values()}, outcomes
    accepted_true = {name for name, (acceptance, value) in outcomes.items()
                     if acceptance == "accepted" and value == "True"}
    assert accepted_true == {"1-valid-empty"}, outcomes
    for name in ALL_CASES:
        if name == "1-valid-empty":
            continue
        acceptance, value = outcomes[name]
        assert (acceptance, value) == ("partial", "Unknown"), (name, outcomes[name])


# --------------------------------------------------------------------------- #
# backwards compatibility / documented limits
# --------------------------------------------------------------------------- #
def test_gate_is_off_without_the_declaration_so_v5_behaviour_is_unchanged(services):
    """Same completed empty 200, but no check declares the flag.

    This is the phase-14 behaviour the existing suite pins: only an explicit
    ``response_complete=false`` is refused there.  The gate must not change it
    for checks that never asked for it.
    """
    live = services.live_contracts
    assert _empty_body_required(live, CHECK_ID) is False
    result = _verify(services, case_valid_empty(), contract_checks=live)
    assert result.acceptance == "accepted"
    assert result.value == "True"
    assert "empty_body" not in result.checks


def test_missing_endpoint_metadata_is_recorded_as_a_limit_not_a_pass(services):
    """Honest limitation: a live record carries no path and no redirect fields.

    The gate still accepts the complete-empty body (the three metadata conditions
    hold), but it records that the endpoint could not be re-verified from this
    record.  Recovering it needs an adapter change (out of scope here).
    """
    record = case_valid_empty()
    record.pop("request_path")
    result = _verify(services, record)

    assert result.acceptance == "accepted"
    assert result.value == "True"
    endpoint = result.checks["empty_body"][0]["endpoint"]
    assert endpoint["checked"] is False
    assert endpoint["source"] == "not_recorded"
    assert endpoint["limit"] and "cannot be re-verified" in endpoint["limit"]


def test_a_redirect_target_alone_is_enough_to_reject_a_different_endpoint(services):
    """Even when ``redirect_followed`` is absent, a recorded foreign target counts."""
    record = case_valid_empty()
    record["redirect_target"] = "http://127.0.0.1:8930/"
    result = _verify(services, record)

    assert result.value == "Unknown"
    assert result.acceptance == "partial"


def test_a_declared_non_zero_content_length_contradicts_empty(services):
    """complete=True + received_bytes=0 + Content-Length: 63 is a contradiction."""
    record = case_valid_empty()
    record["declared_content_length"] = 63
    result = _verify(services, record)

    assert result.value == "Unknown"
    assert any("Content-Length" in failure
               for failure in result.checks["empty_body"][0]["failures"])
