"""Phase 51 — the D-106 trusted control pair for CVE-2019-6340 (`p_jsonapi_route_on`).

D-106's generation branch authors a one-request **state** check for the JSON:API
collection route (`GET /jsonapi/node/article` + `Accept: application/vnd.api+json`).
The gate refused it as ``fixture_positive``/``fixture_control`` — *"no match fixture
declared"* — because the trusted-validator registry had no control set for the CVE
(``config/validation-controls/`` held only its README).

The lab has now captured the discriminating pair on the non-scored clone
``d106-drupal869-dev`` (module enabled → ``200`` + JSON ``data``/``links``; module
disabled → ``404`` Drupal page, same URL/headers, toggle reverted):

``arm-u/benchmark-n63/offline-review/controls-d106-6340/captures/CVE-2019-6340/control-pair/``

This file registers that pair as **real** controls and proves, offline (no API, no
lab, no docker, no benchmark):

1. the trusted validator now **finds** the control set for CVE-2019-6340
   (``claim_kind: state``, ``positive`` + ``negative``, both ``kind: capture``);
2. each capture is the lab's ``response.head`` concatenated verbatim with its
   ``response.body`` and hashes to its own pin; the provenance cites the lab file
   hashes and says how the expected state was established independently;
3. the declared control request **is** the candidate's effective request, including
   the ``Accept: application/vnd.api+json`` header;
4. with the control set injected (what ``draft_template`` does) the gate uses the
   claim-type oracle instead of the legacy fixture pair: the positive (200 + JSON
   ``data``) is recognised, the negative (404) is not, the verdict **passes** and
   the attestation is **trusted**/``attested`` with ``control_kinds: ["capture"]``;
5. the pre-fix shape is reproduced for contrast: the same draft *without* the
   control set still stops on ``fixture_positive`` "no match fixture declared";
6. the pair discriminates: a draft that fires on the 404 is rejected, and a control
   captured for another request is rejected (a capture for another request proves
   nothing).
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

import cli
from runtime.template_draft import (
    _request_matches_effective,
    evaluate_draft_for_plan,
    find_control_set,
    gate_draft,
)
from runtime.yaml_safe import dump_yaml

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

CVE = "CVE-2019-6340"
CONDITION = "p_jsonapi_route_on"
REGISTRY = FUSION_ROOT / "config" / "validation-controls"
CONTROL_FILE = REGISTRY / f"{CVE}.json"
LAB = (FUSION_ROOT / "arm-u" / "benchmark-n63" / "offline-review"
       / "controls-d106-6340" / "captures" / CVE / "control-pair")
LAB_SIDES = {"positive": "01-enabled-GET-jsonapi-node-article",
             "negative": "02-disabled-GET-jsonapi-node-article"}
EFFECTIVE_REQUEST = {
    "method": "GET",
    "path": "/jsonapi/node/article",
    "query": "",
    "headers": ["Accept: application/vnd.api+json"],
    "body": None,
}


def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _control_set() -> dict:
    found = find_control_set(CVE)
    assert found["found"] is True, found.get("reason")
    return found["control_set"]


def _draft_document(*, controls: dict = None, statuses=(200,),
                    body_token: str = '"data"', true_when: str = None,
                    path: str = "/jsonapi/node/article") -> dict:
    """A representative D-106 state draft (the measured request shape).

    ``statuses`` / ``body_token`` / ``true_when`` are overridable so a test can build
    the *broken* variants (a check that fires on the negative control, etc.).
    """
    statuses = list(statuses)
    status_or = " || ".join(f"status == {item}" for item in statuses)
    match = f"({status_or}) && regex(body, '(?i){body_token}')"
    contract_pattern = true_when or f"(?s)HTTP/1\\.[01]\\s+200\\b.*?{body_token}"
    document = {
        "id": "cve-2019-6340-state-draft",
        "info": {
            "name": "Drupal JSON:API collection route enabled",
            "author": "representative draft (phase 51)",
            "severity": "info",
            "classification": {"cve-id": CVE},
            "metadata": {"product": "drupal", "product_tokens": ["drupal"]},
        },
        "http": [{
            "method": "GET",
            "path": [f"{{{{BaseURL}}}}{path}"],
            "headers": ["Accept: application/vnd.api+json"],
            "matchers-condition": "and",
            "matchers": [
                {"type": "status", "status": statuses},
                {"type": "dsl", "dsl": [f"regex(body, '(?i){body_token}')"]},
            ],
        }],
        "rq_c1": {
            "check_id": "draft_drupal_jsonapi_route",
            "cve_id": CVE,
            "product": "drupal",
            "product_tokens": ["drupal"],
            "access_model": "unauth",
            "request_class": "read_only",
            "assertion": CONDITION,
            "assertion_kind": "state",
            "match": match,
            "contract": {
                "true_when": {"pattern": contract_pattern, "on": "excerpt"},
                "ambiguity_when": {
                    "pattern": "(?m)^HTTP/1\\.[01]\\s+(?:401|403|404|500)\\b",
                    "on": "excerpt"},
            },
            "source_references": [{"surface_id": "drupal8_jsonapi_collection_route"}],
        },
    }
    if controls:
        # exactly what runtime.template_research.draft_template injects
        document["rq_c1"]["controls"] = copy.deepcopy(controls)
    return document


def _gate(document: dict) -> dict:
    draft = {"document": document, "sha256": "0" * 64, "rel": "phase51-draft.yaml"}
    return gate_draft(draft, cve_id=CVE)


def _check(gate: dict, name: str) -> dict:
    found = [item for item in gate["checks"] if item["name"] == name]
    assert len(found) == 1, name
    return found[0]


# --------------------------------------------------------------------------- #
# 1. the registry
# --------------------------------------------------------------------------- #
def test_the_trusted_validator_now_finds_the_6340_control_set():
    assert CONTROL_FILE.is_file(), "the registry must hold the 6340 control set"
    found = find_control_set(CVE)
    assert found["found"] is True
    assert found["path"] == str(CONTROL_FILE.relative_to(REPO))
    assert found["sha256"] == _sha256(CONTROL_FILE)
    control_set = found["control_set"]
    assert control_set["schema"] == "fusion-v2/draft-control-set-1"
    assert control_set["cve_id"] == CVE
    assert control_set["claim_kind"] == "state"
    assert control_set["packet_kind"] == "development-capture"
    assert set(control_set["controls"]) == {"positive", "negative"}
    # a real pair, not a placeholder/test double
    for name, control in control_set["controls"].items():
        assert control["kind"] == "capture", name
        assert control["provenance"]["test_double"] is False, name
        assert control["provenance"]["independent_expected"].strip(), name
        assert control["provenance"]["collected_from"].strip(), name
        assert control["completeness"] == {"status_line": True, "headers": True,
                                           "body": True, "truncated": False}, name
    # only this CVE is registered: the loader is exact on the CVE id
    assert cli._assess_validation_controls(_args(), CVE) == {CVE: control_set}
    assert cli._assess_validation_controls(_args(), "CVE-2015-3440") == {}


def _args():
    class _Args:
        validation_controls_dir = None
    return _Args()


def test_no_other_cve_is_registered_by_this_file():
    shipped = sorted(path.name for path in REGISTRY.glob("*.json"))
    assert shipped == [f"{CVE}.json"]


# --------------------------------------------------------------------------- #
# 2. the captures are the lab bytes, verbatim
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", sorted(LAB_SIDES))
def test_each_control_is_the_lab_capture_and_hashes_to_its_pin(name):
    control = _control_set()["controls"][name]
    artifact = REPO / control["path"]
    assert artifact.is_file()
    assert _sha256(artifact) == control["sha256"]

    lab_dir = LAB / LAB_SIDES[name]
    head = (lab_dir / "response.head").read_bytes()
    body = (lab_dir / "response.body").read_bytes()
    meta = json.loads((lab_dir / "meta.json").read_text(encoding="utf-8"))
    assert artifact.read_bytes() == head + body, "the stored capture is head+body verbatim"
    assert control["provenance"]["source_body_sha256"] == meta["body_sha256"]
    assert control["provenance"]["source_headers_sha256"] == meta["headers_sha256"]
    assert hashlib.sha256(body).hexdigest() == meta["body_sha256"]
    assert meta["method"] == "GET" and meta["accept"] == "application/vnd.api+json"
    assert meta["authentication"] == "-" and meta["redirects_followed"] == 0

    from runtime.template_draft import parse_capture

    capture = parse_capture(artifact.read_text(encoding="utf-8", errors="replace"))
    if name == "positive":
        assert capture["status"] == 200
        assert '"data"' in capture["body"] and '"links"' in capture["body"]
        assert meta["body_complete"] is True
    else:
        assert capture["status"] == 404
        assert '"data"' not in capture["body"] and '"links"' not in capture["body"]


def test_the_control_carries_the_effective_request_with_the_accept_header():
    control_set = _control_set()
    for name, control in control_set["controls"].items():
        request = control["request"]
        assert request == EFFECTIVE_REQUEST, name
        ok, reason = _request_matches_effective(request, dict(EFFECTIVE_REQUEST))
        assert ok is True, reason
    # the header really is the JSON:API media type, not a credential
    header = control_set["controls"]["positive"]["request"]["headers"][0]
    assert header == "Accept: application/vnd.api+json"
    assert "authorization" not in header.lower() and "cookie" not in header.lower()
    assert all(control["request"]["query"] in ("", None)
               for control in control_set["controls"].values())
    assert all(control["request"]["body"] in (None, "")
               for control in control_set["controls"].values())


# --------------------------------------------------------------------------- #
# 3. the gate: oracle instead of the legacy fixture pair
# --------------------------------------------------------------------------- #
def test_with_the_control_set_the_gate_passes_and_the_positive_is_recognised():
    control_set = _control_set()
    gate = _gate(_draft_document(controls=control_set))
    names = [item["name"] for item in gate["checks"]]
    # the pre-fix failure is gone: the legacy fixture pair is not used at all
    assert "fixture_positive" not in names and "fixture_control" not in names
    assert "controls_unavailable" not in names
    assert gate["verdict"] == "passed", gate["reasons"]
    assert _check(gate, "controls_claim_kind")["ok"] is True
    assert _check(gate, "claim_condition_state")["ok"] is True
    assert gate["oracle"]["claim_kind"] == "state"
    assert gate["oracle"]["controls_unavailable"] is False
    assert sorted(gate["oracle"]["required_controls"]) == ["negative", "positive"]

    controls = gate["controls"]
    assert controls["positive"]["native_matched"] is True
    assert controls["positive"]["claim_value"] == "True"
    assert controls["negative"]["native_matched"] is False
    assert controls["negative"]["claim_value"] != "True"
    assert controls["positive"]["kind"] == controls["negative"]["kind"] == "capture"
    assert controls["positive"]["capture_sha256"] == \
        control_set["controls"]["positive"]["sha256"]
    assert controls["negative"]["capture_sha256"] == \
        control_set["controls"]["negative"]["sha256"]

    attestation = gate["attestation"]
    assert gate["attested"] is True
    assert attestation["trusted"] is True
    assert attestation["scope"] == "attested"
    assert attestation["control_kinds"] == ["capture"]
    assert attestation["control_set_sha256"]
    assert attestation["emits_control_bytes"] is False
    assert attestation["emits_ground_truth"] is False


def test_without_the_control_set_the_draft_still_stops_on_missing_fixture():
    """The pre-fix shape, reproduced: the registry is what unblocks the draft."""
    gate = _gate(_draft_document(controls=None))
    assert gate["verdict"] == "pending"
    positive = _check(gate, "fixture_positive")
    assert positive["ok"] is False
    assert "no match fixture declared" in positive["reason"]
    assert gate["attested"] is False
    assert gate["attestation"]["control_set_sha256"] is None


def test_the_evaluator_facing_entry_point_attests_the_gated_draft(tmp_path):
    """``evaluate_draft_for_plan`` (the coordinator's call) returns an attested draft."""
    path = tmp_path / "draft-CVE-2019-6340.yaml"
    path.write_text(dump_yaml(_draft_document(controls=_control_set())), encoding="utf-8")
    evaluated = evaluate_draft_for_plan(path, cve_id=CVE)
    assert evaluated["found"] is True
    assert evaluated["gate"]["verdict"] == "passed"
    assert evaluated["attested"] is True
    assert evaluated["claim_kind"] == "state"
    assert evaluated["attestation"]["scope"] == "attested"


# --------------------------------------------------------------------------- #
# 4. the pair discriminates, and the request binding is enforced
# --------------------------------------------------------------------------- #
def test_a_check_that_fires_on_the_404_is_rejected():
    """A draft that also matches the OFF state would "confirm" the condition on it."""
    control_set = _control_set()
    gate = _gate(_draft_document(
        controls=control_set, statuses=(200, 404), body_token="drupal",
        true_when=r"(?si)HTTP/1\.[01]\s+(?:200|404)\b.*?drupal"))
    assert gate["verdict"] == "pending"
    assert gate["oracle"]["controls_unavailable"] is False
    state_check = _check(gate, "claim_condition_state")
    assert state_check["ok"] is False
    assert "condition-negative control" in state_check["reason"]
    assert gate["attested"] is False


def test_a_control_captured_for_another_request_is_rejected():
    control_set = _control_set()
    tampered = copy.deepcopy(control_set)
    tampered["controls"]["positive"]["request"]["headers"] = ["Accept: application/json"]
    gate = _gate(_draft_document(controls=tampered))
    assert gate["verdict"] == "pending"
    available = _check(gate, "controls_available")
    assert available["ok"] is False
    assert "control request headers" in available["reason"]
    assert gate["attested"] is False


def test_a_tampered_capture_fails_its_hash_pin():
    control_set = copy.deepcopy(_control_set())
    control_set["controls"]["negative"]["sha256"] = "0" * 64
    gate = _gate(_draft_document(controls=control_set))
    assert gate["verdict"] == "pending"
    available = _check(gate, "controls_available")
    assert available["ok"] is False
    assert "sha256 does not match its pin" in available["reason"]
