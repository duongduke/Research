"""Phase 37 — D-094: the CVE-2020-25213 upload-success witness is the contract.

D-094 (ACCEPTED 2026-11-17) closes the 25213 evidence semantics: the D-091/D-092
re-measure showed that the stock matcher's affected-case "match" was a **failed
upload** — body ``{"added":[],"warning":["errUploadFile","poc.txt","errPerm"],
"removed":[]}`` (HTTP 200).  The loose ``true_when`` fired because ``poc.txt``
appears in the ``warning`` array and ``added`` appears as the (empty) key.

The Fusion v2 contract now requires a genuine upload-success witness (non-empty
``added`` array, no ``errUploadFile``/``errPerm``), in BOTH
``checks.nuclei_2020_25213`` and
``probe_additions.CVE-2020-25213.nuclei_2020_25213``.  The stock template, the
standalone ``nuclei_only`` baseline and every label are unchanged.

The chain assertions reuse the phase-33 offline harness (production assess path;
stub ``subprocess.run`` writing the saved-shaped ``rr/http`` dump + JSONL; no
binary, no socket, no target, no provider call):

* the saved failed-upload capture is evaluated — the observation reaches the
  worker and the ledger — but produces **no** ``impact_confirmed=True accepted``
  claim (it stays Unknown, never False);
* a synthetic genuine-success body satisfies the tightened pattern at the
  contract-verdict level, while the G7 gate (``validation_status: pending``)
  still holds the claim at Unknown: the contract can recognise success but has
  no control to trust it yet.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from adapters.nuclei import load_nuclei_contracts
from rules.conclusion import IMPACT_CONFIRMED
from rules.verifier import _contract_verdict

#: reuse the D-091/D-092 offline chain fixtures (no copy, so they cannot drift)
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_phase33_d091_chain_impact import (  # noqa: E402
    URL,
    _assess,
    _dump,
    _match_jsonl,
    _runner,
)

FUSION_ROOT = Path(__file__).resolve().parents[1]
CONTRACTS_JSON = FUSION_ROOT / "config" / "evidence-contracts-nuclei.json"

CVE = "CVE-2020-25213"
CHECK = "nuclei_2020_25213"
CASE_VULN = "CVE-2020-25213__vuln"
TEMPLATE = "CVE-2020-25213.yaml"
UPLOAD_PATH = "/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php"

#: the pre-D-094 witness (kept only to prove the failure mode this test closes)
LOOSE_PATTERN = (
    r"(?s)HTTP/1\.[01]\s+200\b(?=.*?application/json)(?=.*?poc\.txt)(?=.*?\badded\b)"
)
TIGHTENED_MARKERS = (r'"added"\s*:\s*\[\s*\{', "errUploadFile", "errPerm")

#: the saved failed-upload response body (re-measure-d091, CVE-2020-25213__vuln)
FAILED_UPLOAD_BODY = (
    '{"added":[],"warning":["errUploadFile","poc.txt","errPerm"],"removed":[]}'
)
#: a synthetic genuine upload-success body (mechanical fixture, not a measurement)
GENUINE_SUCCESS_BODY = (
    '{"added":[{"name":"poc.txt","hash":"l1_cG9jLnR4dA","size":8}],'
    '"warning":[],"removed":[]}'
)


# --------------------------------------------------------------------------- #
# fixtures: the saved-shaped capture through the real runner (stub subprocess)
# --------------------------------------------------------------------------- #
def _request_line() -> str:
    return (
        f"POST {UPLOAD_PATH} HTTP/1.1\n"
        "Host: 127.0.0.1:8830\n"
        "Accept: */*\n"
        "Content-Type: multipart/form-data; boundary=------------------------ca81ac1fececda48"
    )


def _capture(body: str, *, content_type: str = "application/json") -> str:
    return _dump(
        URL + UPLOAD_PATH, CVE, _request_line(), "HTTP/1.1 200 OK",
        [("Content-Type", content_type), ("Content-Length", str(len(body))),
         ("Connection", "close")],
        body,
    )


def _claims(out) -> list:
    return [
        record["payload"] for record in out["ledger"].records
        if record["kind"] == "claim"
        and record.get("assessment_id") == out.decision.assessment_id
    ]


def _observations(out, check_id: str = CHECK) -> list:
    return [
        record["payload"] for record in out["ledger"].records
        if record["kind"] == "observation"
        and record.get("assessment_id") == out.decision.assessment_id
        and record["payload"].get("check_id") == check_id
    ]


def _step(report, check_id: str = CHECK) -> dict:
    return next(step for step in report["steps"] if step["check_id"] == check_id)


def _run(tmp_path: Path, services, monkeypatch, *, body: str, run_id: str):
    runner = _runner(
        tmp_path, TEMPLATE, CVE, run_id=run_id,
        dumps=[_capture(body)], jsonl=_match_jsonl(CVE, URL + UPLOAD_PATH),
    )
    report, out = _assess(
        services, tmp_path, cve=CVE, case_id=CASE_VULN, run_id=run_id,
        preference=[CHECK], runner=runner, monkeypatch=monkeypatch,
    )
    return report, out


# --------------------------------------------------------------------------- #
# (a) negative control — the saved failed upload cannot become impact-confirmed
# --------------------------------------------------------------------------- #
def test_saved_failed_upload_does_not_satisfy_the_tightened_witness():
    contract = load_nuclei_contracts()[CHECK]
    excerpt = _capture(FAILED_UPLOAD_BODY)
    # the old loose witness would have fired on this exact response
    assert re.search(LOOSE_PATTERN, excerpt, re.MULTILINE) is not None
    # the D-094 witness does not
    verdict = _contract_verdict(excerpt, contract)
    assert verdict["true_match"] is False
    assert verdict["false_match"] is False          # one-sided: never False
    assert contract["otherwise"] == "Unknown"


def test_saved_failed_upload_never_becomes_impact_confirmed_accepted(
        tmp_path, services, monkeypatch):
    report, out = _run(
        tmp_path, services, monkeypatch,
        body=FAILED_UPLOAD_BODY, run_id="p37-25213-failed-upload",
    )
    # the capture was evaluated (observation -> worker -> ledger), it was not skipped
    observations = _observations(out)
    assert len(observations) == 1
    step = _step(report)
    assert step["claims"], "the worker produced no claim for the evaluated observation"

    impact = [claim for claim in _claims(out)
              if claim.get("assertion_id") == IMPACT_CONFIRMED]
    assert impact, "the pipeline produced no impact_confirmed claim record"
    assert all(claim["value"] == "Unknown" for claim in impact)
    assert not any(claim["value"] == "True" and claim.get("acceptance") == "accepted"
                   for claim in impact)
    # the claim is an abstention, not a rejected/False negative
    assert all(claim["acceptance"] != "rejected" for claim in impact)
    # the rejection happens at the contract (the tightened witness), not at G7:
    # the verifier never reaches the validation gate for this capture
    assert all("no true_when/false_when pattern matched" in claim["reason"] for claim in impact)
    assert step["verifier"]["checks"].get("g7") is None
    # and no confirmed evidence basis reached the conclusion
    assert IMPACT_CONFIRMED not in out["result"]["evidence"]
    assert out["result"]["evidence"].get("evidence_basis") != "confirmed"


# --------------------------------------------------------------------------- #
# (b) positive fixture — the contract recognises success, G7 still holds Unknown
# --------------------------------------------------------------------------- #
def test_genuine_success_body_satisfies_the_tightened_witness():
    contract = load_nuclei_contracts()[CHECK]
    excerpt = _capture(GENUINE_SUCCESS_BODY, content_type="application/json")
    verdict = _contract_verdict(excerpt, contract)
    assert verdict["true_match"] is True
    assert verdict["false_match"] is False
    # the witness needs a non-empty `added` array, not just the word/token
    assert re.search(contract["true_when"]["pattern"], _capture(FAILED_UPLOAD_BODY)) is None


def test_genuine_success_match_is_held_at_unknown_by_the_g7_gate(
        tmp_path, services, monkeypatch):
    report, out = _run(
        tmp_path, services, monkeypatch,
        body=GENUINE_SUCCESS_BODY, run_id="p37-25213-genuine-success",
    )
    impact = [claim for claim in _claims(out)
              if claim.get("assertion_id") == IMPACT_CONFIRMED]
    assert impact
    # D-094 §2: validation_status is pending, so the True proposal is gated
    assert all(claim["value"] == "Unknown" for claim in impact)
    assert not any(claim.get("acceptance") == "accepted" and claim["value"] == "True"
                   for claim in impact)
    step = _step(report)
    assert step["verifier"]["checks"].get("g7") == "not-verified"
    # the worker did propose True from the matching contract; the gate held it
    assert "G7 gate" in impact[0]["reason"]
    assert IMPACT_CONFIRMED not in out["result"]["evidence"]


# --------------------------------------------------------------------------- #
# (c) no stale pattern — both overlay locations, byte-identical, status pending
# --------------------------------------------------------------------------- #
def test_both_overlay_locations_carry_the_tightened_pattern_and_pending_status():
    document = json.loads(CONTRACTS_JSON.read_text(encoding="utf-8"))
    checks_pattern = document["checks"][CHECK]["true_when"]["pattern"]
    probe = document["probe_additions"][CVE][CHECK]
    probe_pattern = probe["true_when"]["pattern"]

    assert checks_pattern == probe_pattern
    for marker in TIGHTENED_MARKERS:
        assert marker in checks_pattern
    assert "poc\\.txt" not in checks_pattern          # the loose token is gone
    assert probe["validation_status"] == "pending"
    assert "D-094" in probe["validation_note"]
    assert probe["contract_ref"].endswith("D-094 tightened upload-success witness")

    # the loaded contract (what the runtime uses) carries the same pattern
    assert load_nuclei_contracts()[CHECK]["true_when"]["pattern"] == checks_pattern
    # and invariants D-094 keeps: one-sided, status-based ambiguity, Unknown
    for spec in (document["checks"][CHECK], probe):
        assert spec["false_when"] is None
        assert spec["otherwise"] == "Unknown"
        assert spec["version_from"] is None
        assert spec["ambiguity_when"]["pattern"].startswith("^(?:HTTP/1\\.[01]\\s+(?:")
    assert document["checks"][CHECK]["body_required"] is True
    assert probe["maps_to"] == "impact_confirmed"
    assert probe["redirect"] == "evidence"
    assert document["body_required"][CHECK] is True
