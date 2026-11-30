"""Phase 18 (offline, 2026-11-10) — derived TRIAL contract for CVE-2023-6553
``probe_direct_file_reachable`` and its four acceptance cases.

What is tested
--------------
The overlay ``offline-review/6553-verifier/evidence-contracts-6553-trial.json``
turns the frozen mapping's prose interpretation (mapping ``5c611094…``,
``CVE-2023-6553.probe_direct_file_reachable.interpret``) into two regexes:

* ``true_when``  = HTTP 200 **and** a genuinely empty (0-byte) body **and** the
  response was read completely **and** no non-zero ``Content-Length`` was
  declared;
* ``false_when`` = ``null`` (one-sided: a missing/blocked/rewritten file is
  ``Unknown``, never ``False``);
* ``ambiguity_when`` = 403/404/500, 200 + non-empty body (rewrite/front page,
  PHP error, ``Incorrect parameters.``), or an incomplete/truncated read;
* ``otherwise`` = ``Unknown``.

The four cases of the plan:

===========  =========================================================  =========
case         excerpt                                                     verdict
===========  =========================================================  =========
(a)          real 2026-10-17 capture: 200 + 0 B (chunked, complete)       True
(b)          real live excerpt (``amh``): 200 + ``Content-Length: 63``   Unknown
             + ``...[response incomplete: 0 of 63 ...]``
(c)          real 2026-10-17 negative control: 200 + a rewrite page       Unknown
(d)          no-match (no excerpt at all)                               Unknown
===========  =========================================================  =========

Scope / safety
--------------
OFFLINE. No socket is opened, no scanner is called, no live request is made.
The test only reads saved artifacts and calls
``rules.verifier._contract_verdict(excerpt, contract)`` directly, so **no
runtime change** is required to exercise the overlay (the runtime does not load
it at all). No frozen contract / mapping / template / manifest is edited and no
existing test expectation is changed.

Honest limits (mirrored in the overlay's ``known_limits``): the excerpt text
alone cannot distinguish a whitespace-only body from an empty one when the
response declares no ``Content-Length`` (chunked); the authoritative emptiness
metadata (``received_bytes`` == 0, ``response_complete``) lives in the
observation result, not in the excerpt. The runtime gate F1 uses that metadata;
the excerpt contract is the second, independent check.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import types
from pathlib import Path

import pytest

from adapters.live import DEFAULT_MAX_CHARS, LiveAdapter
from rules.verifier import _contract_verdict
from runtime.transport import TransportResponse

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

OVERLAY_DIR = FUSION_ROOT / "arm-u" / "benchmark-n63" / "offline-review" / "6553-verifier"
OVERLAY = OVERLAY_DIR / "evidence-contracts-6553-trial.json"
RUNS = FUSION_ROOT / "arm-u" / "benchmark-n63" / "fusion-v2-live" / "runs"
CAPTURES = REPO / "experiments" / "topup-2026-10-17" / "cases" / "CVE-2023-6553" / "artifacts"

CHECK_ID = "probe_direct_file_reachable"

#: Recorded anchors of the frozen documents the overlay must NOT touch.
FROZEN_SHA256 = {
    FUSION_ROOT / "config" / "evidence-contracts-live.json":
        "82f7f7e74c995ee26db1f2ad92da12d0286f50203351aac82e04d370734261bd",
    FUSION_ROOT / "config" / "evidence-contracts.json":
        "d4f691c4107fda8ef47ada61cf7210319e115eead7ba7d7186c0bf58a0d726ab",
    # D-094 (2026-11-17): tightened the 25213 upload-success witness (both locations)
    # D-103 rev.2 (2026-11-20): 6553 impact artifact rebuilt with the flush+die payload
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
# helpers
# --------------------------------------------------------------------------- #
def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _overlay() -> dict:
    return json.loads(OVERLAY.read_text(encoding="utf-8"))


def _contract() -> dict:
    checks = _overlay()["checks"]
    assert list(checks) == [CHECK_ID], "the trial overlay must hold exactly one check"
    return checks[CHECK_ID]


def _decide(verdict: dict) -> str:
    """Three-valued outcome of a contract verdict (true_when > false_when > Unknown)."""
    if verdict["true_match"]:
        return "True"
    if verdict["false_match"]:
        return "False"
    return "Unknown"


def _excerpt(response: TransportResponse, *, url: str = "http://127.0.0.1:8930/x") -> str:
    """Build the excerpt exactly as the live adapter does (Fix-1 layout)."""
    probe = types.SimpleNamespace(max_chars=DEFAULT_MAX_CHARS)
    text, _meta = LiveAdapter._excerpt(probe, response, url, None, 0)
    return text


def _capture(path: Path) -> tuple[int, int, dict[str, str], bytes, str]:
    """Parse one ``*.raw.txt`` PoC-log capture: (status, recorded_bytes, headers, body, note).

    The log format is::

        ### RESPONSE 200 (0 bytes) after 0.004s
        ### Response headers:
        ###   Date: ...
        ###   Transfer-Encoding: chunked
        ###
        ### Response body (verbatim, repr):
        b''

    ``recorded_bytes`` is the size the lab recorded for the response; ``body`` is
    the (possibly shortened) body repr actually stored in the log.
    """
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    m = re.search(r"^### RESPONSE (\d+) \((\d+) bytes?\)", text, re.MULTILINE)
    assert m, f"no status line in {path}"
    status, recorded = int(m.group(1)), int(m.group(2))
    start = lines.index("### Response headers:")
    headers: dict[str, str] = {}
    for line in lines[start + 1:]:
        if line.startswith("###   "):
            name, _, value = line[6:].partition(": ")
            headers[name] = value
        elif line.startswith("###"):
            break
    body_line = next(line for line in lines if line.startswith("b'") or line.startswith('b"'))
    body = ast.literal_eval(body_line)
    note = ""
    if len(body) != recorded:
        note = (f"stored body repr {len(body)} B < recorded response {recorded} B "
                "(the lab log keeps only a prefix of the body)")
    return status, recorded, headers, body, note


def _response_from_capture(path: Path, *, body_override: bytes | None = None) -> TransportResponse:
    status, recorded, headers, body, _note = _capture(path)
    body = body if body_override is None else body_override
    # The stored capture is a log, not a transport object: declare the body we
    # actually hold as complete rather than claim a short read.
    return TransportResponse(
        status=status, reason="", raw_headers=headers, body=body,
        declared_content_length=None, received_bytes=len(body), complete=True,
    )


def _ledger_observation(run: str, observation_id: str) -> dict:
    ledger = RUNS / run / "ledger.jsonl"
    if not ledger.exists():
        pytest.skip(f"{ledger} is not present in this checkout")
    for line in ledger.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        if record.get("kind") == "observation" \
                and record["payload"].get("observation_id") == observation_id:
            return record
    raise AssertionError(f"observation {observation_id} not in {ledger}")


def _check_disjoint(contract: dict, excerpt: str | None, label: str) -> dict:
    """A verdict plus the two invariants every excerpt must satisfy."""
    verdict = _contract_verdict(excerpt, contract)
    assert not (verdict["true_match"] and verdict["ambiguity_match"]), (
        f"{label}: true_when and ambiguity_when must be disjoint"
    )
    if contract.get("false_when") is None:
        assert verdict["false_match"] is False, f"{label}: false_when is null but False matched"
    return verdict


# --------------------------------------------------------------------------- #
# the overlay itself: derived, additive, frozen inputs untouched
# --------------------------------------------------------------------------- #
def test_overlay_is_a_derived_trial_and_leaves_every_frozen_input_untouched():
    doc = _overlay()
    assert doc["document_kind"] == "derived-trial-overlay"
    assert doc["status"].startswith("TRIAL")
    assert doc["runtime_integration"]["loaded_by_runtime"] is False

    # the recorded anchors still match the files on disk (nothing was edited)
    for path, digest in FROZEN_SHA256.items():
        assert path.exists(), path
        assert _sha256(path) == digest, f"frozen input changed: {path}"
    for name, digest in doc["frozen_inputs_not_amended"].items():
        assert isinstance(digest, str) and len(digest) == 64, name

    # the overlay is additive: v5 has no executable contract for this check
    live = json.loads((FUSION_ROOT / "config" / "evidence-contracts-live.json").read_text("utf-8"))
    assert CHECK_ID not in live["checks"]
    assert CHECK_ID not in (live.get("body_required") or {})

    # mapping provenance is pinned, and the mapping really says verified + no false_when
    mapping = doc["derived_from"]["mapping"]
    current = _sha256(REPO / "notes" / "collector-mapping-30cve.md")
    # D-105 (2026-11-23) amended the mapping (2 recon probes pending -> verified).
    # This overlay is a *dated* derivation record (2026-11-10): it must keep naming
    # the bytes it was derived from, and those bytes must still be archived verbatim
    # — it must not be rewritten to follow every later amendment.
    assert mapping["sha256"] in (current, "02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3")
    archived = (REPO / "notes" / "archive"
                / "collector-mapping-30cve-D047-02eede51-superseded-2026-11-23.md")
    assert archived.exists()
    assert _sha256(archived) == mapping["sha256"]
    assert mapping["prose_false_when"] is None
    assert doc["derived_from"]["mapping_validation"]["status"] == "verified"


def test_contract_shape_is_the_mapping_semantics():
    contract = _contract()
    assert contract["assertion"] == "p_plugin_files_present"
    assert contract["false_when"] is None
    assert contract["otherwise"] == "Unknown"
    assert contract["version_from"] is None
    assert contract["extract"] is None
    assert contract["body_required"] is True
    assert contract["validation_status"] == "verified"
    assert "02eede51" in contract["contract_ref"]
    assert "probe_direct_file_reachable.interpret" in contract["contract_ref"]
    for slot in ("true_when", "ambiguity_when"):
        assert contract[slot]["on"] == "excerpt"
        assert re.compile(contract[slot]["pattern"], re.MULTILINE)


def test_the_overlay_declares_body_required_consistently():
    from rules.verifier import _body_required

    doc = _overlay()
    assert doc["body_required"][CHECK_ID] is True
    # the verifier reads the inline flag when the document is a plain dict
    assert _body_required({CHECK_ID: doc["checks"][CHECK_ID]}, CHECK_ID) is True
    # and the conservative default for an undeclared check is the same
    assert _body_required({}, CHECK_ID) is True


# --------------------------------------------------------------------------- #
# (a) a complete, genuinely empty body -> True
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("capture_name, state", [
    ("d-137-active-benign-include.raw.txt", "bb137_active"),
    ("d-137-inactive-benign-include.raw.txt", "bb137_inactive"),
    ("c-138-active-benign-include-control.raw.txt", "bb138_active (fixed 1.3.8)"),
])
def test_a_complete_empty_body_is_true(capture_name, state):
    """Real 2026-10-17 captures: 200 + 0 B on 1.3.7 active/inactive and on the 1.3.8 control."""
    path = CAPTURES / capture_name
    if not path.exists():
        pytest.skip(f"{path} is not present in this checkout")
    contract = _contract()

    status, recorded, headers, body, note = _capture(path)
    assert (status, recorded) == (200, 0), f"{state}: expected the 200 + 0 B signature"
    assert body == b"", note or f"{state}: stored body is not empty"
    assert headers.get("Transfer-Encoding") == "chunked", headers

    excerpt = _excerpt(_response_from_capture(path))
    verdict = _check_disjoint(contract, excerpt, state)
    assert verdict["true_match"] is True
    assert verdict["false_match"] is False
    assert verdict["ambiguity_match"] is False
    assert _decide(verdict) == "True"


def test_a_complete_empty_body_is_true_for_a_declared_zero_length_too():
    """The Content-Length: 0 shape (not present in the 6553 captures) must also be True."""
    contract = _contract()
    response = TransportResponse(
        status=200, reason="OK",
        raw_headers={"Date": "Tue, 10 Nov 2026 10:02:38 GMT", "Server": "Apache/2.4.62 (Debian)",
                     "Content-Type": "text/html; charset=UTF-8", "Content-Length": "0"},
        body=b"", declared_content_length=0, received_bytes=0, complete=True,
    )
    verdict = _check_disjoint(contract, _excerpt(response), "content-length-0")
    assert verdict["true_match"] is True
    assert _decide(verdict) == "True"


# --------------------------------------------------------------------------- #
# (b) the real `amh` 0/63-byte incomplete read -> Unknown
# --------------------------------------------------------------------------- #
def test_b_amh_zero_of_63_bytes_incomplete_is_unknown():
    """The D-080 ingress read: 200 + Content-Length: 63 + 0 bytes received."""
    contract = _contract()
    record = _ledger_observation("amh", "obs-6de5158e00c473ad62c9")
    result = record["payload"]["result"]

    # the saved observation is the one the analysis cites
    assert result["excerpt_sha256"] == \
        "ca939f3cb06d8317723d7d11b14155aed44f34f21c0b6227d4c7658e23ea487d"
    assert record["payload"]["artifact_hashes"] == [
        "9a2fab9e46a08029b747c66d208f69972640a693ae0492b7677d38f6d934a376"
    ]
    assert result["response_complete"] is False
    assert (result["received_bytes"], result["declared_content_length"]) == (0, 63)

    excerpt = result["excerpt"]
    assert "Content-Length: 63" in excerpt
    assert "...[response incomplete: 0 of 63 declared bytes received]" in excerpt

    verdict = _check_disjoint(contract, excerpt, "amh")
    assert verdict["true_match"] is False, "a 0-of-63 incomplete read is not an empty body"
    assert verdict["ambiguity_match"] is True
    assert _decide(verdict) == "Unknown"


def test_b2_the_second_6553_case_shows_the_same_ingress_signature():
    """`s8k` (6553 1.3.7 inactive) reproduces the identical 0/63 incomplete shape.

    The run itself ended in ``run_status=error`` (verifier provider error, HTTP 500),
    so only its *observation* is used here — as a transport/ingest data point, not
    as evidence about a verdict.
    """
    contract = _contract()
    record = _ledger_observation("s8k", "obs-904cea1bfcdeb22ce4cb")
    result = record["payload"]["result"]
    assert result["response_complete"] is False
    assert (result["received_bytes"], result["declared_content_length"]) == (0, 63)
    verdict = _check_disjoint(contract, result["excerpt"], "s8k")
    assert verdict["true_match"] is False
    assert verdict["ambiguity_match"] is True
    assert _decide(verdict) == "Unknown"


def test_b3_a_declared_non_zero_length_without_any_body_bytes_is_not_true():
    """A transport that reports 'complete' but delivered no bytes must not become True."""
    contract = _contract()
    excerpt = (
        "HTTP/1.1 200 OK\nDate: Tue, 10 Nov 2026 10:02:38 GMT\n"
        "Content-Type: text/html; charset=UTF-8\nContent-Length: 63\n"
        "Server: Apache/2.4.62 (Debian)\nX-Powered-By: PHP/8.2.27"
    )
    verdict = _check_disjoint(contract, excerpt, "declared-63-no-bytes")
    assert verdict["true_match"] is False
    assert _decide(verdict) == "Unknown"


# --------------------------------------------------------------------------- #
# (c) 200 + a rewrite page -> Unknown, never True
# --------------------------------------------------------------------------- #
def test_c_rewrite_page_is_unknown_never_true():
    """The negative control: a non-existent plugin path answers 200 with the front page."""
    path = CAPTURES / "d-137-nonexistent-path-absent-file.raw.txt"
    if not path.exists():
        pytest.skip(f"{path} is not present in this checkout")
    contract = _contract()

    status, recorded, headers, body, note = _capture(path)
    assert status == 200 and recorded == 49717, "the control is recorded as 200 + 49,717 B"
    assert note, "the stored body repr is shorter than the recorded response (expected)"
    assert body.lstrip().startswith(b"<!DOCTYPE html>"), "the body is the WordPress front page"

    excerpt = _excerpt(_response_from_capture(path))
    verdict = _check_disjoint(contract, excerpt, "rewrite-page")
    assert verdict["true_match"] is False, "a 200 + HTML rewrite page must never satisfy true_when"
    assert verdict["ambiguity_match"] is True
    assert _decide(verdict) == "Unknown"


def test_c2_a_body_larger_than_the_excerpt_window_is_unknown_not_true():
    """Padding to force the '...[excerpt truncated]' path: still not True, still not False.

    The padding is synthetic (the stored capture keeps only the first 2,000
    characters of the 49,717-byte body); it exists to exercise truncation.
    """
    path = CAPTURES / "d-137-nonexistent-path-absent-file.raw.txt"
    if not path.exists():
        pytest.skip(f"{path} is not present in this checkout")
    contract = _contract()
    _status, _recorded, _headers, body, _note = _capture(path)
    padded = body * (DEFAULT_MAX_CHARS // max(1, len(body)) + 2)
    assert len(padded) > DEFAULT_MAX_CHARS

    excerpt = _excerpt(_response_from_capture(path, body_override=padded))
    assert "...[excerpt truncated]" in excerpt

    verdict = _check_disjoint(contract, excerpt, "rewrite-truncated")
    assert verdict["true_match"] is False
    assert verdict["ambiguity_match"] is True
    assert _decide(verdict) == "Unknown"


def test_c3_incorrect_parameters_is_unknown_not_true():
    """'Incorrect parameters.' (the 1.3.8 fixed-path answer) is a non-empty 200 body.

    Shape fixture only: this file is a filter-chain PoC log, which the mapping
    explicitly does NOT use as verification evidence (mapping ruling: the
    filter-chain captures are exploit logs). Only its response shape (200 + 21 B
    text) is reused here, and the contract must not promote it to True.
    """
    contract = _contract()
    path = CAPTURES / "c-138-active-POST-filterchain.raw.txt"
    if not path.exists():
        pytest.skip(f"{path} is not present in this checkout")
    status, recorded, _headers, body, _ = _capture(path)
    assert (status, recorded) == (200, 21)
    assert body == b"Incorrect parameters."
    excerpt = _excerpt(_response_from_capture(path))
    assert excerpt.rstrip().endswith("Incorrect parameters.")
    verdict = _check_disjoint(contract, excerpt, "incorrect-parameters")
    assert verdict["true_match"] is False
    assert verdict["ambiguity_match"] is True
    assert _decide(verdict) == "Unknown"


# --------------------------------------------------------------------------- #
# (d) no-match / no excerpt -> Unknown, and never False
# --------------------------------------------------------------------------- #
def test_d_no_match_is_unknown_and_never_false():
    """A scanner that ran and matched nothing leaves no raw response at all."""
    contract = _contract()
    assert contract["false_when"] is None and contract["otherwise"] == "Unknown"
    for empty in ("", None):
        verdict = _check_disjoint(contract, empty, f"no-excerpt({empty!r})")
        assert verdict["true_match"] is False
        assert verdict["false_match"] is False
        assert _decide(verdict) == "Unknown"


def test_d2_no_fixture_ever_produces_false():
    """The one-sided property, over every excerpt this module can build."""
    contract = _contract()
    excerpts = {"no-match": ""}
    for name in (
        "d-137-active-benign-include.raw.txt",
        "d-137-inactive-benign-include.raw.txt",
        "c-138-active-benign-include-control.raw.txt",
        "d-137-nonexistent-path-absent-file.raw.txt",
    ):
        path = CAPTURES / name
        if path.exists():
            excerpts[name] = _excerpt(_response_from_capture(path))
        if name == "d-137-nonexistent-path-absent-file.raw.txt" and path.exists():
            _s, _r, _h, body, _n = _capture(path)
            excerpts["rewrite-padded"] = _excerpt(
                _response_from_capture(path, body_override=body * 3)
            )
    amh = RUNS / "amh" / "ledger.jsonl"
    if amh.exists():
        excerpts["amh"] = _ledger_observation("amh", "obs-6de5158e00c473ad62c9")["payload"]["result"]["excerpt"]
        excerpts["amh-incomplete-only"] = (
            "HTTP/1.1 200 OK\nDate: x\nContent-Length: 63\n"
            "\n\n...[response incomplete: 0 of 63 declared bytes received]"
        )
    excerpts["http-404"] = "HTTP/1.1 404 Not Found\nDate: x\nContent-Type: text/html\n\nnope"
    excerpts["http-403-empty"] = "HTTP/1.1 403 Forbidden\nDate: x\nContent-Length: 0"
    excerpts["http-500-empty"] = "HTTP/1.1 500 Internal Server Error\nDate: x\nContent-Length: 0"
    excerpts["http-200-incorrect-parameters"] = (
        "HTTP/1.1 200 OK\nDate: x\nContent-Length: 21\n\nIncorrect parameters."
    )

    decisions = {}
    for label, excerpt in excerpts.items():
        verdict = _check_disjoint(contract, excerpt, label)
        assert verdict["false_match"] is False, f"{label}: false_when is null, False is unreachable"
        decisions[label] = _decide(verdict)

    assert "False" not in decisions.values(), decisions
    assert decisions["no-match"] == "Unknown"
    assert decisions["http-404"] == "Unknown"
    assert decisions["http-403-empty"] == "Unknown"
    assert decisions["http-500-empty"] == "Unknown"
    if "amh" in decisions:
        assert decisions["amh"] == "Unknown"
    if "d-137-active-benign-include.raw.txt" in decisions:
        assert decisions["d-137-active-benign-include.raw.txt"] == "True"


# --------------------------------------------------------------------------- #
# known boundary: whitespace-only bodies
# --------------------------------------------------------------------------- #
def test_whitespace_only_body_is_a_documented_boundary():
    """The residual gap: chunked + whitespace-only body looks empty after strip().

    ``LiveAdapter._excerpt`` ends with ``text.strip()``, so a body of ``"\\n\\n"``
    disappears and the excerpt becomes byte-identical to a genuinely empty one.
    With a declared ``Content-Length`` the true_when lookahead rejects it; with
    ``Transfer-Encoding: chunked`` there is no such header and the excerpt text
    cannot tell the two apart.

    This test PINS the current behaviour instead of pretending the regex is
    exact: at runtime the authoritative emptiness signal is the observation
    metadata (``received_bytes == 0``), which the contract cannot see.
    """
    contract = _contract()
    response = TransportResponse(
        status=200, reason="OK",
        raw_headers={"Date": "x", "Transfer-Encoding": "chunked",
                     "Content-Type": "text/html; charset=UTF-8"},
        body=b"\n\n", declared_content_length=None, received_bytes=2, complete=True,
    )
    excerpt = _excerpt(response)
    assert excerpt.rstrip().endswith("Content-Type: text/html; charset=UTF-8"), (
        "the whitespace-only body was stripped away; nothing follows the header block"
    )
    assert response.received_bytes == 2, "the body is not empty in the metadata"

    verdict = _check_disjoint(contract, excerpt, "whitespace-only-chunked")
    assert verdict["true_match"] is True, (
        "documented boundary: the excerpt text cannot see a whitespace-only body; only the "
        "metadata gate (received_bytes == 0) excludes it at runtime"
    )

    # control: the same body with a declared non-zero length is rejected
    declared = TransportResponse(
        status=200, reason="OK",
        raw_headers={"Date": "x", "Content-Length": "2",
                     "Content-Type": "text/html; charset=UTF-8"},
        body=b"\n\n", declared_content_length=2, received_bytes=2, complete=True,
    )
    verdict2 = _check_disjoint(contract, _excerpt(declared), "whitespace-only-declared")
    assert verdict2["true_match"] is False
    assert _decide(verdict2) == "Unknown"
