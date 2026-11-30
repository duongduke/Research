"""Phase 14 (fix version 1, D-070 §2c) — a 3xx is evidence, not an error.

``probe_secret_login_redirect`` (CVE-2021-24917) answers ``301`` with a decoy
``Location``.  Before the fix the adapter validated the hop, refused to follow it
(``path_not_allowed``) and returned ``unavailable``, so the evidence — the 301
itself — was discarded.  With ``redirect: "evidence"`` in the live contract the
301 + ``Location`` is recorded as the final observation and the target is never
contacted; scope control still runs and is recorded (it just cannot turn the 3xx
into ``unavailable``).

Every other check keeps the previous ``follow`` behaviour, which is regression
tested here.

No socket is opened: ``FakeTransport`` only.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from adapters.live import LiveAdapter
from rules.verifier import _contract_verdict
from runtime.raw_manifest import RawManifest
from runtime.transport import FakeTransport

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

BASE_24917 = "http://127.0.0.1:8830"
DECOY = f"{BASE_24917}/-/-/-/-/-/-/-/-/-/-/"


def _adapter(services, transport, tmp_path, target_config):
    return LiveAdapter(
        bridge=services.bridge,
        knowledge=services.knowledge,
        transport=transport,
        target_config=target_config,
        raw_dir=tmp_path / "raw",
        raw_manifest=RawManifest("phase14-redirect", repo_root=REPO),
        evidence_contracts=services.live_contracts,
        repo_root=REPO,
    )


def _request_path(services, case_id, check_id):
    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    request = services.knowledge.probe_request(cve_id, check_id)
    return str(request.get("method")).upper(), str(request.get("path") or "/")


def test_contract_marks_the_secret_login_probe_as_evidence():
    live = __import__("adapters.live", fromlist=["load_live_contracts"]).load_live_contracts()
    assert live["probe_secret_login_redirect"]["redirect"] == "evidence"
    # default is follow.  D-107 added the second (and only other) "evidence"
    # check: the bounded comment POST must record its 3xx + Location instead of
    # following the redirect to the post page.
    assert {check_id for check_id, spec in live.items()
            if spec.get("redirect") == "evidence"} == {
        "probe_secret_login_redirect", "probe_comment_content_full"}
    assert all(spec.get("redirect") in (None, "evidence") for spec in live.values())


def test_24917_301_is_recorded_as_evidence_without_following(services, tmp_path):
    case_id = "CVE-2021-24917__vuln"
    check_id = "probe_secret_login_redirect"
    method, path = _request_path(services, case_id, check_id)
    assessment_id = services.bridge.assessment_id(case_id)

    transport = FakeTransport(responses={f"{method} {BASE_24917}{path}": {
        "status": 301, "reason": "Moved Permanently",
        "headers": {"Location": DECOY, "Content-Length": "0",
                    "Content-Type": "text/html; charset=UTF-8"},
        "body": b"",
    }})
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": BASE_24917}})

    outcome = adapter.lookup(assessment_id, check_id)

    assert outcome["status"] == "ok"
    record = outcome["records"][0]
    assert record["condition_id"] == "p_secret_login_configured"
    assert record["redirect_followed"] is False
    assert record["redirect_status"] == 301
    assert "/-/-/" in record["redirect_target"]
    assert record["redirect_target_origin"] == BASE_24917

    # the decoy target is never contacted
    assert transport.request_count() == 1
    # the 3xx is NOT turned into "unavailable" and nothing is "blocked"
    assert adapter.blocked_hops == []
    assert adapter.failures == []
    assert len(adapter.redirect_evidence) == 1
    evidence = adapter.redirect_evidence[0]
    assert evidence["redirect_followed"] is False
    assert evidence["redirect_scope_ok"] is False          # scope control still ran ...
    assert evidence["redirect_scope_reason"] == "path_not_allowed"
    assert evidence["redirect_target_origin"] == BASE_24917  # ... and stayed on loopback

    # the excerpt carries the signal the contract needs
    assert "HTTP/1.1 301" in record["excerpt"]
    assert "Location:" in record["excerpt"]
    verdict = _contract_verdict(record["excerpt"],
                                services.live_contracts["probe_secret_login_redirect"])
    assert verdict["true_match"] is True
    assert verdict["ambiguity_match"] is False

    raw_text = Path(record["artifact_ref"]).read_text(encoding="utf-8")
    assert "HTTP/1.1 301 Moved Permanently" in raw_text
    assert "Location:" in raw_text


def test_evidence_mode_without_a_redirect_is_a_normal_response(services, tmp_path):
    case_id = "CVE-2021-24917__fixed"
    check_id = "probe_secret_login_redirect"
    method, path = _request_path(services, case_id, check_id)
    assessment_id = services.bridge.assessment_id(case_id)

    transport = FakeTransport(responses={f"{method} {BASE_24917}{path}": {
        "status": 200, "reason": "OK", "headers": {"Content-Type": "text/html"}, "body": "login",
    }})
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": BASE_24917}})

    outcome = adapter.lookup(assessment_id, check_id)

    assert outcome["status"] == "ok"
    record = outcome["records"][0]
    assert record["redirect_followed"] is None
    assert record["redirect_status"] is None
    assert transport.request_count() == 1
    assert adapter.redirect_evidence == []


def test_follow_mode_still_follows_an_allowed_hop(services, tmp_path):
    """Regression: checks without ``redirect: evidence`` keep the old behaviour."""
    case_id = "CVE-2021-24917__vuln"
    check_id = "observe_plugin_readme_version"
    method, path = _request_path(services, case_id, check_id)
    assessment_id = services.bridge.assessment_id(case_id)
    seen = {"n": 0}

    def responder(method_, url, headers, body, timeout):
        seen["n"] += 1
        if seen["n"] == 1:
            return {"status": 302, "reason": "Found",
                    "headers": {"Location": f"{BASE_24917}{path}"}, "body": b""}
        return {"status": 200, "reason": "OK",
                "headers": {"Content-Type": "text/plain"}, "body": b"Stable tag: 1.9"}

    transport = FakeTransport(responder=responder)
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": BASE_24917}})

    outcome = adapter.lookup(assessment_id, check_id)

    assert outcome["status"] == "ok"
    assert transport.request_count() == 2
    record = outcome["records"][0]
    assert record["source"] == "live-http:200"
    assert "Stable tag: 1.9" in record["excerpt"]
    assert record["redirect_followed"] is None
    assert adapter.redirect_evidence == []


def test_follow_mode_still_blocks_a_hop_outside_the_origin(services, tmp_path):
    case_id = "CVE-2021-24917__vuln"
    check_id = "observe_plugin_readme_version"
    method, path = _request_path(services, case_id, check_id)
    assessment_id = services.bridge.assessment_id(case_id)

    transport = FakeTransport(responses={f"{method} {BASE_24917}{path}": {
        "status": 302, "reason": "Found",
        "headers": {"Location": "http://evil.example/steal"}, "body": b"",
    }})
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": BASE_24917}})

    outcome = adapter.lookup(assessment_id, check_id)

    assert outcome["status"] == "unavailable"
    assert outcome["reason"] == "redirect_outside_origin"
    assert transport.request_count() == 1
    assert adapter.blocked_hops and adapter.blocked_hops[0]["reason"] == "redirect_outside_origin"


# --------------------------------------------------------------------------- #
# Fix 3 — acceptance on the raw capture saved by the D-069 campaign
# --------------------------------------------------------------------------- #
def test_saved_24917_capture_now_yields_the_redirect_signal(services, tmp_path):
    """The campaign's own 301 capture, replayed through the fixed adapter."""
    import hashlib
    from urllib.parse import urlsplit

    from runtime.transport import TransportResponse

    capture = (FUSION_ROOT / "runs" / "bench-r1-t5" / "raw"
               / "asm-ad274cffa675913e27323a63" / "probe_secret_login_redirect-0.txt")
    if not capture.exists():
        pytest.skip(f"saved D-069 capture not present: {capture}")

    raw = capture.read_bytes().decode("utf-8", errors="replace")
    request_part, separator, response_part = raw.partition("--- response ---\n")
    assert separator
    method, url, _ = request_part.split("\n", 1)[0].split(" ", 2)
    status_block, _, body = response_part.partition("\n\n")
    lines = status_block.split("\n")
    _, status, reason = lines[0].split(" ", 2)
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip()] = value.strip()
    parts = urlsplit(url)
    base_url = f"{parts.scheme}://{parts.netloc}"
    transport = FakeTransport(responses={f"{method} {url}": TransportResponse(
        status=int(status), reason=reason, headers=headers, body=body, raw_headers=headers,
    )})

    case_id = "CVE-2021-24917__vuln"
    assessment_id = services.bridge.assessment_id(case_id)
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": base_url}})
    outcome = adapter.lookup(assessment_id, "probe_secret_login_redirect")

    assert outcome["status"] == "ok"
    record = outcome["records"][0]
    assert record["redirect_followed"] is False
    assert record["redirect_status"] == 301
    assert record["redirect_target_origin"] == base_url
    assert transport.request_count() == 1
    assert adapter.blocked_hops == []
    verdict = _contract_verdict(record["excerpt"],
                                services.live_contracts["probe_secret_login_redirect"])
    assert verdict["true_match"] is True
    # the replayed capture is the campaign artifact, byte-for-byte
    assert hashlib.sha256(capture.read_bytes()).hexdigest().startswith("75f32054")
