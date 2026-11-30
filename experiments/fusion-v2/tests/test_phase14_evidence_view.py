"""Phase 14 (fix version 1, D-070 §2a) — signal-preserving, traceable excerpt.

What is tested:

* the head window still cuts at ``max_chars`` and the status line + headers are
  always kept;
* when a **contract-declared** pattern matches beyond the head, a window around
  that match is appended, so the contract signal survives truncation;
* every excerpt entry carries ``raw_sha256`` / ``excerpt_offset`` /
  ``excerpt_length`` / ``truncated`` / ``truncated_at`` / ``windows`` that point
  back into the raw artifact;
* a check whose contract declares no pattern keeps the head only (no invented
  window);
* the acceptance cases from the D-069 campaign (CVE-2022-21661 vuln/fixed,
  CVE-2023-2745 fixed, CVE-2023-3460 vuln) recover the lost token **from the raw
  capture that campaign saved**.

No socket is opened: ``FakeTransport`` only.  ``experiments/fusion-v2/runs`` is a
raw-artifact directory and is not under version control, so the saved-capture
tests skip when it is absent; the sha256 of every capture used is pinned.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from adapters.live import LiveAdapter, _contract_patterns
from rules.verifier import _contract_verdict
from runtime.raw_manifest import RawManifest
from runtime.transport import FakeTransport, TransportResponse

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
RUNS = FUSION_ROOT / "runs"


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _adapter(services, transport, tmp_path, target_config, **kwargs):
    raw_dir = kwargs.pop("raw_dir", tmp_path / "raw")
    manifest = kwargs.pop("raw_manifest", None) or RawManifest("phase14", repo_root=REPO)
    return LiveAdapter(
        bridge=services.bridge,
        knowledge=kwargs.pop("knowledge", services.knowledge),
        transport=transport,
        target_config=target_config,
        raw_dir=raw_dir,
        raw_manifest=manifest,
        evidence_contracts=kwargs.pop("evidence_contracts", services.live_contracts),
        repo_root=REPO,
        **kwargs,
    )


def _request_of(services, case_id, check_id):
    """``(method, url_path)`` of the effective live request for a check."""
    cve_id = services.bridge.case_view(services.bridge.assessment_id(case_id))["cve_id"]
    request = services.knowledge.probe_request(cve_id, check_id)
    return str(request.get("method")).upper(), str(request.get("path") or "/")


def _lookup(services, tmp_path, case_id, check_id, response, base_url):
    method, path = _request_of(services, case_id, check_id)
    transport = FakeTransport(responses={f"{method} {base_url}{path}": response})
    manifest = RawManifest("phase14", repo_root=REPO)
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": base_url}},
                       raw_manifest=manifest)
    assessment_id = services.bridge.assessment_id(case_id)
    outcome = adapter.lookup(assessment_id, check_id)
    return outcome, adapter, manifest


def _page(padding: int, extra: str = "", tail: int = 0) -> str:
    """A page whose ``extra`` marker sits ``padding`` characters into the head."""
    return (
        "<!DOCTYPE html>\n<html><head>\n"
        '<meta charset="UTF-8">\n'
        "<title>sample page</title>\n"
        f"<script>/* {'A' * padding} */</script>\n"
        f"{extra}\n"
        "</head><body><p>sample body</p></body></html>"
        + (f"<!-- {'Z' * tail} -->" if tail else "")
    )


# --------------------------------------------------------------------------- #
# Fix 1 — signal preservation
# --------------------------------------------------------------------------- #
def test_generator_meta_beyond_the_head_window_survives(services, tmp_path):
    body = _page(9000, '<meta name="generator" content="WordPress 5.8.2" />', tail=20000)
    outcome, adapter, manifest = _lookup(
        services, tmp_path, "CVE-2022-21661__vuln", "observe_wp_generator",
        {"status": 200, "reason": "OK",
         "headers": {"Content-Type": "text/html; charset=UTF-8"}, "body": body},
        "http://127.0.0.1:8131",
    )

    assert outcome["status"] == "ok"
    record = outcome["records"][0]
    excerpt = record["excerpt"]

    # the token that the old head-only cut dropped is now present ...
    assert 'content="WordPress 5.8.2"' in excerpt
    verdict = _contract_verdict(excerpt, services.live_contracts["observe_wp_generator"])
    assert verdict["extracted"] == "5.8.2"
    assert verdict["true_match"] is True
    # ... and the head cut still happened (the page is larger than max_chars)
    assert record["truncated"] is True
    assert record["excerpt_offset"] is not None
    assert record["excerpt_length"] >= adapter.max_chars
    assert record["truncated_at"] == record["excerpt_offset"] + record["excerpt_length"]


def test_um_form_markers_far_apart_all_survive(services, tmp_path):
    body = _page(
        9000,
        '<form class="um-form" id="um-form-7"><input name="user_login-7">'
        f"{'B' * 9000}<input type=\"hidden\" name=\"_wpnonce\" value=\"abc\"></form>",
        tail=20000,
    )
    outcome, adapter, _ = _lookup(
        services, tmp_path, "CVE-2023-3460__vuln", "probe_um_register_form",
        {"status": 200, "reason": "OK",
         "headers": {"Content-Type": "text/html; charset=UTF-8"}, "body": body},
        "http://127.0.0.1:8830",
    )

    excerpt = outcome["records"][0]["excerpt"]
    for marker in ("um-form", "user_login-7", "_wpnonce"):
        assert marker in excerpt, marker
    verdict = _contract_verdict(excerpt, services.live_contracts["probe_um_register_form"])
    assert verdict["true_match"] is True
    assert verdict["false_match"] is False
    assert outcome["records"][0]["excerpt_windows"], "a match window was expected"


def test_excerpt_is_traceable_to_the_raw_artifact(services, tmp_path):
    # the marker sits well past the head, so the signal becomes a real window
    body = _page(20000, '<meta name="generator" content="WordPress 6.2.1" />', tail=20000)
    outcome, _, manifest = _lookup(
        services, tmp_path, "CVE-2023-2745__fixed", "observe_wp_generator",
        {"status": 200, "reason": "OK", "headers": {"Server": "Apache/2.4.51"}, "body": body},
        "http://127.0.0.1:8722",
    )
    record = outcome["records"][0]
    raw_path = Path(record["artifact_ref"])
    raw_bytes = raw_path.read_bytes()

    # raw_sha256 is the hash of the raw file itself
    assert record["raw_sha256"] == hashlib.sha256(raw_bytes).hexdigest()
    assert record["artifact_sha256"] == record["raw_sha256"]

    # excerpt_offset really points at the response section inside the raw file
    offset = record["excerpt_offset"]
    assert raw_bytes[offset:offset + len(b"HTTP/1.1 200 OK")] == b"HTTP/1.1 200 OK"
    # truncated_at is the first byte of the raw that the head slice omitted
    assert record["truncated"] is True
    assert raw_bytes[record["truncated_at"]:record["truncated_at"] + 1] == b"A"

    # each window offset points at bytes the window reproduces
    windows = record["excerpt_windows"]
    assert windows and all(w["kind"] == "match" for w in windows)
    for window in windows:
        start = window["raw_offset"]
        assert raw_bytes[start:start + window["length"]].decode("utf-8")

    entry = manifest.to_dict()["excerpts"][0]
    for key in ("raw_sha256", "excerpt_offset", "excerpt_length", "truncated",
                "truncated_at", "windows"):
        assert key in entry, key
    assert entry["raw_sha256"] == record["raw_sha256"]
    assert entry["excerpt_offset"] == record["excerpt_offset"]
    assert entry["excerpt_length"] == record["excerpt_length"]


def test_signal_inside_the_head_adds_no_window(services, tmp_path):
    body = _page(10, '<meta name="generator" content="WordPress 6.2.1" />')
    outcome, _, _ = _lookup(
        services, tmp_path, "CVE-2023-2745__fixed", "observe_wp_generator",
        {"status": 200, "reason": "OK", "headers": {}, "body": body},
        "http://127.0.0.1:8722",
    )
    record = outcome["records"][0]
    assert record["truncated"] is False
    assert record["truncated_at"] is None
    assert record["excerpt_windows"] == []
    assert "WordPress 6.2.1" in record["excerpt"]


def test_check_without_contract_patterns_keeps_head_only(services, tmp_path):
    """``probe_direct_file_reachable`` has no executable contract: no window."""
    body = "<html>" + "C" * 20000 + "</html>"
    outcome, adapter, _ = _lookup(
        services, tmp_path, "CVE-2023-6553__1_3_7_active", "probe_direct_file_reachable",
        {"status": 200, "reason": "OK", "headers": {"Content-Length": "20013"}, "body": body},
        "http://127.0.0.1:8930",
    )
    record = outcome["records"][0]
    assert record["truncated"] is True
    assert record["excerpt_windows"] == []
    assert record["excerpt_length"] <= max(adapter.max_chars, 200)


def test_contract_patterns_only_reads_declared_regex_fields():
    contract = {
        "extract": {"patterns": ["content=[\"']WordPress ([0-9.]+)[\"']"], "group": 1},
        "true_when": {"pattern": "^[0-9.]+$", "on": "extracted"},
        # a label-ish key must never be consulted
        "ground_truth": "Applicable",
        "label": "Applicable",
    }
    patterns = _contract_patterns(contract)
    assert "content=[\"']WordPress ([0-9.]+)[\"']" in patterns
    assert "^[0-9.]+$" in patterns
    assert all("Applicable" not in pattern for pattern in patterns)
    assert _contract_patterns({}) == []


# --------------------------------------------------------------------------- #
# Fix 1 — acceptance on the raw captures saved by the D-069 campaign
# --------------------------------------------------------------------------- #
def _parse_raw_capture(path: Path):
    """Rebuild the transport response that produced a saved raw capture."""
    raw = path.read_bytes().decode("utf-8", errors="replace")
    request_part, separator, response_part = raw.partition("--- response ---\n")
    assert separator, f"not a raw capture: {path}"
    request_line = request_part.split("\n", 1)[0]
    method, url, _ = request_line.split(" ", 2)
    status_block, _, body = response_part.partition("\n\n")
    lines = status_block.split("\n")
    _, status, reason = lines[0].split(" ", 2)
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip()] = value.strip()
    response = TransportResponse(
        status=int(status), reason=reason, headers=headers, body=body, raw_headers=headers,
    )
    return method, url, response


def _replay_saved_capture(services, tmp_path, case_id, check_id, capture: Path):
    method, url, response = _parse_raw_capture(capture)
    parts = urlsplit(url)
    base_url = f"{parts.scheme}://{parts.netloc}"
    transport = FakeTransport(responses={f"{method} {url}": response})
    manifest = RawManifest("phase14-saved", repo_root=REPO)
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": base_url}},
                       raw_manifest=manifest)
    assessment_id = services.bridge.assessment_id(case_id)
    outcome = adapter.lookup(assessment_id, check_id)
    return outcome, adapter, manifest


SAVED_CAPTURES = {
    # case_id, check_id, run, assessment dir, capture name, sha256, expected token
    "21661_vuln": (
        "CVE-2022-21661__vuln", "observe_wp_generator", "bench-r1-b1c",
        "asm-7b4605cb47c687f1690f3dda", "observe_wp_generator-0.txt",
        "b2339b59e8f5", 'content="WordPress 5.8.2"',
    ),
    "21661_fixed": (
        "CVE-2022-21661__fixed", "observe_wp_generator", "bench-r1-b1b",
        "asm-e02e39b8ccd36798024c8d05", "observe_wp_generator-0.txt",
        "6f619c4d2664", 'content="WordPress 5.8.3"',
    ),
    "2745_fixed": (
        "CVE-2023-2745__fixed", "observe_wp_generator", "bench-r1-b1b",
        "asm-3393b75c1c901ec36e616d76", "observe_wp_generator-0.txt",
        "a14ad1420332", 'content="WordPress 6.2.1"',
    ),
    "3460_vuln": (
        "CVE-2023-3460__vuln", "probe_um_register_form", "bench-r1-b1c",
        "asm-e76a10d174cf65116fdcdcb2", "probe_um_register_form-0.txt",
        "1fd250bed877", "um-form",
    ),
}


@pytest.mark.parametrize("key", sorted(SAVED_CAPTURES))
def test_saved_campaign_capture_recovers_the_signal(services, tmp_path, key):
    case_id, check_id, run, assessment_dir, name, sha_prefix, token = SAVED_CAPTURES[key]
    capture = RUNS / run / "raw" / assessment_dir / name
    if not capture.exists():
        pytest.skip(f"saved D-069 capture not present: {capture}")

    outcome, _, _ = _replay_saved_capture(services, tmp_path, case_id, check_id, capture)
    assert outcome["status"] == "ok"
    record = outcome["records"][0]
    excerpt = record["excerpt"]

    assert token in excerpt, token
    assert record["truncated"] is True  # the head-only view used to lose the token
    verdict = _contract_verdict(excerpt, services.live_contracts[check_id])
    assert verdict["true_match"] is True
    if check_id == "observe_wp_generator":
        assert verdict["extracted"] == token.split("WordPress ")[1].rstrip('"')
    else:
        for marker in ("um-form", "user_login-7", "_wpnonce"):
            assert marker in excerpt, marker

    # the replayed capture is the campaign artifact, byte-for-byte
    raw_sha = hashlib.sha256(capture.read_bytes()).hexdigest()
    assert raw_sha.startswith(sha_prefix)
    assert record["raw_sha256"] == raw_sha
