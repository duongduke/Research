"""Phase 14 (fix version 1, D-070 §2b) — incomplete read is a valid response.

``http.client.IncompleteRead`` (and any other ``http.client.HTTPException`` while
reading a body) must not discard an exchange whose status/headers are already
known: the transport returns a valid ``TransportResponse`` with
``complete=False``, ``declared_content_length`` and ``received_bytes``.

This is the CVE-2023-6553 shape: ``backup-heart.php`` answers ``200`` with
``Content-Length: 63`` and **0 bytes** of body — the 0-byte body is the success
signal, so it must survive as evidence (and must not be mistaken for a complete
empty response).

No socket is opened: the urllib opener is replaced by a fake object.
"""

from __future__ import annotations

import http.client
import urllib.error
from pathlib import Path

import pytest

from adapters.live import LiveAdapter
from runtime.raw_manifest import RawManifest
from runtime.transport import FakeTransport, HttpTransport, TransportError, TransportResponse

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
URL = "http://127.0.0.1:8930/wp-content/plugins/backup-backup/includes/backup-heart.php"


class _FakeOpener:
    def __init__(self, outcome):
        self.outcome = outcome

    def open(self, request, timeout=None):
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


class _FakeHttpResponse:
    def __init__(self, status, reason, headers, body=None, read_error=None):
        self.status = status
        self.reason = reason
        self.headers = headers
        self._body = body or b""
        self._read_error = read_error

    def read(self):
        if self._read_error is not None:
            raise self._read_error
        return self._body

    def getcode(self):
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


def _transport_with(outcome):
    transport = HttpTransport(timeout=1.0, transport_location="unit-test")
    transport._opener = _FakeOpener(outcome)
    return transport


# --------------------------------------------------------------------------- #
# transport level
# --------------------------------------------------------------------------- #
def test_incomplete_read_returns_a_valid_response_with_zero_bytes():
    transport = _transport_with(_FakeHttpResponse(
        200, "OK", {"Content-Length": "63"}, read_error=http.client.IncompleteRead(b"", 63),
    ))

    response = transport.request("POST", URL, {}, b"Content-Dir=wp-content/backup")

    assert response.status == 200
    assert response.body == b""
    assert response.complete is False
    assert response.received_bytes == 0
    assert response.declared_content_length == 63
    assert "IncompleteRead" in (response.incomplete_reason or "")
    # the attempt is still recorded, with its completeness flag
    assert transport.request_count() == 1
    assert transport.requests[0]["complete"] is False


def test_incomplete_read_keeps_the_partial_body():
    transport = _transport_with(_FakeHttpResponse(
        200, "OK", {"Content-Length": "10"}, read_error=http.client.IncompleteRead(b"abc", 7),
    ))

    response = transport.request("GET", URL, {}, None)

    assert response.body == b"abc"
    assert response.received_bytes == 3
    assert response.declared_content_length == 10
    assert response.complete is False


def test_generic_http_exception_while_reading_is_not_a_transport_error():
    transport = _transport_with(_FakeHttpResponse(
        200, "OK", {}, read_error=http.client.BadStatusLine("garbage"),
    ))

    response = transport.request("GET", URL, {}, None)

    assert response.status == 200
    assert response.complete is False
    assert response.body == b""


def test_complete_response_sets_complete_true_and_received_bytes():
    transport = _transport_with(_FakeHttpResponse(
        200, "OK", {"Content-Length": "5"}, body=b"hello",
    ))

    response = transport.request("GET", URL, {}, None)

    assert response.complete is True
    assert response.received_bytes == 5
    assert response.declared_content_length == 5
    assert response.incomplete_reason is None


def test_http_error_body_short_read_keeps_status_and_partial_body():
    import io

    error = urllib.error.HTTPError(
        URL, 404, "Not Found", {"Content-Length": "99"}, io.BytesIO(b""),
    )
    # simulate a short read on the error body
    def _short_read(*args, **kwargs):
        raise http.client.IncompleteRead(b"par", 97)

    error.read = _short_read
    transport = _transport_with(error)

    response = transport.request("GET", URL, {}, None)

    assert response.status == 404
    assert response.body == b"par"
    assert response.complete is False
    assert response.declared_content_length == 99


def test_protocol_error_before_a_response_stays_a_transport_error():
    transport = _transport_with(http.client.BadStatusLine("garbage"))

    with pytest.raises(TransportError):
        transport.request("GET", URL, {}, None)
    assert transport.request_count() == 1


def test_connection_error_stays_a_transport_error():
    transport = _transport_with(urllib.error.URLError("connection refused"))

    with pytest.raises(TransportError):
        transport.request("GET", URL, {}, None)


def test_fake_transport_passes_short_read_metadata_through():
    transport = FakeTransport(responses={f"GET {URL}": {
        "status": 200, "headers": {"Content-Length": "63"}, "body": b"",
        "complete": False, "declared_content_length": 63, "received_bytes": 0,
        "incomplete_reason": "IncompleteRead: 0 bytes read, 63 more expected",
    }})

    response = transport.request("GET", URL, {}, None)

    assert response.complete is False
    assert response.received_bytes == 0
    assert response.declared_content_length == 63


# --------------------------------------------------------------------------- #
# adapter level (CVE-2023-6553 probe)
# --------------------------------------------------------------------------- #
def _adapter(services, transport, tmp_path, target_config):
    return LiveAdapter(
        bridge=services.bridge,
        knowledge=services.knowledge,
        transport=transport,
        target_config=target_config,
        raw_dir=tmp_path / "raw",
        raw_manifest=RawManifest("phase14-incomplete", repo_root=REPO),
        evidence_contracts=services.live_contracts,
        repo_root=REPO,
    )


def test_6553_zero_byte_response_is_recorded_as_evidence(services, tmp_path):
    case_id = "CVE-2023-6553__1_3_7_active"
    base_url = "http://127.0.0.1:8930"
    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    request = services.knowledge.probe_request(cve_id, "probe_direct_file_reachable")
    method = str(request.get("method")).upper()
    path = str(request.get("path") or "/")

    transport = FakeTransport(responses={f"{method} {base_url}{path}": {
        "status": 200, "reason": "OK",
        "headers": {"Content-Length": "63", "Content-Type": "application/octet-stream"},
        "body": b"",
        "complete": False, "declared_content_length": 63, "received_bytes": 0,
        "incomplete_reason": "IncompleteRead: 0 bytes read, 63 more expected",
    }})
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": base_url}})

    outcome = adapter.lookup(assessment_id, "probe_direct_file_reachable")

    assert outcome["status"] == "ok"
    record = outcome["records"][0]
    # the short read is visible, and the response is not an "empty success"
    assert record["response_complete"] is False
    assert record["declared_content_length"] == 63
    assert record["received_bytes"] == 0
    assert "response incomplete" in record["excerpt"]
    assert "Content-Length: 63" in record["excerpt"]
    # the adapter decides nothing: no predicate value is written
    assert "predicate_value" not in record
    # the raw capture keeps the verbatim status/headers and the 0-byte body
    raw_text = Path(record["artifact_ref"]).read_text(encoding="utf-8")
    assert "HTTP/1.1 200 OK" in raw_text
    assert "Content-Length: 63" in raw_text
    # ... and the body is empty (the header block is the last thing written)
    assert raw_text.endswith("Content-Type: application/octet-stream\n\n")
    assert adapter.failures == []
