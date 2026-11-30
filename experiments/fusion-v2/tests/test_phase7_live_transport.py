"""Phase 7 (live) — transport abstraction (live spec §2.1 / §4.1).

No socket is opened anywhere in this file.
"""

from __future__ import annotations

import json

import pytest

from runtime.transport import (
    FAKE_STUB_BODY,
    FakeTransport,
    HttpTransport,
    TransportError,
    TransportResponse,
    _NoRedirectHandler,
    load_fake_responses,
)


URL = "http://127.0.0.1:8080/"


def test_fake_transport_is_deterministic_and_records_requests():
    transport = FakeTransport(responses={
        "HEAD http://127.0.0.1:8080/": {
            "status": 200, "headers": {"Server": "Apache/2.4.49"}, "body": b"",
        },
    })
    first = transport.request("HEAD", URL, {}, None)
    second = transport.request("head", URL, None, None)

    assert (first.status, first.reason, first.body) == (second.status, second.reason, second.body)
    assert first.headers == {"server": "Apache/2.4.49"}
    assert transport.request_count() == 2
    records = transport.requests
    assert [rec["index"] for rec in records] == [0, 1]
    assert [rec["method"] for rec in records] == ["HEAD", "HEAD"]
    assert [rec["url"] for rec in records] == [URL, URL]
    assert records[0]["headers"] == {}
    assert records[0]["body"] is None and records[0]["body_bytes"] == 0
    assert records[0]["timestamp"].endswith("Z")
    assert records[0]["timestamp"] <= records[1]["timestamp"]


def test_fake_transport_records_post_body_and_calls_the_hook_at_send_time():
    seen = []
    transport = FakeTransport(responder=lambda method, url, headers, body, timeout: TransportResponse(
        status=400, reason="Bad Request", headers={"Content-Type": "application/json"},
        body=b'{"code":"rest_missing_callback_param"}', url=url,
    ))
    transport.on_request = lambda record: seen.append((record["index"], record["body"]))

    response = transport.request(
        "POST", "http://127.0.0.1:8080/?rest_route=/x",
        {"Content-Type": "application/json"}, b"{}",
    )

    assert response.status == 400
    assert transport.requests[0]["body"] == "{}"
    assert transport.requests[0]["body_bytes"] == 2
    assert seen == [(0, "{}")]


def test_fake_transport_raises_for_an_unmapped_request():
    transport = FakeTransport()
    with pytest.raises(TransportError):
        transport.request("GET", URL, {}, None)
    # the failed attempt is still recorded (it was attempted)
    assert transport.request_count() == 1


def test_fake_transport_does_not_reuse_mutable_state():
    transport = FakeTransport(responses={"GET http://127.0.0.1:8080/": {
        "status": 200, "headers": {"X-Test": "1"}, "body": "body",
    }})
    first = transport.request("GET", URL, {}, None)
    first.headers["x-test"] = "mutated"
    second = transport.request("GET", URL, {}, None)
    assert second.headers == {"x-test": "1"}


def test_header_lookup_is_case_insensitive_and_raw_casing_is_kept():
    response = TransportResponse(status=200, headers={"Server": "Apache/2.4.49"})
    assert response.headers["server"] == "Apache/2.4.49"
    assert response.raw_headers == {"Server": "Apache/2.4.49"}
    # the evidence regex needs the header line as received
    assert "Server: Apache/2.4.49" in "\n".join(f"{k}: {v}" for k, v in response.raw_headers.items())


def test_http_transport_never_follows_redirects():
    handler = _NoRedirectHandler()
    assert handler.redirect_request(None, None, 302, "Found", {"Location": "http://evil/"}, "http://evil/") is None


def test_http_transport_structure_without_network():
    transport = HttpTransport(timeout=3.0, transport_location="unit-test", transport_host="localhost")
    assert transport.name == "http"
    assert transport.request_count() == 0
    assert transport.requests == []
    assert isinstance(transport._opener, object)
    assert any(isinstance(handler, _NoRedirectHandler) for handler in transport._opener.handlers)
    summary = transport.summary()
    assert summary["redirect_following"] is False
    assert summary["transport_location"] == "unit-test"
    assert summary["transport_host"] == "localhost"
    assert summary["n_requests"] == 0


def test_fake_stub_response_is_a_404_that_decides_nothing():
    from runtime.transport import stub_response

    response = stub_response("GET", URL)
    assert response.status == 404
    assert response.body == FAKE_STUB_BODY
    assert b"stub" in response.body


def test_load_fake_responses_skips_documentation_keys(tmp_path):
    path = tmp_path / "responses.json"
    path.write_text(json.dumps({
        "_README": ["doc"],
        "GET http://127.0.0.1:8080/": {"status": 200, "body": "ok"},
    }), encoding="utf-8")
    responses = load_fake_responses(path)
    assert list(responses) == ["GET http://127.0.0.1:8080/"]


class _FakeOpener:
    """Stands in for urllib's opener: no socket, deterministic outcome."""

    def __init__(self, outcome):
        self.outcome = outcome

    def open(self, request, timeout=None):
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


class _FakeHttpResponse:
    status = 200
    reason = "OK"
    headers = {"Content-Type": "text/plain"}

    def __init__(self, body):
        self._body = body

    def read(self):
        return self._body

    def getcode(self):
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


def test_http_transport_parses_a_normal_response_without_a_socket():
    import urllib.request

    transport = HttpTransport(timeout=1.0, transport_location="unit-test")
    transport._opener = _FakeOpener(_FakeHttpResponse(b"hello"))
    response = transport.request("GET", URL, {"Accept": "text/html"}, None)
    assert response.status == 200
    assert response.headers == {"content-type": "text/plain"}
    assert response.body == b"hello"
    assert response.url == URL
    assert transport.request_count() == 1
    sent = transport.requests[0]
    assert sent["method"] == "GET"
    assert sent["headers"]["Accept"] == "text/html"
    assert "User-Agent" in sent["headers"]


def test_http_transport_surfaces_a_redirect_instead_of_following_it():
    import io
    import urllib.error

    transport = HttpTransport(timeout=1.0)
    transport._opener = _FakeOpener(urllib.error.HTTPError(
        URL, 302, "Found", {"Location": "http://evil.example/"}, io.BytesIO(b"moved"),
    ))
    response = transport.request("GET", URL, {}, None)
    assert response.status == 302
    assert response.headers["location"] == "http://evil.example/"
    assert response.body == b"moved"


def test_http_transport_wraps_connection_errors_as_transport_error():
    import urllib.error

    transport = HttpTransport(timeout=1.0)
    transport._opener = _FakeOpener(urllib.error.URLError("connection refused"))
    with pytest.raises(TransportError):
        transport.request("GET", URL, {}, None)
    assert transport.request_count() == 1  # the attempt is recorded
