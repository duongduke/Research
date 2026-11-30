"""Transport abstraction for the live execution path (live spec §2.1).

A transport performs **exactly one** HTTP request and never follows a redirect:
the redirect policy belongs to the adapter, which validates every hop *before*
it is followed (D-058 / ``runtime.policy.validate_redirect``).

Two implementations:

``FakeTransport``
    Deterministic, in-memory.  No socket is ever opened.  Used by the offline
    tests and by ``cli.py live --transport fake``; it records every request in
    ``self.requests`` (index/method/url/headers/body/timestamp) so a trace can
    prove *when* a request was sent.

``HttpTransport``
    Real stdlib ``urllib.request`` transport with redirect handling disabled at
    the opener.  It also records *where it ran* (``transport_location`` /
    ``transport_host``) so a run manifest states how the loopback target was
    reached (e.g. ``on-vm-loopback``).  It opens a socket only when called.

    A response whose body is shorter than the declared ``Content-Length`` (an
    ``http.client.IncompleteRead``) is returned as a **valid** response with
    ``complete=False`` and the bytes actually received (Fix 2, D-070 §2b); the
    exchange is never discarded and never turned into an "empty success".
"""

from __future__ import annotations

import http.client
import json
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Union

__all__ = [
    "TransportError",
    "TransportResponse",
    "Transport",
    "FakeTransport",
    "HttpTransport",
    "FAKE_STUB_BODY",
]

#: Body returned by the built-in offline stub responder (no scripted response).
FAKE_STUB_BODY = b"fake transport stub: no scripted response for this request\n"


class TransportError(RuntimeError):
    """A request could not be performed (DNS/TCP/timeout/protocol)."""


def _utc_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass
class TransportResponse:
    """One HTTP response, redirects **not** followed.

    ``headers`` holds lowercase keys (case-insensitive lookup).  ``raw_headers``
    keeps the header names as received, because the raw capture and the excerpt
    must reproduce the response verbatim (e.g. ``Server: Apache/2.4.49`` is the
    evidence a version regex matches).

    Short-read metadata (Fix 2, D-070 §2b): a body shorter than the declared
    ``Content-Length`` is still a **valid** response — ``complete=False`` with
    the bytes actually received.  ``complete=False`` is *not* the same as an
    empty body that was read completely, and it is never an error.
    """

    status: int
    reason: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    url: str = ""
    elapsed_ms: float = 0.0
    raw_headers: Dict[str, str] = field(default_factory=dict)
    declared_content_length: Optional[int] = None
    received_bytes: Optional[int] = None
    complete: bool = True
    incomplete_reason: Optional[str] = None

    def __post_init__(self) -> None:
        original = dict(self.headers or {})
        self.headers = {str(k).lower(): str(v) for k, v in original.items()}
        self.raw_headers = {
            str(k): str(v) for k, v in (self.raw_headers or original).items()
        }
        if self.body is None:
            self.body = b""
        elif isinstance(self.body, str):
            self.body = self.body.encode("utf-8")
        if self.received_bytes is None:
            self.received_bytes = len(self.body)
        if self.declared_content_length is not None:
            self.declared_content_length = int(self.declared_content_length)
        self.received_bytes = int(self.received_bytes)


class Transport:
    """Protocol-ish base class (no I/O here)."""

    name = "transport"

    def request(
        self,
        method: str,
        url: str,
        headers: Optional[dict],
        body: Optional[bytes],
        timeout: float = 10.0,
    ) -> TransportResponse:  # pragma: no cover - abstract
        raise NotImplementedError

    def request_count(self) -> int:  # pragma: no cover - abstract
        raise NotImplementedError

    # convenience used by build/test helpers
    def _ensure_url(self, url: str) -> None:
        if not isinstance(url, str) or not url.strip():
            raise TransportError("invalid_url")


def _response_from(value, url: str) -> TransportResponse:
    if isinstance(value, TransportResponse):
        if not value.url:
            value.url = url
        return value
    if isinstance(value, dict):
        return TransportResponse(
            status=int(value.get("status", 200)),
            reason=str(value.get("reason", "")),
            headers=dict(value.get("headers") or {}),
            body=value.get("body") or b"",
            url=url,
            elapsed_ms=float(value.get("elapsed_ms", 0.0)),
            raw_headers=dict(value.get("raw_headers") or value.get("headers") or {}),
            declared_content_length=value.get("declared_content_length"),
            received_bytes=value.get("received_bytes"),
            complete=bool(value.get("complete", True)),
            incomplete_reason=value.get("incomplete_reason"),
        )
    raise TransportError(f"fake responder returned {type(value).__name__}, expected TransportResponse/dict")


def _request_key(method: str, url: str) -> str:
    return f"{str(method).upper()} {url}"


class FakeTransport(Transport):
    """Deterministic transport: a response map and/or a responder callback.

    No socket is opened.  Every call is recorded in ``self.requests`` with the
    index of the call, so callers can correlate a raw capture / ledger record
    with the request that produced it.
    """

    name = "fake"

    def __init__(
        self,
        responses: Optional[Dict[str, Union[TransportResponse, dict]]] = None,
        responder: Optional[Callable[[str, str, dict, Optional[bytes], float], Union[TransportResponse, dict]]] = None,
        default_response: Optional[Union[TransportResponse, dict]] = None,
        transport_location: str = "offline-fake",
        transport_host: str = "none",
    ):
        self.responses = {str(k): v for k, v in (responses or {}).items()}
        self.responder = responder
        self.default_response = default_response
        self.transport_location = transport_location
        self.transport_host = transport_host
        self.requests: List[dict] = []
        #: Test hook: called with the request record *at send time*.
        self.on_request: Optional[Callable[[dict], None]] = None

    @staticmethod
    def key(method: str, url: str) -> str:
        return _request_key(method, url)

    def request(
        self,
        method: str,
        url: str,
        headers: Optional[dict],
        body: Optional[bytes],
        timeout: float = 10.0,
    ) -> TransportResponse:
        self._ensure_url(url)
        method = str(method).upper()
        record = {
            "index": len(self.requests),
            "method": method,
            "url": url,
            "headers": dict(headers or {}),
            "body": None if body is None else bytes(body).decode("utf-8", errors="replace"),
            "body_bytes": 0 if body is None else len(bytes(body)),
            "timestamp": _utc_timestamp(),
        }
        self.requests.append(record)
        if self.on_request is not None:
            self.on_request(record)

        value = self.responses.get(_request_key(method, url))
        if value is None and self.responder is not None:
            value = self.responder(method, url, dict(headers or {}), body, timeout)
        if value is None:
            value = self.default_response
        if value is None:
            raise TransportError(f"no fake response for {method} {url}")
        return _response_from(value, url)

    def request_count(self) -> int:
        return len(self.requests)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Return ``None`` for every redirect so urllib surfaces it as an HTTPError.

    The adapter decides whether a hop may be followed; the transport never does.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _declared_content_length(raw_headers: Dict[str, str]) -> Optional[int]:
    """``Content-Length`` as an int, or ``None`` when absent/unparseable."""
    for name, value in (raw_headers or {}).items():
        if str(name).strip().lower() != "content-length":
            continue
        try:
            return int(str(value).strip())
        except (TypeError, ValueError):
            return None
    return None


def _read_body(stream) -> tuple:
    """Read a response body, keeping a short read as a **valid** partial body.

    ``http.client.IncompleteRead`` is raised by ``HTTPResponse.read()`` when the
    connection closes before the declared ``Content-Length`` is satisfied (this
    is exactly what the CVE-2023-6553 ``backup-heart.php`` 0-byte/63-declared
    response does).  It is a transport-level fact about the response, not a
    reason to discard the exchange: return ``(bytes_received, complete, reason)``.
    Any other ``http.client.HTTPException`` on the read is handled the same way
    (the status/headers are already known); failures *before* a response exists
    stay ``TransportError``.
    """
    try:
        return stream.read(), True, None
    except http.client.IncompleteRead as exc:
        partial = getattr(exc, "partial", b"") or b""
        return partial, False, f"IncompleteRead: {exc}"
    except http.client.HTTPException as exc:
        return b"", False, f"{type(exc).__name__}: {exc}"


class HttpTransport(Transport):
    """Real HTTP transport (stdlib), no automatic redirect following."""

    name = "http"

    def __init__(
        self,
        timeout: float = 10.0,
        transport_location: str = "unspecified",
        transport_host: Optional[str] = None,
        user_agent: str = "fusion-v2-live/1 (read-only observation)",
    ):
        self.timeout = float(timeout)
        self.transport_location = str(transport_location)
        self.transport_host = transport_host if transport_host is not None else socket.gethostname()
        self.user_agent = user_agent
        # An explicit empty ProxyHandler keeps loopback traffic off any env proxy.
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirectHandler()
        )
        self.requests: List[dict] = []

    def request(
        self,
        method: str,
        url: str,
        headers: Optional[dict],
        body: Optional[bytes],
        timeout: Optional[float] = None,
    ) -> TransportResponse:
        self._ensure_url(url)
        method = str(method).upper()
        send_headers = dict(headers or {})
        if self.user_agent and not any(k.lower() == "user-agent" for k in send_headers):
            send_headers["User-Agent"] = self.user_agent
        record = {
            "index": len(self.requests),
            "method": method,
            "url": url,
            "headers": dict(send_headers),
            "body": None if body is None else bytes(body).decode("utf-8", errors="replace"),
            "body_bytes": 0 if body is None else len(bytes(body)),
            "timestamp": _utc_timestamp(),
        }
        self.requests.append(record)

        request = urllib.request.Request(
            url,
            data=None if body is None else bytes(body),
            headers=send_headers,
            method=method,
        )
        started = time.perf_counter()
        declared = None
        complete = True
        incomplete_reason = None
        try:
            with self._opener.open(request, timeout=timeout or self.timeout) as response:
                status = int(getattr(response, "status", response.getcode()))
                reason = str(getattr(response, "reason", "") or "")
                raw_headers = dict(response.headers.items()) if response.headers else {}
                declared = _declared_content_length(raw_headers)
                data, complete, incomplete_reason = _read_body(response)
        except urllib.error.HTTPError as exc:  # 3xx (no-follow), 4xx, 5xx
            status = int(exc.code)
            reason = str(exc.reason or "")
            raw_headers = dict(exc.headers.items()) if exc.headers else {}
            declared = _declared_content_length(raw_headers)
            if exc.fp is None:
                data, complete, incomplete_reason = b"", True, None
            else:
                data, complete, incomplete_reason = _read_body(exc)
        except http.client.HTTPException as exc:
            # A protocol error *before* a usable response (e.g. BadStatusLine):
            # there is no status to record, so this stays a transport error.
            raise TransportError(f"{type(exc).__name__}: {exc}") from exc
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise TransportError(f"{type(exc).__name__}: {exc}") from exc
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        record["status"] = status
        record["complete"] = complete
        if incomplete_reason:
            record["incomplete_reason"] = incomplete_reason
        return TransportResponse(
            status=status,
            reason=reason,
            headers=raw_headers,
            body=data,
            url=url,
            elapsed_ms=elapsed_ms,
            raw_headers=raw_headers,
            declared_content_length=declared,
            received_bytes=len(data),
            complete=complete,
            incomplete_reason=incomplete_reason,
        )

    def request_count(self) -> int:
        return len(self.requests)

    def summary(self) -> dict:
        return {
            "name": self.name,
            "class": type(self).__name__,
            "transport_location": self.transport_location,
            "transport_host": self.transport_host,
            "n_requests": self.request_count(),
            "redirect_following": False,
            "proxy": "disabled (empty ProxyHandler)",
        }


def stub_response(method: str, url: str, headers=None, body=None, timeout=None) -> TransportResponse:
    """Built-in offline stub: a plain 404 that decides nothing.

    ``cli.py live --transport fake`` without ``--fake-responses`` uses this so
    the plumbing can be exercised without inventing target state.
    """
    return TransportResponse(
        status=404,
        reason="Not Found",
        headers={"content-type": "text/plain"},
        body=FAKE_STUB_BODY,
        url=url,
        elapsed_ms=0.0,
    )


def load_fake_responses(path) -> Dict[str, dict]:
    """Load a ``{"METHOD URL": {...}}`` fixture (status/headers/body)."""
    from pathlib import Path

    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError("fake responses file must contain a JSON object")
    out = {}
    for key, value in document.items():
        if str(key).startswith("_"):
            continue
        if not isinstance(value, dict):
            raise ValueError(f"fake response {key!r} must be an object")
        out[str(key)] = value
    return out
