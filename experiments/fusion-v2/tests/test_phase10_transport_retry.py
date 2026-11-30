"""Phase 10 — bounded retry of transient transport errors (provider).

Every test is offline: the DeepSeek transport is injected and no socket is
opened.  The rule under test is: a transient network/timeout failure gets
**exactly one** retry inside the existing ``max_attempts=2`` loop; HTTP status
errors, config/auth failures and unexpected exceptions stay terminal.
"""

from __future__ import annotations

import json

import pytest

from provider.deepseek import (
    DeepseekHTTPError,
    DeepseekProvider,
    DeepseekTransportError,
    KEY_ENV_BY_ROLE,
    MODEL_ENV_BY_ROLE,
)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _env():
    env = {name: f"key-{role}-0123456789" for role, name in KEY_ENV_BY_ROLE.items()}
    env.update({name: f"model-{role}" for role, name in MODEL_ENV_BY_ROLE.items()})
    return env


class _Seq:
    """Sequence transport: raise the queued exception or return the queued tuple."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = 0

    def __call__(self, url, headers, body, timeout):
        self.calls += 1
        item = self.responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def _ok(content='{"kind":"claim","value":"True"}'):
    return 200, json.dumps({
        "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
    }).encode()


def _provider(transport, role="recon"):
    return DeepseekProvider(role, environ=_env(), transport=transport)


def _call(provider):
    return provider.complete([{"role": "user", "content": "{}"}], json_mode=True)


# --------------------------------------------------------------------------- #
# transient failures are retried exactly once
# --------------------------------------------------------------------------- #
def test_transport_timeout_recovers_on_retry():
    transport = _Seq([TimeoutError("socket timed out"), _ok()])
    provider = _provider(transport)

    result = _call(provider)

    assert json.loads(result) == {"kind": "claim", "value": "True"}
    assert transport.calls == 2
    first, second = provider.attempts
    assert first["error_kind"] == "transport_error"
    assert first["retried"] is True
    assert first["http_status"] is None
    assert second["retried"] is False
    assert second["error"] is None


def test_transport_timeout_exhausted_raises_no_mock_fallback():
    transport = _Seq([TimeoutError("socket timed out"),
                      TimeoutError("socket timed out again")])
    provider = _provider(transport)

    with pytest.raises(DeepseekTransportError) as raised:
        _call(provider)

    assert transport.calls == 2  # one retry, never a third call
    assert len(provider.attempts) == 2
    first, last = provider.attempts
    assert first["retried"] is True
    assert last["retried"] is False
    assert first["error_kind"] == "transport_error"
    assert last["error_kind"] == "transport_error"
    # the failure is an exception, never a fabricated/mock content string
    assert isinstance(raised.value, DeepseekTransportError)
    assert "socket timed out again" in str(raised.value)


def test_deepseek_transport_error_is_retried():
    transport = _Seq([DeepseekTransportError("boom"), _ok()])
    provider = _provider(transport)

    result = _call(provider)

    assert json.loads(result) == {"kind": "claim", "value": "True"}
    assert transport.calls == 2
    first, second = provider.attempts
    assert first["error_kind"] == "transport_error"
    assert first["retried"] is True
    assert first["error"] == "boom"
    assert second["retried"] is False
    assert second["error"] is None


# --------------------------------------------------------------------------- #
# everything that is not a transient transport failure stays terminal
# --------------------------------------------------------------------------- #
def test_unexpected_exception_is_not_retried_broadly():
    calls = []

    def transport(*args):
        calls.append(True)
        raise ValueError("programming bug")

    provider = _provider(transport)

    with pytest.raises(DeepseekTransportError) as raised:
        _call(provider)

    assert len(calls) == 1
    assert len(provider.attempts) == 1
    attempt = provider.attempts[0]
    assert attempt["retried"] is False
    assert attempt["error_kind"] == "transport_error"
    assert "ValueError" in str(raised.value)


def test_http_error_is_not_retried():
    transport = _Seq([(401, b'{"error":"invalid api key"}')])
    provider = _provider(transport)

    with pytest.raises(DeepseekHTTPError) as raised:
        _call(provider)

    assert raised.value.status == 401
    assert transport.calls == 1
    assert len(provider.attempts) == 1
    attempt = provider.attempts[0]
    assert attempt["error_kind"] == "http_error"
    assert attempt["retried"] is False
