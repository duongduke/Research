"""Phase 41 — D-097 §6: the drafter's 120 s wall-clock budget reaches transport.

Offline only: the DeepSeek transport is injected, nothing sleeps and no socket is
opened.  The rule under test is the D-097 §6 budget change:

    cli._assess_providers
      -> drafter_request_settings(config["role_request_settings"]["verifier"])
      -> drafter_provider(request_settings=...)
      -> DeepseekProvider.__init__: self.timeout =
             float(self.request_settings.get("timeout_seconds", timeout))
      -> self.transport(endpoint, headers, body, self.timeout)

A fake transport records the ``timeout`` float it is handed and simulates a
latency: it raises ``TimeoutError`` only when the simulated latency exceeds the
budget, exactly like ``urllib``.  This proves the 120 s value applies end to end
without waiting 45–120 real seconds.

Case 1 — latency 45 s < 120 s > 30 s: the call must SUCCEED.  With the old 30 s
budget the same simulated latency would have raised.
Case 2 — latency 130 s > 120 s: the call must go down the timeout path and raise
``DeepseekTransportError``, after the documented one bounded retry.
"""

from __future__ import annotations

import json

import pytest

from provider.deepseek import (
    DEFAULT_TIMEOUT,
    KEY_ENV_BY_ROLE,
    MODEL_ENV_BY_ROLE,
    DeepseekProvider,
    DeepseekTransportError,
    resolve_role_providers,
)
from runtime.template_research import (
    DRAFTER_KEY_ENV,
    DRAFTER_MODEL_ENV,
    DRAFTER_REQUEST_SETTINGS,
    drafter_provider,
    drafter_request_settings,
)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _env():
    env = {name: f"key-{role}-0123456789" for role, name in KEY_ENV_BY_ROLE.items()}
    env.update({name: f"model-{role}" for role, name in MODEL_ENV_BY_ROLE.items()})
    env[DRAFTER_KEY_ENV] = "key-drafter-0123456789"
    env[DRAFTER_MODEL_ENV] = "model-drafter"
    return env


def _ok(content='{"kind":"plan","stop":true}'):
    return json.dumps({
        "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
    }).encode()


class LatencyTransport:
    """Fake transport: records the handed timeout and simulates a latency.

    ``urllib`` raises ``TimeoutError`` when the read does not finish inside the
    timeout.  Modelling it as a comparison against the recorded float is exactly
    the property under test and keeps the suite instant.
    """

    def __init__(self, latency_seconds: float, payload=None):
        self.latency_seconds = float(latency_seconds)
        self.payload = payload
        self.calls = []

    def __call__(self, url, headers, body, timeout):
        timeout = float(timeout)
        self.calls.append(timeout)
        if self.latency_seconds > timeout:
            raise TimeoutError(
                f"The read operation timed out (simulated latency {self.latency_seconds:g}s "
                f"> budget {timeout:g}s)"
            )
        return 200, (self.payload or _ok())


def _complete(provider):
    return provider.complete([{"role": "user", "content": "{}"}], json_mode=True)


def _drafter_provider(transport, request_settings=None):
    """A DeepSeek client for the non-standard ``drafter`` role (offline)."""
    return DeepseekProvider(
        "drafter",
        environ=_env(),
        key_env=DRAFTER_KEY_ENV,
        model_env=DRAFTER_MODEL_ENV,
        request_settings=request_settings if request_settings is not None
        else {"timeout_seconds": 120},
        transport=transport,
    )


# --------------------------------------------------------------------------- #
# 1. the pinned setting itself
# --------------------------------------------------------------------------- #
def test_drafter_request_settings_pin_the_drafter_budget():
    assert DRAFTER_REQUEST_SETTINGS == {"timeout_seconds": 120, "max_tokens": 32768}

    base = {"temperature": 0, "max_tokens": 8192, "timeout_seconds": 30}
    merged = drafter_request_settings(base)

    assert merged == {"temperature": 0, "max_tokens": 32768, "timeout_seconds": 120}
    # the base mapping is not mutated
    assert base == {"temperature": 0, "max_tokens": 8192, "timeout_seconds": 30}
    # no base -> the pinned values alone are returned
    assert drafter_request_settings() == {"timeout_seconds": 120, "max_tokens": 32768}


def test_provider_reads_the_120_second_budget():
    provider = _drafter_provider(LatencyTransport(0))
    assert provider.timeout == 120.0
    # without the setting the documented default still applies (other roles)
    assert DEFAULT_TIMEOUT == 30.0
    assert DeepseekProvider("verifier", environ=_env(), transport=LatencyTransport(0)).timeout == 30.0


# --------------------------------------------------------------------------- #
# 2. end-to-end: role config -> drafter provider -> transport argument
# --------------------------------------------------------------------------- #
def test_cli_config_chain_yields_a_120_second_drafter():
    """The exact cli._assess_providers chain, with the real example config."""
    from cli import load_agent_config

    config = load_agent_config()
    verifier_settings = config["role_request_settings"]["verifier"]

    # D-100: the verifier now shares the drafter's 120 s wall-clock budget.
    assert verifier_settings["timeout_seconds"] == 120

    transport = LatencyTransport(0)
    provider, reason = drafter_provider(
        environ=_env(),
        base_url=config["base_url"],
        request_settings=drafter_request_settings(verifier_settings),
        transport=transport,
    )
    assert reason is None and provider is not None
    assert provider.timeout == 120.0
    assert provider.request_settings["max_tokens"] == 32768

    _complete(provider)
    assert transport.calls == [120.0]


# --------------------------------------------------------------------------- #
# 3. latency 45 s: succeeds only because the budget is 120 s
# --------------------------------------------------------------------------- #
def test_latency_between_30_and_120_seconds_succeeds():
    transport = LatencyTransport(latency_seconds=45)
    provider = _drafter_provider(transport)

    # A 30 s budget would have raised for this latency; the pinned 120 s does not.
    assert transport.latency_seconds > DEFAULT_TIMEOUT
    assert transport.latency_seconds < 120

    out = _complete(provider)

    assert json.loads(out) == {"kind": "plan", "stop": True}
    assert transport.calls == [120.0]
    assert all(attempt.get("error_kind") is None for attempt in provider.attempts)


# --------------------------------------------------------------------------- #
# 4. latency 130 s: the timeout is enforced
# --------------------------------------------------------------------------- #
def test_latency_above_120_seconds_raises_after_one_retry():
    transport = LatencyTransport(latency_seconds=130)
    provider = _drafter_provider(transport)

    with pytest.raises(DeepseekTransportError) as excinfo:
        _complete(provider)

    message = str(excinfo.value)
    assert "timed out" in message or "TimeoutError" in message
    # one bounded transport retry, both attempts handed the pinned budget
    assert transport.calls == [120.0, 120.0]
    kinds = [attempt.get("error_kind") for attempt in provider.attempts]
    assert kinds == ["transport_error", "transport_error"]
    assert provider.attempts[0]["retried"] is True
    assert provider.attempts[1]["retried"] is False
    # every attempt records the same effective budget
    assert [a["request_settings"]["timeout_seconds"] for a in provider.attempts] == [120, 120]


# --------------------------------------------------------------------------- #
# 5. contrast: the method-role providers stay on their own settings
# --------------------------------------------------------------------------- #
def test_other_roles_do_not_inherit_the_drafter_budget():
    """Real config: only the verifier moves to 120 s; the other roles stay at 30 s."""
    from cli import load_agent_config

    config = load_agent_config()
    providers = resolve_role_providers(
        environ=_env(),
        base_url=config["base_url"],
        models=config["models"],
        model_envs=config["model_envs"] or None,
        request_settings=config["request_settings"],
        role_request_settings=config["role_request_settings"],
        transport=LatencyTransport(0),
    )
    assert providers["verifier"].timeout == 120.0
    for role in ("coordinator", "recon", "nuclei", "specialist"):
        assert providers[role].timeout == 30.0, role
    # the drafter's 32768 output budget is not inherited either
    assert providers["verifier"].request_settings["max_tokens"] == 8192
    # D-101 §2: the nuclei role has its own 32768 (not the drafter's, not the global 2048)
    assert providers["nuclei"].request_settings["max_tokens"] == 32768
