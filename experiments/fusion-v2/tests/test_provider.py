"""Provider: five role-scoped keys, no fallback, no key leakage, no network."""

from __future__ import annotations

import json
import socket

import pytest

from provider.base import MockProvider
from provider.deepseek import (
    FORBIDDEN_FALLBACK_ENV,
    KEY_ENV_BY_ROLE,
    MODEL_ENV_BY_ROLE,
    DeepseekHTTPError,
    DeepseekProvider,
    ProviderConfigError,
    ProviderNotConfigured,
    resolve_role_providers,
)
from schemas import ROLES


def _env(**values):
    return {name: value for name, value in values.items()}


def _five_distinct():
    env = {name: f"test-key-{role}-0123456789" for role, name in KEY_ENV_BY_ROLE.items()}
    env.update({name: f"test-model-{role}" for role, name in MODEL_ENV_BY_ROLE.items()})
    return env


def test_five_roles_resolve_their_own_distinct_key():
    env = _five_distinct()
    providers = resolve_role_providers(environ=env)
    assert set(providers) == set(ROLES)
    for role, provider in providers.items():
        assert provider.role == role
        assert provider.key_env == KEY_ENV_BY_ROLE[role]
        assert provider.base_url == "https://api.deepseek.com"


def test_missing_role_key_raises_and_does_not_fallback():
    env = _five_distinct()
    env.pop(KEY_ENV_BY_ROLE["nuclei"])
    # every possible fallback source is present and must still not be used
    for name in FORBIDDEN_FALLBACK_ENV:
        env[name] = "fallback-key-should-never-be-used"
    with pytest.raises(ProviderNotConfigured):
        resolve_role_providers(environ=env)
    with pytest.raises(ProviderNotConfigured):
        DeepseekProvider("nuclei", environ=env)


def test_duplicate_key_across_roles_is_a_config_error():
    env = _five_distinct()
    env[KEY_ENV_BY_ROLE["specialist"]] = env[KEY_ENV_BY_ROLE["recon"]]
    with pytest.raises(ProviderConfigError):
        resolve_role_providers(environ=env)


def _fake_transport(status=200, content="{}"):
    def transport(url, headers, body, timeout):
        return status, json.dumps({"choices": [{"message": {"content": content}}]}).encode()

    return transport


def test_complete_uses_injected_transport_and_opens_no_socket(monkeypatch):
    env = _five_distinct()
    provider = DeepseekProvider("coordinator", environ=env, transport=_fake_transport(content="{\"ok\":true}"))

    def no_socket(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", no_socket)
    assert provider.complete([{"role": "user", "content": "{}"}], json_mode=True) == '{"ok":true}'


def test_key_value_is_never_in_repr_or_errors():
    env = _five_distinct()
    secret = env[KEY_ENV_BY_ROLE["recon"]]
    provider = DeepseekProvider(
        "recon", environ=env,
        transport=_fake_transport(status=500, content=f"bad key {secret} RQ-C1-CANARY-X"),
    )
    assert secret not in repr(provider)
    assert secret not in str(provider)
    with pytest.raises(DeepseekHTTPError) as raised:
        provider.complete([{"role": "user", "content": "{}"}])
    assert secret not in str(raised.value)
    assert "RQ-C1-CANARY" not in str(raised.value)
    env.pop(KEY_ENV_BY_ROLE["recon"])
    try:
        DeepseekProvider("recon", environ=env)
    except ProviderNotConfigured as exc:
        assert secret not in str(exc)


def test_mock_provider_is_deterministic_and_role_shaped():
    messages = [{"role": "user", "content": '{"candidate_tasks":[{"task_id":"task-1"}],"assertion_id":"p_x","observation":{"observation_id":"obs-1","execution_status":"ok","result":{"predicate_value":true}}}'}]
    coordinator = MockProvider("coordinator")
    worker = MockProvider("recon")
    verifier = MockProvider("verifier")
    assert coordinator.complete(messages) == coordinator.complete(messages)
    assert '"kind": "plan"' in coordinator.complete(messages) or '"kind":"plan"' in coordinator.complete(messages)
    assert '"kind": "claim"' in worker.complete(messages) or '"kind":"claim"' in worker.complete(messages)
    assert '"kind": "verification"' in verifier.complete(messages) or '"kind":"verification"' in verifier.complete(messages)


def test_mock_provider_unknown_role_shape_is_deterministic():
    provider = MockProvider("specialist")
    messages = [{"role": "user", "content": '{"observation":{"observation_id":"obs-1","execution_status":"tool_error","result":{}}}'}]
    first = provider.complete(messages)
    assert first == provider.complete(messages)
    assert '"Unknown"' in first
