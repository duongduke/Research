"""Phase 3: real DeepSeek provider (injected transport, no real network)."""

from __future__ import annotations

import json

import pytest

from provider.deepseek import (
    DeepseekHTTPError,
    DeepseekProvider,
    DeepseekResponseError,
    DeepseekTransportError,
    KEY_ENV_BY_ROLE,
    MODEL_ENV_BY_ROLE,
    ProviderConfigError,
    ProviderNotConfigured,
    resolve_model,
    resolve_role_providers,
    validate_deepseek_endpoint,
)


def _env(models=True):
    env = {name: f"key-{role}-0123456789" for role, name in KEY_ENV_BY_ROLE.items()}
    if models:
        env.update({name: f"model-{role}" for role, name in MODEL_ENV_BY_ROLE.items()})
    return env


def test_endpoint_allows_only_deepseek_https():
    assert validate_deepseek_endpoint("https://api.deepseek.com")["endpoint"] == \
        "https://api.deepseek.com/chat/completions"
    assert validate_deepseek_endpoint("https://api.deepseek.com/v1")["endpoint"] == \
        "https://api.deepseek.com/v1/chat/completions"
    for bad in (
        "https://api.openai.com",
        "https://api.openai.com/v1",
        "http://api.deepseek.com",
        "https://api.deepseek.com.evil.test",
        "https://api.deepseek.com@evil.test",
        "https://api.deepseek.com:8443",
        "https://api.deepseek.com/v2",
    ):
        with pytest.raises(ProviderConfigError):
            validate_deepseek_endpoint(bad)


def test_model_priority_env_then_explicit_then_error():
    env = _env()
    assert resolve_model("recon", "explicit-model", env) == "model-recon"
    env.pop(MODEL_ENV_BY_ROLE["recon"])
    assert resolve_model("recon", "explicit-model", env) == "explicit-model"
    with pytest.raises(ProviderConfigError):
        resolve_model("recon", None, env)
    # missing model for one role does not borrow another role's value
    with pytest.raises(ProviderConfigError):
        resolve_role_providers(environ=env)


def test_same_model_allowed_across_roles_but_keys_must_be_distinct():
    env = _env()
    for name in MODEL_ENV_BY_ROLE.values():
        env[name] = "shared-model"
    providers = resolve_role_providers(environ=env, transport=lambda *a: (200, b"{}"))
    assert {p.model for p in providers.values()} == {"shared-model"}
    env[KEY_ENV_BY_ROLE["nuclei"]] = env[KEY_ENV_BY_ROLE["recon"]]
    with pytest.raises(ProviderConfigError):
        resolve_role_providers(environ=env)


def test_complete_posts_chat_completions_with_header_only_key():
    calls = []

    def transport(url, headers, body, timeout):
        calls.append({"url": url, "headers": dict(headers), "body": json.loads(body), "timeout": timeout})
        return 200, json.dumps({"choices": [{"message": {"content": '{"kind":"plan","stop":true}'}}]}).encode()

    env = _env()
    provider = DeepseekProvider(
        "coordinator", environ=env, transport=transport,
        request_settings={"temperature": 0, "max_tokens": 111, "timeout_seconds": 5},
    )
    messages = [{"role": "system", "content": "s"}, {"role": "user", "content": "{}"}]
    tools = [{"type": "function", "function": {"name": "x"}}]
    result = provider.complete(messages, tools=tools, json_mode=True)
    assert result == '{"kind":"plan","stop":true}'
    call = calls[0]
    assert call["url"] == "https://api.deepseek.com/chat/completions"
    assert call["headers"]["Authorization"] == f"Bearer {env[KEY_ENV_BY_ROLE['coordinator']]}"
    assert call["body"]["model"] == "model-coordinator"
    assert call["body"]["response_format"] == {"type": "json_object"}
    assert call["body"]["tools"] == tools
    assert call["body"]["temperature"] == 0 and call["body"]["max_tokens"] == 111
    assert env[KEY_ENV_BY_ROLE["coordinator"]] not in json.dumps(call["body"])


def test_http_error_is_redacted_and_no_fallback():
    env = _env()
    secret = env[KEY_ENV_BY_ROLE["recon"]]
    provider = DeepseekProvider(
        "recon", environ=env,
        transport=lambda *a: (500, f"upstream failure key={secret} RQ-C1-CANARY-X".encode()),
    )
    with pytest.raises(DeepseekHTTPError) as raised:
        provider.complete([{"role": "user", "content": "{}"}])
    assert raised.value.status == 500
    assert secret not in str(raised.value)
    assert "RQ-C1-CANARY" not in str(raised.value)


def test_transport_error_is_redacted():
    secret = _env()[KEY_ENV_BY_ROLE["recon"]]

    def transport(*args):
        raise TimeoutError(f"timeout while sending {secret}")

    provider = DeepseekProvider("recon", environ=_env(), transport=transport)
    with pytest.raises(DeepseekTransportError) as raised:
        provider.complete([{"role": "user", "content": "{}"}])
    assert secret not in str(raised.value)


def test_missing_key_or_model_is_an_error_not_mock():
    env = _env()
    env.pop(KEY_ENV_BY_ROLE["nuclei"])
    with pytest.raises(ProviderNotConfigured):
        resolve_role_providers(environ=env)
    env = _env()
    env.pop(MODEL_ENV_BY_ROLE["nuclei"])
    with pytest.raises(ProviderConfigError):
        resolve_role_providers(environ=env)


def test_non_deepseek_endpoint_is_rejected_before_transport():
    called = []

    def transport(*args):
        called.append(True)
        return 200, b"{}"

    with pytest.raises(ProviderConfigError):
        DeepseekProvider("recon", base_url="https://api.openai.com", environ=_env(),
                         transport=transport)
    assert called == []


def test_config_explicit_model_is_used_when_env_missing(tmp_path):
    import cli

    config = tmp_path / "agents.yaml"
    config.write_text("provider: deepseek\nagents:\n  coordinator:\n    model: cfg-model\n")
    explicit = cli.load_agent_config(config)["models"]
    assert explicit == {"coordinator": "cfg-model"}
    env = _env()
    env.pop(MODEL_ENV_BY_ROLE["coordinator"])
    providers = resolve_role_providers(
        environ=env, models=explicit, transport=lambda *a: (200, b"{}")
    )
    assert providers["coordinator"].model == "cfg-model"


def test_redact_obj_drops_secret_fields_for_model_payload():
    from runtime.policy import redact_obj

    cleaned = redact_obj(
        {"api_key": "secret", "nested": {"Authorization": "Bearer abc", "safe": "ok"},
         "excerpt": "password=RQ-C1-CANARY-X"},
        drop_secret_fields=True,
    )
    assert "api_key" not in cleaned
    assert "Authorization" not in cleaned["nested"]
    assert cleaned["nested"]["safe"] == "ok"
    assert "RQ-C1" not in cleaned["excerpt"]


class _SequenceTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = 0

    def __call__(self, url, headers, body, timeout):
        self.calls += 1
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _empty_response(finish_reason="stop"):
    return 200, json.dumps({
        "choices": [{"message": {"content": ""}, "finish_reason": finish_reason}]
    }).encode()


def _content_response(content="{}"):
    return 200, json.dumps({
        "choices": [{"message": {"content": content}, "finish_reason": "stop"}]
    }).encode()


def test_empty_content_retries_once_and_records_attempts():
    transport = _SequenceTransport([_empty_response(), _content_response('{"ok":true}')])
    provider = DeepseekProvider("verifier", environ=_env(), transport=transport)
    assert provider.complete([{"role": "user", "content": "{}"}], json_mode=True) == '{"ok":true}'
    assert transport.calls == 2
    assert len(provider.attempts) == 2
    first, second = provider.attempts
    assert first["http_status"] == 200
    assert first["finish_reason"] == "stop"
    assert first["content_length"] == 0
    assert first["has_tool_calls"] is False
    assert first["error"] and "empty content" in first["error"]
    assert first["response_snippet"]
    assert first["duration_ms"] >= 0
    assert second["error"] is None
    assert second["content_length"] == len('{"ok":true}')


def test_empty_content_twice_raises_after_bounded_retry_and_no_fallback():
    transport = _SequenceTransport([_empty_response(), _empty_response()])
    provider = DeepseekProvider("verifier", environ=_env(), transport=transport)
    with pytest.raises(DeepseekResponseError) as raised:
        provider.complete([{"role": "user", "content": "{}"}], json_mode=True)
    assert transport.calls == 2
    assert len(provider.attempts) == 2
    assert all(item["error"] for item in provider.attempts)
    assert "after 2 attempt" in str(raised.value)


def test_truncated_non_json_response_is_recorded_and_raises():
    transport = _SequenceTransport([(200, b'{"choices":[{"message":')])
    provider = DeepseekProvider("verifier", environ=_env(), transport=transport)
    with pytest.raises(DeepseekResponseError):
        provider.complete([{"role": "user", "content": "{}"}], json_mode=True)
    assert transport.calls == 1
    assert len(provider.attempts) == 1
    attempt = provider.attempts[0]
    assert attempt["http_status"] == 200
    assert attempt["error"] and "non-JSON" in attempt["error"]
    assert attempt["response_snippet"]
