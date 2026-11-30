"""Per-role request settings, finish_reason=length, usage counters."""

from __future__ import annotations

import json

import pytest

import cli
from provider.deepseek import (
    DeepseekProvider,
    DeepseekResponseError,
    KEY_ENV_BY_ROLE,
    MODEL_ENV_BY_ROLE,
)


def _env():
    env = {name: f"key-{role}-0123456789" for role, name in KEY_ENV_BY_ROLE.items()}
    env.update({name: f"model-{role}" for role, name in MODEL_ENV_BY_ROLE.items()})
    return env


def test_global_and_per_role_settings_resolve():
    config = cli.load_agent_config()
    global_settings = config["request_settings"]
    assert global_settings == {"temperature": 0, "max_tokens": 2048, "timeout_seconds": 30}
    # D-100: the verifier raises BOTH max_tokens (length truncation) and
    # timeout_seconds (two 30 s transport timeouts in the d095b amh run).
    assert config["role_request_settings"]["verifier"] == {
        "temperature": 0, "max_tokens": 8192, "timeout_seconds": 120
    }
    assert config["role_request_settings"]["coordinator"]["max_tokens"] == 8192
    # coordinator and verifier share the output budget but NOT the timeout: the
    # 120 s wall-clock budget is verifier-only (D-100).
    assert (config["role_request_settings"]["coordinator"]["max_tokens"]
            == config["role_request_settings"]["verifier"]["max_tokens"] == 8192)
    assert config["role_request_settings"]["coordinator"]["timeout_seconds"] == 30
    assert config["role_request_settings"]["verifier"]["timeout_seconds"] == 120
    # D-070 §2d: recon was bumped to 8192 after finish_reason=length on the
    # large WP excerpts in the D-069 campaign.
    assert config["role_request_settings"]["recon"]["max_tokens"] == 8192
    # D-101 §2: the nuclei role gets its own 32768 (its d095b 24w call hit
    # finish_reason=length at the global 2048) but keeps the global 30 s timeout.
    assert config["role_request_settings"]["nuclei"] == {
        "temperature": 0, "max_tokens": 32768, "timeout_seconds": 30
    }
    assert config["role_request_settings"]["specialist"] == global_settings


def test_provider_uses_effective_per_role_settings():
    config = cli.load_agent_config()
    providers = cli.resolve_role_providers(
        environ=_env(), models=config["models"],
        request_settings=config["request_settings"],
        role_request_settings=config["role_request_settings"],
        transport=lambda *a: (200, b'{"choices":[{"message":{"content":"{}"},"finish_reason":"stop"}]}'),
    )
    assert providers["verifier"].request_settings["max_tokens"] == 8192
    assert providers["coordinator"].request_settings["max_tokens"] == 8192
    assert providers["recon"].request_settings["max_tokens"] == 8192
    assert providers["nuclei"].request_settings["max_tokens"] == 32768  # D-101 §2
    assert providers["verifier"].timeout == 120.0
    assert providers["coordinator"].timeout == 30.0
    providers["verifier"].complete([{"role": "user", "content": "{}"}])
    attempt = providers["verifier"].attempts[0]
    assert attempt["request_settings"]["max_tokens"] == 8192
    assert attempt["request_settings"]["temperature"] == 0
    # D-100: the verifier's effective wall-clock budget is 120 s.
    assert attempt["request_settings"]["timeout_seconds"] == 120


class _Seq:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = 0

    def __call__(self, *args):
        self.calls += 1
        return self.responses.pop(0)


def _response(content, finish_reason="stop", usage=None):
    body = {"choices": [{"message": {"content": content}, "finish_reason": finish_reason}]}
    if usage is not None:
        body["usage"] = usage
    return 200, json.dumps(body).encode()


def test_finish_reason_length_with_nonempty_json_is_retried_incomplete():
    transport = _Seq([
        _response('{"kind":"claim","value":"True"}', finish_reason="length"),
        _response('{"kind":"claim","value":"True"}', finish_reason="stop"),
    ])
    provider = DeepseekProvider("verifier", environ=_env(), transport=transport)
    assert provider.complete([{"role": "user", "content": "{}"}]) == '{"kind":"claim","value":"True"}'
    assert transport.calls == 2
    first, second = provider.attempts
    assert first["finish_reason"] == "length"
    assert first["incomplete"] is True
    assert first["content_length"] > 0
    assert first["error"] and "incomplete" in first["error"]
    assert second["incomplete"] is False
    assert second["error"] is None


def test_finish_reason_length_persisting_raises_after_one_retry():
    transport = _Seq([
        _response('{"kind":"claim","value":"True"}', finish_reason="length"),
        _response('{"kind":"claim","value":"True"}', finish_reason="length"),
    ])
    provider = DeepseekProvider("verifier", environ=_env(), transport=transport)
    with pytest.raises(DeepseekResponseError) as raised:
        provider.complete([{"role": "user", "content": "{}"}])
    assert transport.calls == 2
    assert len(provider.attempts) == 2
    assert all(a["incomplete"] is True for a in provider.attempts)
    assert "incomplete response" in str(raised.value)


def test_usage_counters_recorded_only_when_present():
    usage = {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}
    provider = DeepseekProvider(
        "verifier", environ=_env(),
        transport=_Seq([_response('{}', usage=usage), _response('{}')]),
    )
    provider.complete([{"role": "user", "content": "{}"}])
    assert provider.attempts[0]["usage"] == usage
    provider.complete([{"role": "user", "content": "{}"}])
    assert provider.attempts[1]["usage"] is None


def test_run_token_totals_are_summed_when_available():
    totals = cli._aggregate_token_totals([
        {"usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}},
        {"usage": {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5}},
        {"usage": None},
    ])
    assert totals == {
        "prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20,
        "attempts_with_usage": 2, "attempts_without_usage": 1,
    }
    assert cli._aggregate_token_totals([{"usage": None}]) is None


def test_smoke_report_effective_settings_per_role(tmp_path, capsys):
    out = tmp_path / "smoke"
    rc = cli.main([
        "smoke", "--provider", "mock", "--cases", "CVE-2024-10924__9_1_1_1_2fa_on",
        "--run-id", "settings", "--out", str(out),
    ])
    assert rc == 0
    capsys.readouterr()
    report = json.loads((out / "smoke-report.json").read_text())
    assert report["effective_settings"]["verifier"]["max_tokens"] == 8192
    assert report["effective_settings"]["recon"]["max_tokens"] == 8192
    assert report["effective_settings"]["verifier"]["temperature"] == 0
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["role_request_settings"]["verifier"]["max_tokens"] == 8192
