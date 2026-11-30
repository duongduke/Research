"""Phase 3 smoke over the real DeepSeek provider path, using a fake HTTP transport."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import cli
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter

CONTRACTS = json.loads((cli.HERE / "config" / "evidence-contracts.json").read_text())["checks"]

ROLE_MARKERS = {
    "coordinator": "# Coordinator skill",
    "recon": "# Recon skill",
    "nuclei": "# Nuclei skill",
    "specialist": "# Specialist skill",
    "verifier": "# Verifier skill",
}


def _role(system: str) -> str:
    for role, marker in ROLE_MARKERS.items():
        if marker in system:
            return role
    return "recon"


class FakeDeepSeekTransport:
    """Deterministic Chat Completions transport; no network."""

    def __init__(self, status=200, fail_body=None):
        self.status = status
        self.fail_body = fail_body
        self.calls = []

    def __call__(self, url, headers, body, timeout):
        payload = json.loads(body)
        self.calls.append({"url": url, "headers": dict(headers), "payload": payload})
        if self.status != 200:
            return self.status, (self.fail_body or "error").encode()
        messages = payload["messages"]
        system = messages[0].get("content") if messages else ""
        role = _role(system)
        if role == "coordinator":
            content = MockProvider("coordinator").complete(messages)
        elif role == "verifier":
            content = MockProvider("verifier").complete(messages)
        else:
            content = MockContractInterpreter(role, CONTRACTS).complete(messages)
        return 200, json.dumps({
            "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        }).encode()


def _set_env(monkeypatch):
    for role, env in cli.KEY_ENV_BY_ROLE.items():
        monkeypatch.setenv(env, f"test-key-{role}-0123456789")
    for role, env in cli.MODEL_ENV_BY_ROLE.items():
        monkeypatch.setenv(env, "shared-deepseek-model")


def _read_smoke(out_dir):
    return json.loads((out_dir / "smoke-report.json").read_text())


def test_smoke_deepseek_one_case_trace_is_four_steps(tmp_path, monkeypatch, capsys):
    _set_env(monkeypatch)
    transport = FakeDeepSeekTransport()
    monkeypatch.setattr(cli, "_DEEPSEEK_TRANSPORT", transport)
    out = tmp_path / "smoke-one"
    rc = cli.main([
        "smoke", "--provider", "deepseek",
        "--cases", "CVE-2024-10924__9_1_1_1_2fa_on",
        "--run-id", "deepseek-one", "--out", str(out),
    ])
    captured = capsys.readouterr()
    assert rc == 0, captured.err + captured.out
    report = _read_smoke(out)
    assert report["ok"] is True
    assert report["not_a_benchmark"] is True
    assert report["provider"] == "deepseek"
    assert report["deepseek_calls"] is True
    case = report["cases"][0]
    assert case["prediction"] == "Applicable"
    for step in ("plan", "worker", "verifier", "conclusion"):
        assert case["trace"][step]["ok"] is True, step
    assert report["models"] == {role: "shared-deepseek-model" for role in cli.ROLES}
    assert all(
        block["endpoint"] == "https://api.deepseek.com/chat/completions"
        for block in json.loads((out / "manifest.json").read_text())["providers"].values()
    )
    # the key is in the header only, never in the body or a file
    assert transport.calls
    for call in transport.calls:
        assert call["headers"]["Authorization"].startswith("Bearer test-key-")
        assert "test-key-" not in json.dumps(call["payload"])
    texts = "\n".join(p.read_text(errors="ignore") for p in out.glob("*.json"))
    assert "test-key-" not in texts


def test_smoke_deepseek_ten_cases(tmp_path, monkeypatch, capsys):
    _set_env(monkeypatch)
    transport = FakeDeepSeekTransport()
    monkeypatch.setattr(cli, "_DEEPSEEK_TRANSPORT", transport)
    out = tmp_path / "smoke-ten"
    rc = cli.main([
        "smoke", "--provider", "deepseek", "--run-id", "deepseek-ten", "--out", str(out),
    ])
    assert rc == 0
    capsys.readouterr()
    report = _read_smoke(out)
    assert report["ok"] is True
    assert report["n_cases"] == 10
    assert len(report["cases"]) == 10
    assert all(case["trace"]["conclusion"]["ok"] for case in report["cases"])


def test_smoke_deepseek_missing_key_is_error_no_mock(tmp_path, monkeypatch, capsys):
    _set_env(monkeypatch)
    monkeypatch.delenv(cli.KEY_ENV_BY_ROLE["recon"])
    out = tmp_path / "missing-key"
    rc = cli.main([
        "smoke", "--provider", "deepseek", "--cases", "CVE-2024-10924__9_1_1_1_2fa_on",
        "--run-id", "missing-key", "--out", str(out),
    ])
    captured = capsys.readouterr()
    assert rc != 0
    assert "FUSION_V2_DEEPSEEK_RECON_API_KEY" in captured.err
    assert not out.exists() or not (out / "smoke-report.json").exists()


def test_smoke_deepseek_missing_model_is_error_no_mock(tmp_path, monkeypatch, capsys):
    _set_env(monkeypatch)
    monkeypatch.delenv(cli.MODEL_ENV_BY_ROLE["nuclei"])
    out = tmp_path / "missing-model"
    rc = cli.main([
        "smoke", "--provider", "deepseek", "--cases", "CVE-2024-10924__9_1_1_1_2fa_on",
        "--run-id", "missing-model", "--out", str(out),
    ])
    captured = capsys.readouterr()
    assert rc != 0
    assert "FUSION_V2_NUCLEI_MODEL" in captured.err


def test_smoke_deepseek_http_500_is_error_and_redacted(tmp_path, monkeypatch, capsys):
    _set_env(monkeypatch)
    secret = "test-key-recon-0123456789"
    transport = FakeDeepSeekTransport(status=500, fail_body=f"boom key={secret} RQ-C1-CANARY-Y")
    monkeypatch.setattr(cli, "_DEEPSEEK_TRANSPORT", transport)
    out = tmp_path / "http-500"
    rc = cli.main([
        "smoke", "--provider", "deepseek", "--cases", "CVE-2024-10924__9_1_1_1_2fa_on",
        "--run-id", "http-500", "--out", str(out),
    ])
    captured = capsys.readouterr()
    assert rc != 0
    assert "DeepSeek HTTP 500" in captured.out + captured.err
    assert secret not in captured.out + captured.err
    assert "RQ-C1-CANARY" not in captured.out + captured.err
    report = _read_smoke(out)
    assert report["ok"] is False
    assert report["provider"] == "deepseek"
    assert report["errors"]


def test_smoke_requires_explicit_provider(tmp_path, capsys):
    rc = cli.main(["smoke", "--cases", "CVE-2024-10924__9_1_1_1_2fa_on",
                   "--run-id", "no-provider", "--out", str(tmp_path / "no-provider")])
    captured = capsys.readouterr()
    assert rc != 0
    assert "--provider" in captured.err


class EmptyVerifierTransport(FakeDeepSeekTransport):
    def __call__(self, url, headers, body, timeout):
        payload = json.loads(body)
        messages = payload["messages"]
        system = messages[0].get("content") if messages else ""
        if _role(system) == "verifier":
            self.calls.append({"url": url, "headers": dict(headers), "payload": payload})
            return 200, json.dumps({
                "choices": [{"message": {"content": ""}, "finish_reason": "stop"}]
            }).encode()
        return super().__call__(url, headers, body, timeout)


def test_determined_verdict_does_not_mask_verifier_provider_error(tmp_path, monkeypatch, capsys):
    _set_env(monkeypatch)
    transport = EmptyVerifierTransport()
    monkeypatch.setattr(cli, "_DEEPSEEK_TRANSPORT", transport)
    out = tmp_path / "verifier-error"
    rc = cli.main([
        "smoke", "--provider", "deepseek",
        "--cases", "CVE-2024-10924__9_1_1_1_2fa_on",
        "--run-id", "verifier-error", "--out", str(out),
    ])
    # D-101 §1: a decisive verdict is `completed` even though the verifier role
    # errored — "conclude on sufficient evidence".  The failure is NOT masked:
    # it stays in provider_errors and in the run diagnostics below.
    assert rc == 0
    capsys.readouterr()
    report = _read_smoke(out)
    case = report["cases"][0]
    assert case["prediction"] == "Applicable"  # verdict determined
    assert case["run_status"] == "completed"   # ... and kept (was 'error' before D-101)
    assert any(event["event"] == "verifier_provider_error"
               for event in report["provider_errors"])
    assert any(event.get("event") == "infra_error_after_decisive_verdict"
               for event in case.get("diagnostics") or [])
    attempts = [json.loads(line) for line in (out / "api-attempts.jsonl").read_text().splitlines()]
    verifier_attempts = [a for a in attempts if a["role"] == "verifier"]
    assert len(verifier_attempts) == 6  # 3 claims x bounded retry (2 attempts each)
    assert all("empty content" in (a["error"] or "") for a in verifier_attempts)
    assert all(a["http_status"] == 200 for a in verifier_attempts)
    assert report["n_api_attempts"] == len(attempts)


def test_smoke_success_writes_api_attempts(tmp_path, monkeypatch, capsys):
    _set_env(monkeypatch)
    transport = FakeDeepSeekTransport()
    monkeypatch.setattr(cli, "_DEEPSEEK_TRANSPORT", transport)
    out = tmp_path / "attempts"
    rc = cli.main([
        "smoke", "--provider", "deepseek", "--cases", "CVE-2024-10924__9_1_1_1_2fa_on",
        "--run-id", "attempts", "--out", str(out),
    ])
    assert rc == 0
    capsys.readouterr()
    attempts = [json.loads(line) for line in (out / "api-attempts.jsonl").read_text().splitlines()]
    assert attempts
    for attempt in attempts:
        assert set(attempt) >= {
            "role", "model", "endpoint", "attempt", "duration_ms", "http_status",
            "finish_reason", "content_length", "has_tool_calls", "response_snippet", "error",
        }
        assert attempt["endpoint"] == "https://api.deepseek.com/chat/completions"
        assert attempt["usage"] == {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    report = _read_smoke(out)
    assert report["token_totals"]["prompt_tokens"] == 10 * len(attempts)
    assert report["token_totals"]["completion_tokens"] == 5 * len(attempts)
    assert report["token_totals"]["total_tokens"] == 15 * len(attempts)
