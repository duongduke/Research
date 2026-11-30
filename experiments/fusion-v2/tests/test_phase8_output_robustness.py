"""Phase 8 (đợt 3) — robustness of the LLM output path (live spec §11 R1–R6).

Every test is offline: the DeepSeek HTTP transport is injected, and the live CLI
uses ``FakeTransport``.  No network, no SSH, no target request is made here.
"""

from __future__ import annotations

import hashlib
import json

import pytest

import cli
from provider.base import MockProvider
from provider.deepseek import (
    DeepseekHTTPError,
    DeepseekOutputError,
    DeepseekProvider,
    DeepseekTransportError,
    KEY_ENV_BY_ROLE,
    MODEL_ENV_BY_ROLE,
    strip_one_outer_fence,
)

BASE = "http://127.0.0.1:8080"
TWO_FA_URL = "/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding"


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _env():
    env = {name: f"key-{role}-0123456789" for role, name in KEY_ENV_BY_ROLE.items()}
    env.update({name: f"model-{role}" for role, name in MODEL_ENV_BY_ROLE.items()})
    return env


class _Seq:
    """Sequence transport: one canned ``content`` per call (no network)."""

    def __init__(self, contents, status=200, finish_reason="stop"):
        self.contents = list(contents)
        self.status = status
        self.finish_reason = finish_reason
        self.calls = 0

    def __call__(self, url, headers, body, timeout):
        self.calls += 1
        content = self.contents.pop(0)
        if isinstance(content, Exception):
            raise content
        return self.status, json.dumps({
            "choices": [{"message": {"content": content},
                         "finish_reason": self.finish_reason}],
        }).encode()


def _provider(transport, role="recon"):
    return DeepseekProvider(role, environ=_env(), transport=transport)


def _call(provider):
    return provider.complete([{"role": "user", "content": "{}"}], json_mode=True)


# --------------------------------------------------------------------------- #
# R6: valid JSON (brackets / quotes / nesting) and one-layer fences
# --------------------------------------------------------------------------- #
def test_valid_json_with_brackets_quotes_and_nesting_parses():
    content = (
        '{"kind":"claim","value":"True","evidence_refs":["obs-1"],'
        '"details":{"nested":[{"a":1},{"b":[2,3]}],"quote":"she said \\"hi\\""},'
        '"reason":"braces {} and [] inside a string are fine"}'
    )
    provider = _provider(_Seq([content]))
    returned = _call(provider)
    parsed = json.loads(returned)
    assert parsed["details"]["nested"] == [{"a": 1}, {"b": [2, 3]}]
    assert parsed["details"]["quote"] == 'she said "hi"'
    attempt = provider.attempts[-1]
    assert attempt["parse_before"] == {"status": "ok"}
    assert attempt["parse_after"] == {"status": "ok"}
    assert attempt["content_length"] == len(content)
    assert attempt["content_sha256"] == hashlib.sha256(content.encode("utf-8")).hexdigest()


def test_one_outer_fence_is_stripped():
    payload = '{"kind":"claim","value":"True"}'
    for fenced in (f"```json\n{payload}\n```", f"```\n{payload}\n```",
                   f"```JSON\n{payload}\n```"):
        assert strip_one_outer_fence(fenced) == payload
        provider = _provider(_Seq([fenced]))
        assert json.loads(_call(provider)) == json.loads(payload)
        assert provider.attempts[-1]["parse_before"] == {"status": "ok"}


def test_nested_fence_strips_exactly_one_layer_and_fails():
    nested = '```json\n```json\n{"kind":"claim"}\n```\n```'
    # only the outer fence is removed; the inner one is left for json.loads
    assert strip_one_outer_fence(nested) == '```json\n{"kind":"claim"}\n```'
    transport = _Seq([nested, nested])
    provider = _provider(transport)
    with pytest.raises(DeepseekOutputError) as raised:
        _call(provider)
    assert transport.calls == 2
    assert "invalid JSON content" in str(raised.value)
    assert all(a["parse_before"]["status"] == "error" for a in provider.attempts)


# --------------------------------------------------------------------------- #
# R6: invalid JSON -> parse_before + retry -> still invalid -> raise + content
# --------------------------------------------------------------------------- #
def test_invalid_json_retries_once_then_succeeds():
    transport = _Seq(['{"kind":"claim", "value": True, bad', '{"kind":"claim","value":"True"}'])
    provider = _provider(transport)
    assert json.loads(_call(provider)) == {"kind": "claim", "value": "True"}
    assert transport.calls == 2
    first, second = provider.attempts
    assert first["parse_before"]["status"] == "error"
    assert "pos" in first["parse_before"]
    assert first["parse_before"]["lineno"] >= 1
    assert first["parse_before"]["colno"] >= 1
    assert first["error_kind"] == "invalid_model_json"
    assert first["content_redacted"]  # the full content is kept (redacted)
    assert second["parse_before"] == {"status": "ok"}
    assert second["parse_after"] == {"status": "ok"}
    assert second["error"] is None


def test_invalid_json_twice_raises_and_keeps_full_redacted_content():
    secret = "sk-live-abcdefghijklmnop123456"
    long_reason = "prose " * 100  # > 200 chars
    broken = (
        '{"kind":"claim","reason":"' + long_reason + '",'
        '"note":"Authorization: ' + secret + '", "oops": }'
    )
    transport = _Seq([broken, broken])
    provider = _provider(transport)
    with pytest.raises(DeepseekOutputError) as raised:
        _call(provider)

    assert transport.calls == 2  # bounded retry, no third call
    assert "invalid JSON content" in str(raised.value)
    assert all(a["parse_before"]["status"] == "error" for a in provider.attempts)
    for attempt in provider.attempts:
        kept = attempt["content_redacted"]
        assert secret not in kept
        assert "<redacted>" in kept
        # long prose fields are bounded in the diagnostic copy only
        assert long_reason.strip() not in kept
        assert "prose " * 201 not in kept
        assert "…[truncated]" in kept
    # nothing fell back to a mock / fabricated claim
    assert all(a["content_length"] == len(broken) for a in provider.attempts)


def test_multiple_objects_and_trailing_content_are_rejected():
    for broken in ('{"a":1}{"b":2}', '{"a":1}\n trailing prose', '{"a":1} {"b":2}'):
        transport = _Seq([broken, broken])
        provider = _provider(transport)
        with pytest.raises(DeepseekOutputError):
            _call(provider)
        assert transport.calls == 2
        first = provider.attempts[0]
        assert first["parse_before"]["status"] == "error"
        assert "Extra data" in first["parse_before"]["error"]


def test_non_object_json_is_a_schema_error_and_retried():
    transport = _Seq(["[1,2,3]", '{"ok":true}'])
    provider = _provider(transport)
    assert json.loads(_call(provider)) == {"ok": True}
    assert transport.calls == 2
    first, second = provider.attempts
    assert first["parse_before"] == {"status": "ok"}
    assert first["error_kind"] == "model_output_not_object"
    assert "not an object" in first["error"]
    assert second["parse_after"] == {"status": "ok"}


# --------------------------------------------------------------------------- #
# R6: redaction in the diagnostic copy and in the returned serialised object
# --------------------------------------------------------------------------- #
def test_redaction_hides_sk_and_authorization_and_drops_secret_fields():
    secret = "sk-live-abcdefghijklmnop123456"
    content = json.dumps({
        "kind": "claim",
        "value": "True",
        "reason": f"Authorization: Bearer {secret}",
        "api_key": "sk-drop-me-1234567890",
    })
    provider = _provider(_Seq([content]))
    serialized = _call(provider)
    assert secret not in serialized
    assert "sk-drop-me" not in serialized
    assert "api_key" not in serialized
    attempt = provider.attempts[-1]
    assert secret not in attempt["content_redacted"]
    assert "<redacted>" in attempt["content_redacted"]
    # the API key of the run itself never appears either
    assert _env()[KEY_ENV_BY_ROLE["recon"]] not in json.dumps(attempt)


def test_reason_note_cross_check_are_bounded_to_200_chars_in_diagnostics():
    for field in ("reason", "note", "cross_check"):
        content = json.dumps({"kind": "claim", field: "z" * 500})
        provider = _provider(_Seq([content]))
        serialized = _call(provider)
        kept = provider.attempts[-1]["content_redacted"]
        parsed = json.loads(kept)
        assert len(parsed[field]) <= 200 + len("…[truncated]")
        assert parsed[field].endswith("…[truncated]")
        # only the diagnostic copy is bounded; the returned object keeps the claim text
        assert len(json.loads(serialized)[field]) == 500


# --------------------------------------------------------------------------- #
# R4: bounded retry, clear error, HTTP vs output vs transport are distinct
# --------------------------------------------------------------------------- #
def test_retry_exhausted_raises_without_mock_fallback():
    transport = _Seq(["nope", "still nope"])
    provider = _provider(transport)
    with pytest.raises(DeepseekOutputError) as raised:
        _call(provider)
    assert transport.calls == 2
    assert len(provider.attempts) == 2
    assert "after 2 attempt(s) (HTTP 200)" in str(raised.value)
    assert raised.value.error_kind == "invalid_model_output"
    assert raised.value.http_status == 200
    assert all(a["http_status"] == 200 for a in provider.attempts)


def test_http_and_transport_errors_are_not_model_output_errors():
    provider = _provider(_Seq(["irrelevant"], status=500))
    with pytest.raises(DeepseekHTTPError) as raised:
        _call(provider)
    assert raised.value.status == 500
    assert provider.attempts[-1]["error_kind"] == "http_error"
    assert not isinstance(raised.value, DeepseekOutputError)

    calls = []

    def failing_transport(*args):
        calls.append(True)
        raise TimeoutError("socket timed out")

    provider = _provider(failing_transport)
    with pytest.raises(DeepseekTransportError) as transport_raised:
        _call(provider)
    # A transient timeout gets exactly one bounded retry (max_attempts=2).
    assert len(calls) == 2
    assert len(provider.attempts) == 2
    assert provider.attempts[0]["retried"] is True
    assert provider.attempts[-1]["retried"] is False
    assert provider.attempts[-1]["error_kind"] == "transport_error"
    assert all(a["http_status"] is None for a in provider.attempts)
    assert not isinstance(transport_raised.value, DeepseekOutputError)


# --------------------------------------------------------------------------- #
# R5: live-report.json (success and provider-output failure)
# --------------------------------------------------------------------------- #
def _target_config(tmp_path):
    path = tmp_path / "live-targets.json"
    path.write_text(json.dumps({
        "CVE-2024-10924__9_1_1_1_2fa_on": {
            "base_url": BASE, "transport_location": "offline-fake",
        },
    }), encoding="utf-8")
    return path


def _fake_responses(tmp_path):
    path = tmp_path / "fake-responses.json"
    path.write_text(json.dumps({
        f"GET {BASE}/wp-login.php": {
            "status": 200, "headers": {"Content-Type": "text/html"},
            "body": ("<link rel='stylesheet' href='/wp-content/plugins/"
                     "really-simple-ssl/a.css?ver=9.1.1.1' />"),
        },
        f"POST {BASE}{TWO_FA_URL}": {
            "status": 400, "headers": {"Content-Type": "application/json"},
            "body": '{"code":"rest_missing_callback_param"}',
        },
    }), encoding="utf-8")
    return path


def _live_argv(tmp_path, provider="mock"):
    return [
        "live", "--transport", "fake", "--provider", provider,
        "--target-config", str(_target_config(tmp_path)),
        "--fake-responses", str(_fake_responses(tmp_path)),
        "--cases", "CVE-2024-10924__9_1_1_1_2fa_on",
        "--run-id", "live-report-test", "--out", str(tmp_path / "run"),
    ]


def test_live_report_is_written_for_a_successful_mock_run(tmp_path, capsys):
    rc = cli.main(_live_argv(tmp_path))
    assert rc == 0
    capsys.readouterr()
    report = json.loads((tmp_path / "run" / "live-report.json").read_text(encoding="utf-8"))
    assert report["mode"] == "live"
    assert report["provider"] == "mock"
    assert report["summary"]["n_cases"] == 1
    assert report["summary"]["n_error_cases"] == 0
    case = report["cases"][0]
    for key in ("assessment_id", "prediction", "B", "P_i", "run_status", "stop_reason",
                "rounds", "n_tasks", "n_claims", "n_verifications", "conflicts",
                "provider_errors", "api"):
        assert key in case, key
    assert case["run_status"] != "error"
    assert case["provider_errors"] == []
    assert case["api"]["http_status"] == {}  # mock provider makes no HTTP attempt
    manifest = json.loads((tmp_path / "run" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["outputs"]["live_report"] == "live-report.json"


class _InvalidReconTransport:
    """HTTP 200 with an invalid-JSON content for the recon role."""

    CONTRACTS = json.loads(
        (cli.HERE / "config" / "evidence-contracts-live.json").read_text()
    )["checks"]

    def __init__(self, broken='{"kind":"claim", "value": True, bad'):
        self.broken = broken
        self.calls = 0

    @staticmethod
    def _role(system: str) -> str:
        markers = {
            "coordinator": "# Coordinator skill",
            "recon": "# Recon skill",
            "nuclei": "# Nuclei skill",
            "specialist": "# Specialist skill",
            "verifier": "# Verifier skill",
        }
        for role, marker in markers.items():
            if marker in system:
                return role
        return "recon"

    def __call__(self, url, headers, body, timeout):
        self.calls += 1
        payload = json.loads(body)
        messages = payload["messages"]
        system = messages[0].get("content") if messages else ""
        role = self._role(system)
        if role == "recon":
            content = self.broken
        elif role == "coordinator":
            content = MockProvider("coordinator").complete(messages)
        elif role == "verifier":
            content = MockProvider("verifier").complete(messages)
        else:
            content = MockProvider(role).complete(messages)
        return 200, json.dumps({
            "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        }).encode()


def test_live_report_records_invalid_model_output_even_when_the_run_errors(
        tmp_path, monkeypatch, capsys):
    for role, env in KEY_ENV_BY_ROLE.items():
        monkeypatch.setenv(env, f"test-key-{role}-0123456789")
    for role, env in MODEL_ENV_BY_ROLE.items():
        monkeypatch.setenv(env, "shared-deepseek-model")
    transport = _InvalidReconTransport()
    monkeypatch.setattr(cli, "_DEEPSEEK_TRANSPORT", transport)

    rc = cli.main(_live_argv(tmp_path, provider="deepseek"))
    assert rc == 1  # run_status=error -> non-zero, but the bundle is complete
    capsys.readouterr()

    out = tmp_path / "run"
    for name in ("ledger.jsonl", "decisions.json", "manifest.json", "provenance.json",
                 "api-attempts.jsonl", "live-report.json", "raw-manifest.json"):
        assert (out / name).is_file(), name

    report = json.loads((out / "live-report.json").read_text(encoding="utf-8"))
    assert report["summary"]["n_error_cases"] == 1
    assert report["summary"]["n_invalid_model_output"] >= 1
    case = report["cases"][0]
    assert case["run_status"] == "error"
    assert case["prediction"] == "Unknown"  # no fabricated/mock claim
    assert case["provider_errors"]
    error = case["provider_errors"][0]
    assert error["event"] == "claim_provider_error"
    assert error["kind"] == "invalid_model_output"
    assert "invalid JSON" in error["reason"]
    # HTTP status stays 200: it is an output problem, not an HTTP failure
    assert case["api"]["http_status"].get("200", 0) >= 2
    assert case["api"]["error_kinds"].get("invalid_model_json", 0) >= 2
    assert any(a["parse_before"] and a["parse_before"]["status"] == "error"
               for a in case["api"]["attempts"])

    attempts = [json.loads(line) for line in
                (out / "api-attempts.jsonl").read_text(encoding="utf-8").splitlines()]
    recon = [a for a in attempts if a["role"] == "recon"]
    assert len(recon) >= 2 and len(recon) % 2 == 0  # every call has one bounded retry
    for attempt in recon:
        assert attempt["http_status"] == 200
        assert attempt["parse_before"]["status"] == "error"
        assert attempt["content_redacted"]  # full content kept, redacted
        assert "test-key-" not in json.dumps(attempt)


def test_live_report_separates_http_errors_from_invalid_model_output(
        tmp_path, monkeypatch, capsys):
    for role, env in KEY_ENV_BY_ROLE.items():
        monkeypatch.setenv(env, f"test-key-{role}-0123456789")
    for role, env in MODEL_ENV_BY_ROLE.items():
        monkeypatch.setenv(env, "shared-deepseek-model")
    monkeypatch.setattr(cli, "_DEEPSEEK_TRANSPORT", lambda *a: (500, b"upstream boom"))

    rc = cli.main(_live_argv(tmp_path, provider="deepseek"))
    assert rc == 1
    capsys.readouterr()
    out = tmp_path / "run"
    report = json.loads((out / "live-report.json").read_text(encoding="utf-8"))
    assert report["summary"]["n_http_error"] >= 1
    assert report["summary"].get("n_invalid_model_output", 0) == 0
    case = report["cases"][0]
    assert case["run_status"] == "error"
    assert case["provider_errors"]
    assert all(error["kind"] == "http_error" for error in case["provider_errors"])
    assert set(case["api"]["http_status"]) == {"500"}
    assert case["api"]["finish_reason"] == {"none": sum(case["api"]["http_status"].values())}
    attempts = [json.loads(line) for line in
                (out / "api-attempts.jsonl").read_text(encoding="utf-8").splitlines()]
    assert all(a["error_kind"] == "http_error" for a in attempts)
    assert all(a["content_redacted"] is None for a in attempts)
