"""Scope policy + redaction (pure functions, no network)."""

from __future__ import annotations

from runtime.policy import (
    looks_like_secret,
    origin_of,
    redact,
    redact_obj,
    validate_redirect,
    validate_redirect_chain,
    validate_request,
)

ORIGINS = ["http://127.0.0.1:8080"]
PATHS = ["/", "/wp-login.php", "/api/*"]


def test_allowed_request_passes():
    assert validate_request("http://127.0.0.1:8080/wp-login.php", ORIGINS, PATHS) == (True, "ok")
    assert validate_request("http://127.0.0.1:8080/api/v1/config?public=true", ORIGINS, PATHS) == (True, "ok")


def test_origin_outside_allowlist_is_rejected_before_request():
    ok, reason = validate_request("http://evil.test/wp-login.php", ORIGINS, PATHS)
    assert (ok, reason) == (False, "origin_not_allowed")


def test_disallowed_path_is_rejected():
    ok, reason = validate_request("http://127.0.0.1:8080/admin", ORIGINS, PATHS)
    assert (ok, reason) == (False, "path_not_allowed")


def test_path_traversal_is_rejected():
    for url in (
        "http://127.0.0.1:8080/api/../admin",
        "http://127.0.0.1:8080/api/%2e%2e/admin",
        "http://127.0.0.1:8080/api/%252e%252e/admin",
    ):
        ok, reason = validate_request(url, ORIGINS, PATHS)
        assert ok is False, url
        assert reason in ("path_traversal", "path_not_allowed"), (url, reason)


def test_origin_normalisation_handles_default_ports():
    assert origin_of("http://Example.COM:80/x") == "http://example.com"
    assert origin_of("https://example.com:443/") == "https://example.com"


def test_redirect_is_checked_per_hop_not_only_at_the_end():
    # hop 1 stays inside; hop 2 leaves; hop 3 would come back inside.
    result = validate_redirect_chain(
        "http://127.0.0.1:8080/api/start",
        ["/api/next", "http://evil.test/back", "/api/final"],
        ORIGINS,
        PATHS,
    )
    assert result["ok"] is False
    assert result["blocked_at_hop"] == 2
    assert result["reason"] == "origin_not_allowed"


def test_redirect_to_disallowed_path_is_blocked():
    step = validate_redirect("http://127.0.0.1:8080/api/start", "/admin", ORIGINS, PATHS)
    assert step["ok"] is False
    assert step["reason"] == "path_not_allowed"


def test_redirect_chain_allowed():
    result = validate_redirect_chain("http://127.0.0.1:8080/api/start", ["/api/a", "/api/b"], ORIGINS, PATHS)
    assert result["ok"] is True
    assert result["final_url"].endswith("/api/b")


def test_redact_authorization_api_key_bearer_and_secret_values():
    text = (
        "Authorization: Bearer sk-abcdefghijklmnop1234\n"
        "X-API-Key: 0123456789abcdef0123456789abcdef\n"
        "FUSION_V2_DEEPSEEK_RECON_API_KEY=super-secret-value-42\n"
        "url?api_key=topsecret&x=1\n"
    )
    cleaned = redact(text, secrets=["super-secret-value-42"])
    assert "sk-abcdefghijklmnop1234" not in cleaned
    assert "0123456789abcdef0123456789abcdef" not in cleaned
    assert "super-secret-value-42" not in cleaned
    assert "topsecret" not in cleaned
    assert "<redacted>" in cleaned


def test_redact_obj_recurses():
    payload = {"headers": {"Authorization": "Bearer abcdefghijkl"}, "nested": ["API_KEY=zzzzzzzzzzzz"]}
    cleaned = redact_obj(payload)
    assert "abcdefghijkl" not in str(cleaned)
    assert "zzzzzzzzzzzz" not in str(cleaned)


def test_secret_heuristic_does_not_flag_env_var_names():
    assert looks_like_secret("FUSION_V2_COORDINATOR_MODEL") is False
    assert looks_like_secret("sk-abcdefghijklmnop1234") is True
