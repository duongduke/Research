"""Phase 7 (live) — per-check request enforcement (live spec §2.2 / §4.2 / §3.5)."""

from __future__ import annotations


from runtime.policy import (
    ALLOWED_CHECK_METHODS,
    FORBIDDEN_CHECK_HEADERS,
    LOOPBACK_HOSTS,
    validate_check_request,
    validate_redirect,
    validate_redirect_chain,
    validate_request,
    wire_body,
)

BASE = "http://127.0.0.1:8080"
ORIGINS = [BASE]
PATHS = ["/", "/wp-login.php", "/administrator/manifests/files/joomla.xml",
         "/api/index.php/v1/config/application"]

GET_CONTRACT = {"method": "GET", "path": "/wp-login.php"}
POST_CONTRACT = {
    "method": "POST",
    "path": "/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding",
    "headers": ["Content-Type: application/json"],
    "body": "{}",
}


def test_methods_and_forbidden_headers_are_the_documented_sets():
    assert set(ALLOWED_CHECK_METHODS) == {"HEAD", "GET", "POST"}
    assert "authorization" in FORBIDDEN_CHECK_HEADERS and "cookie" in FORBIDDEN_CHECK_HEADERS
    assert set(LOOPBACK_HOSTS) == {"127.0.0.1", "localhost", "::1"}


def test_valid_head_get_and_post_contracts_are_accepted():
    assert validate_check_request({"method": "HEAD", "path": "/"}, BASE, ORIGINS, PATHS) == (True, "ok")
    assert validate_check_request(GET_CONTRACT, BASE, ORIGINS, PATHS) == (True, "ok")
    assert validate_check_request(POST_CONTRACT, BASE, ORIGINS, PATHS) == (True, "ok")


def test_contract_method_outside_the_allowlist_is_rejected():
    ok, reason = validate_check_request({"method": "PUT", "path": "/"}, BASE, ORIGINS, PATHS)
    assert (ok, reason) == (False, "method_not_allowed")
    ok, reason = validate_check_request({"method": "DELETE", "path": "/"}, BASE, ORIGINS, PATHS)
    assert (ok, reason) == (False, "method_not_allowed")


def test_sent_method_must_equal_the_contract_method():
    sent = dict(POST_CONTRACT, method="GET")
    ok, reason = validate_check_request(POST_CONTRACT, BASE, ORIGINS, PATHS, request_to_send=sent)
    assert (ok, reason) == (False, "method_not_allowed")


def test_body_on_get_or_head_is_rejected():
    ok, reason = validate_check_request(
        {"method": "GET", "path": "/wp-login.php", "body": "{}"}, BASE, ORIGINS, PATHS
    )
    assert (ok, reason) == (False, "body_not_allowed")
    # a GET contract cannot smuggle a body through the sent request either
    ok, reason = validate_check_request(
        GET_CONTRACT, BASE, ORIGINS, PATHS,
        request_to_send={"method": "GET", "path": "/wp-login.php", "body": "x"},
    )
    assert (ok, reason) == (False, "body_not_allowed")


def test_post_body_must_match_the_contract_exactly():
    ok, reason = validate_check_request(
        POST_CONTRACT, BASE, ORIGINS, PATHS,
        request_to_send=dict(POST_CONTRACT, body='{"nonce":"x"}'),
    )
    assert (ok, reason) == (False, "body_not_allowed")
    # same POST, empty body where the contract has one -> rejected
    ok, reason = validate_check_request(
        POST_CONTRACT, BASE, ORIGINS, PATHS,
        request_to_send=dict(POST_CONTRACT, body=None),
    )
    assert (ok, reason) == (False, "body_not_allowed")


def test_headers_outside_the_contract_are_rejected():
    ok, reason = validate_check_request(
        GET_CONTRACT, BASE, ORIGINS, PATHS,
        request_to_send={"method": "GET", "path": "/wp-login.php", "headers": ["X-Extra: 1"]},
    )
    assert (ok, reason) == (False, "header_not_allowed")
    # a header the contract allows is fine
    ok, reason = validate_check_request(
        POST_CONTRACT, BASE, ORIGINS, PATHS,
        request_to_send=dict(POST_CONTRACT, headers=["Content-Type: application/json"]),
    )
    assert (ok, reason) == (True, "ok")


def test_wire_body_strips_a_mapping_prose_note():
    """live spec §8: ``# ...`` in the body field is a mapping note, not wire data."""
    assert wire_body("{}  # KHÔNG gửi nonce/user_id — chỉ dò sự tồn tại route") == b"{}"
    assert wire_body("{}") == b"{}"
    assert wire_body("  {}  ") == b"{}"
    assert wire_body(None) == b""
    assert wire_body(b"raw-bytes") == b"raw-bytes"
    assert wire_body(3) is None


def test_contract_body_with_a_prose_note_compares_by_wire_body():
    contract = {
        "method": "POST",
        "path": "/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding",
        "headers": ["Content-Type: application/json"],
        "body": "{}  # KHÔNG gửi nonce/user_id — chỉ dò sự tồn tại route",
    }
    # the contract itself is valid; sending the same wire body is accepted
    assert validate_check_request(contract, BASE, ORIGINS, PATHS) == (True, "ok")
    assert validate_check_request(
        contract, BASE, ORIGINS, PATHS, request_to_send=dict(contract, body="{}")
    ) == (True, "ok")
    assert validate_check_request(
        contract, BASE, ORIGINS, PATHS, request_to_send=dict(contract, body="{}  # note")
    ) == (True, "ok")
    # a genuinely different body is still rejected
    ok, reason = validate_check_request(
        contract, BASE, ORIGINS, PATHS, request_to_send=dict(contract, body='{"nonce":"x"}')
    )
    assert (ok, reason) == (False, "body_not_allowed")


def test_frozen_two_fa_check_wire_body_is_empty_object():
    """The frozen mapping keeps the note; the request body is ``{}`` (D-033)."""
    from adapters.knowledge import KnowledgeAdapter

    request = KnowledgeAdapter().probe_request("CVE-2024-10924", "probe_two_fa_route")
    assert request["body"].startswith("{}")
    assert "#" in request["body"]  # untouched mapping
    assert wire_body(request["body"]) == b"{}"
    assert validate_check_request(
        request, BASE, ORIGINS, PATHS,
        request_to_send={"method": request["method"], "path": request["path"],
                         "headers": request["headers"], "body": "{}"},
    ) == (True, "ok")


def test_authorization_and_cookie_are_always_rejected():
    for header in ("Authorization: Bearer abcdefgh12345678", "Cookie: session=1",
                   "Proxy-Authorization: Basic x"):
        sent = {"method": "GET", "path": "/wp-login.php", "headers": [header]}
        ok, reason = validate_check_request(GET_CONTRACT, BASE, ORIGINS, PATHS, request_to_send=sent)
        assert (ok, reason) == (False, "header_not_allowed"), header
        # also refused when the frozen contract itself asks for it
        ok, reason = validate_check_request(
            {"method": "GET", "path": "/wp-login.php", "headers": [header]}, BASE, ORIGINS, PATHS
        )
        assert (ok, reason) == (False, "header_not_allowed"), header


def test_query_and_path_must_match_the_contract():
    ok, reason = validate_check_request(
        POST_CONTRACT, BASE, ORIGINS, PATHS,
        request_to_send=dict(POST_CONTRACT, path="/?rest_route=/other"),
    )
    assert (ok, reason) == (False, "query_mismatch")
    ok, reason = validate_check_request(
        POST_CONTRACT, BASE, ORIGINS, PATHS,
        request_to_send=dict(POST_CONTRACT, path="/index.php?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding"),
    )
    assert (ok, reason) == (False, "path_mismatch")
    # adding a query parameter the contract does not have
    ok, reason = validate_check_request(
        {"method": "GET", "path": "/administrator/manifests/files/joomla.xml"}, BASE, ORIGINS, PATHS,
        request_to_send={"method": "GET", "path": "/administrator/manifests/files/joomla.xml?public=true"},
    )
    assert (ok, reason) == (False, "query_mismatch")


def test_path_traversal_is_rejected_by_the_shared_policy():
    for path in ("/../etc/passwd", "/%2e%2e/etc/passwd", "/%252e%252e/etc/passwd"):
        ok, reason = validate_check_request({"method": "GET", "path": path}, BASE, ORIGINS, PATHS)
        assert ok is False and reason in ("path_traversal", "path_not_allowed"), (path, reason)


def test_origin_outside_the_target_is_rejected():
    ok, reason = validate_check_request({"method": "GET", "path": "/"}, "http://127.0.0.1:9999", ORIGINS, PATHS)
    assert (ok, reason) == (False, "origin_not_allowed")


def test_non_loopback_target_is_rejected_before_any_request():
    """live spec §10 F4: live requests may only target the local host."""
    ok, reason = validate_check_request(
        GET_CONTRACT, "http://192.168.1.10:8080", ["http://192.168.1.10:8080"], PATHS,
    )
    assert (ok, reason) == (False, "origin_not_loopback")
    # also when the origin *is* the allow-listed origin (the guard is not the allow-list)
    ok, reason = validate_check_request(
        GET_CONTRACT, "https://lab.example:8443", ["https://lab.example:8443"], PATHS,
    )
    assert (ok, reason) == (False, "origin_not_loopback")
    # every loopback spelling is accepted
    for base in ("http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"):
        ok, reason = validate_check_request(GET_CONTRACT, base, [base], PATHS)
        assert (ok, reason) == (True, "ok"), base


def test_redirect_that_changes_the_query_is_blocked():
    """live spec §10 F4: a hop may not rewrite the query string."""
    current = BASE + "/?rest_route=/"
    step = validate_redirect(current, "/?rest_route=/wp/v2/users", ORIGINS, ["/"])
    assert step["ok"] is False
    assert step["reason"] == "query_changed"
    assert step["current_query"] == "rest_route=/"
    assert step["next_query"] == "rest_route=/wp/v2/users"
    # the same query (or none) is fine
    ok_step = validate_redirect(current, "/?rest_route=/wp/v2", ORIGINS, ["/"])
    assert ok_step["ok"] is False and ok_step["reason"] == "query_changed"
    same = validate_redirect(current, "/?rest_route=/", ORIGINS, ["/"])
    assert same["ok"] is True
    assert same["next_url"] == current
    # a path-only redirect keeps the (empty) query and stays allowed
    step = validate_redirect(BASE + "/start", "/start", ORIGINS, ["/start"])
    assert step["ok"] is True and step["next_url"] == BASE + "/start"
    # the old path rule still applies before the query rule
    step = validate_redirect(BASE + "/start", "/admin", ORIGINS, ["/start"])
    assert step["ok"] is False and step["reason"] == "path_not_allowed"


def test_redirect_chain_stops_on_a_query_change():
    result = validate_redirect_chain(
        BASE + "/?rest_route=/", ["/?rest_route=/wp/v2/users"], ORIGINS, ["/"],
    )
    assert result["ok"] is False
    assert result["reason"] == "query_changed"
    assert result["blocked_at_hop"] == 1


def test_path_not_in_the_allowed_set_is_rejected():
    ok, reason = validate_check_request({"method": "GET", "path": "/admin.php"}, BASE, ORIGINS, PATHS)
    assert (ok, reason) == (False, "path_not_allowed")


def test_existing_policy_functions_still_behave_the_same():
    """Regression: the phase-1/2 policy API is unchanged."""
    assert validate_request(BASE + "/", ORIGINS, ["/"]) == (True, "ok")
    chain = validate_redirect_chain(
        BASE + "/start", ["/a", "http://evil.example/"], ORIGINS, ["/start", "/a"],
    )
    assert chain["ok"] is False and chain["reason"] == "origin_not_allowed"
    assert chain["blocked_at_hop"] == 2
