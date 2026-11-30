"""Arm U / Phase-1 — gated ingress-origin allowlist in ``runtime.policy`` (D-076).

The default rule (live spec §10 F4) is **loopback only**.  Arm U adds one gated
exception: an origin explicitly listed in ``FUSION_V2_INGRESS_ORIGINS`` may be
the target of a check request.  With the variable unset the behaviour must be
exactly the pre-existing one — these tests pin both halves.
"""

from __future__ import annotations

from runtime.policy import (
    INGRESS_ORIGIN_ENV,
    INGRESS_PORT_RANGE,
    ingress_origin_allowlist,
    origin_of,
    validate_check_request,
    validate_redirect,
    validate_request,
)

INGRESS = "http://case-x.lab.test:18080"
OTHER = "http://case-y.lab.test:18080"
PATHS = ["/", "/wp-login.php", "/wp-admin/options.php"]
GET_CONTRACT = {"method": "GET", "path": "/wp-login.php"}


def _check(base_url, origins=None, contract=None, paths=None):
    return validate_check_request(
        contract or GET_CONTRACT,
        base_url,
        origins if origins is not None else [base_url],
        paths if paths is not None else PATHS,
    )


# --------------------------------------------------------------------------- #
# default behaviour: unchanged, loopback only
# --------------------------------------------------------------------------- #
def test_the_approved_ingress_port_range_is_the_single_scanner_port():
    assert INGRESS_PORT_RANGE == (18080, 18080)


def test_default_is_unchanged_loopback_only(monkeypatch):
    monkeypatch.delenv(INGRESS_ORIGIN_ENV, raising=False)
    assert ingress_origin_allowlist() == frozenset()

    # loopback spellings still pass
    for base in ("http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"):
        assert _check(base) == (True, "ok"), base

    # everything else is still refused before any request is made
    assert _check(INGRESS) == (False, "origin_not_loopback")
    assert _check("https://lab.example:8443") == (False, "origin_not_loopback")
    # ...even when the caller allow-lists it explicitly
    assert _check(INGRESS, origins=[INGRESS]) == (False, "origin_not_loopback")


def test_empty_env_value_means_loopback_only(monkeypatch):
    monkeypatch.setenv(INGRESS_ORIGIN_ENV, "   ")
    assert ingress_origin_allowlist() == frozenset()
    assert _check(INGRESS) == (False, "origin_not_loopback")


# --------------------------------------------------------------------------- #
# the gated exception
# --------------------------------------------------------------------------- #
def test_allowlisted_ingress_origin_is_accepted(monkeypatch):
    monkeypatch.setenv(INGRESS_ORIGIN_ENV, INGRESS)
    assert ingress_origin_allowlist() == frozenset({INGRESS})

    assert _check(INGRESS) == (True, "ok")
    assert _check(INGRESS, contract={"method": "GET", "path": "/wp-admin/options.php"}) == (True, "ok")
    # HEAD/POST are unaffected by the origin gate
    assert _check(INGRESS, contract={"method": "HEAD", "path": "/"}) == (True, "ok")


def test_non_allowlisted_origin_is_rejected(monkeypatch):
    monkeypatch.setenv(INGRESS_ORIGIN_ENV, INGRESS)
    assert _check(OTHER) == (False, "origin_not_loopback")
    # allow-listing the target in the call does not bypass the env gate
    assert _check(OTHER, origins=[OTHER]) == (False, "origin_not_loopback")
    assert _check("http://case-z.lab.test:18080") == (False, "origin_not_loopback")


def test_port_outside_the_approved_range_is_rejected(monkeypatch):
    # listed, but the port is not the approved scanner port -> dropped at parse
    monkeypatch.setenv(INGRESS_ORIGIN_ENV, "http://case-x.lab.test:18081")
    assert ingress_origin_allowlist() == frozenset()
    assert _check("http://case-x.lab.test:18081") == (False, "origin_not_loopback")

    # listed on 18080, requested on 18081 -> a different origin -> rejected
    monkeypatch.setenv(INGRESS_ORIGIN_ENV, INGRESS)
    assert _check("http://case-x.lab.test:18081") == (False, "origin_not_loopback")
    # port 80 (implicit) is not the approved ingress port either
    assert _check("http://case-x.lab.test") == (False, "origin_not_loopback")


def test_loopback_still_works_when_the_allowlist_is_set(monkeypatch):
    monkeypatch.setenv(INGRESS_ORIGIN_ENV, INGRESS)
    assert _check("http://127.0.0.1:8080") == (True, "ok")
    assert _check("http://localhost:8080") == (True, "ok")


# --------------------------------------------------------------------------- #
# parsing (fail-closed)
# --------------------------------------------------------------------------- #
def test_allowlist_parses_json_and_csv_equivalently():
    json_form = ingress_origin_allowlist({INGRESS_ORIGIN_ENV: f'["{INGRESS}", "{OTHER}"]'})
    csv_form = ingress_origin_allowlist({INGRESS_ORIGIN_ENV: f"{INGRESS}, {OTHER}"})
    bare_form = ingress_origin_allowlist({INGRESS_ORIGIN_ENV: "case-x.lab.test:18080"})
    assert json_form == csv_form == frozenset({INGRESS, OTHER})
    assert bare_form == frozenset({INGRESS})


def test_allowlist_drops_entries_it_must_not_open():
    cases = [
        "http://evil.example:18080",          # not a *.lab.test host
        "http://case-x.lab.test",             # no explicit port (=> 80)
        "http://case-x.lab.test:8080",        # port outside the approved range
        "https://case-x.lab.test:18080",      # Arm U ingress is plain HTTP only
        "not a url",                          # malformed
        "[not json",                          # malformed JSON
        '{"a": 1}',                           # JSON object, not a list
    ]
    for value in cases:
        assert ingress_origin_allowlist({INGRESS_ORIGIN_ENV: value}) == frozenset(), value


# --------------------------------------------------------------------------- #
# redirects: one origin per run, no follow outside it (redirect:evidence)
# --------------------------------------------------------------------------- #
def test_redirect_to_the_backend_port_is_rejected(monkeypatch):
    monkeypatch.setenv(INGRESS_ORIGIN_ENV, INGRESS)
    origins = [origin_of(INGRESS)]
    # a Location pointing at the loopback backend would leak the backend port
    step = validate_redirect(
        INGRESS + "/wp-login.php", "http://127.0.0.1:18830/wp-login.php", origins, ["/"],
    )
    assert step["ok"] is False
    assert step["reason"] == "origin_not_allowed"


def test_redirect_to_another_case_origin_is_rejected(monkeypatch):
    monkeypatch.setenv(INGRESS_ORIGIN_ENV, INGRESS)
    origins = [origin_of(INGRESS)]
    step = validate_redirect(INGRESS + "/wp-login.php", OTHER + "/", origins, ["/"])
    assert step["ok"] is False
    assert step["reason"] == "origin_not_allowed"


def test_redirect_inside_the_assigned_origin_is_allowed(monkeypatch):
    monkeypatch.setenv(INGRESS_ORIGIN_ENV, INGRESS)
    origins = [origin_of(INGRESS)]
    step = validate_redirect(
        INGRESS + "/wp-login.php", "/-/-/", origins, ["/", "/-/-/*"],
    )
    assert step["ok"] is True
    assert step["next_url"] == INGRESS + "/-/-/"
    assert step["origin"] == INGRESS


# --------------------------------------------------------------------------- #
# validate_request itself is unchanged (it never had the loopback guard)
# --------------------------------------------------------------------------- #
def test_validate_request_semantics_are_unchanged(monkeypatch):
    monkeypatch.delenv(INGRESS_ORIGIN_ENV, raising=False)
    assert validate_request(INGRESS + "/", [INGRESS], ["/"]) == (True, "ok")
    assert validate_request(INGRESS + "/", [OTHER], ["/"]) == (False, "origin_not_allowed")
    monkeypatch.setenv(INGRESS_ORIGIN_ENV, INGRESS)
    assert validate_request(INGRESS + "/", [INGRESS], ["/"]) == (True, "ok")
    assert validate_request(INGRESS + "/", [OTHER], ["/"]) == (False, "origin_not_allowed")
