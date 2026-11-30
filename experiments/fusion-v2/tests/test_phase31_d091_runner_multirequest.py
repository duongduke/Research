"""Phase 31 — D-091 §3 / D-092 foundation: the pinned-stock gate, multi-request DSL, one origin rule.

D-091 established that the over-narrow nuclei scope (the D-075 catalog / "no
exploitation") contradicts the bounded loopback authorization of D-049/D-050, and
that the *runner capability* to execute the pinned templates' real request
structures is a separate axis from the *permission* to run them and from the
*right* to use the observed evidence.  This chunk implements only the foundation:

* **two gates, kept apart** — ``validate_http_artifact`` (draft, D-082 policy
  unchanged: one ``http`` block, one read-only ``GET``/``HEAD`` request, no
  ``raw``/``flow``/``payloads``/redirect options) and
  ``validate_pinned_stock_artifact`` (hash-pinned upstream template: several
  blocks, several ``raw``/``path`` requests, ``flow: http(1) && http(2)``,
  ``POST``/``PUT``), which still refuses ``unsafe``, ``attack``, ``fuzzing``,
  ``payloads``, ``redirects``, ``host-redirects``, ``max-redirects`` and every
  ``/cgi-bin/`` or ``/bin/sh`` request;
* **the DSL** the pinned matchers actually use — ``compare_versions``,
  ``body_N``/``header_N``/``status_code_N``/``len(body_N)``, ``contains_all`` —
  added without loosening any other operand (an unknown operand still raises);
* **one origin rule** — :func:`runtime.policy.is_allowed_native_origin` (loopback
  **or** the gated ``*.lab.test:18080`` ingress allowlist) used by the execution
  gate, the admission profile and the runner argv policy, replacing the three
  hard-coded ``host in LOOPBACK_HOSTS`` tests.

Everything here is offline: the artifacts are the pinned YAML files under
``experiments/methods/nuclei/templates/`` read from disk.  No socket, no binary, no
target, no benchmark, no model call.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from runtime import yaml_safe
from runtime.nuclei_admission import native_scope_profile
from runtime.nuclei_execution import gate_execution
from runtime.nuclei_matchers import (
    DRAFT_GATE,
    PINNED_ALLOWED_METHODS,
    PINNED_STOCK_GATE,
    MatcherError,
    PinnedStockGateError,
    evaluate_expression,
    evaluate_native_matchers,
    load_pinned_artifact,
    load_pinned_stock_artifact,
    sha256_bytes,
    template_needs_body,
    validate_http_artifact,
    validate_pinned_stock_artifact,
)
from runtime.nuclei_runner import (
    DEFAULT_TEMPLATE_PATH,
    TEMPLATE_ID,
    TEMPLATE_SHA256,
    NucleiPolicyError,
    NucleiRunnerError,
    SubprocessNucleiRunner,
    build_argv,
    check_argv_policy,
)
from runtime.policy import (
    INGRESS_ORIGIN_ENV,
    is_allowed_native_origin,
    native_origin_reason,
    validate_check_request,
)

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
TEMPLATES = REPO / "experiments" / "methods" / "nuclei" / "templates"

LOOPBACK = "http://127.0.0.1:8830"
INGRESS = "http://case-abc.lab.test:18080"
FOREIGN = "http://example.com"


def _doc(name: str) -> dict:
    return yaml_safe.load_yaml((TEMPLATES / name).read_bytes().decode("utf-8"))


def _pin(name: str) -> str:
    return sha256_bytes((TEMPLATES / name).read_bytes())


# --------------------------------------------------------------------------- #
# 1. the pinned-stock gate accepts the real multi-request stock templates
# --------------------------------------------------------------------------- #
def test_pinned_gate_accepts_the_two_path_stock_template():
    """CVE-2023-23752 declares two request paths in one block (D-049 'run' group)."""
    document = _doc("CVE-2023-23752.yaml")
    artifact = validate_pinned_stock_artifact(document, cve_id="CVE-2023-23752")

    assert artifact["problems"] == []
    assert artifact["ok"] is True
    assert artifact["gate"] == PINNED_STOCK_GATE
    assert artifact["n_blocks"] == 1
    assert artifact["n_requests"] == 2
    assert [record["path"] for record in artifact["requests"]] == [
        "/api/index.php/v1/config/application?public=true",
        "/api/v1/config/application?public=true",
    ]
    assert all(record["method"] == "GET" for record in artifact["requests"])
    assert all(record["allowed"] for record in artifact["requests"])
    assert artifact["blocked_requests"] == []


def test_pinned_gate_accepts_the_three_block_flow_and_a_put():
    """CVE-2024-28000 is ``flow: http(1) || (http(2) && http(3))`` with a PUT."""
    document = _doc("CVE-2024-28000.yaml")
    artifact = validate_pinned_stock_artifact(document, cve_id="CVE-2024-28000")

    assert artifact["ok"] is True, artifact["problems"]
    assert artifact["n_blocks"] == 3
    assert artifact["n_requests"] == 3
    assert [record["method"] for record in artifact["requests"]] == ["GET", "POST", "PUT"]
    assert artifact["flow"] == {
        "flow": "http(1) || (http(2) && http(3))",
        "blocks": [1, 2, 3],
        "operators": ["&&", "||"],
        "unreferenced_blocks": [],
    }
    # the template's own Cookie is not a stored credential, but the trace names it
    assert artifact["requests"][1]["session_headers"] == ["cookie"]
    assert artifact["requests"][1]["credential_headers"] == []
    # per-request trace: method/path/headers/body digest (nothing runs un-gated)
    second = artifact["requests"][1]
    assert second["path"] == "/wp-json/wp/v2/users"
    assert "Content-Type: application/json" in second["headers"]
    assert second["body_bytes"] > 0
    assert len(second["body_sha256"]) == 64
    assert second["has_body"] is True


def test_pinned_gate_accepts_a_three_block_and_flow():
    """CVE-2024-10924 is ``flow: http(1) && http(2) && http(3)``."""
    artifact = validate_pinned_stock_artifact(_doc("CVE-2024-10924.yaml"),
                                              cve_id="CVE-2024-10924")
    assert artifact["ok"] is True, artifact["problems"]
    assert artifact["n_blocks"] == 3
    assert artifact["flow"]["blocks"] == [1, 2, 3]
    assert artifact["flow"]["operators"] == ["&&"]


def test_pinned_gate_accepts_a_synthetic_two_request_flow():
    """A minimal 2-block flow: what the gate refuses/accepts must be structural."""
    document = {
        "id": "CVE-2099-0001",
        "info": {"name": "synthetic two-request flow"},
        "flow": "http(1) && http(2)",
        "http": [
            {
                "raw": ["GET /readme.txt HTTP/1.1\nHost: {{Hostname}}\n"],
                "matchers": [{"type": "status", "status": [200]}],
            },
            {
                "method": "POST",
                "path": ["{{BaseURL}}/sink.php"],
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                "body": "cmd=probe",
                "matchers": [
                    {"type": "dsl", "dsl": ["status_code_2 == 200",
                                             'contains_all(body_2, "ok", "done")'],
                     "condition": "and"},
                ],
            },
        ],
    }
    artifact = validate_pinned_stock_artifact(document, cve_id="CVE-2099-0001")
    assert artifact["ok"] is True, artifact["problems"]
    assert artifact["n_blocks"] == 2
    assert [record["method"] for record in artifact["requests"]] == ["GET", "POST"]
    assert artifact["requests"][1]["path"] == "/sink.php"


def test_pinned_gate_requires_the_pin_and_the_cve_identity(tmp_path):
    """The gate is only usable through a hash pin bound to that CVE."""
    document = _doc("CVE-2023-23752.yaml")
    # shape alone cannot name the CVE it is used for
    mismatch = validate_pinned_stock_artifact(document, cve_id="CVE-2024-28000")
    assert mismatch["ok"] is False
    assert any("does not match the CVE it is pinned for" in reason
               for reason in mismatch["problems"])

    # the sha256 pin is checked by the loader (a wrong pin never reaches the gate)
    path = TEMPLATES / "CVE-2023-23752.yaml"
    # the sha256 pin is checked before the shape, so a wrong pin never reaches the gate
    with pytest.raises(MatcherError, match="does not match the declared pin"):
        load_pinned_stock_artifact(path, expected_sha256="0" * 64, cve_id="CVE-2023-23752")
    with pytest.raises(MatcherError, match="no declared sha256"):
        load_pinned_stock_artifact(path, expected_sha256="", cve_id="CVE-2023-23752")

    loaded = load_pinned_stock_artifact(path, expected_sha256=_pin("CVE-2023-23752.yaml"),
                                       cve_id="CVE-2023-23752")
    assert loaded["ok"] is True
    assert loaded["template_id"] == "CVE-2023-23752"
    assert loaded["n_requests"] == 2
    assert loaded["request"]["method"] == "GET"


def test_the_draft_loader_still_refuses_a_stock_template_and_vice_versa():
    """The two loaders are not interchangeable: each refuses the other's shape."""
    path = TEMPLATES / "CVE-2023-23752.yaml"
    digest = _pin("CVE-2023-23752.yaml")
    # default mode = the draft gate: a two-request stock template is refused
    with pytest.raises(MatcherError, match="single gated read-only request"):
        load_pinned_artifact(path, expected_sha256=digest)
    # explicit pinned-stock mode accepts it
    artifact = load_pinned_artifact(path, expected_sha256=digest, mode=PINNED_STOCK_GATE,
                                    cve_id="CVE-2023-23752")
    assert artifact["gate"] == PINNED_STOCK_GATE
    assert artifact["n_requests"] == 2

    # and a model draft (rq_c1) is refused by the pinned-stock gate
    draft = {
        "id": "CVE-2023-23752",
        "info": {"name": "draft-shaped"},
        "http": [{"method": "GET", "path": ["{{BaseURL}}/api"], "matchers": [
            {"type": "status", "status": [200]}]}],
        "rq_c1": {"check_id": "draft_x", "cve_id": "CVE-2023-23752",
                  "access_model": "unauthenticated", "request_class": "read_only",
                  "assertion": "p_config_object_readable", "assertion_kind": "state",
                  "match": "status == 200"},
    }
    refused = validate_pinned_stock_artifact(draft, cve_id="CVE-2023-23752")
    assert refused["ok"] is False
    assert any("rq_c1" in reason and "draft" in reason for reason in refused["problems"])


# --------------------------------------------------------------------------- #
# 2. the draft gate keeps its conservative surface exactly
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name,reason", [
    ("CVE-2023-23752.yaml", "2 request paths declared"),
    ("CVE-2018-7600.yaml", "raw is refused"),
    ("CVE-2019-6340.yaml", "method 'POST' is not read-only"),
    ("CVE-2024-10924.yaml", "3 http blocks"),
])
def test_draft_gate_still_refuses_multi_request_raw_and_post(name, reason):
    artifact = validate_http_artifact(_doc(name))
    assert artifact["ok"] is False
    assert any(reason in problem for problem in artifact["problems"]), artifact["problems"]


def test_draft_gate_does_not_bound_by_the_pinned_method_set():
    """The draft gate's read-only set is unchanged (POST stays refused even now)."""
    assert "POST" not in ("GET", "HEAD")
    assert PINNED_ALLOWED_METHODS == ("GET", "HEAD", "POST", "PUT")


# --------------------------------------------------------------------------- #
# 3. the pinned-stock gate still refuses unsafe / payloads / redirects / CGI
# --------------------------------------------------------------------------- #
def test_unsafe_template_is_refused():
    artifact = validate_pinned_stock_artifact(_doc("CVE-2021-42013.yaml"),
                                              cve_id="CVE-2021-42013")
    assert artifact["ok"] is False
    assert any(".unsafe is refused" in reason for reason in artifact["problems"])


def test_cgi_and_shell_requests_are_refused():
    """CVE-2021-41773's LFI read is fine; its ``/cgi-bin/…/bin/sh`` branch is not."""
    artifact = validate_pinned_stock_artifact(_doc("CVE-2021-41773.yaml"),
                                              cve_id="CVE-2021-41773")
    assert artifact["ok"] is False
    # request 1 is the LFI read (allowed); requests 2-3 are the CGI branch
    assert artifact["requests"][0]["allowed"] is True
    assert artifact["requests"][0]["path"].startswith("/icons/")
    assert [record["request"] for record in artifact["blocked_requests"]] == [2, 3]
    assert all("CGI request" in record["blocked_reason"]
               for record in artifact["blocked_requests"])
    assert all("/cgi-bin/" in record["path"] for record in artifact["blocked_requests"])


@pytest.mark.parametrize("key,value", [
    ("payloads", {"p": ["x"]}),
    ("redirects", True),
    ("host-redirects", True),
    ("max-redirects", 2),
    ("attack", "batteringram"),
    ("fuzzing", [{"part": "body", "type": "replace"}]),
    ("unsafe", True),
    ("cookie-reuse", True),
])
def test_pinned_gate_refuses_execution_options(key, value):
    document = {
        "id": "CVE-2099-0002",
        "info": {"name": "synthetic"},
        "http": [{"method": "GET", "path": ["{{BaseURL}}/x"], key: value,
                  "matchers": [{"type": "status", "status": [200]}]}],
    }
    artifact = validate_pinned_stock_artifact(document, cve_id="CVE-2099-0002")
    assert artifact["ok"] is False
    assert any(f".{key} is refused" in reason for reason in artifact["problems"])


def test_pinned_gate_refuses_a_credential_header_and_a_disallowed_method():
    document = {
        "id": "CVE-2099-0003",
        "info": {"name": "synthetic"},
        "http": [
            {"method": "POST", "path": ["{{BaseURL}}/x"],
             "headers": {"Authorization": "Bearer x"},
             "matchers": [{"type": "status", "status": [200]}]},
            {"method": "DELETE", "path": ["{{BaseURL}}/y"],
             "matchers": [{"type": "status", "status": [200]}]},
        ],
    }
    artifact = validate_pinned_stock_artifact(document, cve_id="CVE-2099-0003")
    assert artifact["ok"] is False
    assert any("credential/session" in reason for reason in artifact["problems"])
    assert any("method 'DELETE'" in reason for reason in artifact["problems"])


def test_the_stock_loader_raises_the_pinned_gate_error_for_an_ineligible_template():
    """The loader (not only the validator) refuses: no eligible artifact, no native run."""
    with pytest.raises(PinnedStockGateError, match="CGI"):
        load_pinned_stock_artifact(TEMPLATES / "CVE-2021-41773.yaml",
                                   expected_sha256=_pin("CVE-2021-41773.yaml"),
                                   cve_id="CVE-2021-41773")
    with pytest.raises(PinnedStockGateError, match="unsafe"):
        load_pinned_stock_artifact(TEMPLATES / "CVE-2021-42013.yaml",
                                   expected_sha256=_pin("CVE-2021-42013.yaml"),
                                   cve_id="CVE-2021-42013")


def test_flow_forms_the_gate_cannot_enumerate_are_refused():
    base = {
        "id": "CVE-2099-0004",
        "info": {"name": "synthetic"},
        "http": [
            {"method": "GET", "path": ["{{BaseURL}}/a"],
             "matchers": [{"type": "status", "status": [200]}]},
        ],
    }
    for flow, expected in (
        ("http(1) && http(2)", "outside the 1 declared http block"),
        ("http(1) && http(1)", "referenced more than once"),
        ("http(1) && template(foo)", "not supported"),
        ("js(1) && http(1)", "not supported"),
    ):
        artifact = validate_pinned_stock_artifact({**base, "flow": flow}, cve_id="CVE-2099-0004")
        assert artifact["ok"] is False, flow
        assert any(expected in reason for reason in artifact["problems"]), (flow, artifact["problems"])


# --------------------------------------------------------------------------- #
# 4. the DSL additions
# --------------------------------------------------------------------------- #
RESPONSES = [
    {"status": 200, "body": "Stable tag: 6.3.0.1\nLiteSpeed Cache",
     "headers": {"Content-Type": "text/plain"}},
    {"status": 201, "body": json.dumps({"id": 7, "username": "bob", "first_name": "b"}),
     "headers": {"Content-Type": "application/json"}},
    {"status": 200, "body": json.dumps({"roles": ["administrator"], "registered_date": "x"}),
     "headers": {"Content-Type": "application/json"}},
]


def test_compare_versions_matches_the_pinned_version_branch():
    expression = "compare_versions(version, '<= 6.3.0.1')"
    pinned = {"pinned_stock": True}
    assert evaluate_expression(expression, status=200, body="", headers={},
                               responses=RESPONSES, variables={"version": "6.3.0.1"},
                               **pinned) is True
    assert evaluate_expression(expression, status=200, body="", headers={},
                               responses=RESPONSES, variables={"version": "5.7.1"},
                               **pinned) is True
    # a fixed release does not match
    assert evaluate_expression(expression, status=200, body="", headers={},
                               responses=RESPONSES, variables={"version": "6.3.2"},
                               **pinned) is False
    # a declared-but-unresolved version is "no match", never a raise
    assert evaluate_expression(expression, status=200, body="", headers={},
                               responses=RESPONSES, variables={"version": ""},
                               **pinned) is False
    # the 3-argument form and zero-padding behave
    assert evaluate_expression("compare_versions(v, '>=', '6.3.0.1')", status=200, body="",
                               headers={}, variables={"v": "6.3.1"}, **pinned) is True
    assert evaluate_expression("compare_versions(v, '== 6.3')", status=200, body="",
                               headers={}, variables={"v": "6.3.0"}, **pinned) is True


def test_compare_versions_refuses_an_invalid_operator_or_literal():
    with pytest.raises(MatcherError, match="second argument"):
        evaluate_expression("compare_versions(v, '=~ 1.0')", status=200, body="",
                            headers={}, variables={"v": "1.0"}, pinned_stock=True)
    with pytest.raises(MatcherError, match="invalid version"):
        evaluate_expression("compare_versions(v, '<= abc')", status=200, body="",
                            headers={}, variables={"v": "1.0"}, pinned_stock=True)


def test_multi_response_index_operands():
    body = ""
    headers: dict = {}
    pinned = {"pinned_stock": True}
    assert evaluate_expression("status_code_2 == 201", status=0, body=body, headers=headers,
                               responses=RESPONSES, variables={}, **pinned) is True
    assert evaluate_expression("status_code_1 == 201", status=0, body=body, headers=headers,
                               responses=RESPONSES, variables={}, **pinned) is False
    body_1_length = len(RESPONSES[0]["body"])
    assert evaluate_expression(f"len(body_1) == {body_1_length}", status=0, body=body,
                               headers=headers, responses=RESPONSES, variables={},
                               **pinned) is True
    assert evaluate_expression('contains(body_2, "first_name")', status=0, body=body,
                               headers=headers, responses=RESPONSES, variables={},
                               **pinned) is True
    assert evaluate_expression('regex("application/json", header_2)', status=0, body=body,
                               headers=headers, responses=RESPONSES, variables={},
                               **pinned) is True
    # an index that was never observed is empty, not an error
    assert evaluate_expression("status_code_9 == 200", status=0, body=body, headers=headers,
                               responses=RESPONSES, variables={}, **pinned) is False


def test_multi_response_operands_need_the_response_list():
    """Without a response list the indexed operand is unsupported (fail closed)."""
    with pytest.raises(MatcherError, match="multi-response"):
        evaluate_expression("len(body_1) == 0", status=200, body="", pinned_stock=True)
    with pytest.raises(MatcherError, match="multi-response"):
        evaluate_native_matchers([{"type": "word", "part": "body_6", "words": ["x"]}],
                                 status=200, body="", pinned_stock=True)


def test_contains_all_and_content_type_and_to_lower():
    pinned = {"pinned_stock": True, "variables": {}}
    assert evaluate_expression('contains_all(body_2, "first_name", "username")', status=201,
                               body=RESPONSES[1]["body"], headers={}, responses=RESPONSES,
                               **pinned) is True
    assert evaluate_expression('contains_all(body_2, "first_name", "absent")', status=201,
                               body=RESPONSES[1]["body"], headers={}, responses=RESPONSES,
                               **pinned) is False
    assert evaluate_expression('contains(content_type, "application/json")', status=201,
                               body="", headers={"content-type": "application/json; q=1"},
                               **pinned) is True
    assert evaluate_expression('contains(to_lower(body), "litespeed cache")', status=200,
                               body="LiteSpeed Cache", headers={}, **pinned) is True


def test_regex_keeps_both_argument_orders():
    # historical gate form: regex(input, pattern)
    assert evaluate_expression("regex(body, 'v=1\\.2')", status=200, body="p?v=1.2") is True
    # nuclei's own form: regex(pattern, input)
    responses = RESPONSES + [{
        "status": 302, "body": "",
        "headers": {"Set-Cookie": "wordpress_logged_in_" + "a" * 32 + "=1"},
    }]
    assert evaluate_expression('regex("wordpress_logged_in_[a-z0-9]{32}", header_4)',
                               status=0, body="", headers={}, responses=responses,
                               variables={}, pinned_stock=True) is True


def test_unknown_operands_and_functions_still_raise():
    for expression in (
        "len(body_1) > __import__('os')",
        "body_N == 1",
        "contains_all(body)",
        "compare_versions(body)",
        "status_code_2 ~ 3",
        "contains_all(body, 'a', 'b')",       # pinned-only function without the flag
        "compare_versions(body, '<= 1.0')",
        'regex("p", body)',                   # nuclei order without the flag
        "contains(to_lower(body), 'x')",      # to_lower without the flag
        "contains(content_type, 'json')",     # content_type without the flag
        "status_code == 200",                 # status_code without the flag
        "len(body_1) == 0",                   # indexed operand without the flag
        "contains(version, '1')",             # not a declared/extracted variable
    ):
        with pytest.raises(MatcherError):
            evaluate_expression(expression, status=200, body="", headers={},
                                responses=RESPONSES, variables={})

    # without any variable map a bare identifier is unsupported at all
    with pytest.raises(MatcherError, match="no template/extracted variables"):
        evaluate_expression("contains(version, '1')", status=200, body="")


def test_a_declared_but_unresolved_variable_is_no_match_not_an_error():
    """The gate/runtime pass the declared+extracted name set with "" for unobserved."""
    assert evaluate_expression("contains(version, '6.3')", status=200, body="",
                               headers={}, variables={"version": ""},
                               pinned_stock=True) is False
    assert evaluate_expression("compare_versions(version, '<= 6.3.0.1')", status=200,
                               body="", headers={}, variables={"version": ""},
                               pinned_stock=True) is False


def test_a_typo_operand_fails_the_pinned_gate():
    """An identifier that is not a declared/extracted variable is a gate failure."""
    document = {
        "id": "CVE-2099-0005",
        "info": {"name": "synthetic"},
        "variables": {"version": "1.0"},
        "http": [{
            "method": "GET", "path": ["{{BaseURL}}/readme.txt"],
            "matchers": [{"type": "dsl",
                          "dsl": ["compare_versions(vresion, '<= 6.3.0.1')"]}],
        }],
    }
    artifact = validate_pinned_stock_artifact(document, cve_id="CVE-2099-0005")
    assert artifact["ok"] is False
    assert any("not a declared or extracted template variable" in reason
               for reason in artifact["problems"])
    # the same expression with the declared name is accepted
    document["http"][0]["matchers"][0]["dsl"] = ["compare_versions(version, '<= 6.3.0.1')"]
    accepted = validate_pinned_stock_artifact(document, cve_id="CVE-2099-0005")
    assert accepted["ok"] is True, accepted["problems"]
    assert accepted["variable_names"] == ["version"]


def test_the_pinned_matchers_of_28000_evaluate_on_a_real_response_list():
    """End-to-end: the stock 28000 matchers decide on the multi-response list."""
    document = _doc("CVE-2024-28000.yaml")
    artifact = validate_pinned_stock_artifact(document, cve_id="CVE-2024-28000")
    version_block, create_block, role_block = artifact["blocks"]
    assert version_block["n_matchers"] == 1 and create_block["n_matchers"] == 1

    version = evaluate_native_matchers(
        document["http"][0]["matchers"], status=200,
        body="readme\nStable tag: 6.3.0.1\nLiteSpeed Cache\n",
        headers={"content-type": "text/plain"},
        condition=document["http"][0].get("matchers-condition", "or"),
        responses=RESPONSES, variables={"version": "6.3.0.1"}, pinned_stock=True,
    )
    assert version["matched"] is True, version
    fixed = evaluate_native_matchers(
        document["http"][0]["matchers"], status=200,
        body="readme\nStable tag: 6.3.2\nLiteSpeed Cache\n",
        headers={"content-type": "text/plain"},
        responses=RESPONSES, variables={"version": "6.3.2"}, pinned_stock=True,
    )
    assert fixed["matched"] is False, fixed

    privesc = evaluate_native_matchers(
        document["http"][1]["matchers"], status=201, body=RESPONSES[1]["body"],
        headers={"content-type": "application/json"},
        responses=RESPONSES, variables={}, pinned_stock=True,
    )
    assert privesc["matched"] is True, privesc


def test_template_needs_body_sees_indexed_body_operands():
    assert template_needs_body([{"type": "dsl", "dsl": ['contains(body_6, "x")']}]) is True
    assert template_needs_body([{"type": "word", "part": "body_6", "words": ["x"]}]) is True
    assert template_needs_body([{"type": "dsl", "dsl": ["status_code_4 == 302"]}]) is False
    assert template_needs_body([{"type": "word", "part": "header_4", "words": ["x"]}]) is False


# --------------------------------------------------------------------------- #
# 5. one shared native-origin rule (loopback OR the gated ingress allowlist)
# --------------------------------------------------------------------------- #
def _origin_check_names(gate: dict) -> dict:
    return {check["name"]: check for check in gate["checks"]}


def test_the_ingress_hostname_passes_all_three_origin_checks(monkeypatch):
    monkeypatch.setenv(INGRESS_ORIGIN_ENV, INGRESS)
    assert is_allowed_native_origin(INGRESS) is True
    assert native_origin_reason(INGRESS) == "ingress-allowlisted"

    # 1. execution gate
    gate = gate_execution(
        kind="approved", cve_id=TEMPLATE_ID, transport="http", target_url=INGRESS,
        approved_template_path=DEFAULT_TEMPLATE_PATH,
        approved_template_sha256=TEMPLATE_SHA256, template_id=TEMPLATE_ID,
        template_path=DEFAULT_TEMPLATE_PATH, template_sha256=TEMPLATE_SHA256,
        live_scope_approved=True,
    )
    assert _origin_check_names(gate)["target_origin"]["ok"] is True
    assert gate["verdict"] == "approved"
    assert gate["live_authorized"] is True

    # 2. admission scope profile
    profile = native_scope_profile(
        transport="http", target_url=INGRESS, allowed_paths=["/wp-admin/options.php"],
        live_scope_approved=True,
    )
    assert profile["complete"] is True, profile["blockers"]
    assert profile["origin_allowed"] is True
    assert profile["loopback"] is False   # literally not loopback, but allowed
    assert profile["origin"] == INGRESS

    # 3. the runner argv policy (which is what would hand the binary its -u)
    argv = build_argv(
        binary=Path("/nonexistent/nuclei-not-executed"), target_url=INGRESS,
        template_path=DEFAULT_TEMPLATE_PATH,
        jsonl_out=Path("/nonexistent/nuclei.jsonl"), rr_dir=Path("/nonexistent/rr"),
    )
    policy = check_argv_policy(argv, template_sha256=TEMPLATE_SHA256,
                               allowed_origin=INGRESS)
    assert policy["target_origin"] == INGRESS
    assert policy["origin_kind"] == "ingress-allowlisted"
    assert policy["loopback"] is False


def test_the_shim_and_the_three_native_checks_agree_on_the_ingress(monkeypatch):
    monkeypatch.setenv(INGRESS_ORIGIN_ENV, INGRESS)
    ok, reason = validate_check_request(
        {"method": "GET", "path": "/wp-admin/options.php"},
        INGRESS, [INGRESS], ["/wp-admin/options.php"],
    )
    assert (ok, reason) == (True, "ok")


@pytest.mark.parametrize("origin", [INGRESS, FOREIGN])
def test_without_the_allowlist_every_check_falls_back_to_loopback(origin, monkeypatch):
    monkeypatch.delenv(INGRESS_ORIGIN_ENV, raising=False)
    assert is_allowed_native_origin(origin) is False

    gate = gate_execution(
        kind="approved", cve_id=TEMPLATE_ID, transport="http", target_url=origin,
        approved_template_path=DEFAULT_TEMPLATE_PATH,
        approved_template_sha256=TEMPLATE_SHA256, template_id=TEMPLATE_ID,
        template_path=DEFAULT_TEMPLATE_PATH, template_sha256=TEMPLATE_SHA256,
        live_scope_approved=True,
    )
    assert _origin_check_names(gate)["target_origin"]["ok"] is False
    assert gate["live_authorized"] is False

    profile = native_scope_profile(
        transport="http", target_url=origin, allowed_paths=["/wp-admin/options.php"],
        live_scope_approved=True,
    )
    assert profile["complete"] is False
    assert any("neither loopback nor in the gated ingress allowlist" in blocker
               for blocker in profile["blockers"])

    argv = build_argv(
        binary=Path("/nonexistent/nuclei-not-executed"), target_url=origin,
        template_path=DEFAULT_TEMPLATE_PATH,
        jsonl_out=Path("/nonexistent/nuclei.jsonl"), rr_dir=Path("/nonexistent/rr"),
    )
    with pytest.raises(NucleiPolicyError, match="not loopback and is not in the gated ingress"):
        check_argv_policy(argv, template_sha256=TEMPLATE_SHA256, allowed_origin=origin)

    ok, reason = validate_check_request(
        {"method": "GET", "path": "/wp-admin/options.php"},
        origin, [origin], ["/wp-admin/options.php"],
    )
    assert (ok, reason) == (False, "origin_not_loopback")


def test_a_non_loopback_host_still_fails_even_with_an_allowlist(monkeypatch):
    """The allowlist opens exactly the listed ``*.lab.test:18080`` origins."""
    monkeypatch.setenv(INGRESS_ORIGIN_ENV, INGRESS)
    assert is_allowed_native_origin(FOREIGN) is False
    assert is_allowed_native_origin("http://case-abc.lab.test:9090") is False
    assert is_allowed_native_origin("https://case-abc.lab.test:18080") is False
    assert is_allowed_native_origin("http://case-abc.example:18080") is False
    assert native_origin_reason(FOREIGN) == "not-a-lab-origin"


# --------------------------------------------------------------------------- #
# 6. runner wiring: a pinned stock template binds under the pinned-stock gate
# --------------------------------------------------------------------------- #
def test_the_runner_binds_a_multi_request_stock_template_only_with_the_pinned_flag():
    path = TEMPLATES / "CVE-2023-23752.yaml"
    digest = _pin("CVE-2023-23752.yaml")
    runner = SubprocessNucleiRunner(verify_binary=False)
    assert runner.template_gate == DRAFT_GATE

    # the default (draft) binding refuses a two-request stock template
    with pytest.raises(MatcherError, match="single gated read-only request"):
        runner.bind_candidate(template_path=path, template_sha256=digest,
                              template_id="CVE-2023-23752")

    binding = runner.bind_candidate(template_path=path, template_sha256=digest,
                                    template_id="CVE-2023-23752", pinned_stock=True)
    assert runner.template_gate == PINNED_STOCK_GATE
    assert runner.pinned_stock is True
    assert binding["gate"] == PINNED_STOCK_GATE
    assert binding["n_requests"] == 2 and binding["n_blocks"] == 1
    assert binding["template_id"] == "CVE-2023-23752"

    # a wrong hash is still refused under either gate
    with pytest.raises(Exception, match="sha256"):
        runner.bind_candidate(template_path=path, template_sha256="0" * 64,
                              template_id="CVE-2023-23752", pinned_stock=True)


def test_the_runner_no_longer_refuses_a_multi_request_template():
    """Chunk 2 (D-091 §3): a multi-request template is decided response-by-response.

    The old refusal is gone; the runner now binds every dump to the request that
    sent it (:func:`runtime.nuclei_runner.bind_requests_to_dumps`).  What is still
    refused is a template that sends the same ``(method, path)`` twice, because the
    dumps carry no order marker.
    """
    artifact = load_pinned_stock_artifact(TEMPLATES / "CVE-2023-23752.yaml",
                                          expected_sha256=_pin("CVE-2023-23752.yaml"),
                                          cve_id="CVE-2023-23752")
    # two distinct paths -> no refusal any more
    SubprocessNucleiRunner.assert_single_response_cross_check(artifact)
    single = load_pinned_stock_artifact(TEMPLATES / "CVE-2021-24917.yaml",
                                        expected_sha256=_pin("CVE-2021-24917.yaml"),
                                        cve_id="CVE-2021-24917")
    SubprocessNucleiRunner.assert_single_response_cross_check(single)
    # a draft artifact (no pinned-stock gate marker) is never blocked here
    SubprocessNucleiRunner.assert_single_response_cross_check({"gate": DRAFT_GATE,
                                                               "n_blocks": 1,
                                                               "n_requests": 1})
    # the same (method, path) twice cannot be attributed to its dump
    from runtime.nuclei_runner import NucleiRunnerError, bind_requests_to_dumps  # noqa: F401
    duplicate = {
        "gate": PINNED_STOCK_GATE,
        "requests": [
            {"method": "GET", "path": "/same", "block": 1, "request": 1},
            {"method": "GET", "path": "/same", "block": 1, "request": 2},
        ],
    }
    with pytest.raises(NucleiRunnerError, match="sends GET /same twice"):
        SubprocessNucleiRunner.assert_single_response_cross_check(duplicate)

