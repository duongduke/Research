"""Phase 54 — CVE-2019-6340 derived hal_json impact template (D-109, corrected by GĐ4).

D-109 (ACCEPTED 2026-11-24) created a **derived** artifact so the 6340 impact is
not rejected by Drupal's format negotiation: the stock template POSTs
``/node/1?_format=hal_json`` with no ``Content-Type`` and every state answers
**406** (V12: "6340 406 — format negotiation, not auth/href").

The GĐ4 preflight (2026-11-25, ``gd4-preflight-2026-11-25/6340-d8/``) then
*measured* the request that actually executes ``system("id")`` and found the
D-109 shape wrong in three more places.  D-111 / GĐ4 P1b corrects the artifact:

    POST {{BaseURL}}/node?_format=hal_json          <- the COLLECTION, not /node/1
    Content-Type: application/hal+json
    Accept: application/hal+json
    body: field_link gadget, _links.type.href = {{BaseURL}}/rest/type/node/article
    matcher: uid= + gid= + groups= (AND) on **HTTP 500**   <- not 200

The credential (HTTP basic admin, D-015) is **not** in this file: it is injected
with ``-H`` at dispatch time by ``runtime/auth_nuclei.py``, sha-scoped to exactly
this artifact (D-111 §4).  ``tests/test_phase56_gd4_nuclei_auth_injection.py``
covers that mechanism.

Everything here is offline — no socket, no binary, no target, no API, no
benchmark, no manifest build:

(a) the artifact: sha256 pin, collection path, the two format headers, the
    ``field_link`` body with a templated type href, matcher words + status 500;
(a2) the stock artifact is byte-identical and is never substituted;
(b) admission: the pinned-stock gate admits the request as-is; no traversal /
    filter-chain allowance is borrowed, and no credential header is in the file;
(c) the artifact is refused for any other CVE;
(d) the matcher accepts the measured 500 + ``id`` line and rejects 200/406/empty
    and a generic 500 without the id line;
(e) catalog + contract pin the derived artifact at the new sha, keep
    ``impact_confirmed`` and ``false_when`` one-sided, and G7 stays ``pending``
    (the preflight verified the request shape, not this artifact's run);
(f) the RCE scope stays minimal: one hard-coded ``system("id")``, no ``/bin/sh``,
    no ``sh -c``, no CGI, no webshell, no variable command.
"""

from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path

import pytest

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
TEMPLATES = REPO / "experiments" / "methods" / "nuclei" / "templates"
DERIVED_6340 = TEMPLATES / "derived" / "CVE-2019-6340-hal.yaml"
STOCK_6340 = TEMPLATES / "CVE-2019-6340.yaml"

if str(FUSION_ROOT) not in sys.path:
    sys.path.insert(0, str(FUSION_ROOT))

from adapters.nuclei import load_nuclei_contracts  # noqa: E402
from runtime import yaml_safe  # noqa: E402
from runtime.auth_nuclei import auth_template_allowance  # noqa: E402
from runtime.nuclei_catalog import load_catalog  # noqa: E402
from runtime.nuclei_execution import gate_execution  # noqa: E402
from runtime.nuclei_matchers import (  # noqa: E402
    PINNED_STOCK_GATE,
    PinnedStockGateError,
    evaluate_native_matchers,
    load_pinned_stock_artifact,
    sha256_bytes,
    validate_pinned_stock_artifact,
)
from runtime.policy import (  # noqa: E402
    TEMPLATE_FILTER_CHAIN_ALLOWANCE,
    TEMPLATE_TRAVERSAL_ALLOWANCE,
)

CVE_6340 = "CVE-2019-6340"
OTHER_CVE = "CVE-2019-10692"          # any other approved cohort CVE: must never inherit this
CHECK_6340 = "nuclei_2019_6340"
FORMAT_HEADERS = {"Content-Type": "application/hal+json", "Accept": "application/hal+json"}
REQUEST_PATH = "/node?_format=hal_json"
#: the recorded pin for this phase (a later re-freeze must re-pin exactly this).
DERIVED_SHA256 = "520cca139e491aa6b388252c6071df17538255ae2f513d75850be25e9d8b5105"
#: the D-109 artifact this one replaces: it must never receive a credential.
SUPERSEDED_D109_SHA256 = "8533a2d9537ae7f14c899a87fe789bae5ea6677eb2be5fe06ba5b0c3d1508fda"
#: the stock artifact stays byte-identical (its own pin, unchanged by D-109/D-111).
STOCK_SHA256 = "6a345d9fb356be17930b848006b79dd3210a33f27dc4a637e651c421f8f10e67"
#: the body TEMPLATE (it embeds {{BaseURL}}, so the effective body is per-origin).
BODY_TEMPLATE_SHA256 = "8b74c6046dc99c7414f2448aca98cbad7425c134115d6c2e844b209c2083a297"
BODY_BYTES = 530
ID_OUTPUT = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
#: the two command primitives of the serialized gadget, as they appear in the body
#: (the payload is a JSON string value, so the serialized quotes are escaped).
SYSTEM_TOKEN = 's:6:\\"system\\"'
ID_TOKEN = 's:2:\\"id\\"'
#: a real Drupal format-negotiation rejection body shape (not an id line).
ERROR_406_BODY = ('{"message":"No route found for \\"POST /node\\" with format '
                  '\\"hal_json\\"","errors":[]}')
#: the generic Drupal 8.6.10 (fixed) 500: same status, no id output
GENERIC_500_BODY = ("The website encountered an unexpected error. Please try again later.")


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _document(path: Path = DERIVED_6340) -> dict:
    return yaml_safe.load_yaml(Path(path).read_bytes().decode("utf-8"))


def _request(document: dict) -> dict:
    return document["http"][0]


def _headers(document: dict) -> dict:
    return dict(_request(document).get("headers") or {})


def _native(document: dict, *, status: int, body: str) -> dict:
    block = document["http"][0]
    return evaluate_native_matchers(
        block["matchers"], status=status, body=body,
        condition=block.get("matchers-condition", "or"), pinned_stock=True,
    )


def _rewrite_id(document: dict, template_id: str) -> dict:
    mutated = copy.deepcopy(document)
    mutated["id"] = template_id
    mutated["info"]["classification"]["cve-id"] = template_id
    return mutated


def _with_body(document: dict, body: str) -> dict:
    mutated = copy.deepcopy(document)
    mutated["http"][0]["body"] = body
    return mutated


# --------------------------------------------------------------------------- #
# (a) the artifact itself
# --------------------------------------------------------------------------- #
def test_the_derived_artifact_matches_its_recorded_pin():
    assert DERIVED_6340.is_file(), DERIVED_6340
    assert sha256_bytes(DERIVED_6340.read_bytes()) == DERIVED_SHA256
    assert DERIVED_SHA256 != SUPERSEDED_D109_SHA256

    document = _document()
    assert document["id"] == CVE_6340
    assert document["info"]["classification"]["cve-id"] == CVE_6340
    # the provenance marker lives in info.metadata: the pinned-stock gate refuses
    # any top-level key other than id/info/http/flow/variables
    assert "derived_of" not in document
    assert document["info"]["metadata"]["derived_of"] == CVE_6340
    assert "derived" in document["info"]["tags"]

    assert len(document["http"]) == 1
    request = _request(document)
    assert request["method"] == "POST"
    # the measured path is the node COLLECTION (D-109's /node/1 did not run)
    assert request["path"] == ["{{BaseURL}}" + REQUEST_PATH]
    assert "/node/1" not in json.dumps(request["path"])
    assert _headers(document) == FORMAT_HEADERS


def test_a2_the_body_is_the_measured_field_link_gadget():
    """`field_link` + a templated type href; the D-109 `link` shape is gone."""
    stock = _document(STOCK_6340)
    derived = _document()
    body = _request(derived)["body"]

    # the gadget sits in field_link[].options; _links.type.href is the target's own
    # node/article link, so it embeds {{BaseURL}} and no foreign host survives
    assert '"field_link"' in body
    assert '"options"' in body
    assert '"{{BaseURL}}/rest/type/node/article"' in body
    assert "192.168.1.25" not in body
    assert "shortcut/default" not in body
    # the D-109 body used the wrong field name; it is not reused
    assert '"link":' not in body.replace('"_links":', "")
    assert sha256_bytes(body.encode("utf-8")) == BODY_TEMPLATE_SHA256
    assert len(body.encode("utf-8")) == BODY_BYTES
    # and the request is NOT the stock one any more (path, body and matcher differ)
    assert _request(derived)["path"] != _request(stock)["path"]
    assert body != _request(stock)["body"]

    # the payload still runs exactly one fixed `id` through the Guzzle gadget.
    # The serialized gadget sits inside a JSON string value, so its quotes are
    # escaped in the request body (`s:6:\"system\"`, `s:2:\"id\"`).
    assert SYSTEM_TOKEN in body
    assert ID_TOKEN in body

    # the matcher is the MEASURED one: uid=/gid=/groups= word matcher AND status 500
    matchers = _request(derived)["matchers"]
    assert [matcher["type"] for matcher in matchers] == ["word", "status"]
    assert matchers[0]["words"] == ["uid=", "gid=", "groups="]
    assert matchers[0]["condition"] == "and"
    assert matchers[1]["status"] == [500]
    assert _request(derived)["matchers-condition"] == "and"


def test_a3_the_artifact_carries_no_credential():
    """The credential is dispatched at runtime; the template must stay secret-free."""
    document = _document()
    request = _request(document)
    # the *request* carries no credential (the info.description documents that the
    # credential is attached at dispatch time — that text is not part of a request)
    blob = json.dumps({key: value for key, value in request.items() if key != "body"})
    for token in ("Authorization", "Basic ", "Cookie", "X-WP-Nonce", "password"):
        assert token not in blob, token
    for token in ("Authorization", "Basic ", "Cookie", "password"):
        assert token not in request["body"], token
    headers = _headers(document)
    assert headers == FORMAT_HEADERS
    assert not any(name.lower() in {"authorization", "cookie", "proxy-authorization"}
                   for name in headers)


def test_a4_the_stock_template_bytes_are_unchanged():
    assert STOCK_6340.is_file()
    assert sha256_bytes(STOCK_6340.read_bytes()) == STOCK_SHA256
    assert DERIVED_6340.read_bytes() != STOCK_6340.read_bytes()
    stock = _document(STOCK_6340)
    assert not _request(stock).get("headers")
    assert stock["info"]["name"] == "Drupal - Remote Code Execution"
    # the stock file is not a derived artifact and keeps the upstream tags
    assert "derived" not in stock["info"]["tags"]


# --------------------------------------------------------------------------- #
# (b) admission: the pinned-stock gate admits it, the sha pin binds it to 6340
# --------------------------------------------------------------------------- #
def test_b_the_derived_request_passes_the_pinned_stock_gate():
    artifact = load_pinned_stock_artifact(DERIVED_6340, expected_sha256=DERIVED_SHA256,
                                          cve_id=CVE_6340)
    assert artifact["ok"] is True, artifact["problems"]
    assert artifact["gate"] == PINNED_STOCK_GATE
    assert artifact["n_requests"] == 1
    assert artifact["state_changing"] is False        # one read-only `id`, no restore
    request = artifact["requests"][0]
    assert request["allowed"] is True, request["blocked_reason"]
    assert request["method"] == "POST"
    assert request["path"] == REQUEST_PATH
    assert request["headers"] == ["Content-Type: application/hal+json",
                                  "Accept: application/hal+json"]
    assert request["credential_headers"] == []
    assert request["body_sha256"] == BODY_TEMPLATE_SHA256
    assert request["body_bytes"] == BODY_BYTES
    # no allowance of the other affected artifacts is borrowed
    assert request["traversal_allowance"] is False
    assert request["filter_chain_allowance"] is False
    assert artifact["traversal_reads"] == []
    assert artifact["filter_chain"] is None


def test_b2_the_only_registry_entry_is_the_runtime_header_allowance():
    """No traversal/filter-chain entry; the auth registry is keyed by this sha only."""
    assert DERIVED_SHA256 not in TEMPLATE_TRAVERSAL_ALLOWANCE
    assert DERIVED_SHA256 not in TEMPLATE_FILTER_CHAIN_ALLOWANCE
    # the GĐ4-B allowance names exactly this artifact and one header
    entry = auth_template_allowance(CVE_6340, DERIVED_SHA256)
    assert entry, "the corrected artifact must be allowlisted for the credential"
    assert entry["role"] == "drupal_admin_basic"
    assert tuple(entry["headers"]) == ("Authorization",)
    assert "GĐ4-B" in entry["note"]
    # the superseded D-109 artifact gets no credential
    assert auth_template_allowance(CVE_6340, SUPERSEDED_D109_SHA256) == {}
    # no other CVE inherits it
    assert auth_template_allowance(OTHER_CVE, DERIVED_SHA256) == {}

    artifact = load_pinned_stock_artifact(DERIVED_6340, expected_sha256=DERIVED_SHA256,
                                          cve_id=CVE_6340)
    assert artifact["blocked_requests"] == []

    gate = gate_execution(
        kind="approved", cve_id=CVE_6340, transport="fake", target_url=None,
        approved_template_path=DERIVED_6340, approved_template_sha256=DERIVED_SHA256,
        template_id=CVE_6340, knowledge=None, case_view=None, repo_root=REPO,
        live_scope_approved=False,
    )
    checks = {check["name"]: check for check in gate["checks"]}
    assert checks["template_pin"]["ok"] is True
    assert checks["pinned_stock_template"]["ok"] is True
    assert "no php:// wrapper request" in checks["pinned_stock_template"]["reason"]
    assert gate["template"]["sha256"] == DERIVED_SHA256
    assert gate["template"]["id"] == CVE_6340
    # offline gate only: nothing is live-authorized by this artifact
    assert gate["live_authorized"] is False


def test_c_the_artifact_is_refused_for_any_other_cve():
    # the exact artifact, gated for another CVE: refused by the template-id binding
    with pytest.raises(PinnedStockGateError) as excinfo:
        load_pinned_stock_artifact(DERIVED_6340, expected_sha256=DERIVED_SHA256,
                                   cve_id=OTHER_CVE)
    assert "does not match the CVE it is pinned for" in str(excinfo.value)

    # a forged document claiming another CVE while carrying the 6340 artifact bytes
    # is refused: the artifact is bound to the CVE it was pinned for
    forged = validate_pinned_stock_artifact(_rewrite_id(_document(), OTHER_CVE),
                                            cve_id=CVE_6340,
                                            artifact_sha256=DERIVED_SHA256)
    assert forged["ok"] is False
    assert any("does not match the CVE it is pinned for" in problem
               for problem in forged["problems"])

    # no other catalog entry points at this artifact or this sha
    catalog = load_catalog()
    owners = [cve_id for cve_id, entry in catalog.entries.items()
              if entry.get("template_sha256") == DERIVED_SHA256]
    assert owners == [CVE_6340]
    assert catalog.lookup(OTHER_CVE)["template_sha256"] != DERIVED_SHA256
    assert catalog.lookup(OTHER_CVE)["template_path"] is not None
    for cve_id, entry in catalog.entries.items():
        if cve_id == CVE_6340:
            continue
        assert "CVE-2019-6340-hal.yaml" not in str(entry.get("template_path") or ""), cve_id


# --------------------------------------------------------------------------- #
# (c) the matcher: the measured 500 + id line only
# --------------------------------------------------------------------------- #
def test_d_the_matcher_accepts_the_measured_500_id_line():
    document = _document()
    result = _native(document, status=500, body=ID_OUTPUT + "\n")
    assert result["matched"] is True
    assert result["branch"] == "word:pass,status:pass"
    # the 8.6.9 body wraps the id output in Drupal's error page
    noisy = ("The website encountered an unexpected error. Please try again later.\n"
             + ID_OUTPUT + "\n")
    assert _native(document, status=500, body=noisy)["matched"] is True
    # root is a legitimate `id` output too (not hard-coded to www-data)
    assert _native(document, status=500,
                   body="uid=0(root) gid=0(root) groups=0(root)")["matched"] is True


def test_d2_the_status_and_the_id_line_are_both_required():
    """Lab-measured negatives: 200 (old matcher), generic 500, 406, empty body."""
    document = _document()
    for label, (status, body) in {
        # the D-109 matcher's status: the deployment answers 500, so 200+id is not
        # this signature and must not be turned into a match
        "200-with-id": (200, ID_OUTPUT),
        "format-negotiation-406": (406, ERROR_406_BODY),
        "406-with-id-text": (406, ID_OUTPUT),
        "500-generic-fixed-8610": (500, GENERIC_500_BODY),
        "500-without-id-line": (500, "uid= is only a word"),
        "empty-500": (500, ""),
        "401-unauth": (401, "access denied"),
        "403-forbidden": (403, "access denied"),
    }.items():
        assert _native(document, status=status, body=body)["matched"] is False, label


def test_d3_the_contract_witness_matches_the_same_signature_only():
    contracts = load_nuclei_contracts()
    check = contracts[CHECK_6340]
    pattern = check["true_when"]["pattern"]
    excerpt_ok = f"HTTP/1.1 500 Internal Server Error\nContent-Type: text/html\n\n{ID_OUTPUT}\n"
    assert re.search(pattern, excerpt_ok, re.MULTILINE) is not None
    # the old 200 signature is not the measured one any more
    excerpt_200 = f"HTTP/1.1 200 OK\n\n{ID_OUTPUT}\n"
    assert re.search(pattern, excerpt_200, re.MULTILINE) is None
    # the 406 the stock template measures can never satisfy it
    excerpt_406 = ("HTTP/1.1 406 Not Acceptable\nContent-Type: text/html\n\n"
                   + ERROR_406_BODY + "\n")
    assert re.search(pattern, excerpt_406, re.MULTILINE) is None
    # nor can a generic 500 without the id line
    assert re.search(pattern, f"HTTP/1.1 500 Internal Server Error\n\n{GENERIC_500_BODY}\n",
                     re.MULTILINE) is None
    # a 500 without uid= is NOT swallowed as "ambiguous" either: the claim stays
    # Unknown via `otherwise`, so a fixed state can never be read as a positive
    ambiguity = check["ambiguity_when"]["pattern"]
    assert re.search(ambiguity, "HTTP/1.1 500 Internal Server Error\n\n" + GENERIC_500_BODY,
                     re.MULTILINE) is None
    assert re.search(ambiguity, excerpt_406, re.MULTILINE) is not None


# --------------------------------------------------------------------------- #
# (e) catalog + contract: derived pin, impact_confirmed, G7 still pending
# --------------------------------------------------------------------------- #
def test_e_the_catalog_entry_points_at_the_corrected_artifact():
    catalog = load_catalog()
    entry = catalog.lookup(CVE_6340)
    assert entry["status"] == "approved"
    assert entry["assertion"] == "impact_confirmed"
    assert entry["contract_check_id"] == CHECK_6340
    assert entry["template_id"] == CVE_6340
    assert entry["template_origin"] == "derived"
    assert entry["derived_of"] == CVE_6340
    assert entry["template_rel"] is None                # derived: no upstream path
    assert entry["template_path"].endswith("derived/CVE-2019-6340-hal.yaml")
    assert entry["template_sha256"] == DERIVED_SHA256
    assert "D-111" in entry["reason"] and "D-109" in entry["reason"]
    assert "COLLECTION" in entry["reason"]
    assert "500" in entry["reason"]

    pin = catalog.pin(CVE_6340)
    assert pin["ok"] is True, pin
    assert pin["sha256"] == DERIVED_SHA256
    assert pin["derived_of"] == CVE_6340
    assert catalog.template_path(CVE_6340) == DERIVED_6340

    # the catalog counts did not move: 6340 stays one of the 17 approved
    assert catalog.counts() == {"approved": 17, "out_of_scope": 2, "missing": 13}
    assert catalog.provenance()["pins"]["failed"] == []
    # the amendment marker records D-111 and the later D-114 addition (the D-087
    # freeze marker stays as it was; the entry's own HAL artifact is unchanged)
    provenance = catalog.provenance()
    assert provenance["frozen"] is True
    assert provenance["frozen_at"] == "2026-11-12"
    assert provenance["amended_at"] == "2026-11-26"
    assert "D-111" in provenance["amended_by"] and "D-114" in provenance["amended_by"]


def test_e2_the_contract_pins_the_corrected_artifact_and_keeps_impact_confirmed():
    contracts = load_nuclei_contracts()
    check = contracts[CHECK_6340]
    addition = contracts.probe_additions[CVE_6340][CHECK_6340]

    for view, assertion_key in ((check, "assertion"), (addition, "maps_to")):
        assert view[assertion_key] == "impact_confirmed"
        assert view["tool"]["template_id"] == CVE_6340
        assert view["tool"]["template_sha256"] == DERIVED_SHA256
        assert view["tool"]["template_rel"] is None
        assert view["derived_of"] == CVE_6340
        # one-sided: a no-match is Unknown of this check, never False / Not Applicable
        assert view["false_when"] is None
        assert view["otherwise"] == "Unknown"
        assert "derived/CVE-2019-6340-hal.yaml" in view["contract_ref"]
        assert "dispatch time" in view["contract_ref"]
        assert "500" in view["contract_ref"]
    # the request record: collection path, the two format headers, no credential
    for request in (addition["request"], addition["requests"][0]):
        assert request["method"] == "POST"
        assert request["path"] == REQUEST_PATH
        assert request["headers"] == ["Content-Type: application/hal+json",
                                      "Accept: application/hal+json"]
        assert request["body_sha256"] is None          # embeds {{BaseURL}} -> per origin
        assert request["body_template_sha256"] == BODY_TEMPLATE_SHA256
        assert request["body_bytes"] == BODY_BYTES
        assert "{{BaseURL}}" in request["body_note"]
        assert not any("Authorization" in header for header in request["headers"])
    assert addition["template_origin"] == "derived"

    # no other check's assertion or pin moved
    others = {key: value.get("assertion") for key, value in contracts.items()
              if key != CHECK_6340}
    assert others["nuclei_2021_41773"] == "impact_confirmed"
    assert others["nuclei_2023_6553"] == "impact_confirmed"
    assert others["nuclei_24917"] == "p_secret_login_configured"


def test_e3_the_measurement_promoted_g7_and_only_6340_moved():
    contracts = load_nuclei_contracts()
    check = contracts[CHECK_6340]
    addition = contracts.probe_additions[CVE_6340][CHECK_6340]
    # D-104/D-105 protocol, GĐ4 P4 (2026-11-26): promoted pending -> verified on the
    # measured affected-match / no-match pair for THIS artifact.
    assert addition["validation_status"] == "verified"
    note = addition["validation_note"]
    assert "D-104" in note and "D-105" in note
    assert "7fq" in note and "9j6" in note and "gc9" in note and "dnw" in note
    assert "8.6.9" in note and "8.6.10" in note
    assert "406" in note and "500" in note
    assert "uid=33(www-data)" in note
    # the caveats travel with the promotion (throttle re-run + the one deviation)
    assert "flood" in note and "403" in note
    assert "deviation" in note.lower() or "not snapshotted" in note
    refs = addition["artifact_refs"]
    assert len(refs) == 4
    for ref in refs:
        assert (REPO / ref).is_file(), ref
        assert "targeted-gd4-p4-2026-11-25/raw/" in ref
    # only the status/note/refs moved: the executable shape is untouched
    assert addition["true_when"] == check["true_when"]
    assert addition["maps_to"] == "impact_confirmed"
    # no other check's G7 status moved by this phase
    others = {cid: spec.get("validation_status")
              for per_cve in contracts.probe_additions.values()
              for cid, spec in per_cve.items() if cid != CHECK_6340}
    assert others["nuclei_2020_25213"] == "pending"
    assert others["nuclei_2021_41773"] == "pending"
    assert others["nuclei_2023_6553"] == "verified"


# --------------------------------------------------------------------------- #
# (f) the RCE scope stays minimal: one fixed `id`, no shell / CGI / webshell
# --------------------------------------------------------------------------- #
def test_f_the_request_carries_no_shell_cgi_or_variable_command():
    document = _document()
    request = _request(document)
    body = request["body"]
    for token in ("/bin/sh", "/bin/bash", "/cgi-bin/", "sh -c"):
        assert token not in body, token
        assert token not in json.dumps(request["path"]), token
    for token in ("shell_exec", "passthru", "popen", "proc_open", "eval(",
                  "assert(", "whoami", "cat /", "base64_decode"):
        assert token not in body, token
    # exactly one command primitive: system() with the literal "id"
    assert body.count(SYSTEM_TOKEN) == 1
    assert body.count(ID_TOKEN) == 1
    # exactly one request, no raw/flow/payloads
    assert len(document["http"]) == 1
    assert "raw" not in request and "flow" not in document and "payloads" not in request


def test_f2_a_shell_bearing_variant_is_refused_even_at_the_admitted_sha():
    """The sha pin fixes the payload; the gate still refuses a shell in the body."""
    document = _document()
    body = _request(document)["body"]
    mutated = _with_body(document, body.replace(SYSTEM_TOKEN, 's:6:\\"/bin/sh\\"'))
    assert mutated["http"][0]["body"] != body
    result = validate_pinned_stock_artifact(mutated, cve_id=CVE_6340,
                                           artifact_sha256=DERIVED_SHA256)
    assert result["ok"] is False
    assert result["requests"][0]["allowed"] is False
    assert "shell invocation" in result["requests"][0]["blocked_reason"]
    # a variant that adds a second command through the same gadget is refused too
    mutated = _with_body(document, body.replace(ID_TOKEN, 's:10:\\"/bin/bash\\"'))
    result = validate_pinned_stock_artifact(mutated, cve_id=CVE_6340,
                                            artifact_sha256=DERIVED_SHA256)
    assert result["requests"][0]["allowed"] is False
