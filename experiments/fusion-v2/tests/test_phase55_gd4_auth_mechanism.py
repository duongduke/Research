"""Phase 55 — GĐ4 / D-110 + D-111: the authenticated-observation **mechanism**.

D-110 (ACCEPTED 2026-11-25) opens a second access-model arm: the scanner may
attach a **lab-provisioned** credential to a probe so an authentication-gated
precondition becomes observable.  It does not log in, create an account or
escalate a role, and the credential value never reaches a record, a provenance
block, an excerpt or a raw artifact.  D-111 fixes the implementation scope.

P1 (this file) is **mechanism only**.  No probe request/interpret for 29447 /
8942 / 7602 exists yet (it waits for the lab control capture, P2) and the
6340 derived impact template is not touched (P2 still has to confirm the exact
request).  What is proved here, offline and with ``FakeTransport`` only:

1. **Credential resolver** (``runtime.auth_secrets``) — the registry holds
   references (``role -> {kind, ref_name}``), the value lives in a gitignored
   secret file, a malformed/missing store fails closed, and the only facts a
   caller may record are ``{role, kind, ref_name}``.
2. **Auth layer** (``config/auth-probes-d110.json``, a separate layer like the
   D-089 post pins) — the pinned live contract (v7 ``82f7f7e7…``) and the frozen
   mapping (byte-identical at its P1 pin; GĐ4 P3 later amended it under D-105 and
   archived the bytes) stay separate; the layer declares a **role only**.
3. **Admission** (``runtime.auth_admission``) — loopback (resolved) + role in the
   store + CVE allowlisted + the arm's method; a read-only GET goes through the
   existing request policy, the single state-changing POST needs the exact
   ``STATE_CHANGING_PROBE_ALLOWANCE`` entry plus the D-092 §7 restore obligation.
   Every refusal happens **before** a socket is opened and is never downgraded to
   an unauthenticated request.
4. **No leak** — the header is attached with the right name/value, and the value
   appears in no record, no provenance and no raw artifact (the raw request
   header is redacted before the artifact is hashed).
5. **Mutation sensitivity** — the reference-only projection and the admission
   call are load-bearing: the tests that fail when they are removed are named in
   ``NOTE-d111-gd4-auth-mechanism-2026-11-25.md`` (mutations are executed by hand,
   not by the suite, so the suite never edits its own source).
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from pathlib import Path

import pytest

import runtime.state_changing as state_changing
from adapters.live import (
    AUTH_PROBES_PATH,
    AUTH_PROBES_SCHEMA,
    FORBIDDEN_AUTH_HEADERS,
    LIVE_CONTRACTS_PATH,
    LiveAdapter,
    LiveContracts,
    load_auth_probes,
    load_live_contracts,
)
from runtime.auth_admission import (
    AUTH_PROBE_ALLOWANCE,
    auth_probe_allowance,
    auth_probe_authorizes,
    auth_probe_cves,
)
from runtime.auth_secrets import (
    AUTH_SECRETS_SCHEMA,
    KIND_HEADERS,
    auth_header_pair,
    auth_provenance,
    describe_registry,
    load_auth_registry,
    resolve_credential,
)
from runtime.policy import wire_body
from runtime.raw_manifest import RawManifest
from runtime.transport import FakeTransport

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

LIVE_CONTRACTS_SHA256 = "82f7f7e74c995ee26db1f2ad92da12d0286f50203351aac82e04d370734261bd"
MAPPING_SHA256 = "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d"
MAPPING = REPO / "notes" / "collector-mapping-30cve.md"

BASE = "http://127.0.0.1:8901"
INGRESS = "http://case-x.lab.test:18080"

CASE_29447 = "CVE-2021-29447__vuln"
CASE_6340 = "CVE-2019-6340__rest_on_869"
CASE_3440 = "CVE-2015-3440__vuln"
CASE_41773 = "CVE-2021-41773__weakened_249"

#: A distinctive value the leak tests search for in every artifact.
SECRET_COOKIE = "wordpress_logged_in_9f3c=probe%7C1700000000%7Cdeadbeefcafe"
SECRET_USER = "rqadmin"
SECRET_PASSWORD = "Zx9-not-a-real-lab-secret"
SECRET_BASIC_TOKEN = base64.b64encode(
    f"{SECRET_USER}:{SECRET_PASSWORD}".encode("utf-8")).decode("ascii")
SECRET_BASIC_HEADER = f"Basic {SECRET_BASIC_TOKEN}"
#: The second header of the author role (lab preflight 2026-11-25: cookie-only
#: `users/me` answers 401; the session also needs its REST nonce).
SECRET_NONCE = "a1b2c3d4e5f60718"
NONCE_HEADER = "X-WP-Nonce"
NONCE_REF = "wp_author_nonce.txt"

#: The 29447 GĐ4-A capability probe (D-111 §4.1).  P1 does **not** ship it — the
#: lab control (author / subscriber / unauth) comes first — so the tests build the
#: binding on a synthetic addition that mirrors the planned request exactly.
PROBE_29447 = "probe_author_upload"
REQUEST_29447 = {
    "method": "GET",
    "path": "/wp-json/wp/v2/users/me?context=edit",
    "headers": ["Accept: application/json"],
}
RESPONSE_29447_AUTHOR = {
    "status": 200,
    "reason": "OK",
    "headers": {"Content-Type": "application/json", "Content-Length": "58"},
    "body": b'{"id":7,"username":"author7","capabilities":{"upload_files":true}}',
}

#: The 6340 GĐ4-B impact shape (D-111 §4).  The real request waits for the lab;
#: the test only exercises the mechanism: an exact, sha-pinned POST body + role +
#: restore obligation.  Lab preflight 2026-11-25 measured the real signal as
#: **HTTP 500 + `uid=`** (8.6.9), generic 500 without `uid=` (8.6.10) and 406
#: (both off) — not a 200.
PROBE_6340 = "probe_9181_impact_synthetic"
BODY_6340 = (
    '{"_links":{"type":{"href":"http://example.invalid/rest/type/node/article"}},'
    '"title":[{"value":"rq-c1"}],"field_link":[{"uri":"internal:/"}]}'
)
RESPONSE_6340 = {"status": 500, "reason": "Internal Server Error",
                 "headers": {"Content-Type": "text/html", "Content-Length": "34"},
                 "body": b'<h1>uid=33(www-data) gid=33</h1>'}


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _registry(tmp_path: Path, roles: dict) -> dict:
    path = tmp_path / "auth-secrets.json"
    path.write_text(json.dumps({"schema": AUTH_SECRETS_SCHEMA, "roles": roles}),
                    encoding="utf-8")
    return load_auth_registry(path)


def _store(tmp_path: Path, files: dict) -> Path:
    directory = tmp_path / "secrets"
    directory.mkdir(parents=True, exist_ok=True)
    for name, value in files.items():
        (directory / name).write_text(value, encoding="utf-8")
    return directory


def _contracts(services, *, additions=None, auth=None) -> LiveContracts:
    """A copy of the **real** live contract plus the test's own bindings."""
    base = services.live_contracts
    adds = copy.deepcopy(base.probe_additions)
    for cve_id, per_probe in (additions or {}).items():
        adds.setdefault(cve_id, {}).update(copy.deepcopy(per_probe))
    layer = dict(base.auth)
    layer.update(auth or {})
    return LiveContracts(
        checks=dict(base),
        meta=dict(base.meta),
        request_overrides=base.request_overrides,
        probe_additions=adds,
        body_required=base.body_required,
        post_pins=base.post_pins,
        post_pins_meta=base.post_pins_meta,
        auth=layer,
        auth_meta=base.auth_meta,
    )


def _adapter(services, tmp_path, *, contracts=None, case_id=CASE_29447, base=BASE,
             transport=None, registry=None, secret_directory=None, resolver=None,
             response=None):
    adapter = LiveAdapter(
        bridge=services.bridge,
        knowledge=services.knowledge,
        transport=(transport if transport is not None
                   else FakeTransport(default_response=response or RESPONSE_29447_AUTHOR)),
        target_config={case_id: {"base_url": base}},
        raw_dir=tmp_path / "raw",
        raw_manifest=RawManifest("phase55", repo_root=REPO),
        evidence_contracts=contracts if contracts is not None else services.live_contracts,
        repo_root=REPO,
        auth_registry=registry,
        auth_secret_directory=secret_directory,
        auth_resolver=resolver,
    )
    return adapter


def _assessment(services, case_id: str) -> str:
    assessment_id = services.bridge.assessment_id(case_id)
    assert assessment_id is not None, case_id
    return assessment_id


def _all_written_text(directory: Path) -> str:
    return "\n".join(path.read_text(encoding="utf-8", errors="replace")
                     for path in sorted(Path(directory).rglob("*")) if path.is_file())


def _author_store(tmp_path: Path, *, kind="cookie", value=SECRET_COOKIE,
                  ref_name="wp_author_session.txt", nonce=True):
    """The author role: cookie (+ the session nonce, as the lab measured it)."""
    spec = {"kind": kind, "ref_name": ref_name}
    files = {ref_name: value}
    if nonce:
        spec["extra_headers"] = [{"name": NONCE_HEADER, "ref_name": NONCE_REF}]
        files[NONCE_REF] = SECRET_NONCE
    registry = _registry(tmp_path, {"wp_author": spec})
    directory = _store(tmp_path, files)
    return registry, directory


# --------------------------------------------------------------------------- #
# 1. the credential resolver — references in, one value out, nothing recorded
# --------------------------------------------------------------------------- #
def test_the_shipped_registry_and_layer_carry_references_only():
    """The committed shapes: a role-only auth layer + a value-free example registry."""
    layer = load_auth_probes(AUTH_PROBES_PATH)
    assert layer["meta"]["schema"] == AUTH_PROBES_SCHEMA
    assert layer["meta"]["loaded"] is True
    # GĐ4 P3 filled the layer with the three authenticated probes; each names a role
    assert layer["meta"]["n_bindings"] == 3
    assert sorted(layer["auth"]) == [
        ("CVE-2018-7602", "probe_authenticated_session"),
        ("CVE-2019-8942", "probe_upload_capable_author"),
        ("CVE-2021-29447", "probe_author_upload"),
    ]
    for spec in layer["auth"].values():
        assert set(spec) == {"role", "note"}
        assert spec["role"] in {"wp_author", "drupal_uid1_cookie"}
    document = json.loads(AUTH_PROBES_PATH.read_text(encoding="utf-8"))
    assert set(document) == {"schema", "decision", "note", "auth"}
    assert "D-110" in document["decision"]

    example = json.loads(
        (FUSION_ROOT / "config" / "auth-secrets.example.json").read_text(encoding="utf-8"))
    assert example["schema"] == AUTH_SECRETS_SCHEMA
    for role, spec in example["roles"].items():
        assert set(spec) <= {"kind", "ref_name", "extra_headers", "note"}
        assert spec["kind"] in KIND_HEADERS
        assert "/" not in spec["ref_name"]
        # an example must never carry a value-bearing key
        assert not (set(spec) & {"value", "password", "token", "secret", "header"})
        for extra in spec.get("extra_headers") or []:
            assert set(extra) <= {"name", "ref_name", "note"}
            assert "/" not in extra["ref_name"]
            assert not (set(extra) & {"value", "password", "token", "secret", "header"})
    # the measured WordPress case: the author role carries the session nonce too
    assert example["roles"]["wp_author"]["extra_headers"][0]["name"] == NONCE_HEADER


def test_the_pinned_live_contract_and_the_frozen_mapping_do_not_move():
    """The auth layer is a separate layer: both pinned anchors are untouched."""
    assert _sha256(LIVE_CONTRACTS_PATH) == LIVE_CONTRACTS_SHA256
    assert _sha256(MAPPING) == MAPPING_SHA256
    contracts = load_live_contracts()
    assert contracts.sha256 == LIVE_CONTRACTS_SHA256
    assert contracts.meta["version"] == "fusion-v2/evidence-contracts-live-7"
    assert contracts.meta["n_auth_probes"] == 3
    assert set(contracts.auth) == {("CVE-2021-29447", "probe_author_upload"),
                                   ("CVE-2019-8942", "probe_upload_capable_author"),
                                   ("CVE-2018-7602", "probe_authenticated_session")}
    assert contracts.meta["auth_probes"]["loaded"] is True
    # the layer is loaded *beside* the contract, never inside its checks
    document = json.loads(LIVE_CONTRACTS_PATH.read_text(encoding="utf-8"))
    assert set(document) == {"version", "notes", "checks", "body_required",
                             "request_overrides", "probe_additions"}
    assert "auth" not in document
    # and the historical revisions are still there, untouched
    assert _sha256(FUSION_ROOT / "config" / "evidence-contracts-live-v6.json") == (
        "12f1746fa843c9bb9aded45a546046614ef1677b72597153c0b655f8cbf1f94c")


def test_the_registry_meta_never_contains_a_secret(tmp_path):
    registry, directory = _author_store(tmp_path)
    meta = describe_registry(registry)
    assert meta["loaded"] is True and meta["n_roles"] == 1
    assert meta["roles"] == {"wp_author": {
        "kind": "cookie", "ref_name": "wp_author_session.txt",
        "extra_headers": [{"name": NONCE_HEADER, "ref_name": NONCE_REF}]}}
    blob = json.dumps(meta)
    assert SECRET_COOKIE not in blob and "deadbeefcafe" not in blob
    assert SECRET_NONCE not in blob
    # the value is read only when a caller actually resolves the role
    credential = resolve_credential("wp_author", registry=registry, directory=directory)
    assert credential["ok"] is True
    assert credential["header_name"] == "Cookie"
    assert credential["header_value"] == SECRET_COOKIE
    assert credential["headers"] == [{"name": "Cookie", "value": SECRET_COOKIE},
                                     {"name": NONCE_HEADER, "value": SECRET_NONCE}]
    # ... and even the resolved credential's *provenance* drops it again
    provenance = auth_provenance(credential)
    assert provenance == {"role": "wp_author", "kind": "cookie",
                          "ref_name": "wp_author_session.txt",
                          "extra_headers": [{"name": NONCE_HEADER,
                                             "ref_name": NONCE_REF}]}
    assert SECRET_COOKIE not in json.dumps(provenance)
    assert SECRET_NONCE not in json.dumps(provenance)


def test_a_missing_registry_is_not_an_error_and_resolves_nothing(tmp_path):
    missing = tmp_path / "nope.json"
    registry = load_auth_registry(missing)
    assert registry["roles"] == {}
    assert registry["meta"]["loaded"] is False
    credential = resolve_credential("wp_author", registry=registry, directory=tmp_path)
    assert credential == {"ok": False, "role": "wp_author", "reason": "role_not_in_store"}


def test_basic_credentials_must_be_a_base64_token_not_a_raw_password(tmp_path):
    """A store that holds `user:password` is rejected, not sent malformed."""
    registry = _registry(tmp_path, {"drupal_admin_basic": {
        "kind": "basic", "ref_name": "basic.txt"}})
    raw = _store(tmp_path / "raw_store", {"basic.txt": f"{SECRET_USER}:{SECRET_PASSWORD}"})
    refused = resolve_credential("drupal_admin_basic", registry=registry, directory=raw)
    assert refused["ok"] is False and refused["reason"] == "secret_invalid"
    assert "value" not in refused and "header_value" not in refused

    good = _store(tmp_path / "good_store", {"basic.txt": SECRET_BASIC_TOKEN})
    credential = resolve_credential("drupal_admin_basic", registry=registry, directory=good)
    assert credential["ok"] is True
    assert credential["header_name"] == "Authorization"
    assert credential["header_value"] == SECRET_BASIC_HEADER
    assert auth_header_pair(credential) == ("Authorization", SECRET_BASIC_HEADER)


def test_the_store_fails_closed_for_every_unusable_value(tmp_path):
    cases = {
        "secret_file_missing": None,
        "secret_empty": "   ",
        "secret_multiline": f"{SECRET_COOKIE}\r\nX-Injected: 1",
        "secret_invalid": "not-a-cookie-just-text",
    }
    for reason, value in cases.items():
        directory = tmp_path / reason
        directory.mkdir()
        if value is not None:
            (directory / "wp_author_session.txt").write_text(value, encoding="utf-8")
        registry = _registry(directory, {"wp_author": {
            "kind": "cookie", "ref_name": "wp_author_session.txt"}})
        credential = resolve_credential("wp_author", registry=registry, directory=directory)
        assert credential["ok"] is False, reason
        assert credential["reason"] == reason, (reason, credential)
        assert "value" not in credential


def test_a_role_can_carry_a_second_header_like_the_wp_nonce(tmp_path):
    """Lab preflight 2026-11-25: cookie-only `users/me` → 401; the session nonce is needed."""
    registry, directory = _author_store(tmp_path)
    credential = resolve_credential("wp_author", registry=registry, directory=directory)
    assert credential["ok"] is True
    assert [pair["name"] for pair in credential["headers"]] == ["Cookie", NONCE_HEADER]
    assert credential["extra_headers"] == [{"name": NONCE_HEADER, "ref_name": NONCE_REF}]
    assert SECRET_NONCE not in json.dumps(auth_provenance(credential))
    assert SECRET_NONCE not in json.dumps(describe_registry(registry))


def test_a_missing_or_reserved_extra_header_fails_closed(tmp_path):
    # (a) the nonce file is absent: the whole credential is unusable
    registry = _registry(tmp_path, {"wp_author": {
        "kind": "cookie", "ref_name": "wp_author_session.txt",
        "extra_headers": [{"name": NONCE_HEADER, "ref_name": NONCE_REF}]}})
    directory = _store(tmp_path, {"wp_author_session.txt": SECRET_COOKIE})
    refused = resolve_credential("wp_author", registry=registry, directory=directory)
    assert refused["ok"] is False
    assert refused["reason"] == f"extra_header:{NONCE_HEADER}:secret_file_missing"
    assert SECRET_COOKIE not in json.dumps(refused)

    # (b) a reserved header name cannot be store-driven
    def rejects(name, needle):
        path = tmp_path / f"reserved-{abs(hash(name))}.json"
        path.write_text(json.dumps({"schema": AUTH_SECRETS_SCHEMA, "roles": {
            "wp_author": {"kind": "cookie", "ref_name": "a.txt",
                          "extra_headers": [{"name": name, "ref_name": "b.txt"}]}}}),
            encoding="utf-8")
        with pytest.raises(ValueError, match=needle):
            load_auth_registry(path)

    for name in ("Host", "Content-Length", "Transfer-Encoding", "Authorization",
                 "Cookie", "X-Forwarded-For", "Content-Type"):
        rejects(name, "reserved")
    # a duplicate of the primary header is refused too
    rejects("cookie", "reserved")
    # and a non-token name
    path = tmp_path / "bad-name.json"
    path.write_text(json.dumps({"schema": AUTH_SECRETS_SCHEMA, "roles": {
        "wp_author": {"kind": "cookie", "ref_name": "a.txt",
                      "extra_headers": [{"name": "X WP", "ref_name": "b.txt"}]}}}),
        encoding="utf-8")
    with pytest.raises(ValueError, match="HTTP token"):
        load_auth_registry(path)


def test_the_registry_rejects_unsafe_shapes(tmp_path):
    def rejects(document, needle):
        path = tmp_path / f"bad-{abs(hash(needle))}.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        with pytest.raises(ValueError, match=needle):
            load_auth_registry(path)

    rejects({"schema": "wrong", "roles": {}}, "schema")
    rejects({"schema": AUTH_SECRETS_SCHEMA, "roles": {"Has Space": {}}}, "role id")
    rejects({"schema": AUTH_SECRETS_SCHEMA, "roles": {
        "wp_author": {"kind": "bearer", "ref_name": "a.txt"}}}, "kind")
    rejects({"schema": AUTH_SECRETS_SCHEMA, "roles": {
        "wp_author": {"kind": "cookie", "ref_name": "../escape.txt"}}}, "ref_name")
    rejects({"schema": AUTH_SECRETS_SCHEMA, "roles": {
        "wp_author": {"kind": "cookie", "ref_name": "a.txt", "value": "x"}}}, "unknown key")
    rejects({"schema": AUTH_SECRETS_SCHEMA, "roles": {}, "extra": 1}, "unknown key")
    # a kind can never pick an arbitrary header
    assert KIND_HEADERS == {"basic": "Authorization", "cookie": "Cookie"}


def test_the_environment_selects_the_store_and_there_is_no_fallback(tmp_path, monkeypatch):
    """Ruling 2026-11-25 #1: the value store is env-only; unset means fail closed."""
    from runtime import auth_secrets

    registry, directory = _author_store(tmp_path)
    monkeypatch.setenv("FUSION_V2_AUTH_SECRET_DIR", str(directory))
    credential = resolve_credential("wp_author", registry=registry)
    assert credential["ok"] is True and credential["header_value"] == SECRET_COOKIE
    assert auth_secrets.secret_dir() == directory

    monkeypatch.delenv("FUSION_V2_AUTH_SECRET_DIR", raising=False)
    # no workspace fallback: the resolver refuses and never reads from the repo
    assert auth_secrets.secret_dir() is None
    assert not hasattr(auth_secrets, "DEFAULT_AUTH_SECRET_DIR")
    refused = resolve_credential("wp_author", registry=registry)
    assert refused["ok"] is False and refused["reason"] == "secret_dir_unset"
    assert "value" not in refused


def test_the_auth_layer_rejects_a_duplicated_trust_boundary(tmp_path):
    def rejects(document, needle):
        path = tmp_path / f"layer-{abs(hash(needle))}.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        with pytest.raises(ValueError, match=needle):
            load_auth_probes(path)

    rejects({"schema": "wrong", "auth": {}}, "schema")
    rejects({"schema": AUTH_PROBES_SCHEMA, "auth": {}, "checks": {}}, "unknown key")
    rejects({"schema": AUTH_PROBES_SCHEMA, "auth": {"CVE-2021-29447": {
        "probe_author_upload": {"role": "wp_author", "kind": "cookie"}}}}, "unknown key")
    rejects({"schema": AUTH_PROBES_SCHEMA, "auth": {
        "CVE-2021-29447": {"probe_author_upload": {}}}}, "needs a role")


# --------------------------------------------------------------------------- #
# 2. the adapter — the header is attached, the value is nowhere
# --------------------------------------------------------------------------- #
def test_a_declared_cookie_is_attached_and_never_written_anywhere(services, tmp_path):
    registry, directory = _author_store(tmp_path)
    contracts = _contracts(
        services,
        additions={"CVE-2021-29447": {PROBE_29447: {
            "request": copy.deepcopy(REQUEST_29447),
            "maps_to": "p_author_upload",
            "validation_status": "pending"}}},
        auth={("CVE-2021-29447", PROBE_29447): {"role": "wp_author"}},
    )
    transport = FakeTransport(default_response=RESPONSE_29447_AUTHOR)
    adapter = _adapter(services, tmp_path, contracts=contracts, transport=transport,
                       registry=registry, secret_directory=directory)
    outcome = adapter.lookup(_assessment(services, CASE_29447), PROBE_29447)

    assert outcome["status"] == "ok", outcome
    assert len(transport.requests) == 1
    sent = transport.requests[0]
    assert sent["method"] == "GET"
    assert sent["url"] == f"{BASE}{REQUEST_29447['path']}"
    # both headers of the role: the session cookie and its REST nonce
    assert sent["headers"]["Cookie"] == SECRET_COOKIE
    assert sent["headers"][NONCE_HEADER] == SECRET_NONCE
    assert "Authorization" not in sent["headers"]

    record = outcome["records"][0]
    # the model-visible record carries the references, never a value
    assert record["auth"] == {
        "role": "wp_author", "kind": "cookie",
        "ref_name": "wp_author_session.txt",
        "extra_headers": [{"name": NONCE_HEADER, "ref_name": NONCE_REF}]}
    assert SECRET_COOKIE not in json.dumps(record)
    assert "deadbeefcafe" not in json.dumps(record)
    assert SECRET_NONCE not in json.dumps(record)

    provenance = adapter.provenance()
    block = provenance["auth"]
    assert block["credentials_recorded"] is False
    assert block["n_auth_probes"] == 1 and block["n_auth_attempts"] == 1
    assert block["probes"][0]["admitted"] is True
    assert block["probes"][0]["header_names"] == ["Cookie", NONCE_HEADER]
    assert block["probes"][0]["source"] == "auth_layer"
    assert block["store"]["n_roles"] == 1
    assert SECRET_COOKIE not in json.dumps(provenance)
    assert "deadbeefcafe" not in json.dumps(provenance)
    assert SECRET_NONCE not in json.dumps(provenance)
    # no case id leaks into the auth block (the rest of provenance has none either)
    assert CASE_29447 not in json.dumps(block)

    # the raw artifact holds the exchange, with every credential header redacted
    raw_text = _all_written_text(tmp_path / "raw")
    assert "'upload_files':true" in raw_text.replace('"', "'")
    assert "--- response ---" in raw_text
    assert SECRET_COOKIE not in raw_text
    assert "deadbeefcafe" not in raw_text
    assert SECRET_NONCE not in raw_text
    assert "Cookie: <redacted:D110>" in raw_text
    assert f"{NONCE_HEADER}: <redacted:D110>" in raw_text
    entry = adapter.excerpt_provenance()[0]
    assert entry["auth"]["ref_name"] == "wp_author_session.txt"
    assert entry["auth_header_names"] == ["Cookie", NONCE_HEADER]
    assert entry["auth_value_recorded"] is False
    assert SECRET_COOKIE not in json.dumps(entry) and SECRET_NONCE not in json.dumps(entry)


def test_a_rest_route_probe_path_is_sent_verbatim(services, tmp_path):
    """Lab preflight: plain permalinks need `?rest_route=` (literal `/wp-json` → 301).

    The mechanism is path-agnostic — it never rewrites or assumes `/wp-json` — so
    the probe's exact request is what goes on the wire.  The probe *definition*
    for 29447 is P1b; this pins the mechanism's neutrality.
    """
    registry, directory = _author_store(tmp_path)
    rest_route = "/?rest_route=/wp/v2/users/me&context=edit"
    contracts = _contracts(
        services,
        additions={"CVE-2021-29447": {PROBE_29447: {
            "request": {"method": "GET", "path": rest_route,
                        "headers": ["Accept: application/json"]},
            "maps_to": "p_author_upload",
            "validation_status": "pending"}}},
        auth={("CVE-2021-29447", PROBE_29447): {"role": "wp_author"}},
    )
    transport = FakeTransport(default_response=RESPONSE_29447_AUTHOR)
    adapter = _adapter(services, tmp_path, contracts=contracts, transport=transport,
                       registry=registry, secret_directory=directory)
    outcome = adapter.lookup(_assessment(services, CASE_29447), PROBE_29447)
    assert outcome["status"] == "ok", outcome
    assert transport.requests[0]["url"] == f"{BASE}{rest_route}"
    assert transport.requests[0]["headers"][NONCE_HEADER] == SECRET_NONCE
    # the mechanism is path-agnostic: no rewriting, no assumed product path
    assert transport.requests[0]["method"] == "GET"
    assert transport.request_count() == 1


def test_a_contract_declaring_the_extra_header_is_refused(services, tmp_path):
    """A nonce pasted into a contract is the same violation as a pasted cookie."""
    registry, directory = _author_store(tmp_path)
    contracts = _contracts(
        services,
        additions={"CVE-2021-29447": {PROBE_29447: {
            "request": {"method": "GET", "path": "/?rest_route=/wp/v2/users/me&context=edit",
                        "headers": [f"{NONCE_HEADER}: {SECRET_NONCE}"]},
            "maps_to": "p_author_upload",
            "validation_status": "pending"}}},
        auth={("CVE-2021-29447", PROBE_29447): {"role": "wp_author"}},
    )
    transport = FakeTransport(default_response=RESPONSE_29447_AUTHOR)
    adapter = _adapter(services, tmp_path, contracts=contracts, transport=transport,
                       registry=registry, secret_directory=directory)
    outcome = adapter.lookup(_assessment(services, CASE_29447), PROBE_29447)
    assert outcome["status"] == "unavailable"
    assert "auth_header_in_contract" in outcome["reason"]
    assert transport.request_count() == 0


def test_a_declared_basic_credential_uses_the_authorization_header(services, tmp_path):
    registry = _registry(tmp_path, {"drupal_admin_basic": {
        "kind": "basic", "ref_name": "basic.txt"}})
    directory = _store(tmp_path, {"basic.txt": SECRET_BASIC_TOKEN})
    contracts = _contracts(
        services,
        additions={"CVE-2019-6340": {PROBE_6340: {
            "request": {"method": "POST", "path": "/node?_format=hal_json",
                        "headers": ["Content-Type: application/hal+json",
                                    "Accept: application/hal+json"],
                        "body": BODY_6340},
            "maps_to": "p_jsonapi_route_on",
            "validation_status": "pending"}}},
        auth={("CVE-2019-6340", PROBE_6340): {"role": "drupal_admin_basic"}},
    )
    allowance = {
        "CVE-2019-6340": {PROBE_6340: {
            "cve_id": "CVE-2019-6340",
            "check_id": PROBE_6340,
            "condition": "p_jsonapi_route_on",
            "methods": ("POST",),
            "path": "/node?_format=hal_json",
            "body_sha256": hashlib.sha256(wire_body(BODY_6340)).hexdigest(),
            "body_bytes": len(wire_body(BODY_6340)),
            "access_model": "auth",
            "loopback_only": True,
            "state_changing": True,
            "max_requests": 1,
            "auth": {"role": "drupal_admin_basic", "kind": "basic"},
            "restore": {"required": True, "kind": "lab-noop-synthetic",
                        "note": "synthetic mechanism fixture (P1): no real 6340 body"},
        }},
    }
    transport = FakeTransport(default_response=RESPONSE_6340)
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setitem(state_changing.STATE_CHANGING_PROBE_ALLOWANCE,
                        "CVE-2019-6340", allowance["CVE-2019-6340"])
    try:
        adapter = _adapter(services, tmp_path, contracts=contracts, case_id=CASE_6340,
                           transport=transport, registry=registry,
                           secret_directory=directory)
        outcome = adapter.lookup(_assessment(services, CASE_6340), PROBE_6340)
        assert outcome["status"] == "ok", outcome
        sent = transport.requests[0]
        assert sent["method"] == "POST"
        assert sent["url"] == f"{BASE}/node?_format=hal_json"
        assert sent["headers"]["Authorization"] == SECRET_BASIC_HEADER
        assert sent["body"] == BODY_6340
        # one attempt per assessment: a second call is refused before a socket
        second = adapter.lookup(_assessment(services, CASE_6340), PROBE_6340)
        assert second["status"] == "unavailable"
        assert "state_change_already_executed" in second["reason"]
        assert len(transport.requests) == 1
    finally:
        monkeypatch.undo()

    # the restore obligation and the auth reference are recorded; the value is not
    provenance = adapter.provenance()
    assert provenance["state_changes"]["n"] == 1
    assert provenance["state_changes"]["restore_required"] is True
    entry = provenance["state_changes"]["entries"][0]
    assert entry["wire_body_sha256"] == hashlib.sha256(wire_body(BODY_6340)).hexdigest()
    assert entry["auth"]["role"] == "drupal_admin_basic"
    assert SECRET_BASIC_TOKEN not in json.dumps(provenance)
    assert SECRET_PASSWORD not in json.dumps(provenance)
    raw_text = _all_written_text(tmp_path / "raw")
    # the Authorization header is scrubbed by policy (`authorization:` →
    # `<redacted>`), so the credential line survives only as a redacted pair
    assert "<redacted>: <redacted>" in raw_text
    assert SECRET_BASIC_TOKEN not in raw_text and SECRET_PASSWORD not in raw_text


def test_a_probe_without_a_declaration_stays_unauthenticated(services, tmp_path):
    """The store is irrelevant: the layer decides, and it declares nothing."""
    registry, directory = _author_store(tmp_path)
    transport = FakeTransport(default_response=RESPONSE_29447_AUTHOR)
    adapter = _adapter(services, tmp_path, transport=transport,
                       registry=registry, secret_directory=directory)
    outcome = adapter.lookup(_assessment(services, CASE_29447), "observe_wp_generator")
    # 29447 has no version probe in the mapping; use the 41773 server header one
    if outcome["status"] != "ok":
        adapter = _adapter(services, tmp_path, case_id=CASE_41773, transport=transport,
                           registry=registry, secret_directory=directory)
        outcome = adapter.lookup(_assessment(services, CASE_41773), "observe_server_header")
    assert outcome["status"] == "ok", outcome
    assert all("Cookie" not in request["headers"] and
               "Authorization" not in request["headers"] and
               NONCE_HEADER not in request["headers"]
               for request in transport.requests)
    assert "auth" not in outcome["records"][0]
    assert adapter.provenance()["auth"]["n_auth_attempts"] == 0


def test_a_credential_header_inside_a_contract_is_refused(services, tmp_path):
    """A contract may not hard-code a credential (it would live on disk + in git)."""
    registry, directory = _author_store(tmp_path)
    contracts = _contracts(
        services,
        additions={"CVE-2021-29447": {PROBE_29447: {
            "request": {"method": "GET",
                        "path": "/wp-json/wp/v2/users/me?context=edit",
                        "headers": ["Accept: application/json",
                                    f"Cookie: {SECRET_COOKIE}"]},
            "maps_to": "p_author_upload",
            "validation_status": "pending"}}},
        auth={("CVE-2021-29447", PROBE_29447): {"role": "wp_author"}},
    )
    transport = FakeTransport(default_response=RESPONSE_29447_AUTHOR)
    adapter = _adapter(services, tmp_path, contracts=contracts, transport=transport,
                       registry=registry, secret_directory=directory)
    outcome = adapter.lookup(_assessment(services, CASE_29447), PROBE_29447)
    assert outcome["status"] == "unavailable"
    assert "auth_header_in_contract" in outcome["reason"]
    assert transport.request_count() == 0
    assert FORBIDDEN_AUTH_HEADERS == {"authorization", "proxy-authorization", "cookie"}


# --------------------------------------------------------------------------- #
# 3. the admission matrix — every refusal happens before a socket is opened
# --------------------------------------------------------------------------- #
def _auth_contracts(services):
    return _contracts(
        services,
        additions={"CVE-2021-29447": {PROBE_29447: {
            "request": copy.deepcopy(REQUEST_29447),
            "maps_to": "p_author_upload",
            "validation_status": "pending"}}},
        auth={("CVE-2021-29447", PROBE_29447): {"role": "wp_author"}},
    )


def test_admission_refuses_a_cve_outside_the_four(services, tmp_path):
    registry, directory = _author_store(tmp_path)
    # the same binding, but declared for a CVE D-110 does not name
    contracts = _contracts(
        services,
        additions={"CVE-2015-3440": {PROBE_29447: {
            "request": copy.deepcopy(REQUEST_29447),
            "maps_to": "p_comments_open_on_post",
            "validation_status": "pending"}}},
        auth={("CVE-2015-3440", PROBE_29447): {"role": "wp_author"}},
    )
    transport = FakeTransport(default_response=RESPONSE_29447_AUTHOR)
    adapter = _adapter(services, tmp_path, contracts=contracts, case_id=CASE_3440,
                       transport=transport, registry=registry,
                       secret_directory=directory)
    outcome = adapter.lookup(_assessment(services, CASE_3440), PROBE_29447)
    assert outcome["status"] == "unavailable"
    assert "auth_not_admitted: cve_not_allowlisted" in outcome["reason"]
    assert transport.request_count() == 0
    assert adapter.failures[-1]["stage"] == "policy"
    assert auth_probe_cves() == ("CVE-2018-7602", "CVE-2019-6340",
                                 "CVE-2019-8942", "CVE-2021-29447")


def test_admission_refuses_a_role_that_the_store_does_not_have(services, tmp_path):
    registry, directory = _author_store(tmp_path)     # has wp_author only
    contracts = _contracts(
        services,
        additions={"CVE-2019-8942": {PROBE_29447: {
            "request": copy.deepcopy(REQUEST_29447),
            "maps_to": "p_upload_capable_author",
            "validation_status": "pending"}}},
        auth={("CVE-2019-8942", PROBE_29447): {"role": "wp_subscriber"}},
    )
    transport = FakeTransport(default_response=RESPONSE_29447_AUTHOR)
    adapter = _adapter(services, tmp_path, contracts=contracts,
                       case_id="CVE-2019-8942__vuln", transport=transport,
                       registry=registry, secret_directory=directory)
    outcome = adapter.lookup(_assessment(services, "CVE-2019-8942__vuln"), PROBE_29447)
    assert outcome["status"] == "unavailable"
    assert "auth_not_admitted: auth_not_available:role_not_in_store" in outcome["reason"]
    assert transport.request_count() == 0


def test_admission_refuses_a_missing_store_without_crashing(services, tmp_path):
    """No injected registry: the real (absent) gitignored store is read → refuse."""
    transport = FakeTransport(default_response=RESPONSE_29447_AUTHOR)
    adapter = _adapter(services, tmp_path, contracts=_auth_contracts(services),
                       transport=transport)          # registry=None, dir=None
    outcome = adapter.lookup(_assessment(services, CASE_29447), PROBE_29447)
    assert outcome["status"] == "unavailable"
    assert "auth_not_available:" in outcome["reason"]
    assert transport.request_count() == 0


def test_admission_refuses_a_missing_secret_file(services, tmp_path):
    registry = _registry(tmp_path, {"wp_author": {
        "kind": "cookie", "ref_name": "wp_author_session.txt"}})
    empty_store = tmp_path / "empty"
    empty_store.mkdir()
    transport = FakeTransport(default_response=RESPONSE_29447_AUTHOR)
    adapter = _adapter(services, tmp_path, contracts=_auth_contracts(services),
                       transport=transport, registry=registry,
                       secret_directory=empty_store)
    outcome = adapter.lookup(_assessment(services, CASE_29447), PROBE_29447)
    assert outcome["status"] == "unavailable"
    assert "auth_not_available:secret_file_missing" in outcome["reason"]
    assert transport.request_count() == 0


def test_a_probe_that_declares_auth_without_a_loaded_layer_is_refused(services, tmp_path):
    """Ruling #4: never a silent downgrade when the binding file did not load."""
    registry, directory = _author_store(tmp_path)
    base = services.live_contracts
    contracts = LiveContracts(
        checks=dict(base), meta=dict(base.meta),
        request_overrides=base.request_overrides,
        probe_additions={"CVE-2021-29447": {PROBE_29447: {
            "request": copy.deepcopy(REQUEST_29447),
            "maps_to": "p_author_upload",
            "validation_status": "pending",
            # the declaration travels with the probe (an addition), while the
            # layer itself did not load (e.g. the file was not synced to the scanner)
            "auth": {"role": "wp_author"}}}},
        body_required=base.body_required,
        post_pins=base.post_pins, post_pins_meta=base.post_pins_meta,
        auth={}, auth_meta={"loaded": False, "n_bindings": 0},
    )
    transport = FakeTransport(default_response=RESPONSE_29447_AUTHOR)
    adapter = _adapter(services, tmp_path, contracts=contracts, transport=transport,
                       registry=registry, secret_directory=directory)
    outcome = adapter.lookup(_assessment(services, CASE_29447), PROBE_29447)
    assert outcome["status"] == "unavailable"
    assert "auth_not_admitted: layer_missing" in outcome["reason"]
    assert transport.request_count() == 0


def test_an_unset_secret_directory_fails_closed_through_the_adapter(
        services, tmp_path, monkeypatch):
    """Ruling #1: the store is env-only; unset is a refusal, not a workspace read."""
    registry, _directory = _author_store(tmp_path)
    monkeypatch.delenv("FUSION_V2_AUTH_SECRET_DIR", raising=False)
    transport = FakeTransport(default_response=RESPONSE_29447_AUTHOR)
    adapter = _adapter(services, tmp_path, contracts=_auth_contracts(services),
                       transport=transport, registry=registry)   # no explicit dir
    outcome = adapter.lookup(_assessment(services, CASE_29447), PROBE_29447)
    assert outcome["status"] == "unavailable"
    assert "auth_not_admitted: auth_not_available:secret_dir_unset" in outcome["reason"]
    assert transport.request_count() == 0


def test_admission_refuses_a_non_loopback_origin(services, tmp_path):
    registry, directory = _author_store(tmp_path)
    transport = FakeTransport(default_response=RESPONSE_29447_AUTHOR)
    adapter = _adapter(services, tmp_path, contracts=_auth_contracts(services),
                       transport=transport, registry=registry,
                       secret_directory=directory,
                       base="http://192.0.2.10:8901")
    outcome = adapter.lookup(_assessment(services, CASE_29447), PROBE_29447)
    assert outcome["status"] == "unavailable"
    assert "auth_not_admitted: origin_not_loopback" in outcome["reason"]
    assert transport.request_count() == 0


def test_admission_accepts_the_ingress_host_only_when_it_resolves_to_loopback(
        services, tmp_path, monkeypatch):
    registry, directory = _author_store(tmp_path)
    monkeypatch.setenv("FUSION_V2_INGRESS_ORIGINS", INGRESS)

    def loopback_resolver(host, port=None):
        assert host == "case-x.lab.test"
        return ["127.0.0.1"]

    transport = FakeTransport(default_response=RESPONSE_29447_AUTHOR)
    adapter = _adapter(services, tmp_path, contracts=_auth_contracts(services),
                       transport=transport, registry=registry,
                       secret_directory=directory, base=INGRESS,
                       resolver=loopback_resolver)
    outcome = adapter.lookup(_assessment(services, CASE_29447), PROBE_29447)
    assert outcome["status"] == "ok", outcome
    assert transport.requests[0]["headers"]["Cookie"] == SECRET_COOKIE
    event = adapter.provenance()["auth"]["probes"][0]
    assert event["origin_admission"]["basis"] == "resolved-loopback"
    assert event["origin_admission"]["resolved_ips"] == ["127.0.0.1"]


def test_admission_refuses_a_mixed_dns_answer(services, tmp_path, monkeypatch):
    registry, directory = _author_store(tmp_path)
    monkeypatch.setenv("FUSION_V2_INGRESS_ORIGINS", INGRESS)
    transport = FakeTransport(default_response=RESPONSE_29447_AUTHOR)
    adapter = _adapter(services, tmp_path, contracts=_auth_contracts(services),
                       transport=transport, registry=registry,
                       secret_directory=directory, base=INGRESS,
                       resolver=lambda host, port=None: ["127.0.0.1", "192.0.2.10"])
    outcome = adapter.lookup(_assessment(services, CASE_29447), PROBE_29447)
    assert outcome["status"] == "unavailable"
    assert "auth_not_admitted: origin_not_loopback" in outcome["reason"]
    assert transport.request_count() == 0
    assert adapter.provenance()["auth"]["probes"][0]["origin_admission"]["resolved_ips"] == [
        "127.0.0.1", "192.0.2.10"]


def test_admission_refuses_the_wrong_method_for_the_arm(services, tmp_path):
    """GĐ4-A is read-only: a POST on 29447 is refused even with the allowance."""
    registry, directory = _author_store(tmp_path)
    contracts = _contracts(
        services,
        additions={"CVE-2021-29447": {PROBE_29447: {
            "request": {"method": "POST", "path": "/wp-json/wp/v2/users/me",
                        "body": "{}"},
            "maps_to": "p_author_upload",
            "validation_status": "pending"}}},
        auth={("CVE-2021-29447", PROBE_29447): {"role": "wp_author"}},
    )
    transport = FakeTransport(default_response=RESPONSE_29447_AUTHOR)
    adapter = _adapter(services, tmp_path, contracts=contracts, transport=transport,
                       registry=registry, secret_directory=directory)
    outcome = adapter.lookup(_assessment(services, CASE_29447), PROBE_29447)
    assert outcome["status"] == "unavailable"
    assert "auth_not_admitted: method_not_allowed" in outcome["reason"]
    assert transport.request_count() == 0
    # 6340 is the mirror image: its read-only probes stay unauthenticated
    assert auth_probe_allowance("CVE-2019-6340")["methods"] == ("POST",)
    assert auth_probe_allowance("CVE-2019-6340")["state_changing"] is True
    assert auth_probe_allowance("CVE-2015-3440") == {}


def test_a_state_changing_auth_probe_needs_the_exact_allowance(services, tmp_path):
    """No entry → refused; wrong role → refused; right entry → runs once + restore."""
    registry = _registry(tmp_path, {
        "drupal_admin_basic": {"kind": "basic", "ref_name": "basic.txt"},
        "other_role": {"kind": "basic", "ref_name": "basic.txt"}})
    directory = _store(tmp_path, {"basic.txt": SECRET_BASIC_TOKEN})
    contracts = _contracts(
        services,
        additions={"CVE-2019-6340": {PROBE_6340: {
            "request": {"method": "POST", "path": "/node?_format=hal_json",
                        "body": BODY_6340},
            "maps_to": "p_jsonapi_route_on",
            "validation_status": "pending"}}},
        auth={("CVE-2019-6340", PROBE_6340): {"role": "drupal_admin_basic"}},
    )
    entry = {
        "cve_id": "CVE-2019-6340", "check_id": PROBE_6340,
        "condition": "p_jsonapi_route_on", "methods": ("POST",),
        "path": "/node?_format=hal_json",
        "body_sha256": hashlib.sha256(wire_body(BODY_6340)).hexdigest(),
        "body_bytes": len(wire_body(BODY_6340)),
        "access_model": "auth", "loopback_only": True, "state_changing": True,
        "max_requests": 1,
        "auth": {"role": "drupal_admin_basic", "kind": "basic"},
        "restore": {"required": True, "kind": "lab-noop-synthetic"},
    }
    admission = _assessment(services, CASE_6340)

    # (a) no allowance entry at all
    transport = FakeTransport(default_response=RESPONSE_6340)
    adapter = _adapter(services, tmp_path, contracts=contracts, case_id=CASE_6340,
                       transport=transport, registry=registry,
                       secret_directory=directory)
    outcome = adapter.lookup(admission, PROBE_6340)
    assert outcome["status"] == "unavailable"
    assert "auth_not_admitted: state_change_not_allowed" in outcome["reason"]
    assert transport.request_count() == 0

    # (b) an entry pinning a different role
    with pytest.MonkeyPatch.context() as patch:
        patch.setitem(state_changing.STATE_CHANGING_PROBE_ALLOWANCE, "CVE-2019-6340",
                      {PROBE_6340: dict(entry, auth={"role": "other_role"})})
        transport = FakeTransport(default_response=RESPONSE_6340)
        adapter = _adapter(services, tmp_path, contracts=contracts, case_id=CASE_6340,
                           transport=transport, registry=registry,
                           secret_directory=directory)
        outcome = adapter.lookup(admission, PROBE_6340)
        assert outcome["status"] == "unavailable"
        assert "auth_not_admitted: auth_role_mismatch" in outcome["reason"]
        assert transport.request_count() == 0

    # (c) the matching entry: one POST with the credential, restore recorded
    with pytest.MonkeyPatch.context() as patch:
        patch.setitem(state_changing.STATE_CHANGING_PROBE_ALLOWANCE, "CVE-2019-6340",
                      {PROBE_6340: entry})
        transport = FakeTransport(default_response=RESPONSE_6340)
        adapter = _adapter(services, tmp_path, contracts=contracts, case_id=CASE_6340,
                           transport=transport, registry=registry,
                           secret_directory=directory)
        outcome = adapter.lookup(admission, PROBE_6340)
        assert outcome["status"] == "ok", outcome
        assert transport.request_count() == 1
        assert transport.requests[0]["headers"]["Authorization"] == SECRET_BASIC_HEADER
        provenance = adapter.provenance()
        assert provenance["auth"]["probes"][0]["arm"] == "GĐ4-B"
        assert provenance["state_changes"]["restore_required"] is True
        assert provenance["state_changes"]["entries"][0]["auth"]["kind"] == "basic"


def test_a_credential_cannot_be_smuggled_into_the_unauth_post_probe(services, tmp_path):
    """The D-107 3440 entry has no auth block: passing a credential is refused."""
    agent = hashlib.sha256(b"x").hexdigest()
    entry = {
        "cve_id": "CVE-2015-3440", "check_id": "probe_comment_content_full",
        "condition": "p_content_column_is_text_64k", "methods": ("POST",),
        "path": "/wp-comments-post.php", "body_sha256": agent,
        "access_model": "unauth", "loopback_only": True, "state_changing": True,
        "max_requests": 1, "restore": {"required": True},
    }
    ok, reason = state_changing.state_changing_probe_authorizes(
        "CVE-2015-3440", "probe_comment_content_full", method="POST",
        path="/wp-comments-post.php", body=b"x",
        auth={"role": "wp_author", "kind": "cookie", "ref_name": "a.txt"},
        allowance={"CVE-2015-3440": {"probe_comment_content_full": entry}})
    assert ok is False and reason == "auth_not_allowed"

    # and an entry that pins a role requires it
    ok, reason = state_changing.state_changing_probe_authorizes(
        "CVE-2015-3440", "probe_comment_content_full", method="POST",
        path="/wp-comments-post.php", body=b"x", auth=None,
        allowance={"CVE-2015-3440": {"probe_comment_content_full":
                                     dict(entry, auth={"role": "wp_author"})}})
    assert ok is False and reason == "auth_required"


# --------------------------------------------------------------------------- #
# 4. the decision surface itself — the four CVEs, the two arms, no fifth
# --------------------------------------------------------------------------- #
def test_the_allowance_is_exactly_the_four_d110_cves():
    assert set(AUTH_PROBE_ALLOWANCE) == {"CVE-2018-7602", "CVE-2019-8942",
                                         "CVE-2021-29447", "CVE-2019-6340"}
    read_only = {cve for cve, entry in AUTH_PROBE_ALLOWANCE.items()
                 if not entry["state_changing"]}
    assert read_only == {"CVE-2018-7602", "CVE-2019-8942", "CVE-2021-29447"}
    assert {AUTH_PROBE_ALLOWANCE[cve]["arm"] for cve in read_only} == {"GĐ4-A"}
    assert AUTH_PROBE_ALLOWANCE["CVE-2019-6340"]["arm"] == "GĐ4-B"
    for entry in AUTH_PROBE_ALLOWANCE.values():
        assert entry["methods"] and entry["note"]


def test_the_admission_is_pure_and_never_returns_a_value_on_refusal(tmp_path):
    registry, directory = _author_store(tmp_path)
    refused = auth_probe_authorizes("CVE-2021-29447", PROBE_29447, role="ghost",
                                    method="GET", url=BASE, registry=registry,
                                    secret_directory=directory)
    assert refused["ok"] is False
    assert refused["credential"] is None
    assert SECRET_COOKIE not in json.dumps(refused)
    admitted = auth_probe_authorizes("CVE-2021-29447", PROBE_29447, role="wp_author",
                                     method="GET", url=BASE, registry=registry,
                                     secret_directory=directory)
    assert admitted["ok"] is True
    assert admitted["credential"]["header_value"] == SECRET_COOKIE
    # the top-level fields are the reference; only `credential` carries the values
    assert "value" not in {key: admitted[key] for key in ("role", "kind", "ref_name")}
    assert auth_provenance(admitted) == {
        "role": "wp_author", "kind": "cookie",
        "ref_name": "wp_author_session.txt",
        "extra_headers": [{"name": NONCE_HEADER, "ref_name": NONCE_REF}]}
    assert SECRET_COOKIE not in json.dumps(auth_provenance(admitted))
    assert SECRET_NONCE not in json.dumps(auth_provenance(admitted))


def test_the_gitignore_entries_stay_as_a_second_line_of_defence():
    """The store lives outside the repo; .gitignore still blocks an accident."""
    from runtime import auth_secrets

    root_gitignore = (REPO / ".gitignore").read_text(encoding="utf-8")
    fusion_gitignore = (FUSION_ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "secrets/" in root_gitignore
    assert "config/auth-secrets.json" in fusion_gitignore
    # the registry path is the gitignored one, and the committed shape is the example
    assert auth_secrets.AUTH_SECRETS_PATH == FUSION_ROOT / "config" / "auth-secrets.json"
    assert auth_secrets.AUTH_SECRETS_PATH.name in fusion_gitignore
    assert (FUSION_ROOT / "config" / "auth-secrets.example.json").exists()
    # the value directory is NOT under the repo at all (env-selected, no default)
    assert auth_secrets.secret_dir() is None
    example = json.loads(
        (FUSION_ROOT / "config" / "auth-secrets.example.json").read_text(encoding="utf-8"))
    assert "FUSION_V2_AUTH_SECRET_DIR" in " ".join(example["note"])


def test_apply_auth_false_reproduces_the_pre_gd4_layer():
    """The layer is opt-out, so a legacy caller can pin its old behaviour."""
    with_layer = load_live_contracts()
    without = load_live_contracts(apply_auth=False)
    assert len(with_layer.auth) == 3 and without.auth == {}
    assert with_layer.meta["auth_probes"]["loaded"] is True
    assert "auth_probes" not in without.meta and "n_auth_probes" not in without.meta
    assert without.auth_meta == {"loaded": False, "n_bindings": 0,
                                 "path": None, "sha256": None}
    # the contract itself is identical either way: the layer never edits it
    assert without.sha256 == with_layer.sha256 == LIVE_CONTRACTS_SHA256
    assert dict(without) == dict(with_layer)
