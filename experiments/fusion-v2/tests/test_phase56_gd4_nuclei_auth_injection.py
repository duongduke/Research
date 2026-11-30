"""Phase 56 — GĐ4-B: runtime credential injection for the nuclei path (D-111 §4).

The 6340 impact runs through the **nuclei** adapter, not the live HTTP adapter, so
the credential cannot be attached by :mod:`adapters.live`.  D-111 §4 fixes the
mechanism instead:

* the header is injected **at dispatch time** with nuclei's ``-H`` flag
  (``runtime/auth_nuclei.py`` + ``build_argv(extra_headers=…)``);
* the injection is **sha-scoped** to ``(CVE-2019-6340, template sha256)``, i.e. to
  the exact derived artifact that was reviewed — the superseded D-109 artifact is
  not listed, so it receives nothing;
* the **template file carries no secret** (phase 54 asserts this);
* ``-config`` is *not* an alternative: the runner policy refuses it outright, so
  ``-H`` is the only legal route — that is why the injection lives in argv;
* the **recorded** argv is redacted (``Authorization: <redacted:D110>``) because it
  is copied into the model-visible record; the value exists only in the argv the
  subprocess receives;
* an allowlisted artifact whose credential does **not** resolve raises, so the
  impact is never executed unauthenticated (a missing credential must not look
  like a no-match).

Offline only: no binary, no socket, no target, no API.  The subprocess is a
recording stub.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
TEMPLATES = REPO / "experiments" / "methods" / "nuclei" / "templates"
DERIVED_6340 = TEMPLATES / "derived" / "CVE-2019-6340-hal.yaml"
#: D-114: the second reviewed delivery path for the same CVE.
DERIVED_6340_JSONAPI = TEMPLATES / "derived" / "CVE-2019-6340-jsonapi.yaml"
STOCK_24917 = TEMPLATES / "CVE-2021-24917.yaml"

if str(FUSION_ROOT) not in sys.path:
    sys.path.insert(0, str(FUSION_ROOT))

from runtime.auth_nuclei import (  # noqa: E402
    AUTH_ARGV_HEADER_ALLOWED,
    AUTH_TEMPLATE_HEADER_ALLOWANCE,
    REDACTION_MARKER,
    auth_template_allowance,
    header_argv,
    redact_argv,
    resolve_template_auth,
)
from runtime.auth_secrets import AUTH_SECRETS_SCHEMA, load_auth_registry  # noqa: E402
from runtime.nuclei_runner import (  # noqa: E402
    NucleiPolicyError,
    NucleiRunnerError,
    SubprocessNucleiRunner,
    build_argv,
    check_argv_policy,
)
from runtime.raw_manifest import RawManifest  # noqa: E402

CVE_6340 = "CVE-2019-6340"
SUPERSEDED_D109_SHA256 = "8533a2d9537ae7f14c899a87fe789bae5ea6677eb2be5fe06ba5b0c3d1508fda"
URL = "http://127.0.0.1:19221"
SECRET_USER = "rqadmin"
SECRET_PASSWORD = "Zx9-not-a-real-lab-secret"
SECRET_TOKEN = __import__("base64").b64encode(
    f"{SECRET_USER}:{SECRET_PASSWORD}".encode("utf-8")).decode("ascii")
SECRET_HEADER = f"Basic {SECRET_TOKEN}"
ROLE = "drupal_admin_basic"
ID_OUTPUT = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"


def _sha(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _store(tmp_path: Path, *, value: str = SECRET_TOKEN, ref_name: str = "admin_basic.txt"):
    directory = tmp_path / "secrets"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / ref_name).write_text(value + "\n", encoding="utf-8")
    registry_path = tmp_path / "auth-secrets.json"
    registry_path.write_text(json.dumps({"schema": AUTH_SECRETS_SCHEMA, "roles": {
        ROLE: {"kind": "basic", "ref_name": ref_name}}}), encoding="utf-8")
    return load_auth_registry(registry_path), directory


# --------------------------------------------------------------------------- #
# 1. argv: the injection is an appended -H pair, nothing else moves
# --------------------------------------------------------------------------- #
def _base_argv() -> list:
    return ["/usr/local/bin/nuclei", "-u", URL, "-t", str(DERIVED_6340),
            "-jsonl", "-nc", "-duc", "-ni", "-nh", "-o", "/tmp/out.jsonl",
            "-timeout", "10", "-retries", "1", "-rl", "5", "-stats=false",
            "-sresp", "-srd", "/tmp/rr"]


def test_build_argv_is_unchanged_when_no_credential_is_injected(tmp_path):
    """Every non-GĐ4 template builds the exact pre-existing argv."""
    argv = build_argv(binary=Path("/usr/local/bin/nuclei"), target_url=URL,
                      template_path=DERIVED_6340, jsonl_out=Path("/tmp/out.jsonl"),
                      rr_dir=Path("/tmp/rr"))
    assert argv == _base_argv()
    assert "-H" not in argv


def test_build_argv_appends_one_h_pair_per_header():
    argv = build_argv(binary=Path("/usr/local/bin/nuclei"), target_url=URL,
                      template_path=DERIVED_6340, jsonl_out=Path("/tmp/out.jsonl"),
                      rr_dir=Path("/tmp/rr"),
                      extra_headers=(("Authorization", SECRET_HEADER),))
    assert argv[:len(_base_argv())] == _base_argv()          # prefix unchanged
    assert argv[len(_base_argv()):] == ["-H", f"Authorization: {SECRET_HEADER}"]
    assert len(header_argv([{"name": "Authorization", "value": SECRET_HEADER}])) == 2


# --------------------------------------------------------------------------- #
# 2. the argv policy: -H only for an allowlisted name, -config never
# --------------------------------------------------------------------------- #
def test_the_policy_refuses_H_without_an_allowance():
    argv = _base_argv() + ["-H", f"Authorization: {SECRET_HEADER}"]
    with pytest.raises(NucleiPolicyError, match="no credential-injection allowance"):
        check_argv_policy(argv, template_sha256=_sha(DERIVED_6340),
                          allowed_origin=URL)


def test_the_policy_accepts_only_the_allowlisted_header_name():
    argv = _base_argv() + ["-H", f"Authorization: {SECRET_HEADER}"]
    policy = check_argv_policy(argv, template_sha256=_sha(DERIVED_6340),
                               allowed_origin=URL, auth_header_names=("Authorization",))
    # the policy report carries the name and the value LENGTH, never the value
    assert policy["credential_headers"] == [
        {"name": "Authorization", "value_length": len(SECRET_HEADER)}]
    assert SECRET_HEADER not in json.dumps(policy)
    assert SECRET_TOKEN not in json.dumps(policy)

    for name in ("X-Forwarded-For", "X-Custom"):
        bad = _base_argv() + ["-H", f"{name}: {SECRET_HEADER}"]
        with pytest.raises(NucleiPolicyError, match="not in the credential-injection"):
            check_argv_policy(bad, template_sha256=_sha(DERIVED_6340),
                              allowed_origin=URL, auth_header_names=("Authorization",))


def test_the_policy_refuses_a_header_with_a_control_character():
    argv = _base_argv() + ["-H", "Authorization: Basic abc\r\nX-Injected: 1"]
    with pytest.raises(NucleiPolicyError, match="control character"):
        check_argv_policy(argv, template_sha256=_sha(DERIVED_6340),
                          allowed_origin=URL, auth_header_names=("Authorization",))


def test_a_config_file_is_not_an_alternative_route():
    """Why the injection is argv-based: -config is refused by the same policy."""
    argv = _base_argv() + ["-config", "/tmp/nuclei-config.yaml"]
    with pytest.raises(NucleiPolicyError, match="-config is not allowed"):
        check_argv_policy(argv, template_sha256=_sha(DERIVED_6340),
                          allowed_origin=URL, auth_header_names=("Authorization",))


# --------------------------------------------------------------------------- #
# 3. the registry: sha-scoped, role-driven, fail-closed
# --------------------------------------------------------------------------- #
def test_only_the_corrected_artifact_is_allowlisted(tmp_path):
    registry, directory = _store(tmp_path)
    decision = resolve_template_auth(CVE_6340, _sha(DERIVED_6340),
                                     registry=registry, secret_directory=directory)
    assert decision["ok"] is True
    assert decision["injected"] is True
    assert decision["headers"] == [{"name": "Authorization", "value": SECRET_HEADER}]
    provenance = decision["provenance"]
    assert provenance["role"] == ROLE
    assert provenance["kind"] == "basic"
    assert provenance["ref_name"] == "admin_basic.txt"
    assert provenance["header_names"] == ["Authorization"]
    assert provenance["values_recorded"] is False
    assert SECRET_TOKEN not in json.dumps(provenance)
    # D-114: the resolver now exposes the value-level redaction list (token,
    # header value, decoded plaintext password) to the caller so it can scrub the
    # run's own artifacts.  That list is the ONLY place the plaintext appears; the
    # recorded/provenance view is still clean.
    assert set(decision["redaction_values"]) == {SECRET_TOKEN, SECRET_HEADER, SECRET_PASSWORD}
    recorded = {key: value for key, value in decision.items()
                if key not in ("redaction_values", "headers")}
    assert SECRET_PASSWORD not in json.dumps(recorded)
    assert SECRET_TOKEN not in json.dumps(recorded)
    # the wire header necessarily carries the base64 token; the plaintext
    # password is not in it (only the redaction list knows that value).
    assert decision["headers"] == [{"name": "Authorization", "value": SECRET_HEADER}]
    assert SECRET_PASSWORD not in json.dumps(decision["headers"])

    # the superseded D-109 artifact is not listed: it gets nothing
    superseded = resolve_template_auth(CVE_6340, SUPERSEDED_D109_SHA256,
                                       registry=registry, secret_directory=directory)
    assert superseded["ok"] is True and superseded["injected"] is False
    assert superseded["headers"] == []
    # and neither does a stock template of another CVE
    other = resolve_template_auth("CVE-2021-24917", _sha(STOCK_24917),
                                  registry=registry, secret_directory=directory)
    assert other["injected"] is False and other["headers"] == []


def test_the_registry_is_data_only_and_narrow():
    assert set(AUTH_TEMPLATE_HEADER_ALLOWANCE) == {CVE_6340}
    # D-114: exactly two reviewed artifacts (HAL + JSON:API) of the one CVE.
    entries = AUTH_TEMPLATE_HEADER_ALLOWANCE[CVE_6340]
    assert set(entries) == {_sha(DERIVED_6340), _sha(DERIVED_6340_JSONAPI)}
    for sha, entry in entries.items():
        assert tuple(entry["headers"]) == ("Authorization",)
        assert set(entry["headers"]) <= AUTH_ARGV_HEADER_ALLOWED
    assert auth_template_allowance(CVE_6340, SUPERSEDED_D109_SHA256) == {}


def test_an_unresolvable_credential_fails_closed(tmp_path, monkeypatch):
    monkeypatch.delenv("FUSION_V2_AUTH_SECRET_DIR", raising=False)
    registry, _directory = _store(tmp_path)
    unset = resolve_template_auth(CVE_6340, _sha(DERIVED_6340), registry=registry)
    assert unset["ok"] is False
    assert unset["reason"] == "auth_not_available:secret_dir_unset"
    assert unset["headers"] == []

    empty = tmp_path / "empty"
    empty.mkdir()
    missing = resolve_template_auth(CVE_6340, _sha(DERIVED_6340),
                                    registry=registry, secret_directory=empty)
    assert missing["ok"] is False
    assert missing["reason"] == "auth_not_available:secret_file_missing"
    assert "value" not in missing and "header_value" not in missing

    no_role = resolve_template_auth(
        CVE_6340, _sha(DERIVED_6340),
        registry=load_auth_registry(tmp_path / "absent.json"),
        secret_directory=empty)
    assert no_role["ok"] is False
    assert no_role["reason"] == "auth_not_available:role_not_in_store"


def test_a_credential_header_outside_the_allowance_is_refused(tmp_path):
    """A role whose kind/extra header does not match the entry cannot be injected."""
    directory = tmp_path / "secrets"
    directory.mkdir()
    (directory / "cookie.txt").write_text("wordpress_logged_in_x=1|2|3", encoding="utf-8")
    registry_path = tmp_path / "auth-secrets.json"
    registry_path.write_text(json.dumps({"schema": AUTH_SECRETS_SCHEMA, "roles": {
        ROLE: {"kind": "cookie", "ref_name": "cookie.txt"}}}), encoding="utf-8")
    decision = resolve_template_auth(CVE_6340, _sha(DERIVED_6340),
                                     registry=load_auth_registry(registry_path),
                                     secret_directory=directory)
    assert decision["ok"] is False
    assert decision["reason"] == "auth_not_available:header_not_allowed"


# --------------------------------------------------------------------------- #
# 4. the redaction that makes the recorded argv safe
# --------------------------------------------------------------------------- #
def test_the_recorded_argv_never_contains_the_value():
    argv = ["nuclei", "-u", URL, "-H", f"Authorization: {SECRET_HEADER}"]
    recorded, hits = redact_argv(argv, values=[SECRET_HEADER, SECRET_TOKEN])
    assert recorded == ["nuclei", "-u", URL, "-H", f"Authorization: {REDACTION_MARKER}"]
    assert hits == 1
    assert SECRET_TOKEN not in json.dumps(recorded)
    assert SECRET_PASSWORD not in json.dumps(recorded)


# --------------------------------------------------------------------------- #
# 5. the runner: injection at dispatch, redacted record, fail-closed
# --------------------------------------------------------------------------- #
class _Completed:
    returncode = 0


def _dump(target_url: str, tag: str) -> str:
    return (
        f"[{tag}] Dumped HTTP request for {target_url}\n\n\n"
        f"POST /node?_format=hal_json HTTP/1.1\nHost: 127.0.0.1:19221\n\n\n"
        f"[{tag}] Dumped HTTP response {target_url}\n\n"
        "HTTP/1.1 500 Internal Server Error\n"
        "Content-Type: text/html\n\n"
        f"The website encountered an unexpected error.\n{ID_OUTPUT}\n"
    )


def _runner(tmp_path, calls):
    def fake_subprocess(argv, **kwargs):
        calls.append([str(item) for item in argv])
        out = Path(argv[argv.index("-o") + 1])
        rr = Path(argv[argv.index("-srd") + 1]) / "http"
        rr.mkdir(parents=True, exist_ok=True)
        (rr / "dump-00.txt").write_text(_dump(URL + "/node?_format=hal_json", CVE_6340),
                                        encoding="utf-8")
        out.write_text(json.dumps({
            "template-id": CVE_6340, "matcher-status": True,
            "matched-at": URL + "/node?_format=hal_json", "url": URL,
            "response": "HTTP/1.1 500 Internal Server Error\n",
        }) + "\n", encoding="utf-8")
        return _Completed()

    return SubprocessNucleiRunner(
        manifest=RawManifest("phase56", repo_root=REPO),
        template_path=DERIVED_6340, template_sha256=_sha(DERIVED_6340),
        template_id=CVE_6340, subprocess_runner=fake_subprocess, workdir=tmp_path,
        verify_binary=False, run_id="phase56-6340", pinned_stock=True,
        allowed_origin=URL,
    )


def test_the_runner_injects_at_dispatch_and_records_a_redacted_argv(tmp_path):
    registry, directory = _store(tmp_path)
    calls = []
    runner = _runner(tmp_path, calls)
    binding = runner.bind_auth(CVE_6340, registry=registry, secret_directory=directory)
    assert binding["injected"] is True and binding["values_recorded"] is False
    finding = runner.run(URL)

    # 1. the subprocess received the credential (this is the actual injection)
    assert len(calls) == 1
    executed = calls[0]
    assert "-H" in executed
    assert executed[executed.index("-H") + 1] == f"Authorization: {SECRET_HEADER}"
    # the template is still the sha-pinned derived artifact, one request
    assert executed[executed.index("-t") + 1] == str(DERIVED_6340)
    # 2. the match is the measured 500 + id signature
    assert finding["matcher_status"] is True
    assert finding["response_status"] == 500
    assert finding["policy"]["credential_headers"] == [
        {"name": "Authorization", "value_length": len(SECRET_HEADER)}]
    # 3. the recorded argv is redacted; the finding carries a reference only
    assert SECRET_TOKEN not in json.dumps(finding)
    assert SECRET_PASSWORD not in json.dumps(finding)
    assert f"Authorization: {REDACTION_MARKER}" in finding["argv"]
    assert finding["auth"]["role"] == ROLE
    assert finding["auth"]["header_names"] == ["Authorization"]
    assert finding["auth"]["values_recorded"] is False
    assert finding["auth"]["values_redacted"] == 1


def test_the_runner_refuses_to_dispatch_without_a_credential(tmp_path, monkeypatch):
    # the role exists in the registry, but the value store is not configured
    registry, _directory = _store(tmp_path)
    monkeypatch.delenv("FUSION_V2_AUTH_SECRET_DIR", raising=False)
    calls = []
    runner = _runner(tmp_path, calls)
    with pytest.raises(NucleiRunnerError, match="secret_dir_unset"):
        runner.bind_auth(CVE_6340, registry=registry)
    assert calls == []          # nothing was dispatched
    # and the runner state stayed clean: no header would be injected by accident
    assert runner.auth_headers == []
    assert "-H" not in runner.argv_for(URL, jsonl_out=tmp_path / "o.jsonl",
                                       rr_dir=tmp_path / "rr")


def test_a_non_allowlisted_template_is_not_touched_by_bind_auth(tmp_path):
    calls = []
    runner = SubprocessNucleiRunner(
        manifest=RawManifest("phase56b", repo_root=REPO),
        template_path=DERIVED_6340, template_sha256=_sha(DERIVED_6340),
        template_id=CVE_6340, subprocess_runner=lambda *a, **k: _Completed(),
        workdir=tmp_path, verify_binary=False, run_id="phase56b", pinned_stock=True,
        allowed_origin=URL,
    )
    # the superseded artifact is not in the registry: bind_auth is a no-op
    binding = runner.bind_auth(CVE_6340, template_sha256=SUPERSEDED_D109_SHA256)
    assert binding["injected"] is False
    assert runner.auth_headers == []
    assert "-H" not in runner.argv_for(URL, jsonl_out=tmp_path / "o.jsonl",
                                       rr_dir=tmp_path / "rr")
    assert calls == []
