"""Phase 60 — GĐ4 credential redaction for the **nuclei** path (D-114 preflight).

The JSON:API preflight (2026-11-26) measured that Drupal 8.6.9's JSON:API exception
body echoes the whole request inside ``meta.exception`` — including
``Authorization: Basic <token>`` and ``Php-Auth-Pw: <password>`` (11 echoes in one
31.9 KB body).  Two gaps had to be closed before such a template may run under
``v2-on``:

* ``runtime.policy.redact`` knew ``Authorization``/``Basic`` but **not** the PHP auth
  headers (``Php-Auth-Pw`` / ``Php-Auth-User``), in any of the three shapes a trace
  uses (header line, JSON key, env assignment);
* the nuclei runner's excerpt/raw path never received the resolved credential values,
  so the *plaintext* password (which is not derivable from the base64 token by
  pattern) could land in a model-visible excerpt and in the run artifacts.

This file pins both: the patterns, the value-level scrub of everything the runner
writes (JSONL + every ``rr`` dump, before it is read or hashed), and the same values
in the live adapter's raw/excerpt redaction.  Offline only.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
TEMPLATES = REPO / "experiments" / "methods" / "nuclei" / "templates"
DERIVED_6340 = TEMPLATES / "derived" / "CVE-2019-6340-hal.yaml"

if str(FUSION_ROOT) not in sys.path:
    sys.path.insert(0, str(FUSION_ROOT))

import runtime.state_changing as state_changing  # noqa: E402
from adapters.live import LiveAdapter, LiveContracts  # noqa: E402
from runtime.auth_nuclei import resolve_template_auth  # noqa: E402
from runtime.auth_secrets import (  # noqa: E402
    AUTH_SECRETS_SCHEMA,
    auth_provenance,
    load_auth_registry,
    resolve_credential,
)
from runtime.nuclei_runner import SubprocessNucleiRunner, redact_fixture_text  # noqa: E402
from runtime.policy import redact  # noqa: E402
from runtime.raw_manifest import RawManifest  # noqa: E402
from runtime.transport import FakeTransport  # noqa: E402

CVE = "CVE-2019-6340"
PROBE = "probe_author_upload"
CASE = "CVE-2021-29447__vuln"
BASE = "http://127.0.0.1:8951"
USER = "rqadmin"
PASSWORD = "Zx9-not-a-real-lab-secret"
TOKEN = base64.b64encode(f"{USER}:{PASSWORD}".encode("utf-8")).decode("ascii")
BASIC = f"Basic {TOKEN}"
COOKIE = "wordpress_logged_in_9f3c=probe%7C1700000000%7Cdeadbeefcafe"
NONCE = "a1b2c3d4e5f60718"
ID_LINE = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"


def _sha(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# --------------------------------------------------------------------------- #
# 1. the patterns
# --------------------------------------------------------------------------- #
def test_the_php_auth_headers_are_redacted_in_every_shape():
    assert redact(f"Php-Auth-Pw: {PASSWORD}") == "Php-Auth-Pw: <redacted>"
    assert redact(f"Php-Auth-User: {USER}") == "Php-Auth-User: <redacted>"
    assert redact(f"PHP_AUTH_PW={PASSWORD}") == "PHP_AUTH_PW=<redacted>"
    assert redact(f'"Php-Auth-Pw":"{PASSWORD}"') == '"Php-Auth-Pw":<redacted>'
    assert redact(f'"php_auth_pw": "{PASSWORD}"') == '"php_auth_pw": <redacted>'
    # a JSON:API trace: the echoed header AND the decisive uid line both survive
    trace = ('{"errors":[{"meta":{"exception":"... Php-Auth-Pw: ' + PASSWORD +
             ' ... Map->setValue(Object(GuzzleHttp\\\\Psr7\\\\FnStream))"}}]}' + ID_LINE)
    cleaned = redact(trace)
    assert PASSWORD not in cleaned
    assert ID_LINE in cleaned
    assert "Map->setValue" in cleaned
    # a header block: only that line is removed
    block = f"POST /x HTTP/1.1\nAuthorization: {BASIC}\nPhp-Auth-Pw: {PASSWORD}\n\n{ID_LINE}"
    cleaned = redact(block)
    assert TOKEN not in cleaned and PASSWORD not in cleaned
    assert ID_LINE in cleaned


def test_the_resolver_exposes_the_plaintext_password_only_as_a_redaction_value(tmp_path):
    directory = tmp_path / "secrets"
    directory.mkdir()
    (directory / "basic.txt").write_text(TOKEN, encoding="utf-8")
    (directory / "cookie.txt").write_text(COOKIE, encoding="utf-8")
    (directory / "nonce.txt").write_text(NONCE, encoding="utf-8")
    registry_path = tmp_path / "auth-secrets.json"
    registry_path.write_text(json.dumps({"schema": AUTH_SECRETS_SCHEMA, "roles": {
        "drupal_admin_basic": {"kind": "basic", "ref_name": "basic.txt"},
        "wp_author": {"kind": "cookie", "ref_name": "cookie.txt",
                      "extra_headers": [{"name": "X-WP-Nonce", "ref_name": "nonce.txt"}]},
    }}), encoding="utf-8")
    registry = load_auth_registry(registry_path)

    basic = resolve_credential("drupal_admin_basic", registry=registry, directory=directory)
    assert basic["ok"] is True
    assert set(basic["redaction_values"]) == {TOKEN, BASIC, PASSWORD}
    # the recorded projection still carries references only
    provenance = auth_provenance(basic)
    assert set(provenance) == {"role", "kind", "ref_name"}
    assert PASSWORD not in json.dumps(provenance) and TOKEN not in json.dumps(provenance)

    cookie = resolve_credential("wp_author", registry=registry, directory=directory)
    assert set(cookie["redaction_values"]) == {COOKIE, NONCE}


# --------------------------------------------------------------------------- #
# 2. the live adapter scrubs the echoed plaintext password too
# --------------------------------------------------------------------------- #
def _registry(tmp_path: Path):
    directory = tmp_path / "secrets"
    directory.mkdir(exist_ok=True)
    (directory / "basic.txt").write_text(TOKEN, encoding="utf-8")
    registry_path = tmp_path / "auth-secrets.json"
    registry_path.write_text(json.dumps({"schema": AUTH_SECRETS_SCHEMA, "roles": {
        "drupal_admin_basic": {"kind": "basic", "ref_name": "basic.txt"}}}),
        encoding="utf-8")
    return load_auth_registry(registry_path), directory


def _all_text(directory: Path) -> str:
    return "\n".join(path.read_text(encoding="utf-8", errors="replace")
                     for path in sorted(Path(directory).rglob("*")) if path.is_file())


def test_the_live_adapter_redacts_the_echoed_password(services, tmp_path):
    registry, directory = _registry(tmp_path)
    echo = json.dumps({"errors": [{"meta": {"exception": (
        f"Authorization: {BASIC} Php-Auth-Pw: {PASSWORD} "
        "Map->setValue(Object(GuzzleHttp\\Psr7\\FnStream))")}}]}).encode() + \
        b"\n" + ID_LINE.encode()
    contracts = LiveContracts(
        checks=dict(services.live_contracts), meta=dict(services.live_contracts.meta),
        request_overrides=services.live_contracts.request_overrides,
        probe_additions=services.live_contracts.probe_additions,
        body_required=services.live_contracts.body_required,
        post_pins=services.live_contracts.post_pins,
        post_pins_meta=services.live_contracts.post_pins_meta,
        auth={("CVE-2021-29447", PROBE): {"role": "drupal_admin_basic"}},
        auth_meta=services.live_contracts.auth_meta,
    )
    transport = FakeTransport(default_response={"status": 500, "reason": "Error",
                                                "headers": {}, "body": echo})
    adapter = LiveAdapter(
        bridge=services.bridge, knowledge=services.knowledge, transport=transport,
        target_config={CASE: {"base_url": BASE}}, raw_dir=tmp_path / "raw",
        raw_manifest=RawManifest("phase60", repo_root=REPO),
        evidence_contracts=contracts, repo_root=REPO,
        auth_registry=registry, auth_secret_directory=directory,
    )
    outcome = adapter.lookup(services.bridge.assessment_id(CASE), PROBE)
    assert outcome["status"] == "ok", outcome
    record = outcome["records"][0]
    assert ID_LINE in record["excerpt"]          # the decisive token survives
    blob = json.dumps(record) + json.dumps(adapter.provenance())
    for secret in (TOKEN, BASIC, PASSWORD):
        assert secret not in blob, secret
    raw_text = _all_text(tmp_path / "raw")
    assert ID_LINE in raw_text
    for secret in (TOKEN, BASIC, PASSWORD):
        assert secret not in raw_text, secret


# --------------------------------------------------------------------------- #
# 3. the nuclei runner scrubs everything it writes, before hashing it
# --------------------------------------------------------------------------- #
class _Completed:
    returncode = 0


def _dump(target_url: str, *, echo: str) -> str:
    return (
        f"[{CVE}] Dumped HTTP request for {target_url}\n\n\n"
        "POST /node?_format=hal_json HTTP/1.1\n"
        "Host: 127.0.0.1:19221\n"
        f"Authorization: {BASIC}\n"
        f"Php-Auth-Pw: {PASSWORD}\n"
        "Content-Type: application/hal+json\n\n\n"
        f"[{CVE}] Dumped HTTP response {target_url}\n\n"
        "HTTP/1.1 500 Internal Server Error\n"
        "Content-Type: text/html\n\n"
        f"{echo}\n{ID_LINE}\n"
    )


def _runner(tmp_path: Path, calls: list, *, echo: str):
    def fake_subprocess(argv, **kwargs):
        calls.append([str(item) for item in argv])
        out = Path(argv[argv.index("-o") + 1])
        rr = Path(argv[argv.index("-srd") + 1]) / "http"
        rr.mkdir(parents=True, exist_ok=True)
        (rr / "dump-00.txt").write_text(_dump(BASE + "/node?_format=hal_json", echo=echo),
                                        encoding="utf-8")
        out.write_text(json.dumps({
            "template-id": CVE, "matcher-status": True,
            "matched-at": BASE + "/node?_format=hal_json", "url": BASE,
            "request": (f"POST /node?_format=hal_json HTTP/1.1\nAuthorization: {BASIC}\n"
                        f"Php-Auth-Pw: {PASSWORD}"),
            "response": "HTTP/1.1 500 Internal Server Error\n",
        }) + "\n", encoding="utf-8")
        return _Completed()

    return SubprocessNucleiRunner(
        manifest=RawManifest("phase60-nuclei", repo_root=REPO),
        template_path=DERIVED_6340, template_sha256=_sha(DERIVED_6340),
        template_id=CVE, subprocess_runner=fake_subprocess, workdir=tmp_path,
        verify_binary=False, run_id="phase60", pinned_stock=True, allowed_origin=BASE,
    )


def test_the_nuclei_artifacts_are_scrubbed_before_hashing(tmp_path):
    registry, directory = _registry(tmp_path)
    calls: list = []
    echo = f'{{"errors":[{{"meta":{{"exception":"Authorization: {BASIC} Php-Auth-Pw: {PASSWORD}"}}}}]}}'
    runner = _runner(tmp_path, calls, echo=echo)
    runner.bind_auth(CVE, registry=registry, secret_directory=directory)
    finding = runner.run(BASE)

    assert finding["matcher_status"] is True
    # the decisive id line is still there; every credential value is not
    assert ID_LINE in finding["excerpt"]
    for secret in (TOKEN, BASIC, PASSWORD):
        assert secret not in json.dumps(finding), secret
    # every artifact the run wrote is clean (JSONL + the rr dump)
    out_dir = Path(finding["output_dir"])
    written = _all_text(out_dir)
    assert ID_LINE in written
    for secret in (TOKEN, BASIC, PASSWORD):
        assert secret not in written, secret
    # the recorded hash is the hash of the SCRUBBED artifact
    assert finding["raw_sha256"] == _sha(Path(finding["raw_ref"]))
    assert finding["auth"]["artifact_occurrences_redacted"] >= 2
    assert finding["auth"]["values_recorded"] is False


def test_the_scrub_does_not_touch_a_run_without_a_credential(tmp_path):
    calls: list = []
    runner = _runner(tmp_path, calls, echo="plain body")
    finding = runner.run(BASE)
    assert finding["matcher_status"] is True
    # the raw dump keeps its newline even with no scrub (no rewrite happened)
    assert finding["auth"]["artifact_occurrences_redacted"] == 0
    assert ID_LINE in _all_text(Path(finding["output_dir"]))
