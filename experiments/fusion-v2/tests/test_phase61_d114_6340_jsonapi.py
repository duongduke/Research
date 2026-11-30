"""Phase 61 — CVE-2019-6340 JSON:API delivery path (D-114).

D-114 (ACCEPTED 2026-11-26) authorised a **second** delivery path for the same
already-authorised ``system("id")`` impact: the JSON:API vector measured in
``offline-review/gd4-jsonapi-preflight-2026-11-26/``:

    POST {{BaseURL}}/jsonapi/node/article
    Content-Type: application/vnd.api+json
    Accept: application/vnd.api+json
    Authorization: Basic <admin>          <- injected at DISPATCH time, not in the file
    body: field_link {uri, options} gadget (byte-fixed, 504 B)
    matcher: uid= + gid= + groups= AND status 500

The HAL artifact (``520cca13…``) is the entry's own and stays byte-identical; this
file adds the artifact, its catalog ``alternates`` pin, the overlay check
(``nuclei_2019_6340_jsonapi``), the sha-scoped credential allowance, and the
per-check runner binding.

Everything here is offline: no socket, no binary, no target, no API, no benchmark,
no manifest build.  The only credential values used are synthetic; the tests also
prove that they are scrubbed from the JSON:API 500 echo (the body echoes the whole
request, ``Authorization`` and ``Php-Auth-Pw`` included).
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

import pytest

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
TEMPLATES = REPO / "experiments" / "methods" / "nuclei" / "templates"
DERIVED_JSONAPI = TEMPLATES / "derived" / "CVE-2019-6340-jsonapi.yaml"
DERIVED_HAL = TEMPLATES / "derived" / "CVE-2019-6340-hal.yaml"
PREFLIGHT = (FUSION_ROOT / "arm-u" / "benchmark-n63" / "offline-review"
             / "gd4-jsonapi-preflight-2026-11-26")

if str(FUSION_ROOT) not in sys.path:
    sys.path.insert(0, str(FUSION_ROOT))

from adapters.nuclei import NucleiContracts, load_nuclei_contracts  # noqa: E402
from runtime import yaml_safe  # noqa: E402
from runtime.auth_nuclei import (  # noqa: E402
    AUTH_TEMPLATE_HEADER_ALLOWANCE,
    resolve_template_auth,
)
from runtime.auth_secrets import (  # noqa: E402
    AUTH_SECRETS_SCHEMA,
    load_auth_registry,
)
from runtime.nuclei_catalog import (  # noqa: E402
    CatalogError,
    artifact_for_check,
    load_catalog,
)
from runtime.nuclei_matchers import (  # noqa: E402
    PINNED_STOCK_GATE,
    PinnedStockGateError,
    evaluate_native_matchers,
    load_pinned_stock_artifact,
)
from runtime.nuclei_runner import (  # noqa: E402
    NucleiRunnerError,
    SubprocessNucleiRunner,
    evaluate_pinned_stock_document,
    redact_fixture_text,
)
from runtime.policy import redact  # noqa: E402
from runtime.raw_manifest import RawManifest  # noqa: E402

CVE = "CVE-2019-6340"
OTHER_CVE = "CVE-2019-10692"
CHECK_HAL = "nuclei_2019_6340"
CHECK_JSONAPI = "nuclei_2019_6340_jsonapi"
JSONAPI_SHA = "7d758af727e3491d7a094dc8aac0b1ccc0551cd469e6611584e794dc4e08207a"
HAL_SHA = "520cca139e491aa6b388252c6071df17538255ae2f513d75850be25e9d8b5105"
STOCK_SHA = "6a345d9fb356be17930b848006b79dd3210a33f27dc4a637e651c421f8f10e67"
BODY_SHA = "0e19d0163a72e0402a47e21a2a8cc74acad9d0c01ba5d7329429ad678a9e8ff6"
BODY_BYTES = 504
GADGET_SHA = "8f0f7f899c32cb4bc2e3216fbd6b0cc73f73d1e84dd580de2ce0e28812770d74"
REQUEST_PATH = "/jsonapi/node/article"
ID_LINE = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
BASE = "http://127.0.0.1:8951"
USER = "rqadmin"
PASSWORD = "Zx9-not-a-real-lab-secret"
TOKEN = base64.b64encode(f"{USER}:{PASSWORD}".encode("utf-8")).decode("ascii")
BASIC = f"Basic {TOKEN}"


def _sha(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _document(path: Path = DERIVED_JSONAPI) -> dict:
    return yaml_safe.load_yaml(Path(path).read_bytes().decode("utf-8"))


def _block(document: dict) -> dict:
    return document["http"][0]


def _native(document: dict, *, status: int, body: str) -> dict:
    block = _block(document)
    return evaluate_native_matchers(
        block["matchers"], status=status, body=body,
        condition=block.get("matchers-condition", "or"), pinned_stock=True,
    )


def _affected_body(echo: str = "Map->setValue(Object(GuzzleHttp\\Psr7\\FnStream))") -> str:
    return json.dumps({"errors": [{"meta": {"exception": echo}}]}) + "\n" + ID_LINE


# --------------------------------------------------------------------------- #
# (a) the artifact
# --------------------------------------------------------------------------- #
def test_the_template_is_the_measured_jsonapi_request():
    document = _document()
    assert _sha(DERIVED_JSONAPI) == JSONAPI_SHA
    assert document["id"] == CVE
    info = document["info"]
    assert info["classification"]["cve-id"] == CVE
    assert info["metadata"]["derived_of"] == CVE
    assert info["metadata"]["vector"] == "jsonapi"

    block = _block(document)
    assert block["method"] == "POST"
    assert block["path"] == ["{{BaseURL}}" + REQUEST_PATH]
    assert block["headers"] == {
        "Content-Type": "application/vnd.api+json",
        "Accept": "application/vnd.api+json",
    }
    # no credential in the file (D-111 ruling 3): injection is dispatch-time only
    assert "authorization" not in json.dumps(block["headers"]).lower()
    assert "php-auth" not in json.dumps(block).lower()

    body = block["body"]
    assert len(body.encode("utf-8")) == BODY_BYTES
    assert hashlib.sha256(body.encode("utf-8")).hexdigest() == BODY_SHA
    # byte-identical to the measured dnw body except the title, which names the run
    payload = (PREFLIGHT / "dnw" / "payload.json").read_text(encoding="utf-8").strip()
    assert body == payload.replace('"rq-gd4-jsonapi-dnw"', '"rq-gd4-jsonapi-node"')
    parsed = json.loads(body)
    assert parsed["data"]["type"] == "node--article"
    assert parsed["data"]["attributes"]["title"] == "rq-gd4-jsonapi-node"
    field_link = parsed["data"]["attributes"]["field_link"]
    assert set(field_link) == {"uri", "options"}
    assert field_link["uri"] == "http://example.com/rq-gd4-jsonapi"
    # the gadget is byte-identical to the measured one (same system("id"))
    gadget_path = PREFLIGHT / "scripts" / "gadget-id.txt"
    gadget = gadget_path.read_text(encoding="utf-8").strip()
    assert field_link["options"] == gadget
    assert _sha(gadget_path) == GADGET_SHA   # the file pin, newline included
    assert 's:6:"system"' in gadget and 's:2:"id"' in gadget
    assert "/bin/sh" not in body and "sh -c" not in body and "cgi-bin" not in body

    # the pinned-stock gate admits it, and it belongs to this CVE only
    artifact = load_pinned_stock_artifact(DERIVED_JSONAPI, expected_sha256=JSONAPI_SHA,
                                         cve_id=CVE)
    assert artifact["gate"] == PINNED_STOCK_GATE
    assert artifact["n_blocks"] == 1 and artifact["n_requests"] == 1
    assert artifact["request"]["method"] == "POST"
    assert artifact["request"]["path"] == REQUEST_PATH
    with pytest.raises(PinnedStockGateError):
        load_pinned_stock_artifact(DERIVED_JSONAPI, expected_sha256=JSONAPI_SHA,
                                   cve_id=OTHER_CVE)


def test_the_matcher_accepts_only_a_500_with_the_id_line():
    document = _document()
    artifact = load_pinned_stock_artifact(DERIVED_JSONAPI, expected_sha256=JSONAPI_SHA,
                                         cve_id=CVE)

    def resp(status, body):
        return {"status": status, "response_body": body,
                "response_headers": {"content-type": "application/vnd.api+json"}}

    assert evaluate_pinned_stock_document(artifact, [resp(500, _affected_body())])["matched"] is True
    # the fixed deserializer: same status, no id output
    assert evaluate_pinned_stock_document(
        artifact, [resp(500, "The website encountered an unexpected error.")])["matched"] is False
    # a format/route rejection is never a match
    for status in (404, 406, 403):
        assert evaluate_pinned_stock_document(artifact, [resp(status, ID_LINE)])["matched"] is False
    # a 200 with the id line is still not the measured signature
    assert evaluate_pinned_stock_document(artifact, [resp(200, ID_LINE)])["matched"] is False
    # all three words are required
    assert _native(document, status=500, body="uid=33(www-data) groups=33")["matched"] is False


# --------------------------------------------------------------------------- #
# (b) the catalog: alternates are pinned, unique and fail closed
# --------------------------------------------------------------------------- #
def test_the_catalog_pins_both_delivery_paths_by_check_id():
    catalog = load_catalog()
    hal = artifact_for_check(CVE, CHECK_HAL, catalog=catalog)
    jsonapi = artifact_for_check(CVE, CHECK_JSONAPI, catalog=catalog)
    assert hal["template_sha256"] == HAL_SHA and hal["pin_ok"] is True
    assert hal["alternate"] is None
    assert jsonapi["template_sha256"] == JSONAPI_SHA and jsonapi["pin_ok"] is True
    assert jsonapi["alternate"] == 1
    assert jsonapi["template_id"] == CVE
    assert jsonapi["derived_of"] == CVE
    assert jsonapi["template_path"] == str(DERIVED_JSONAPI)
    # the entry's own artifact is unchanged; the stock file keeps its own pin
    assert catalog.template_path(CVE) == DERIVED_HAL
    assert _sha(TEMPLATES / "CVE-2019-6340.yaml") == STOCK_SHA
    assert catalog.provenance()["pins"]["n_alternates"] == 1
    assert catalog.provenance()["pins"]["alternates_verified"] == 1


def _catalog_document() -> dict:
    return json.loads((FUSION_ROOT / "config" / "nuclei-template-catalog.json")
                      .read_text(encoding="utf-8"))


def _load_mutated(tmp_path: Path, mutate) -> "object":
    document = _catalog_document()
    mutate(document)
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")
    return load_catalog(path, repo_root=REPO)


def test_a_duplicate_check_id_is_refused(tmp_path):
    def mutate(document):
        entry = document["entries"][CVE]
        entry["alternates"][0]["contract_check_id"] = entry["contract_check_id"]

    with pytest.raises(CatalogError, match="repeats check id"):
        _load_mutated(tmp_path, mutate)


def test_an_alternate_on_a_non_approved_entry_is_refused(tmp_path):
    def mutate(document):
        document["entries"]["CVE-2017-1001000"]["alternates"] = [
            copy.deepcopy(document["entries"][CVE]["alternates"][0])
        ]

    with pytest.raises(CatalogError, match="only an approved entry"):
        _load_mutated(tmp_path, mutate)


def test_a_drifted_alternate_is_reported_and_never_executable(tmp_path):
    def mutate(document):
        document["entries"][CVE]["alternates"][0]["template_sha256"] = "0" * 64

    catalog = _load_mutated(tmp_path, mutate)
    # the primary artifact still verifies; the alternate does not
    assert catalog.pin(CVE)["ok"] is True
    assert catalog.provenance()["pins"]["alternate_failed"] == [f"{CVE}#1"]
    artifact = artifact_for_check(CVE, CHECK_JSONAPI, catalog=catalog)
    assert artifact["pin_ok"] is False
    assert "does not match" in artifact["pin_reason"]


# --------------------------------------------------------------------------- #
# (c) the overlay contract
# --------------------------------------------------------------------------- #
def test_the_overlay_registers_the_jsonapi_check_and_addition():
    contracts = load_nuclei_contracts()
    check = contracts[CHECK_JSONAPI]
    addition = contracts.probe_additions[CVE][CHECK_JSONAPI]

    assert check["assertion"] == "impact_confirmed"
    assert check["redirect"] == "evidence"
    assert check["false_when"] is None and check["otherwise"] == "Unknown"
    assert check["tool"]["template_id"] == CVE
    assert check["tool"]["template_sha256"] == JSONAPI_SHA
    assert "500" in check["true_when"]["pattern"] and "uid=" in check["true_when"]["pattern"]

    assert addition["maps_to"] == "impact_confirmed"
    assert addition["validation_status"] == "verified"
    assert addition["request"]["method"] == "POST"
    assert addition["request"]["path"] == REQUEST_PATH
    assert addition["request"]["body_sha256"] == BODY_SHA
    assert addition["request"]["body_bytes"] == BODY_BYTES
    assert addition["tool"]["template_sha256"] == JSONAPI_SHA
    assert addition["artifact_refs"]
    for ref in addition["artifact_refs"]:
        assert (REPO / ref).is_file(), ref

    # the REST check and its addition are untouched (d102 pinned 520cca13…)
    assert contracts[CHECK_HAL]["tool"]["template_sha256"] == HAL_SHA
    assert contracts.probe_additions[CVE][CHECK_HAL]["tool"]["template_sha256"] == HAL_SHA
    assert contracts.probe_additions[CVE][CHECK_HAL]["validation_status"] == "verified"


# --------------------------------------------------------------------------- #
# (d) the credential is scoped to the JSON:API sha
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


def test_the_credential_is_allowlisted_per_exact_artifact_sha(tmp_path):
    registry, directory = _registry(tmp_path)
    for sha in (HAL_SHA, JSONAPI_SHA):
        decision = resolve_template_auth(CVE, sha, registry=registry,
                                         secret_directory=directory)
        assert decision["ok"] is True and decision["injected"] is True
        assert [h["name"] for h in decision["headers"]] == ["Authorization"]
        # the plaintext password is exposed only as a redaction value
        assert set(decision["redaction_values"]) == {TOKEN, BASIC, PASSWORD}
        assert PASSWORD not in json.dumps(decision["provenance"])
    # an artifact that was never reviewed gets no credential
    for cve, sha in ((CVE, "0" * 64), (OTHER_CVE, JSONAPI_SHA)):
        decision = resolve_template_auth(cve, sha, registry=registry,
                                         secret_directory=directory)
        assert decision["ok"] is True and decision["injected"] is False
    assert set(AUTH_TEMPLATE_HEADER_ALLOWANCE[CVE]) == {HAL_SHA, JSONAPI_SHA}


# --------------------------------------------------------------------------- #
# (e) the adapter binds the runner per CHECK, not per CVE
# --------------------------------------------------------------------------- #
class _Case:
    def __init__(self, cve_id: str, case_id: str):
        self.cve_id = cve_id
        self.case_id = case_id


class _Inner:
    observations_sha256 = "inner"

    def __init__(self, cve_id: str):
        self._cve = cve_id

    def case_for(self, assessment_id: str) -> dict:
        return {"cve_id": self._cve, "case_id": "case-1"}


class _RecordingRunner:
    is_live = True
    name = "recording-runner"
    version = "v3.11.1"

    def __init__(self, template_sha256: str):
        self.template_sha256 = template_sha256
        self.template_id = CVE
        self.bound = []
        self.auth_calls = []

    def bind_candidate(self, *, template_path, template_sha256, template_id,
                       admission_id=None, pinned_stock=None):
        self.bound.append({
            "template_path": str(template_path),
            "template_sha256": template_sha256,
            "template_id": template_id,
            "pinned_stock": pinned_stock,
        })
        self.template_sha256 = template_sha256
        self.template_id = template_id
        return {"template_id": template_id}

    def bind_auth(self, cve_id, *, template_sha256=None, **kwargs):
        self.auth_calls.append((cve_id, template_sha256))
        return {"injected": False}

    def run(self, target_url=None, template_id=None, assessment_id=None):
        assert template_id == self.template_id
        return {
            "template_id": self.template_id,
            "template_sha256": self.template_sha256,
            "runner": self.name,
            "is_live": True,
            "matcher_status": True,
            "matcher_branch": "word:pass,status:pass",
            "response_status": 500,
            "excerpt": ID_LINE,
            "excerpt_sha256": hashlib.sha256(ID_LINE.encode()).hexdigest(),
            "raw_ref": None,
            "raw_sha256": "0" * 64,
            "auth": {"injected": False},
            "contracts": {},
        }


def _adapter(inner: _Inner, runner, contracts) -> "object":
    from adapters.nuclei import NucleiReplayAdapter

    adapter = object.__new__(NucleiReplayAdapter)
    adapter.inner = inner
    adapter.bridge = None
    adapter.contracts = contracts
    adapter.knowledge = None
    adapter.runner = runner
    adapter.catalog = load_catalog()
    adapter.target_url = BASE
    adapter.repo_root = REPO
    adapter.manifest = RawManifest("phase61", repo_root=REPO)
    adapter._nuclei_records = []
    adapter._failures = []
    adapter._artifact_bindings = []
    adapter.native_checks = []
    return adapter


def test_the_adapter_binds_the_runner_to_each_checks_own_artifact():
    contracts = load_nuclei_contracts()
    runner = _RecordingRunner(HAL_SHA)
    adapter = _adapter(_Inner(CVE), runner, contracts)

    adapter.lookup("asm-1", CHECK_HAL)
    adapter.lookup("asm-1", CHECK_JSONAPI)

    assert [item["template_sha256"] for item in runner.bound] == [JSONAPI_SHA]
    assert runner.bound[0]["template_path"] == str(DERIVED_JSONAPI)
    assert runner.bound[0]["pinned_stock"] is True
    assert [item["check_id"] for item in adapter.artifact_bindings()] == [CHECK_JSONAPI]
    # each check's auth request names its own sha
    assert runner.auth_calls == [(CVE, HAL_SHA), (CVE, JSONAPI_SHA)]
    # and the next HAL run re-binds back to the HAL artifact
    adapter.lookup("asm-1", CHECK_HAL)
    assert runner.template_sha256 == HAL_SHA


def test_the_adapter_refuses_a_check_with_no_catalog_artifact():
    contracts = load_nuclei_contracts()
    runner = _RecordingRunner(HAL_SHA)
    adapter = _adapter(_Inner(CVE), runner, contracts)
    with pytest.raises(NucleiRunnerError, match="catalog has no artifact"):
        adapter._bind_check_artifact(CVE, "nuclei_does_not_exist",
                                     {"template_sha256": "1" * 64})


def test_the_adapter_refuses_an_artifact_whose_pin_drifted(tmp_path):
    def mutate(document):
        document["entries"][CVE]["alternates"][0]["template_sha256"] = "0" * 64

    contracts = load_nuclei_contracts()
    runner = _RecordingRunner(HAL_SHA)
    adapter = _adapter(_Inner(CVE), runner, contracts)
    adapter.catalog = _load_mutated(tmp_path, mutate)
    with pytest.raises(NucleiRunnerError, match="does not verify its pin"):
        adapter._bind_check_artifact(CVE, CHECK_JSONAPI,
                                     {"template_sha256": "0" * 64})


def test_a_runner_without_a_binder_is_left_alone():
    class _FixtureLike:
        template_sha256 = HAL_SHA

    contracts = load_nuclei_contracts()
    adapter = _adapter(_Inner(CVE), _FixtureLike(), contracts)
    assert adapter._bind_check_artifact(CVE, CHECK_JSONAPI,
                                        {"template_sha256": JSONAPI_SHA}) == {}


# --------------------------------------------------------------------------- #
# (f) the JSON:API 500 echo is scrubbed before it is read or hashed
# --------------------------------------------------------------------------- #
class _Completed:
    returncode = 0


def _dump(*, echo: str) -> str:
    return (
        f"[{CVE}] Dumped HTTP request for {BASE}{REQUEST_PATH}\n\n\n"
        f"POST {REQUEST_PATH} HTTP/1.1\n"
        "Host: 127.0.0.1:8951\n"
        f"Authorization: {BASIC}\n"
        f"Php-Auth-Pw: {PASSWORD}\n"
        "Content-Type: application/vnd.api+json\n\n\n"
        f"[{CVE}] Dumped HTTP response {BASE}{REQUEST_PATH}\n\n"
        "HTTP/1.1 500 Internal Server Error\n"
        "Content-Type: application/vnd.api+json\n\n"
        f"{echo}\n{ID_LINE}\n"
    )


def _runner(tmp_path: Path, *, echo: str) -> SubprocessNucleiRunner:
    def fake_subprocess(argv, **kwargs):
        out = Path(argv[argv.index("-o") + 1])
        rr = Path(argv[argv.index("-srd") + 1]) / "http"
        rr.mkdir(parents=True, exist_ok=True)
        (rr / "dump-00.txt").write_text(_dump(echo=echo), encoding="utf-8")
        out.write_text(json.dumps({
            "template-id": CVE, "matcher-status": True,
            "matched-at": BASE + REQUEST_PATH, "url": BASE,
            "request": (f"POST {REQUEST_PATH} HTTP/1.1\nAuthorization: {BASIC}\n"
                        f"Php-Auth-Pw: {PASSWORD}"),
            "response": "HTTP/1.1 500 Internal Server Error\n",
        }) + "\n", encoding="utf-8")
        return _Completed()

    return SubprocessNucleiRunner(
        manifest=RawManifest("phase61-nuclei", repo_root=REPO),
        template_path=DERIVED_JSONAPI, template_sha256=JSONAPI_SHA,
        template_id=CVE, subprocess_runner=fake_subprocess, workdir=tmp_path,
        verify_binary=False, run_id="phase61", pinned_stock=True, allowed_origin=BASE,
    )


def test_the_jsonapi_500_echo_is_redacted_in_excerpt_and_artifacts(tmp_path):
    registry, directory = _registry(tmp_path)
    echo = json.dumps({"errors": [{"meta": {"exception": (
        f"Authorization: {BASIC} Php-Auth-Pw: {PASSWORD} "
        "Map->setValue(Object(GuzzleHttp\\Psr7\\FnStream))")}}]})
    runner = _runner(tmp_path, echo=echo)
    runner.bind_auth(CVE, registry=registry, secret_directory=directory)
    finding = runner.run(BASE)

    assert finding["matcher_status"] is True
    assert ID_LINE in finding["excerpt"]
    blob = json.dumps(finding)
    for secret in (TOKEN, BASIC, PASSWORD):
        assert secret not in blob, secret
    written = "\n".join(
        path.read_text(encoding="utf-8", errors="replace")
        for path in sorted(Path(finding["output_dir"]).rglob("*")) if path.is_file()
    )
    assert ID_LINE in written
    for secret in (TOKEN, BASIC, PASSWORD):
        assert secret not in written, secret
    # the recorded hash is the hash of the SCRUBBED bytes
    assert finding["raw_sha256"] == _sha(Path(finding["raw_ref"]))
    assert finding["auth"]["artifact_occurrences_redacted"] >= 2
    assert finding["auth"]["values_recorded"] is False


def test_the_redaction_keeps_the_decisive_line_in_a_one_line_trace():
    trace = ('{"errors":[{"meta":{"exception":"Php-Auth-Pw: ' + PASSWORD
             + ' ... uid=33(www-data) gid=33(www-data) groups=33(www-data)"}}]}')
    cleaned = redact(trace)
    assert PASSWORD not in cleaned
    assert ID_LINE in cleaned
    assert redact_fixture_text(trace, secrets=[PASSWORD]).count(PASSWORD) == 0


# --------------------------------------------------------------------------- #
# (g) mutation sensitivity: the guards above are not vacuous
# --------------------------------------------------------------------------- #
def test_removing_the_php_auth_patterns_makes_the_same_trace_leak(monkeypatch):
    """Mutation: drop the Php-Auth-* rules -> the password leaks again."""
    import runtime.policy as policy

    trace = f"Php-Auth-Pw: {PASSWORD}"
    assert PASSWORD not in redact(trace)
    kept = [(pattern, replacement) for pattern, replacement in policy._REDACTION_PATTERNS
            if "php" not in pattern.pattern.lower()]
    monkeypatch.setattr(policy, "_REDACTION_PATTERNS", tuple(kept))
    assert PASSWORD in policy.redact(trace)      # the guard would now fail


def test_removing_the_secret_values_leaves_an_unlabelled_echo(monkeypatch):
    """Mutation: patterns alone cannot know the plaintext password's value."""
    # the password is echoed without any label the pattern set knows
    trace = json.dumps({"debug": {"value": PASSWORD}})
    assert PASSWORD not in redact(trace, secrets=[PASSWORD])
    # without the value-level scrub the same trace keeps it -> the runner test
    # above would be red, which is exactly the leak D-114 closes.
    assert PASSWORD in redact(trace)
    assert PASSWORD in redact_fixture_text(trace, secrets=[])


def test_without_the_resolved_values_the_artifact_keeps_the_echo(tmp_path):
    """Mutation: the pre-scrub runner output contains the credential."""
    registry, directory = _registry(tmp_path)
    echo = f"Php-Auth-Pw: {PASSWORD} uid=33"
    runner = _runner(tmp_path, echo=echo)
    runner.bind_auth(CVE, registry=registry, secret_directory=directory)
    # simulate the pre-D-114 runner: no value list, so no scrub can run
    runner.auth_redaction_values = []
    finding = runner.run(BASE)
    leaked = _all_text(Path(finding["output_dir"]))
    assert PASSWORD in leaked and finding["auth"]["artifact_occurrences_redacted"] == 0


def _all_text(directory: Path) -> str:
    return "\n".join(path.read_text(encoding="utf-8", errors="replace")
                     for path in sorted(Path(directory).rglob("*")) if path.is_file())
