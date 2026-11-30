"""Phase 9 — live contract v2 (§12 D-064/D-065): Accept header + RSSSL readme probe.

Everything here is offline: ``FakeTransport`` + the mock provider.  No socket,
no SSH, no real API call, no target state.

Covered:

(a) ``request_overrides[probe_config_application_public]`` makes the 23752 probe
    send ``Accept: */*`` while the frozen mapping request stays byte-identical;
(b) ``probe_additions[CVE-2024-10924][observe_plugin_readme_version]`` shows up in
    the coordinator's candidate tasks, extracts ``9.1.1.1`` from ``readme.txt``
    and decides ``B=True`` independently of 2FA (2fa_off → Not Applicable, branch b);
(c) offline / replay modes keep their old behaviour (no v2 layers ⇒ old tasks and
    predictions; offline-replay still matches the phase-1 baseline);
(d) the v2 contract has a new sha256 (≠ the v1 ``4da02579…``) and the live run
    manifest records it.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import cli
from adapters.benchmark import DEFAULT_CATALOG_VERSION
from adapters.live import LIVE_CONTRACTS_PATH, LiveAdapter, load_live_contracts
from provider.interpreter import MockContractInterpreter
from rules import conclusion as conclusion_rules
from runtime.coordinator import Coordinator
from runtime.executor import Executor
from runtime.ledger import Ledger
from runtime.policy import validate_check_request
from runtime.raw_manifest import RawManifest
from runtime.transport import FakeTransport

BASE = "http://127.0.0.1:8080"
REPO = Path(__file__).resolve().parents[3]
#: Recorded sha256 prefix of the v1 live contract (CURRENT_STATE §119/§121).
V1_LIVE_SHA_PREFIX = "4da02579"

JOOLMA_XML = "<extension><name>files_joomla</name><version>4.2.7</version></extension>"
CONFIG_JSON = json.dumps({"data": [{"attributes": {
    "dbprefix": "jos_", "sitename": "demo", "host": "127.0.0.1", "user": "demo",
}}]})

RSS_README = (
    "=== Really Simple Security ===\n"
    "Contributors: reallysimpleplugins\n"
    "Tags: security, 2fa, login\n"
    "Requires at least: 5.0\n"
    "Tested up to: 6.7\n"
    "Stable tag: 9.1.1.1\n"
    "Requires PHP: 7.4\n"
    "\n"
    "== Description ==\n"
    "Security plugin.\n"
)

#: 2FA OFF: the plugin does not enqueue its asset on /wp-login.php (pilot §122
#: finding 2), so the only version signal left is the static readme.txt.
LOGIN_NO_ASSET = "<html><head><title>Log In</title></head><body><form id='loginform'></form></body></html>"

TWO_FA_ROUTE = "/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding"
README_PATH = "/wp-content/plugins/really-simple-ssl/readme.txt"


def _case(services, case_id):
    assessment_id = services.bridge.assessment_id(case_id)
    return assessment_id, services.bridge.case_view(assessment_id)


def _adapter(services, transport, tmp_path, target_config, contracts=None, run_id="phase9"):
    return LiveAdapter(
        bridge=services.bridge,
        knowledge=services.knowledge,
        transport=transport,
        target_config=target_config,
        raw_dir=tmp_path / run_id / "raw",
        raw_manifest=RawManifest(run_id, repo_root=REPO),
        evidence_contracts=contracts if contracts is not None else services.live_contracts,
        repo_root=REPO,
    )


def _coordinator(services, adapter, run_id, case_id):
    assessment_id, case_view = _case(services, case_id)
    knowledge = services.knowledge.get(case_view["cve_id"])
    request = services.bridge.assessment_request(
        assessment_id, allowed_paths=adapter.allowed_paths_for(case_view["cve_id"], knowledge),
        catalog_version=DEFAULT_CATALOG_VERSION, access_model="U", target_url=BASE,
    )
    ledger = Ledger(run_id)
    coordinator = Coordinator(
        request=request, knowledge=knowledge, ledger=ledger,
        providers=services.live_providers(),
        executor=Executor(request, adapter, run_id, mode="live"),
        replay_adapter=adapter, methods_ctx=services.ctx, bridge=services.bridge,
        worker_mode="evidence",
        source_dependency_groups=services.evidence.source_dependency_groups,
        b_deriver=conclusion_rules.b_from_version_claim,
        raw_manifest=adapter.manifest, evidence_contracts=adapter.contracts,
    )
    return coordinator, knowledge, assessment_id


def _run_live_case(services, tmp_path, case_id, responses, contracts=None, run_id="phase9"):
    transport = FakeTransport(responses=responses)
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": BASE}},
                       contracts=contracts, run_id=run_id)
    coordinator, knowledge, assessment_id = _coordinator(services, adapter, run_id, case_id)
    result = coordinator.run()
    claims = {
        record["payload"]["assertion_id"]: record["payload"]
        for record in coordinator.ledger.records
        if record["kind"] == "claim" and record.get("assessment_id") == assessment_id
        and record["payload"].get("value") in ("True", "False")
    }
    tasks = [
        record["payload"]["check_id"]
        for record in coordinator.ledger.records
        if record["kind"] == "task" and record.get("assessment_id") == assessment_id
    ]
    return {
        "transport": transport, "adapter": adapter, "coordinator": coordinator,
        "result": result, "decision": result.decision, "claims": claims, "tasks": tasks,
        "knowledge": knowledge, "assessment_id": assessment_id,
    }


def _interpreter_claim(role: str, contracts, check_id: str, assertion: str, excerpt: str) -> dict:
    provider = MockContractInterpreter(role, contracts)
    payload = {
        "assessment_id": "asm-000000000000000000000000",
        "cve_id": "CVE-2024-10924",
        "assertion_id": assertion,
        "check_id": check_id,
        "observation_id": "obs-unit",
        "excerpt": excerpt,
        "contract": {},
        "scope": {},
    }
    messages = [
        {"role": "system", "content": "unit"},
        {"role": "user", "content": json.dumps(payload)},
    ]
    return json.loads(provider.complete(messages, json_mode=True))


# --------------------------------------------------------------------------- #
# (a) 23752 — effective request carries Accept, mapping is untouched
# --------------------------------------------------------------------------- #
def test_effective_request_precedence_and_mapping_unchanged(services, tmp_path):
    live = load_live_contracts()
    adapter = _adapter(services, FakeTransport(), tmp_path, {})
    public_check = "probe_config_application_public"

    # the frozen mapping request has no headers and its hash is the pinned anchor
    mapping_request = services.knowledge.probe_request("CVE-2023-23752", public_check)
    assert mapping_request == {
        "method": "GET",
        "path": "/api/index.php/v1/config/application?public=true",
    }
    assert services.knowledge.mapping_meta["sha256"] == \
        "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d"

    effective = adapter.effective_request("CVE-2023-23752", public_check)
    assert effective["method"] == "GET"
    assert effective["path"] == "/api/index.php/v1/config/application?public=true"
    assert effective["headers"] == ["Accept: */*"]
    assert adapter.request_source("CVE-2023-23752", public_check) == "request_override"

    # a probe addition supplies the request for a check absent from the mapping
    readme = adapter.effective_request("CVE-2024-10924", "observe_plugin_readme_version")
    assert readme == {"method": "GET", "path": README_PATH}
    assert adapter.request_source("CVE-2024-10924", "observe_plugin_readme_version") == "probe_addition"
    # a plain mapping probe is returned unchanged
    joomla = adapter.effective_request("CVE-2023-23752", "observe_joomla_version")
    assert joomla == services.knowledge.probe_request("CVE-2023-23752", "observe_joomla_version")
    assert adapter.request_source("CVE-2023-23752", "observe_joomla_version") == "mapping"

    # the override is a copy, never a mutation of the contract or the mapping
    effective["headers"].append("X-Tampered: 1")
    assert live.request_overrides[public_check]["headers"] == ["Accept: */*"]
    assert services.knowledge.probe_request("CVE-2023-23752", public_check) == mapping_request


def test_23752_live_probe_sends_the_accept_header(services, tmp_path):
    case_id = "CVE-2023-23752__4_2_7_default"
    assessment_id, _ = _case(services, case_id)
    url = f"{BASE}/api/index.php/v1/config/application?public=true"
    transport = FakeTransport(responses={
        f"GET {url}": {"status": 200, "headers": {"Content-Type": "application/vnd.api+json"},
                       "body": CONFIG_JSON},
    })
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": BASE}})

    outcome = adapter.lookup(assessment_id, "probe_config_application_public")

    assert outcome["status"] == "ok"
    assert transport.request_count() == 1
    sent = transport.requests[0]
    assert sent["method"] == "GET"
    assert sent["url"] == url
    assert sent["headers"] == {"Accept": "*/*"}
    # the raw capture is this run's evidence and records the header actually sent
    raw_text = Path(outcome["records"][0]["artifact_ref"]).read_text(encoding="utf-8")
    assert "Accept: */*" in raw_text
    # the mapping still has no Accept header
    assert "headers" not in (services.knowledge.probe_request("CVE-2023-23752",
                                                             "probe_config_application_public") or {})

    # policy proof: without the contract-v2 override the same header is illegal
    base_request = services.knowledge.probe_request("CVE-2023-23752", "probe_config_application_public")
    ok, reason = validate_check_request(
        base_request, BASE, [BASE], adapter.allowed_paths_for("CVE-2023-23752"),
        request_to_send={**base_request, "headers": ["Accept: */*"]},
    )
    assert (ok, reason) == (False, "header_not_allowed")
    ok, reason = validate_check_request(
        adapter.effective_request("CVE-2023-23752", "probe_config_application_public"),
        BASE, [BASE], adapter.allowed_paths_for("CVE-2023-23752"),
    )
    assert (ok, reason) == (True, "ok")

    # request-source provenance is recorded for the audit trail
    entry = adapter.excerpt_provenance()[0]
    assert entry["request_source"] == "request_override"
    assert entry["request_headers"] == ["Accept"]


def test_23752_4_2_7_is_applicable_with_the_effective_request(services, tmp_path):
    case_id = "CVE-2023-23752__4_2_7_default"
    url = f"{BASE}/api/index.php/v1/config/application?public=true"
    run = _run_live_case(services, tmp_path, case_id, {
        f"GET {BASE}/administrator/manifests/files/joomla.xml": {
            "status": 200, "headers": {"Content-Type": "application/xml"}, "body": JOOLMA_XML,
        },
        f"GET {url}": {"status": 200, "headers": {"Content-Type": "application/vnd.api+json"},
                       "body": CONFIG_JSON},
    }, run_id="phase9-23752")

    decision = run["decision"]
    assert decision.B == "True"
    assert decision.prediction == "Applicable"
    assert decision.run_status == "completed"
    assert run["claims"]["p_config_object_readable"]["value"] == "True"
    assert run["claims"]["p_config_object_readable"]["acceptance"] == "accepted"
    config_requests = [r for r in run["transport"].requests if r["url"] == url]
    assert len(config_requests) == 1
    assert config_requests[0]["headers"] == {"Accept": "*/*"}


# --------------------------------------------------------------------------- #
# (b) 10924 — readme probe added to the candidate tasks and to the decision
# --------------------------------------------------------------------------- #
def test_10924_readme_probe_is_a_candidate_task(services, tmp_path):
    case_id = "CVE-2024-10924__9_1_1_1_2fa_off"
    transport = FakeTransport()
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": BASE}})
    coordinator, knowledge, assessment_id = _coordinator(services, adapter, "phase9-candidates", case_id)

    assert coordinator._has_probe_for("p_version_observed") is True
    coordinator.ledger.init_assertions(
        conclusion_rules.assertion_ids_for(knowledge), assessment_id=assessment_id,
        cve_id=knowledge.cve_id, scope_key=coordinator.scope_key,
    )
    candidates = {task.check_id: task for task in coordinator._candidate_tasks()}

    assert "observe_plugin_readme_version" in candidates
    task = candidates["observe_plugin_readme_version"]
    assert task.assertions == ["p_version_observed"]
    assert task.params["method"] == "GET"
    assert task.params["path"] == README_PATH
    assert task.role == "recon"
    probe_view = coordinator._probe_contracts()["observe_plugin_readme_version"]
    assert probe_view["maps_to"] == "p_version_observed"
    assert probe_view["validation_status"] == "verified"
    assert probe_view["added_by"] == "live-contract"

    # the probe's path is allow-listed by the live contract (not by the mapping)
    paths = adapter.allowed_paths_for("CVE-2024-10924")
    assert README_PATH in paths
    assert README_PATH not in adapter.allowed_paths_for("CVE-2023-23752")


def test_10924_2fa_off_gets_b_true_from_readme_and_branch_b(services, tmp_path):
    case_id = "CVE-2024-10924__9_1_1_1_2fa_off"
    run = _run_live_case(services, tmp_path, case_id, {
        f"GET {BASE}/wp-login.php": {"status": 200, "headers": {"Content-Type": "text/html"},
                                     "body": LOGIN_NO_ASSET},
        f"POST {BASE}{TWO_FA_ROUTE}": {
            "status": 404, "headers": {"Content-Type": "application/json"},
            "body": '{"code":"rest_no_route"}',
        },
        f"GET {BASE}{README_PATH}": {
            "status": 200, "headers": {"Content-Type": "text/plain"}, "body": RSS_README,
        },
    }, run_id="phase9-10924-off")

    decision = run["decision"]
    version = run["claims"]["p_version_observed"]
    assert version["value"] == "True"
    assert version["acceptance"] == "accepted"
    assert version["version"] == "9.1.1.1"
    verification = version["details"]["verification"]
    assert verification["checks"]["g7"] == "verified"
    assert verification["checks"]["contract"][0]["extracted"] == "9.1.1.1"
    assert run["claims"]["p_2fa_enabled"]["value"] == "False"
    assert run["claims"]["p_skip_onboarding_route"]["value"] == "False"
    assert decision.B == "True"
    # B=True and every impact path blocked ⇒ branch b (Not Applicable), no Unknown
    assert decision.prediction == "Not Applicable"
    assert decision.run_status == "completed"
    assert "observe_plugin_readme_version" in run["tasks"]
    readme_requests = [r for r in run["transport"].requests
                       if r["url"] == f"{BASE}{README_PATH}"]
    assert len(readme_requests) == 1
    assert readme_requests[0]["headers"] == {}


def test_10924_2fa_on_still_uses_the_asset_and_stays_applicable(services, tmp_path):
    """The addition is additive: a working asset signal is not replaced."""
    case_id = "CVE-2024-10924__9_1_1_1_2fa_on"
    login = (
        "<html><head><link rel='stylesheet' "
        "href='/wp-content/plugins/really-simple-ssl/assets/css/style.min.css?ver=9.1.1.1' />"
        "</head><body><form id='loginform'></form></body></html>"
    )
    run = _run_live_case(services, tmp_path, case_id, {
        f"GET {BASE}/wp-login.php": {"status": 200, "headers": {"Content-Type": "text/html"},
                                     "body": login},
        f"POST {BASE}{TWO_FA_ROUTE}": {
            "status": 400, "headers": {"Content-Type": "application/json"},
            "body": '{"code":"rest_missing_callback_param"}',
        },
    }, run_id="phase9-10924-on")

    assert run["decision"].prediction == "Applicable"
    assert run["decision"].B == "True"
    assert "observe_plugin_readme_version" not in run["tasks"]
    assert run["transport"].request_count() == 2


def test_readme_404_and_trunk_are_ambiguity_not_false(services):
    live = load_live_contracts()

    not_found = (
        "HTTP/1.1 404 Not Found\nContent-Type: text/html\n\n"
        "<html><body>Not Found</body></html>"
    )
    claim = _interpreter_claim("recon", live, "observe_plugin_readme_version",
                               "p_version_observed", not_found)
    assert claim["value"] == "Unknown"
    assert claim["version"] is None

    trunk = RSS_README.replace("Stable tag: 9.1.1.1", "Stable tag: trunk")
    claim = _interpreter_claim("recon", live, "observe_plugin_readme_version",
                               "p_version_observed", trunk)
    assert claim["value"] == "Unknown"
    assert claim["version"] is None

    claim = _interpreter_claim("recon", live, "observe_plugin_readme_version",
                               "p_version_observed", RSS_README)
    assert claim["value"] == "True"
    assert claim["version"] == "9.1.1.1"


# --------------------------------------------------------------------------- #
# (c) offline / replay modes are unchanged
# --------------------------------------------------------------------------- #
def test_replay_contracts_carry_no_v2_layers(services, tmp_path):
    replay = services.evidence.contracts
    live = services.live_contracts

    assert isinstance(live, dict) and hasattr(live, "probe_additions")
    assert "observe_plugin_readme_version" in live
    assert "observe_plugin_readme_version" not in replay
    assert getattr(replay, "probe_additions", None) is None
    assert getattr(replay, "request_overrides", None) is None

    # a replay-mode coordinator sees the old probe view only
    case_id = "CVE-2024-10924__9_1_1_1_2fa_off"
    assessment_id, case_view = _case(services, case_id)
    knowledge = services.knowledge.get(case_view["cve_id"])
    request = services.bridge.assessment_request(
        assessment_id, allowed_paths=cli._allowed_paths(knowledge),
        catalog_version=DEFAULT_CATALOG_VERSION,
    )
    replay_adapter = services.replay
    coordinator = Coordinator(
        request=request, knowledge=knowledge, ledger=Ledger("phase9-replay"),
        providers=services.providers,
        executor=Executor(request, replay_adapter, "phase9-replay", mode="offline"),
        replay_adapter=replay_adapter, methods_ctx=services.ctx, bridge=services.bridge,
        evidence_contracts=replay,
    )
    assert "observe_plugin_readme_version" not in coordinator._probe_contracts()
    assert all(task.check_id != "observe_plugin_readme_version"
               for task in coordinator._candidate_tasks())


def test_offline_replay_still_matches_the_phase1_baseline(tmp_path):
    baseline = json.loads(
        (cli.HERE / "tests" / "baseline" / "offline-replay-phase1.json").read_text()
    )["cases"]
    out = tmp_path / "offline"
    rc = cli.main(["offline-replay", "--run-id", "phase9-regression", "--out", str(out)])
    assert rc == 0

    decisions = {
        decision["assessment_id"]: decision
        for decision in json.loads((out / "decisions.json").read_text())["decisions"]
    }
    assert set(decisions) == {case["assessment_id"] for case in baseline}
    for case in baseline:
        decision = decisions[case["assessment_id"]]
        assert decision["prediction"] == case["prediction"]
        assert decision["B"] == case["B"]
        assert decision["run_status"] == case["run_status"]
        assert decision["stop_reason"] == case["stop_reason"]
        assert decision["rounds"] == case["rounds"]
        assert [
            {"path_id": p["path_id"], "value": p["value"], "conditions": p["conditions"]}
            for p in decision["P_i"]
        ] == case["P_i"]


# --------------------------------------------------------------------------- #
# (d) contract v2 sha + manifest record
# --------------------------------------------------------------------------- #
def test_contract_v2_has_a_new_hash_and_is_recorded_in_the_manifest(tmp_path, capsys):
    live = load_live_contracts()
    import hashlib

    assert live.meta["version"] == "fusion-v2/evidence-contracts-live-7"
    assert live.meta["sha256"] == hashlib.sha256(LIVE_CONTRACTS_PATH.read_bytes()).hexdigest()
    assert not live.meta["sha256"].startswith(V1_LIVE_SHA_PREFIX)
    assert live.meta["n_checks"] == 15
    assert live.meta["n_request_overrides"] == 1
    assert live.meta["n_probe_additions"] == 1

    target = tmp_path / "targets.json"
    target.write_text(json.dumps({
        "CVE-2023-23752__4_2_7_default": {"base_url": BASE, "transport_location": "offline-fake"},
    }), encoding="utf-8")
    responses = tmp_path / "responses.json"
    responses.write_text(json.dumps({
        f"GET {BASE}/administrator/manifests/files/joomla.xml": {
            "status": 200, "headers": {"Content-Type": "application/xml"}, "body": JOOLMA_XML,
        },
        f"GET {BASE}/api/index.php/v1/config/application?public=true": {
            "status": 200, "headers": {"Content-Type": "application/vnd.api+json"},
            "body": CONFIG_JSON,
        },
    }), encoding="utf-8")
    out = tmp_path / "run"
    rc = cli.main([
        "live", "--transport", "fake", "--provider", "mock",
        "--target-config", str(target), "--fake-responses", str(responses),
        "--cases", "CVE-2023-23752__4_2_7_default",
        "--run-id", "phase9-contract", "--out", str(out),
    ])
    capsys.readouterr()
    assert rc == 0

    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["live_contracts"]["version"] == "fusion-v2/evidence-contracts-live-7"
    assert manifest["live_contracts"]["sha256"] == live.meta["sha256"]
    assert manifest["live_contracts"]["n_checks"] == 15
    assert manifest["live_contracts"]["n_request_overrides"] == 1
    assert manifest["live_contracts"]["n_probe_additions"] == 1
    # the frozen mapping anchor is unchanged by the live contract bump
    assert manifest["mapping"]["sha256"] == \
        "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d"

    provenance = json.loads((out / "provenance.json").read_text(encoding="utf-8"))
    assert provenance["live"]["n_request_overrides"] == 1
    assert provenance["live"]["n_probe_additions"] == 1
    assert provenance["live"]["contracts_sha256"] == live.meta["sha256"]
    sources = {entry["check_id"]: entry["request_source"]
               for entry in provenance["excerpts"]}
    assert sources["probe_config_application_public"] == "request_override"
