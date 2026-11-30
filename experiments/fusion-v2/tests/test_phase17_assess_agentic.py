"""Phase 17 — D-075 agentic assessment command (URL + CVE -> verdict).

Everything here is **offline**: mock providers, a deterministic fake recon
transport and the saved V12 nuclei / simulated-WPScan fixtures.  No socket, no
WPScan/nuclei binary, no DeepSeek call and no lab state is touched.

Coverage (task acceptance):
  (a) ``assess`` (mock) on CVE-2021-24917 vuln/fixed -> Applicable / NA-a, with a
      ``coordinator -> nuclei -> WPScan -> verifier`` trace;
  (b) the coordinator can choose WPScan when plugin/version is missing (mock plan
      suggests WPScan);
  (c) a WPScan no-match/no-version is an accepted ``Unknown`` claim with its own
      raw ref, and the coordinator can supplement the readme probe;
  (d) a real DeepSeek call missing a key/model reports the variable NAME (never a
      value) and does not fall back to mock; ``validate-config`` sees all 5 keys;
  (e) tool flags OFF -> the assessment runs the recon probes only (old behaviour);
  plus pin/scope checks and the frozen-anchor regression.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import pytest

import cli
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter
from runtime.assess import WPSCAN_DECISION_POLICY, wpscan_eligibility
from runtime.env import parse_env_file
from runtime.nuclei_runner import (
    BINARY_SHA256,
    NUCLEI_FLAG_ENV,
    TEMPLATE_ID,
    TEMPLATE_SHA256,
    FixtureNucleiRunner,
)
from runtime.transport import FakeTransport
from runtime.wpscan_runner import (
    DEMO_FLAG_ENV,
    FIXTURES_DIR,
    WPSCAN_VERSION_PIN,
    FixtureWpscanRunner,
)

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

VULN = "CVE-2021-24917__vuln"
FIXED = "CVE-2021-24917__fixed"
URL = "http://127.0.0.1:8830"
NUCLEI_CHECK = "nuclei_24917"
WPSCAN_CHECK = "wpscan_24917_version"
README_CHECK = "observe_plugin_readme_version"
REDIRECT_CHECK = "probe_secret_login_redirect"

#: frozen anchors (same set as phases 15/16) — this work must not move them
ANCHORS = {
    "notes/collector-mapping-30cve.md":
        "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d",
    "experiments/methods/methods.py":
        "f129afd3576a68fef2e24e82005410fca0f1a838564f4b3254bb876c5f429a6a",
    "experiments/methods/metrics.py":
        "507b07e8fd3c321bca9df35d9b7f1767085b62a26b1d72c669981b7966e69ae2",
    "experiments/methods/data/cases.json":
        "504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f",
    "experiments/fusion-v2/config/evidence-contracts.json":
        "d4f691c4107fda8ef47ada61cf7210319e115eead7ba7d7186c0bf58a0d726ab",
    "experiments/fusion-v2/config/evidence-contracts-live.json":
        "82f7f7e74c995ee26db1f2ad92da12d0286f50203351aac82e04d370734261bd",
    # D-094 (2026-11-17): tightened the 25213 upload-success witness (both locations)
    # D-103 rev.2 (2026-11-20): 6553 impact artifact rebuilt with the flush+die payload
    # D-104 (2026-11-22): 6553 impact validation_status promoted pending -> verified
    # D-109 (2026-11-24): CVE-2019-6340's nuclei check + probe addition now pin the
    # DERIVED hal_json template (same body/matcher, + Content-Type/Accept
    # application/hal+json); the pinned hash moved, every other check is untouched.
    "experiments/fusion-v2/config/evidence-contracts-nuclei.json":
        "70d157b73b2b9451dbc693a91286bc9fee63e57c004babf8cb74aa4662e94cf0",
    "experiments/fusion-v2/config/benchmark-eligibility.json":
        "89f565dc6ce8d2cb050caacffcf9220f09bae4a901e1413a70ebf069c62c89d0",
    "experiments/fusion-v2/benchmark-freeze-manifest.json":
        "af6beef64c686ab935618293be9ab4e41992247a54b4c09c5c401d1d84f97eea",
    "experiments/fusion-v2/benchmark-freeze-manifest-fix-v1.json":
        "790caf5f7832ab1538cd4d7cec4e272ca7fcdf050b72f15937c0d1f6d046adc2",
    "experiments/methods/nuclei/templates/CVE-2021-24917.yaml":
        "284256028761e20c97bad3ab670e6f1bd3d9e2a66cc4f897f2114fa467b6cd21",
}

#: deterministic fake recon responses (only used when a recon check is chosen)
FAKE_RESPONSES = {
    f"GET {URL}/wp-content/plugins/wps-hide-login/readme.txt": {
        "status": 200, "headers": {"Content-Type": "text/plain"},
        "body": "=== WPS Hide Login ===\nStable tag: 1.9\n",
    },
    f"GET {URL}/wp-login.php": {
        "status": 302, "headers": {"Location": f"{URL}/-/-/-/-/-/-/-/-/-/-/"},
    },
}


def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class _PreferredPlanner(MockProvider):
    """Deterministic planner: take the first preferred check that is a candidate."""

    role = "coordinator"

    def __init__(self, preference):
        self.preference = list(preference)

    def _coordinator(self, ctx: dict) -> dict:
        candidates = ctx.get("candidate_tasks") or []
        if not candidates:
            return {"kind": "plan", "stop": True, "stop_reason": "no-candidate-task"}
        chosen = None
        for check_id in self.preference:
            chosen = next((item for item in candidates if item.get("check_id") == check_id), None)
            if chosen:
                break
        chosen = chosen or candidates[0]
        return {
            "kind": "plan", "stop": False,
            "task_id": chosen.get("task_id"),
            "discriminating_question": chosen.get("discriminating_question"),
            "why_useful": chosen.get("why_useful"),
        }


def _args(tmp_path, **overrides) -> argparse.Namespace:
    values = dict(
        url=URL, cve="CVE-2021-24917", provider="mock", transport="fake",
        tools="on", allow_native_tools=False, nuclei_binary=None, wpscan_binary=None,
        case_id=VULN, fake_responses=None, run_id="test-assess",
        out=str(tmp_path / "run"), config=str(cli.DEFAULT_CONFIG), timeout=5.0,
    )
    values.update(overrides)
    return argparse.Namespace(**values)


def _providers(services, preference, contracts):
    providers = {role: MockProvider(role) for role in ("coordinator", "verifier")}
    providers["coordinator"] = _PreferredPlanner(preference)
    for role in ("recon", "nuclei", "specialist"):
        providers[role] = MockContractInterpreter(role, contracts)
    return providers


def _run(services, args, preference, *, contracts=None, transport=None,
         nuclei_runner=None, wpscan_runner=None):
    contracts = contracts if contracts is not None else cli._assess_contracts(services, True)
    return cli._run_assess(
        args,
        providers=_providers(services, preference, contracts),
        transport=transport or FakeTransport(responses=FAKE_RESPONSES),
        nuclei_runner=nuclei_runner,
        wpscan_runner=wpscan_runner,
    )


def _step(report, check_id):
    return next(step for step in report["steps"] if step["check_id"] == check_id)


@pytest.fixture()
def tool_flags_off(monkeypatch):
    monkeypatch.delenv(NUCLEI_FLAG_ENV, raising=False)
    monkeypatch.delenv(DEMO_FLAG_ENV, raising=False)


# --------------------------------------------------------------------------- #
# 0. anchors / contract / policy data
# --------------------------------------------------------------------------- #
def test_anchors_are_untouched():
    for relative, expected in ANCHORS.items():
        assert _sha256(REPO / relative) == expected, relative


def test_wpscan_decision_policy_is_recorded():
    assert WPSCAN_DECISION_POLICY["version"] == "assess-tool-policy-2026-11-06"
    assert any("readme" in item for item in WPSCAN_DECISION_POLICY["prefer_readme_when"])
    assert any("blocked" in item for item in WPSCAN_DECISION_POLICY["use_wpscan_when"])
    assert "Unknown" in WPSCAN_DECISION_POLICY["no_match_semantics"]


def test_wpscan_eligibility_is_static_and_product_scoped(services):
    whl = services.bridge.case_view(services.bridge.assessment_id(VULN))
    eligible = wpscan_eligibility(whl)
    assert eligible["eligible"] is True
    assert eligible["target_assertion"] == "p_version_observed"
    assert "wps-hide-login" in eligible["plugin_tokens"]

    apache = next(case for case in services.cases if case["cve_id"] == "CVE-2021-41773")
    assert wpscan_eligibility(apache)["eligible"] is False


def test_tool_off_returns_the_frozen_live_contracts(services):
    assert cli._assess_contracts(services, False) is services.live_contracts
    merged = cli._assess_contracts(services, True)
    assert NUCLEI_CHECK in merged and WPSCAN_CHECK in merged
    assert NUCLEI_CHECK not in services.live_contracts
    assert WPSCAN_CHECK not in services.live_contracts


# --------------------------------------------------------------------------- #
# (a) assess (mock) on both builds: verdicts + coordinator->nuclei->wpscan trace
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("case_id,expected", [(VULN, "Applicable"), (FIXED, "Not Applicable")])
def test_assess_mock_verdicts_and_tool_trace(tmp_path, services, tool_flags_off, case_id, expected):
    args = _args(tmp_path, case_id=case_id, run_id=f"test-assess-{case_id.split('__')[-1]}")
    report = _run(services, args, [NUCLEI_CHECK, WPSCAN_CHECK])

    assert report["ok"] is True and report["rc"] == 0
    assert report["prediction"] == expected
    assert report["run_status"] == "completed"
    assert report["stop_reason"] == "enough-evidence"
    assert report["missing"] == []
    # D-093 §A: the Nuclei branch dispatches its check first; the Recon branch runs
    # concurrently, so an extra read-only recon probe may appear in the trace.
    assert report["scheduler"]["mode"] == "parallel"
    assert report["scheduler"]["runtimes_overlap"] is True
    assert report["tool_sequence"][0] == NUCLEI_CHECK
    assert NUCLEI_CHECK in report["tool_sequence"]
    assert WPSCAN_CHECK in report["tool_sequence"]
    roles = [step["role"] for step in report["steps"]]
    assert roles[0] == "nuclei" and "specialist" in roles
    for step in report["steps"]:
        observation = step["observations"][0]
        assert observation["artifact_refs"] and observation["artifact_hashes"]
        assert step["claims"] and step["verifier"]["acceptance"] in ("accepted", "pending", "rejected")

    if expected == "Applicable":
        assert report["B"] == "True" and report["P_i"] == ["True"]
        assert report["evidence_refs"]
        assert "B=True" in report["reason"] and "path" in report["reason"]
    else:
        assert report["B"] == "False"
        assert report["P_i"] == ["Unknown"]      # nuclei no-match is not a False precondition
        assert "branch a" in report["reason"]

    # the verdict is reproducible from the written bundle
    run_dir = Path(report["out_dir"])
    written = json.loads((run_dir / "assess-report.json").read_text(encoding="utf-8"))
    assert written["prediction"] == expected
    assert written["tool_sequence"][0] == NUCLEI_CHECK
    assert WPSCAN_CHECK in written["tool_sequence"]
    assert (run_dir / "ledger.jsonl").is_file()


def test_assess_version_provenance_names_the_real_source(tmp_path, services, tool_flags_off):
    report = _run(services, _args(tmp_path, run_id="test-assess-prov"), [NUCLEI_CHECK, WPSCAN_CHECK])
    versions = report["version_claims"]
    assert len(versions) == 1
    version = versions[0]
    assert version["check_id"] == WPSCAN_CHECK
    assert version["source_tool"] == "wpscan"
    assert version["version"] == "1.9"
    assert version["raw_refs"]
    # WPScan reads the readme Stable tag, so the claim is not independent of a readme source
    step = _step(report, WPSCAN_CHECK)
    assert step["verifier"]["dependency_group"] == "same-readme:plugin_readme"


# --------------------------------------------------------------------------- #
# (b) the coordinator can choose WPScan when plugin/version is missing
# --------------------------------------------------------------------------- #
def test_coordinator_can_select_wpscan_when_version_is_missing(tmp_path, services, tool_flags_off):
    report = _run(services, _args(tmp_path, run_id="test-assess-wpscan"), [WPSCAN_CHECK, README_CHECK])

    # D-093 §A: the nuclei branch may also run its own check concurrently; the
    # specialist is still the planner's choice for the missing version.
    assert WPSCAN_CHECK in report["tool_sequence"]
    step = _step(report, WPSCAN_CHECK)
    assert step["role"] == "specialist"
    assert step["claims"][0]["value"] == "True"
    assert step["claims"][0]["version"] == "1.9"
    assert report["B"] == "True"


# --------------------------------------------------------------------------- #
# (c) WPScan no-match / no version -> Unknown; coordinator may run the readme
# --------------------------------------------------------------------------- #
def _wpscan_fixture_without(tmp_path, *, drop_version: bool) -> Path:
    document = json.loads((FIXTURES_DIR / f"{VULN}.json").read_text(encoding="utf-8"))
    document["__fixture__"] = "SIMULATED WPScan fixture — negative/no-version control"
    plugin = document["plugins"]["wps-hide-login"]
    if drop_version:
        plugin.pop("version", None)
    else:
        document["plugins"] = {}
    path = tmp_path / ("no-version.json" if drop_version else "plugin-absent.json")
    path.write_text(json.dumps(document, indent=1), encoding="utf-8")
    return path


@pytest.mark.parametrize("drop_version", [True, False])
def test_wpscan_no_match_is_unknown_and_readme_can_supplement(
    tmp_path, services, tool_flags_off, drop_version
):
    fixture = _wpscan_fixture_without(tmp_path, drop_version=drop_version)
    runner = FixtureWpscanRunner(services.bridge, case_files={VULN: fixture})
    report = _run(
        services, _args(tmp_path, run_id=f"test-assess-nomatch-{drop_version}"),
        [WPSCAN_CHECK, README_CHECK], wpscan_runner=runner,
    )

    wpscan_step = _step(report, WPSCAN_CHECK)
    claim = wpscan_step["claims"][0]
    assert claim["value"] == "Unknown"
    assert claim["value"] != "False"
    assert claim["acceptance"] == "accepted"          # honest abstention, recorded
    assert claim["evidence_refs"]
    observation = wpscan_step["observations"][0]
    assert observation["artifact_refs"] == [str(fixture)]
    assert wpscan_step["verifier"]["acceptance"] == "accepted"

    # the coordinator then used the readme probe as a separate claim
    readme_step = _step(report, README_CHECK)
    assert readme_step["role"] == "recon"
    assert readme_step["claims"][0]["value"] == "True"
    assert readme_step["claims"][0]["version"] == "1.9"
    assert readme_step["verifier"]["independent"] is False   # same-readme dependency

    # the WPScan Unknown keeps its own source; the readme result is not relabelled
    versions = {item["check_id"]: item for item in report["version_claims"]}
    assert versions[WPSCAN_CHECK]["value"] == "Unknown"
    assert versions[WPSCAN_CHECK]["version"] is None
    assert versions[WPSCAN_CHECK]["raw_refs"] == [str(fixture)]
    assert versions[README_CHECK]["value"] == "True"
    assert versions[README_CHECK]["version"] == "1.9"

    # the ledger keeps the rejected-for-decision (Unknown) claim record too
    ledger_records = [
        json.loads(line) for line in
        (Path(report["out_dir"]) / "ledger.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    wpscan_claims = [r for r in ledger_records if r["kind"] == "claim"
                     and (r["payload"].get("details") or {}).get("check_id") == WPSCAN_CHECK]
    assert wpscan_claims and wpscan_claims[0]["payload"]["value"] == "Unknown"


# --------------------------------------------------------------------------- #
# (c2) an Unknown verdict must carry missing[] with the three contract fields
# --------------------------------------------------------------------------- #
def test_unknown_verdict_carries_missing_facts(tmp_path, services, tool_flags_off):
    from runtime.transport import stub_response

    fixture = _wpscan_fixture_without(tmp_path, drop_version=True)
    runner = FixtureWpscanRunner(services.bridge, case_files={VULN: fixture})
    report = _run(
        services, _args(tmp_path, run_id="test-assess-unknown"),
        [NUCLEI_CHECK, WPSCAN_CHECK], wpscan_runner=runner,
        transport=FakeTransport(responder=stub_response),
    )
    assert report["prediction"] == "Unknown"
    assert report["run_status"] == "completed"
    assert report["missing"], "Unknown must explain what is still missing"
    for item in report["missing"]:
        assert set(item) == {"assertion", "needed_evidence", "blocker"}
        assert item["needed_evidence"] and item["blocker"]
    assert any(item["assertion"] in ("p_version_observed", "B") for item in report["missing"])


# --------------------------------------------------------------------------- #
# (d) DeepSeek: missing key/model names the variable; never falls back to mock
# --------------------------------------------------------------------------- #
def _deepseek_env():
    return parse_env_file(FUSION_ROOT / ".env")


def test_deepseek_missing_key_reports_the_variable_name_only(tmp_path, monkeypatch, capsys):
    env = _deepseek_env()
    key_name = "FUSION_V2_DEEPSEEK_COORDINATOR_API_KEY"
    secret = env.get(key_name)
    assert secret, "the local .env must contain the 5 DeepSeek keys for this check"
    monkeypatch.delenv(key_name, raising=False)

    rc = cli.main([
        "assess", "--url", URL, "--cve", "CVE-2021-24917", "--provider", "deepseek",
        "--transport", "fake", "--tools", "off", "--case-id", VULN,
        "--run-id", "test-assess-deepseek-key", "--out", str(tmp_path / "ds-key"),
    ])
    captured = capsys.readouterr()
    text = captured.out + captured.err
    assert rc == 1
    assert key_name in text
    assert secret not in text                     # never print the value
    payload = json.loads(captured.err)
    assert payload["fallback"] is False
    assert payload["missing_env"] == [key_name]


def test_deepseek_missing_model_reports_the_model_variable(tmp_path, monkeypatch, capsys):
    env = _deepseek_env()
    model_name = "FUSION_V2_COORDINATOR_MODEL"
    monkeypatch.delenv(model_name, raising=False)

    rc = cli.main([
        "assess", "--url", URL, "--cve", "CVE-2021-24917", "--provider", "deepseek",
        "--transport", "fake", "--tools", "off", "--case-id", VULN,
        "--run-id", "test-assess-deepseek-model", "--out", str(tmp_path / "ds-model"),
    ])
    captured = capsys.readouterr()
    assert rc == 1
    assert model_name in (captured.out + captured.err)
    # restore inside the process so a later test is not affected
    if env.get(model_name):
        monkeypatch.setenv(model_name, env[model_name])


def test_validate_config_sees_all_five_keys_and_models(capsys):
    rc = cli.main(["validate-config"])
    captured = capsys.readouterr()
    assert rc == 0
    report = json.loads(captured.out)
    assert report["ok"] is True
    assert all(role["key_configured"] for role in report["config_check"]["roles"].values())
    assert all(model["model_configured"] for model in report["config_check"]["models"].values())


# --------------------------------------------------------------------------- #
# (e) tool flags OFF -> recon-only assessment (the previous behaviour)
# --------------------------------------------------------------------------- #
def test_tools_off_runs_only_recon_probes(tmp_path, services, tool_flags_off):
    report = _run(
        services, _args(tmp_path, tools="off", run_id="test-assess-off"),
        [NUCLEI_CHECK, WPSCAN_CHECK, README_CHECK, REDIRECT_CHECK],
        contracts=cli._assess_contracts(services, False),
    )
    assert report["tools"]["enabled"] is False
    assert report["tools"]["nuclei"]["runner"] is None
    assert report["tools"]["wpscan"]["runner"] is None
    assert set(report["tool_sequence"]) == {README_CHECK, REDIRECT_CHECK}
    assert NUCLEI_CHECK not in report["tool_sequence"]
    assert WPSCAN_CHECK not in report["tool_sequence"]
    # the old recon path still reaches a verdict (readme version + redirect witness)
    assert report["prediction"] == "Applicable"
    assert report["B"] == "True"


def test_tools_on_makes_the_same_check_a_candidate(tmp_path, services, tool_flags_off):
    """Control for (e): with the flags on, the nuclei check is visible and chosen."""
    report = _run(services, _args(tmp_path, tools="on", run_id="test-assess-on"),
                  [NUCLEI_CHECK, README_CHECK], contracts=cli._assess_contracts(services, True))
    assert report["tools"]["enabled"] is True
    assert report["tool_sequence"][0] == NUCLEI_CHECK


# --------------------------------------------------------------------------- #
# input validation + native-tool scope
# --------------------------------------------------------------------------- #
def test_assess_rejects_invalid_inputs(tmp_path, capsys):
    bad_cve = _args(tmp_path, cve="CVE-21-1", run_id="bad-cve")
    assert cli._run_assess(bad_cve)["rc"] == 2
    bad_url = _args(tmp_path, url="ftp://example.test", run_id="bad-url")
    assert cli._run_assess(bad_url)["rc"] == 2
    base_path = _args(tmp_path, url=f"{URL}/blog", run_id="bad-path")
    assert cli._run_assess(base_path)["rc"] == 2
    capsys.readouterr()


def test_valid_cve_outside_the_mapping_is_an_honest_unknown(tmp_path, capsys):
    report = cli._run_assess(_args(tmp_path, cve="CVE-2099-99999", run_id="unknown-cve"))
    assert report["ok"] is True and report["rc"] == 0
    assert report["prediction"] == "Unknown"
    assert report["stop_reason"] == "no-cve-knowledge"
    assert report["missing"] and report["missing"][0]["assertion"] == "CVE knowledge"
    capsys.readouterr()


def test_native_tools_need_allow_flag_and_loopback(tmp_path, capsys):
    no_allow = _args(
        tmp_path, transport="http", tools="on", allow_native_tools=False,
        run_id="native-noallow",
    )
    payload = cli._run_assess(no_allow)
    assert payload["rc"] == 2 and payload["fallback"] is False
    assert "--allow-native-tools" in payload["error"]

    non_loopback = _args(
        tmp_path, url="http://192.168.153.141:8830", transport="http", tools="on",
        allow_native_tools=True, run_id="native-nonloop",
    )
    payload = cli._run_assess(non_loopback)
    assert payload["rc"] == 2
    assert "loopback" in payload["error"]
    capsys.readouterr()


def test_live_wiring_builds_pinned_runners_without_running_them(tmp_path, services):
    """`--transport http` wires the pinned runners + the one configured origin."""
    contracts = cli._assess_contracts(services, True)
    args = _args(tmp_path, transport="http", tools="on", allow_native_tools=True,
                 run_id="native-wire")
    adapter, nuclei_runner, wpscan_runner = cli._assess_adapters(
        "http", services, VULN, URL, contracts, args, tmp_path / "run", "native-wire",
        cli.RawManifest("native-wire", repo_root=REPO), tools_enabled=True,
    )
    assert adapter.acquisition_mode == "live" and adapter.is_live is True
    assert nuclei_runner.is_live is True and wpscan_runner.is_live is True
    assert nuclei_runner.template_path.is_file()
    assert nuclei_runner.template_sha256 == TEMPLATE_SHA256
    assert nuclei_runner.binary_sha256 == BINARY_SHA256
    assert nuclei_runner.allowed_origin == URL
    assert wpscan_runner.allowed_origin == URL
    assert wpscan_runner.version == WPSCAN_VERSION_PIN
    # nothing was executed: no tool output directory exists
    assert not (tmp_path / "run" / "tools").exists()


def test_live_runner_argv_keeps_the_pinned_policy(tmp_path, services):
    from runtime.nuclei_runner import check_argv_policy as nuclei_policy
    from runtime.wpscan_runner import check_argv_policy as wpscan_policy

    contracts = cli._assess_contracts(services, True)
    args = _args(tmp_path, transport="http", tools="on", allow_native_tools=True,
                 run_id="native-argv")
    _adapter, nuclei_runner, wpscan_runner = cli._assess_adapters(
        "http", services, VULN, URL, contracts, args, tmp_path / "run", "native-argv",
        cli.RawManifest("native-argv", repo_root=REPO), tools_enabled=True,
    )
    nuclei_argv = nuclei_runner.argv_for(
        URL, jsonl_out=tmp_path / "n.jsonl", rr_dir=tmp_path / "rr",
    )
    policy = nuclei_policy(nuclei_argv, template_sha256=TEMPLATE_SHA256, allowed_origin=URL)
    assert policy["ok"] is True and policy["target_origin"] == URL
    assert "-follow-redirects" not in nuclei_argv and "-t" in nuclei_argv
    assert TEMPLATE_ID in nuclei_runner.template_path.stem

    wpscan_argv = wpscan_runner.argv_for(URL, output_path=tmp_path / "w.json")
    wpolicy = wpscan_policy(wpscan_argv, allowed_origin=URL)
    assert wpolicy["ok"] is True and wpolicy["loopback"] is True
    assert wpolicy["api_token"] is False and wpolicy["enumerate"] is False
    assert "passive" in wpscan_argv
