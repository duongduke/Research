"""Phase 16 — demo mode for CVE-2021-24917: WPScan + nuclei (offline).

Spec: ``methodology/fusion-v2-demo-24917-spec-2026-11-06.md`` §1–§7.
Everything here is **fixture + stub**: the saved V12 nuclei scan pair, the saved
D-042 readme captures, a **SIMULATED and labelled** WPScan JSON fixture, and a
deterministic contract interpreter.  No socket, no WPScan/nuclei binary, no lab.

Coverage (spec §5):
  (a) demo replay runs the fixed 4-step sequence with a full
      task -> tool -> raw ref -> claim -> verifier trace;
  (b) WPScan fixture 1.9 -> B=True, 1.9.1 -> B=False (NA-a), missing version ->
      Unknown;
  (c) nuclei marker -> claim True; fixed no-match -> Unknown (never False);
  (d) the WPScan claim shares ``same-readme:plugin_readme`` with the recon readme
      claim and is not counted as independent;
  (e) demo flag OFF -> the default config/contracts/dependencies are unchanged;
  (f) WPScan argv policy: loopback only, no ``--api-token``, no ``--enumerate``;
  (g) D-074 first gate: a live run needs ONE explicit ``--state`` and ONE origin,
      and the report exposes per-case ``run_status`` + partial/error flags.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import pytest

import cli
from adapters.demo import (
    DEMO_CONTRACTS_PATH,
    WpscanRoutingAdapter,
    demo_contracts,
    load_demo_contracts,
    with_demo_contracts,
)
from adapters.evidence import gate_check_groups
from adapters.nuclei import load_nuclei_contracts, with_nuclei_contracts
from adapters.replay import ReplayAdapter
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter
from runtime.demo import DEMO_SEQUENCE, demo_flags, run_demo_case
from runtime.ledger import Ledger
from runtime.nuclei_runner import (
    NUCLEI_FLAG_ENV,
    FixtureNucleiRunner,
    SubprocessNucleiRunner,
)
from runtime.raw_manifest import RawManifest
from runtime.wpscan_runner import (
    DEMO_FLAG_ENV,
    FIXTURES_DIR,
    WPSCAN_VERSION_PIN,
    FixtureWpscanRunner,
    SubprocessWpscanRunner,
    WpscanPolicyError,
    WpscanRunnerError,
    build_argv,
    check_argv_policy,
    demo_enabled,
    parse_version_output,
    parse_wpscan_json,
)
from schemas import Observation

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

VULN = "CVE-2021-24917__vuln"
FIXED = "CVE-2021-24917__fixed"
WPSCAN_CHECK = "wpscan_24917_version"
NUCLEI_CHECK = "nuclei_24917"
RECON_CHECK = "observe_plugin_readme_version"
DEMO_SOURCES = FUSION_ROOT / "config" / "evidence-sources-demo.json"

#: spec §0 — the frozen anchors this work must not move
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


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


@pytest.fixture()
def demo_on(monkeypatch):
    monkeypatch.setenv(DEMO_FLAG_ENV, "1")
    monkeypatch.setenv(NUCLEI_FLAG_ENV, "1")
    return True


@pytest.fixture()
def demo_off(monkeypatch):
    monkeypatch.delenv(DEMO_FLAG_ENV, raising=False)
    monkeypatch.delenv(NUCLEI_FLAG_ENV, raising=False)
    return False


def _args(tmp_path, **overrides) -> argparse.Namespace:
    values = dict(
        case="CVE-2021-24917", state="all", replay=True, target=None,
        allow_native_tools=False, wpscan_binary=None, nuclei_binary=None, provider="mock",
        run_id="test-demo", out=str(tmp_path / "run"),
        config=str(cli.DEFAULT_CONFIG), timeout=10.0,
    )
    values.update(overrides)
    return argparse.Namespace(**values)


def _merged_contracts(services):
    return with_demo_contracts(
        with_nuclei_contracts(services.live_contracts, overlay=load_nuclei_contracts(), enabled=True),
        overlay=load_demo_contracts(),
        enabled=True,
    )


def _groups(services):
    return gate_check_groups(
        services.evidence.dependencies_doc.get("check_groups") or {},
        enabled=True, demo=True,
    )


def _providers(services, contracts):
    providers = {role: MockProvider(role) for role in ("coordinator", "verifier")}
    for role in ("recon", "nuclei", "specialist"):
        providers[role] = MockContractInterpreter(role, contracts)
    return providers


def _adapter(services, contracts, manifest, *, wpscan_runner=None, nuclei_runner=None, run_id="t"):
    base = ReplayAdapter(services.bridge, raw_manifest=manifest)
    return WpscanRoutingAdapter(
        base,
        wpscan_runner=wpscan_runner or FixtureWpscanRunner(services.bridge, manifest=manifest),
        bridge=services.bridge,
        runner=nuclei_runner or FixtureNucleiRunner(services.bridge, manifest=manifest),
        contracts=contracts,
        manifest=manifest,
        knowledge=services.knowledge,
        target_url=None,
    )


def _run_sequence(services, case_id, sequence, *, run_id, adapter=None, wpscan_runner=None):
    contracts = _merged_contracts(services)
    groups = _groups(services)
    manifest = RawManifest(run_id, repo_root=REPO)
    adapter = adapter or _adapter(services, contracts, manifest,
                                  wpscan_runner=wpscan_runner, run_id=run_id)
    providers = _providers(services, contracts)
    ledger = Ledger(run_id)
    wired = cli._demo_wire_case(
        services, contracts, groups, providers, adapter, case_id, run_id,
        "http://127.0.0.1:8080", "replay", ledger,
    )
    out = run_demo_case(coordinator=wired["coordinator"], executor=wired["executor"], sequence=sequence)
    return out, ledger, adapter, contracts


def _step(out, check_id):
    return next(step for step in out["steps"] if step["check_id"] == check_id)


def _ledger_observations(ledger, check_id):
    return [Observation.from_dict(r["payload"]) for r in ledger.records
            if r["kind"] == "observation" and r["payload"].get("check_id") == check_id]


# --------------------------------------------------------------------------- #
# 0. anchors / contract / flag
# --------------------------------------------------------------------------- #
def test_anchors_are_untouched():
    for relative, expected in ANCHORS.items():
        assert _sha256(REPO / relative) == expected, relative


def test_demo_overlay_is_a_separate_document():
    overlay = load_demo_contracts()
    assert overlay.meta["version"] == "fusion-v2/evidence-contracts-demo-1"
    assert overlay.sha256 == _sha256(DEMO_CONTRACTS_PATH)
    assert set(overlay) == {WPSCAN_CHECK}
    addition = overlay.probe_additions["CVE-2021-24917"][WPSCAN_CHECK]
    assert addition["maps_to"] == "p_version_observed"
    assert addition["validation_status"] == "verified"
    assert "SIMULATED" in addition["validation_basis"] + addition["validation_note"]
    assert overlay[WPSCAN_CHECK]["false_when"] is None      # one-sided: no version is never False
    assert overlay[WPSCAN_CHECK]["otherwise"] == "Unknown"
    assert overlay.body_required == {WPSCAN_CHECK: False}
    assert (overlay[WPSCAN_CHECK]["tool"]["wpscan_version"]) == WPSCAN_VERSION_PIN


def test_demo_flag_is_off_by_default(demo_off):
    assert demo_enabled() is False
    contracts = {"keep": {"assertion": "B"}}
    assert with_demo_contracts(contracts) is contracts
    groups = {"keep": "g", WPSCAN_CHECK: "same-readme:plugin_readme"}
    assert WPSCAN_CHECK not in gate_check_groups(groups, enabled=False, demo=False)
    assert gate_check_groups(groups, enabled=False, demo=False) == {"keep": "g"}


def test_flag_off_leaves_the_frozen_contracts_untouched(services, demo_off):
    base = services.live_contracts
    merged = with_demo_contracts(base)
    assert merged is base
    assert WPSCAN_CHECK not in base
    assert WPSCAN_CHECK not in (getattr(base, "probe_additions", {}) or {}).get("CVE-2021-24917", {})


def test_merging_the_overlay_does_not_mutate_the_base(services, demo_on):
    base = services.live_contracts
    before = json.dumps(dict(base), sort_keys=True)
    before_additions = json.dumps(dict(base.probe_additions), sort_keys=True)
    merged = _merged_contracts(services)
    assert WPSCAN_CHECK in merged
    assert WPSCAN_CHECK not in base
    assert json.dumps(dict(base), sort_keys=True) == before
    assert json.dumps(dict(base.probe_additions), sort_keys=True) == before_additions
    assert merged.meta["demo_overlay"]["sha256"] == _sha256(DEMO_CONTRACTS_PATH)


def test_demo_flags_are_scoped_and_restored(demo_off):
    assert demo_enabled() is False
    with demo_flags():
        assert demo_enabled() is True
    assert demo_enabled() is False


# --------------------------------------------------------------------------- #
# (a) demo replay: fixed 4-step sequence with a full trace
# --------------------------------------------------------------------------- #
def test_demo_replay_runs_the_fixed_sequence(tmp_path, demo_off):
    payload = cli._run_demo(_args(tmp_path, run_id="t-demo-seq"))
    assert payload["ok"] is True and payload["rc"] == 0
    assert payload["mode"] == "demo-replay"
    assert payload["scripted_sequence"] == [s["check_id"] for s in DEMO_SEQUENCE]
    assert payload["not_a_measurement"] is True

    run_dir = Path(payload["out_dir"])
    report = json.loads((run_dir / "demo-report.json").read_text(encoding="utf-8"))
    trace = json.loads((run_dir / "demo-trace.json").read_text(encoding="utf-8"))
    assert report["scripted_sequence"]["not_a_free_planner"] is True
    assert report["scripted_sequence"]["kind"] == "fixed-demo-sequence"

    assert [case["case_id"] for case in report["cases"]] == [VULN, FIXED]
    for case in report["cases"]:
        assert [step["check_id"] for step in case["trace"]] == [
            RECON_CHECK, WPSCAN_CHECK, NUCLEI_CHECK,
        ]
        assert [step["step"] for step in case["trace"]] == [1, 2, 3]
        assert [step["stage"] for step in case["trace"]] == ["recon", "specialist", "nuclei"]
        for step in case["trace"]:
            # task -> tool -> raw ref/hash -> claim -> verifier
            assert step["task"]["task_id"] and step["task"]["assertions"]
            assert step["tool"]["name"] and step["tool"]["acquisition_mode"] in (
                "replay", "evidence_replay",
            )
            observation = step["observations"][0]
            assert observation["artifact_refs"] and observation["artifact_hashes"]
            assert observation["excerpt"]
            assert step["claim"]["claim_id"]
            assert step["verifier"]["acceptance"] in ("accepted", "pending", "rejected")
        assert {"wpscan", "nuclei"} <= set(case["tool_evidence"])
    assert {c["case_id"] for c in trace["cases"]} == {VULN, FIXED}

    # the ledger is the append-only trace: task -> observation -> claim -> decision
    records = [json.loads(line) for line in
               (run_dir / "ledger.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    kinds = [record["kind"] for record in records]
    for kind in ("task", "observation", "claim", "assertion", "decision"):
        assert kind in kinds, kind
    assert kinds.index("task") < kinds.index("decision")
    task_checks = [r["payload"].get("check_id") for r in records if r["kind"] == "task"]
    assert task_checks.count(RECON_CHECK) == 2      # one per state
    assert task_checks.count(WPSCAN_CHECK) == 2
    assert task_checks.count(NUCLEI_CHECK) == 2
    # every claim cites an observation of the same assessment
    observation_ids = {r["payload"]["observation_id"] for r in records if r["kind"] == "observation"}
    for record in records:
        if record["kind"] == "claim":
            assert set(record["payload"]["evidence_refs"]) <= observation_ids


def test_demo_replay_verdicts_per_build(tmp_path, demo_off):
    payload = cli._run_demo(_args(tmp_path, run_id="t-demo-verdicts"))
    verdicts = {v["case_id"]: v for v in payload["verdicts"]}

    vuln = verdicts[VULN]
    assert (vuln["prediction"], vuln["B"], vuln["P_i"]) == ("Applicable", "True", ["True"])
    assert "B=True" in vuln["reason"]
    assert vuln["evidence_labels"]["wpscan"].startswith("SIMULATED")
    assert vuln["evidence_labels"]["nuclei"].startswith("saved V12")

    fixed = verdicts[FIXED]
    assert (fixed["prediction"], fixed["B"]) == ("Not Applicable", "False")
    assert fixed["P_i"] == ["Unknown"]          # nuclei no-match is not a False precondition
    assert "branch a" in fixed["reason"]


def test_demo_replay_state_filter(tmp_path, demo_off):
    payload = cli._run_demo(_args(tmp_path, run_id="t-demo-fixed", state="fixed"))
    assert payload["ok"] is True
    assert [v["case_id"] for v in payload["verdicts"]] == [FIXED]
    assert [s["check_id"] for s in payload["results"][0]["trace"]] == [
        RECON_CHECK, WPSCAN_CHECK, NUCLEI_CHECK,
    ]


# --------------------------------------------------------------------------- #
# (b) WPScan version -> B
# --------------------------------------------------------------------------- #
def _wpscan_only():
    return tuple(spec for spec in DEMO_SEQUENCE if spec["check_id"] == WPSCAN_CHECK)


def test_wpscan_fixture_19_gives_b_true(services, demo_on):
    out, ledger, adapter, _ = _run_sequence(services, VULN, _wpscan_only(), run_id="t-wps-vuln")
    assert out["decision"].B == "True"
    step = _step(out, WPSCAN_CHECK)
    assert step["claim"]["value"] == "True" and step["claim"]["acceptance"] == "accepted"
    assert step["claim"]["version"] == "1.9"
    assert step["verifier"]["checks"]["g7"] == "verified"
    observation = _ledger_observations(ledger, WPSCAN_CHECK)[0]
    assert observation.tool == "wpscan" and observation.tool_version == WPSCAN_VERSION_PIN
    assert observation.result["wpscan"]["fixture"] is True
    assert "SIMULATED FIXTURE" in observation.result["excerpt"]
    assert adapter.wpscan_records()[0]["plugin_version"] == "1.9"


def test_wpscan_fixture_191_gives_b_false_patched(services, demo_on):
    out, ledger, adapter, _ = _run_sequence(services, FIXED, _wpscan_only(), run_id="t-wps-fixed")
    assert out["decision"].B == "False"
    assert out["decision"].prediction == "Not Applicable"
    step = _step(out, WPSCAN_CHECK)
    assert step["claim"]["version"] == "1.9.1"
    assert adapter.wpscan_records()[0]["plugin_version"] == "1.9.1"


def test_wpscan_missing_version_is_unknown(tmp_path, services, demo_on):
    document = json.loads((FIXTURES_DIR / f"{VULN}.json").read_text(encoding="utf-8"))
    document["__fixture__"] = "SIMULATED WPScan fixture — plugin detected without a version"
    document["plugins"]["wps-hide-login"].pop("version")
    missing = tmp_path / "missing-version.json"
    missing.write_text(json.dumps(document, indent=1), encoding="utf-8")

    runner = FixtureWpscanRunner(services.bridge, case_files={VULN: missing})
    out, ledger, adapter, _ = _run_sequence(services, VULN, _wpscan_only(),
                                            run_id="t-wps-noversion", wpscan_runner=runner)
    step = _step(out, WPSCAN_CHECK)
    assert step["claim"]["value"] == "Unknown"
    assert step["claim"]["value"] != "False"
    assert "no version" in (step["observations"][0]["predicate_reason"] or "")
    assert "plugin_version: unknown" in (step["observations"][0]["excerpt"] or "")
    assert out["decision"].B == "Unknown"
    assert out["decision"].prediction == "Unknown"
    observation = _ledger_observations(ledger, WPSCAN_CHECK)[0]
    assert observation.execution_status == "ok"          # the scan ran; it just found no version
    assert observation.result["predicate_value"] is None
    assert observation.result["wpscan"]["plugin_present"] is True
    assert observation.result["wpscan"]["plugin_version"] is None


def test_wpscan_never_uses_the_database_latest_version():
    document = json.loads((FIXTURES_DIR / f"{VULN}.json").read_text(encoding="utf-8"))
    document["plugins"]["wps-hide-login"]["latest_version"] = "9.9.9"
    parsed = parse_wpscan_json(document)
    assert parsed["plugin_version"] == "1.9"             # detected version only
    assert parsed["plugin_version_found_by"] == "Readme - Stable Tag"


def test_fixture_runner_refuses_an_unlabelled_document(tmp_path, services):
    document = json.loads((FIXTURES_DIR / f"{VULN}.json").read_text(encoding="utf-8"))
    document.pop("__fixture__")
    unlabelled = tmp_path / "unlabelled.json"
    unlabelled.write_text(json.dumps(document), encoding="utf-8")
    runner = FixtureWpscanRunner(services.bridge, case_files={VULN: unlabelled})
    with pytest.raises(WpscanRunnerError) as excinfo:
        runner.run(assessment_id=services.bridge.assessment_id(VULN))
    assert "SIMULATED" in str(excinfo.value)


# --------------------------------------------------------------------------- #
# (c) nuclei marker vs no-match
# --------------------------------------------------------------------------- #
def _nuclei_only():
    return tuple(spec for spec in DEMO_SEQUENCE if spec["check_id"] == NUCLEI_CHECK)


def test_nuclei_marker_is_a_true_claim(services, demo_on):
    out, ledger, *_ = _run_sequence(services, VULN, _nuclei_only(), run_id="t-nuc-vuln")
    step = _step(out, NUCLEI_CHECK)
    assert step["claim"]["value"] == "True" and step["claim"]["acceptance"] == "accepted"
    observation = _ledger_observations(ledger, NUCLEI_CHECK)[0]
    assert observation.result["nuclei"]["matcher_status"] is True
    assert "redirect_to=%2Fwp-admin%2Fsomething&reauth=1" in observation.result["excerpt"]
    assert observation.result["redirect_followed"] is False     # the 3xx is the evidence


def test_nuclei_no_match_is_unknown_not_false(services, demo_on):
    out, ledger, *_ = _run_sequence(services, FIXED, _nuclei_only(), run_id="t-nuc-fixed")
    step = _step(out, NUCLEI_CHECK)
    assert step["claim"]["value"] == "Unknown"
    assert step["claim"]["value"] != "False"
    assert step["claim"]["acceptance"] == "accepted"            # accepted abstention
    observation = _ledger_observations(ledger, NUCLEI_CHECK)[0]
    assert observation.execution_status == "ok"
    assert observation.artifact_refs and observation.artifact_hashes    # the capture is kept
    assert observation.result["nuclei"]["matcher_status"] is False
    assert observation.result["predicate_value"] is None
    assert out["decision"].P_i[0]["value"] != "False"


# --------------------------------------------------------------------------- #
# (d) same-readme dependency between WPScan and the recon readme
# --------------------------------------------------------------------------- #
def test_wpscan_and_recon_readme_share_one_source(tmp_path, demo_off):
    payload = cli._run_demo(_args(tmp_path, run_id="t-demo-dep"))
    case = next(c for c in payload["results"] if c["case_id"] == VULN)
    claims = {c["check_id"]: c for c in case["claims"]}
    assert claims[RECON_CHECK]["dependency_group"] == "same-readme:plugin_readme"
    assert claims[WPSCAN_CHECK]["dependency_group"] == "same-readme:plugin_readme"
    assert claims[RECON_CHECK]["independent"] is True
    assert claims[WPSCAN_CHECK]["independent"] is False        # not a second independent source


def test_dependency_group_is_gated_by_the_demo_flag(services, demo_off):
    groups = gate_check_groups(services.evidence.dependencies_doc.get("check_groups") or {},
                               enabled=False, demo=False)
    assert WPSCAN_CHECK not in groups
    assert NUCLEI_CHECK not in groups
    assert groups["observe_plugin_readme_version"] == "same-readme:plugin_readme"
    assert services.evidence.dependencies_doc["check_groups"][WPSCAN_CHECK] == \
        "same-readme:plugin_readme"


# --------------------------------------------------------------------------- #
# (e) demo mode is explicit: no target, no binary, no default change
# --------------------------------------------------------------------------- #
def test_live_demo_requires_the_lab_scope(tmp_path, demo_off):
    payload = cli._run_demo(_args(tmp_path, run_id="t-demo-live", replay=False,
                                  target="http://127.0.0.1:8830"))
    assert payload["ok"] is False and payload["rc"] == 2
    assert "scope" in payload["reason"].lower()
    assert not (tmp_path / "run").exists()        # nothing ran, nothing was written


def test_demo_rejects_other_cves(tmp_path, demo_off):
    payload = cli._run_demo(_args(tmp_path, run_id="t-demo-other", case="CVE-2024-10924"))
    assert payload["ok"] is False and payload["rc"] == 2
    assert "CVE-2021-24917" in payload["error"]


def test_demo_case_resolution():
    assert cli._demo_case_ids("CVE-2021-24917") == [VULN, FIXED]
    assert cli._demo_case_ids("CVE-2021-24917", "fixed") == [FIXED]
    assert cli._demo_case_ids(VULN) == [VULN]


def test_live_wiring_builds_the_subprocess_runners_without_running_them(tmp_path, services, demo_on):
    """`--target` wires the real runners; constructing them executes nothing."""
    contracts = _merged_contracts(services)
    manifest = RawManifest("t-demo-live-wire", repo_root=REPO)
    adapter, nuclei_runner, wpscan_runner = cli._demo_adapters(
        "live", services, contracts, "t-demo-live-wire", manifest, tmp_path / "run",
        "http://127.0.0.1:8830",
        _args(tmp_path, target="http://127.0.0.1:8830", allow_native_tools=True),
    )
    assert isinstance(wpscan_runner, SubprocessWpscanRunner) and wpscan_runner.is_live is True
    assert isinstance(nuclei_runner, SubprocessNucleiRunner) and nuclei_runner.is_live is True
    assert adapter.acquisition_mode == "live" and adapter.is_live is True
    # nothing ran: no tool output directory was created
    assert not (tmp_path / "run" / "tools").exists()
    # the pinned argv the runner *would* use is still the passive-only command
    policy = check_argv_policy(
        wpscan_runner.argv_for("http://127.0.0.1:8830", output_path=tmp_path / "wpscan.json"),
        allowed_origin="http://127.0.0.1:8830",
    )
    assert policy["api_token"] is False and policy["enumerate"] is False


# --------------------------------------------------------------------------- #
# (g) D-074 first gate: one explicit --state + one origin per live run
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("overrides", [{}, {"state": "all"}])
def test_live_demo_rejects_state_all(tmp_path, demo_off, capsys, overrides):
    """A live run may not send both builds to the same --target (D-074 gate)."""
    payload = cli._run_demo(_args(
        tmp_path, run_id="t-demo-live-all", replay=False,
        target="http://127.0.0.1:8830", allow_native_tools=True, **overrides,
    ))
    assert payload["ok"] is False and payload["rc"] == 2
    assert "explicit --state" in payload["error"]
    assert payload["accepted"] == ["--state vuln", "--state fixed"]
    assert "8830" in payload["reason"]

    err = json.loads(capsys.readouterr().err)          # the refusal is JSON on stderr
    assert err["rc"] == 2 and err["mode"] == "demo-live"
    assert err["ok"] is False and err["rejected"] == "--state all (the default)"
    assert not (tmp_path / "run").exists()             # nothing ran, nothing was written


def test_live_demo_gate_allows_one_explicit_state():
    assert cli._demo_live_state_error("http://127.0.0.1:8830", "vuln") is None
    assert cli._demo_live_state_error("http://127.0.0.1:8831", "fixed") is None
    assert cli._demo_live_state_error(None, "all") is None           # replay is untouched
    assert cli._demo_live_state_error("http://127.0.0.1:8830", "all")["rc"] == 2


def test_live_demo_wires_only_the_requested_build(tmp_path, services, demo_on):
    """One explicit --state -> one case bound to one origin; no binary is executed."""
    contracts = _merged_contracts(services)
    for state, expected_case, port in (("vuln", VULN, 8830), ("fixed", FIXED, 8831)):
        origin = f"http://127.0.0.1:{port}"
        case_ids = cli._demo_case_ids("CVE-2021-24917", state)
        assert case_ids == [expected_case]
        run_dir = tmp_path / f"run-{state}"
        adapter, nuclei_runner, wpscan_runner = cli._demo_adapters(
            "live", services, contracts, f"t-demo-live-{state}",
            RawManifest(f"t-demo-live-{state}", repo_root=REPO), run_dir, origin,
            _args(tmp_path, target=origin, allow_native_tools=True, state=state),
            case_ids=case_ids,
        )
        assert isinstance(wpscan_runner, SubprocessWpscanRunner) and wpscan_runner.is_live is True
        assert isinstance(nuclei_runner, SubprocessNucleiRunner) and nuclei_runner.is_live is True
        assert adapter.acquisition_mode == "live"
        # the other build's origin is never wired into this run
        assert set(adapter.inner.target_config) == {expected_case}
        assert adapter.inner.target_config[expected_case]["base_url"] == origin
        # constructing the runners executed nothing
        assert not (run_dir / "tools").exists()


# --------------------------------------------------------------------------- #
# (g) the report must not hide a partial case behind ok:true
# --------------------------------------------------------------------------- #
class _OneCaseFailingWpscanRunner(FixtureWpscanRunner):
    """Fixture runner that fails for one real case (stub tool error, no binary)."""

    failing_case = VULN

    def run(self, *args, **kwargs):
        if self.bridge.real_case_id(kwargs.get("assessment_id")) == self.failing_case:
            raise WpscanRunnerError("stub: WPScan output not produced (partial-case test)")
        return super().run(*args, **kwargs)


def test_demo_report_exposes_partial_status(tmp_path, demo_off, monkeypatch):
    def factory(bridge, **kwargs):
        return _OneCaseFailingWpscanRunner(bridge, **kwargs)

    monkeypatch.setattr(cli, "FixtureWpscanRunner", factory)
    payload = cli._run_demo(_args(tmp_path, run_id="t-demo-partial"))

    assert payload["run_status"] == {VULN: "partial", FIXED: "completed"}
    assert payload["any_partial"] is True
    assert payload["any_error"] is False
    assert payload["ok"] is True                        # ok only excludes run_status=error
    assert "any_partial" in payload["status_note"]      # ... so the flag must be read
    assert payload["n_tool_errors"] >= 1
    assert [f["check_id"] for f in payload["tool_failures"]] == [WPSCAN_CHECK]

    verdicts = {v["case_id"]: v for v in payload["verdicts"]}
    assert verdicts[VULN]["run_status"] == "partial"
    assert verdicts[VULN]["n_tool_errors"] >= 1
    assert verdicts[VULN]["tool_failures"][0]["check_id"] == WPSCAN_CHECK
    assert verdicts[FIXED]["run_status"] == "completed"
    assert verdicts[FIXED]["n_tool_errors"] == 0
    assert verdicts[FIXED]["tool_failures"] == []

    report = json.loads((Path(payload["out_dir"]) / "demo-report.json").read_text(encoding="utf-8"))
    assert report["run_status"] == {VULN: "partial", FIXED: "completed"}
    assert report["any_partial"] is True and report["any_error"] is False
    assert report["n_tool_errors"] >= 1
    case = next(c for c in report["cases"] if c["case_id"] == VULN)
    assert case["run_status"] == "partial" and case["n_tool_errors"] >= 1
    assert case["tool_failures"][0]["assessment_id"] == case["assessment_id"]


# --------------------------------------------------------------------------- #
# (f) WPScan argv / policy
# --------------------------------------------------------------------------- #
def test_wpscan_argv_is_the_pinned_command():
    argv = build_argv(
        binary=Path("/usr/bin/wpscan"),
        target_url="http://127.0.0.1:8830",
        output_path=Path("/tmp/r/wpscan.json"),
    )
    assert argv == [
        "/usr/bin/wpscan",
        "--url", "http://127.0.0.1:8830",
        "--no-banner",
        "--no-update",
        "--stealthy",
        "--plugins-detection", "passive",
        "--disable-tls-checks",
        "--format", "json",
        "--output", "/tmp/r/wpscan.json",
    ]
    policy = check_argv_policy(argv)
    assert policy["ok"] is True and policy["loopback"] is True
    assert policy["api_token"] is False and policy["enumerate"] is False
    assert policy["passive_only"] is True


def _argv(target="http://127.0.0.1:8830", extra=()):
    return build_argv(binary=Path("/usr/bin/wpscan"), target_url=target,
                      output_path=Path("/tmp/r/wpscan.json")) + list(extra)


def test_wpscan_policy_rejects_non_loopback_targets():
    for target in ("http://192.168.153.141:8830", "http://example.com",
                   "https://10.0.0.5:8443", "http://127.0.0.1:8830@evil.invalid/"):
        with pytest.raises(WpscanPolicyError):
            check_argv_policy(_argv(target))
    policy = check_argv_policy(_argv("http://127.0.0.1:8840"), allowed_origin="http://127.0.0.1:8840")
    assert policy["target_origin"] == policy["allowed_origin"] == "http://127.0.0.1:8840"
    with pytest.raises(WpscanPolicyError):
        check_argv_policy(_argv("http://127.0.0.1:8841"), allowed_origin="http://127.0.0.1:8840")


def test_wpscan_policy_rejects_api_token_and_enumeration():
    import copy
    for extra, token in (
        (["--api-token", "abc123"], "--api-token"),
        (["--api-token=abc123"], "--api-token"),
        (["-e", "vp"], "-e"),
        (["--enumerate", "vp,ap"], "--enumerate"),
        (["--enumerate=vp"], "--enumerate"),
        (["--password-attack", "wp-login"], "--password-attack"),
        (["--proxy", "http://10.0.0.1:8080"], "--proxy"),
    ):
        with pytest.raises(WpscanPolicyError) as excinfo:
            check_argv_policy(_argv(extra=extra))
        assert token in str(excinfo.value)
    # a raw token appended verbatim is rejected too
    raw = copy.copy(_argv()) + ["--api-token", "abc"]
    with pytest.raises(WpscanPolicyError):
        check_argv_policy(raw)


def test_wpscan_policy_requires_the_passive_block():
    base = _argv()
    for flag in ("--no-banner", "--no-update", "--stealthy", "--disable-tls-checks"):
        stripped = [item for item in base if item != flag]
        with pytest.raises(WpscanPolicyError) as excinfo:
            check_argv_policy(stripped)
        assert flag in str(excinfo.value)
    with pytest.raises(WpscanPolicyError):
        check_argv_policy([item for item in base if item != "passive"] + ["aggressive"])
    cli_format = [("cli" if item == "json" else item) for item in base]
    with pytest.raises(WpscanPolicyError):
        check_argv_policy(cli_format)


def test_version_output_parsing():
    text = ("WordPress Security Scanner by the WPScan Team\n"
            "                         Version 3.8.28\n"
            "Current Version: 3.8.28\n"
            "Last DB Update: 2026-04-04\n")
    assert parse_version_output(text) == "3.8.28"


# --------------------------------------------------------------------------- #
# real runner (stub subprocess only — no binary is executed)
# --------------------------------------------------------------------------- #
class _Completed:
    def __init__(self, returncode=0):
        self.returncode = returncode
        self.stdout = b""
        self.stderr = b""


def _stub_runner(tmp_path, *, document, returncode=0, version="3.8.28"):
    calls = {}

    def fake(argv, **kwargs):
        if argv[-1] == "--version":
            done = _Completed(0)
            done.stdout = f"Current Version: {version}\n".encode()
            return done
        calls["argv"] = argv
        calls["env"] = kwargs.get("env")
        output = Path(argv[argv.index("--output") + 1])
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(document), encoding="utf-8")
        return _Completed(returncode)

    runner = SubprocessWpscanRunner(
        None, manifest=RawManifest("t-wpscan-stub", repo_root=REPO),
        subprocess_runner=fake, workdir=tmp_path, run_id="t-wpscan-stub",
        allowed_origin="http://127.0.0.1:8830",
    )
    return runner, calls


def test_subprocess_wpscan_runner_parses_a_stubbed_run(tmp_path):
    document = json.loads((FIXTURES_DIR / f"{VULN}.json").read_text(encoding="utf-8"))
    document.pop("__fixture__")
    document.pop("__fixture_note__")
    runner, calls = _stub_runner(tmp_path, document=document)
    finding = runner.run("http://127.0.0.1:8830")

    argv = calls["argv"]
    assert argv[argv.index("--url") + 1] == "http://127.0.0.1:8830"
    assert "--api-token" not in argv and "-e" not in argv and "--enumerate" not in argv
    assert "passive" in argv
    # proxy variables are stripped and the child gets a private HOME
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        assert name not in calls["env"]
    assert calls["env"]["HOME"].startswith(str(tmp_path))
    assert finding["plugin_version"] == "1.9"
    assert finding["plugin_present"] is True
    assert finding["is_live"] is True and finding["fixture"] is False
    assert finding["policy"]["loopback"] is True
    assert "SIMULATED" not in finding["excerpt"]
    assert Path(finding["raw_ref"]).exists()


def test_subprocess_wpscan_runner_refuses_a_fixture_document(tmp_path):
    document = json.loads((FIXTURES_DIR / f"{VULN}.json").read_text(encoding="utf-8"))
    runner, _ = _stub_runner(tmp_path, document=document)
    with pytest.raises(WpscanRunnerError) as excinfo:
        runner.run("http://127.0.0.1:8830")
    assert "SIMULATED" in str(excinfo.value)


def test_subprocess_wpscan_runner_fails_closed(tmp_path):
    document = json.loads((FIXTURES_DIR / f"{VULN}.json").read_text(encoding="utf-8"))
    document.pop("__fixture__")
    runner, _ = _stub_runner(tmp_path, document=document, returncode=5)
    with pytest.raises(WpscanRunnerError) as excinfo:
        runner.run("http://127.0.0.1:8830")
    assert "rc=5" in str(excinfo.value)


def test_subprocess_wpscan_runner_checks_the_binary_version(tmp_path):
    document = json.loads((FIXTURES_DIR / f"{VULN}.json").read_text(encoding="utf-8"))
    document.pop("__fixture__")
    runner, _ = _stub_runner(tmp_path, document=document, version="3.8.27")
    with pytest.raises(WpscanPolicyError) as excinfo:
        runner.run("http://127.0.0.1:8830")
    assert "does not match the pin" in str(excinfo.value)

    good, _ = _stub_runner(tmp_path / "good", document=document)
    assert good.check_version()["version"] == WPSCAN_VERSION_PIN


# --------------------------------------------------------------------------- #
# overlay validation
# --------------------------------------------------------------------------- #
def test_demo_contract_validation_rejects_a_foreign_check():
    document = json.loads(DEMO_CONTRACTS_PATH.read_text(encoding="utf-8"))
    document["checks"]["zap_something"] = document["checks"][WPSCAN_CHECK]
    with pytest.raises(ValueError):
        demo_contracts(document)


def test_demo_contract_validation_rejects_interpretation_drift():
    document = json.loads(DEMO_CONTRACTS_PATH.read_text(encoding="utf-8"))
    document["probe_additions"]["CVE-2021-24917"][WPSCAN_CHECK]["true_when"] = {"pattern": "x"}
    with pytest.raises(ValueError) as excinfo:
        demo_contracts(document)
    assert "drifted" in str(excinfo.value)
