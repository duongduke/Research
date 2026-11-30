"""Phase 13 — final-mode scoring gate + executable unauth contracts (offline).

Two independent blocks, no network / DeepSeek / SSH / target / benchmark:

A. ``score_benchmark.py``
   * ``raw_prediction`` vs ``scored_prediction`` (benchmark plan §10): a decision
     produced by an ``error``/``partial`` run is scored ``Unknown`` while the
     as-recorded value stays visible on the record and in ``attribution``;
   * ``--final`` / ``build_report(final=True)``: exactly replicates ``[1, 2, 3]``
     and all **65** scored cases (D-068 eligibility manifest) in each replicate;
     a missing/extra replicate or a missing/unscorable scored case **blocks** the
     report (rc != 0) and is never filled with ``Unknown``.  The 5 excluded cases
     (4 Roundcube ``config_on`` + the one ``Unresolved``) may be absent.

B. ``config/evidence-contracts-live.json`` v3
   * the five prose-only probes whose unauth signal is regex-able now have
     executable ``extract``/``true_when``/``false_when``/``ambiguity_when``
     rules (mapping ``5c611094…`` as amended 2026-11-24; replay contract
     ``d4f691c4…`` is unchanged);
   * the new rules are checked against real saved raw captures and synthetic
     ambiguity/absence cases, and they do not change the other probes;
   * ``offline-replay`` / ``evidence-replay`` / ``smoke`` still reproduce the
     10-case pilot baseline.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

import pytest

import cli
import score_benchmark
from adapters.live import LIVE_CONTRACTS_PATH, load_live_contracts
from metrics import LABELS, evaluate as real_evaluate
from provider.interpreter import MockContractInterpreter

BASE = "http://127.0.0.1:8080"
FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
BASELINE = json.loads(
    (FUSION_ROOT / "tests" / "baseline" / "offline-replay-phase1.json").read_text(encoding="utf-8")
)["cases"]
MAPPING_SHA256 = "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d"
REPLAY_CONTRACT_SHA256 = "d4f691c4107fda8ef47ada61cf7210319e115eead7ba7d7186c0bf58a0d726ab"

#: Probes whose mapping ``interpret`` is prose only but whose unauth signal is
#: regex-able; v3 makes them executable (readiness table §6.4 C-10).
V3_EXECUTABLE_CHECKS = (
    "observe_php_version",
    "observe_fixture_asset_version",
    "probe_fixture_route",
    "probe_secret_login_redirect",
    "probe_um_register_form",
)

#: Prose-only probe kept pending: no validated unauth capture/control exists, so
#: no executable rule is added and no verdict is forced (see README Phase 12/13).
PENDING_UNOBSERVABLE = ("probe_comment_form",)

ARTIFACTS = {
    "php": REPO / "experiments" / "26cve" / "_batch0-stack" / "artifacts" / "http-observations.txt",
    "fixture_route": REPO / "experiments" / "methods" / "captures-v4" / "CVE-2022-21661-vuln-582-POST-admin-ajax-ecsload.txt",
    "secret_login": REPO / "experiments" / "methods" / "captures-v4" / "CVE-2021-24917-vuln-19-GET-wp-login-no-referer.txt",
    "um_form": REPO / "experiments" / "methods" / "captures-v2" / "CVE-2023-3460" / "8831-um267-GET-page_id6-AS-SPECIFIED.txt",
}


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _pick(cases, label):
    return next(case for case in cases if case["ground_truth_label"] == label)


def _decision(bridge, case_id, prediction="Unknown", run_status="completed",
              stop_reason="enough-evidence", B="Unknown", rounds=3, assessment_id=None):
    assessment_id = assessment_id or bridge.assessment_id(case_id)
    return {
        "decision_id": f"dec-{abs(hash((assessment_id, prediction, run_status))) & 0xFFFFFFFF:012x}",
        "run_id": "test-run",
        "assessment_id": assessment_id,
        "cve_id": bridge.case_view(assessment_id)["cve_id"],
        "B": B,
        "P_i": [{"path_id": "path_test", "value": "Unknown", "conditions": []}],
        "prediction": prediction,
        "decisive_evidence": [] if prediction == "Unknown" else [{"assertion_id": "x"}],
        "unresolved_claims": [],
        "conflicts": [],
        "stop_reason": stop_reason,
        "run_status": run_status,
        "rounds": rounds,
        "timestamp": "2026-11-03T00:00:00Z",
    }


def _write_run(directory, decisions, run_id="test-run", mode="live"):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "decisions.json").write_text(
        json.dumps({"run_id": run_id, "mode": mode, "decisions": decisions}, ensure_ascii=False),
        encoding="utf-8",
    )
    return directory


def _gt_prediction(case):
    return {"Applicable": "Applicable", "Not Applicable": "Not Applicable"}.get(
        case["ground_truth_label"], "Unknown"
    )


def _full_manifest(tmp_path, cases, bridge, replicates=(1, 2, 3), skip=(), overrides=None):
    """Write one run dir per replicate covering ``cases`` (minus ``skip``)."""
    overrides = overrides or {}
    entries = []
    for replicate in replicates:
        decisions = []
        for case in cases:
            case_id = case["case_id"]
            if case_id in skip:
                continue
            prediction, run_status = overrides.get(case_id, (_gt_prediction(case), "completed"))
            decisions.append(
                _decision(bridge, case_id, prediction=prediction, run_status=run_status)
            )
        directory = _write_run(tmp_path / f"r{replicate}", decisions, run_id=f"run-{replicate}")
        entries.append({"replicate": replicate, "dir": str(directory)})
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"runs": entries}), encoding="utf-8")
    return manifest


def _claim(contracts, check_id, assertion_id, excerpt):
    provider = MockContractInterpreter("recon", contracts)
    payload = {
        "assessment_id": "asm-000000000000000000000000",
        "cve_id": "CVE-0000-0000",
        "assertion_id": assertion_id,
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


@pytest.fixture(scope="module")
def cohort():
    cases, _bridge = score_benchmark.load_cases()
    return cases


@pytest.fixture(scope="module")
def eligibility():
    return score_benchmark.load_eligibility()


def _scored_cases(cases, eligibility):
    scored = set(eligibility["scored_case_ids"])
    return [case for case in cases if case["case_id"] in scored]


def _scored_victim(cases, eligibility):
    by_id = {case["case_id"]: case for case in cases}
    return by_id[eligibility["scored_case_ids"][0]]


# --------------------------------------------------------------------------- #
# A1. error / partial -> scored Unknown, raw kept, attribution + U_A/U_N
# --------------------------------------------------------------------------- #
def test_error_run_with_determinate_verdict_is_scored_unknown(tmp_path, cohort):
    from adapters.benchmark import OpaqueBridge

    case = _pick(cohort, "Applicable")
    bridge = OpaqueBridge([case])

    run_dir = _write_run(
        tmp_path / "r1",
        [_decision(bridge, case["case_id"], "Applicable", run_status="error",
                   stop_reason="provider-error")],
    )
    collected = score_benchmark.collect([{"replicate": 1, "dir": str(run_dir)}], bridge)
    record = collected["replicates"][1][case["case_id"]]

    # as recorded vs as scored
    assert record["raw_prediction"] == "Applicable"
    assert record["scored_prediction"] == "Unknown"
    assert record["prediction"] == "Applicable"      # back-compat field = raw
    assert record["prediction_overridden"] is True

    # the metric sees the scored value: a determinate verdict gone wrong is U_A
    result = score_benchmark.score({case["case_id"]: record["scored_prediction"]}, [case])
    assert result["confusion"] == {"TP": 0, "FP": 0, "TN": 0, "FN_def": 0, "U_A": 1, "U_N": 0}
    assert result["scores"]["N"] == 1
    assert result["scores"]["coverage"] == 0.0
    assert result["scores"]["recall"] == 0.0
    # sanity: this is the frozen metric, not a local formula
    assert result["scores"] == real_evaluate(
        {"fusion_v2": {case["case_id"]: "Unknown"}}, [case]
    )["methods"]["fusion_v2"]["scores"]

    # attribution keeps the error visible and lists the raw -> scored override
    attr = score_benchmark.attribution(score_benchmark.group_by_case(collected))
    assert attr["by_run_status"]["error"] == 1
    assert attr["by_run_status"]["completed"] == 0
    assert attr["by_status_and_stop_reason"][0]["stop_reason"] == "provider-error"
    assert attr["n_prediction_overrides"] == 1
    assert attr["prediction_transitions"] == {"Applicable->Unknown": 1}
    override = attr["prediction_overrides"][0]
    assert (override["case_id"], override["replicate"]) == (case["case_id"], 1)
    assert (override["raw_prediction"], override["scored_prediction"]) == ("Applicable", "Unknown")
    assert override["run_status"] == "error"


def test_partial_run_with_determinate_verdict_is_scored_unknown(tmp_path, cohort):
    from adapters.benchmark import OpaqueBridge

    case = _pick(cohort, "Not Applicable")
    bridge = OpaqueBridge([case])
    run_dir = _write_run(
        tmp_path / "r1",
        [_decision(bridge, case["case_id"], "Not Applicable", run_status="partial",
                   stop_reason="planner-stop-error")],
    )
    collected = score_benchmark.collect([{"replicate": 1, "dir": str(run_dir)}], bridge)
    record = collected["replicates"][1][case["case_id"]]
    assert record["scored_prediction"] == "Unknown"
    assert record["prediction_overridden"] is True

    result = score_benchmark.score({case["case_id"]: record["scored_prediction"]}, [case])
    assert result["confusion"] == {"TP": 0, "FP": 0, "TN": 0, "FN_def": 0, "U_A": 0, "U_N": 1}

    attr = score_benchmark.attribution(score_benchmark.group_by_case(collected))
    assert attr["by_run_status"]["partial"] == 1
    assert attr["prediction_transitions"] == {"Not Applicable->Unknown": 1}


def test_completed_run_keeps_raw_and_scored_equal(tmp_path, cohort):
    from adapters.benchmark import OpaqueBridge

    case = _pick(cohort, "Applicable")
    bridge = OpaqueBridge([case])
    run_dir = _write_run(
        tmp_path / "r1", [_decision(bridge, case["case_id"], "Applicable")]
    )
    collected = score_benchmark.collect([{"replicate": 1, "dir": str(run_dir)}], bridge)
    record = collected["replicates"][1][case["case_id"]]
    assert record["raw_prediction"] == record["scored_prediction"] == "Applicable"
    assert record["prediction_overridden"] is False
    attr = score_benchmark.attribution(score_benchmark.group_by_case(collected))
    assert attr["n_prediction_overrides"] == 0


def test_consistency_uses_scored_values_and_keeps_raw(tmp_path, cohort):
    from adapters.benchmark import OpaqueBridge

    case = _pick(cohort, "Applicable")
    bridge = OpaqueBridge([case])
    dirs = []
    for replicate, status in ((1, "completed"), (2, "completed"), (3, "error")):
        dirs.append(
            {
                "replicate": replicate,
                "dir": str(
                    _write_run(
                        tmp_path / f"r{replicate}",
                        [_decision(bridge, case["case_id"], "Applicable", run_status=status)],
                    )
                ),
            }
        )
    collected = score_benchmark.collect(dirs, bridge)
    block = score_benchmark.consistency(
        score_benchmark.group_by_case(collected), expected_replicates=[1, 2, 3]
    )
    entry = block["cases"][0]
    # scored: Applicable, Applicable, Unknown -> 2/3
    assert entry["agreement"] == "2/3"
    assert entry["scored_predictions"] == {
        "r1": "Applicable", "r2": "Applicable", "r3": "Unknown",
    }
    # raw: the errored run still recorded Applicable
    assert entry["raw_predictions"] == {
        "r1": "Applicable", "r2": "Applicable", "r3": "Applicable",
    }
    assert entry["replicates"]["r3"] == {"prediction": "Unknown", "run_status": "error"}


# --------------------------------------------------------------------------- #
# A2. final mode
# --------------------------------------------------------------------------- #
def test_final_three_replicates_all_scored_cases_rc0(tmp_path, cohort, eligibility):
    from adapters.benchmark import OpaqueBridge

    bridge = OpaqueBridge(cohort)
    manifest = _full_manifest(tmp_path, cohort, bridge)
    out = tmp_path / "scoring.json"

    rc = score_benchmark.main(["--manifest", str(manifest), "--final", "--out", str(out)])
    assert rc == 0

    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["final_mode"]["enabled"] is True
    assert report["final_mode"]["ok"] is True
    assert report["final_mode"]["expected_replicates"] == [1, 2, 3]
    assert report["final_mode"]["present_replicates"] == [1, 2, 3]
    assert report["final_mode"]["n_expected_scored_cases"] == 65
    assert report["final_mode"]["eligibility_manifest"]["n_scored"] == 65
    assert len(report["final_mode"]["excluded_from_denominator"]) == 5
    assert report["cohort"]["n_cases"] == 70
    assert report["cohort"]["n_scored"] == 65
    assert report["cohort"]["eligibility_manifest"]["revision"] == "2026-11-03 (D-068)"
    assert "blocked" not in report
    for replicate in ("r1", "r2", "r3"):
        block = report["per_replicate"][replicate]
        assert block["scores"]["N"] == 65
        assert block["n_expected"] == 65
        assert block["completeness"] is True
        assert block["n_prediction_overridden"] == 0
    assert report["consistency"]["n_replicates_expected"] == 3


def test_eligibility_manifest_matches_d068(cohort, eligibility):
    by_id = {case["case_id"]: case for case in cohort}
    scored = eligibility["scored_case_ids"]
    assert len(scored) == 65
    assert eligibility["payload"]["n_total_cases"] == 70
    assert eligibility["payload"]["n_scored"] == 65
    assert len(eligibility["excluded"]) == 5

    config_on = {
        "CVE-2020-12640__config_on_vuln",
        "CVE-2020-12640__config_on_fixed",
        "CVE-2020-12641__config_on_vuln",
        "CVE-2020-12641__config_on_fixed",
    }
    unresolved = {"CVE-2019-6341__unresolved"}
    excluded = {entry["case_id"] for entry in eligibility["excluded"]}
    assert excluded == config_on | unresolved
    assert set(scored).isdisjoint(excluded)
    assert set(scored) | excluded == set(by_id)

    # every scored case has a label inside the metric denominator, and the
    # manifest's label distribution matches the actual cases
    labels = Counter(by_id[case_id]["ground_truth_label"] for case_id in scored)
    branches = Counter(by_id[case_id].get("label_branch") or "none" for case_id in scored)
    assert dict(labels) == {"Applicable": 30, "Not Applicable": 35}
    assert branches["a"] == 29 and branches["b"] == 6
    assert eligibility["payload"]["scored_label_distribution"] == {
        "Applicable": 30,
        "Not Applicable": 35,
        "label_branch_a": 29,
        "label_branch_b": 6,
    }
    # config_off rows of the same CVEs stay eligible
    assert "CVE-2020-12640__config_off" in set(scored)
    assert "CVE-2020-12641__config_off" in set(scored)


def test_final_scored_only_cohort_rc0(tmp_path, cohort, eligibility):
    """A run that contains only the 65 scored cases passes; the 5 excluded may be absent."""
    from adapters.benchmark import OpaqueBridge

    bridge = OpaqueBridge(cohort)
    manifest = _full_manifest(tmp_path, _scored_cases(cohort, eligibility), bridge)
    out = tmp_path / "scoring.json"

    rc = score_benchmark.main(["--manifest", str(manifest), "--final", "--out", str(out)])
    assert rc == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["final_mode"]["ok"] is True
    assert report["final_mode"]["n_expected_scored_cases"] == 65
    assert report["per_replicate"]["r1"]["scores"]["N"] == 65
    assert report["per_replicate"]["r1"]["completeness"] is True
    # absent excluded cases are not reported as missing measurements
    assert report["validation"]["missing_case"] == []
    assert {item["case_id"] for item in report["validation"]["excluded_case_absent"]} == {
        entry["case_id"] for entry in eligibility["excluded"]
    }


def test_final_excluded_cases_present_do_not_enter_metrics(tmp_path, cohort, eligibility):
    """Excluded cases present in a decision set still never enter the N=65 metric."""
    from adapters.benchmark import OpaqueBridge

    bridge = OpaqueBridge(cohort)
    manifest = _full_manifest(tmp_path, cohort, bridge)  # all 70, incl. wrong excluded preds
    out = tmp_path / "scoring.json"

    rc = score_benchmark.main(["--manifest", str(manifest), "--final", "--out", str(out)])
    assert rc == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["per_replicate"]["r1"]["scores"]["N"] == 65
    assert report["cohort"]["n_scored"] == 65


def test_final_allows_the_unresolved_case_to_be_absent(tmp_path, cohort, eligibility):
    from adapters.benchmark import OpaqueBridge

    unresolved = _pick(cohort, "Unresolved")
    scored_cases = [case for case in cohort if case["case_id"] != unresolved["case_id"]]
    bridge = OpaqueBridge(cohort)
    manifest = _full_manifest(tmp_path, scored_cases, bridge)  # 69 cases only

    rc = score_benchmark.main(["--manifest", str(manifest), "--final"])
    assert rc == 0


def test_final_missing_replicate_blocks(tmp_path, cohort):
    from adapters.benchmark import OpaqueBridge

    bridge = OpaqueBridge(cohort)
    manifest = _full_manifest(tmp_path, cohort, bridge, replicates=(1, 2))
    out = tmp_path / "blocked.json"

    rc = score_benchmark.main(["--manifest", str(manifest), "--final", "--out", str(out)])
    assert rc != 0

    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["blocked"] is True
    assert report["final_mode"]["ok"] is False
    assert "per_replicate" not in report          # no benchmark report emitted
    kinds = [error["kind"] for error in report["final_mode"]["errors"]]
    assert "missing_replicate" in kinds
    missing = next(e for e in report["final_mode"]["errors"] if e["kind"] == "missing_replicate")
    assert missing["replicates"] == [3]
    assert any("missing replicate(s) [3]" in reason for reason in report["blocked_reasons"])


def test_final_extra_replicate_blocks(tmp_path, cohort):
    from adapters.benchmark import OpaqueBridge

    bridge = OpaqueBridge(cohort)
    manifest = _full_manifest(tmp_path, cohort, bridge, replicates=(1, 2, 3, 4))
    rc = score_benchmark.main(["--manifest", str(manifest), "--final"])
    assert rc != 0


def test_final_missing_case_blocks_and_is_not_filled(tmp_path, cohort, eligibility):
    from adapters.benchmark import OpaqueBridge

    bridge = OpaqueBridge(cohort)
    victim = _scored_victim(cohort, eligibility)
    manifest = _full_manifest(tmp_path, cohort, bridge, skip={victim["case_id"]})
    out = tmp_path / "blocked.json"

    rc = score_benchmark.main(["--manifest", str(manifest), "--final", "--out", str(out)])
    assert rc != 0

    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["blocked"] is True
    assert "per_replicate" not in report
    errors = [e for e in report["final_mode"]["errors"] if e["kind"] == "missing_case"]
    assert {e["replicate"] for e in errors} == {1, 2, 3}
    for error in errors:
        assert error["case_ids"] == [victim["case_id"]]
        assert error["n"] == 1
        assert "not auto-filled as Unknown" in error["message"]
    # the decision set itself is not rewritten: the case is simply absent
    missing = {
        (entry["replicate"], entry["case_id"])
        for entry in report["validation"]["missing_case"]
    }
    assert {(rep, victim["case_id"]) for rep in (1, 2, 3)} <= missing


def test_final_missing_prediction_blocks(tmp_path, cohort, eligibility):
    from adapters.benchmark import OpaqueBridge

    bridge = OpaqueBridge(cohort)
    victim = _scored_victim(cohort, eligibility)
    manifest = _full_manifest(
        tmp_path,
        cohort,
        bridge,
        overrides={victim["case_id"]: ("", "completed")},
    )
    rc = score_benchmark.main(["--manifest", str(manifest), "--final"])
    assert rc != 0


def test_final_duplicate_blocks(tmp_path, cohort, eligibility):
    from adapters.benchmark import OpaqueBridge

    bridge = OpaqueBridge(cohort)
    victim = _scored_victim(cohort, eligibility)
    entries = []
    for replicate in (1, 2, 3):
        decisions = [_decision(bridge, case["case_id"]) for case in cohort]
        if replicate == 1:
            decisions.append(_decision(bridge, victim["case_id"], "Applicable"))
        entries.append(
            {
                "replicate": replicate,
                "dir": str(_write_run(tmp_path / f"r{replicate}", decisions)),
            }
        )
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"runs": entries}), encoding="utf-8")
    assert score_benchmark.main(["--manifest", str(manifest), "--final"]) != 0


def test_final_requires_one_run_dir_per_replicate(tmp_path, cohort):
    from adapters.benchmark import OpaqueBridge

    bridge = OpaqueBridge(cohort)
    split = [case for case in cohort if case["ground_truth_label"] in LABELS]
    other = [case for case in cohort if case["ground_truth_label"] not in LABELS]
    entries = []
    for replicate in (1, 2, 3):
        first = _write_run(
            tmp_path / f"r{replicate}-a",
            [_decision(bridge, case["case_id"]) for case in split],
        )
        second = _write_run(
            tmp_path / f"r{replicate}-b",
            [_decision(bridge, case["case_id"]) for case in other],
        )
        entries.extend(
            [{"replicate": replicate, "dir": str(first)},
             {"replicate": replicate, "dir": str(second)}]
        )
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"runs": entries}), encoding="utf-8")
    rc = score_benchmark.main(["--manifest", str(manifest), "--final"])
    assert rc != 0


def test_normal_mode_still_reports_missing_case_without_blocking(tmp_path, cohort):
    """The final gate is opt-in: normal mode keeps the phase-12 behaviour."""
    from adapters.benchmark import OpaqueBridge

    bridge = OpaqueBridge(cohort)
    victim = next(case for case in cohort if case["ground_truth_label"] in LABELS)
    manifest = _full_manifest(tmp_path, cohort, bridge, replicates=(1,), skip={victim["case_id"]})
    out = tmp_path / "normal.json"

    rc = score_benchmark.main(["--manifest", str(manifest), "--out", str(out)])
    assert rc == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["final_mode"]["enabled"] is False
    assert report["validation"]["ok"] is True
    assert report["per_replicate"]["r1"]["completeness"] is False
    assert victim["case_id"] in report["per_replicate"]["r1"]["missing_case_ids"]


# --------------------------------------------------------------------------- #
# B1. live contract v3 — metadata + probe inventory
# --------------------------------------------------------------------------- #
def test_live_contract_v3_metadata_and_anchors(services):
    live = load_live_contracts()
    replay = json.loads(
        (LIVE_CONTRACTS_PATH.parent / "evidence-contracts.json").read_text(encoding="utf-8")
    )

    # D-070 Fix 3 bumped v3 -> v4 (redirect flag), D-070 §8 Fix 1 bumped
    # v4 -> v5 (body_required), D-107 bumped v5 -> v6 (the one bounded
    # state-changing comment probe) and 2026-11-24 bumped v6 -> v7 (the one-sided
    # JSON:API route contract); every earlier version is kept as history.
    assert live.meta["version"] == "fusion-v2/evidence-contracts-live-7"
    assert live.meta["sha256"] == hashlib.sha256(LIVE_CONTRACTS_PATH.read_bytes()).hexdigest()
    assert live.meta["sha256"] != "cd7b2ce6a28c5a60d1b259e640d757db1f64238d5f61ec47e21c009788439abe"
    assert live.meta["sha256"] != "53396058362f2e37db14a5dd2240e725c2bd96a57665d45604285c444eac84ac"
    assert live.meta["n_checks"] == 15
    assert live.meta["n_request_overrides"] == 1
    assert live.meta["n_probe_additions"] == 1

    # the replay contract and the frozen mapping are untouched
    assert hashlib.sha256(
        (LIVE_CONTRACTS_PATH.parent / "evidence-contracts.json").read_bytes()
    ).hexdigest() == REPLAY_CONTRACT_SHA256
    assert services.knowledge.mapping_meta["sha256"] == MAPPING_SHA256
    assert replay["version"] == "fusion-v2/evidence-contracts-2"

    # v3 only adds checks; the v2 layers are unchanged
    assert set(live.request_overrides) == {"probe_config_application_public"}
    assert set(live.probe_additions) == {"CVE-2024-10924"}
    for check_id in V3_EXECUTABLE_CHECKS:
        spec = live[check_id]
        assert spec["extract"] or spec["true_when"], check_id
        assert spec["otherwise"] == "Unknown"
        assert spec["contract_ref"].startswith("notes/collector-mapping-30cve.md#")
    # the prose-only probe without a validated unauth capture stays pending
    for check_id in PENDING_UNOBSERVABLE:
        assert check_id not in live


def test_v3_rules_extract_true_false_and_ambiguity():
    live = load_live_contracts()

    # observe_php_version
    assert _claim(live, "observe_php_version", "p_php8_runtime",
                  "HTTP/1.1 200 OK\nX-Powered-By: PHP/8.0.3\n")["value"] == "True"
    assert _claim(live, "observe_php_version", "p_php8_runtime",
                  "HTTP/1.1 200 OK\nX-Powered-By: PHP/7.4.33\n")["value"] == "False"
    assert _claim(live, "observe_php_version", "p_php8_runtime",
                  "HTTP/1.1 200 OK\nServer: Apache\n")["value"] == "Unknown"

    # observe_fixture_asset_version (version token is carried)
    asset = '<link href="/wp-content/plugins/ele-custom-skin/assets/css/ecs-style.css?ver=3.1.3">'
    claim = _claim(live, "observe_fixture_asset_version", "p_trigger_plugin_present",
                   "HTTP/1.1 200 OK\n" + asset)
    assert claim["value"] == "True" and claim["version"] == "3.1.3"
    claim = _claim(live, "observe_fixture_asset_version", "p_trigger_plugin_present",
                   'HTTP/1.1 200 OK\n<link href="/wp-content/plugins/ele-custom-skin/assets/css/ecs-style.css?ver=3.0.9">')
    assert claim["value"] == "False" and claim["version"] == "3.0.9"
    claim = _claim(live, "observe_fixture_asset_version", "p_trigger_plugin_present",
                   'HTTP/1.1 200 OK\n<link href="/wp-content/plugins/ele-custom-skin/assets/css/ecs-style.css">')
    assert claim["value"] == "Unknown"

    # probe_fixture_route (500/200 = route present, 400/403 = not a safe verdict)
    for status in ("200 OK", "500 Internal Server Error"):
        assert _claim(live, "probe_fixture_route", "p_fixture_route_unauth",
                      f"HTTP/1.1 {status}\n\n")["value"] == "True"
    for status in ("400 Bad Request", "403 Forbidden"):
        assert _claim(live, "probe_fixture_route", "p_fixture_route_unauth",
                      f"HTTP/1.1 {status}\n\n")["value"] == "Unknown"
    assert _claim(live, "probe_fixture_route", "p_fixture_route_unauth",
                  "HTTP/1.1 404 Not Found\n\n")["value"] == "Unknown"

    # probe_secret_login_redirect (3xx to a non-wp-login Location = True)
    decoy = (
        "HTTP/1.1 301 Moved Permanently\n"
        "Location: http://127.0.0.1:8830/-/-/-/-/-/-/-/-/-/-/\n\n"
    )
    assert _claim(live, "probe_secret_login_redirect", "p_secret_login_configured",
                  decoy)["value"] == "True"
    assert _claim(live, "probe_secret_login_redirect", "p_secret_login_configured",
                  "HTTP/1.1 200 OK\n\n<form id='loginform'></form>")["value"] == "Unknown"
    assert _claim(live, "probe_secret_login_redirect", "p_secret_login_configured",
                  "HTTP/1.1 302 Found\nLocation: http://127.0.0.1/wp-login.php\n\n")["value"] == "Unknown"

    # probe_um_register_form (200 + form markers on the page-id-6 page)
    good = (
        "HTTP/1.1 200 OK\n\n<body class=\"page page-id-6\">"
        "<div class='um um-form'><input name='user_login-7'><input name='_wpnonce'>"
        "</div></body>"
    )
    assert _claim(live, "probe_um_register_form", "p_open_registration_form", good)["value"] == "True"
    no_form = (
        "HTTP/1.1 200 OK\n\n<body class=\"page page-id-6\"><p>registration closed</p></body>"
    )
    assert _claim(live, "probe_um_register_form", "p_open_registration_form",
                  no_form)["value"] == "False"
    assert _claim(live, "probe_um_register_form", "p_open_registration_form",
                  "HTTP/1.1 404 Not Found\n\n")["value"] == "Unknown"


def test_v3_rules_match_real_saved_captures():
    """The rules are checked against the saved raw evidence, not just synthetic text."""
    live = load_live_contracts()

    php_capture = ARTIFACTS["php"].read_text(encoding="utf-8")
    assert _claim(live, "observe_php_version", "p_php8_runtime",
                  php_capture)["value"] == "True"
    assert _claim(live, "observe_php_version", "p_php8_runtime",
                  "X-Powered-By: PHP/7.2.13")["value"] == "False"
    assert _claim(live, "observe_fixture_asset_version", "p_trigger_plugin_present",
                  php_capture)["value"] == "True"

    route_capture = ARTIFACTS["fixture_route"].read_text(encoding="utf-8")
    assert _claim(live, "probe_fixture_route", "p_fixture_route_unauth",
                  route_capture)["value"] == "True"

    login_capture = ARTIFACTS["secret_login"].read_text(encoding="utf-8")
    assert _claim(live, "probe_secret_login_redirect", "p_secret_login_configured",
                  login_capture)["value"] == "True"

    um_capture = ARTIFACTS["um_form"].read_text(encoding="utf-8")
    claim = _claim(live, "probe_um_register_form", "p_open_registration_form", um_capture)
    assert claim["value"] == "True"


def test_v3_rules_do_not_change_other_probes():
    live = load_live_contracts()
    v2_names = [
        "observe_server_header",
        "observe_plugin_asset_version",
        "observe_plugin_readme_version",
        "observe_wp_generator",
        "observe_joomla_version",
        "probe_two_fa_route",
        "probe_rest_root",
        "probe_config_application_public",
    ]
    v2_only = {name: live[name] for name in v2_names}

    excerpts = {
        "observe_server_header": "HTTP/1.1 200 OK\nServer: Apache/2.4.49\n",
        "observe_plugin_asset_version": (
            "HTTP/1.1 200 OK\n<link href='/wp-content/plugins/really-simple-ssl/style.css?ver=9.1.1.1'>"
        ),
        "observe_wp_generator": 'HTTP/1.1 200 OK\n<meta name="generator" content="WordPress 4.7.1">',
        "observe_joomla_version": "HTTP/1.1 200 OK\n<version>4.2.7</version>",
        "probe_two_fa_route": "HTTP/1.1 400 Bad Request\n\n{\"code\":\"rest_missing_callback_param\"}",
        "probe_rest_root": "HTTP/1.1 200 OK\n\n{\"routes\": {\"/\": {}}}",
        "probe_config_application_public": "HTTP/1.1 200 OK\n\n{\"dbprefix\":\"jos_\"}",
        "observe_plugin_readme_version": "HTTP/1.1 200 OK\n\nStable tag: 9.1.1.1",
    }
    assertions = {
        "observe_server_header": "p_version_observed",
        "observe_plugin_asset_version": "p_version_observed",
        "observe_wp_generator": "p_version_observed",
        "observe_joomla_version": "p_version_observed",
        "probe_two_fa_route": "p_2fa_enabled",
        "probe_rest_root": "p_rest_reachable",
        "probe_config_application_public": "p_config_object_readable",
        "observe_plugin_readme_version": "p_version_observed",
    }
    for check_id in v2_names:
        contract = v2_only[check_id]
        if contract.get("also_assertions"):
            contract = {k: v for k, v in contract.items() if k != "also_assertions"}
        before = _claim({check_id: contract}, check_id, assertions[check_id], excerpts[check_id])
        after = _claim(live, check_id, assertions[check_id], excerpts[check_id])
        assert before == after, check_id


# --------------------------------------------------------------------------- #
# B2. regression — the 10-case pilot predictions are unchanged
# --------------------------------------------------------------------------- #
def _baseline_by_assessment():
    return {case["assessment_id"]: case for case in BASELINE}


def _assert_matches_baseline(decisions):
    expected = _baseline_by_assessment()
    assert {d["assessment_id"] for d in decisions} == set(expected)
    for decision in decisions:
        base = expected[decision["assessment_id"]]
        assert decision["prediction"] == base["prediction"]
        assert decision["B"] == base["B"]
        assert decision["run_status"] == base["run_status"]
        assert decision["stop_reason"] == base["stop_reason"]
        assert decision["rounds"] == base["rounds"]


def test_offline_replay_mock_predictions_unchanged(tmp_path):
    rc = cli.main(["offline-replay", "--run-id", "phase13-offline", "--out", str(tmp_path / "offline")])
    assert rc == 0
    decisions = json.loads((tmp_path / "offline" / "decisions.json").read_text(encoding="utf-8"))["decisions"]
    _assert_matches_baseline(decisions)


def test_evidence_replay_mock_predictions_unchanged(tmp_path):
    rc = cli.main(["evidence-replay", "--run-id", "phase13-evidence", "--out", str(tmp_path / "evidence")])
    assert rc == 0
    decisions = json.loads((tmp_path / "evidence" / "decisions.json").read_text(encoding="utf-8"))["decisions"]
    _assert_matches_baseline(decisions)


def test_smoke_mock_predictions_unchanged(tmp_path):
    rc = cli.main(["smoke", "--provider", "mock", "--run-id", "phase13-smoke",
                   "--out", str(tmp_path / "smoke")])
    assert rc == 0
    decisions = json.loads((tmp_path / "smoke" / "decisions.json").read_text(encoding="utf-8"))["decisions"]
    _assert_matches_baseline(decisions)
