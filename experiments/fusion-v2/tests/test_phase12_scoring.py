"""Phase 12 — evaluator-side scoring bridge (offline, no network, no DeepSeek).

The bridge reads stored ``decisions.json`` files, resolves opaque assessment ids
to benchmark cases through :class:`adapters.benchmark.OpaqueBridge`, and scores
through the frozen ``experiments/methods/metrics.py::evaluate`` (D-026) — it
never re-implements a formula and never fills a missing case with ``Unknown``.

Fixtures are synthetic decision records written into ``tmp_path``; the case
metadata comes from the real frozen ``cases.json`` (read-only).
"""

from __future__ import annotations

import json

import pytest

import score_benchmark
from adapters.benchmark import OpaqueBridge
from metrics import evaluate as real_evaluate


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _pick(cases, label):
    return next(case for case in cases if case["ground_truth_label"] == label)


def _decision(bridge, case_id, prediction="Unknown", run_status="completed",
              stop_reason="enough-evidence", B="Unknown", rounds=3, assessment_id=None):
    assessment_id = assessment_id or bridge.assessment_id(case_id)
    try:
        cve_id = bridge.case_view(assessment_id)["cve_id"]
    except KeyError:
        # Deliberately unmappable opaque id: the record must stay invalid.
        cve_id = bridge.case_view(bridge.assessment_id(case_id))["cve_id"]
    return {
        "decision_id": f"dec-{abs(hash((assessment_id, prediction, run_status))) & 0xFFFFFFFF:012x}",
        "run_id": "test-run",
        "assessment_id": assessment_id,
        "cve_id": cve_id,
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


@pytest.fixture(scope="module")
def cohort():
    cases, _bridge = score_benchmark.load_cases()
    return cases


# --------------------------------------------------------------------------- #
# 1. three verdicts through the real metrics.evaluate
# --------------------------------------------------------------------------- #
def test_three_verdicts_confusion_and_unresolved_excluded(tmp_path, cohort):
    applicable = _pick(cohort, "Applicable")
    not_applicable = _pick(cohort, "Not Applicable")
    unresolved = _pick(cohort, "Unresolved")
    cases = [applicable, not_applicable, unresolved]
    bridge = OpaqueBridge(cases)

    run_dir = _write_run(
        tmp_path / "r1",
        [
            _decision(bridge, applicable["case_id"], "Applicable"),
            _decision(bridge, not_applicable["case_id"], "Not Applicable"),
            _decision(bridge, unresolved["case_id"], "Unknown"),
        ],
    )
    collected = score_benchmark.collect([{"replicate": 1, "dir": str(run_dir)}], bridge)
    assert collected["validation"]["ok"] is True

    preds = {
        case_id: record["prediction"]
        for case_id, record in collected["replicates"][1].items()
    }
    result = score_benchmark.score(preds, cases)

    assert result["n_present"] == 3
    assert result["n_expected"] == 3
    assert result["completeness"] is True
    assert result["confusion"] == {"TP": 1, "FP": 0, "TN": 1, "FN_def": 0, "U_A": 0, "U_N": 0}
    # Unresolved is outside the metric denominator, reported separately.
    assert result["scores"]["N"] == 2
    assert [entry["case_id"] for entry in result["excluded_unresolved"]] == [unresolved["case_id"]]
    # The metric is the frozen one, not a local formula.
    assert result["scores"] == real_evaluate(
        {"fusion_v2": {applicable["case_id"]: "Applicable", not_applicable["case_id"]: "Not Applicable"}},
        [applicable, not_applicable],
    )["methods"]["fusion_v2"]["scores"]
    assert result["scores"]["precision"] == 1.0
    assert result["scores"]["recall"] == 1.0


# --------------------------------------------------------------------------- #
# 2. opaque id -> case id, and an unknown id is an invalid_id
# --------------------------------------------------------------------------- #
def test_id_mapping_and_invalid_id(tmp_path, cohort):
    case = _pick(cohort, "Applicable")
    bridge = OpaqueBridge([case])
    assessment_id = bridge.assessment_id(case["case_id"])

    assert bridge.real_case_id(assessment_id) == case["case_id"]

    stranger = "asm-0123456789abcdef01234567"
    assert bridge.real_case_id(stranger) is None
    run_dir = _write_run(
        tmp_path / "r1",
        [
            _decision(bridge, case["case_id"], "Applicable", assessment_id=assessment_id),
            _decision(bridge, case["case_id"], "Unknown", assessment_id=stranger),
        ],
    )
    collected = score_benchmark.collect([{"replicate": 1, "dir": str(run_dir)}], bridge)

    invalid = collected["validation"]["invalid_id"]
    assert len(invalid) == 1
    assert invalid[0]["assessment_id"] == stranger
    assert invalid[0]["replicate"] == 1
    assert collected["validation"]["ok"] is False
    # The unmappable decision is reported, never guessed into a case.
    assert list(collected["replicates"][1]) == [case["case_id"]]


# --------------------------------------------------------------------------- #
# 3. a case with no decision is "not measured", never auto-Unknown
# --------------------------------------------------------------------------- #
def test_missing_case_reported_not_filled(tmp_path, cohort):
    applicable = _pick(cohort, "Applicable")
    not_applicable = _pick(cohort, "Not Applicable")
    cases = [applicable, not_applicable]
    bridge = OpaqueBridge(cases)

    run_dir = _write_run(tmp_path / "r1", [_decision(bridge, applicable["case_id"], "Applicable")])
    collected = score_benchmark.collect([{"replicate": 1, "dir": str(run_dir)}], bridge)

    missing = collected["validation"]["missing_case"]
    assert missing == [{"replicate": 1, "case_id": not_applicable["case_id"]}]
    # missing_case is "not measured", not a structural error.
    assert collected["validation"]["ok"] is True

    preds = {case_id: record["prediction"] for case_id, record in collected["replicates"][1].items()}
    result = score_benchmark.score(preds, cases)
    assert result["completeness"] is False
    assert result["missing_case_ids"] == [not_applicable["case_id"]]
    assert not_applicable["case_id"] not in preds          # no auto-filled Unknown
    assert result["n_present"] == 1 and result["n_expected"] == 2
    assert result["confusion"] == {"TP": 1, "FP": 0, "TN": 0, "FN_def": 0, "U_A": 0, "U_N": 0}


# --------------------------------------------------------------------------- #
# 4. duplicate (case, replicate)
# --------------------------------------------------------------------------- #
def test_duplicate_case_replicate_detected(tmp_path, cohort):
    case = _pick(cohort, "Applicable")
    bridge = OpaqueBridge([case])
    run_dir = _write_run(
        tmp_path / "r1",
        [
            _decision(bridge, case["case_id"], "Applicable"),
            _decision(bridge, case["case_id"], "Unknown"),
        ],
    )
    collected = score_benchmark.collect([{"replicate": 1, "dir": str(run_dir)}], bridge)

    duplicates = collected["validation"]["duplicate_case_replicate"]
    assert len(duplicates) == 1
    assert duplicates[0]["case_id"] == case["case_id"]
    assert duplicates[0]["replicate"] == 1
    assert duplicates[0]["count"] == 2
    assert collected["validation"]["ok"] is False
    # First record wins; the duplicate is reported, not silently overwritten.
    assert collected["replicates"][1][case["case_id"]]["prediction"] == "Applicable"


def test_duplicate_across_two_dirs_same_replicate(tmp_path, cohort):
    case = _pick(cohort, "Applicable")
    bridge = OpaqueBridge([case])
    first = _write_run(tmp_path / "a", [_decision(bridge, case["case_id"], "Applicable")])
    second = _write_run(tmp_path / "b", [_decision(bridge, case["case_id"], "Unknown")])
    collected = score_benchmark.collect(
        [{"replicate": 1, "dir": str(first)}, {"replicate": 1, "dir": str(second)}], bridge
    )
    duplicates = collected["validation"]["duplicate_case_replicate"]
    assert len(duplicates) == 1
    assert duplicates[0]["count"] == 2
    assert len(duplicates[0]["run_dirs"]) == 2
    assert collected["validation"]["ok"] is False


# --------------------------------------------------------------------------- #
# 5. an errored run is attributed, and its prediction still counts
# --------------------------------------------------------------------------- #
def test_errored_run_attribution_and_metric(tmp_path, cohort):
    case = _pick(cohort, "Applicable")
    bridge = OpaqueBridge([case])
    run_dir = _write_run(
        tmp_path / "r1",
        [_decision(bridge, case["case_id"], "Unknown", run_status="error", stop_reason="provider-error")],
    )
    collected = score_benchmark.collect([{"replicate": 1, "dir": str(run_dir)}], bridge)
    per_case = score_benchmark.group_by_case(collected)

    attr = score_benchmark.attribution(per_case)
    assert attr["n_decisions"] == 1
    assert attr["by_run_status"]["error"] == 1
    assert attr["by_run_status"]["completed"] == 0
    assert attr["by_run_status"]["partial"] == 0
    assert attr["by_stop_reason"] == {"provider-error": 1}
    assert attr["by_status_and_stop_reason"] == [
        {
            "run_status": "error",
            "stop_reason": "provider-error",
            "n": 1,
            "case_ids": [case["case_id"]],
        }
    ]

    # The errored prediction is still a prediction: it counts as U_A, not dropped.
    result = score_benchmark.score({case["case_id"]: "Unknown"}, [case])
    assert result["confusion"]["U_A"] == 1
    assert result["scores"]["N"] == 1
    assert result["scores"]["coverage"] == 0.0


# --------------------------------------------------------------------------- #
# 6. consistency across three replicates — reported, never voted
# --------------------------------------------------------------------------- #
def test_consistency_two_of_three_and_all_different():
    per_case = {
        "case-a": {
            1: {"prediction": "Applicable", "run_status": "completed"},
            2: {"prediction": "Applicable", "run_status": "completed"},
            3: {"prediction": "Unknown", "run_status": "error"},
        },
        "case-b": {
            1: {"prediction": "Applicable", "run_status": "completed"},
            2: {"prediction": "Not Applicable", "run_status": "completed"},
            3: {"prediction": "Unknown", "run_status": "completed"},
        },
    }
    block = score_benchmark.consistency(per_case)
    by_id = {entry["case_id"]: entry for entry in block["cases"]}

    assert by_id["case-a"]["agreement"] == "2/3"
    assert by_id["case-a"]["agreement_kind"] == "majority"
    assert by_id["case-a"]["replicates"] == {
        "r1": {"prediction": "Applicable", "run_status": "completed"},
        "r2": {"prediction": "Applicable", "run_status": "completed"},
        "r3": {"prediction": "Unknown", "run_status": "error"},
    }
    assert by_id["case-b"]["agreement"] == "0/3"
    assert by_id["case-b"]["agreement_kind"] == "all_different"

    # No vote and no replicate selection: the three verdicts stay separate.
    assert block["voting"].startswith("none")
    assert "prediction" not in by_id["case-a"]
    assert block["agreement_counts"] == {"0/3": 1, "2/3": 1}
    assert block["unanimous_case_ids"] == []
    assert block["majority_case_ids"] == ["case-a"]
    assert block["all_different_case_ids"] == ["case-b"]
    assert block["n_replicates_expected"] == 3


def test_consistency_incomplete_case_not_filled():
    block = score_benchmark.consistency(
        {"case-a": {1: {"prediction": "Applicable", "run_status": "completed"}}},
        expected_replicates=[1, 2, 3],
    )
    entry = block["cases"][0]
    assert entry["n_replicates"] == 1
    assert entry["missing_replicates"] == [2, 3]
    assert entry["incomplete"] is True
    assert entry["agreement"] == "1/1"
    assert block["incomplete_case_ids"] == ["case-a"]


# --------------------------------------------------------------------------- #
# 7. metric formulas stay frozen in metrics.py
# --------------------------------------------------------------------------- #
def test_score_delegates_to_metrics_evaluate(monkeypatch, cohort):
    case = _pick(cohort, "Applicable")
    sentinel = {
        "confusion": {"TP": 9, "FP": 8, "TN": 7, "FN_def": 6, "U_A": 5, "U_N": 4},
        "scores": {
            "N": 39,
            "n_determined": 30,
            "n_abstained": 9,
            "precision": 0.111,
            "recall": 0.222,
            "F1": 0.333,
            "coverage": 0.444,
            "unknown_rate": 0.555,
        },
        "excluded_unresolved": [],
        "case_ids": {"TP": [case["case_id"]]},
    }
    calls = []

    def fake_evaluate(per_method_predictions, cases, groups=None):
        calls.append((per_method_predictions, cases, groups))
        return {
            "unit": "case",
            "labels_attached_after_prediction": True,
            "n_unique_cves": len({c["cve_id"] for c in cases}),
            "n_cases": len(cases),
            "n_labels": {},
            "duplicate_prediction_vectors": [],
            "methods": {"fusion_v2": sentinel},
        }

    monkeypatch.setattr(score_benchmark.metrics, "evaluate", fake_evaluate)
    out = score_benchmark.score({case["case_id"]: "Applicable"}, [case])

    # metrics.evaluate was the one and only computation.
    assert len(calls) == 1
    per_method, cases_seen, groups = calls[0]
    assert per_method == {"fusion_v2": {case["case_id"]: "Applicable"}}
    assert [c["case_id"] for c in cases_seen] == [case["case_id"]]
    assert groups is None
    # Every reported number is the sentinel — nothing recomputed locally.
    assert out["confusion"] is sentinel["confusion"]
    assert out["scores"] is sentinel["scores"]
    assert out["scores"] == sentinel["scores"]
    assert out["metrics_block"]["methods"]["fusion_v2"] is sentinel

    # The bridge does not carry a second implementation of the formulas.
    assert not hasattr(score_benchmark, "_ratio")
    assert not hasattr(score_benchmark, "confusion")
    assert score_benchmark.PREDICTIONS == score_benchmark.metrics.PREDICTIONS


def test_score_has_no_local_fallback(monkeypatch, cohort):
    case = _pick(cohort, "Not Applicable")

    def boom(*args, **kwargs):
        raise RuntimeError("metrics.evaluate is the only scoring path")

    monkeypatch.setattr(score_benchmark.metrics, "evaluate", boom)
    with pytest.raises(RuntimeError, match="only scoring path"):
        score_benchmark.score({case["case_id"]: "Not Applicable"}, [case])


# --------------------------------------------------------------------------- #
# 8. CLI: manifest -> report, exit code by validation class
# --------------------------------------------------------------------------- #
def test_cli_manifest_report_and_rc(tmp_path, capsys):
    cases, _bridge = score_benchmark.load_cases()
    applicable = _pick(cases, "Applicable")
    not_applicable = _pick(cases, "Not Applicable")
    subset = [applicable, not_applicable]
    cases_path = tmp_path / "cases.json"
    cases_path.write_text(json.dumps({"cases": subset}), encoding="utf-8")
    bridge = OpaqueBridge(subset)

    r1 = _write_run(
        tmp_path / "r1",
        [
            _decision(bridge, applicable["case_id"], "Applicable"),
            _decision(bridge, not_applicable["case_id"], "Not Applicable"),
        ],
    )
    r2 = _write_run(tmp_path / "r2", [_decision(bridge, applicable["case_id"], "Applicable")])
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps({"runs": [{"replicate": 1, "dir": str(r1)}, {"replicate": 2, "dir": str(r2)}]}),
        encoding="utf-8",
    )

    out_path = tmp_path / "scoring.json"
    rc = score_benchmark.main(["--manifest", str(manifest), "--cases", str(cases_path), "--out", str(out_path)])
    assert rc == 0  # missing_case is "not measured", not a structural error
    report = json.loads(out_path.read_text(encoding="utf-8"))
    assert report["cohort"]["n_cases"] == 2
    assert report["cohort"]["n_scored"] == 2
    assert report["validation"]["ok"] is True
    assert len(report["validation"]["missing_case"]) == 1
    assert report["per_replicate"]["r1"]["completeness"] is True
    assert report["per_replicate"]["r2"]["completeness"] is False
    assert report["per_replicate"]["r2"]["confusion"]["TP"] == 1
    assert report["per_replicate"]["r2"]["scores"]["N"] == 1
    assert report["per_replicate"]["r1"]["n_completed"] == 2
    assert report["attribution"]["n_decisions"] == 3
    assert report["consistency"]["n_cases"] == 2
    assert "no vote" in report["consistency"]["voting"]
    assert "wrote" in capsys.readouterr().out

    # A structurally invalid decision set makes the CLI fail.
    bad_dir = _write_run(
        tmp_path / "r3",
        [
            _decision(bridge, applicable["case_id"], "Applicable", assessment_id="asm-0123456789abcdef01234567"),
        ],
    )
    manifest.write_text(
        json.dumps(
            {
                "runs": [
                    {"replicate": 1, "dir": str(r1)},
                    {"replicate": 2, "dir": str(r2)},
                    {"replicate": 3, "dir": str(bad_dir)},
                ]
            }
        ),
        encoding="utf-8",
    )
    out_path.unlink()
    rc = score_benchmark.main(["--manifest", str(manifest), "--cases", str(cases_path), "--out", str(out_path)])
    assert rc == 1
    bad_report = json.loads(out_path.read_text(encoding="utf-8"))
    assert bad_report["validation"]["ok"] is False
    assert len(bad_report["validation"]["invalid_id"]) == 1


def test_read_run_missing_file_is_explicit(tmp_path):
    with pytest.raises(FileNotFoundError, match="no decisions.json"):
        score_benchmark.read_run(tmp_path / "does-not-exist")
