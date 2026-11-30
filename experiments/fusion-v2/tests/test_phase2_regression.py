"""Phase 2 regression anchor: offline-replay behaviour stays phase-1 identical."""

from __future__ import annotations

import json

import cli


def _projection(run_dir):
    decisions = json.loads((run_dir / "decisions.json").read_text())["decisions"]
    records = [json.loads(line) for line in (run_dir / "ledger.jsonl").read_text().splitlines()]
    projection = []
    for decision in decisions:
        assessment_id = decision["assessment_id"]
        claims = sorted(
            [record["payload"]["assertion_id"], record["payload"]["value"], record["payload"]["acceptance"]]
            for record in records
            if record["kind"] == "claim" and record.get("assessment_id") == assessment_id
        )
        tasks = sorted(
            record["payload"]["check_id"] for record in records
            if record["kind"] == "task" and record.get("assessment_id") == assessment_id
        )
        projection.append({
            "assessment_id": assessment_id,
            "cve_id": decision["cve_id"],
            "B": decision["B"],
            "P_i": [
                {"path_id": item["path_id"], "value": item["value"], "conditions": item["conditions"]}
                for item in decision["P_i"]
            ],
            "prediction": decision["prediction"],
            "stop_reason": decision["stop_reason"],
            "run_status": decision["run_status"],
            "rounds": decision["rounds"],
            "claims": claims,
            "tasks": tasks,
        })
    projection.sort(key=lambda item: item["assessment_id"])
    return projection


def test_offline_replay_matches_phase1_baseline(tmp_path, capsys):
    baseline = json.loads((cli.HERE / "tests" / "baseline" / "offline-replay-phase1.json").read_text())
    out = tmp_path / "offline"
    rc = cli.main(["offline-replay", "--run-id", "regression", "--out", str(out)])
    assert rc == 0
    capsys.readouterr()
    assert _projection(out) == baseline["cases"]
    assert (out / "raw-manifest.json").exists()
    decisions = json.loads((out / "decisions.json").read_text())["decisions"]
    assert all(decision.get("conflicts") == [] for decision in decisions)
