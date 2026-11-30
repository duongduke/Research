"""Phase 4: enriched smoke trace (plan/worker/verifier/conclusion detail)."""

from __future__ import annotations

import json

import cli


def test_smoke_trace_has_inspectable_four_steps(tmp_path, capsys):
    out = tmp_path / "smoke"
    rc = cli.main([
        "smoke", "--provider", "mock", "--cases", "CVE-2024-10924__9_1_1_1_2fa_on",
        "--run-id", "trace", "--out", str(out),
    ])
    assert rc == 0
    capsys.readouterr()
    report = json.loads((out / "smoke-report.json").read_text())
    assert report["not_a_benchmark"] is True
    assert report["provider"]
    assert report["models"] and report["endpoint"] is not None
    assert report["request_settings"]
    case = report["cases"][0]
    trace = case["trace"]

    plan = trace["plan"]
    assert plan["ok"] is True and plan["tasks"]
    task = plan["tasks"][0]
    assert set(task) >= {"check_id", "role", "assertions", "discriminating_question", "why_useful"}
    assert task["check_id"] and task["role"] and task["assertions"]

    worker = trace["worker"]
    assert worker["ok"] is True and worker["claims"]
    claim = worker["claims"][0]
    assert set(claim) >= {"assertion_id", "value", "reason", "evidence_ref"}
    assert claim["evidence_ref"]

    verifier = trace["verifier"]
    assert verifier["ok"] is True and verifier["decisions"]
    decision = verifier["decisions"][0]
    assert set(decision) >= {"assertion_id", "acceptance", "reason", "checks"}
    assert decision["checks"]

    conclusion = trace["conclusion"]
    assert conclusion["ok"] is True
    assert conclusion["prediction"] == "Applicable"
    b = conclusion["b_derivation"]
    assert b["observed_version"] == "9.1.1.1"
    assert b["source_verdicts"]
    assert b["chosen_source"]
    assert b["precedence"] == ["advisory", "patch", "cpe"]
    assert b["reasons"]
    assert conclusion["P_i"]
    path = conclusion["P_i"][0]
    assert path["path_id"] == "path_two_fa_skip_onboarding"
    assert path["value"] == "True"
    assert {c["condition"] for c in path["conditions"]} == {
        "p_2fa_enabled", "p_skip_onboarding_route"
    }

    assert report["not_done"][0] == (
        "real DeepSeek inference path works; empty-content/version-carriage hardening in progress"
    )
    assert len(report["not_done"]) == 4
