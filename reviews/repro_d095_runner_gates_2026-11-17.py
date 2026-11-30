"""Offline review reproductions. All external operations are mocked; no lab/API.

These assertions document defects in the frozen D-095 runner, not desired behavior.
Run from anywhere with Python 3; only the standard library is required.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import Mock, patch

REPO = Path(__file__).resolve().parents[1]
CAMPAIGN = REPO / "experiments/fusion-v2/arm-u/benchmark-n63/n63-final-2026-11-17"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def runner_scenario(name, *, snapshot_rc=0, restore_rc=0, verify_rc=0, scan_raises=False):
    mod = load_module("d095_review_phase1", CAMPAIGN / "run_phase1.py")
    case = {"token": "review", "case_id": "CVE-2023-28121__review",
            "cve_id": "CVE-2023-28121", "hostname": "case-review.lab.test"}
    scan = Mock(return_value={"result": {"status": "match", "matched": True},
                              "duration_s": 0})
    if scan_raises:
        scan.side_effect = subprocess.TimeoutExpired("mocked-scan", 300)
    cleanup = Mock(return_value={"rc": 0})
    restore = Mock(return_value={"rc": restore_rc})
    verify = Mock(return_value={"rc": verify_rc, "matches_baseline": verify_rc == 0})
    with tempfile.TemporaryDirectory(prefix="d095-review-") as td:
        with contextlib.ExitStack() as stack:
            replacements = {
                "HERE": Path(td), "load_cases": lambda: [case],
                "catalog_status": lambda: {case["cve_id"]: "approved"},
                "gate": lambda token: {"rc": 0},
                "state_snapshot": lambda *a: {"rc": snapshot_rc},
                "scan": scan, "cleanup": cleanup, "restore": restore, "verify": verify,
            }
            for key, value in replacements.items():
                stack.enter_context(patch.object(mod, key, value))
            # Tripwires: any missed mock fails locally before an external process.
            stack.enter_context(patch.object(mod.subprocess, "run", side_effect=AssertionError("external process forbidden")))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            caught = None
            try:
                exit_code = mod.main([])
            except subprocess.TimeoutExpired:
                exit_code = None
                caught = "TimeoutExpired"
            result_path = Path(td) / "phase1-nuclei/phase1-results.json"
            records = json.loads(result_path.read_text())["records"] if result_path.exists() else []
    return {"scenario": name, "exit_code": exit_code, "exception": caught,
            "scan_calls": scan.call_count, "cleanup_calls": cleanup.call_count,
            "restore_calls": restore.call_count, "verify_calls": verify.call_count,
            "record_status": records[0]["status"] if records else None,
            "persisted_records": len(records)}


def password_parser_scenario():
    mod = load_module("d095_review_state", CAMPAIGN / "tools/state_tool.py")
    # Synthetic placeholders only: these are not real account hashes.
    old_wire = "1\treview_user\tPLACEHOLDER_OLD\t\n"
    new_wire = "1\treview_user\tPLACEHOLDER_NEW\t\n"
    baseline = {"users": ["ID,user_login,user_email,user_registered", "1,review_user,x@example.invalid,2026-01-01"],
                "passwords": old_wire.strip().splitlines(), "files": {}}
    calls = []

    def fake_wpcli(case, *args, **kwargs):
        calls.append(args)
        if args[:2] == ("user", "list"):
            out = "\n".join(baseline["users"]) + "\n"
        elif args[:2] == ("db", "query") and args[2].startswith("SELECT"):
            out = new_wire
        else:
            out = ""
        return subprocess.CompletedProcess([], 0, stdout=out, stderr="")

    with tempfile.TemporaryDirectory(prefix="d095-state-review-") as td:
        with patch.object(mod, "wpcli", side_effect=fake_wpcli), \
             patch.object(mod, "tree_path", return_value=Path(td)), \
             patch.object(mod.subprocess, "run", side_effect=AssertionError("external process forbidden")):
            report = mod.cleanup({"token": "review", "app_group": "wp_plugin"}, baseline)
    updates = [a for a in calls if a[:2] == ("db", "query") and a[2].startswith("UPDATE")]
    return {"scenario": "empty_final_activation_key", "baseline_field_count": len(baseline["passwords"][0].split("\t")),
            "password_update_calls": len(updates), "cleanup_reported_ok": report["ok"]}


def main():
    rows = [
        runner_scenario("snapshot_failure", snapshot_rc=1),
        runner_scenario("restore_verify_failure", restore_rc=1, verify_rc=1),
        runner_scenario("scan_timeout", scan_raises=True),
        password_parser_scenario(),
    ]
    assert rows[0]["scan_calls"] == 1 and rows[0]["record_status"] == "match"
    assert rows[1]["exit_code"] == 0 and rows[1]["record_status"] == "match"
    assert rows[2]["restore_calls"] == 0 and rows[2]["persisted_records"] == 0
    assert rows[3]["baseline_field_count"] == 3
    assert rows[3]["password_update_calls"] == 0 and rows[3]["cleanup_reported_ok"] is True
    print(json.dumps({"offline_only": True, "external_operations": "mocked with subprocess tripwire", "reproductions": rows}, indent=2))


if __name__ == "__main__":
    main()
