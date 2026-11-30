"""Phase 38 — D-095b: the N=63 campaign runner is safe on its error branches.

D-095b (2026-11-17) is an **implementation fix of D-095**, not a new decision.  The
review `reviews/Ra_soat_D095_truoc_khi_giao_lab_2026-11-17.md` reproduced five
defects in the D-095 runner offline (every external call mocked, no SSH/Docker/API/
benchmark) and this file turns those reproductions into regression tests **on the
failure branches**:

  F2  Phase 1 (`run_phase1.py`): a failed/unusable ``state_snapshot`` must block the
      dispatch; a scan timeout/exception must still persist the record and still run
      ``cleanup -> restore -> verify``; a failed cleanup/restore/verify must set the
      operational status ``error``/``pending`` (never a clean ``match``); 3
      consecutive gate failures stop the phase as systemic with a ``.status``
      sentinel;
  F1  Phase 2 (`run_phase2.sh` + `tools/restore_ledger.py`): the evaluator-side
      workflow ``snapshot -> assess -> cleanup -> restore -> verify`` runs for the
      state-changing CVEs only, a failed snapshot blocks the assess call, and a
      clone recorded ``restore_ok=false`` is blocked in the next profile;
  F3  `tools/state_tool.py`: an empty trailing ``user_activation_key`` field is
      preserved so the password restore actually issues its UPDATE, and a short
      baseline row is a parse error instead of a silent skip;
  F4  no ``PROFILE.json`` deletion workaround remains — the ``run_all.py`` guard
      fails closed on a profile/flags mismatch;
  F5  the timing/attempt accounting counts failed and gate-failed attempts and
      keeps successful-attempt time separable.

Everything here is offline: module-level external calls are replaced with mocks and
a ``subprocess.run`` tripwire fails the test if anything tries to reach a host.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
N63 = FUSION_ROOT / "arm-u" / "benchmark-n63"
CAMPAIGN = N63 / "n63-final-d095b-2026-11-17"
D095_CAMPAIGN = N63 / "n63-final-2026-11-17"
RUN_PHASE1 = CAMPAIGN / "run_phase1.py"
STATE_TOOL = CAMPAIGN / "tools" / "state_tool.py"
LEDGER_TOOL = CAMPAIGN / "tools" / "restore_ledger.py"
RUN_PHASE2 = CAMPAIGN / "run_phase2.sh"
FINALIZE = CAMPAIGN / "finalize_phase2.sh"
SCORER = CAMPAIGN / "scorer" / "score_v2_profiles.py"
RUN_ALL = N63 / "fusion-v2-live" / "run_all.py"
G7_CONTROLS = CAMPAIGN / "g7_controls.py"
G7_OVERLAY = FUSION_ROOT / "config" / "evidence-contracts-nuclei.json"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --------------------------------------------------------------------------- #
# F2 — Phase 1 dispatch / restore enforcement (mocked, no SSH)
# --------------------------------------------------------------------------- #
def _case(token: str, cve: str) -> dict:
    return {"token": token, "case_id": f"{cve}__{token}", "cve_id": cve,
            "hostname": f"case-{token}.lab.test"}


def run_phase1(cases, *, state_snapshot=None, cleanup_rc=0, restore_rc=0, verify_rc=0,
               gate_rc=0, scan_side_effect=None, scan_result=None, catalog="approved"):
    """Run the D-095b Phase-1 ``main`` with every external call mocked."""
    mod = _load(f"d095b_phase1_{id(cases)}", RUN_PHASE1)
    scan = Mock(return_value=scan_result if scan_result is not None else
                {"result": {"status": "match", "matched": True, "catalog_entry": {},
                            "matches": [{"matcher_name": "m"}]}, "duration_s": 0})
    if scan_side_effect is not None:
        scan.side_effect = scan_side_effect
    cleanup = Mock(return_value={"rc": cleanup_rc})
    restore = Mock(return_value={"rc": restore_rc})
    verify = Mock(return_value={"rc": verify_rc, "matches_baseline": verify_rc == 0})
    snapshot = state_snapshot or (lambda *a: {"rc": 0, "usable": True, "local": "x"})
    with tempfile.TemporaryDirectory(prefix="d095b-p1-") as td:
        replacements = {
            "HERE": Path(td), "load_cases": lambda: list(cases),
            "catalog_status": lambda: {c["cve_id"]: catalog for c in cases},
            "gate": Mock(return_value={"rc": gate_rc}),
            "state_snapshot": snapshot, "scan": scan, "cleanup": cleanup,
            "restore": restore, "verify": verify,
        }
        with contextlib.ExitStack() as stack:
            for key, value in replacements.items():
                stack.enter_context(patch.object(mod, key, value))
            # tripwire: any un-mocked external call fails here, before a real process
            stack.enter_context(patch.object(mod.subprocess, "run",
                                             side_effect=AssertionError("external process forbidden")))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            exit_code = mod.main([])
        result_path = Path(td) / "phase1-nuclei" / "phase1-results.json"
        doc = json.loads(result_path.read_text()) if result_path.is_file() else {"records": []}
        status_path = Path(td) / "phase1-nuclei" / "phase1.status"
        sentinel = status_path.is_file()
    return {"exit_code": exit_code, "records": doc["records"],
            "counters": doc.get("counters", {}), "systemic_stop": doc.get("systemic_stop"),
            "scan_calls": scan.call_count, "cleanup_calls": cleanup.call_count,
            "restore_calls": restore.call_count, "verify_calls": verify.call_count,
            "sentinel": sentinel}


STATE_CHANGING_CVE = "CVE-2023-28121"      # user_creation (D-092 §7)
READ_ONLY_CVE = "CVE-2019-6340"            # approved, not state-changing


def test_snapshot_failure_blocks_the_dispatch():
    out = run_phase1([_case("sv", STATE_CHANGING_CVE)],
                     state_snapshot=lambda *a: {"rc": 1, "stderr": "boom", "usable": False})
    assert out["scan_calls"] == 0, "a side-effecting scan ran without a usable baseline"
    assert out["cleanup_calls"] == out["restore_calls"] == out["verify_calls"] == 0
    rec = out["records"][0]
    assert rec["status"] == "error" and rec["error_stage"] == "snapshot"
    assert rec["dispatch_blocked"] is True
    assert out["exit_code"] == 0                      # per-case, the phase continues
    assert out["counters"]["snapshot_blocked"] == 1


def test_missing_local_baseline_copy_also_blocks_the_dispatch():
    # snapshot rc 0 but the copy failed: the baseline is NOT usable
    out = run_phase1([_case("cp", STATE_CHANGING_CVE)],
                     state_snapshot=lambda *a: {"rc": 0, "copy_error": "scp failed"})
    assert out["scan_calls"] == 0
    assert out["records"][0]["error_stage"] == "snapshot"


def test_snapshot_rc0_without_a_usable_flag_blocks_the_dispatch():
    out = run_phase1([_case("nu", STATE_CHANGING_CVE)],
                     state_snapshot=lambda *a: {"rc": 0})
    assert out["scan_calls"] == 0
    assert out["records"][0]["error_stage"] == "snapshot"


@pytest.mark.parametrize("kwargs,stage,status", [
    ({"restore_rc": 1}, "restore", "error"),
    ({"verify_rc": 1}, "verify", "pending"),
    ({"cleanup_rc": 1}, "cleanup", "error"),
])
def test_failed_cleanup_restore_verify_is_not_a_clean_match(kwargs, stage, status):
    out = run_phase1([_case("rf", STATE_CHANGING_CVE)], **kwargs)
    rec = out["records"][0]
    assert rec["status"] == status, "a failed restore/verify still counted as a clean match"
    assert rec["status"] != "match"
    assert rec["error_stage"] == stage
    assert rec["restore_ok"] is False
    # the raw measurement is kept, separately from the operational status
    assert rec["measured_status"] == "match"
    assert rec["measured"] == {"status": "match", "matched": True}
    assert out["counters"]["restore_failed"] == 1


def test_scan_timeout_is_persisted_and_state_steps_still_run():
    out = run_phase1([_case("to", STATE_CHANGING_CVE)],
                     scan_side_effect=subprocess.TimeoutExpired("mocked-scan", 300))
    assert out["scan_calls"] == 1
    assert out["cleanup_calls"] == 1 and out["restore_calls"] == 1 and out["verify_calls"] == 1
    assert len(out["records"]) == 1, "the attempt was lost"
    rec = out["records"][0]
    assert rec["status"] == "error" and rec["error_stage"] == "scan"
    assert "TimeoutExpired" in rec["scan_exception"]
    assert rec["restore_ok"] is True            # best-effort restore did succeed
    assert out["exit_code"] == 0


def test_scan_exception_on_a_read_only_case_is_still_persisted():
    out = run_phase1([_case("ro", READ_ONLY_CVE)], scan_side_effect=OSError("driver died"))
    assert len(out["records"]) == 1
    assert out["records"][0]["status"] == "error"
    assert out["cleanup_calls"] == out["restore_calls"] == out["verify_calls"] == 0


def test_read_only_case_runs_no_state_workflow_and_stays_a_clean_match():
    out = run_phase1([_case("ok", READ_ONLY_CVE)])
    rec = out["records"][0]
    assert rec["status"] == "match" and rec["measured_status"] == "match"
    assert rec["restore_ok"] is None
    assert out["cleanup_calls"] == out["restore_calls"] == out["verify_calls"] == 0


def test_single_gate_failure_is_per_case_and_the_phase_continues():
    out = run_phase1([_case("g1", READ_ONLY_CVE), _case("g2", READ_ONLY_CVE)],
                     gate_rc=1)
    assert out["exit_code"] == 0
    assert len(out["records"]) == 2
    assert all(r["stop_scope"] == "per_case" for r in out["records"])
    assert out["scan_calls"] == 0
    assert not out["sentinel"]


def test_three_consecutive_gate_failures_stop_the_phase_as_systemic():
    cases = [_case(f"s{i}", READ_ONLY_CVE) for i in range(4)]
    out = run_phase1(cases, gate_rc=1)
    assert out["exit_code"] == 3, "a systemic gate failure must not exit 0"
    assert out["sentinel"] is True
    assert len(out["records"]) == 3, "the phase must stop at the third consecutive failure"
    assert out["records"][-1]["stop_scope"] == "systemic"
    assert out["systemic_stop"]["reason"] == "consecutive_gate_failures"
    assert out["scan_calls"] == 0


# --------------------------------------------------------------------------- #
# F3 — password TSV parser (real cleanup/verify path, WP-CLI mocked)
# --------------------------------------------------------------------------- #
OLD_HASH = "PLACEHOLDER_OLD_NOT_A_REAL_HASH"
NEW_HASH = "PLACEHOLDER_NEW_NOT_A_REAL_HASH"


def _state_case():
    return {"token": "rv", "case_id": "CVE-2023-32243__rv", "cve_id": "CVE-2023-32243",
            "app_group": "wp_plugin", "clone_container": "c", "tree_root_env": "T",
            "tree_subpath": "s", "db_pass_env": "P", "db_network": "n", "db_host": "h",
            "clone_db_user": "u", "clone_db": "d"}


def _state_env(tmp_path: Path):
    (tmp_path / "html").mkdir(exist_ok=True)
    return {"T": str(tmp_path), "P": "placeholder-not-a-secret"}


def _wire(uid: str, login: str, password: str, activation: str = "") -> str:
    return f"{uid}\t{login}\t{password}\t{activation}\n"


def _stateful_wpcli(db: dict, calls: list, *, user_rows=None):
    users_csv = "\n".join(user_rows or [
        "ID,user_login,user_email,user_registered",
        "1,review_user,review@example.invalid,2026-01-01"]) + "\n"

    def fake(case, *args, **kwargs):
        calls.append(args)
        if args[:2] == ("user", "list"):
            return subprocess.CompletedProcess([], 0, stdout=users_csv, stderr="")
        if args[:2] == ("db", "query"):
            sql = args[2]
            if sql.startswith("SELECT"):
                return subprocess.CompletedProcess(
                    [], 0, stdout="".join(_wire(uid, login, pw, act)
                                          for uid, (login, pw, act) in db.items()), stderr="")
            if sql.startswith("UPDATE"):
                # apply the UPDATE to the fake DB so `verify` can confirm it
                import re as _re
                m = _re.search(r"SET user_pass='([^']*)', user_activation_key='([^']*)' "
                               r"WHERE ID=(\d+)", sql)
                assert m, sql
                hash_, act, uid = m.group(1), m.group(2), m.group(3)
                login = db[uid][0]
                db[uid] = (login, hash_, act)
                return subprocess.CompletedProcess([], 0, stdout="", stderr="")
        return subprocess.CompletedProcess([], 0, stdout="", stderr="")

    return fake


def test_empty_activation_key_restores_the_password_and_verify_confirms(tmp_path):
    mod = _load("d095b_state_f3a", STATE_TOOL)
    case = _state_case()
    baseline = {"users": ["ID,user_login,user_email,user_registered",
                          "1,review_user,review@example.invalid,2026-01-01"],
                # the SINGLE user's activation key is empty -> trailing tab on the last line
                # snapshot() stores tsv_rows(): no line terminator, trailing tab kept
                "passwords": [_wire("1", "review_user", OLD_HASH).rstrip("\n")],
                "files": {}, "options": {}}
    db = {"1": ("review_user", NEW_HASH, "")}     # the template changed the password
    calls: list = []
    env = _state_env(tmp_path)
    with patch.dict(os.environ, env), \
         patch.object(mod, "wpcli", side_effect=_stateful_wpcli(db, calls)), \
         patch.object(mod, "tree_path", return_value=tmp_path / "html"):
        report = mod.cleanup(case, baseline)
        problems = mod.diff(case, baseline, mod.snapshot(case))

    updates = [c for c in calls if c[:2] == ("db", "query") and c[2].startswith("UPDATE")]
    assert len(updates) == 1, "the password restore silently skipped (empty activation key)"
    assert OLD_HASH in updates[0][2]
    assert "user_activation_key=''" in updates[0][2]
    assert report["ok"] is True and not report["parse_errors"]
    assert report["actions"][0]["restored_password"]["ID"] == "1"
    assert problems == [], f"verify did not confirm the restored state: {problems}"


def test_baseline_row_with_three_fields_is_a_parse_error_not_a_silent_skip(tmp_path):
    mod = _load("d095b_state_f3b", STATE_TOOL)
    case = _state_case()
    baseline = {"users": ["ID,user_login,user_email,user_registered",
                          "1,review_user,review@example.invalid,2026-01-01"],
                "passwords": ["1\treview_user\t" + OLD_HASH],   # 3 fields: malformed
                "files": {}, "options": {}}
    db = {"1": ("review_user", NEW_HASH, "")}
    calls: list = []
    env = _state_env(tmp_path)
    with patch.dict(os.environ, env), \
         patch.object(mod, "wpcli", side_effect=_stateful_wpcli(db, calls)), \
         patch.object(mod, "tree_path", return_value=tmp_path / "html"):
        report = mod.cleanup(case, baseline)

    updates = [c for c in calls if c[:2] == ("db", "query") and c[2].startswith("UPDATE")]
    assert updates == []
    assert report["ok"] is False, "a malformed baseline was reported as a successful cleanup"
    assert report["parse_errors"] and report["parse_errors"][0]["ID"] == "1"


def test_tsv_rows_preserves_a_trailing_empty_field():
    mod = _load("d095b_state_f3c", STATE_TOOL)
    wire = "1\treview_user\tPLACEHOLDER_HASH\t\n"     # empty user_activation_key
    rows = mod.tsv_rows(wire)
    assert rows == ["1\treview_user\tPLACEHOLDER_HASH\t"]
    assert len(rows[0].split("\t")) == 4
    # the pre-fix `.strip().splitlines()` produced 3 fields (the silent-skip bug)
    assert len(wire.strip().splitlines()[0].split("\t")) == 3


# --------------------------------------------------------------------------- #
# F1 — the ledger the next profile blocks on (real files, stdlib only)
# --------------------------------------------------------------------------- #
def _ledger(tmp_path: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(LEDGER_TOOL), *args],
                          capture_output=True, text=True, check=False)


def test_a_failed_restore_marks_the_clone_and_the_next_profile_blocks_it(tmp_path):
    ledger = tmp_path / "ledger.tsv"
    ok = _ledger(tmp_path, "check", "--ledger", str(ledger), "--token", "abc")
    assert ok.returncode == 0, "an unknown token must be allowed"

    rec = _ledger(tmp_path, "record", "--ledger", str(ledger), "--profile", "v2-off",
                  "--token", "abc", "--case-id", "CVE-2023-28121__abc",
                  "--state-changing", "1", "--snapshot-rc", "0", "--cleanup-rc", "0",
                  "--restore-rc", "1", "--verify-rc", "1")
    assert rec.returncode == 0
    assert json.loads(rec.stdout)["restore_ok"] is False

    blocked = _ledger(tmp_path, "check", "--ledger", str(ledger), "--token", "abc")
    assert blocked.returncode == 3, "an unrestored clone was allowed to be re-used"
    assert json.loads(blocked.stdout)["blocked"] is True

    # a later profile that repairs it may run again
    _ledger(tmp_path, "record", "--ledger", str(ledger), "--profile", "v2-on-nogen",
            "--token", "abc", "--case-id", "CVE-2023-28121__abc",
            "--state-changing", "1", "--snapshot-rc", "0", "--cleanup-rc", "0",
            "--restore-rc", "0", "--verify-rc", "0")
    assert _ledger(tmp_path, "check", "--ledger", str(ledger), "--token", "abc").returncode == 0


def test_state_changing_restore_needs_cleanup_and_verify_too(tmp_path):
    ledger = tmp_path / "ledger.tsv"
    rec = _ledger(tmp_path, "record", "--ledger", str(ledger), "--profile", "v2-on",
                  "--token", "s", "--case-id", "CVE-2023-28121__s",
                  "--state-changing", "1", "--snapshot-rc", "0", "--cleanup-rc", "1",
                  "--restore-rc", "0", "--verify-rc", "0")
    assert json.loads(rec.stdout)["restore_ok"] is False, \
        "a failed cleanup was counted as a restored clone"
    # a read-only case only needs the gate restore
    rec2 = _ledger(tmp_path, "record", "--ledger", str(ledger), "--profile", "v2-on",
                   "--token", "r", "--case-id", "CVE-2019-6340__r", "--state-changing", "0",
                   "--restore-rc", "0")
    assert json.loads(rec2.stdout)["restore_ok"] is True


# --------------------------------------------------------------------------- #
# F4 — no PROFILE.json workaround; the guard fails closed
# --------------------------------------------------------------------------- #
def test_run_phase2_has_no_profile_json_delete_workaround():
    text = RUN_PHASE2.read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines()
                     if not line.lstrip().startswith("#"))
    assert "PROFILE.json" not in code, "the stale delete/archive workaround is still there"
    assert "PROFILE.json.first" not in code
    # the workflow the review asked for is present, in order
    for step in ("snapshot", "run_all.py", "cleanup", "restore", "verify"):
        assert step in code
    assert code.index("snapshot") < code.index("run_all.py")


def test_the_run_all_guard_fails_closed_on_a_profile_mismatch(tmp_path):
    run_all = _load("d095b_run_all_guard", RUN_ALL)
    profile_path = tmp_path / "PROFILE.json"
    stored = {"profile": {"label": "v2-off",
                          "assess_flags": ["--tools", "off", "--generation", "off"]}}
    profile_path.write_text(json.dumps(stored), encoding="utf-8")

    wanted = {"label": "v2-on-nogen",
              "assess_flags": ["--tools", "on", "--allow-native-tools", "--generation", "off"]}
    message = run_all.profile_guard(profile_path, wanted)
    assert message and "already holds" in message
    # fail closed: the file is untouched, not deleted
    assert profile_path.is_file()
    assert json.loads(profile_path.read_text())["profile"]["label"] == "v2-off"

    # the same label with the same flags is allowed (a per-case re-invocation)
    same = {"label": "v2-off", "assess_flags": ["--tools", "off", "--generation", "off"]}
    assert run_all.profile_guard(profile_path, same) is None

    # a label match with different flags is refused too
    flags_drift = {"label": "v2-off", "assess_flags": ["--tools", "on"]}
    assert run_all.profile_guard(profile_path, flags_drift) is not None


# --------------------------------------------------------------------------- #
# F1/F4 end-to-end — the real run_phase2.sh against a fake sshpass
# --------------------------------------------------------------------------- #
FAKE_SSHPASS = r"""#!/usr/bin/env bash
# fake sshpass: never touches a host. Logs the remote command and answers by rule.
cmd=""
for a in "$@"; do cmd="$a"; done
printf '%s\n' "$cmd" >> "$FAKE_LOG"
case "$cmd" in
  *sha256sum*runner-shim.py*)
    echo "$FAKE_SHIM_SHA  /remote/runner-shim.py"
    exit 0 ;;
  *" gate "*)
    exit "${FAKE_GATE_RC:-0}" ;;
  *snapshot*)
    exit "${FAKE_SNAPSHOT_RC:-0}" ;;
  *cleanup*)
    exit "${FAKE_CLEANUP_RC:-0}" ;;
  *restore*)
    exit "${FAKE_RESTORE_RC:-0}" ;;
  *verify*)
    exit "${FAKE_VERIFY_RC:-0}" ;;
  *run_all.py*)
    echo "[1/1] ok"
    exit "${FAKE_ASSESS_RC:-0}" ;;
esac
exit 0
"""


def _phase2_tree(tmp_path: Path, rows: list[tuple[str, str]]) -> Path:
    """Recreate the two directories run_phase2.sh expects, plus a fake sshpass."""
    (tmp_path / "fusion-v2-live").mkdir(parents=True)
    tsv = "token\tcase_id\tcve_id\thostname\n" + "".join(
        f"{token}\t{case_id}\t{cve}\tcase-{token}.lab.test\n"
        for token, case_id, cve in rows)
    (tmp_path / "fusion-v2-live" / "cases-n63-label-free.tsv").write_text(tsv)
    campaign = tmp_path / "campaign"
    (campaign / "tools").mkdir(parents=True)
    (campaign / "run_phase2.sh").write_bytes(RUN_PHASE2.read_bytes())
    (campaign / "tools" / "restore_ledger.py").write_bytes(LEDGER_TOOL.read_bytes())
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake = fake_bin / "sshpass"
    fake.write_text(FAKE_SSHPASS)
    fake.chmod(0o755)
    return campaign


def _run_phase2(campaign: Path, profile: str, log: Path, **env_overrides):
    env = dict(os.environ)
    env["PATH"] = f"{campaign.parent / 'bin'}{os.pathsep}{env['PATH']}"
    env["FAKE_LOG"] = str(log)
    env["FAKE_SHIM_SHA"] = "aa6b2c1731b52e794c4b2b0c9010f65ea6d22a89a412557fe1da73f4ede28035"
    env.update({k: str(v) for k, v in env_overrides.items()})
    return subprocess.run(["bash", str(campaign / "run_phase2.sh"), profile],
                          capture_output=True, text=True, check=False, env=env, timeout=300)


def _table(campaign: Path, profile: str) -> list[dict]:
    path = campaign / "logs" / f"campaign-{profile}.tsv"
    lines = [ln for ln in path.read_text().splitlines() if ln.strip()]
    header = lines[0].split("\t")
    return [dict(zip(header, ln.split("\t"))) for ln in lines[1:]]


def test_run_phase2_runs_the_state_workflow_in_order_for_state_changing_cases(tmp_path):
    campaign = _phase2_tree(tmp_path, [
        ("sc", "CVE-2023-28121__sc", "CVE-2023-28121"),      # state-changing
        ("ro", "CVE-2019-6340__ro", "CVE-2019-6340"),        # read-only
    ])
    log = tmp_path / "calls.log"
    result = _run_phase2(campaign, "v2-on-nogen", log)
    assert result.returncode == 0, result.stdout + result.stderr
    cmds = log.read_text().splitlines()

    def find(needle: str, token: str) -> int:
        hits = [i for i, c in enumerate(cmds) if needle in c and f" {token}" in c]
        assert hits, f"no {needle!r} call for token {token}: {cmds}"
        return hits[0]

    snapshot_i = find("snapshot", "sc")
    assess_i = find("run_all.py", "sc")
    cleanup_i = find("cleanup", "sc")
    restore_i = find("gate_action.sh restore", "sc")
    verify_i = find("verify", "sc")
    assert snapshot_i < assess_i < cleanup_i < restore_i < verify_i, cmds

    # the read-only case gets no evaluator-side state workflow
    ro_cmds = [c for c in cmds if " ro" in c]
    assert not any("snapshot" in c or "cleanup" in c or "verify" in c for c in ro_cmds)
    assert any("run_all.py" in c for c in ro_cmds)

    rows = _table(campaign, "v2-on-nogen")
    assert [r["token"] for r in rows] == ["sc", "ro"]
    assert rows[0]["restore_ok"] == "true" and rows[1]["restore_ok"] == "true"
    assert rows[0]["snapshot_rc"] == "0" and rows[0]["verify_rc"] == "0"


def test_run_phase2_blocks_the_assess_when_the_snapshot_fails(tmp_path):
    campaign = _phase2_tree(tmp_path, [("sc", "CVE-2023-28121__sc", "CVE-2023-28121")])
    log = tmp_path / "calls.log"
    result = _run_phase2(campaign, "v2-off", log, FAKE_SNAPSHOT_RC=1)
    assert result.returncode == 0, result.stdout + result.stderr
    cmds = log.read_text().splitlines()
    assert not any("run_all.py" in c for c in cmds), "assess ran without a usable baseline"
    row = _table(campaign, "v2-off")[0]
    assert row["assess_rc"] == "blocked_snapshot"
    assert row["restore_ok"] == "false"

    # the next profile must not re-use that clone
    log2 = tmp_path / "calls2.log"
    result2 = _run_phase2(campaign, "v2-on-nogen", log2)
    assert result2.returncode == 0, result2.stdout + result2.stderr
    cmds2 = log2.read_text().splitlines()
    assert not any("run_all.py" in c for c in cmds2), "an unrestored clone was re-used"
    row2 = _table(campaign, "v2-on-nogen")[0]
    assert row2["assess_rc"] == "blocked_unrestored"


def test_run_phase2_keeps_profile_json_and_stops_on_three_gate_failures(tmp_path):
    campaign = _phase2_tree(tmp_path, [
        (f"g{i}", f"CVE-2019-6340__g{i}", "CVE-2019-6340") for i in range(4)])
    log = tmp_path / "calls.log"
    result = _run_phase2(campaign, "v2-on", log, FAKE_GATE_RC=1)
    assert result.returncode == 3, "3 consecutive gate failures must stop the profile"
    cmds = log.read_text().splitlines()
    assert not any("PROFILE.json" in c for c in cmds)
    assert not any("run_all.py" in c for c in cmds)
    rows = _table(campaign, "v2-on")
    assert len(rows) == 3 and all("gate_failed" in r["note"] for r in rows)
    status = (campaign / "logs" / "v2-on.status").read_text()
    assert "systemic" in status


# --------------------------------------------------------------------------- #
# F5 — the scorer is pinned and failed attempts are counted
# --------------------------------------------------------------------------- #
def test_finalize_passes_the_complete_table_and_pins_the_scorer():
    text = FINALIZE.read_text(encoding="utf-8")
    assert 'awk' not in text or '$5=="0"' not in text, "the row filter is still there"
    assert "-attempts.tsv" in text and '"$ALL"' in text
    assert "SCORER_SHA256" in text and "sha256sum" in text
    assert "score_v2_profiles.py" in text and "scorer/" in text


def test_the_pinned_scorer_copy_exists_and_hashes_as_the_manifest_says():
    manifest = json.loads((N63 / "freeze-manifest-n63-campaign-d095b-2026-11-17.json")
                          .read_text(encoding="utf-8"))
    import hashlib
    digest = hashlib.sha256(SCORER.read_bytes()).hexdigest()
    scoring = manifest["phase2_scoring"]
    assert scoring["scorer"]["path"].endswith("n63-final-d095b-2026-11-17/scorer/score_v2_profiles.py")
    assert scoring["scorer"]["sha256"] == digest
    for name, entry in scoring["scorer_dependencies"].items():
        assert (REPO / entry["path"]).is_file(), name
        assert hashlib.sha256((REPO / entry["path"]).read_bytes()).hexdigest() == entry["sha256"]


def test_failed_and_gate_failed_attempts_are_counted_not_dropped(tmp_path):
    scorer = _load("d095b_scorer", SCORER)
    table = tmp_path / "campaign.tsv"
    header = ("profile\ttoken\tcase_id\tgate_rc\tassess_rc\trestore_rc\tgate_s\tassess_s\t"
              "restore_s\tnote\tsnapshot_rc\tcleanup_rc\tverify_rc\tstate_s\trestore_ok")
    rows = [
        # assess_rc, note, restore_ok
        ("0", "ok", "true"),
        ("1", "assess_failed", "true"),
        ("skipped", "gate_failed:case_recorded_error_no_assess", "skipped"),
        ("blocked_unrestored", "blocked_unrestored:earlier profile", "false"),
        ("blocked_snapshot", "snapshot_failed:no_assess_no_usable_baseline", "false"),
        ("0", "restore_failed", "false"),
    ]
    lines = [header]
    for i, (assess_rc, note, restore_ok) in enumerate(rows):
        gate_rc = "1" if assess_rc == "skipped" else "0"
        lines.append(f"v2-on\tt{i}\tc{i}\t{gate_rc}\t{assess_rc}\t0\t1\t2\t3\t{note}\t"
                     f"0\t0\t0\t4\t{restore_ok}")
    lines.append("v2-off\ttx\tcx\t0\t0\t0\t9\t9\t9\tother profile\t0\t0\t0\t0\ttrue")
    table.write_text("\n".join(lines) + "\n")

    timing = scorer.campaign_timing(table, "v2-on")
    assert timing["rows_total"] == 6, "rows of other profiles must not leak in"
    assert timing["successful_attempts"] == 1
    assert timing["failed_attempts"] == 5, "failed/gate-failed attempts were dropped"
    assert timing["attempts_by_outcome"] == {
        "assess_failed": 1, "assess_ok": 1, "assess_ok_restore_failed": 1,
        "blocked_snapshot": 1, "blocked_unrestored": 1, "gate_failed": 1}
    # total time covers every attempt, success time stays separable
    assert timing["total_s"] == 6 * (1 + 2 + 3 + 4)
    assert timing["success_total_s"] == 1 + 2 + 3 + 4
    assert timing["failed_total_s"] == 5 * (1 + 2 + 3 + 4)


# --------------------------------------------------------------------------- #
# Provenance — g7_controls.py is report-only and never "supports" 25213
# --------------------------------------------------------------------------- #
def test_g7_controls_is_report_only_and_never_supports_25213(tmp_path):
    mod = _load("d095b_g7", G7_CONTROLS)
    overlay_bytes = G7_OVERLAY.read_bytes()

    records = [
        {"case": {"case_id": "CVE-2020-25213__vuln", "cve_id": "CVE-2020-25213"},
         "catalog_status": "approved", "status": "match", "measured_status": "match"},
        {"case": {"case_id": "CVE-2020-25213__fixed", "cve_id": "CVE-2020-25213"},
         "catalog_status": "approved", "status": "no_match", "measured_status": "no_match"},
    ]
    results = tmp_path / "phase1-results.json"
    results.write_text(json.dumps({"records": records}))
    out_json = tmp_path / "g7.json"
    out_md = tmp_path / "g7.md"
    with patch.object(mod, "RESULTS", results), \
         patch.object(mod, "OUT_JSON", out_json), \
         patch.object(mod, "OUT_MD", out_md), \
         contextlib.redirect_stdout(io.StringIO()):
        assert mod.main() == 0

    assert G7_OVERLAY.read_bytes() == overlay_bytes, "the script edited the overlay"
    doc = json.loads(out_json.read_text())
    assert doc["mode"] == "report-only"
    assert doc["overlay"]["edited_by_this_script"] is False
    row = next(r for r in doc["rows"] if r["cve_id"] == "CVE-2020-25213")
    # the stock affected-match + fixed-no-match shape is NOT a genuine witness (D-094)
    assert row["clean_control_pair"] is True
    assert row["promotable"] == "NOT_SUPPORTED"
    assert "CVE-2020-25213" not in doc["pairs_gained"]
    assert doc["not_supported"] == ["CVE-2020-25213"]
    md = out_md.read_text()
    assert "Report-only" in md and "non-empty added" in md and "no errPerm" in md
