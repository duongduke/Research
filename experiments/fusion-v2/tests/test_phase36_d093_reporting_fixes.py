"""Phase 36 — three reporting defects found by the D-093b re-smoke (2026-11-17).

The D-093b smoke (`native-smoke-d093b-2026-11-17/REPORT-2026-11-17.md` §3.1/§5.1-5.2
and `campaign-2026-11-12/.../HANDOFF-PHASE2-2026-11-12.md` §6.2) found that the
*verdicts* were right but the saved artifacts could not be read back:

1. **`evidence_basis` / `evidence.impact_confirmed` were not persisted** —
   `rules.conclusion` sets `evidence["evidence_basis"] = "confirmed"` and the
   `impact_confirmed` block in memory, but `decisions.json` / `assess-report.json`
   carried neither, so the D-092 path-(b) basis could only be inferred from the
   reason text + `decisive_evidence`.
2. **`nuclei_process_exited.exit_code` was `null` on success** — the real return
   code survived only as `nuclei.launch.returncode` (the adapter's launch reader
   keeps *failed* attempts).
3. **`run_all.py`'s "one profile per `--out`" guard read a non-existent top-level
   `label`** — `PROFILE.json` writes `profile.label`, so the second per-case
   invocation was refused (rc 2) and `aggregates.json` ended up describing only the
   last invocation.

Nothing here changes a verdict, a predicate, a rule or a label: only what the
report serialises and how the runner reads/writes its own bookkeeping.

Offline only: mock providers, `FakeTransport`, a stub `subprocess.run` for the
runner, the saved V12 fixtures for the coordinator — no socket, no binary, no
provider call, no benchmark.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
RUN_ALL_PATH = FUSION_ROOT / "arm-u" / "benchmark-n63" / "fusion-v2-live" / "run_all.py"

#: reuse the D-093/D-093b offline fixtures (stub subprocess runner, dump builders)
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_phase34_d093_parallel_and_stopsync import (  # noqa: E402
    CASE_28000_VULN,
    CASE_7600_VULN,
    CHECK_28000,
    CHECK_7600,
    URL,
    _assess,
    _binary_runner,
    _dump,
    _match_jsonl,
    _PreferredPlanner,
)

from rules.conclusion import IMPACT_CONFIRMED  # noqa: E402


def _load_run_all():
    spec = importlib.util.spec_from_file_location("run_all_n63_phase36", RUN_ALL_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


run_all = _load_run_all()


def _read_json(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _ledger_payloads(out, kind: str) -> list:
    decision = out["decision"]
    return [
        record["payload"] for record in out["ledger"].records
        if record["kind"] == kind
        and record.get("assessment_id") == decision.assessment_id
    ]


# --------------------------------------------------------------------------- #
# Bug 1 — the D-092 evidence basis is persisted (confirmed vs inferred)
# --------------------------------------------------------------------------- #
def _confirmed_7600_run(tmp_path, services, monkeypatch, run_id="p36-confirmed"):
    """CVE-2018-7600 with an accepted ``impact_confirmed`` claim (D-072 path b).

    The saved V12 dump/JSONL pair is the same one the D-093 out-of-order test uses;
    the nuclei match is verified, so the worker's claim is accepted and the
    conclusion rules take the confirmed branch.
    """
    body = ("<!DOCTYPE html>\n<p>uid=0(root) gid=0(root) groups=0(root)</p>\n"
            "<p>root:x:0:0:root:/root:/bin/bash</p>\n")
    dump = _dump(
        URL + "/user/register", "CVE-2018-7600",
        "POST /user/register?element_parents=account/mail/%23value&ajax_form=1"
        "&_wrapper_format=drupal_ajax HTTP/1.1\nHost: 127.0.0.1:8830",
        "HTTP/1.1 200 OK", [("Content-Type", "text/html")], body,
    )
    runner = _binary_runner(
        tmp_path, "CVE-2018-7600.yaml", "CVE-2018-7600", run_id=run_id,
        dumps=[dump],
        jsonl=_match_jsonl("CVE-2018-7600", URL + "/user/register"),
    )
    return _assess(
        services, tmp_path, cve="CVE-2018-7600", case_id=CASE_7600_VULN,
        run_id=run_id, planner=_PreferredPlanner([CHECK_7600]),
        runner=runner, monkeypatch=monkeypatch,
    )


def test_confirmed_basis_is_persisted_in_decisions_json(tmp_path, services, monkeypatch):
    report, out = _confirmed_7600_run(tmp_path, services, monkeypatch)
    # the in-memory basis is what the persistence must mirror (unchanged logic)
    assert report["prediction"] == "Applicable"
    assert out["result"]["evidence"]["evidence_basis"] == "confirmed"

    decisions = _read_json(tmp_path / "p36-confirmed" / "decisions.json")["decisions"]
    assert len(decisions) == 1
    record = decisions[0]
    assert record["prediction"] == "Applicable"
    assert record["evidence_basis"] == "confirmed"

    impact = record["impact_confirmed"]
    assert isinstance(impact, dict)
    assert impact["basis"] == "confirmed"
    assert impact["assertion"] == IMPACT_CONFIRMED
    assert impact["inferred_prediction"] == "Unknown"   # the path the confirmed one superseded
    assert impact["claims"] and impact["observations"]
    # the decisive evidence the record already carried is unchanged
    assert record["decisive_evidence"][0]["assertion_id"] == IMPACT_CONFIRMED


def test_confirmed_basis_is_persisted_in_the_assess_report(tmp_path, services, monkeypatch):
    report, _out = _confirmed_7600_run(tmp_path, services, monkeypatch,
                                       run_id="p36-confirmed-report")
    written = _read_json(tmp_path / "p36-confirmed-report" / "assess-report.json")

    assert written["evidence_basis"] == "confirmed"
    assert isinstance(written["impact_confirmed"], dict)
    assert written["impact_confirmed"]["basis"] == "confirmed"
    # the conclusion view (trace) carries the same two fields
    conclusion = written["trace"]["conclusion"]
    assert conclusion["evidence_basis"] == "confirmed"
    assert conclusion["impact_confirmed"]["basis"] == "confirmed"
    # no verdict / reason text was rewritten by the reporting change
    assert written["prediction"] == report["prediction"]
    assert written["reason"] == report["reason"]


def test_inferred_verdict_is_persisted_as_inferred_without_an_impact_block(
    tmp_path, services, monkeypatch
):
    """CVE-2024-28000: version→B only, no ``impact_confirmed`` record at all."""
    cve = "CVE-2024-28000"
    readme = "=== LiteSpeed Cache ===\nStable tag: 6.3.0.1\nRequires at least: 5.3\n"
    dump = _dump(
        URL + "/wp-content/plugins/litespeed-cache/readme.txt", cve,
        "GET /wp-content/plugins/litespeed-cache/readme.txt HTTP/1.1\n"
        "Host: 127.0.0.1:8830", "HTTP/1.1 200 OK",
        [("Content-Type", "text/plain")], readme,
    )
    runner = _binary_runner(
        tmp_path, "CVE-2024-28000.yaml", cve, run_id="p36-inferred", dumps=[dump],
        jsonl=_match_jsonl(cve, URL + "/wp-content/plugins/litespeed-cache/readme.txt"),
    )
    report, out = _assess(
        services, tmp_path, cve=cve, case_id=CASE_28000_VULN,
        run_id="p36-inferred", planner=_PreferredPlanner([CHECK_28000]),
        runner=runner, monkeypatch=monkeypatch,
    )
    assert report["prediction"] == "Unknown"
    assert "evidence_basis" not in out["result"]["evidence"]

    record = _read_json(tmp_path / "p36-inferred" / "decisions.json")["decisions"][0]
    assert record["evidence_basis"] == "inferred"
    assert record["impact_confirmed"] is None

    written = _read_json(tmp_path / "p36-inferred" / "assess-report.json")
    assert written["evidence_basis"] == "inferred"
    assert written["impact_confirmed"] is None
    assert written["trace"]["conclusion"]["evidence_basis"] == "inferred"


def test_the_basis_helper_never_invents_a_confirmation():
    """``_evidence_basis_view`` is a read-only view of the in-memory evidence."""
    from cli import _decision_record, _evidence_basis_view

    assert _evidence_basis_view({}) == {"evidence_basis": "inferred",
                                        "impact_confirmed": None}
    contradiction = _evidence_basis_view({"evidence": {
        "B": False,
        IMPACT_CONFIRMED: {"basis": "confirmed", "contradiction": True},
    }})
    # a contradiction keeps Unknown as its prediction; it is NOT relabelled confirmed
    assert contradiction["evidence_basis"] == "inferred"
    assert contradiction["impact_confirmed"]["contradiction"] is True
    confirmed = _evidence_basis_view({"evidence": {"evidence_basis": "confirmed",
                                                  IMPACT_CONFIRMED: {"basis": "confirmed"}}})
    assert confirmed["evidence_basis"] == "confirmed"

    decision = SimpleNamespace(
        to_dict=lambda: {"decision_id": "dec-x", "prediction": "Unknown"})
    record = _decision_record(
        decision, {"evidence": {"evidence_basis": "confirmed",
                                IMPACT_CONFIRMED: {"basis": "confirmed", "claims": ["c1"]}}})
    assert record["decision_id"] == "dec-x"
    assert record["evidence_basis"] == "confirmed"
    assert record["impact_confirmed"]["claims"] == ["c1"]


# --------------------------------------------------------------------------- #
# Bug 2 — nuclei_process_exited carries the real process return code
# --------------------------------------------------------------------------- #
def test_nuclei_process_exited_carries_the_real_exit_code(tmp_path, services, monkeypatch):
    report, out = _confirmed_7600_run(tmp_path, services, monkeypatch, run_id="p36-exit")
    assert report["nuclei_trace"]["called"]["called"] is True

    exited = [item for item in _ledger_payloads(out, "nuclei_process_exited")
              if item.get("check_id") == CHECK_7600]
    assert len(exited) == 1
    event = exited[0]
    # the discarded `null`: the actual rc of the launched nuclei binary
    assert event["exit_code"] == 0
    assert event["launched"] is True
    assert event["runner"] == "subprocess-nuclei"
    # the stages stay distinct events, not one merged "it ran" flag
    parsed = [item for item in _ledger_payloads(out, "nuclei_parsed")
              if item.get("check_id") == CHECK_7600]
    assert parsed and parsed[0]["parse_ok"] is True and parsed[0]["nuclei_parsed"] is True
    assert parsed[0]["match"] is True
    started = [item for item in _ledger_payloads(out, "nuclei_process_started")
               if item.get("check_id") == CHECK_7600]
    assert started and started[0]["nuclei_process_started"] is True
    assert [item for item in _ledger_payloads(out, "nuclei_claim")
            if item.get("check_id") == CHECK_7600]

    # the summary record agrees with the event and still reads the runner's own
    # launch block (the value the smoke found as `nuclei.launch.returncode`)
    called = next(record for record in report["nuclei_trace"]["called"]["records"]
                  if record["check_id"] == CHECK_7600)
    assert called["exit_code"] == 0
    assert called["launched"] is True
    launch = next(
        item["result"]["nuclei"]["launch"]
        for item in _ledger_payloads(out, "observation")
        if item.get("check_id") == CHECK_7600
        and (item.get("result") or {}).get("nuclei", {}).get("launch")
    )
    assert launch["returncode"] == 0


def test_exit_code_survives_a_launched_but_unparseable_process(tmp_path, services,
                                                              monkeypatch):
    """A launched process whose parse stage fails keeps its rc (failure path)."""
    runner = _binary_runner(tmp_path, "CVE-2018-7600.yaml", "CVE-2018-7600",
                            run_id="p36-parse", dumps=["this is not an nuclei rr dump\n"],
                            jsonl="")
    report, out = _assess(
        services, tmp_path, cve="CVE-2018-7600", case_id=CASE_7600_VULN,
        run_id="p36-parse", planner=_PreferredPlanner([CHECK_7600]),
        runner=runner, monkeypatch=monkeypatch,
    )
    event = _ledger_payloads(out, "nuclei_process_exited")[0]
    assert event["exit_code"] == 0            # the process did launch and exit 0
    assert event["launched"] is True
    assert event["stage"] == "parse"          # the stage it actually failed in
    # and the run still separates "ran but could not parse" from "no match"
    assert report["nuclei_trace"]["parsed"]["records"][0]["parse_ok"] is False
    assert report["nuclei_trace"]["no_match"] == []


def test_launch_facts_come_from_the_observation_first():
    """The per-attempt observation wins; the failure reader only fills gaps."""
    from runtime.coordinator import Coordinator

    coordinator = object.__new__(Coordinator)
    coordinator._nuclei_launch_info = lambda check_id: {
        "launched": True, "returncode": 9, "stage": "parse"}
    observation = SimpleNamespace(result={"nuclei": {
        "launch": {"launched": True, "returncode": 0, "stage": "matcher"}}})
    facts = coordinator._nuclei_launch_facts(CHECK_7600, observation)
    assert facts["returncode"] == 0           # this attempt's rc, not an older failure's
    assert facts["stage"] == "matcher"

    # the error path has no observation launch block: the failure reader is used
    bare = SimpleNamespace(result={})
    fallback = coordinator._nuclei_launch_facts(CHECK_7600, bare)
    assert (fallback["returncode"], fallback["stage"]) == (9, "parse")
    # nothing is invented when neither source has a value
    coordinator._nuclei_launch_info = lambda check_id: {}
    absent = coordinator._nuclei_launch_facts(CHECK_7600, bare)
    assert absent.get("returncode") is None


# --------------------------------------------------------------------------- #
# Bug 3 — run_all: the profile guard reads profile.label; aggregates is whole-profile
# --------------------------------------------------------------------------- #
def _profile(name: str = "v2-on") -> dict:
    return run_all.profile_record(run_all.resolve_profile(
        argparse.Namespace(profile=name, tools=None, generation=None,
                           allow_native_tools=None)))


def test_profile_guard_reads_the_label_the_file_writes(tmp_path):
    profile = _profile()
    path = tmp_path / "PROFILE.json"
    # exactly the shape main() writes
    path.write_text(json.dumps({"profile": profile, "written_at_utc": "2026-11-17T00:00:00Z",
                                "runner": "run_all.py"}), encoding="utf-8")
    # the same profile in the same --out is a resume, not a conflict (was rc 2)
    assert run_all.profile_guard(path, profile) is None
    assert run_all.stored_profile_label(json.loads(path.read_text())) == "v2-on"

    # a different profile is still refused (the D-087 §1 safety semantics)
    message = run_all.profile_guard(path, _profile("v2-off"))
    assert message and "'v2-on'" in message and "--out per profile" in message

    # the same label with different expanded flags is a different command
    flagged = tmp_path / "flagged" / "PROFILE.json"
    flagged.parent.mkdir()
    other = dict(profile, assess_flags=["--tools", "off", "--generation", "off"])
    flagged.write_text(json.dumps({"profile": other}), encoding="utf-8")
    assert run_all.profile_guard(flagged, profile)


def test_profile_guard_accepts_a_legacy_top_level_label(tmp_path):
    path = tmp_path / "PROFILE.json"
    path.write_text(json.dumps({"label": "v2-on"}), encoding="utf-8")
    assert run_all.profile_guard(path, _profile()) is None
    assert run_all.profile_guard(path, _profile("v2-on-nogen"))
    assert run_all.stored_profile_label({"profile": "v2-on"}) == "v2-on"
    assert run_all.stored_profile_label({}) is None


def test_profile_guard_refuses_an_unreadable_bookkeeping_file(tmp_path):
    path = tmp_path / "PROFILE.json"
    path.write_text("{not json", encoding="utf-8")
    message = run_all.profile_guard(path, _profile())
    assert message and "cannot be read" in message
    path.write_text(json.dumps({"runner": "run_all.py"}), encoding="utf-8")
    message = run_all.profile_guard(path, _profile())
    assert message and "records no profile label" in message
    # an absent file is never a conflict
    assert run_all.profile_guard(tmp_path / "absent.json", _profile()) is None


def test_aggregate_covers_every_result_not_only_this_invocation(tmp_path):
    results = tmp_path / "results"
    results.mkdir()
    for token, prediction, status in (
        ("aaa", "Applicable", "completed"),
        ("bbb", "Unknown", "completed"),
        ("ccc", "Not Applicable", "error"),
    ):
        (results / f"{token}.json").write_text(json.dumps({
            "token": token, "prediction": prediction, "run_status": status,
            "profile": "v2-on", "wpscan_called": False, "nuclei_called": token == "aaa",
        }), encoding="utf-8")

    aggregates = run_all.aggregate(tmp_path, _profile(), ["ccc"])
    assert aggregates["n_cases"] == 3                       # the whole profile
    assert aggregates["tokens"] == ["aaa", "bbb", "ccc"]
    assert aggregates["n_cases_this_invocation"] == 1       # only this invocation's row
    assert aggregates["tokens_this_invocation"] == ["ccc"]
    assert aggregates["profiles_seen"] == {"v2-on": 3}
    assert aggregates["predictions"] == {"Applicable": 1, "Unknown": 1, "Not Applicable": 1}
    assert aggregates["execution_errors"] == ["ccc"]
    assert aggregates["nuclei_called"] == 1
    assert aggregates["profile"] == "v2-on"


def _cases_tsv(path: Path, tokens) -> Path:
    lines = ["token\tcase_id\tcve_id\thostname\tgt"]
    for token in tokens:
        lines.append(f"{token}\tCVE-2018-7600__vuln\tCVE-2018-7600\tcase-{token}.lab.test\t")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _stub_assess(monkeypatch):
    """Replace the per-case ``assess`` subprocess with a saved-shaped report writer."""
    def fake_run(cmd, cwd=None, env=None, text=None, capture_output=True, timeout=None):
        out_dir = Path(cmd[cmd.index("--out") + 1])
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "assess-report.json").write_text(json.dumps({
            "prediction": "Unknown", "run_status": "completed", "ok": True,
            "stop_reason": "no-candidate-task", "steps": [], "tools": {"enabled": True},
        }), encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(run_all, "subprocess", SimpleNamespace(
        run=fake_run, CompletedProcess=SimpleNamespace))
    monkeypatch.delenv("FV2_CASE_HOST", raising=False)


def test_two_per_case_invocations_in_one_out_both_run_and_aggregate(tmp_path, monkeypatch):
    """The D-093b failure mode: the 2nd ``--only`` invocation must not be refused."""
    cases = _cases_tsv(tmp_path / "cases.tsv", ["aaa", "bbb"])
    out = tmp_path / "out"
    _stub_assess(monkeypatch)

    def invoke(profile, token):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return run_all.main(["--cases", str(cases), "--out", str(out),
                                 "--profile", profile, "--only", token, "--no-resume"])

    assert invoke("v2-on", "aaa") == 0
    first = _read_json(out / "PROFILE.json")
    assert first["profile"]["label"] == "v2-on"

    # the second per-case invocation in the SAME --out (previously rc 2)
    assert invoke("v2-on", "bbb") == 0
    assert _read_json(out / "PROFILE.json")["profile"]["label"] == "v2-on"
    assert sorted(p.name for p in (out / "results").glob("*.json")) == ["aaa.json", "bbb.json"]

    aggregates = _read_json(out / "aggregates.json")
    assert aggregates["n_cases"] == 2                      # the whole profile
    assert sorted(aggregates["tokens"]) == ["aaa", "bbb"]
    assert aggregates["n_cases_this_invocation"] == 1
    assert aggregates["profile"] == "v2-on"
    assert aggregates["profiles_seen"] == {"v2-on": 2}

    # the safety semantics survive: another profile in this --out is refused and
    # changes nothing (no run, no result row, aggregates untouched)
    assert invoke("v2-off", "aaa") == 2
    assert _read_json(out / "aggregates.json")["n_cases"] == 2
    assert _read_json(out / "PROFILE.json")["profile"]["label"] == "v2-on"
    assert sorted(p.name for p in (out / "results").glob("*.json")) == ["aaa.json", "bbb.json"]


def test_resume_skips_an_existing_result_without_refusing(tmp_path, monkeypatch):
    cases = _cases_tsv(tmp_path / "cases.tsv", ["aaa"])
    out = tmp_path / "out"
    _stub_assess(monkeypatch)
    argv = ["--cases", str(cases), "--out", str(out), "--profile", "v2-off"]
    with contextlib.redirect_stdout(io.StringIO()):
        assert run_all.main(argv) == 0
        assert run_all.main(argv) == 0          # result exists -> SKIP, same profile
    aggregates = _read_json(out / "aggregates.json")
    assert aggregates["n_cases"] == 1
    assert aggregates["n_cases_this_invocation"] == 0
    assert (out / "DONE").is_file()
