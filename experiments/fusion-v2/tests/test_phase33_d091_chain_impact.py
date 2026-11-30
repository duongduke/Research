"""Phase 33 — D-091 §5 / D-092: the offline IMPACT chain end-to-end, with controls.

D-091 §5 requires the *chain* — candidate → planner → admission → observation →
claim → verifier → ledger → verdict — to be verified for each implemented path,
with controls for match/no-match, the wrong matcher branch, wrong hash/scope, a
partial response and a tool error.  Candidate counts are not enough.

Everything here is offline.  The assessment is the **production** assess path
(``cli._run_assess``: catalog plan → overlays → ``Coordinator`` → ``Executor`` →
adapter lookup → runner → worker → verifier → conclusion).  The only substitutions
are the documented fixture seams:

* the pinned stock YAML files are read from ``experiments/methods/nuclei/templates``;
* the nuclei runner's ``subprocess_runner`` is a stub that writes synthetic
  ``rr/http`` dumps and a ``nuclei.jsonl`` — **no binary, no socket, no target**;
* the planner and the four worker/verifier roles are the deterministic mock
  providers already used by phase 22.

The runner is a real :class:`SubprocessNucleiRunner` (gate + argv policy + raw
dump parsing + pinned matcher re-derivation), so the printed evidence excerpt and
its hash come from the same code a lab run would use.  ``nuclei_called`` stays
False throughout: a stub subprocess is not the pinned binary.

The V12 saved-scan fixture is used only for the approved **config** template
CVE-2021-24917 (its saved capture is the phase-15 material), and the assertion
there is ``p_secret_login_configured`` — never ``impact_confirmed``.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import re
from pathlib import Path

import pytest

import cli
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter
from adapters.nuclei import load_nuclei_contracts
from runtime import yaml_safe
from runtime.nuclei_matchers import (
    PinnedStockGateError,
    load_pinned_stock_artifact,
    sha256_bytes,
    validate_pinned_stock_artifact,
)
from runtime.nuclei_runner import NucleiRunnerError, SubprocessNucleiRunner
from runtime.raw_manifest import RawManifest
from runtime.transport import FakeTransport
from rules import conclusion
from rules.conclusion import IMPACT_CONFIRMED
from rules.verifier import _impact_check_ids

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
TEMPLATES = REPO / "experiments" / "methods" / "nuclei" / "templates"

URL = "http://127.0.0.1:8830"

#: the production coordinator class, captured before any test patches ``cli``
_REAL_COORDINATOR = cli.Coordinator

CASE_7600_VULN = "CVE-2018-7600__vuln"
CASE_24917_VULN = "CVE-2021-24917__vuln"
CASE_23752_VULN = "CVE-2023-23752__4_2_7_default"
CASE_28000_VULN = "CVE-2024-28000__vuln"
CASE_6553_VULN = "CVE-2023-6553__1_3_7_active"

CHECK_7600 = "nuclei_2018_7600"
CHECK_24917 = "nuclei_24917"
CHECK_23752 = "nuclei_2023_23752"
CHECK_28000 = "nuclei_2024_28000"
CHECK_6553 = "nuclei_2023_6553"


# --------------------------------------------------------------------------- #
# fixtures: the deterministic planner + the stub subprocess
# --------------------------------------------------------------------------- #
class _PreferredPlanner(MockProvider):
    """Pick the preferred candidate; stop once the preferred check has run."""

    role = "coordinator"

    def __init__(self, preference):
        self.preference = list(preference)
        self.candidate_lists = []

    def _coordinator(self, ctx: dict) -> dict:
        candidates = ctx.get("candidate_tasks") or []
        self.candidate_lists.append([item.get("check_id") for item in candidates])
        if not candidates:
            return {"kind": "plan", "stop": True, "stop_reason": "no-candidate-task"}
        chosen = None
        for check_id in self.preference:
            chosen = next((item for item in candidates if item.get("check_id") == check_id), None)
            if chosen:
                break
        if chosen is None:
            return {"kind": "plan", "stop": True, "stop_reason": "preferred-check-not-offered"}
        return {
            "kind": "plan", "stop": False, "task_id": chosen.get("task_id"),
            "discriminating_question": chosen.get("discriminating_question"),
            "why_useful": chosen.get("why_useful"),
        }


class _StubFixtureRunner(SubprocessNucleiRunner):
    """The real subprocess runner's gate/parse/decide code with a stub process.

    ``is_live`` is False: no pinned binary is executed, so the trace must report a
    fixture run (``nuclei_called`` stays False), never a binary call.
    """

    is_live = False
    name = "nuclei-stub-fixture"


def _dump(target_url: str, tag: str, request: str, status: str, headers, body: str,
          *, content_length=None) -> str:
    lines = [f"{name}: {value}" for name, value in headers]
    if content_length is not None:
        lines.append(f"Content-Length: {content_length}")
    return (
        f"[{tag}] Dumped HTTP request for {target_url}\n\n\n{request}\n\n\n"
        f"[{tag}] Dumped HTTP response {target_url}\n\n{status}\n"
        + "\n".join(lines)
        + "\n\n" + body + "\n"
    )


def _match_jsonl(cve_id: str, matched_at: str, target_url: str = URL) -> str:
    return json.dumps({
        "template-id": cve_id, "matcher-status": True,
        "matched-at": matched_at, "url": target_url,
        "response": "HTTP/1.1 200 OK\n",
    }) + "\n"


def _runner(tmp_path: Path, template_name: str, cve_id: str, *, run_id: str,
            dumps=(), jsonl: str = "", returncode: int = 0) -> SubprocessNucleiRunner:
    """A fixture-shaped run through the real runner (stub ``subprocess.run``)."""
    template_path = TEMPLATES / template_name
    digest = sha256_bytes(template_path.read_bytes())

    def fake_subprocess(argv, **kwargs):
        out = Path(argv[argv.index("-o") + 1])
        rr = Path(argv[argv.index("-srd") + 1]) / "http"
        rr.mkdir(parents=True, exist_ok=True)
        for index, text in enumerate(dumps):
            (rr / f"dump-{index:02d}.txt").write_text(text, encoding="utf-8")
        out.write_text(jsonl, encoding="utf-8")

        class _Result:
            pass

        result = _Result()
        result.returncode = returncode
        return result

    return _StubFixtureRunner(
        manifest=RawManifest(run_id, repo_root=REPO), template_path=template_path,
        template_sha256=digest, template_id=cve_id, subprocess_runner=fake_subprocess,
        workdir=tmp_path / "tools", verify_binary=False, run_id=run_id,
        pinned_stock=True,
    )


class _FailingRunner:
    """A runner that fails before producing any observation (tool-error control)."""

    is_live = False
    name = "nuclei-failed"
    version = "v3.11.1"

    def __init__(self, message="the pinned runner failed before producing a capture"):
        self.message = message
        self.calls = []

    def run(self, **kwargs):
        self.calls.append(kwargs)
        raise NucleiRunnerError(self.message)


def _args(tmp_path: Path, *, cve: str, case_id: str, run_id: str) -> argparse.Namespace:
    return argparse.Namespace(
        url=URL, cve=cve, provider="mock", transport="fake", tools="on",
        allow_native_tools=False, nuclei_binary=None, wpscan_binary=None,
        case_id=case_id, fake_responses=None, run_id=run_id,
        out=str(tmp_path / run_id), config=str(cli.DEFAULT_CONFIG), timeout=5.0,
        draft_fixture_dir=None, draft_sources_root=None,
    )


def _assess(services, tmp_path: Path, *, cve: str, case_id: str, run_id: str,
            preference, runner=None, monkeypatch) -> tuple:
    """Run the production assess path and capture the CoordinatorResult.

    ``cli._run_assess`` builds the catalog plan, merges the nuclei overlay, builds
    the adapter/runner wiring and runs the normal Coordinator loop.  The patched
    subclass only keeps the ``CoordinatorResult`` (its ``result`` dict carries
    ``evidence.evidence_basis``, which the CLI report view does not print).
    """
    contracts = cli._assess_contracts(services, True)
    providers = {
        "coordinator": _PreferredPlanner(preference),
        "verifier": MockProvider("verifier"),
    }
    for role in ("recon", "nuclei", "specialist"):
        providers[role] = MockContractInterpreter(role, contracts)

    captured: dict = {}

    class _CapturingCoordinator(_REAL_COORDINATOR):
        def run(self):
            out = super().run()
            captured["out"] = out
            return out

    monkeypatch.setattr(cli, "Coordinator", _CapturingCoordinator)
    args = _args(tmp_path, cve=cve, case_id=case_id, run_id=run_id)
    with contextlib.redirect_stdout(io.StringIO()):
        report = cli._run_assess(
            args, providers=providers, transport=FakeTransport(responses={}),
            nuclei_runner=runner,
        )
    return report, captured["out"]


def _claims(out) -> list:
    return [record["payload"] for record in out["ledger"].records
            if record["kind"] == "claim"
            and record.get("assessment_id") == out.decision.assessment_id]


def _observations(out) -> list:
    return [record["payload"] for record in out["ledger"].records
            if record["kind"] == "observation"
            and record.get("assessment_id") == out.decision.assessment_id]


def _assertion_records(out, assertion: str) -> list:
    return [record["payload"] for record in out["ledger"].records
            if record["kind"] == "assertion"
            and record.get("assessment_id") == out.decision.assessment_id
            and record["payload"].get("assertion_id") == assertion]


def _step(report, check_id: str) -> dict:
    return next(step for step in report["steps"] if step["check_id"] == check_id)


def _runner_finding(runner, assessment_id=None) -> dict:
    """Run the stub runner directly (plumbing assertion) without a coordinator."""
    return runner.run(target_url=URL, template_id=runner.template_id,
                      assessment_id=assessment_id)


# --------------------------------------------------------------------------- #
# 1. match → impact_confirmed claim → verifier → ledger → Applicable (confirmed)
# --------------------------------------------------------------------------- #
def test_pinned_stock_impact_match_reaches_applicable_confirmed(tmp_path, services, monkeypatch):
    cve = "CVE-2018-7600"
    body = ("<!DOCTYPE html>\n<p>uid=0(root) gid=0(root) groups=0(root)</p>\n"
            "<p>root:x:0:0:root:/root:/bin/bash</p>\n")
    dump = _dump(
        URL + "/user/register", cve,
        "POST /user/register?element_parents=account/mail/%23value&ajax_form=1"
        "&_wrapper_format=drupal_ajax HTTP/1.1\nHost: 127.0.0.1:8830",
        "HTTP/1.1 200 OK", [("Content-Type", "text/html")], body,
    )
    runner = _runner(tmp_path, "CVE-2018-7600.yaml", cve, run_id="phase33-match",
                     dumps=[dump], jsonl=_match_jsonl(cve, URL + "/user/register"))

    report, out = _assess(services, tmp_path, cve=cve, case_id=CASE_7600_VULN,
                          run_id="phase33-match", preference=[CHECK_7600],
                          runner=runner, monkeypatch=monkeypatch)

    # -- verdict (the conclusion path) ------------------------------------
    assert report["ok"] is True
    assert report["prediction"] == "Applicable"
    result = out["result"]
    assert result["prediction"] == "Applicable"
    assert result["evidence"]["evidence_basis"] == "confirmed"
    basis = result["evidence"][IMPACT_CONFIRMED]
    assert basis["assertion"] == IMPACT_CONFIRMED
    assert basis["claims"] and basis["observations"]
    assert basis["inferred_prediction"] == "Unknown"     # the inferred path was Unknown
    # no precondition was auto-set True to route the impact match through B ∧ P_i
    assert all(cond["value"] != "True"
               for path in result["evidence"]["P_i"] for cond in path.get("conditions") or [])
    assert conclusion._branch_assertions(result) == [IMPACT_CONFIRMED]
    assert any("impact_confirmed" in reason for reason in result["reasons"])

    # -- claim + verifier in the assess report ----------------------------
    step = _step(report, CHECK_7600)
    claim = step["claims"][0]
    assert claim["assertion_id"] == IMPACT_CONFIRMED
    assert claim["value"] == "True"
    assert claim["acceptance"] == "accepted"
    verification = step["verifier"]
    assert verification["acceptance"] == "accepted"
    assert verification["checks"]["impact_binding"] == [CHECK_7600]
    assert verification["checks"]["g7"] == "verified"
    assert verification["checks"]["hash"] == "ok"

    # -- ledger record shape ----------------------------------------------
    claims = _claims(out)
    assert [item["assertion_id"] for item in claims] == [IMPACT_CONFIRMED]
    record = next(record for record in out["ledger"].records
                  if record["kind"] == "claim"
                  and record["payload"].get("claim_id") == claim["claim_id"])
    payload = record["payload"]
    assert payload["value"] == "True" and payload["acceptance"] == "accepted"
    assert payload["cve_id"] == cve
    assert payload["scope"]["cve_id"] == cve
    assert payload["scope"]["assessment_id"] == out.decision.assessment_id
    assert payload["details"]["check_id"] == CHECK_7600
    assert payload["details"]["excerpt_sha256"]

    state = out["ledger"].assertion_state(
        out.decision.assessment_id, cve, payload["scope_key"])
    assert state[IMPACT_CONFIRMED]["value"] == "True"
    assert state[IMPACT_CONFIRMED]["acceptance"] == "accepted"
    evidence = state[IMPACT_CONFIRMED]["evidence"]
    assert evidence and evidence[0]["claim_id"] == claim["claim_id"]
    assert evidence[0]["observation_id"]
    assert evidence[0]["artifact_sha256"]
    # the impact claim is the decisive evidence of the decision
    assert out.decision.decisive_evidence[0]["assertion_id"] == IMPACT_CONFIRMED
    assert out.decision.decisive_evidence[0]["claims"] == [claim["claim_id"]]

    # -- no binary was executed: the trace says "fixture", never "called" --
    assert report["nuclei_trace"]["called"]["called"] is False
    assert report["nuclei_trace"]["no_match"] == []


# --------------------------------------------------------------------------- #
# 2. no-match → no impact claim → the inferred path (Unknown, never False/NA)
# --------------------------------------------------------------------------- #
def test_pinned_stock_no_match_creates_no_impact_claim(tmp_path, services, monkeypatch):
    cve = "CVE-2018-7600"
    dump = _dump(
        URL + "/user/register", cve,
        "POST /user/register HTTP/1.1\nHost: 127.0.0.1:8830",
        "HTTP/1.1 200 OK", [("Content-Type", "text/html")],
        "<html><body>form validation failed</body></html>",
    )
    runner = _runner(tmp_path, "CVE-2018-7600.yaml", cve, run_id="phase33-nomatch",
                     dumps=[dump], jsonl="")

    report, out = _assess(services, tmp_path, cve=cve, case_id=CASE_7600_VULN,
                          run_id="phase33-nomatch", preference=[CHECK_7600],
                          runner=runner, monkeypatch=monkeypatch)

    step = _step(report, CHECK_7600)
    claim = step["claims"][0]
    assert claim["assertion_id"] == IMPACT_CONFIRMED
    assert claim["value"] == "Unknown"
    assert claim["value"] != "False"
    assert claim["acceptance"] == "accepted"           # an accepted abstention

    # no impact confirmation was applied
    result = out["result"]
    assert IMPACT_CONFIRMED not in result["evidence"]
    assert "evidence_basis" not in result["evidence"]
    assert result["prediction"] == "Unknown"
    assert result["prediction"] != "Not Applicable"
    assert report["prediction"] == "Unknown"
    assert _assertion_records(out, IMPACT_CONFIRMED)[-1]["value"] == "Unknown"

    # the no-match is recorded as an Unknown abstention, not as absence
    no_match = report["nuclei_trace"]["no_match"]
    assert [entry["check_id"] for entry in no_match] == [CHECK_7600]
    assert no_match[0]["value"] == "Unknown"
    assert "ran and true_when did not hold" in no_match[0]["reason"]


# --------------------------------------------------------------------------- #
# 3. wrong matcher branch — 28000's version readme is B/version, never impact
# --------------------------------------------------------------------------- #
def test_28000_version_only_branch_feeds_no_impact_claim(tmp_path, services, monkeypatch):
    cve = "CVE-2024-28000"
    readme = "=== LiteSpeed Cache ===\nStable tag: 6.3.0.1\nRequires at least: 5.3\n"
    dump = _dump(
        URL + "/wp-content/plugins/litespeed-cache/readme.txt", cve,
        "GET /wp-content/plugins/litespeed-cache/readme.txt HTTP/1.1\n"
        "Host: 127.0.0.1:8830", "HTTP/1.1 200 OK",
        [("Content-Type", "text/plain")], readme,
    )
    jsonl = _match_jsonl(cve, URL + "/wp-content/plugins/litespeed-cache/readme.txt")
    runner = _runner(tmp_path, "CVE-2024-28000.yaml", cve, run_id="phase33-version",
                     dumps=[dump], jsonl=jsonl)

    # plumbing: the runner matched block 1 and recorded the version channel
    finding = _runner_finding(runner)
    assert finding["matcher_status"] is True
    assert finding["matcher_artifact"]["raw_match"] is True
    assert finding["multi_response"]["variables"]["version"] == "6.3.0.1"
    blocks = {item["block"]: item["matched"] for item in finding["multi_response"]["blocks"]}
    assert blocks[1] is True                       # the version branch matched
    assert blocks[2] is False                      # the privesc branch did not
    # ... but the impact contract (privesc chain) does not hold on that response
    check = load_nuclei_contracts()[CHECK_28000]
    assert re.search(check["true_when"]["pattern"], finding["excerpt"],
                     re.MULTILINE) is None

    report, out = _assess(services, tmp_path, cve=cve, case_id=CASE_28000_VULN,
                          run_id="phase33-version", preference=[CHECK_28000],
                          runner=runner, monkeypatch=monkeypatch)

    step = _step(report, CHECK_28000)
    # D-093 §D4b (native smoke 2026-11-16): a version-only match produces NO
    # impact-shaped observation at all — the readme block is routed to its own
    # version/identity record, and the privesc blocks never ran.
    observed_assertions = [
        (observation.get("result") or {}).get("condition_id")
        for observation in _observations(out)
        if observation.get("check_id") == CHECK_28000
    ]
    assert IMPACT_CONFIRMED not in observed_assertions
    assert observed_assertions == ["p_version_observed"]
    assert all(claim["assertion_id"] != IMPACT_CONFIRMED for claim in step["claims"])
    # D-093 §D2: the Block-1 version branch is routed to its own version claim/B
    # channel (product binding + raw ref), never to impact_confirmed.
    version = next(item for item in report["version_claims"]
                   if item["check_id"] == CHECK_28000)
    assert version["value"] == "True"
    assert version["version"] == "6.3.0.1"
    assert version["acceptance"] == "accepted"
    assert version["raw_refs"] and version["raw_hashes"]
    assert report["B"] == "True"
    assert IMPACT_CONFIRMED not in out["result"]["evidence"]
    assert "evidence_basis" not in out["result"]["evidence"]
    assert report["prediction"] == "Unknown"
    assert report["prediction"] != "Applicable"
    assert report["prediction"] != "Not Applicable"    # a no-match is not absence
    # no impact assertion was ever recorded for this check
    assert _assertion_records(out, IMPACT_CONFIRMED) == []
    # the check is still the impact-check for this CVE; the branch is what differs
    assert _impact_check_ids(load_nuclei_contracts(), cve_id=cve) == {CHECK_28000}


# --------------------------------------------------------------------------- #
# 4. config branches produce their own assertion; the D-103 impact branch is G7-held
# --------------------------------------------------------------------------- #
def test_config_templates_produce_their_assertion_and_never_impact(tmp_path, services,
                                                                  monkeypatch):
    # (a) 24917 — the saved V12 capture, replayed through the fixture runner
    report, out = _assess(services, tmp_path, cve="CVE-2021-24917",
                          case_id=CASE_24917_VULN, run_id="phase33-24917",
                          preference=[CHECK_24917], runner=None, monkeypatch=monkeypatch)
    claim = _step(report, CHECK_24917)["claims"][0]
    assert claim["assertion_id"] == "p_secret_login_configured"
    assert claim["value"] == "True"
    assert claim["acceptance"] == "accepted"
    assert all(item["assertion_id"] != IMPACT_CONFIRMED for item in _claims(out))

    # (b) 23752 — the public config object is readable
    cve = "CVE-2023-23752"
    config_body = json.dumps({"links": {"self": "x"}, "data": [], "attributes": {
        "user": "admin", "password": "secret"}})
    dump = _dump(
        URL + "/api/index.php/v1/config/application?public=true", cve,
        "GET /api/index.php/v1/config/application?public=true HTTP/1.1\n"
        "Host: 127.0.0.1:8830", "HTTP/1.1 200 OK",
        [("Content-Type", "application/json")], config_body,
    )
    runner = _runner(tmp_path, "CVE-2023-23752.yaml", cve, run_id="phase33-23752",
                     dumps=[dump],
                     jsonl=_match_jsonl(
                         cve, URL + "/api/index.php/v1/config/application?public=true"))
    report, out = _assess(services, tmp_path, cve=cve, case_id=CASE_23752_VULN,
                          run_id="phase33-23752", preference=[CHECK_23752],
                          runner=runner, monkeypatch=monkeypatch)
    claim = _step(report, CHECK_23752)["claims"][0]
    assert claim["assertion_id"] == "p_config_object_readable"
    assert claim["value"] == "True"
    assert claim["acceptance"] == "accepted"
    assert all(item["assertion_id"] != IMPACT_CONFIRMED for item in _claims(out))

    # (c) 6553 — D-103: the derived IMPACT artifact; the witness is a real id line
    cve = "CVE-2023-6553"
    id_body = "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n"
    sink = _dump(
        URL + "/wp-content/plugins/backup-backup/includes/backup-heart.php", cve,
        "POST /wp-content/plugins/backup-backup/includes/backup-heart.php HTTP/1.1\n"
        "Host: 127.0.0.1:8830", "HTTP/1.1 200 OK",
        [("Content-Type", "text/html")], id_body, content_length=len(id_body),
    )
    runner = _runner(tmp_path, "derived/CVE-2023-6553-impact.yaml", cve,
                     run_id="phase33-6553", dumps=[sink],
                     jsonl=_match_jsonl(cve, URL + "/wp-content/plugins/backup-backup/"
                                            "includes/backup-heart.php"))
    report, out = _assess(services, tmp_path, cve=cve, case_id=CASE_6553_VULN,
                          run_id="phase33-6553", preference=[CHECK_6553],
                          runner=runner, monkeypatch=monkeypatch)
    claim = _step(report, CHECK_6553)["claims"][0]
    # the check is the CVE's impact check (D-103) ...
    assert CHECK_6553 in _impact_check_ids(load_nuclei_contracts(), cve_id=cve)
    assert claim["assertion_id"] == IMPACT_CONFIRMED
    # ... and D-104 (2026-11-22) promoted G7 to `verified` on the measured control
    # pair, so the matching id line IS accepted as impact_confirmed=True.
    assert claim["acceptance"] == "accepted"
    assert claim["value"] == "True"
    assert [item["acceptance"] for item in _assertion_records(out, IMPACT_CONFIRMED)] == [
        "accepted"
    ]


# --------------------------------------------------------------------------- #
# 5. wrong hash / scope → refused before any evidence exists
# --------------------------------------------------------------------------- #
def test_wrong_hash_and_out_of_scope_artifacts_are_refused(tmp_path):
    stock_7600 = TEMPLATES / "CVE-2018-7600.yaml"
    pinned_sha = sha256_bytes(stock_7600.read_bytes())

    # (a) a tampered copy never passes the pin (the pin is the catalog's hash)
    tampered = tmp_path / "CVE-2018-7600.yaml"
    tampered.write_bytes(stock_7600.read_bytes() + b"\n# tampered\n")
    runner = SubprocessNucleiRunner(
        manifest=RawManifest("phase33-tamper", repo_root=REPO), template_path=tampered,
        template_sha256=pinned_sha, template_id="CVE-2018-7600",
        workdir=tmp_path / "tools", verify_binary=False, run_id="phase33-tamper",
        pinned_stock=True,
    )
    with pytest.raises(NucleiRunnerError, match="does not match the pin"):
        runner.run(target_url=URL, template_id="CVE-2018-7600", assessment_id="asm-x")

    # (b) the stock 41773 artifact is refused for its CGI branch (derived LFI only)
    with pytest.raises(PinnedStockGateError, match="CGI"):
        load_pinned_stock_artifact(
            TEMPLATES / "CVE-2021-41773.yaml",
            expected_sha256=sha256_bytes((TEMPLATES / "CVE-2021-41773.yaml").read_bytes()),
            cve_id="CVE-2021-41773",
        )
    audit = validate_pinned_stock_artifact(
        # the shape audit still documents request 1 as allowed and 2-3 as CGI-blocked
        yaml_safe.load_yaml((TEMPLATES / "CVE-2021-41773.yaml").read_bytes().decode("utf-8")),
        cve_id="CVE-2021-41773",
    )
    assert audit["ok"] is False
    assert audit["requests"][0]["allowed"] is True
    assert [record["request"] for record in audit["blocked_requests"]] == [2, 3]
    assert all("CGI request" in record["blocked_reason"]
               for record in audit["blocked_requests"])

    # (c) unsafe + a credential header are refused by the pinned-stock gate
    with pytest.raises(PinnedStockGateError, match="unsafe"):
        load_pinned_stock_artifact(
            TEMPLATES / "CVE-2021-42013.yaml",
            expected_sha256=sha256_bytes((TEMPLATES / "CVE-2021-42013.yaml").read_bytes()),
            cve_id="CVE-2021-42013",
        )
    credential = {
        "id": "CVE-2099-0009",
        "info": {"name": "synthetic credential request"},
        "http": [{"method": "POST", "path": ["{{BaseURL}}/x"],
                  "headers": {"Authorization": "Bearer x"},
                  "matchers": [{"type": "status", "status": [200]}]}],
    }
    refused = validate_pinned_stock_artifact(credential, cve_id="CVE-2099-0009")
    assert refused["ok"] is False
    assert any("credential/session" in reason for reason in refused["problems"])


def test_out_of_scope_cve_creates_no_impact_claim(tmp_path, services, monkeypatch):
    report, out = _assess(services, tmp_path, cve="CVE-2021-42013",
                          case_id="CVE-2021-42013__vuln", run_id="phase33-oos",
                          preference=[], runner=None, monkeypatch=monkeypatch)

    trace = report["nuclei_trace"]
    assert trace["catalog_lookup"]["status"] == "out_of_scope"
    assert trace["scheduled"]["nuclei_scheduled"] is False
    assert trace["called"]["called"] is False
    assert out["decision"].prediction != "Applicable"
    assert all(item["assertion_id"] != IMPACT_CONFIRMED for item in _claims(out))
    assert _assertion_records(out, IMPACT_CONFIRMED) == []
    assert not any(str(item).startswith("nuclei_") for item in report["tool_sequence"])


# --------------------------------------------------------------------------- #
# 6. partial response → the claim cannot become a determinate True
# --------------------------------------------------------------------------- #
def test_partial_response_never_confirms_impact(tmp_path, services, monkeypatch):
    cve = "CVE-2018-7600"
    body = "\nroot:x:0:0:root:/root:/bin/bash\n"      # the pattern IS in the bytes
    dump = _dump(
        URL + "/user/register", cve,
        "POST /user/register HTTP/1.1\nHost: 127.0.0.1:8830",
        "HTTP/1.1 200 OK", [("Content-Type", "text/html")], body,
        content_length=4096,                          # but the response was cut short
    )
    runner = _runner(tmp_path, "CVE-2018-7600.yaml", cve, run_id="phase33-partial",
                     dumps=[dump],
                     jsonl=_match_jsonl(cve, URL + "/user/register"))

    report, out = _assess(services, tmp_path, cve=cve, case_id=CASE_7600_VULN,
                          run_id="phase33-partial", preference=[CHECK_7600],
                          runner=runner, monkeypatch=monkeypatch)

    step = _step(report, CHECK_7600)
    claim = step["claims"][0]
    assert claim["assertion_id"] == IMPACT_CONFIRMED
    assert claim["value"] == "Unknown"                 # never True
    assert claim["acceptance"] == "partial"
    verification = step["verifier"]
    assert verification["acceptance"] == "partial"
    assert verification["checks"]["completeness"][0]["response_complete"] is False
    assert verification["checks"]["completeness"][0]["body_required"] is True
    assert "response incomplete" in verification["reason"]
    observation = _observations(out)[0]
    result_obs = observation["result"]
    assert result_obs["response_complete"] is False
    assert result_obs["received_bytes"] < result_obs["declared_content_length"]
    assert step["observations"][0]["execution_status"] == "ok"

    result = out["result"]
    assert IMPACT_CONFIRMED not in result["evidence"]
    assert "evidence_basis" not in result["evidence"]
    assert result["prediction"] != "Applicable"


# --------------------------------------------------------------------------- #
# 7. tool error → recorded error, no impact claim, verdict unaffected
# --------------------------------------------------------------------------- #
def test_tool_error_is_recorded_and_confirms_nothing(tmp_path, services, monkeypatch):
    cve = "CVE-2018-7600"
    runner = _FailingRunner()
    report, out = _assess(services, tmp_path, cve=cve, case_id=CASE_7600_VULN,
                          run_id="phase33-tool-error", preference=[CHECK_7600],
                          runner=runner, monkeypatch=monkeypatch)

    assert runner.calls, "the runner must have been invoked"
    step = _step(report, CHECK_7600)
    observation = step["observations"][0]
    assert observation["execution_status"] == "tool_error"
    assert "runner failed" in json.dumps(observation["reason"])
    claim = step["claims"][0]
    assert claim["value"] == "Unknown"
    assert claim["acceptance"] in ("partial", "rejected")
    assert claim["value"] != "True"

    # the failed attempt is kept, and the trace separates error from no-match
    trace = report["nuclei_trace"]
    assert trace["no_match"] == []
    record = trace["called"]["records"][0]
    assert record["execution_status"] == "tool_error"
    assert record["dispatched"] is False
    assert record["nuclei_called"] is False
    kinds = [item["kind"] for item in trace["sequence"]]
    assert "nuclei_runner_error" in kinds
    ledger_kinds = [json.loads(line)["kind"] for line in
                    (Path(report["out_dir"]) / "ledger.jsonl").read_text().splitlines()]
    assert "observation" in ledger_kinds and "claim" in ledger_kinds

    result = out["result"]
    assert IMPACT_CONFIRMED not in result["evidence"]
    assert "evidence_basis" not in result["evidence"]
    assert result["prediction"] != "Applicable"


# --------------------------------------------------------------------------- #
# a parse error is the same class of failure as a runner error
# --------------------------------------------------------------------------- #
def test_unparsable_capture_is_a_tool_error_not_a_no_match(tmp_path, services, monkeypatch):
    cve = "CVE-2018-7600"
    runner = _runner(tmp_path, "CVE-2018-7600.yaml", cve, run_id="phase33-parse",
                     dumps=["this is not an nuclei rr dump\n"], jsonl="")

    report, out = _assess(services, tmp_path, cve=cve, case_id=CASE_7600_VULN,
                          run_id="phase33-parse", preference=[CHECK_7600],
                          runner=runner, monkeypatch=monkeypatch)

    observation = _step(report, CHECK_7600)["observations"][0]
    assert observation["execution_status"] == "tool_error"
    assert "not parsable" in json.dumps(observation["reason"])
    assert report["nuclei_trace"]["no_match"] == []
    assert IMPACT_CONFIRMED not in out["result"]["evidence"]
    assert out["result"]["prediction"] != "Applicable"
