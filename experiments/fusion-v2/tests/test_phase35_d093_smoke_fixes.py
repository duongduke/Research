"""Phase 35 — regressions for the four defects found by the D-093 native smoke.

Native smoke ``native-smoke-d093-2026-11-16`` (report §3.1–3.5, §5.4–5.7) found:

1. **worker contract ``validation_status`` not propagated** — ``_probe_contracts()``
   keeps a probe addition's ``validation_status`` at the top level, but
   ``_worker_claim()`` read only ``interpret["validation_status"]``, so the worker
   saw ``null`` while the verifier's G7 view saw ``"verified"`` and a correct
   impact match could not be proposed as True;
2. **6553 excerpt mis-binding** — the JSONL match was bound to block 2 / exchange 2
   (``POST …/backup-heart.php``) but the observation's excerpt started with
   exchange 1 (the readme) and its artifact hash was the whole dump's;
3. **41773 traversal policy disagreement** — the derived ``/icons/`` request was
   refused by the per-request policy (``path_traversal``) while the argv gate said
   ``request_policy: true``, and the derived request was measured 403 direct;
4. **28000 extra impact record** — the adapter emitted an ``impact_confirmed``
   observation off the readme/version block even though only the privesc blocks
   are impact.

Offline only: stub ``subprocess.run``, saved-shaped fixtures, no socket, no
binary, no provider call, no benchmark.  The D-093 fixtures live in
:mod:`test_phase34_d093_parallel_and_stopsync`; they are reused, not copied, so
the two files cannot drift.
"""

from __future__ import annotations

import hashlib
import json
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
TEMPLATES = REPO / "experiments" / "methods" / "nuclei" / "templates"
DERIVED_41773 = TEMPLATES / "derived" / "CVE-2021-41773-lfi.yaml"

#: reuse the D-093 offline fixtures (stub subprocess, dump/JSONL builders)
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_phase34_d093_parallel_and_stopsync import (  # noqa: E402
    CASE_28000_VULN,
    CASE_6553_VULN,
    CHECK_28000,
    CHECK_6553,
    URL,
    _assess,
    _binary_runner,
    _dump,
    _match_jsonl,
    _PreferredPlanner,
    _step,
)

from adapters.nuclei import NucleiReplayAdapter, load_nuclei_contracts  # noqa: E402
from provider.base import MockProvider, _last_user_context  # noqa: E402
from runtime.coordinator import Coordinator  # noqa: E402
from runtime.executor import Executor  # noqa: E402
from runtime.ledger import Ledger  # noqa: E402
from runtime.nuclei_execution import gate_execution  # noqa: E402
from runtime.nuclei_matchers import (  # noqa: E402
    load_pinned_stock_artifact,
)
from runtime.policy import (  # noqa: E402
    TEMPLATE_TRAVERSAL_ALLOWANCE,
    traversal_allowance_for_template,
    validate_request,
)
from rules.conclusion import IMPACT_CONFIRMED  # noqa: E402
from schemas import AssessmentRequest, Observation, Task, task_fingerprint  # noqa: E402

CVE_41773 = "CVE-2021-41773"
CHECK_41773 = "nuclei_2021_41773"
V12_TRAVERSAL = "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd"
ORIGIN = "http://127.0.0.1:19034"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _ledger_payloads(out, kind: str) -> list:
    return [
        record["payload"] for record in out["ledger"].records
        if record["kind"] == kind
        and record.get("assessment_id") == out.decision.assessment_id
    ]


# --------------------------------------------------------------------------- #
# Bug 1 — the worker payload carries the verifier's ``validation_status``
# --------------------------------------------------------------------------- #
class _CapturingWorker(MockProvider):
    """Records the evidence payload it is given; returns a shaped claim."""

    def __init__(self, role: str, seen: list):
        super().__init__(role)
        self.seen = seen

    def complete(self, messages, tools=None, json_mode=False) -> str:
        ctx = _last_user_context(messages)
        self.seen.append(ctx)
        return json.dumps({
            "kind": "claim",
            "assertion_id": ctx.get("assertion_id"),
            "value": "Unknown",
            "evidence_refs": [ctx.get("observation_id")],
            "source_group": "phase35-capture",
            "reason": "captured payload",
        })


def _worker_coordinator(cve_id: str, seen: list) -> Coordinator:
    """A real ``Coordinator`` with only the claim-path collaborators wired."""
    coordinator = object.__new__(Coordinator)
    coordinator.assessment_id = "asm-phase35"
    coordinator.cve_id = cve_id
    coordinator.knowledge = SimpleNamespace(
        cve_id=cve_id, interpretation_contracts={"probes": {}},
    )
    coordinator.evidence_contracts = load_nuclei_contracts()
    coordinator._contract_lock = threading.RLock()
    coordinator.aliases = []
    coordinator.evidence_contracts_alias_note = None
    coordinator.claim_scope = {"cve_id": cve_id, "target_id": "tgt", "access_model": "U"}
    coordinator.worker_mode = "evidence"
    coordinator.ledger = Ledger("run-phase35")
    coordinator._diagnostics = []
    coordinator.skills = SimpleNamespace(system_for=lambda role, system: system)
    worker = _CapturingWorker("nuclei", seen)
    coordinator.providers = {
        "nuclei": worker, "recon": worker, "specialist": worker, "verifier": worker,
    }
    return coordinator


def _make_task(*, task_id: str, check_id: str, assertion: str, path: str,
               target_state: dict, scope: dict) -> Task:
    params = {"method": "GET", "path": path, "headers": []}
    return Task(
        task_id=task_id,
        role="nuclei",
        assertions=[assertion],
        check_id=check_id,
        params=params,
        discriminating_question="q",
        why_useful="w",
        fingerprint=task_fingerprint("nuclei", check_id, params, target_state, scope),
        run_id="run-phase35",
        assessment_id="asm-phase35",
        target_state=target_state,
        scope=scope,
    )


def _claim_task(check_id: str, assertion: str) -> Task:
    return _make_task(
        task_id=f"task-{check_id}", check_id=check_id, assertion=assertion, path="/",
        target_state={"target_id": "tgt", "access_model": "U", "actor_scope": "unauth"},
        scope={"cve_id": "x", "component": "c"},
    )


def _claim_observation(observation_id: str, check_id: str, condition_id: str) -> Observation:
    return Observation(
        observation_id=observation_id,
        run_id="run-phase35",
        assessment_id="asm-phase35",
        task_id=f"task-{check_id}",
        target_id="tgt",
        component="c",
        cve_id="x",
        actor_scope="unauth",
        tool="nuclei",
        tool_version="v3.11.1",
        check_id=check_id,
        acquisition_mode="live",
        scope={"cve_id": "x", "component": "c"},
        lineage=[],
        execution_status="ok",
        artifact_refs=["/tmp/artifact"],
        artifact_hashes=["0" * 64],
        result={"condition_id": condition_id, "excerpt": "HTTP/1.1 200 OK\n\nroot:x:0:0:",
                "excerpt_sha256": "1" * 64},
        timestamp="2026-11-17T00:00:00Z",
    )


@pytest.mark.parametrize("check_id,expected", [
    # the 41773 derived LFI artifact has no own control capture (pending)
    (CHECK_41773, "pending"),
    # D-104 (2026-11-22): 6553's derived impact artifact now has the measured
    # affected-match (amh/s8k) / fixed-no-match (24w) control pair, so the
    # worker payload carries `verified` and the claim can be accepted.
    (CHECK_6553, "verified"),
])
def test_worker_payload_carries_the_verifier_validation_status(check_id, expected, monkeypatch):
    # the nuclei overlay is flag-gated exactly as in the native smoke
    monkeypatch.setenv("FUSION_V2_ENABLE_NUCLEI", "1")
    seen: list = []
    coordinator = _worker_coordinator(
        CVE_41773 if check_id == CHECK_41773 else "CVE-2023-6553", seen)
    condition = "impact_confirmed"
    task = _claim_task(check_id, condition)
    observation = _claim_observation(f"obs-{check_id}", check_id, condition)

    coordinator._worker_claim(task, observation)

    assert seen, "the worker provider was not called"
    payload_contract = seen[-1]["contract"]
    assert payload_contract["validation_status"] == expected
    # the same value the verifier's G7 gate reads for this check
    from rules.verifier import _probe_view

    verifier_view = _probe_view(coordinator.knowledge, coordinator.evidence_contracts)
    assert verifier_view[check_id]["validation_status"] == expected
    assert payload_contract["validation_status"] == verifier_view[check_id]["validation_status"]


def test_worker_payload_also_carries_the_body_acceptance_flags(monkeypatch):
    """``body_required``/``empty_body_required`` are acceptance inputs, not labels.

    D-103: no approved check declares ``empty_body_required`` any more (6553 moved
    from the complete-empty-body reachability witness to the id-line impact
    witness), so the flag is declared on an in-memory overlay copy here.  What this
    test pins is the worker-payload plumbing, not the 6553 contract.
    """
    monkeypatch.setenv("FUSION_V2_ENABLE_NUCLEI", "1")
    seen: list = []
    coordinator = _worker_coordinator("CVE-2023-6553", seen)
    coordinator.evidence_contracts["nuclei_2023_6553"]["empty_body_required"] = True
    coordinator._worker_claim(
        _claim_task(CHECK_6553, "impact_confirmed"),
        _claim_observation("obs-6553", CHECK_6553, "impact_confirmed"),
    )
    contract = seen[-1]["contract"]
    assert contract["body_required"] is True
    assert contract["empty_body_required"] is True


# --------------------------------------------------------------------------- #
# Bug 2 — 6553 evidence is bound to the DECIDING exchange (block 2 / exchange 2)
# --------------------------------------------------------------------------- #
def _6553_runner(tmp_path, run_id="p35-6553"):
    cve = "CVE-2023-6553"
    readme = _dump(
        URL + "/wp-content/plugins/backup-backup/readme.txt", cve,
        "GET /wp-content/plugins/backup-backup/readme.txt HTTP/1.1\nHost: 127.0.0.1:8830",
        "HTTP/1.1 200 OK", [("Content-Type", "text/plain")],
        "=== Backup Migration ===\nStable tag: 1.3.7\n",
    )
    sink = _dump(
        URL + "/wp-content/plugins/backup-backup/includes/backup-heart.php", cve,
        "POST /wp-content/plugins/backup-backup/includes/backup-heart.php HTTP/1.1\n"
        "Host: 127.0.0.1:8830\nContent-Dir: abc",
        "HTTP/1.1 200 OK", [("Content-Type", "text/html")], "", content_length=0,
    )
    return _binary_runner(
        tmp_path, "CVE-2023-6553.yaml", cve, run_id=run_id,
        dumps=[readme + "\n" + sink],
        jsonl=_match_jsonl(
            cve, URL + "/wp-content/plugins/backup-backup/includes/backup-heart.php"),
    )


def test_6553_evidence_artifact_is_the_deciding_exchange(tmp_path):
    runner = _6553_runner(tmp_path)
    finding = runner.run(target_url=URL, template_id="CVE-2023-6553",
                         assessment_id="asm-p35-6553")

    # the JSONL match names block 2 / exchange 2 (the sink), and that is the
    # observation's deciding exchange
    assert finding["deciding_block"] == 2
    assert finding["deciding_exchange"] == 2
    assert finding["raw_sha256"] == finding["multi_response"]["matched"]["raw_sha256"]
    assert finding["raw_sha256"] == finding["multi_response"]["deciding_raw_sha256"]

    # the cited artifact is the sink's own slice of the dump, not the readme
    slice_bytes = Path(finding["raw_ref"]).read_bytes()
    assert b"backup-heart.php" in slice_bytes
    assert b"readme.txt" not in slice_bytes
    assert b"Stable tag" not in slice_bytes
    assert hashlib.sha256(slice_bytes).hexdigest() == finding["raw_sha256"]

    # the whole captured dump is kept, byte-exact and separately hashed
    dump_bytes = Path(finding["raw_dump_ref"]).read_bytes()
    assert dump_bytes.count(b"Dumped HTTP request") == 2
    assert hashlib.sha256(dump_bytes).hexdigest() == finding["raw_dump_sha256"]
    assert finding["raw_dump_sha256"] != finding["raw_sha256"]
    kept = {Path(item["path"]).name: item["sha256"] for item in finding["fixture_files"]}
    assert Path(finding["raw_dump_ref"]).name in kept
    assert Path(finding["raw_ref"]).name in kept

    # the deciding response leads the evidence view; the readme stays available
    # after it so a flow contract over both responses can still be re-derived
    first, *rest = finding["excerpt"].split("\n\nHTTP/1.1 200 OK")
    assert "Stable tag" not in first
    assert "Stable tag" in "\n\nHTTP/1.1 200 OK".join(rest)


def test_6553_observation_and_version_record_cite_their_own_exchange(tmp_path, services,
                                                                     monkeypatch):
    """D-103: the derived impact artifact runs ONE request; its evidence is that one
    exchange, and the id line is the deciding response (no version record)."""
    cve = "CVE-2023-6553"
    id_body = "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n"
    impact_dump = _dump(
        URL + "/wp-content/plugins/backup-backup/includes/backup-heart.php", cve,
        "POST /wp-content/plugins/backup-backup/includes/backup-heart.php HTTP/1.1\n"
        "Host: 127.0.0.1:8830", "HTTP/1.1 200 OK",
        [("Content-Type", "text/html")], id_body, content_length=len(id_body),
    )
    runner = _binary_runner(
        tmp_path, "derived/CVE-2023-6553-impact.yaml", cve, run_id="p35-6553-assess",
        dumps=[impact_dump],
        jsonl=_match_jsonl(
            cve, URL + "/wp-content/plugins/backup-backup/includes/backup-heart.php"),
    )
    report, out = _assess(
        services, tmp_path, cve=cve, case_id=CASE_6553_VULN,
        run_id="p35-6553-assess", planner=_PreferredPlanner([CHECK_6553]),
        runner=runner, monkeypatch=monkeypatch,
    )
    observations = _ledger_payloads(out, "observation")
    impact = next(item for item in observations
                  if (item.get("result") or {}).get("condition_id") == "impact_confirmed")

    # the impact record's artifact is the single deciding exchange
    assert impact["artifact_refs"][0].endswith("__block1_exchange1.txt")
    assert impact["artifact_refs"][0] != impact["result"]["nuclei"]["raw_dump_ref"]
    assert impact["result"]["artifact_sha256"] == impact["artifact_hashes"][0]
    assert impact["result"]["nuclei"]["artifact_section"] == "block 1 / exchange 1"
    assert impact["result"]["nuclei"]["deciding_exchange"] == 1
    assert (impact["result"].get("excerpt") or "").startswith("HTTP/1.1 200")
    assert "uid=33(www-data) gid=33(www-data)" in impact["result"]["excerpt"]
    # this artifact has ONE exchange, so the deciding slice IS the whole dump: the
    # two hashes coincide by construction (the multi-request case keeps them apart)
    assert impact["result"]["nuclei"]["raw_dump_sha256"] == impact["artifact_hashes"][0]
    # the derived impact template carries no version extractor at all
    assert all((item.get("result") or {}).get("condition_id") != "p_version_observed"
               for item in observations)
    # no request was re-sent; the matcher matched, and since D-104 G7 is `verified`,
    # so the id line is accepted as impact_confirmed=True.
    assert report["nuclei_trace"]["runner_error"]["n"] == 0
    claim = _step(report, CHECK_6553)["claims"][0]
    assert claim["assertion_id"] == "impact_confirmed"
    assert claim["acceptance"] == "accepted"
    assert claim["value"] == "True"


# --------------------------------------------------------------------------- #
# Bug 3 — 41773: the V12 GET via /cgi-bin/ and the sha-scoped allowance
# --------------------------------------------------------------------------- #
def test_derived_41773_template_is_the_v12_get_and_passes_the_gate(monkeypatch):
    assert DERIVED_41773.is_file()
    sha = _sha256_file(DERIVED_41773)
    artifact = load_pinned_stock_artifact(DERIVED_41773, expected_sha256=sha,
                                          cve_id=CVE_41773)
    assert artifact["ok"] is True, artifact["problems"]
    assert artifact["n_requests"] == 1
    request = artifact["requests"][0]
    assert request["method"] == "GET"
    assert request["path"] == V12_TRAVERSAL
    assert "/bin/sh" not in request["path"]
    # the traversal read is authorised BY THE SHA, and recorded
    assert artifact["traversal_reads"] == [V12_TRAVERSAL]
    assert request["traversal_allowance"] is True
    assert request["allowed"] is True
    assert artifact["blocked_requests"] == []

    # the catalog pin, the contract addition and the artifact agree
    catalog = json.loads((FUSION_ROOT / "config" / "nuclei-template-catalog.json")
                         .read_text(encoding="utf-8"))
    entry = catalog["entries"][CVE_41773]
    assert entry["template_sha256"] == sha
    assert entry["template_path"] == "experiments/methods/nuclei/templates/derived/CVE-2021-41773-lfi.yaml"
    assert sha in TEMPLATE_TRAVERSAL_ALLOWANCE
    contracts = load_nuclei_contracts()
    addition = contracts.probe_additions[CVE_41773][CHECK_41773]
    assert addition["request"]["path"] == V12_TRAVERSAL
    assert addition["tool"]["template_sha256"] == sha

    # the argv-level gate and the pinned-stock gate agree on this one artifact
    # (the smoke's ``request_policy: true`` vs ``path_traversal`` disagreement)
    monkeypatch.setenv("FUSION_V2_INGRESS_ORIGINS", '["http://case-5tm.lab.test:18080"]')
    gate = gate_execution(
        kind="pinned", cve_id=CVE_41773, transport="http",
        target_url="http://case-5tm.lab.test:18080",
        approved_template_path=DERIVED_41773, approved_template_sha256=sha,
        template_id=CVE_41773, live_scope_approved=True, repo_root=REPO,
    )
    assert gate["verdict"] == "approved", gate["blockers"]
    checks = {item["name"]: item["ok"] for item in gate["checks"]}
    assert checks["template_pin"] is True
    assert checks["pinned_stock_template"] is True
    assert checks["request_policy"] is True
    assert checks["target_origin"] is True


def test_the_sha_scoped_allowance_authorises_only_this_request():
    sha = _sha256_file(DERIVED_41773)
    allowance = traversal_allowance_for_template(sha)
    assert allowance["paths"] == (V12_TRAVERSAL,)

    allowed_paths = [V12_TRAVERSAL, "/"]
    assert validate_request(ORIGIN + V12_TRAVERSAL, [ORIGIN], allowed_paths,
                            traversal_allowance=allowance["paths"]) == (True, "ok")
    # no allowance -> the default refusal stands
    assert validate_request(ORIGIN + V12_TRAVERSAL, [ORIGIN], allowed_paths) \
        == (False, "path_traversal")
    # allowance without the run's own allowlist entry -> still refused
    assert validate_request(ORIGIN + V12_TRAVERSAL, [ORIGIN], ["/"],
                            traversal_allowance=allowance["paths"]) \
        == (False, "path_not_allowed")
    # a different depth, encoding or endpoint is a different request
    deeper = "/cgi-bin/.%2e/.%2e/.%2e/.%2e/.%2e/etc/passwd"
    assert validate_request(ORIGIN + deeper, [ORIGIN], [deeper, "/"],
                            traversal_allowance=allowance["paths"]) \
        == (False, "path_traversal")
    icons = "/icons/.%2e/%2e%2e/etc/passwd"
    assert validate_request(ORIGIN + icons, [ORIGIN], [icons],
                            traversal_allowance=allowance["paths"]) \
        == (False, "path_traversal")
    # another origin is never authorised by a path allowance
    assert validate_request("http://127.0.0.1:9999" + V12_TRAVERSAL, [ORIGIN],
                            allowed_paths, traversal_allowance=allowance["paths"]) \
        == (False, "origin_not_allowed")
    # an unknown sha has no allowance at all
    assert traversal_allowance_for_template("0" * 64) == {}


def test_the_adapter_resolves_the_allowance_from_the_pinned_template():
    adapter = object.__new__(NucleiReplayAdapter)
    adapter.contracts = load_nuclei_contracts()
    allowance = adapter.traversal_allowance_for(CHECK_41773)
    assert allowance.get("paths") == (V12_TRAVERSAL,)
    # a template that does not declare a traversal gets nothing
    assert adapter.traversal_allowance_for(CHECK_6553) == {}
    assert adapter.traversal_allowance_for("check_that_does_not_exist") == {}


class _PolicyOnlyAdapter:
    """Minimal live adapter: the executor's policy runs before any lookup."""

    acquisition_mode = "live"

    def __init__(self, allowance: dict):
        self._allowance = allowance

    def traversal_allowance_for(self, check_id: str) -> dict:
        return self._allowance if check_id == CHECK_41773 else {}

    def lookup(self, assessment_id: str, check_id: str) -> dict:
        return {"status": "unavailable", "records": [], "reason": "phase35 stub"}


def _executor_request() -> AssessmentRequest:
    return AssessmentRequest(
        assessment_id="asm-phase35", target_id="tgt-phase35", target_url=ORIGIN,
        allowed_origins=[ORIGIN], allowed_paths=[V12_TRAVERSAL, "/"],
        access_model="U", actor_scope="unauth", candidate_cves=[CVE_41773],
        action_catalog_version="fusion-v2/actions-1",
    )


def _executor_task(path: str) -> Task:
    return _make_task(
        task_id="task-41773", check_id=CHECK_41773, assertion=IMPACT_CONFIRMED, path=path,
        target_state={"target_id": "tgt-phase35", "access_model": "U",
                      "actor_scope": "unauth"},
        scope={"cve_id": CVE_41773, "component": "apache"},
    )


def test_the_executor_does_not_reject_the_allowed_41773_request():
    sha = _sha256_file(DERIVED_41773)
    allowance = traversal_allowance_for_template(sha)
    request = _executor_request()

    executor = Executor(request, _PolicyOnlyAdapter(allowance), "run-phase35", mode="live")
    observations = executor.run(_executor_task(V12_TRAVERSAL))
    assert observations[0].execution_status != "rejected_by_policy"
    assert "path_traversal" not in json.dumps(observations[0].result or {})

    # the same request without the sha-scoped allowance is refused exactly as before
    plain = Executor(request, _PolicyOnlyAdapter({}), "run-phase35", mode="live")
    rejected = plain.run(_executor_task(V12_TRAVERSAL))[0]
    assert rejected.execution_status == "rejected_by_policy"
    assert "path_traversal" in rejected.result["reason"]


# --------------------------------------------------------------------------- #
# Bug 4 — 28000: a version-only match creates no impact record
# --------------------------------------------------------------------------- #
def test_28000_version_only_match_creates_no_impact_record(tmp_path, services, monkeypatch):
    cve = "CVE-2024-28000"
    readme = "=== LiteSpeed Cache ===\nStable tag: 6.3.0.1\nRequires at least: 5.3\n"
    dump = _dump(
        URL + "/wp-content/plugins/litespeed-cache/readme.txt", cve,
        "GET /wp-content/plugins/litespeed-cache/readme.txt HTTP/1.1\n"
        "Host: 127.0.0.1:8830", "HTTP/1.1 200 OK",
        [("Content-Type", "text/plain")], readme,
    )
    runner = _binary_runner(
        tmp_path, "CVE-2024-28000.yaml", cve, run_id="p35-28000", dumps=[dump],
        jsonl=_match_jsonl(cve, URL + "/wp-content/plugins/litespeed-cache/readme.txt"),
    )
    report, out = _assess(
        services, tmp_path, cve=cve, case_id=CASE_28000_VULN,
        run_id="p35-28000", planner=_PreferredPlanner([CHECK_28000]),
        runner=runner, monkeypatch=monkeypatch,
    )

    observations = [
        item for item in _ledger_payloads(out, "observation")
        if item.get("check_id") == CHECK_28000
    ]
    conditions = [(item.get("result") or {}).get("condition_id") for item in observations]
    assert IMPACT_CONFIRMED not in conditions
    assert conditions == ["p_version_observed"]
    # only the version channel's claim exists, and it is the accepted B evidence
    claims = _step(report, CHECK_28000)["claims"]
    assert [claim["assertion_id"] for claim in claims] == ["p_version_observed"]
    assert claims[0]["value"] == "True"
    version = next(item for item in report["version_claims"]
                   if item["check_id"] == CHECK_28000)
    assert version["version"] == "6.3.0.1"
    assert report["B"] == "True"
    assert IMPACT_CONFIRMED not in out["result"]["evidence"]
    assert report["prediction"] == "Unknown"      # the privesc branch never ran
