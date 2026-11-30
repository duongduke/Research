"""Phase 7 (live) — trace: task before request, claim bound to the new raw file (§3)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from adapters.benchmark import DEFAULT_CATALOG_VERSION
from adapters.live import LiveAdapter
from cli import _allowed_paths
from rules import conclusion as conclusion_rules
from runtime.coordinator import Coordinator
from runtime.executor import Executor, ExecutorError
from runtime.ledger import Ledger
from runtime.raw_manifest import RawManifest
from runtime.transport import FakeTransport

BASE = "http://127.0.0.1:8080"
REPO = Path(__file__).resolve().parents[3]

JOOLMA_XML = "<extension><name>files_joomla</name><version>4.2.7</version></extension>"
CONFIG_JSON = json.dumps({"data": [{"attributes": {
    "dbprefix": "jos_", "sitename": "demo", "host": "127.0.0.1", "user": "demo",
}}]})

RESPONSES = {
    f"HEAD {BASE}/": {"status": 200, "headers": {"Server": "Apache/2.4.49"}, "body": ""},
    f"GET {BASE}/administrator/manifests/files/joomla.xml": {
        "status": 200, "headers": {"Content-Type": "application/xml"}, "body": JOOLMA_XML,
    },
    f"GET {BASE}/api/index.php/v1/config/application?public=true": {
        "status": 200, "headers": {"Content-Type": "application/vnd.api+json"}, "body": CONFIG_JSON,
    },
}


class LiveRun:
    def __init__(self, services, tmp_path, case_ids, responses, target_config=None,
                 run_id="trace-live-run"):
        self.services = services
        self.case_ids = list(case_ids)
        self.target_config = {
            case_id: {"base_url": BASE} for case_id in self.case_ids
        } if target_config is None else dict(target_config)
        self.raw_dir = tmp_path / "raw"
        self.run_id = run_id
        self.ledger = Ledger(run_id)
        self.raw_manifest = RawManifest(run_id, repo_root=REPO)
        self.transport = FakeTransport(responses=responses)
        self.adapter = LiveAdapter(
            bridge=services.bridge, knowledge=services.knowledge, transport=self.transport,
            target_config=self.target_config, raw_dir=self.raw_dir,
            raw_manifest=self.raw_manifest, evidence_contracts=services.live_contracts,
            repo_root=REPO,
        )
        self.results = {}
        self.request_snapshots = []

    def _hook(self, record):
        tasks = [
            (r["payload"].get("check_id"), (r["payload"].get("params") or {}).get("path"))
            for r in self.ledger.records if r["kind"] == "task"
        ]
        self.request_snapshots.append({
            "index": record["index"],
            "url": record["url"],
            "tasks_recorded_at_send": tasks,
        })

    def run(self):
        self.transport.on_request = self._hook
        providers = self.services.live_providers()
        for case_id in self.case_ids:
            assessment_id = self.services.bridge.assessment_id(case_id)
            cve_id = self.services.bridge.case_view(assessment_id)["cve_id"]
            knowledge = self.services.knowledge.get(cve_id)
            target = self.target_config.get(case_id) or {}
            request = self.services.bridge.assessment_request(
                assessment_id, allowed_paths=_allowed_paths(knowledge),
                catalog_version=DEFAULT_CATALOG_VERSION, access_model="U",
                target_url=target.get("base_url") or BASE,
            )
            coordinator = Coordinator(
                request=request, knowledge=knowledge, ledger=self.ledger, providers=providers,
                executor=Executor(request, self.adapter, self.run_id, mode="live"),
                replay_adapter=self.adapter, methods_ctx=self.services.ctx,
                bridge=self.services.bridge, worker_mode="evidence",
                source_dependency_groups=self.services.evidence.source_dependency_groups,
                b_deriver=conclusion_rules.b_from_version_claim,
                raw_manifest=self.raw_manifest,
                evidence_contracts=self.services.live_contracts,
            )
            self.results[case_id] = coordinator.run()
        return self


def _records(ledger, kind):
    return [r for r in ledger.records if r["kind"] == kind]


def test_task_is_recorded_before_its_request_is_sent(services, tmp_path):
    run = LiveRun(services, tmp_path, ["CVE-2021-41773__weakened_249",
                                       "CVE-2023-23752__4_2_7_default"], RESPONSES).run()

    assert len(run.request_snapshots) == run.transport.request_count() >= 3
    for snapshot in run.request_snapshots:
        tasks = snapshot["tasks_recorded_at_send"]
        assert tasks, f"request {snapshot['index']} was sent before any task was recorded"
        assert any(
            isinstance(path, str) and snapshot["url"].endswith(path)
            for _, path in tasks
        ), f"no recorded task matches request {snapshot['index']} {snapshot['url']}"

    # ledger order: the observation record for a task comes after its task record
    records = run.ledger.records
    for observation in _records(run.ledger, "observation"):
        task = next(
            (r for r in records if r["kind"] == "task"
             and r["payload"]["task_id"] == observation["payload"]["task_id"]),
            None,
        )
        assert task is not None
        assert task["seq"] < observation["seq"]


def test_claim_references_the_raw_file_captured_in_this_run(services, tmp_path):
    run = LiveRun(services, tmp_path, ["CVE-2023-23752__4_2_7_default"], RESPONSES).run()
    assessment_id = run.services.bridge.assessment_id("CVE-2023-23752__4_2_7_default")

    observations = [r["payload"] for r in _records(run.ledger, "observation")
                    if r["assessment_id"] == assessment_id]
    claims = [r["payload"] for r in _records(run.ledger, "claim")
              if r["assessment_id"] == assessment_id]
    assert observations and claims

    for observation in observations:
        assert observation["execution_status"] == "ok"
        ref = observation["artifact_refs"][0]
        path = Path(ref)
        assert path.is_file()
        assert path.parent.name == assessment_id
        independent = hashlib.sha256(path.read_bytes()).hexdigest()
        assert observation["artifact_hashes"] == [independent]
        # the verifier checks the hash against the run manifest
        assert run.raw_manifest.sha256(ref, source="audit") == independent
        entry = run.raw_manifest.entry_for(ref)
        assert entry["sha256"] == independent
        assert entry["source"].startswith("live:")

        # a claim citing this observation exists and carries the same excerpt hash
        citing = [c for c in claims if observation["observation_id"] in (c.get("evidence_refs") or [])]
        assert citing, f"no claim cites observation {observation['observation_id']}"
        for claim in citing:
            excerpt_sha = (observation.get("result") or {}).get("excerpt_sha256")
            assert excerpt_sha
            assert (claim.get("details") or {}).get("excerpt_sha256") == excerpt_sha

    # the accepted version claim proves the verifier's hash gate passed
    version_claims = [c for c in claims if c.get("assertion_id") == "p_version_observed"]
    assert version_claims and all(c["acceptance"] == "accepted" for c in version_claims)
    assert version_claims[0]["version"] == "4.2.7"
    assert run.results["CVE-2023-23752__4_2_7_default"].decision.prediction == "Applicable"


def test_every_artifact_belongs_to_the_current_run(services, tmp_path):
    run = LiveRun(services, tmp_path, ["CVE-2021-41773__weakened_249",
                                       "CVE-2023-23752__4_2_7_default"], RESPONSES).run()

    refs = [
        ref
        for observation in _records(run.ledger, "observation")
        for ref in observation["payload"].get("artifact_refs") or []
    ]
    assert refs
    for ref in refs:
        assert Path(ref).is_relative_to(run.raw_dir) or str(ref).startswith(str(run.raw_dir))
        assert "experiments/" not in str(ref)
        assert Path(ref).is_file()
    # number of captured files == number of requests
    assert len(list(run.raw_dir.rglob("*.txt"))) == run.transport.request_count()


def test_case_without_a_target_yields_unavailable_and_reads_no_artifact(services, tmp_path):
    run = LiveRun(
        services, tmp_path, ["CVE-2021-41773__weakened_249", "CVE-2023-23752__4_2_7_default"],
        RESPONSES, target_config={"CVE-2021-41773__weakened_249": {"base_url": BASE}},
    ).run()

    missing_assessment = services.bridge.assessment_id("CVE-2023-23752__4_2_7_default")
    missing = [r["payload"] for r in _records(run.ledger, "observation")
               if r["assessment_id"] == missing_assessment]
    assert missing
    for observation in missing:
        assert observation["execution_status"] == "unavailable"
        assert observation["artifact_refs"] == []
        assert (observation.get("result") or {}).get("predicate_value") is None
    assert not (run.raw_dir / missing_assessment).exists()

    present = [r["payload"] for r in _records(run.ledger, "observation")
               if r["assessment_id"] != missing_assessment]
    assert all(o["execution_status"] == "ok" for o in present)
    assert run.transport.request_count() == len(present)


def test_redirect_outside_origin_stops_the_chain_through_the_executor(services, tmp_path):
    run = LiveRun(services, tmp_path, ["CVE-2021-41773__weakened_249"], {
        f"HEAD {BASE}/": {
            "status": 302, "reason": "Found",
            "headers": {"Location": "http://evil.example/steal"}, "body": "",
        },
    }).run()

    observations = [r["payload"] for r in _records(run.ledger, "observation")]
    assert observations
    for observation in observations:
        assert observation["execution_status"] == "unavailable"
        assert observation["artifact_refs"] == []
        assert (observation.get("result") or {}).get("predicate_value") is None
        assert "redirect_outside_origin" in observation["result"]["reason"]
    assert run.transport.request_count() == 1
    assert not any("evil.example" in record["url"] for record in run.transport.requests)
    assert run.adapter.blocked_hops[0]["reason"] == "redirect_outside_origin"


def test_executor_refuses_a_mode_adapter_mismatch(services):
    assessment_id = services.bridge.assessment_id("CVE-2023-23752__4_2_7_default")
    knowledge = services.knowledge.get("CVE-2023-23752")
    request = services.bridge.assessment_request(
        assessment_id, allowed_paths=_allowed_paths(knowledge),
        catalog_version=DEFAULT_CATALOG_VERSION,
    )
    live = LiveAdapter(
        bridge=services.bridge, knowledge=services.knowledge, transport=FakeTransport(),
        target_config={}, raw_dir="/tmp/never-used", raw_manifest=RawManifest("guard"),
    )
    with pytest.raises(ExecutorError):
        Executor(request, services.replay, "guard", mode="live")
    with pytest.raises(ExecutorError):
        Executor(request, live, "guard", mode="offline")
    Executor(request, live, "guard", mode="live")  # correct pairing
    Executor(request, services.replay, "guard", mode="offline")  # unchanged offline path
