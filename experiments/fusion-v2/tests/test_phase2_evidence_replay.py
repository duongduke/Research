"""Phase 2 evidence-replay: claims from redacted excerpts + contract only."""

from __future__ import annotations

import json

import cli
from adapters.benchmark import OpaqueBridge
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter
from runtime.coordinator import Coordinator
from runtime.executor import Executor
from runtime.ledger import Ledger
from runtime.raw_manifest import RawManifest
from rules import conclusion as conclusion_rules

PILOT = cli.PILOT_CASES


def _reference_observations():
    path = cli.REPO / "experiments" / "methods" / "data" / "observations.json"
    return json.loads(path.read_text())["cases"]


def _cases():
    return json.loads((cli.REPO / "experiments" / "methods" / "data" / "cases.json").read_text())["cases"]


def _baseline():
    path = cli.HERE / "tests" / "baseline" / "offline-replay-phase1.json"
    return {item["assessment_id"]: item for item in json.loads(path.read_text())["cases"]}


def test_evidence_replay_cli_10_cases_claims_match_reference(tmp_path, capsys):
    out = tmp_path / "evidence"
    rc = cli.main(["evidence-replay", "--run-id", "ev-test", "--out", str(out)])
    assert rc == 0
    capsys.readouterr()
    decisions = json.loads((out / "decisions.json").read_text())["decisions"]
    ledger = [json.loads(line) for line in (out / "ledger.jsonl").read_text().splitlines()]
    bridge = OpaqueBridge(_cases())
    observations = _reference_observations()
    baseline = _baseline()

    claims = [r["payload"] for r in ledger if r["kind"] == "claim"]
    assert len(claims) == 16
    cases_with_claims = set()
    mismatches = []
    for claim in claims:
        case_id = bridge.real_case_id(claim["assessment_id"])
        cases_with_claims.add(case_id)
        check_id = claim["details"]["check_id"]
        matches = [
            obs for obs in observations[case_id]["observations"]
            if obs["probe_id"] == check_id and obs["condition_id"] == claim["assertion_id"]
        ]
        assert matches, (case_id, check_id, claim["assertion_id"])
        expected = "True" if matches[0]["predicate_value"] else "False"
        if claim["value"] != expected:
            mismatches.append((case_id, check_id, claim["assertion_id"], claim["value"], expected))
    assert not mismatches
    assert len(cases_with_claims) == 10

    # B/prediction must match the phase-1 regression anchor
    for decision in decisions:
        anchor = baseline[decision["assessment_id"]]
        assert decision["prediction"] == anchor["prediction"]
        assert decision["B"] == anchor["B"]
    assert len(decisions) == 10
    assert (out / "raw-manifest.json").exists()
    assert (out / "provenance.json").exists()


class RecordingInterpreter(MockContractInterpreter):
    def __init__(self, role, contracts):
        super().__init__(role, contracts)
        self.messages = []

    def complete(self, messages, tools=None, json_mode=False):
        self.messages.append([dict(m) for m in messages])
        return super().complete(messages, tools=tools, json_mode=json_mode)


def _model_payload_keys(value, out=None):
    out = out if out is not None else set()
    if isinstance(value, dict):
        for key, item in value.items():
            out.add(key)
            _model_payload_keys(item, out)
    elif isinstance(value, list):
        for item in value:
            _model_payload_keys(item, out)
    return out


def test_model_input_contains_no_reference_value_or_answer():
    services = cli.Services(raw_manifest=RawManifest("ev-model-input"))
    case_id = "CVE-2024-10924__9_1_1_1_2fa_on"
    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    knowledge = services.knowledge.get(cve_id)
    request = services.bridge.assessment_request(
        assessment_id, allowed_paths=cli._allowed_paths(knowledge),
        catalog_version=cli.DEFAULT_CATALOG_VERSION,
    )
    providers = services.evidence_providers()
    recorders = {}
    for role in ("recon", "nuclei", "specialist"):
        recorders[role] = RecordingInterpreter(role, services.evidence.contracts)
        providers[role] = recorders[role]
    providers["coordinator"] = MockProvider("coordinator")
    providers["verifier"] = MockProvider("verifier")
    ledger = Ledger("ev-model-input")
    coordinator = Coordinator(
        request=request, knowledge=knowledge, ledger=ledger, providers=providers,
        executor=Executor(request, services.evidence, "ev-model-input", mode="offline"),
        replay_adapter=services.evidence, methods_ctx=services.ctx, bridge=services.bridge,
        worker_mode="evidence", skills=services.skills,
        source_dependency_groups=services.evidence.source_dependency_groups,
        b_deriver=conclusion_rules.b_from_version_claim,
        raw_manifest=services.raw_manifest,
    )
    decision = coordinator.run().decision
    assert decision.prediction == "Applicable"

    messages = [m for recorder in recorders.values() for batch in recorder.messages for m in batch]
    blobs = [m["content"] for m in messages]
    payloads = []
    for blob in blobs:
        try:
            payloads.append(json.loads(blob))
        except (TypeError, ValueError):
            pass
    keys = set()
    for payload in payloads:
        keys |= _model_payload_keys(payload)
    # no reference predicate / label / prediction is part of the model input
    for forbidden in ("predicate_value", "ground_truth", "ground_truth_label", "prediction", "label",
                      "reference", "expected"):
        assert forbidden not in keys, forbidden
    assert "excerpt" in keys and "contract" in keys
    text = "\n".join(blobs)
    assert "RQ-C1-CANARY" not in text
    assert "RQ-C1" not in text
    assert "CVE-2024-10924__9_1_1_1_2fa_on" not in text
    assert "predicate_value" not in text
    # excerpts were actually provided and are redacted
    assert "plugin asset ver -> ver=9.1.1.1" in text or "ver=9.1.1.1" in text
