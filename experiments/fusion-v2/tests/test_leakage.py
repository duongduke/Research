"""Opaque ids / public knowledge: no GT, case id, fixture or container name leaks."""

from __future__ import annotations

import json

import pytest

from adapters.benchmark import OpaqueBridge
from provider.base import MockProvider

FORBIDDEN_TOKENS = (
    "ground_truth_label",
    "label_branch",
    "development_use",
    "httpd2449",
    "httpd2451",
    "rss_9111",
    "rss_912",
    "um_266",
    "wp471",
    "wp472",
    "jl427",
    "jl428",
    "__vuln",
    "__fixed",
    "experiments/",
)


def test_public_knowledge_view_has_no_gt_or_lab_state(services):
    for cve_id in services.knowledge.cve_ids():
        blob = json.dumps(services.knowledge.get(cve_id).to_dict(), ensure_ascii=False)
        for token in FORBIDDEN_TOKENS:
            assert token not in blob, (cve_id, token)


def test_opaque_ids_do_not_contain_the_case_id_or_cve(services):
    for case in services.cases:
        assessment_id = services.bridge.assessment_id(case["case_id"])
        target_id = services.bridge.target_id(case["case_id"])
        for opaque in (assessment_id, target_id):
            assert case["case_id"] not in opaque
            assert case["cve_id"] not in opaque
            assert "__" not in opaque
        assert services.bridge.real_case_id(assessment_id) == case["case_id"]


def test_replay_case_view_is_label_free(services):
    assessment_id = services.bridge.assessment_id("CVE-2024-10924__9_1_1_1_2fa_on")
    view = services.replay.case_for(assessment_id)
    assert "ground_truth_label" not in view
    assert "label_branch" not in view
    assert "label_source" not in view
    assert view["cve_id"] == "CVE-2024-10924"


def test_gt_join_is_not_implemented_yet(services):
    with pytest.raises(NotImplementedError):
        services.bridge.join_ground_truth([], services.cases)


class RecordingMock(MockProvider):
    def __init__(self, role):
        super().__init__(role)
        self.messages = []

    def complete(self, messages, tools=None, json_mode=False):
        self.messages.append(list(messages))
        return super().complete(messages, tools=tools, json_mode=json_mode)


def test_provider_messages_do_not_contain_case_id_or_raw_artifact_paths(run_case, services):
    providers = {role: (RecordingMock(role) if role == "recon" else MockProvider(role)) for role in services.providers}
    providers["coordinator"] = RecordingMock("coordinator")
    decision, _, _, _ = run_case("CVE-2024-10924__9_1_1_1_2fa_on", providers=providers)
    assert decision.prediction == "Applicable"
    blob = json.dumps([messages for provider in providers.values()
                       for messages in getattr(provider, "messages", [])], ensure_ascii=False)
    assert "CVE-2024-10924__9_1_1_1_2fa_on" not in blob
    assert "experiments/" not in blob
    assert "2fa_on" not in blob
    assert "ground_truth" not in blob
