"""Server-header version normalization + narrow Apache excerpt."""

from __future__ import annotations

import json

import pytest

from rules import claims
from rules.versioning import normalize_version_token
from schemas import Claim, Observation


def _case(services, case_id="CVE-2021-41773__weakened_249"):
    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    knowledge = services.knowledge.get(cve_id)
    request = services.bridge.assessment_request(assessment_id, allowed_paths=["/"])
    return assessment_id, cve_id, knowledge, request


def _apache_observation(services, request, cve_id):
    assessment_id = request.assessment_id
    record = services.evidence.lookup(assessment_id, "observe_server_header")["records"][0]
    return Observation(
        observation_id="obs-apache", run_id="run-apache", assessment_id=assessment_id,
        task_id="task-apache", target_id=request.target_id,
        component="Apache HTTP Server 2.4.x", cve_id=cve_id, actor_scope=request.actor_scope,
        timestamp="2026-11-01T00:00:00Z", tool="evidence-replay", tool_version="0",
        check_id="observe_server_header", execution_status="ok",
        artifact_refs=[record["artifact_ref"]], artifact_hashes=[record["artifact_sha256"]],
        acquisition_mode="evidence_replay",
        result={"condition_id": "p_version_observed", "excerpt": record["excerpt"],
                "excerpt_sha256": record["excerpt_sha256"]},
    )


def _claim(request, cve_id, obs, *, version=None, version_info=None):
    return Claim(
        claim_id="claim-apache", run_id="run-apache", assessment_id=request.assessment_id,
        assertion_id="p_version_observed", value="True", evidence_refs=[obs.observation_id],
        source_group="test",
        scope={"assessment_id": request.assessment_id, "target_id": request.target_id,
               "cve_id": cve_id, "access_model": request.access_model,
               "actor_scope": request.actor_scope, "component": "Apache HTTP Server 2.4.x"},
        acceptance="pending", reason="test",
        details={"check_id": "observe_server_header",
                 "excerpt_sha256": obs.result["excerpt_sha256"]},
        version=version, version_info=version_info or {},
    )


def test_normalization_equivalent_representations():
    raw = normalize_version_token("Apache/2.4.49")
    bare = normalize_version_token("2.4.49")
    assert raw == {"product": "Apache", "version": "2.4.49", "raw": "Apache/2.4.49"}
    assert bare == {"product": None, "version": "2.4.49", "raw": "2.4.49"}
    assert raw["version"] == bare["version"] == "2.4.49"
    # no-op for already bare tokens used by the other pilot version checks
    for token in ("9.1.1.1", "4.2.7", "4.7.1", "Apache/2.4.51"):
        assert normalize_version_token(token)["version"] in token


def test_both_equivalent_forms_are_accepted(services):
    assessment_id, cve_id, knowledge, request = _case(services)
    obs = _apache_observation(services, request, cve_id)
    for version, info in (
        ("Apache/2.4.49", None),
        ("2.4.49", None),
        (None, {"product": "Apache", "version": "2.4.49", "raw": "Apache/2.4.49"}),
    ):
        claim = _claim(request, cve_id, obs, version=version, version_info=info)
        decided = claims.accept(
            claim, knowledge=knowledge, request=request,
            observations={obs.observation_id: obs},
            raw_manifest=services.raw_manifest,
            evidence_contracts=services.evidence.contracts,
        )
        assert decided.acceptance == "accepted", decided.reason
        assert decided.version == "2.4.49"
        assert decided.version_info == {
            "product": "Apache", "version": "2.4.49", "raw": "Apache/2.4.49"
        }


def test_wrong_version_is_rejected(services):
    _, cve_id, knowledge, request = _case(services)
    obs = _apache_observation(services, request, cve_id)
    claim = _claim(request, cve_id, obs, version="2.4.99")
    decided = claims.accept(
        claim, knowledge=knowledge, request=request,
        observations={obs.observation_id: obs}, raw_manifest=services.raw_manifest,
        evidence_contracts=services.evidence.contracts,
    )
    assert decided.acceptance in ("rejected", "partial")
    assert decided.value == "Unknown"
    assert "does not match" in decided.reason


def test_wrong_product_is_rejected(services):
    _, cve_id, knowledge, request = _case(services)
    obs = _apache_observation(services, request, cve_id)
    claim = _claim(
        request, cve_id, obs,
        version_info={"product": "nginx", "version": "2.4.49", "raw": "nginx/2.4.49"},
    )
    decided = claims.accept(
        claim, knowledge=knowledge, request=request,
        observations={obs.observation_id: obs}, raw_manifest=services.raw_manifest,
        evidence_contracts=services.evidence.contracts,
    )
    assert decided.acceptance in ("rejected", "partial")
    assert "product" in decided.reason


def test_apache_excerpt_is_narrow_and_leaks_nothing(services):
    forbidden = ("cgi-bin", ".%2e", "lab-marker", "RQ-C1", "curl", "traversal", "marker")
    for case_id in (
        "CVE-2021-41773__weakened_249",
        "CVE-2021-41773__default_249",
        "CVE-2021-41773__fixed_251",
    ):
        assessment_id = services.bridge.assessment_id(case_id)
        record = services.evidence.lookup(assessment_id, "observe_server_header")["records"][0]
        excerpt = record["excerpt"]
        assert "Server: Apache/2.4." in excerpt
        for token in forbidden:
            assert token not in excerpt, (case_id, token, excerpt)


def test_contract_source_versions_and_hashes_recorded(services):
    manifest = services.manifest(mode="evidence-replay")
    evidence = manifest["evidence_replay"]
    assert evidence["contracts_version"] == "fusion-v2/evidence-contracts-2"
    assert evidence["sources_version"] == "fusion-v2/evidence-sources-2"
    import cli

    contracts = (cli.HERE / "config" / "evidence-contracts.json").read_bytes()
    sources = (cli.HERE / "config" / "evidence-sources.json").read_bytes()
    import hashlib

    assert evidence["data_hashes"]["contracts"] == hashlib.sha256(contracts).hexdigest()
    assert evidence["data_hashes"]["sources"] == hashlib.sha256(sources).hexdigest()
