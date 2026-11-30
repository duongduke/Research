"""Phase 15 — offline nuclei adapter for CVE-2021-24917 (D-073 PROPOSED, spec §5–§8).

Everything here is **fixture + stub**: the saved V12 scan pair, a deterministic
provider, no socket, no nuclei binary, no lab.  The ten acceptance groups of
``methodology/fusion-v2-nuclei-24917-adapter-spec-2026-11-06.md`` §7 plus the
runner argv/policy tests of §8 are covered:

 1. dispatch -> observation with full provenance
 2. matcher hit -> claim True
 3. no-match -> observation kept, claim Unknown (never False)
 4. G7 pending -> claim blocked (Unknown)
 5. wrong artifact hash -> rejected
 6. wrong scope -> rejected
 7. runner error -> tool_error -> Unknown
 8. response not matching the shape -> Unknown, no crash
 9. 23752 duplicate evidence -> not independent, no inflation
10. flag OFF -> no nuclei task, fix-v1 behaviour unchanged
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from adapters.benchmark import DEFAULT_CATALOG_VERSION
from adapters.evidence import gate_check_groups
from adapters.nuclei import (
    NUCLEI_CONTRACTS_PATH,
    NucleiReplayAdapter,
    load_nuclei_contracts,
    nuclei_contracts,
    with_nuclei_contracts,
)
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter
from rules import claims as claims_rules
from rules.conclusion import b_from_version_claim
from runtime.coordinator import Coordinator
from runtime.executor import Executor
from runtime.ledger import Ledger
from runtime.nuclei_runner import (
    BINARY_SHA256,
    DEFAULT_TEMPLATE_PATH,
    NUCLEI_FLAG_ENV,
    SCANS_DIR,
    TEMPLATE_ID,
    TEMPLATE_SHA256,
    FixtureNucleiRunner,
    NucleiPolicyError,
    NucleiRunnerError,
    build_argv,
    check_argv_policy,
    nuclei_enabled,
)
from runtime.raw_manifest import RawManifest
from schemas import Claim, Observation, Task

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

VULN = "CVE-2021-24917__vuln"
FIXED = "CVE-2021-24917__fixed"
CHECK = "nuclei_24917"

#: spec §10 — the frozen anchors this work must not move
ANCHORS = {
    "notes/collector-mapping-30cve.md":
        "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d",
    "experiments/methods/methods.py":
        "f129afd3576a68fef2e24e82005410fca0f1a838564f4b3254bb876c5f429a6a",
    "experiments/methods/metrics.py":
        "507b07e8fd3c321bca9df35d9b7f1767085b62a26b1d72c669981b7966e69ae2",
    "experiments/methods/data/cases.json":
        "504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f",
    "experiments/fusion-v2/config/evidence-contracts.json":
        "d4f691c4107fda8ef47ada61cf7210319e115eead7ba7d7186c0bf58a0d726ab",
    "experiments/fusion-v2/config/evidence-contracts-live.json":
        "82f7f7e74c995ee26db1f2ad92da12d0286f50203351aac82e04d370734261bd",
    "experiments/fusion-v2/config/benchmark-eligibility.json":
        "89f565dc6ce8d2cb050caacffcf9220f09bae4a901e1413a70ebf069c62c89d0",
    "experiments/fusion-v2/benchmark-freeze-manifest.json":
        "af6beef64c686ab935618293be9ab4e41992247a54b4c09c5c401d1d84f97eea",
    "experiments/fusion-v2/benchmark-freeze-manifest-fix-v1.json":
        "790caf5f7832ab1538cd4d7cec4e272ca7fcdf050b72f15937c0d1f6d046adc2",
    "experiments/methods/nuclei/templates/CVE-2021-24917.yaml":
        "284256028761e20c97bad3ab670e6f1bd3d9e2a66cc4f897f2114fa467b6cd21",
}


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _overlay(validation_status: str = "verified"):
    """The nuclei overlay, optionally with a different G7 status (test 4)."""
    document = json.loads(NUCLEI_CONTRACTS_PATH.read_text(encoding="utf-8"))
    if validation_status != "verified":
        document["probe_additions"]["CVE-2021-24917"][CHECK]["validation_status"] = validation_status
    return nuclei_contracts(document, path=NUCLEI_CONTRACTS_PATH, sha256=_sha256(NUCLEI_CONTRACTS_PATH))


class _NucleiFirstCoordinator(MockProvider):
    """Deterministic planner that tries the nuclei check before the other probes."""

    role = "coordinator"

    def _coordinator(self, ctx: dict) -> dict:
        candidates = ctx.get("candidate_tasks") or []
        if not candidates:
            return {"kind": "plan", "stop": True, "stop_reason": "no-candidate-task"}
        chosen = next((c for c in candidates if c.get("check_id") == CHECK), candidates[0])
        return {
            "kind": "plan",
            "stop": False,
            "task_id": chosen.get("task_id"),
            "discriminating_question": chosen.get("discriminating_question"),
            "why_useful": chosen.get("why_useful"),
        }


def _providers(contracts):
    return {
        "coordinator": _NucleiFirstCoordinator("coordinator"),
        "verifier": MockProvider("verifier"),
        "recon": MockContractInterpreter("recon", contracts),
        "nuclei": MockContractInterpreter("nuclei", contracts),
        "specialist": MockContractInterpreter("specialist", contracts),
    }


def _wire(services, case_id, *, contracts, runner=None, manifest=None, run_id="test-nuclei-24917"):
    """Coordinator over the replay adapter + the flag-gated nuclei route."""
    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    knowledge = services.knowledge.get(cve_id)
    manifest = manifest or RawManifest(run_id, repo_root=REPO)
    adapter = NucleiReplayAdapter(
        services.replay,
        bridge=services.bridge,
        runner=runner,
        contracts=contracts,
        manifest=manifest,
        knowledge=services.knowledge,
    )
    request = services.bridge.assessment_request(
        assessment_id,
        allowed_paths=adapter.allowed_paths_for(cve_id, knowledge),
        catalog_version=DEFAULT_CATALOG_VERSION,
        access_model="U",
    )
    ledger = Ledger(run_id)
    # addendum A4: the nuclei dependency groups are gated by the feature flag, so
    # an OFF run sees exactly the fix-v1 annotation map.
    groups = gate_check_groups(
        services.evidence.dependencies_doc.get("check_groups") or {},
        enabled=nuclei_enabled(),
    )
    coordinator = Coordinator(
        request=request,
        knowledge=knowledge,
        ledger=ledger,
        providers=_providers(contracts),
        executor=Executor(request, adapter, run_id, mode="offline"),
        replay_adapter=adapter,
        methods_ctx=services.ctx,
        bridge=services.bridge,
        worker_mode="evidence",
        source_dependency_groups=groups,
        b_deriver=b_from_version_claim,
        raw_manifest=manifest,
        evidence_contracts=contracts,
    )
    out = coordinator.run()
    return out, ledger, adapter, request, knowledge, manifest


def _observations(ledger, check_id=CHECK):
    return [Observation.from_dict(r["payload"]) for r in ledger.records
            if r["kind"] == "observation" and r["payload"].get("check_id") == check_id]


def _claims(ledger, check_id=CHECK):
    return [r["payload"] for r in ledger.records
            if r["kind"] == "claim" and (r["payload"].get("details") or {}).get("check_id") == check_id]


def _assertion_value(ledger, assertion="p_secret_login_configured"):
    """Latest assertion-record value (the scoped projection needs the scope key)."""
    value = None
    for record in ledger.records:
        if record["kind"] == "assertion" and record["payload"].get("assertion_id") == assertion:
            value = record["payload"].get("value")
    return value


@pytest.fixture()
def nuclei_on(monkeypatch):
    monkeypatch.setenv(NUCLEI_FLAG_ENV, "1")
    return True


@pytest.fixture()
def nuclei_off(monkeypatch):
    monkeypatch.delenv(NUCLEI_FLAG_ENV, raising=False)
    return False


# --------------------------------------------------------------------------- #
# 0. anchors, contract shape, flag
# --------------------------------------------------------------------------- #
def test_anchors_are_untouched():
    """Spec §10: the frozen artifacts keep their recorded sha256."""
    for relative, expected in ANCHORS.items():
        assert _sha256(REPO / relative) == expected, relative


def test_contract_transcribes_the_pinned_template():
    contracts = load_nuclei_contracts()
    check = contracts[CHECK]
    addition = contracts.probe_additions["CVE-2021-24917"][CHECK]

    # D-092 (chunk 2) extended the overlay to the 17 approved templates; this test
    # keeps pinning the 24917 entry itself, which must not drift.
    assert contracts.meta["version"] == "fusion-v2/evidence-contracts-nuclei-3"
    assert contracts.sha256 == _sha256(NUCLEI_CONTRACTS_PATH)
    assert CHECK in contracts
    assert addition["request"] == {
        "method": "GET", "path": "/wp-admin/options.php", "headers": ["Referer: something"],
    }
    assert addition["maps_to"] == "p_secret_login_configured"
    assert check["redirect"] == "evidence"
    assert check["false_when"] is None            # one-sided: no-match is never False
    assert check["otherwise"] == "Unknown"
    assert addition["validation_status"] == "verified"
    assert "V12" in addition["validation_note"]
    assert contracts.requires_body(CHECK) is False

    # the pins are the ones in experiments/methods/nuclei/pins.txt / case-meta.txt
    tool = addition["tool"]
    assert tool["template_id"] == TEMPLATE_ID
    assert tool["template_sha256"] == TEMPLATE_SHA256 == _sha256(DEFAULT_TEMPLATE_PATH)
    assert tool["binary_sha256"] == BINARY_SHA256
    template_text = DEFAULT_TEMPLATE_PATH.read_text(encoding="utf-8")
    assert "redirect_to=%2Fwp-admin%2Fsomething&reauth=1" in template_text
    assert "wp-login.php" in template_text


def test_contract_pattern_matches_only_the_affected_response(services, nuclei_on):
    contracts = load_nuclei_contracts()
    check = contracts[CHECK]
    bridge = services.bridge
    runner = FixtureNucleiRunner(bridge, manifest=RawManifest("probe", repo_root=REPO))

    def excerpt(case_id):
        return runner.run(assessment_id=bridge.assessment_id(case_id),
                          template_id=TEMPLATE_ID)

    vuln = excerpt(VULN)
    fixed = excerpt(FIXED)

    import re
    true_pattern = check["true_when"]["pattern"]
    assert re.search(true_pattern, vuln["excerpt"], re.MULTILINE)
    assert not re.search(true_pattern, fixed["excerpt"], re.MULTILINE)
    ambiguity = check["ambiguity_when"]["pattern"]
    assert not re.search(ambiguity, vuln["excerpt"], re.MULTILINE)
    assert not re.search(ambiguity, fixed["excerpt"], re.MULTILINE)
    # a 200 or a wp-login.php redirect is ambiguity, not a match
    assert re.search(ambiguity, "HTTP/1.1 200 OK\nContent-Type: text/html", re.MULTILINE)
    assert re.search(ambiguity, "HTTP/1.1 302 Found\nLocation: http://127.0.0.1/x/wp-login.php?x=1",
                     re.MULTILINE)


def test_flag_is_off_by_default(monkeypatch):
    from runtime.nuclei_runner import nuclei_enabled

    monkeypatch.delenv(NUCLEI_FLAG_ENV, raising=False)
    assert nuclei_enabled() is False
    monkeypatch.setenv(NUCLEI_FLAG_ENV, "0")
    assert nuclei_enabled() is False
    monkeypatch.setenv(NUCLEI_FLAG_ENV, "on")
    assert nuclei_enabled() is True


def test_flag_off_returns_the_base_contracts_untouched(services, nuclei_off):
    base = services.live_contracts
    assert with_nuclei_contracts(base) is base
    assert CHECK not in base


# --------------------------------------------------------------------------- #
# 10. flag OFF -> no nuclei task, fix-v1 behaviour unchanged
# --------------------------------------------------------------------------- #
def test_flag_off_creates_no_nuclei_task_and_keeps_fix_v1_behaviour(services, nuclei_off):
    overlay = _overlay()
    merged_off = with_nuclei_contracts(services.live_contracts, overlay=overlay)  # flag OFF -> base
    assert merged_off is services.live_contracts

    # even if a caller forces the overlay in, the load-side gate drops nuclei_*
    merged_forced = with_nuclei_contracts(services.live_contracts, overlay=overlay, enabled=True)
    out, ledger, adapter, *_ = _wire(services, VULN, contracts=merged_forced, run_id="run-off")
    assert all(obs.check_id != CHECK for obs in _observations(ledger))
    assert _claims(ledger) == []
    assert adapter.nuclei_records() == []

    # ... and the task/claim sequence is the one the frozen fix-v1 path produces
    baseline, baseline_ledger, *_ = _wire(services, VULN, contracts={}, run_id="run-off-base")
    def signature(led):
        return [
            (r["kind"], (r["payload"].get("check_id") or ""),
             r["payload"].get("execution_status"),
             r["payload"].get("assertion_id"), r["payload"].get("value"),
             r["payload"].get("acceptance"))
            for r in led.records if r["kind"] in ("task", "observation", "claim")
        ]
    assert signature(ledger) == signature(baseline_ledger)
    assert out.decision.prediction == baseline.decision.prediction


# --------------------------------------------------------------------------- #
# 1. dispatch -> observation with provenance
# --------------------------------------------------------------------------- #
def test_dispatch_reaches_a_nuclei_observation_with_provenance(services, nuclei_on):
    contracts = with_nuclei_contracts(services.live_contracts, overlay=_overlay(), enabled=True)
    out, ledger, adapter, request, knowledge, manifest = _wire(services, VULN, contracts=contracts)

    observations = _observations(ledger)
    assert len(observations) == 1
    observation = observations[0]
    assert observation.execution_status == "ok"
    assert observation.check_id == CHECK
    assert observation.tool == "nuclei"
    assert observation.tool_version == "v3.11.1"
    assert observation.acquisition_mode == "replay"
    assert observation.result["condition_id"] == "p_secret_login_configured"
    assert observation.result["probe_id"] == CHECK
    # the adapter never decides the predicate
    assert observation.result["predicate_value"] is None

    provenance = observation.result["nuclei"]
    assert provenance["template_id"] == TEMPLATE_ID
    assert provenance["template_sha256"] == TEMPLATE_SHA256
    assert provenance["binary_sha256"] == BINARY_SHA256
    assert provenance["matcher_status"] is True
    assert provenance["matcher_branch"] == "dsl:pass,word:pass"
    assert provenance["argv"] is None            # fixture runner: no subprocess
    assert provenance["is_live"] is False
    assert "Referer: something" in provenance["request"]

    # redaction + no-follow (spec §5)
    assert observation.result["redirect_followed"] is False
    assert observation.result["redirect_status"] == 302
    assert observation.result["redirect_target_origin"] == "http://127.0.0.1:8830"
    assert "redirect_to=%2Fwp-admin%2Fsomething&reauth=1" in observation.result["excerpt"]
    assert "rqsecret" not in observation.result["excerpt"]
    assert "rqsecret" not in json.dumps(observation.to_dict())

    # raw ref/hash traceable through the run manifest (discover the dump name so
    # the assertion also holds on a native Windows checkout, where ':' appears
    # as U+F03A)
    dump_path = next((SCANS_DIR / VULN / "rr" / "http").glob("*.txt"))
    expected_ref = str(dump_path.relative_to(REPO))
    assert observation.artifact_refs == [expected_ref]
    raw_sha = _sha256(dump_path)
    assert observation.artifact_hashes == [raw_sha]
    assert observation.result["raw_sha256"] == raw_sha
    assert manifest.verify(observation.artifact_refs[0], raw_sha)

    # the whole fixture triple is registered as evidence
    fixture_files = {Path(item["path"]).name: item["sha256"] for item in provenance["fixture_files"]}
    assert set(fixture_files) == {dump_path.name, "nuclei.jsonl", "case-meta.txt"}
    assert fixture_files["nuclei.jsonl"] == _sha256(SCANS_DIR / VULN / "nuclei.jsonl")
    assert fixture_files["case-meta.txt"] == _sha256(SCANS_DIR / VULN / "case-meta.txt")

    # the observation excerpt is bound to the recorded excerpt entry
    excerpt_entries = [e for e in manifest.excerpts if e.get("check_id") is None]
    assert any(e["excerpt_sha256"] == observation.result["excerpt_sha256"] for e in excerpt_entries)


# --------------------------------------------------------------------------- #
# 2. matcher hit -> claim True
# --------------------------------------------------------------------------- #
def test_match_yields_an_accepted_true_claim(services, nuclei_on):
    contracts = with_nuclei_contracts(services.live_contracts, overlay=_overlay(), enabled=True)
    out, ledger, *_ = _wire(services, VULN, contracts=contracts)

    claims = _claims(ledger)
    assert len(claims) == 1
    claim = claims[0]
    assert claim["assertion_id"] == "p_secret_login_configured"
    assert claim["value"] == "True"
    assert claim["acceptance"] == "accepted"

    verification = claim["details"]["verification"]
    assert verification["checks"]["g7"] == "verified"
    assert verification["checks"]["hash"] == "ok"
    assert verification["checks"]["contract"][0]["true_match"] is True
    assert verification["checks"]["contract"][0]["false_match"] is False
    assert verification["checks"]["dependency"]["group"] == "same-surface:wps_hide_login_redirect"

    # the assertion is decided by the accepted claim.  B (build/version) and the
    # run verdict come from the recon version evidence, which is outside this
    # adapter's scope (spec §7.2 is a claim-level acceptance).
    assert _assertion_value(ledger) == "True"


def test_match_is_bound_to_the_excerpt_it_cites(services, nuclei_on):
    contracts = with_nuclei_contracts(services.live_contracts, overlay=_overlay(), enabled=True)
    _, ledger, adapter, request, knowledge, manifest = _wire(services, VULN, contracts=contracts)
    observation = _observations(ledger)[0]
    claim = _claims(ledger)[0]

    # a claim that cites a different excerpt hash is not bound to this evidence
    tampered = Claim(
        claim_id="claim-tampered", run_id=claim["run_id"], assessment_id=claim["assessment_id"],
        assertion_id="p_secret_login_configured", value="True",
        evidence_refs=[observation.observation_id], source_group="test",
        scope=dict(claim["scope"]), acceptance="pending", reason="test",
        details={"check_id": CHECK, "excerpt_sha256": "0" * 64},
    )
    decided = claims_rules.accept(
        tampered, knowledge=knowledge, request=request,
        observations={observation.observation_id: observation},
        raw_manifest=manifest, evidence_contracts=contracts,
    )
    assert decided.acceptance == "rejected"
    assert "excerpt" in decided.reason


# --------------------------------------------------------------------------- #
# 3. no-match -> observation kept, claim Unknown (never False)
# --------------------------------------------------------------------------- #
def test_no_match_keeps_the_raw_response_and_claims_unknown(services, nuclei_on):
    contracts = with_nuclei_contracts(services.live_contracts, overlay=_overlay(), enabled=True)
    out, ledger, adapter, request, knowledge, manifest = _wire(services, FIXED, contracts=contracts)

    observations = _observations(ledger)
    assert len(observations) == 1
    observation = observations[0]
    # a scanner that ran and did not match is an observation WITH evidence
    assert observation.execution_status == "ok"
    assert observation.artifact_refs and observation.artifact_hashes
    assert manifest.verify(observation.artifact_refs[0], observation.artifact_hashes[0])
    assert observation.result["nuclei"]["matcher_status"] is False
    assert observation.result["nuclei"]["matcher_branch"] == "dsl:pass,word:fail"
    assert "HTTP/1.1 302" in observation.result["excerpt"]
    assert "?404" in observation.result["excerpt"]
    assert observation.result["redirect_followed"] is False
    assert observation.result["redirect_status"] == 302
    assert observation.result["predicate_value"] is None

    claims = _claims(ledger)
    assert len(claims) == 1
    claim = claims[0]
    assert claim["value"] == "Unknown"
    assert claim["value"] != "False"
    assert claim["acceptance"] == "accepted"
    assert "accepted abstention" in claim["reason"]
    # the assertion is not turned into a False by the absence of a matcher hit
    assert _assertion_value(ledger) != "False"


# --------------------------------------------------------------------------- #
# 4. G7 pending -> observation stored, claim blocked
# --------------------------------------------------------------------------- #
def test_g7_pending_blocks_the_claim_but_keeps_the_observation(services, nuclei_on):
    contracts = with_nuclei_contracts(services.live_contracts, overlay=_overlay("pending"), enabled=True)
    out, ledger, *_ = _wire(services, VULN, contracts=contracts)

    observations = _observations(ledger)
    assert len(observations) == 1 and observations[0].execution_status == "ok"

    claim = _claims(ledger)[0]
    assert claim["value"] == "Unknown"          # not True / not False
    assert claim["acceptance"] == "pending"
    verification = claim["details"]["verification"]
    assert verification["checks"]["g7"] == "not-verified"
    assert "G7" in verification["reason"]
    # the surface rule never promotes a pending probe to a verdict
    assert out.decision.prediction != "Applicable"


# --------------------------------------------------------------------------- #
# 5. wrong hash -> rejected
# --------------------------------------------------------------------------- #
def test_wrong_artifact_hash_is_rejected(services, nuclei_on):
    contracts = with_nuclei_contracts(services.live_contracts, overlay=_overlay(), enabled=True)
    out, ledger, adapter, request, knowledge, manifest = _wire(services, VULN, contracts=contracts)
    claim = _claims(ledger)[0]
    observation = _observations(ledger)[0]

    # the observation claims a digest that is not the raw artifact's digest
    tampered = Observation.from_dict({**observation.to_dict(), "artifact_hashes": ["0" * 64]})
    decided = claims_rules.accept(
        Claim(
            claim_id="claim-hash", run_id=tampered.run_id, assessment_id=tampered.assessment_id,
            assertion_id="p_secret_login_configured", value="True",
            evidence_refs=[tampered.observation_id], source_group="test",
            scope=dict(claim["scope"]), acceptance="pending", reason="test",
            details={"check_id": CHECK,
                     "excerpt_sha256": observation.result["excerpt_sha256"]},
        ),
        knowledge=knowledge, request=request,
        observations={tampered.observation_id: tampered},
        raw_manifest=manifest, evidence_contracts=contracts,
    )
    assert decided.acceptance == "rejected"
    assert "hash" in decided.reason


# --------------------------------------------------------------------------- #
# 6. wrong scope -> rejected
# --------------------------------------------------------------------------- #
def test_scope_mismatch_is_rejected(services, nuclei_on):
    contracts = with_nuclei_contracts(services.live_contracts, overlay=_overlay(), enabled=True)
    _, ledger, adapter, request, knowledge, manifest = _wire(services, VULN, contracts=contracts)
    observation = _observations(ledger)[0]
    claim = _claims(ledger)[0]

    wrong_scope = dict(claim["scope"])
    wrong_scope["cve_id"] = "CVE-2024-10924"      # another CVE's evidence namespace
    decided = claims_rules.accept(
        Claim(
            claim_id="claim-scope", run_id=observation.run_id,
            assessment_id=observation.assessment_id,
            assertion_id="p_secret_login_configured", value="True",
            evidence_refs=[observation.observation_id], source_group="test",
            scope=wrong_scope, acceptance="pending", reason="test",
            details={"check_id": CHECK,
                     "excerpt_sha256": observation.result["excerpt_sha256"]},
        ),
        knowledge=knowledge, request=request,
        observations={observation.observation_id: observation},
        raw_manifest=manifest, evidence_contracts=contracts,
    )
    assert decided.acceptance == "rejected"
    assert "scope mismatch" in decided.reason


# --------------------------------------------------------------------------- #
# 7. runner error -> tool_error -> Unknown
# --------------------------------------------------------------------------- #
class _BoomRunner:
    name = "nuclei-boom"
    is_live = False

    def __init__(self, message="fixture unreadable"):
        self.message = message

    def run(self, target_url=None, template_id=None, assessment_id=None):
        raise NucleiRunnerError(self.message)


def test_runner_error_is_a_tool_error_and_the_claim_stays_unknown(services, nuclei_on):
    contracts = with_nuclei_contracts(services.live_contracts, overlay=_overlay(), enabled=True)
    out, ledger, adapter, *_ = _wire(services, VULN, contracts=contracts, runner=_BoomRunner())

    observations = _observations(ledger)
    assert len(observations) == 1
    observation = observations[0]
    assert observation.execution_status == "tool_error"
    assert observation.result["predicate_value"] is None

    claims = _claims(ledger)
    assert claims, "the worker still produces an abstention claim"
    assert claims[0]["value"] == "Unknown"
    assert claims[0]["value"] != "False"
    assert claims[0]["acceptance"] in ("partial", "pending")
    assert adapter.failures() and adapter.failures()[0]["check_id"] == CHECK
    assert out.decision.prediction != "Applicable"


# --------------------------------------------------------------------------- #
# 8. wrong response shape -> Unknown, no crash
# --------------------------------------------------------------------------- #
def test_response_without_the_redirect_shape_is_unknown(services, nuclei_on, tmp_path):
    scans = tmp_path / "scans"
    shutil.copytree(SCANS_DIR / FIXED, scans / FIXED)
    dump = next((scans / FIXED / "rr" / "http").glob("*.txt"))
    dump.write_text(
        "[CVE-2021-24917] Dumped HTTP request for http://127.0.0.1:8831/wp-admin/options.php\n"
        "\n\nGET /wp-admin/options.php HTTP/1.1\r\nHost: 127.0.0.1:8831\r\nReferer: something\r\n\r\n\n"
        "[CVE-2021-24917] Dumped HTTP response http://127.0.0.1:8831/wp-admin/options.php\n"
        "\n\nHTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-8\r\n"
        "Server: Apache/2.4.54 (Debian)\r\nContent-Length: 0\r\n\r\n\n",
        encoding="utf-8",
    )
    contracts = with_nuclei_contracts(services.live_contracts, overlay=_overlay(), enabled=True)
    manifest = RawManifest("run-shape", repo_root=REPO)
    runner = FixtureNucleiRunner(services.bridge, scans_dir=scans, manifest=manifest)
    out, ledger, *_ = _wire(services, FIXED, contracts=contracts, runner=runner, manifest=manifest,
                            run_id="run-shape")

    observation = _observations(ledger)[0]
    assert observation.execution_status == "ok"
    assert observation.result["nuclei"]["matcher_status"] is False
    assert observation.result["redirect_followed"] is None      # 200 is not a redirect
    assert observation.result["redirect_status"] is None
    assert observation.result["predicate_value"] is None

    claim = _claims(ledger)[0]
    assert claim["value"] == "Unknown"
    assert out.decision.prediction != "Applicable"


# --------------------------------------------------------------------------- #
# 9. 23752 duplicate evidence -> recorded as non-independent, no inflation
# --------------------------------------------------------------------------- #
def _obs(request, cve_id, *, check_id, digest, predicate=True, excerpt=None):
    return Observation(
        observation_id=f"obs-{check_id}", run_id="run-dup", assessment_id=request.assessment_id,
        task_id=f"task-{check_id}", target_id=request.target_id, component="WP plugin WPS Hide Login",
        cve_id=cve_id, actor_scope=request.actor_scope, timestamp="2026-11-06T00:00:00Z",
        tool="nuclei" if check_id == CHECK else "replay", tool_version="v3.11.1",
        check_id=check_id, execution_status="ok", artifact_refs=["experiments/methods/nuclei/"
                                                                "scans-v12/CVE-2021-24917__vuln/"
                                                                "rr/http/x.txt"],
        artifact_hashes=[digest], acquisition_mode="replay",
        result={"condition_id": "p_secret_login_configured", "predicate_value": predicate,
                "excerpt": excerpt, "excerpt_sha256": "e" * 64 if excerpt else None},
    )


def _claim(request, cve_id, *, check_id, refs, claim_id, value="True"):
    return Claim(
        claim_id=claim_id, run_id="run-dup", assessment_id=request.assessment_id,
        assertion_id="p_secret_login_configured", value=value, evidence_refs=refs,
        source_group="test",
        scope={"assessment_id": request.assessment_id, "target_id": request.target_id,
               "cve_id": cve_id, "access_model": request.access_model,
               "actor_scope": request.actor_scope},
        acceptance="pending", reason="test", details={"check_id": check_id},
    )


def test_same_surface_group_is_recorded_and_not_counted_twice(services):
    case_id = VULN
    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    knowledge = services.knowledge.get(cve_id)
    request = services.bridge.assessment_request(assessment_id, allowed_paths=["/"])
    contracts = with_nuclei_contracts(services.live_contracts, overlay=_overlay(), enabled=True)
    groups = gate_check_groups(
        services.evidence.dependencies_doc.get("check_groups") or {}, enabled=True,
    )
    assert groups[CHECK] == groups["probe_secret_login_redirect"] == \
        "same-surface:wps_hide_login_redirect"

    nuclei_obs = _obs(request, cve_id, check_id=CHECK, digest="1" * 64)
    probe_obs = _obs(request, cve_id, check_id="probe_secret_login_redirect", digest="2" * 64)
    observations = {nuclei_obs.observation_id: nuclei_obs, probe_obs.observation_id: probe_obs}

    first = claims_rules.accept(
        _claim(request, cve_id, check_id=CHECK, refs=[nuclei_obs.observation_id], claim_id="claim-1"),
        knowledge=knowledge, request=request, observations=observations,
        artifact_verifier=lambda ref, digest: True, source_dependency_groups=groups,
        evidence_contracts=contracts,
    )
    assert first.acceptance == "accepted" and first.value == "True"
    assert first.details["verification"]["independent"] is True

    second = claims_rules.accept(
        _claim(request, cve_id, check_id="probe_secret_login_redirect",
               refs=[probe_obs.observation_id], claim_id="claim-2"),
        knowledge=knowledge, request=request, observations=observations,
        artifact_verifier=lambda ref, digest: True, source_dependency_groups=groups,
        existing_claims=[first.to_dict()],
        evidence_contracts=contracts,
    )
    # recorded, and NOT an independent second source
    assert second.details["verification"]["dependency_group"] == "same-surface:wps_hide_login_redirect"
    assert second.details["verification"]["independent"] is False
    assert second.acceptance == "accepted" and second.value == "True"


def test_the_same_raw_response_is_not_counted_twice(services):
    """The 23752 duplicate-control: one raw response, two checks, one observation."""
    assessment_id = services.bridge.assessment_id(VULN)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    knowledge = services.knowledge.get(cve_id)
    request = services.bridge.assessment_request(assessment_id, allowed_paths=["/"])
    contracts = with_nuclei_contracts(services.live_contracts, overlay=_overlay(), enabled=True)
    digest = "a" * 64

    first_obs = _obs(request, cve_id, check_id=CHECK, digest=digest)
    second_obs = _obs(request, cve_id, check_id="probe_secret_login_redirect", digest=digest)
    observations = {first_obs.observation_id: first_obs, second_obs.observation_id: second_obs}

    first = claims_rules.accept(
        _claim(request, cve_id, check_id=CHECK, refs=[first_obs.observation_id], claim_id="claim-a"),
        knowledge=knowledge, request=request, observations=observations,
        artifact_verifier=lambda ref, digest: True, evidence_contracts=contracts,
    )
    second = claims_rules.accept(
        _claim(request, cve_id, check_id="probe_secret_login_redirect",
               refs=[second_obs.observation_id], claim_id="claim-b"),
        knowledge=knowledge, request=request, observations=observations,
        artifact_verifier=lambda ref, digest: True,
        existing_claims=[first.to_dict()],
        evidence_contracts=contracts,
    )
    verification = second.details["verification"]
    assert verification["checks"]["duplicate_evidence"]["shared_artifact_sha256"] == [digest]
    assert verification["checks"]["duplicate_evidence"]["counted_once"] is True
    assert verification["independent"] is False
    # no source group is configured here: the duplicate is found on the artifact itself
    assert verification["checks"]["dependency"]["group"] is None
    # recorded only: neither value nor acceptance is inflated by the duplicate
    assert second.value == "True" and second.acceptance == "accepted"


# --------------------------------------------------------------------------- #
# §6 executor: a no_match/unavailable outcome keeps the raw ref it carries
# --------------------------------------------------------------------------- #
class _NoMatchAdapter:
    """Minimal adapter: an outcome that ran but did not match still has a raw ref."""

    acquisition_mode = "replay"
    is_live = False
    tool_name = "stub"
    tool_version = "0"

    def __init__(self, manifest, artifact_ref):
        self.manifest = manifest
        self.artifact_ref = artifact_ref

    def lookup(self, assessment_id, check_id):
        return {"status": "no_match", "records": [], "reason": "scanner ran, no match",
                "artifact_ref": self.artifact_ref}

    def artifact_sha256(self, ref):
        try:
            return self.manifest.sha256(ref, source="stub")
        except OSError:
            return None

    def verify_artifact(self, ref, expected_sha256):
        return self.manifest.verify(ref, expected_sha256, source="stub")


def _task(request, cve_id, *, check_id="probe_secret_login_redirect", params=None):
    from schemas import task_fingerprint

    target_state = {"target_id": request.target_id, "access_model": request.access_model,
                    "actor_scope": request.actor_scope}
    scope = claims_rules.scope_for(request, cve_id, target_state)
    scoped_params = params if params is not None else {"cve_id": cve_id, "method": "GET", "path": "/"}
    return Task(
        task_id="task-stub", role="nuclei", assertions=["p_secret_login_configured"],
        check_id=check_id, params=scoped_params,
        discriminating_question="does the scanner match?", why_useful="test",
        fingerprint=task_fingerprint("nuclei", check_id, scoped_params, target_state, scope),
        run_id="run-stub", assessment_id=request.assessment_id,
        target_state=target_state, scope=scope,
    )


def test_executor_keeps_the_raw_ref_of_a_no_match_outcome(services):
    assessment_id = services.bridge.assessment_id(VULN)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    request = services.bridge.assessment_request(assessment_id, allowed_paths=["/"])
    manifest = RawManifest("run-stub", repo_root=REPO)
    # discover the dump so the test is portable (':' vs U+F03A on Windows)
    dump_path = next((SCANS_DIR / FIXED / "rr" / "http").glob("*.txt"))
    ref = str(dump_path.relative_to(REPO))
    adapter = _NoMatchAdapter(manifest, ref)

    observations = Executor(request, adapter, "run-stub", mode="offline").run(_task(request, cve_id))

    assert len(observations) == 1
    observation = observations[0]
    assert observation.execution_status == "no_match"
    assert observation.artifact_refs == [ref]           # the raw response is not dropped
    assert observation.artifact_hashes == [manifest.sha256(ref, source="test")]
    assert observation.result["predicate_value"] is None
    observation.assert_valid()


def test_executor_no_match_without_a_ref_keeps_the_old_shape(services):
    assessment_id = services.bridge.assessment_id(VULN)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    request = services.bridge.assessment_request(assessment_id, allowed_paths=["/"])
    manifest = RawManifest("run-stub", repo_root=REPO)

    class _NoRef(_NoMatchAdapter):
        def lookup(self, assessment_id, check_id):
            return {"status": "no_match", "records": [], "reason": "no capture"}

    observations = Executor(request, _NoRef(manifest, None), "run-stub", mode="offline").run(
        _task(request, cve_id)
    )
    assert observations[0].execution_status == "no_match"
    assert observations[0].artifact_refs == []
    assert observations[0].artifact_hashes == []


# --------------------------------------------------------------------------- #
# §8 runner argv / policy (stub subprocess, no binary)
# --------------------------------------------------------------------------- #
def test_subprocess_argv_matches_the_pinned_scan():
    argv = build_argv(
        binary=Path("/home/labtest/nuclei-pinned/nuclei"),
        target_url="http://127.0.0.1:8830",
        template_path=DEFAULT_TEMPLATE_PATH,
        jsonl_out=Path("/tmp/r/nuclei.jsonl"),
        rr_dir=Path("/tmp/r/rr"),
    )
    assert argv[0] == "/home/labtest/nuclei-pinned/nuclei"
    assert argv[argv.index("-u") + 1] == "http://127.0.0.1:8830"
    assert argv[argv.index("-t") + 1] == str(DEFAULT_TEMPLATE_PATH)
    for flag in ("-jsonl", "-nc", "-duc", "-ni", "-nh", "-stats=false", "-sresp"):
        assert flag in argv
    assert argv[argv.index("-timeout") + 1] == "10"
    assert argv[argv.index("-retries") + 1] == "1"
    assert argv[argv.index("-rl") + 1] == "5"
    assert argv[argv.index("-srd") + 1] == "/tmp/r/rr"
    # never follow redirects; -t is always the selector (-id is only a filter)
    assert not any(item.startswith("-follow-redirects") for item in argv)
    assert "-id" not in argv

    policy = check_argv_policy(argv)
    assert policy["ok"] is True and policy["loopback"] is True
    assert policy["redirects_followed"] is False
    assert policy["templates"][0]["sha256"] == TEMPLATE_SHA256 == _sha256(DEFAULT_TEMPLATE_PATH)


def test_policy_rejects_non_loopback_targets():
    argv = build_argv(
        binary=Path("/home/labtest/nuclei-pinned/nuclei"),
        target_url="http://192.168.153.141:8830",
        template_path=DEFAULT_TEMPLATE_PATH,
        jsonl_out=Path("/tmp/r/nuclei.jsonl"),
        rr_dir=Path("/tmp/r/rr"),
    )
    with pytest.raises(NucleiPolicyError) as excinfo:
        check_argv_policy(argv)
    assert "not loopback" in str(excinfo.value)
    for target in ("http://example.com", "https://10.0.0.5:8443"):
        bad = build_argv(binary=Path("nuclei"), target_url=target,
                         template_path=DEFAULT_TEMPLATE_PATH,
                         jsonl_out=Path("/tmp/r/nuclei.jsonl"), rr_dir=Path("/tmp/r/rr"))
        with pytest.raises(NucleiPolicyError):
            check_argv_policy(bad)


def test_policy_rejects_redirect_following():
    argv = build_argv(
        binary=Path("nuclei"), target_url="http://127.0.0.1:8830",
        template_path=DEFAULT_TEMPLATE_PATH,
        jsonl_out=Path("/tmp/r/nuclei.jsonl"), rr_dir=Path("/tmp/r/rr"),
    ) + ["-follow-redirects"]
    with pytest.raises(NucleiPolicyError) as excinfo:
        check_argv_policy(argv)
    assert "redirect" in str(excinfo.value).lower()


def test_policy_rejects_an_id_only_template_selection():
    """``-id`` is a filter over a template set; it can never be the selector."""
    with pytest.raises(NucleiPolicyError):
        check_argv_policy(["nuclei", "-u", "http://127.0.0.1:8830", "-id", TEMPLATE_ID, "-jsonl"])
    with pytest.raises(NucleiPolicyError):
        check_argv_policy(["nuclei", "-u", "http://127.0.0.1:8830", "-t", "/nope/missing.yaml"])


def test_policy_rejects_a_template_that_does_not_match_the_pin(tmp_path):
    other = tmp_path / "other.yaml"
    other.write_text("id: CVE-9999-9999\n", encoding="utf-8")
    argv = build_argv(binary=Path("nuclei"), target_url="http://127.0.0.1:8830",
                      template_path=other, jsonl_out=Path("/tmp/r/nuclei.jsonl"),
                      rr_dir=Path("/tmp/r/rr"))
    with pytest.raises(NucleiPolicyError) as excinfo:
        check_argv_policy(argv)
    assert "does not match the pin" in str(excinfo.value)


def test_subprocess_runner_parses_a_stubbed_run(services, tmp_path):
    """The real runner's argv/parse path with a fake ``subprocess.run`` — no binary."""
    from runtime.nuclei_runner import SubprocessNucleiRunner

    calls = {}

    class _Completed:
        returncode = 0

    # The saved fixture dump carries a ':' in its name on Linux (U+F03A on a
    # native Windows checkout), so discover it by glob and copy it to a
    # portable destination name (addendum A5).
    source_dump = next((SCANS_DIR / VULN / "rr" / "http").glob("*.txt"))
    portable_name = source_dump.name.replace(":", "_")

    def fake_subprocess(argv, **kwargs):
        calls["argv"] = argv
        out = Path(argv[argv.index("-o") + 1])
        rr_dir = Path(argv[argv.index("-srd") + 1]) / "http"
        rr_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source_dump, rr_dir / portable_name)
        shutil.copyfile(SCANS_DIR / VULN / "nuclei.jsonl", out)
        return _Completed()

    manifest = RawManifest("run-stub-subprocess", repo_root=REPO)
    runner = SubprocessNucleiRunner(
        services.bridge, manifest=manifest, template_path=DEFAULT_TEMPLATE_PATH,
        subprocess_runner=fake_subprocess, workdir=tmp_path,
        # a stand-in binary is used here; the pin check is exercised separately
        verify_binary=False,
    )
    finding = runner.run("http://127.0.0.1:8830", assessment_id=None)

    argv = calls["argv"]
    assert argv[argv.index("-u") + 1] == "http://127.0.0.1:8830"
    assert argv[argv.index("-t") + 1] == str(DEFAULT_TEMPLATE_PATH)
    assert not any(item.startswith("-follow-redirects") for item in argv)
    assert finding["matcher_status"] is True
    assert finding["response_status"] == 302
    assert "rqsecret" not in finding["location"]
    assert finding["is_live"] is True
    assert finding["binary_sha256"] == BINARY_SHA256
    assert finding["evidence_inconsistent"] is False
    assert finding["response_complete"] is True


def test_subprocess_runner_refuses_a_binary_that_does_not_match_the_pin(tmp_path):
    from runtime.nuclei_runner import SubprocessNucleiRunner

    fake_binary = tmp_path / "nuclei"
    fake_binary.write_bytes(b"not the pinned binary")
    runner = SubprocessNucleiRunner(
        None, binary=fake_binary, template_path=DEFAULT_TEMPLATE_PATH, workdir=tmp_path,
    )
    with pytest.raises(NucleiPolicyError) as excinfo:
        runner.run("http://127.0.0.1:8830")
    assert "does not match the pin" in str(excinfo.value)


# --------------------------------------------------------------------------- #
# Addendum A1 (2026-11-06) — URL parsing / origin pinning regressions
# --------------------------------------------------------------------------- #
def _argv_for_target(target: str) -> list:
    return build_argv(
        binary=Path("nuclei"), target_url=target, template_path=DEFAULT_TEMPLATE_PATH,
        jsonl_out=Path("/tmp/r/nuclei.jsonl"), rr_dir=Path("/tmp/r/rr"),
    )


def test_policy_rejects_a_userinfo_bypass():
    """The old ``split(":")[0]`` saw ``127.0.0.1`` and let ``evil.invalid`` through."""
    for target in (
        "http://127.0.0.1:8830@evil.invalid/wp-admin/options.php",
        "http://127.0.0.1@evil.invalid/",
        "http://user:pw@127.0.0.1:8830/",
    ):
        with pytest.raises(NucleiPolicyError) as excinfo:
            check_argv_policy(_argv_for_target(target))
        assert "userinfo" in str(excinfo.value)


def test_policy_binds_scheme_host_and_port_to_the_configured_origin():
    policy = check_argv_policy(
        _argv_for_target("http://127.0.0.1:8830"),
        allowed_origin="http://127.0.0.1:8830",
    )
    assert policy["target_origin"] == policy["allowed_origin"] == "http://127.0.0.1:8830"
    for target in ("http://127.0.0.1:8831", "https://127.0.0.1:8830"):
        with pytest.raises(NucleiPolicyError) as excinfo:
            check_argv_policy(_argv_for_target(target), allowed_origin="http://127.0.0.1:8830")
        assert "configured lab origin" in str(excinfo.value)


def test_policy_rejects_ambiguous_targets():
    for target in (
        "127.0.0.1:8830",                      # no scheme
        "http:///x",                           # empty hostname
        "http://::1:8830/",                    # unbracketed IPv6 -> ambiguous
        "http://127.0.0.1:8830/%2e%2e/evil",   # path escapes the origin
        " http://127.0.0.1:8830",              # surrounding whitespace
        "http://127.0.0.1:8830/\\evil",        # backslash ambiguity
    ):
        with pytest.raises(NucleiPolicyError):
            check_argv_policy(_argv_for_target(target))


def test_policy_rejects_proxy_or_config_egress_flags():
    base = _argv_for_target("http://127.0.0.1:8830")
    for extra, token in ((["-proxy", "http://10.0.0.1:8080"], "proxy"),
                         (["-config", "/etc/nuclei.yaml"], "config")):
        with pytest.raises(NucleiPolicyError) as excinfo:
            check_argv_policy(base + extra)
        assert token in str(excinfo.value)


# --------------------------------------------------------------------------- #
# Addendum A2 (2026-11-06) — per-attempt output + fail-closed parsing
# --------------------------------------------------------------------------- #
class _StubCompleted:
    def __init__(self, returncode: int = 0):
        self.returncode = returncode


def _copy_dump(argv, case_id: str) -> Path:
    rr_dir = Path(argv[argv.index("-srd") + 1]) / "http"
    rr_dir.mkdir(parents=True, exist_ok=True)
    source = next((SCANS_DIR / case_id / "rr" / "http").glob("*.txt"))
    destination = rr_dir / source.name.replace(":", "_")   # portable name (A5)
    shutil.copyfile(source, destination)
    return destination


def _write_jsonl(argv, text: str) -> None:
    out = Path(argv[argv.index("-o") + 1])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")


def _stub_subprocess_runner(services, tmp_path, fake, *, run_id="run-stub", **kwargs):
    from runtime.nuclei_runner import SubprocessNucleiRunner

    manifest = kwargs.pop("manifest", None) or RawManifest(run_id, repo_root=REPO)
    return SubprocessNucleiRunner(
        services.bridge, manifest=manifest, template_path=DEFAULT_TEMPLATE_PATH,
        subprocess_runner=fake, workdir=tmp_path, verify_binary=False, run_id=run_id,
        **kwargs,
    )


def test_subprocess_runner_uses_a_fresh_attempt_directory_per_run(services, tmp_path):
    def fake(argv, **kwargs):
        _copy_dump(argv, VULN)
        _write_jsonl(argv, (SCANS_DIR / VULN / "nuclei.jsonl").read_text(encoding="utf-8"))
        return _StubCompleted(0)

    runner = _stub_subprocess_runner(services, tmp_path, fake)
    first = runner.run("http://127.0.0.1:8830")
    second = runner.run("http://127.0.0.1:8830")

    assert first["output_dir"] != second["output_dir"]
    assert Path(first["output_dir"]).name == "attempt-01"
    assert Path(second["output_dir"]).name == "attempt-02"
    assert Path(first["output_dir"]).is_dir() and Path(second["output_dir"]).is_dir()
    assert first["matcher_status"] is True and second["matcher_status"] is True
    # a retry gets its own capture; nothing is shared by a target hash
    for finding in (first, second):
        dumps = list((Path(finding["output_dir"]) / "rr" / "http").glob("*.txt"))
        assert len(dumps) == 1


def test_subprocess_runner_fails_closed_after_a_successful_attempt(services, tmp_path):
    """Review repro: attempt 1 matched, attempt 2 exits 2 and must not return attempt 1."""
    calls = {"n": 0}

    def fake(argv, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            _copy_dump(argv, VULN)
            _write_jsonl(argv, (SCANS_DIR / VULN / "nuclei.jsonl").read_text(encoding="utf-8"))
            return _StubCompleted(0)
        return _StubCompleted(2)

    runner = _stub_subprocess_runner(services, tmp_path, fake)
    first = runner.run("http://127.0.0.1:8830")
    assert first["matcher_status"] is True and first["raw_sha256"]
    with pytest.raises(NucleiRunnerError) as excinfo:
        runner.run("http://127.0.0.1:8830")
    assert "rc=2" in str(excinfo.value)


def test_subprocess_runner_errors_when_the_capture_is_missing(services, tmp_path):
    def fake(argv, **kwargs):
        _write_jsonl(argv, "")          # JSONL present, no rr/http dump
        return _StubCompleted(0)

    with pytest.raises(NucleiRunnerError) as excinfo:
        _stub_subprocess_runner(services, tmp_path, fake).run("http://127.0.0.1:8830")
    assert "no response dump" in str(excinfo.value)


def test_subprocess_runner_errors_when_jsonl_is_missing(services, tmp_path):
    def fake(argv, **kwargs):
        _copy_dump(argv, VULN)          # capture present, no -o output file
        return _StubCompleted(0)

    with pytest.raises(NucleiRunnerError) as excinfo:
        _stub_subprocess_runner(services, tmp_path, fake).run("http://127.0.0.1:8830")
    assert "missing" in str(excinfo.value)


def test_subprocess_runner_errors_on_malformed_jsonl(services, tmp_path):
    def fake(argv, **kwargs):
        _copy_dump(argv, VULN)
        _write_jsonl(argv, "{not-json\n")
        return _StubCompleted(0)

    with pytest.raises(NucleiRunnerError) as excinfo:
        _stub_subprocess_runner(services, tmp_path, fake).run("http://127.0.0.1:8830")
    assert "not JSON" in str(excinfo.value)


def test_subprocess_runner_records_a_raw_jsonl_mismatch(services, tmp_path):
    def fake(argv, **kwargs):
        _copy_dump(argv, VULN)          # raw response carries the matcher marker
        _write_jsonl(argv, "")          # but the JSONL says "no match"
        return _StubCompleted(0)

    finding = _stub_subprocess_runner(services, tmp_path, fake).run("http://127.0.0.1:8830")
    assert finding["matcher_status"] is False
    assert finding["evidence_inconsistent"] is True
    assert "disagree" in finding["evidence_inconsistency_reason"]


def test_subprocess_runner_rejects_jsonl_from_another_origin(services, tmp_path):
    def fake(argv, **kwargs):
        _copy_dump(argv, VULN)
        record = json.loads((SCANS_DIR / VULN / "nuclei.jsonl").read_text(encoding="utf-8"))
        record["matched-at"] = "http://127.0.0.1:9999/wp-admin/options.php"
        _write_jsonl(argv, json.dumps(record) + "\n")
        return _StubCompleted(0)

    with pytest.raises(NucleiRunnerError) as excinfo:
        _stub_subprocess_runner(services, tmp_path, fake).run("http://127.0.0.1:8830")
    assert "not on the scanned target origin" in str(excinfo.value)


def test_subprocess_runner_rejects_jsonl_for_another_template(services, tmp_path):
    def fake(argv, **kwargs):
        _copy_dump(argv, VULN)
        record = json.loads((SCANS_DIR / VULN / "nuclei.jsonl").read_text(encoding="utf-8"))
        record["template-id"] = "CVE-2024-10924"
        _write_jsonl(argv, json.dumps(record) + "\n")
        return _StubCompleted(0)

    with pytest.raises(NucleiRunnerError) as excinfo:
        _stub_subprocess_runner(services, tmp_path, fake).run("http://127.0.0.1:8830")
    assert "template-id" in str(excinfo.value)


# --------------------------------------------------------------------------- #
# Addendum A3 (2026-11-06) — missing output vs valid no-match; mismatch blocks
# --------------------------------------------------------------------------- #
def test_fixture_runner_treats_a_missing_jsonl_as_an_error(services, tmp_path):
    scans = tmp_path / "scans"
    shutil.copytree(SCANS_DIR / FIXED, scans / FIXED)
    (scans / FIXED / "nuclei.jsonl").unlink()
    runner = FixtureNucleiRunner(
        services.bridge, scans_dir=scans,
        manifest=RawManifest("run-missing-jsonl", repo_root=REPO),
    )
    with pytest.raises(NucleiRunnerError) as excinfo:
        runner.run(assessment_id=services.bridge.assessment_id(FIXED))
    assert "missing" in str(excinfo.value)


def test_fixture_runner_treats_an_empty_jsonl_as_a_valid_no_match(services):
    runner = FixtureNucleiRunner(
        services.bridge, manifest=RawManifest("run-empty-jsonl", repo_root=REPO),
    )
    finding = runner.run(assessment_id=services.bridge.assessment_id(FIXED))
    assert finding["matcher_status"] is False
    assert finding["evidence_inconsistent"] is False
    assert finding["raw_ref"] and finding["raw_sha256"]   # kept for audit


def test_raw_jsonl_mismatch_blocks_a_decisive_true_claim(services, nuclei_on, tmp_path):
    scans = tmp_path / "scans"
    shutil.copytree(SCANS_DIR / VULN, scans / VULN)
    (scans / VULN / "nuclei.jsonl").write_text("", encoding="utf-8")

    contracts = with_nuclei_contracts(services.live_contracts, overlay=_overlay(), enabled=True)
    manifest = RawManifest("run-mismatch", repo_root=REPO)
    runner = FixtureNucleiRunner(services.bridge, scans_dir=scans, manifest=manifest)
    out, ledger, *_ = _wire(
        services, VULN, contracts=contracts, runner=runner, manifest=manifest,
        run_id="run-mismatch",
    )

    observation = _observations(ledger)[0]
    assert observation.result["nuclei"]["matcher_status"] is False
    assert observation.result["nuclei"]["evidence_inconsistent"] is True

    claim = _claims(ledger)[0]
    assert claim["value"] == "Unknown"          # the excerpt matched true_when, but
    assert claim["acceptance"] == "partial"      # the evidence channels disagree
    assert "nuclei evidence" in claim["reason"]
    assert _assertion_value(ledger) != "True"


def test_no_match_observation_cannot_support_a_decisive_false_claim(services, nuclei_on):
    contracts = with_nuclei_contracts(services.live_contracts, overlay=_overlay(), enabled=True)
    _, ledger, adapter, request, knowledge, manifest = _wire(services, FIXED, contracts=contracts)
    observation = _observations(ledger)[0]
    claim = _claims(ledger)[0]

    decided = claims_rules.accept(
        Claim(
            claim_id="claim-false", run_id=claim["run_id"],
            assessment_id=claim["assessment_id"],
            assertion_id="p_secret_login_configured", value="False",
            evidence_refs=[observation.observation_id], source_group="test",
            scope=dict(claim["scope"]), acceptance="pending", reason="test",
            details={"check_id": CHECK},
        ),
        knowledge=knowledge, request=request,
        observations={observation.observation_id: observation},
        raw_manifest=manifest, evidence_contracts=contracts,
    )
    assert decided.acceptance == "partial"
    assert decided.value == "Unknown"
    assert "nuclei evidence" in decided.reason


# --------------------------------------------------------------------------- #
# Addendum A4 (2026-11-06) — overlay untouched + flag-gated provenance
# --------------------------------------------------------------------------- #
def test_nuclei_overlay_file_is_the_d092_amendment():
    """D-092 (2026-11-15) amended the overlay deliberately: 17 approved checks.

    The pre-D-092 hash (``27029d9e…``) belongs to the single-check overlay; the
    frozen 24917 entry is unchanged inside the new document, which the check above
    verifies field by field.  D-094 (2026-11-17) tightened
    ``nuclei_2020_25213.true_when`` in both locations and moved that probe's G7
    ``validation_status`` from ``verified`` to ``pending`` (the old capture was a
    failed upload), so the pinned hash moved again; every other check is untouched.
    D-103 (2026-11-20) moved ``nuclei_2023_6553`` from the reachability assertion to
    ``impact_confirmed`` on the derived impact artifact (one hard-coded ``id``), so
    the pinned hash moved again; every other check is untouched.
    D-104 (2026-11-22) promoted ``probe_additions.CVE-2023-6553.nuclei_2023_6553``
    ``validation_status`` pending -> verified on the measured control pair, so the
    pinned hash moved once more; every other check/status is untouched.
    D-109 (2026-11-24) made ``nuclei_2019_6340`` (check + probe addition) pin the
    DERIVED hal_json artifact: same POST path/body/matcher, plus the two format
    headers (Content-Type/Accept: application/hal+json).  The pinned hash moved
    again; every other check is untouched.
    """
    assert _sha256(NUCLEI_CONTRACTS_PATH) == \
        "70d157b73b2b9451dbc693a91286bc9fee63e57c004babf8cb74aa4662e94cf0"


def test_nuclei_dependency_groups_are_gated_by_the_flag():
    path = FUSION_ROOT / "config" / "source-dependencies.json"
    raw = json.loads(path.read_text(encoding="utf-8"))["check_groups"]
    off = gate_check_groups(raw, enabled=False, demo=False)
    on = gate_check_groups(raw, enabled=True)
    # Phase 16 added `wpscan_24917_version`, gated by its own demo flag; the
    # "every other key unchanged" assertion therefore turns both flags on.
    all_on = gate_check_groups(raw, enabled=True, demo=True)

    assert "nuclei_24917" not in off and "probe_secret_login_redirect" not in off
    assert on["nuclei_24917"] == on["probe_secret_login_redirect"] == \
        "same-surface:wps_hide_login_redirect"
    for key, value in raw.items():
        assert all_on[key] == value
        if key not in ("nuclei_24917", "probe_secret_login_redirect", "wpscan_24917_version"):
            assert off[key] == value


def _wire_fix_v1(services, case_id, *, run_id):
    """The pre-nuclei pipeline: bare replay adapter, no overlay, off groups."""
    from cli import _allowed_paths

    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    knowledge = services.knowledge.get(cve_id)
    manifest = RawManifest(run_id, repo_root=REPO)
    adapter = services.replay
    request = services.bridge.assessment_request(
        assessment_id, allowed_paths=_allowed_paths(knowledge),
        catalog_version=DEFAULT_CATALOG_VERSION, access_model="U",
    )
    ledger = Ledger(run_id)
    coordinator = Coordinator(
        request=request, knowledge=knowledge, ledger=ledger,
        providers=_providers({}),
        executor=Executor(request, adapter, run_id, mode="offline"),
        replay_adapter=adapter, methods_ctx=services.ctx, bridge=services.bridge,
        worker_mode="evidence",
        source_dependency_groups=gate_check_groups(
            services.evidence.dependencies_doc.get("check_groups") or {}, enabled=False,
        ),
        b_deriver=b_from_version_claim,
        raw_manifest=manifest, evidence_contracts={},
    )
    return coordinator.run(), ledger


def _ledger_essence(ledger):
    """Ledger records with volatile timestamps removed, for a full comparison."""
    def scrub(value):
        if isinstance(value, dict):
            return {key: scrub(item) for key, item in value.items()
                    if key not in ("timestamp", "recorded_at", "read_at_utc")}
        if isinstance(value, list):
            return [scrub(item) for item in value]
        return value
    return scrub(ledger.records)


def test_flag_off_ledger_is_byte_identical_to_fix_v1(services, nuclei_off):
    run_id = "run-fixv1-compare"
    off_out, off_ledger, *_ = _wire(services, VULN, contracts={}, run_id=run_id)
    base_out, base_ledger = _wire_fix_v1(services, VULN, run_id=run_id)

    assert _ledger_essence(off_ledger) == _ledger_essence(base_ledger)
    assert off_out.decision.prediction == base_out.decision.prediction


def test_subprocess_runner_scrubs_proxy_env_and_isolates_home(services, tmp_path, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://10.0.0.1:3128")
    monkeypatch.setenv("https_proxy", "http://10.0.0.1:3128")
    seen = {}

    def fake(argv, **kwargs):
        seen.update(kwargs.get("env") or {})
        _copy_dump(argv, VULN)
        _write_jsonl(argv, (SCANS_DIR / VULN / "nuclei.jsonl").read_text(encoding="utf-8"))
        return _StubCompleted(0)

    finding = _stub_subprocess_runner(services, tmp_path, fake).run("http://127.0.0.1:8830")
    assert "HTTP_PROXY" not in seen and "https_proxy" not in seen
    assert seen["HOME"] == str(Path(finding["output_dir"]) / "home")
    assert seen["XDG_CONFIG_HOME"] == str(Path(finding["output_dir"]) / "home" / ".config")


def test_subprocess_runner_errors_on_an_unparsable_dump(services, tmp_path):
    def fake(argv, **kwargs):
        rr_dir = Path(argv[argv.index("-srd") + 1]) / "http"
        rr_dir.mkdir(parents=True, exist_ok=True)
        (rr_dir / "dump.txt").write_text("not a nuclei rr dump", encoding="utf-8")
        _write_jsonl(argv, "")
        return _StubCompleted(0)

    with pytest.raises(NucleiRunnerError) as excinfo:
        _stub_subprocess_runner(services, tmp_path, fake).run("http://127.0.0.1:8830")
    assert "not parsable" in str(excinfo.value)
