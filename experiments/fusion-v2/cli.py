#!/usr/bin/env python3
"""Fusion v2 CLI (offline skeleton).

Commands
--------
``validate-config``
    No network.  Checks the 5-role provider config (per-role key env names, no
    fallback, no secret value in the YAML), the mapping hash, and that the
    schemas / public knowledge parse and validate.

``offline-replay``
    Runs the full coordinator loop with the deterministic ``MockProvider`` over
    the frozen replay corpus.  Writes the append-only ledger and the opaque
    decisions to ``runs/<run_id>/``.  No key, no network, no scanner, no metric.

``assess``
    Agentic assessment of one website URL + one CVE (D-075 spec
    ``fusion-v2-agentic-flow-2026-11-06``): Recon and the tool route (pinned
    nuclei template + passive WPScan) are candidates in the **normal coordinator
    loop** — the planner chooses the next check, each result is claimed by the
    worker and accepted by the verifier, and the frozen conclusion rule decides
    ``Applicable`` / ``Not Applicable`` / ``Unknown`` with a reason, evidence refs
    and (for ``Unknown``) the missing facts.  There is no scripted sequence.
    A real run needs ``--provider deepseek`` (default) and, for the native tools,
    ``--allow-native-tools`` on a loopback origin; ``--transport fake --tools auto``
    uses the offline fixture runners for tests.

``live``
    Live Arm U acquisition (spec ``fusion-v2-live-spec-2026-11-02``): one
    enforced HTTP request per check over the configured loopback targets, raw
    capture + hash + redacted excerpt, then the shared evidence worker/verifier
    and conclusion.  Offline verification uses ``--transport fake --provider
    mock``; the real ``--transport http`` path is not exercised in tests.

``demo``
    CVE-2021-24917 seminar demo (spec ``fusion-v2-demo-24917-spec-2026-11-06``):
    a **fixed scripted sequence** — recon -> WPScan -> nuclei -> verifier — with
    the real tools (``--target`` + ``--allow-native-tools``, lab scope required)
    or the offline pair (``--replay``: saved captures for recon/nuclei, a
    SIMULATED and clearly labelled WPScan fixture).  Only this subcommand loads
    the demo overlays/flags; the default configuration, benchmark and freeze are
    untouched.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import yaml

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
METHODS_DIR = REPO / "experiments" / "methods"
if str(METHODS_DIR) not in sys.path:
    sys.path.insert(0, str(METHODS_DIR))

import harness as v1_harness  # noqa: E402  (frozen input loader, read-only)

from adapters.benchmark import DEFAULT_CATALOG_VERSION, NEUTRAL_TARGET_URL, OpaqueBridge
from adapters.demo import (
    WpscanRoutingAdapter,
    load_demo_contracts,
    with_demo_contracts,
)
from adapters.evidence import EvidenceReplayAdapter, gate_check_groups
from adapters.knowledge import KnowledgeAdapter, MAPPING_SHA256
from adapters.live import LiveAdapter, load_excerpt_budgets, load_live_contracts
from adapters.nuclei import load_nuclei_contracts, with_nuclei_contracts
from adapters.replay import OBSERVATIONS_PATH, OBSERVATIONS_SHA256, ReplayAdapter
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter
from rules import conclusion as conclusion_rules
from provider.deepseek import (
    FORBIDDEN_FALLBACK_ENV, KEY_ENV_BY_ROLE, MODEL_ENV_BY_ROLE,
    ProviderError, resolve_role_providers, validate_deepseek_endpoint,
)
from runtime.coordinator import Coordinator, SCHEDULER_PARALLEL
from runtime.demo import DEMO_CVE, DEMO_SEQUENCE, demo_flags, run_demo_case, scripted_plan
from runtime.assess import (
    ASSESS_TOOL_FLAGS,
    WPSCAN_DECISION_POLICY,
    assessment_steps,
    build_missing,
    evidence_refs,
    nuclei_trace,
    tool_sequence,
    version_claims,
    wpscan_candidate_capability,
    wpscan_eligibility,
)
from runtime.env import autoload as _autoload_dotenv, default_env_paths, loaded_keys
from runtime.executor import Executor
from runtime.generation_funnel import (
    GENERATION_DISABLED_REASON,
    build_generation_funnel,
)
from runtime.ledger import Ledger, now_utc
from runtime.nuclei_catalog import build_nuclei_plan
from runtime.nuclei_runner import (
    BINARY_SHA256,
    FixtureNucleiRunner,
    NUCLEI_FLAG_ENV,
    NUCLEI_VERSION,
    TEMPLATE_ID,
    TEMPLATE_REL,
    TEMPLATE_SHA256,
    SubprocessNucleiRunner,
)
from runtime.policy import LOOPBACK_HOSTS, looks_like_secret, origin_of, redact
from runtime.raw_manifest import RawManifest
from runtime.skills import SkillSet
from runtime.template_draft import with_draft_contracts
from runtime.transport import FakeTransport, HttpTransport, load_fake_responses, stub_response
from runtime.wpscan_runner import (
    DEMO_FLAG_ENV,
    WPSCAN_BINARY,
    WPSCAN_VERSION_PIN,
    FixtureWpscanRunner,
    SubprocessWpscanRunner,
)
from schemas import (
    ACQUISITION_MODES,
    ACCEPTANCE_STATES,
    CLAIM_VALUES,
    EXECUTION_STATUSES,
    PREDICTIONS,
    ROLES,
    RUN_STATUSES,
    AssessmentRequest,
    Claim,
    CVEKnowledge,
    Decision,
    Observation,
    TargetProfile,
    Task,
    task_fingerprint,
)

# Load .env once at CLI entry (idempotent; real environment variables win).
_autoload_dotenv()

DEFAULT_CONFIG = HERE / "config" / "agents.example.yaml"
DEFAULT_RUNS = HERE / "runs"

#: Test-only injection point: a callable with the DeepseekProvider transport
#: signature.  None (production) uses the stdlib urllib transport.
_DEEPSEEK_TRANSPORT = None

#: Default pilot set = the 10 cases in the action catalog §6 (Arm U, loopback).
PILOT_CASES = (
    "CVE-2021-41773__weakened_249",
    "CVE-2021-41773__default_249",
    "CVE-2021-41773__fixed_251",
    "CVE-2024-10924__9_1_1_1_2fa_on",
    "CVE-2024-10924__9_1_1_1_2fa_off",
    "CVE-2024-10924__9_1_2_2fa_on_fixed",
    "CVE-2023-23752__4_2_7_default",
    "CVE-2023-23752__4_2_8_default_fixed",
    "CVE-2017-1001000__vuln",
    "CVE-2017-1001000__fixed",
)

#: Nominal probe count per pilot case (``notes/arm-u-live-pilot-plan-2026-11-01.md`` §2):
#: 3x1 (41773) + 3x2 (10924) + 2x2 (23752) + 2x2 (1001000) = 17 requests / 10 cases.
#: This is a *nominal* budget, not a promise: the coordinator may stop earlier or
#: issue a recheck, so the run reports the number of requests actually sent.
NOMINAL_REQUESTS_BY_CASE = {
    "CVE-2021-41773__weakened_249": 1,
    "CVE-2021-41773__default_249": 1,
    "CVE-2021-41773__fixed_251": 1,
    "CVE-2024-10924__9_1_1_1_2fa_on": 2,
    "CVE-2024-10924__9_1_1_1_2fa_off": 2,
    "CVE-2024-10924__9_1_2_2fa_on_fixed": 2,
    "CVE-2023-23752__4_2_7_default": 2,
    "CVE-2023-23752__4_2_8_default_fixed": 2,
    "CVE-2017-1001000__vuln": 2,
    "CVE-2017-1001000__fixed": 2,
}
NOMINAL_REQUESTS_NOTE = (
    "17 là danh nghĩa (đủ bảng 10 case pilot); coordinator có thể dừng sớm hoặc "
    "recheck, nên số request thực tế được báo riêng"
)


# --------------------------------------------------------------------------- #
# config validation (no network)
# --------------------------------------------------------------------------- #
def _walk_strings(value, path=""):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _walk_strings(item, f"{path}.{key}" if path else str(key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk_strings(item, f"{path}[{index}]")
    elif isinstance(value, str):
        yield path, value


def _check_config_document(doc: dict, environ) -> dict:
    errors = []
    warnings = []
    if not isinstance(doc, dict):
        return {"ok": False, "errors": ["config root must be a mapping"], "warnings": []}
    if doc.get("provider") != "deepseek":
        errors.append("provider must be 'deepseek'")
    base_url = doc.get("base_url")
    try:
        endpoint = validate_deepseek_endpoint(base_url)
        if endpoint["base_url"] == "https://api.deepseek.com/v1":
            warnings.append("base_url uses the /v1 alias; both / and /v1 are accepted DeepSeek endpoints")
    except ProviderError as exc:
        errors.append(redact(str(exc)))
    agents = doc.get("agents")
    if not isinstance(agents, dict):
        return {"ok": False, "errors": errors + ["agents must be a mapping"], "warnings": warnings}
    roles = set(agents)
    if roles != set(ROLES):
        errors.append(f"agents must define exactly the 5 roles {sorted(ROLES)}; got {sorted(roles)}")

    model_envs = []
    for role in sorted(roles & set(ROLES)):
        spec = agents.get(role) or {}
        if not isinstance(spec, dict):
            errors.append(f"agents.{role} must be a mapping")
            continue
        expected_key_env = KEY_ENV_BY_ROLE[role]
        if spec.get("key_env") != expected_key_env:
            errors.append(f"agents.{role}.key_env must be {expected_key_env!r} (no fallback variable)")
        model_env = spec.get("model_env")
        expected_model_env = MODEL_ENV_BY_ROLE[role]
        if not isinstance(model_env, str) or not model_env.startswith("FUSION_V2_"):
            errors.append(f"agents.{role}.model_env must be a FUSION_V2_* variable name")
        elif model_env != expected_model_env:
            errors.append(f"agents.{role}.model_env must be {expected_model_env!r}")
        else:
            model_envs.append(model_env)
        if not isinstance(spec.get("skill"), str) or not spec.get("skill"):
            errors.append(f"agents.{role}.skill must name the role skill document")
        if "model" in spec and (not isinstance(spec["model"], str) or not spec["model"].strip()):
            errors.append(f"agents.{role}.model must be a non-empty string when present")
        for key in spec:
            if key.lower() in ("api_key", "apikey", "key", "token", "secret", "password"):
                errors.append(f"agents.{role}.{key} must not exist; only key_env references are allowed")
    if len(set(model_envs)) != len(model_envs):
        errors.append("each role must have a distinct model_env")
    request_settings = doc.get("request_settings") or {}
    if not isinstance(request_settings, dict):
        errors.append("request_settings must be a mapping")
    else:
        for key in ("temperature", "max_tokens", "timeout_seconds", "top_p"):
            if key in request_settings and not isinstance(request_settings[key], (int, float)):
                errors.append(f"request_settings.{key} must be numeric")
    for role in sorted(roles & set(ROLES)):
        spec = agents.get(role) if isinstance(agents.get(role), dict) else {}
        override = spec.get("request_settings")
        if override is None:
            continue
        if not isinstance(override, dict):
            errors.append(f"agents.{role}.request_settings must be a mapping")
            continue
        for key in ("temperature", "max_tokens", "timeout_seconds", "top_p"):
            if key in override and not isinstance(override[key], (int, float)):
                errors.append(f"agents.{role}.request_settings.{key} must be numeric")

    env_names = set(KEY_ENV_BY_ROLE.values()) | set(model_envs)
    missing_skills = []
    for role in sorted(roles & set(ROLES)):
        spec = agents.get(role) if isinstance(agents.get(role), dict) else {}
        skill = spec.get("skill")
        if isinstance(skill, str) and skill:
            path = Path(skill) if Path(skill).is_absolute() else HERE / skill
            if not path.exists():
                missing_skills.append(skill)
    if not (HERE / "skills" / "common.md").exists():
        missing_skills.append("skills/common.md")
    for missing in sorted(set(missing_skills)):
        errors.append(f"required skill document is missing: {missing}")
    if missing_skills:
        warnings.append("skill loading is mandatory: each configured role needs common.md + <role>.md")
    for path, value in _walk_strings(doc):
        if value in env_names or value.startswith("FUSION_V2_") or value.startswith("skills/"):
            continue
        if looks_like_secret(value):
            errors.append(f"config field {path} looks like a secret value; the YAML may only hold variable names")
    for forbidden in FORBIDDEN_FALLBACK_ENV:
        if forbidden in env_names:
            errors.append(f"config must not reference the fallback variable {forbidden}")

    # key presence + duplicate detection (values never echoed)
    key_report = {}
    seen = {}
    for role, env_name in KEY_ENV_BY_ROLE.items():
        value = (environ or {}).get(env_name)
        configured = bool(isinstance(value, str) and value.strip())
        key_report[role] = {"key_env": env_name, "key_configured": configured}
        if configured:
            value = value.strip()
            if value in seen:
                errors.append(f"roles {seen[value]!r} and {role!r} share the same key value")
            seen[value] = role
    if any(rep["key_configured"] for rep in key_report.values()) and not all(
        rep["key_configured"] for rep in key_report.values()
    ):
        warnings.append("only some roles have a key configured; a live run needs all five, offline replay needs none")
    role_settings_report = {}
    for role in ROLES:
        merged = dict(request_settings) if isinstance(request_settings, dict) else {}
        spec = agents.get(role)
        override = spec.get("request_settings") if isinstance(spec, dict) else None
        if isinstance(override, dict):
            merged.update(override)
        role_settings_report[role] = merged

    model_report = {}
    skills = SkillSet(require=False)
    for role, env_name in MODEL_ENV_BY_ROLE.items():
        value = (environ or {}).get(env_name)
        explicit = (agents.get(role) or {}).get("model") if isinstance(agents.get(role), dict) else None
        model = explicit.strip() if isinstance(explicit, str) and explicit.strip() else (
            value.strip() if isinstance(value, str) and value.strip() else None
        )
        model_report[role] = {
            "model_env": env_name,
            "model_configured": bool(model),
        }
    return {
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "roles": key_report,
        "models": model_report,
        "request_settings": dict(request_settings) if isinstance(request_settings, dict) else {},
        "role_request_settings": role_settings_report,
        "skills": skills.inventory(),
        "env": {
            "paths": [str(path) for path in default_env_paths()],
            "loaded_key_names": list(loaded_keys()),
            "values_are_never_printed": True,
        },
        "keys_required_for_offline_replay": False,
    }


def _schema_selfcheck(knowledge_adapter: KnowledgeAdapter) -> dict:
    """Construct/validate one object of each schema (parse is not semantics)."""
    errors = []
    request = AssessmentRequest(
        assessment_id="asm-selfcheck",
        target_id="tgt-selfcheck",
        target_url="http://127.0.0.1:8080",
        allowed_origins=["http://127.0.0.1:8080"],
        allowed_paths=["/", "/wp-login.php"],
        access_model="U",
        actor_scope="unauth",
        candidate_cves=["CVE-2024-10924"],
        action_catalog_version=DEFAULT_CATALOG_VERSION,
    )
    profile = TargetProfile(timestamp=now_utc(), component_hypotheses=[{"component": "selfcheck"}])
    scope = {"assessment_id": request.assessment_id, "target_id": request.target_id,
             "cve_id": "CVE-2024-10924", "access_model": "U", "actor_scope": "unauth"}
    fingerprint = task_fingerprint("recon", "selfcheck", {"path": "/"}, {"target_id": request.target_id}, scope)
    task = Task(
        task_id="task-selfcheck", role="recon", assertions=["p_version_observed"], check_id="selfcheck",
        params={"path": "/"}, discriminating_question="selfcheck", why_useful="selfcheck",
        fingerprint=fingerprint, run_id="selfcheck-run", assessment_id=request.assessment_id,
        target_state={"target_id": request.target_id}, scope=scope,
    )
    observation = Observation(
        observation_id="obs-selfcheck", run_id="selfcheck-run", assessment_id=request.assessment_id,
        task_id=task.task_id, target_id=request.target_id, component="selfcheck",
        cve_id="CVE-2024-10924", actor_scope="unauth", timestamp=now_utc(), tool="selfcheck",
        tool_version="0", check_id="selfcheck", execution_status="no_match",
        artifact_refs=[], artifact_hashes=[], acquisition_mode="replay",
        result={"predicate_value": None}, scope=scope,
    )
    claim = Claim(
        claim_id="claim-selfcheck", run_id="selfcheck-run", assessment_id=request.assessment_id,
        assertion_id="p_version_observed", value="Unknown", evidence_refs=["obs-selfcheck"],
        source_group="selfcheck", scope=scope, acceptance="pending", reason="selfcheck",
    )
    decision = Decision(
        decision_id="dec-selfcheck", run_id="selfcheck-run", assessment_id=request.assessment_id,
        cve_id="CVE-2024-10924", B="Unknown", P_i=[{"path_id": "p", "value": "Unknown"}],
        prediction="Unknown", decisive_evidence=[], unresolved_claims=[{"assertion_id": "B"}],
        stop_reason="selfcheck", run_status="partial", timestamp=now_utc(),
    )
    for obj in (request, profile, task, observation, claim, decision):
        try:
            obj.assert_valid()
        except Exception as exc:  # pragma: no cover - only on a schema regression
            errors.append(f"{type(obj).__name__}: {exc}")
        try:
            rebuilt = type(obj).from_dict(obj.to_dict())
            rebuilt.assert_valid()
        except Exception as exc:  # pragma: no cover
            errors.append(f"{type(obj).__name__} round-trip: {exc}")
    knowledge_errors = {}
    for cve_id in knowledge_adapter.cve_ids():
        try:
            knowledge_adapter.get(cve_id)
        except Exception as exc:
            knowledge_errors[cve_id] = str(exc)
    if knowledge_errors:
        errors.append(f"public knowledge did not validate for {len(knowledge_errors)} CVE(s): {knowledge_errors}")
    return {
        "ok": not errors,
        "errors": errors,
        "n_cves_loaded": len(knowledge_adapter.cve_ids()),
        "schemas": [AssessmentRequest.__name__, TargetProfile.__name__, CVEKnowledge.__name__, Task.__name__,
                    Observation.__name__, Claim.__name__, Decision.__name__],
        "enums": {"claim_values": list(CLAIM_VALUES), "acceptance": list(ACCEPTANCE_STATES),
                  "predictions": list(PREDICTIONS), "execution": list(EXECUTION_STATUSES),
                  "acquisition": list(ACQUISITION_MODES), "run_status": list(RUN_STATUSES)},
    }


def cmd_validate_config(args) -> int:
    config_path = Path(args.config)
    report = {"command": "validate-config", "generated_at_utc": now_utc(), "config": str(config_path),
              "network": False, "deepseek_calls": False}
    if not config_path.exists():
        report.update({"ok": False, "errors": [f"config not found: {config_path}"]})
        print(json.dumps(report, indent=1, ensure_ascii=False))
        return 1
    try:
        doc = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        report.update({"ok": False, "errors": [f"YAML parse error: {redact(str(exc))}"]})
        print(json.dumps(report, indent=1, ensure_ascii=False))
        return 1
    report["config_check"] = _check_config_document(doc, os.environ)
    catalog_path = REPO / "methodology" / "fusion-v2-action-catalog-2026-10-31.md"
    if catalog_path.exists():
        import hashlib

        digest = hashlib.sha256(catalog_path.read_bytes()).hexdigest()
        report["action_catalog"] = {
            "path": "methodology/fusion-v2-action-catalog-2026-10-31.md",
            "sha256": digest,
            "declared_version": DEFAULT_CATALOG_VERSION,
            "readable": True,
            "parsed_as": "markdown catalog (human-readable inventory); the runtime dispatches only checks that "
                         "exist in the frozen mapping and the CVEKnowledge contracts",
        }
    else:
        report["action_catalog"] = {"path": "methodology/fusion-v2-action-catalog-2026-10-31.md",
                                    "readable": False, "error": "action catalog not found"}
    try:
        adapter = KnowledgeAdapter()
        report["mapping"] = dict(adapter.mapping_meta)
        report["mapping"]["expected_sha256"] = MAPPING_SHA256
        report["schema_check"] = _schema_selfcheck(adapter)
    except Exception as exc:
        report["schema_check"] = {"ok": False, "errors": [redact(f"{type(exc).__name__}: {exc}")]}
        report["mapping"] = {"expected_sha256": MAPPING_SHA256, "verified": False}
    report["ok"] = bool(
        report["config_check"]["ok"]
        and report.get("schema_check", {}).get("ok")
        and report.get("action_catalog", {}).get("readable")
    )
    print(json.dumps(report, indent=1, ensure_ascii=False))
    return 0 if report["ok"] else 1


# --------------------------------------------------------------------------- #
# replay run
# --------------------------------------------------------------------------- #
class Services:
    """Evaluator-side wiring used by the replay CLIs (no GT is exposed)."""

    def __init__(self, observations_path: Path = OBSERVATIONS_PATH,
                 expected_sha256=OBSERVATIONS_SHA256,
                 raw_manifest: RawManifest = None,
                 cases_path: Path = None):
        self.mapping_info = v1_harness.load_mapping()
        self.snapshot_info = v1_harness.load_snapshot()
        #: D-090 §1: the case metadata the evaluator loads and the file whose sha256 the
        #: ReplayAdapter verifies are the SAME file.  Default unchanged; the scanner run
        #: (label-free cases.json) therefore hands the label-free file to both.
        cases_path = Path(cases_path) if cases_path else v1_harness.DATA_DIR / "cases.json"
        self.cases_doc = v1_harness.load_json(cases_path)
        self.observations_doc = v1_harness.load_json(observations_path)
        advisory = v1_harness.load_json(v1_harness.DATA_DIR / "advisory_ranges.json")["cves"]
        patch = v1_harness.load_patch_ranges()["cves"]
        self.cases = self.cases_doc["cases"]
        self.raw_manifest = raw_manifest or RawManifest("services")
        self.knowledge = KnowledgeAdapter()
        self.bridge = OpaqueBridge(self.cases)
        self.replay = ReplayAdapter(
            self.bridge, observations_path=observations_path, expected_sha256=expected_sha256,
            cases_path=cases_path, raw_manifest=self.raw_manifest,
        )
        self.evidence = EvidenceReplayAdapter(self.bridge, raw_manifest=self.raw_manifest)
        #: Executable contracts for live raw responses (live spec §10 F1).
        #: The replay document stays frozen and keeps driving the replay modes.
        self.live_contracts = load_live_contracts()
        self.live_contracts_meta = self.live_contracts.provenance()
        self.ctx = v1_harness.build_context(
            self.mapping_info["mapping"], self.snapshot_info["snapshot"], advisory,
            self.observations_doc["cases"], self.cases, patch,
        )
        self.skills = SkillSet()
        self.source_dependency_groups = self.evidence.source_dependency_groups
        self.providers = {role: MockProvider(role) for role in ROLES}
        agent_config = load_agent_config()
        self.request_settings = agent_config["request_settings"]
        self.role_request_settings = agent_config["role_request_settings"]

    def evidence_providers(self) -> dict:
        providers = {role: MockProvider(role) for role in ROLES}
        for role in ("recon", "nuclei", "specialist"):
            providers[role] = MockContractInterpreter(role, self.evidence.contracts)
        return providers

    def live_providers(self) -> dict:
        """Mock providers bound to the **live** executable contracts (§10 F1)."""
        providers = {role: MockProvider(role) for role in ROLES}
        for role in ("recon", "nuclei", "specialist"):
            providers[role] = MockContractInterpreter(role, self.live_contracts)
        return providers

    def provider_manifest(self, mode: str, providers=None) -> dict:
        providers = providers or self.providers
        out = {}
        for role in ROLES:
            provider = providers[role]
            key_env = KEY_ENV_BY_ROLE[role]
            out[role] = {
                "provider": getattr(provider, "name", "unknown"),
                "model": getattr(provider, "model", None),
                "model_env": getattr(provider, "model_env", MODEL_ENV_BY_ROLE.get(role)),
                "model_configured": bool(getattr(provider, "model", None)),
                "key_env": key_env,
                "key_configured": bool(os.environ.get(key_env)),
                "base_url": getattr(provider, "base_url", None),
                "endpoint": getattr(provider, "endpoint", None),
                "request_settings": getattr(
                    provider, "request_settings",
                    self.role_request_settings.get(role, self.request_settings),
                ),
                "mode": mode,
            }
        return out

    def manifest(self, mode: str = "offline-replay", providers=None) -> dict:
        return {
            "mode": mode,
            "provider": "+".join(sorted({str(getattr(p, "name", "unknown")) for p in (providers or self.providers).values()})),
            "deepseek_calls": any(getattr(p, "name", "") == "deepseek" for p in (providers or self.providers).values()),
            "mapping": {"sha256": self.mapping_info["sha256"], "expected_sha256": MAPPING_SHA256,
                        "n_blocks": len(self.mapping_info["mapping"])},
            "snapshot": {
                "snapshot_date": self.snapshot_info["snapshot_date"],
                "cohorts": [
                    {"dir": c["dir"], "manifest_sha256": c["manifest_sha256"], "n_cves": c["n_cves_loaded"]}
                    for c in self.snapshot_info["cohorts"]
                ],
            },
            "replay": self.replay.provenance(),
            "evidence_replay": self.evidence.provenance(),
            "raw_manifest": "raw-manifest.json",
            "case_metadata": {"path": "experiments/methods/data/cases.json",
                              "sha256": self.replay.cases_sha256,
                              "note": "label-bearing file; only its hash and a label-free view are used here"},
            "opaque_ids": self.bridge.manifest(),
            "skills": self.skills.inventory(),
            "providers": self.provider_manifest(mode, providers=providers),
            "request_settings": self.request_settings,
            "role_request_settings": self.role_request_settings,
            "policy": {
                "neutral_target_url": "http://127.0.0.1:8080",
                "note": "replay makes no request; the neutral gateway does not remove every possible "
                        "state correlation (design §8.1) — the limitation is recorded, not hidden",
                "allowed_paths_source": "the frozen mapping's probe requests (data-driven)",
            },
            "prediction_metrics_computed": False,
        }


def _request_settings() -> dict:
    return load_agent_config()["request_settings"]


def load_agent_config(path: Path = DEFAULT_CONFIG) -> dict:
    """Read the no-secret agent config (models/base_url/request settings)."""
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    agents = doc.get("agents") or {}
    models = {}
    model_envs = {}
    if isinstance(agents, dict):
        for role, spec in agents.items():
            if isinstance(spec, dict) and isinstance(spec.get("model"), str) and spec["model"].strip():
                models[role] = spec["model"].strip()
            if isinstance(spec, dict) and isinstance(spec.get("model_env"), str) and spec["model_env"].strip():
                model_envs[role] = spec["model_env"].strip()
    settings = doc.get("request_settings") or {}
    global_settings = dict(settings) if isinstance(settings, dict) else {}
    role_request_settings = {}
    for role in ROLES:
        role_override = (agents.get(role) or {}).get("request_settings") if isinstance(agents.get(role), dict) else None
        role_request_settings[role] = dict(global_settings)
        if isinstance(role_override, dict):
            role_request_settings[role].update(role_override)
    return {
        "doc": doc,
        "base_url": doc.get("base_url") or "https://api.deepseek.com",
        "models": models,
        "model_envs": model_envs,
        "request_settings": global_settings,
        "role_request_settings": role_request_settings,
    }


def _build_providers(provider_name: str, services: Services, mode: str, config_path: Path):
    """Return role providers for mock/deepseek; never silently fall back."""
    evidence_mode = mode in ("evidence-replay", "smoke", "live")
    if provider_name == "mock":
        if mode == "live":
            return services.live_providers()
        return services.evidence_providers() if evidence_mode else services.providers
    if provider_name != "deepseek":
        raise ProviderError(f"unknown provider {provider_name!r}; expected mock or deepseek")
    config = load_agent_config(config_path)
    return resolve_role_providers(
        environ=os.environ,
        base_url=config["base_url"],
        models=config["models"],
        model_envs=config["model_envs"] or None,
        request_settings=config["request_settings"],
        role_request_settings=config["role_request_settings"],
        transport=_DEEPSEEK_TRANSPORT,
    )


def _allowed_paths(knowledge: CVEKnowledge) -> list:
    from urllib.parse import urlsplit

    from runtime.policy import read_only_condition_paths

    paths = set()
    for contract in ((knowledge.interpretation_contracts or {}).get("probes") or {}).values():
        request = contract.get("request") or {}
        path = request.get("path")
        if not isinstance(path, str):
            continue
        try:
            paths.add(urlsplit(path).path or "/")
        except ValueError:
            paths.add("/")
    # D-106: the scoped read-only condition endpoints this CVE declares.
    paths.update(read_only_condition_paths(getattr(knowledge, "cve_id", "")))
    return sorted(paths) or ["/"]


def _resolve_cases(raw_cases) -> list:
    if not raw_cases:
        return list(PILOT_CASES)
    out = []
    for item in raw_cases:
        for token in str(item).split(","):
            token = token.strip()
            if token:
                out.append(token)
    return out


def _aggregate_token_totals(api_attempts: list):
    """Sum usage counters returned by the API; never invent missing usage."""
    usage_attempts = [
        attempt for attempt in api_attempts
        if isinstance(attempt.get("usage"), dict) and attempt["usage"]
    ]
    if not usage_attempts:
        return None
    totals = {
        key: sum(attempt["usage"].get(key, 0) for attempt in usage_attempts
                 if isinstance(attempt["usage"].get(key), (int, float)))
        for key in ("prompt_tokens", "completion_tokens", "total_tokens")
    }
    totals["attempts_with_usage"] = len(usage_attempts)
    totals["attempts_without_usage"] = len(api_attempts) - len(usage_attempts)
    return totals


def _task_view(record: dict) -> dict:
    payload = record.get("payload") or {}
    return {
        "check_id": payload.get("check_id"),
        "role": payload.get("role"),
        "assertions": list(payload.get("assertions") or []),
        "discriminating_question": payload.get("discriminating_question"),
        "why_useful": payload.get("why_useful"),
    }


def _claim_view(claim: dict) -> dict:
    return {
        "assertion_id": claim.get("assertion_id"),
        "value": claim.get("value"),
        "acceptance": claim.get("acceptance"),
        "reason": claim.get("reason"),
        "version": claim.get("version"),
        "version_info": claim.get("version_info") or {},
        "evidence_ref": (claim.get("evidence_refs") or [None])[0],
        "evidence_refs": list(claim.get("evidence_refs") or []),
        "details": claim.get("details") or {},
    }


def _verification_view(claim: dict) -> dict:
    verification = ((claim.get("details") or {}).get("verification") or {})
    return {
        "assertion_id": claim.get("assertion_id"),
        "acceptance": claim.get("acceptance"),
        "reason": claim.get("reason"),
        "checks": verification.get("checks") or {},
        "independent": verification.get("independent"),
        "dependency_group": verification.get("dependency_group"),
        "conflict": verification.get("conflict", False),
        "conflicting_claims": verification.get("conflicting_claims") or [],
        "extracted_version": verification.get("extracted_version"),
    }


#: D-093b reporting fix (native smoke 2026-11-17 §3.1/§5.2): the evidence basis a
#: persisted verdict rests on.  ``"confirmed"`` is the value
#: ``rules.conclusion.apply_impact_confirmed`` already sets in memory (D-072 path b
#: / D-092); every other verdict is the inferred ``B ∧ P_i`` path.  This module only
#: serialises the value — no verdict, value or reason is recomputed here.
EVIDENCE_BASIS_CONFIRMED = "confirmed"
EVIDENCE_BASIS_INFERRED = "inferred"


def _evidence_basis_view(analysis: dict) -> dict:
    """``{"evidence_basis", "impact_confirmed"}`` for one conclusion (read-only).

    ``evidence_basis`` is ``"confirmed"`` exactly when the conclusion rules took the
    D-072 path-(b) branch — they are the only writer of
    ``evidence["evidence_basis"]`` — and ``"inferred"`` otherwise.  The
    version-vs-impact contradiction keeps ``Unknown`` as its prediction and is
    reported through ``impact_confirmed["contradiction"] is True``; it is not
    relabelled "confirmed" here.

    ``impact_confirmed`` is the in-memory ``evidence["impact_confirmed"]`` block
    (claims / observations / reason / inferred_prediction) or ``None`` when the
    verdict never had an accepted ``impact_confirmed`` claim.
    """
    evidence = (analysis or {}).get("evidence") or {}
    basis = evidence.get("evidence_basis")
    impact = evidence.get("impact_confirmed")
    return {
        "evidence_basis": basis if isinstance(basis, str) and basis else EVIDENCE_BASIS_INFERRED,
        "impact_confirmed": dict(impact) if isinstance(impact, dict) else None,
    }


def _decision_record(decision, analysis: dict) -> dict:
    """``Decision.to_dict()`` plus the persisted evidence basis (D-093b).

    The decision schema itself is untouched: the two reporting fields are added to
    the serialised record only, so ``decisions.json`` states "confirmed" vs
    "inferred" and carries the ``impact_confirmed`` block without a consumer having
    to re-derive the branch from the reason text + ``decisive_evidence``.
    """
    record = decision.to_dict()
    record.update(_evidence_basis_view(analysis))
    return record


def _conclusion_view(decision, claims: list, analysis: dict) -> dict:
    evidence = (analysis or {}).get("evidence") or {}
    tier2 = evidence.get("tier2_source_verdicts") or {}
    observed_version = None
    for claim in claims:
        if claim.get("assertion_id") == "p_version_observed":
            details = claim.get("details") or {}
            version = claim.get("version") or details.get("version")
            if version:
                observed_version = version
                break
    return {
        "prediction": decision.prediction,
        "B": decision.B,
        #: D-093b reporting fix: the D-092 basis is part of the conclusion view.
        **_evidence_basis_view(analysis),
        "b_derivation": {
            "observed_version": observed_version,
            "observed_version_info": next(
                (claim.get("version_info") for claim in claims
                 if claim.get("assertion_id") == "p_version_observed"
                 and (claim.get("version") or (claim.get("details") or {}).get("version"))),
                {},
            ),
            "source_verdicts": tier2,
            "chosen_source": tier2.get("chosen"),
            "precedence": tier2.get("precedence") or ["advisory", "patch", "cpe"],
            "reasons": ((evidence.get("tier2_range") or {}).get("reasons") or []),
            "gate_note": (evidence.get("fusion_v2") or {}).get("gate_note"),
        },
        "P_i": [
            {"path_id": item.get("path_id"), "value": item.get("value"),
             "conditions": item.get("conditions") or []}
            for item in (decision.P_i or [])
        ],
    }


def _run_replay(args, mode: str) -> dict:
    """Shared runner for offline-replay / evidence-replay / smoke.

    ``mode`` is ``"offline-replay"`` (phase-1 observation replay),
    ``"evidence-replay"`` (redacted excerpt + contract) or ``"smoke"`` (same
    evidence pipeline, smoke report only).
    """
    observations_path = Path(args.observations) if getattr(args, "observations", None) else OBSERVATIONS_PATH
    expected_sha = OBSERVATIONS_SHA256 if observations_path == OBSERVATIONS_PATH else None
    case_ids = _resolve_cases(getattr(args, "cases", None))
    prefix = {"offline-replay": "offline", "evidence-replay": "evidence", "smoke": "smoke"}.get(mode, "run")
    run_id = getattr(args, "run_id", None) or (
        f"{prefix}-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    )
    out_dir = Path(args.out) if getattr(args, "out", None) else DEFAULT_RUNS / run_id
    if out_dir.exists() and any(out_dir.iterdir()):
        print(json.dumps({"ok": False, "error": f"run directory already exists and is not empty: {out_dir}"},
                         indent=1), file=sys.stderr)
        return {"ok": False, "rc": 2}

    provider_name = getattr(args, "provider", None)
    if mode == "smoke" and not provider_name:
        payload = {"ok": False, "mode": mode, "error": "smoke requires an explicit --provider {mock,deepseek}",
                   "fallback": False, "rc": 2}
        print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
        return payload
    provider_name = provider_name or "mock"

    raw_manifest = RawManifest(run_id)
    services = Services(observations_path=observations_path, expected_sha256=expected_sha,
                        raw_manifest=raw_manifest)
    try:
        providers = _build_providers(
            provider_name, services, mode, Path(getattr(args, "config", str(DEFAULT_CONFIG)))
        )
    except ProviderError as exc:
        payload = {
            "ok": False, "mode": mode, "provider": provider_name,
            "error": redact(str(exc)), "fallback": False, "rc": 1,
        }
        print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
        return payload
    except Exception as exc:  # config parse / provider construction
        payload = {
            "ok": False, "mode": mode, "provider": provider_name,
            "error": redact(f"{type(exc).__name__}: {exc}"), "fallback": False, "rc": 1,
        }
        print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
        return payload
    known = {case["case_id"] for case in services.cases}
    unknown = [cid for cid in case_ids if cid not in known]
    if unknown:
        print(json.dumps({"ok": False, "error": f"unknown case id(s): {unknown}"}, indent=1), file=sys.stderr)
        return {"ok": False, "rc": 2}

    evidence_mode = mode in ("evidence-replay", "smoke")
    adapter = services.evidence if evidence_mode else services.replay
    worker_mode = "evidence" if evidence_mode else "observation"
    b_deriver = conclusion_rules.b_from_version_claim if evidence_mode else None

    ledger = Ledger(run_id)
    decisions = []
    summaries = []
    for case_id in case_ids:
        assessment_id = services.bridge.assessment_id(case_id)
        knowledge = services.knowledge.get(services.bridge.case_view(assessment_id)["cve_id"])
        request = services.bridge.assessment_request(
            assessment_id, allowed_paths=_allowed_paths(knowledge),
            catalog_version=DEFAULT_CATALOG_VERSION, access_model="U",
        )
        services.bridge.target_profile(assessment_id)  # validated; not needed by the loop
        executor = Executor(request, adapter, run_id, mode="offline")
        coordinator = Coordinator(
            request=request,
            knowledge=knowledge,
            ledger=ledger,
            providers=providers,
            executor=executor,
            replay_adapter=adapter,
            methods_ctx=services.ctx,
            bridge=services.bridge,
            worker_mode=worker_mode,
            skills=services.skills,
            source_dependency_groups=services.evidence.source_dependency_groups if evidence_mode else {},
            b_deriver=b_deriver,
            raw_manifest=raw_manifest,
            evidence_contracts=services.evidence.contracts if evidence_mode else {},
        )
        result = coordinator.run()
        decision = result.decision
        diagnostics = list(result.get("diagnostics") or [])
        analysis = result.get("result") or {}
        decisions.append(_decision_record(decision, analysis))
        case_records = [r for r in ledger.records if r.get("assessment_id") == assessment_id]
        tasks = [r for r in case_records if r["kind"] == "task"]
        claims = [r["payload"] for r in case_records if r["kind"] == "claim"]
        task_views = [_task_view(r) for r in tasks]
        claim_views = [_claim_view(c) for c in claims]
        verification_views = [_verification_view(c) for c in claims]
        conclusion_view = _conclusion_view(decision, claims, analysis)
        summaries.append({
            "assessment_id": assessment_id,
            "cve_id": decision.cve_id,
            "prediction": decision.prediction,
            "B": decision.B,
            "P_i": [p.get("value") for p in decision.P_i],
            "stop_reason": decision.stop_reason,
            "run_status": decision.run_status,
            "rounds": decision.rounds,
            "n_tasks": len(tasks),
            "n_claims": len(claims),
            "n_verifications": len(verification_views),
            "claims": [
                {"assertion_id": c.get("assertion_id"), "value": c.get("value"),
                 "acceptance": c.get("acceptance")}
                for c in claims
            ],
            "trace": {
                "plan": {"ok": len(tasks) > 0, "n_tasks": len(tasks), "tasks": task_views},
                "worker": {"ok": len(claims) > 0, "n_claims": len(claims), "claims": claim_views},
                "verifier": {"ok": len(verification_views) > 0, "n_verifications": len(verification_views),
                             "decisions": verification_views},
                "conclusion": {"ok": bool(decision.prediction), **conclusion_view},
            },
            "diagnostics": diagnostics,
            "conflicts": decision.conflicts,
        })

    api_attempts = [
        dict(attempt)
        for provider in providers.values()
        for attempt in (getattr(provider, "attempts", None) or [])
    ]
    token_totals = _aggregate_token_totals(api_attempts)
    out_dir.mkdir(parents=True, exist_ok=True)
    ledger.write(out_dir)
    with (out_dir / "api-attempts.jsonl").open("w", encoding="utf-8") as handle:
        for attempt in api_attempts:
            handle.write(json.dumps(attempt, ensure_ascii=False, sort_keys=True) + "\n")
    (out_dir / "decisions.json").write_text(
        json.dumps({"run_id": run_id, "mode": mode, "decisions": decisions},
                   indent=1, ensure_ascii=False, sort_keys=True),
        encoding="utf-8",
    )
    raw_manifest.write(out_dir)
    if evidence_mode:
        (out_dir / "provenance.json").write_text(
            json.dumps({
                "run_id": run_id,
                "mode": mode,
                "excerpts": services.evidence.excerpt_provenance(),
                "note": "claim -> observation -> redacted excerpt -> raw artifact; reference predicate values are not included",
            }, indent=1, ensure_ascii=False, sort_keys=True),
            encoding="utf-8",
        )
    manifest = {
        "run_id": run_id,
        **services.manifest(mode=mode, providers=providers),
        "n_cases": len(case_ids),
        "assessment_ids": [d["assessment_id"] for d in decisions],
        "outputs": {
            "ledger": "ledger.jsonl",
            "ledger_summary": "ledger-summary.json",
            "decisions": "decisions.json",
            "raw_manifest": "raw-manifest.json",
            "api_attempts": "api-attempts.jsonl",
            **({"provenance": "provenance.json"} if evidence_mode else {}),
        },
        "warnings": ([] if expected_sha else ["replay corpus hash pin bypassed by --observations override"]),
        "token_totals": token_totals,
        "generated_at_utc": now_utc(),
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=1, ensure_ascii=False, sort_keys=True),
                                          encoding="utf-8")
    if mode == "smoke":
        payload_provider = manifest["provider"]
        payload_models = {role: block.get("model") for role, block in manifest["providers"].items()}
        payload_endpoints = {role: block.get("endpoint") for role, block in manifest["providers"].items()}
        report = {
            "ok": all(s["run_status"] != "error" for s in summaries),
            "run_id": run_id,
            "mode": "smoke (planning -> worker claim -> verifier -> conclusion)",
            "provider": payload_provider,
            "deepseek_calls": manifest["deepseek_calls"],
            "endpoint": payload_endpoints,
            "models": payload_models,
            "request_settings": services.request_settings,
            "effective_settings": {
                role: block.get("request_settings") for role, block in manifest["providers"].items()
            },
            "not_a_benchmark": True,
            "n_cases": len(summaries),
            "cases": summaries,
            "errors": [s for s in summaries if s["run_status"] == "error"],
            "provider_errors": [
                {"assessment_id": s["assessment_id"], **event}
                for s in summaries for event in s.get("diagnostics", [])
                if event.get("event") in ("plan_error", "claim_provider_error",
                                          "verifier_provider_error", "executor_error")
            ],
            "not_done": [
                "real DeepSeek inference path works; empty-content/version-carriage hardening in progress",
                "live target/scanner/Arm S collection",
                "ground-truth join and metric computation",
                "specialist tool integration (interface only)",
            ],
            "raw_manifest": "raw-manifest.json",
            "api_attempts": "api-attempts.jsonl",
            "n_api_attempts": len(api_attempts),
            "token_totals": token_totals,
            "generated_at_utc": now_utc(),
        }
        (out_dir / "smoke-report.json").write_text(
            json.dumps(report, indent=1, ensure_ascii=False, sort_keys=True), encoding="utf-8"
        )
    payload = {
        "ok": all(s["run_status"] != "error" for s in summaries),
        "run_id": run_id,
        "mode": mode,
        "provider": manifest["provider"],
        "deepseek_calls": manifest["deepseek_calls"],
        "out_dir": str(out_dir),
        "n_cases": len(summaries),
        "results": summaries,
    }
    return {**payload, "rc": 0 if payload["ok"] else 1}


def cmd_offline_replay(args) -> int:
    payload = _run_replay(args, "offline-replay")
    if payload.get("ok") is not None:
        print(json.dumps(payload, indent=1, ensure_ascii=False))
    return payload["rc"]


def cmd_evidence_replay(args) -> int:
    payload = _run_replay(args, "evidence-replay")
    if payload.get("ok") is not None:
        print(json.dumps(payload, indent=1, ensure_ascii=False))
    return payload["rc"]


def cmd_smoke(args) -> int:
    payload = _run_replay(args, "smoke")
    if payload.get("ok") is not None:
        print(json.dumps(payload, indent=1, ensure_ascii=False))
    return payload["rc"]


# --------------------------------------------------------------------------- #
# live run (Arm U, loopback)
# --------------------------------------------------------------------------- #
def _load_target_config(path) -> dict:
    """Load the evaluator-side ``{case_id: {base_url, transport_location?}}`` map."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"target config not found: {path}")
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError("target config must be a JSON object: {case_id: {base_url, ...}}")
    out = {}
    for case_id, spec in document.items():
        if str(case_id).startswith("_"):
            continue  # documentation keys in the .example file
        if not isinstance(spec, dict):
            raise ValueError(f"target config entry {case_id!r} must be an object")
        base_url = spec.get("base_url")
        if not isinstance(base_url, str) or not base_url.startswith(("http://", "https://")):
            raise ValueError(f"target config entry {case_id!r}.base_url must be an http(s) URL")
        if origin_of(base_url) is None:
            raise ValueError(f"target config entry {case_id!r}.base_url is not a usable origin")
        entry = {"base_url": base_url.rstrip("/")}
        if spec.get("transport_location"):
            entry["transport_location"] = str(spec["transport_location"])
        out[case_id] = entry
    if not out:
        raise ValueError("target config defines no case")
    return out


def _transport_location(target_config: dict, default: str) -> str:
    values = sorted({
        str(spec["transport_location"]) for spec in target_config.values()
        if isinstance(spec, dict) and spec.get("transport_location")
    })
    if not values:
        return default
    return values[0] if len(values) == 1 else "mixed"


def _build_live_transport(name: str, args, target_config: dict):
    """``fake`` (offline, deterministic) or ``http`` (real urllib, no redirect)."""
    location = _transport_location(
        target_config, default="offline-fake" if name == "fake" else "unspecified"
    )
    if name == "fake":
        responses_path = getattr(args, "fake_responses", None)
        if responses_path:
            return FakeTransport(responses=load_fake_responses(responses_path),
                                 transport_location=location)
        # honest offline stub: a plain 404 that decides nothing
        return FakeTransport(responder=stub_response, transport_location=location)
    timeout = float(getattr(args, "timeout", None) or 10.0)
    return HttpTransport(timeout=timeout, transport_location=location)


def _nominal_requests(case_ids) -> dict:
    total = sum(NOMINAL_REQUESTS_BY_CASE.get(case_id, 0) for case_id in case_ids)
    unknown = [case_id for case_id in case_ids if case_id not in NOMINAL_REQUESTS_BY_CASE]
    return {
        "n_requests_nominal": total,
        "nominal_basis": "pilot plan §2 probe table (10 cases = 17 requests)",
        "n_requests_note": NOMINAL_REQUESTS_NOTE,
        **({"cases_outside_nominal_table": unknown} if unknown else {}),
    }


def _case_summary(ledger, assessment_id: str, decision, result) -> dict:
    """Per-case view shared with the replay CLIs (no ground truth)."""
    case_records = [r for r in ledger.records if r.get("assessment_id") == assessment_id]
    tasks = [r for r in case_records if r["kind"] == "task"]
    claims = [r["payload"] for r in case_records if r["kind"] == "claim"]
    analysis = result.get("result") or {}
    task_views = [_task_view(r) for r in tasks]
    claim_views = [_claim_view(c) for c in claims]
    verification_views = [_verification_view(c) for c in claims]
    return {
        "assessment_id": assessment_id,
        "cve_id": decision.cve_id,
        "prediction": decision.prediction,
        "B": decision.B,
        "P_i": [p.get("value") for p in decision.P_i],
        "stop_reason": decision.stop_reason,
        "run_status": decision.run_status,
        "rounds": decision.rounds,
        "n_tasks": len(tasks),
        "n_claims": len(claims),
        "n_verifications": len(verification_views),
        "claims": [
            {"assertion_id": c.get("assertion_id"), "value": c.get("value"),
             "acceptance": c.get("acceptance")}
            for c in claims
        ],
        "trace": {
            "plan": {"ok": len(tasks) > 0, "n_tasks": len(tasks), "tasks": task_views},
            "worker": {"ok": len(claims) > 0, "n_claims": len(claims), "claims": claim_views},
            "verifier": {"ok": len(verification_views) > 0, "n_verifications": len(verification_views),
                         "decisions": verification_views},
            "conclusion": {"ok": bool(decision.prediction), **_conclusion_view(decision, claims, analysis)},
        },
        "diagnostics": list(result.get("diagnostics") or []),
        "conflicts": decision.conflicts,
    }


# --------------------------------------------------------------------------- #
# live-report.json (live spec §11 R5)
# --------------------------------------------------------------------------- #
#: Diagnostics events that record a provider/infrastructure failure.
_PROVIDER_ERROR_EVENTS = (
    "plan_error",
    "claim_provider_error",
    "verifier_provider_error",
    "executor_error",
    "case_error",
    "planner_stop_error",
)

#: Granular provider attempt failure -> report category.
_ERROR_KIND_CLASS = {
    "http_error": "http_error",
    "transport_error": "transport_error",
    "response_envelope_invalid": "provider_response_invalid",
    "invalid_model_json": "invalid_model_output",
    "model_output_not_object": "invalid_model_output",
    "empty_content": "invalid_model_output",
    "incomplete_length": "invalid_model_output",
    "serialisation_invalid": "invalid_model_output",
}

_LIVE_ERROR_TAXONOMY = {
    "invalid_model_output": (
        "HTTP 200 but the model content is not exactly one JSON object "
        "(invalid JSON, non-object JSON, empty content, or finish_reason='length'). "
        "This is an integration failure, NOT an evidence-based abstention."
    ),
    "provider_response_invalid": (
        "HTTP 200 but the Chat Completions envelope is unusable (non-JSON body or no choices[0].message)."
    ),
    "http_error": "The DeepSeek endpoint returned a non-2xx HTTP status.",
    "transport_error": "Network/timeout failure before any HTTP response.",
    "planner_stop_error": (
        "The planner stopped despite untried checks that could supply a decisive gate "
        "(identity / path scope). A planner decision error, NOT evidence exhaustion; identity "
        "and verdict are not self-assigned."
    ),
}


def _classify_provider_error(reason: str, attempts, event: str = "") -> str:
    """Map a diagnostic reason/attempt to one report category."""
    if event == "planner_stop_error":
        return "planner_stop_error"
    lowered = (reason or "").lower()
    if (
        "not valid json" in lowered
        or "invalid json content" in lowered
        or "non-object json" in lowered
        or "not a json object" in lowered
        or "empty content" in lowered
        or "incomplete response" in lowered
        or "could not be serialised" in lowered
    ):
        return "invalid_model_output"
    if "http " in lowered:
        return "http_error"
    if "transport" in lowered or "timeout" in lowered:
        return "transport_error"
    kinds = {
        _ERROR_KIND_CLASS.get(attempt.get("error_kind"))
        for attempt in attempts
        if attempt.get("error_kind")
    }
    kinds.discard(None)
    if event == "case_error" and not kinds:
        return "unknown"
    if len(kinds) == 1:
        return kinds.pop()
    if kinds:
        return "mixed"
    return "unknown"


def _attempt_digest(attempts) -> dict:
    """HTTP status / finish_reason / error_kind summary for a set of attempts."""
    statuses: dict = {}
    finishes: dict = {}
    kinds: dict = {}
    for attempt in attempts:
        status = attempt.get("http_status")
        status_key = "none" if status is None else str(status)
        statuses[status_key] = statuses.get(status_key, 0) + 1
        finish_key = attempt.get("finish_reason") or "none"
        finishes[finish_key] = finishes.get(finish_key, 0) + 1
        kind_key = attempt.get("error_kind") or "ok"
        kinds[kind_key] = kinds.get(kind_key, 0) + 1
    return {
        "n_attempts": len(attempts),
        "n_failed_attempts": sum(count for kind, count in kinds.items() if kind != "ok"),
        "http_status": statuses,
        "finish_reason": finishes,
        "error_kinds": kinds,
        "attempts": [
            {
                key: attempt.get(key)
                for key in ("role", "attempt", "http_status", "finish_reason",
                            "content_length", "error_kind", "error", "retried",
                            "parse_before", "parse_after")
            }
            for attempt in attempts
        ],
        # Transport attempts that were transient failures and got retried
        # (recovered vs. final is visible: a final failure is error_kind=
        # transport_error with retried=false).
        "n_retried": sum(1 for attempt in attempts if attempt.get("retried")),
    }


def _provider_error_events(diagnostics, attempts) -> list:
    events = []
    for event in diagnostics or []:
        name = event.get("event")
        if name not in _PROVIDER_ERROR_EVENTS:
            continue
        reason = redact(str(event.get("reason") or ""))
        events.append({
            "event": name,
            "reason": reason,
            "kind": _classify_provider_error(reason, attempts, event=name),
        })
    return events


def _crashed_case_summary(assessment_id: str, cve_id, exc: Exception) -> dict:
    """Shape-compatible summary for a case whose coordinator raised unexpectedly.

    R5: the bundle must still be written, with the failure recorded (redacted).
    """
    reason = redact(f"{type(exc).__name__}: {exc}")
    return {
        "assessment_id": assessment_id,
        "cve_id": cve_id,
        "prediction": "Unknown",
        "B": None,
        "P_i": [],
        "stop_reason": "unhandled-exception",
        "run_status": "error",
        "rounds": 0,
        "n_tasks": 0,
        "n_claims": 0,
        "n_verifications": 0,
        "claims": [],
        "trace": {
            "plan": {"ok": False, "n_tasks": 0, "tasks": []},
            "worker": {"ok": False, "n_claims": 0, "claims": []},
            "verifier": {"ok": False, "n_verifications": 0, "decisions": []},
            "conclusion": {"ok": False, "error": reason},
        },
        "diagnostics": [{"event": "case_error", "reason": reason}],
        "conflicts": [],
    }


def _live_case_entry(summary: dict, attempts) -> dict:
    """One per-case block of ``live-report.json`` (no ground truth)."""
    return {
        "assessment_id": summary.get("assessment_id"),
        "cve_id": summary.get("cve_id"),
        "prediction": summary.get("prediction"),
        "B": summary.get("B"),
        "P_i": summary.get("P_i") or [],
        "run_status": summary.get("run_status"),
        "stop_reason": summary.get("stop_reason"),
        "rounds": summary.get("rounds"),
        "n_tasks": summary.get("n_tasks"),
        "n_claims": summary.get("n_claims"),
        "n_verifications": summary.get("n_verifications"),
        "conflicts": summary.get("conflicts") or [],
        "provider_errors": _provider_error_events(summary.get("diagnostics"), attempts),
        "api": _attempt_digest(attempts),
    }


def _live_report(run_id: str, provider_name: str, transport_name: str,
                 api_attempts, live_cases) -> dict:
    counts: dict = {}
    for case in live_cases:
        for error in case["provider_errors"]:
            counts[error["kind"]] = counts.get(error["kind"], 0) + 1
    return {
        "run_id": run_id,
        "mode": "live",
        "provider": provider_name,
        "transport": transport_name,
        "generated_at_utc": now_utc(),
        "error_taxonomy": dict(_LIVE_ERROR_TAXONOMY),
        "summary": {
            "n_cases": len(live_cases),
            "n_error_cases": sum(1 for case in live_cases if case["run_status"] == "error"),
            "n_provider_errors": sum(len(case["provider_errors"]) for case in live_cases),
            # Transient transport failures that were retried: a recovered error is
            # an attempt with retried=true (and no provider_error diagnostic),
            # while a final, unresolved one is error_kind=transport_error with
            # retried=false and becomes a provider_error.
            "n_retried_attempts": sum(1 for attempt in api_attempts if attempt.get("retried")),
            **{f"n_{kind}": value for kind, value in sorted(counts.items())},
        },
        "provider_attempts": _attempt_digest(api_attempts),
        "cases": live_cases,
        "note": (
            "per-case diagnostics for the live run; provider_errors separate invalid model "
            "output (HTTP 200) from HTTP/transport failures. Full redacted content lives in "
            "api-attempts.jsonl (content_redacted), never the API key."
        ),
    }


def _run_live(args) -> dict:
    """Live Arm U run: coordinator -> executor -> transport -> worker/verifier."""
    raw_cases = getattr(args, "cases", None)
    if not raw_cases or not _resolve_cases(raw_cases):
        # F3: never default to all 10 pilot cases. 2fa_on/2fa_off share one
        # container state, so a batch must be chosen explicitly (see LIVE-RUN.md).
        payload = {
            "ok": False, "mode": "live", "error": "live requires an explicit --cases batch",
            "reason": "CVE-2024-10924__9_1_1_1_2fa_on and __2fa_off share one container state: "
                      "running them back to back would read the same state twice. Run each batch "
                      "separately (see experiments/fusion-v2/LIVE-RUN.md) and keep a separate "
                      "target-config per VM (both VMs use port 8081).",
            "fallback": False, "rc": 2,
        }
        print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
        return payload
    try:
        target_config = _load_target_config(args.target_config)
    except Exception as exc:
        payload = {"ok": False, "mode": "live", "error": redact(f"{type(exc).__name__}: {exc}"),
                   "fallback": False, "rc": 2}
        print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
        return payload

    case_ids = _resolve_cases(raw_cases)
    run_id = getattr(args, "run_id", None) or (
        "live-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    )
    out_dir = Path(args.out) if getattr(args, "out", None) else DEFAULT_RUNS / run_id
    raw_dir = Path(args.raw_dir) if getattr(args, "raw_dir", None) else out_dir / "raw"
    # Absolute paths: the raw manifest resolves relative paths against the repo
    # root, so a relative --out/--raw-dir would point at the wrong file.
    out_dir = out_dir.resolve()
    raw_dir = raw_dir.resolve()
    if out_dir.exists() and any(out_dir.iterdir()):
        print(json.dumps({"ok": False, "error": f"run directory already exists and is not empty: {out_dir}"},
                         indent=1), file=sys.stderr)
        return {"ok": False, "rc": 2}
    if raw_dir.exists() and any(raw_dir.iterdir()):
        print(json.dumps({"ok": False,
                          "error": f"raw directory already exists and is not empty: {raw_dir}",
                          "note": "raw evidence must belong to this run; refusing to overwrite"},
                         indent=1), file=sys.stderr)
        return {"ok": False, "rc": 2}

    provider_name = getattr(args, "provider", None) or "mock"
    raw_manifest = RawManifest(run_id)
    services = Services(raw_manifest=raw_manifest)
    try:
        providers = _build_providers(
            provider_name, services, "live", Path(getattr(args, "config", str(DEFAULT_CONFIG)))
        )
    except Exception as exc:
        payload = {"ok": False, "mode": "live", "provider": provider_name,
                   "error": redact(f"{type(exc).__name__}: {exc}"), "fallback": False, "rc": 1}
        print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
        return payload

    known = {case["case_id"] for case in services.cases}
    unknown = [case_id for case_id in case_ids if case_id not in known]
    if unknown:
        print(json.dumps({"ok": False, "error": f"unknown case id(s): {unknown}"}, indent=1), file=sys.stderr)
        return {"ok": False, "rc": 2}

    transport_name = getattr(args, "transport", None) or "http"
    transport = _build_live_transport(transport_name, args, target_config)
    excerpt_budgets = load_excerpt_budgets()
    adapter = LiveAdapter(
        bridge=services.bridge,
        knowledge=services.knowledge,
        transport=transport,
        target_config=target_config,
        raw_dir=raw_dir,
        raw_manifest=raw_manifest,
        evidence_contracts=services.live_contracts,
        repo_root=REPO,
        excerpt_budgets=excerpt_budgets["budgets"],
        excerpt_budgets_meta=excerpt_budgets["meta"],
    )
    cases_without_target = [case_id for case_id in case_ids if case_id not in target_config]

    ledger = Ledger(run_id)
    decisions = []
    summaries = []
    live_cases = []
    attempt_cursor = {role: 0 for role in providers}
    for case_id in case_ids:
        assessment_id = services.bridge.assessment_id(case_id)
        case_view = services.bridge.case_view(assessment_id)
        knowledge = services.knowledge.get(case_view["cve_id"])
        target = target_config.get(case_id) or {}
        # Live policy allow-list: mapping probes + live contract v2 overrides /
        # probe additions (a readme probe is not in the frozen mapping).
        request = services.bridge.assessment_request(
            assessment_id, allowed_paths=adapter.allowed_paths_for(case_view["cve_id"], knowledge),
            catalog_version=DEFAULT_CATALOG_VERSION, access_model="U",
            target_url=target.get("base_url") or NEUTRAL_TARGET_URL,
        )
        services.bridge.target_profile(assessment_id)  # validated; not used by the loop
        executor = Executor(request, adapter, run_id, mode="live")
        coordinator = Coordinator(
            request=request,
            knowledge=knowledge,
            ledger=ledger,
            providers=providers,
            executor=executor,
            replay_adapter=adapter,
            methods_ctx=services.ctx,
            bridge=services.bridge,
            worker_mode="evidence",
            skills=services.skills,
            source_dependency_groups=services.evidence.source_dependency_groups,
            b_deriver=conclusion_rules.b_from_version_claim,
            raw_manifest=raw_manifest,
            evidence_contracts=services.live_contracts,
        )
        try:
            result = coordinator.run()
            decision = result.decision
            decisions.append(_decision_record(decision, result.get("result") or {}))
            summary = _case_summary(ledger, assessment_id, decision, result)
        except Exception as exc:  # R5: an errored case must not lose the bundle
            summary = _crashed_case_summary(assessment_id, case_view.get("cve_id"), exc)
        summaries.append(summary)
        # Attempts are recorded per provider; the cursor makes the per-case slice exact.
        case_attempts = []
        for role, provider in providers.items():
            all_attempts = getattr(provider, "attempts", None) or []
            case_attempts.extend(dict(attempt) for attempt in all_attempts[attempt_cursor[role]:])
            attempt_cursor[role] = len(all_attempts)
        live_cases.append(_live_case_entry(summary, case_attempts))

    api_attempts = [
        dict(attempt)
        for provider in providers.values()
        for attempt in (getattr(provider, "attempts", None) or [])
    ]
    token_totals = _aggregate_token_totals(api_attempts)
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_dir.mkdir(parents=True, exist_ok=True)
    ledger.write(out_dir)
    with (out_dir / "api-attempts.jsonl").open("w", encoding="utf-8") as handle:
        for attempt in api_attempts:
            handle.write(json.dumps(attempt, ensure_ascii=False, sort_keys=True) + "\n")
    live_report = _live_report(run_id, provider_name,
                               getattr(transport, "name", transport_name),
                               api_attempts, live_cases)
    (out_dir / "live-report.json").write_text(
        json.dumps(live_report, indent=1, ensure_ascii=False, sort_keys=True),
        encoding="utf-8",
    )
    (out_dir / "decisions.json").write_text(
        json.dumps({"run_id": run_id, "mode": "live", "decisions": decisions},
                   indent=1, ensure_ascii=False, sort_keys=True),
        encoding="utf-8",
    )
    raw_manifest.write(out_dir)
    live_provenance = adapter.provenance()
    (out_dir / "provenance.json").write_text(
        json.dumps({
            "run_id": run_id,
            "mode": "live",
            "live": live_provenance,
            "excerpts": adapter.excerpt_provenance(),
            "blocked_hops": adapter.blocked_hops,
            "failures": adapter.failures,
            "note": "claim -> observation -> redacted excerpt -> raw captured in this run",
        }, indent=1, ensure_ascii=False, sort_keys=True),
        encoding="utf-8",
    )
    nominal = _nominal_requests(case_ids)
    base_manifest = services.manifest(mode="live", providers=providers)
    warnings = []
    if cases_without_target:
        warnings.append("no target configured for: " + ", ".join(cases_without_target))
    if nominal.get("cases_outside_nominal_table"):
        warnings.append("nominal request count is unknown for: "
                        + ", ".join(nominal["cases_outside_nominal_table"]))
    manifest = {
        "run_id": run_id,
        **base_manifest,
        "transport": getattr(transport, "name", transport_name),
        "transport_location": getattr(transport, "transport_location", None),
        "transport_host": getattr(transport, "transport_host", None),
        "n_requests": adapter.request_count(),
        "n_responses_captured": live_provenance["n_captures"],
        **nominal,
        "target_config_origins": live_provenance["target_config_origins"],
        "cases_without_target": cases_without_target,
        "raw_dir": str(raw_dir),
        "live_contracts": {
            "path": services.live_contracts_meta.get("path"),
            "sha256": services.live_contracts_meta.get("sha256"),
            "version": services.live_contracts_meta.get("version"),
            "n_checks": services.live_contracts_meta.get("n_checks"),
            "n_request_overrides": services.live_contracts_meta.get("n_request_overrides"),
            "n_probe_additions": services.live_contracts_meta.get("n_probe_additions"),
            "note": "executable contracts for live raw responses (live spec §10 F1, §12 v2); "
                    "config/evidence-contracts.json (d4f691c4…) still drives the replay modes",
        },
        "policy": {
            "mode": "live",
            "methods": ["HEAD", "GET", "POST"],
            "forbidden_headers": ["authorization", "cookie"],
            "max_redirect_hops": adapter.max_hops,
            "redirects": "per hop, validated before following; outside-origin hop is blocked",
            "excerpt_max_chars": adapter.max_chars,
            "evidence_belongs_to_run": True,
            "historical_artifact_fallback": False,
            "target_config_origins_only": "case_id -> base_url stays evaluator-side; only origins are recorded",
        },
        "n_cases": len(case_ids),
        "assessment_ids": [d["assessment_id"] for d in decisions],
        "outputs": {
            "ledger": "ledger.jsonl",
            "ledger_summary": "ledger-summary.json",
            "decisions": "decisions.json",
            "raw_manifest": "raw-manifest.json",
            "api_attempts": "api-attempts.jsonl",
            "live_report": "live-report.json",
            "provenance": "provenance.json",
        },
        "warnings": warnings,
        "token_totals": token_totals,
        "generated_at_utc": now_utc(),
    }
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=1, ensure_ascii=False, sort_keys=True), encoding="utf-8"
    )
    payload = {
        "ok": all(s["run_status"] != "error" for s in summaries),
        "run_id": run_id,
        "mode": "live",
        "provider": manifest["provider"],
        "deepseek_calls": manifest["deepseek_calls"],
        "out_dir": str(out_dir),
        "raw_dir": str(raw_dir),
        "transport": manifest["transport"],
        "transport_location": manifest["transport_location"],
        "transport_host": manifest["transport_host"],
        "n_cases": len(summaries),
        "n_requests": adapter.request_count(),
        "n_responses_captured": live_provenance["n_captures"],
        "n_requests_nominal": nominal["n_requests_nominal"],
        "n_requests_note": NOMINAL_REQUESTS_NOTE,
        "target_config_origins": live_provenance["target_config_origins"],
        "cases_without_target": cases_without_target,
        "live_report": "live-report.json",
        "provider_error_summary": live_report["summary"],
        "results": summaries,
    }
    return {**payload, "rc": 0 if payload["ok"] else 1}


def cmd_live(args) -> int:
    payload = _run_live(args)
    if payload.get("ok") is not None:
        print(json.dumps(payload, indent=1, ensure_ascii=False))
    return payload["rc"]


# --------------------------------------------------------------------------- #
# assess (D-075: one website URL + one CVE, agentic coordinator loop)
# --------------------------------------------------------------------------- #
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")

ASSESS_STATUS_NOTE = (
    "run_status: completed | partial | error. 'partial' means at least one tool_error/"
    "unavailable observation or an early stop (no-progress / conflict / planner stop); "
    "the verdict may still be Unknown. 'error' is an infrastructure/provider failure and "
    "is never converted into a verdict or into mock output."
)

ASSESS_PROVENANCE_NOTE = (
    "Version evidence is reported with the check/tool/raw artifact that actually produced "
    "it (version_claims). A WPScan no-match/no-version keeps its own Unknown claim and raw "
    "ref; it is never relabelled from an internal readme probe."
)


def _assess_tool_enabled(args) -> bool:
    """Resolve the tool flag from ``--tools``/``--transport``/``--allow-native-tools``.

    ``auto`` enables the two overlays when the run is explicitly allowed to use
    native tools, or when the offline fake transport is used (fixtures).  A real
    HTTP run without ``--allow-native-tools`` stays recon-only — never a silent
    binary execution.
    """
    mode = str(getattr(args, "tools", "auto") or "auto")
    if mode == "on":
        return True
    if mode == "off":
        return False
    return bool(getattr(args, "allow_native_tools", False)
                or (getattr(args, "transport", "http") or "http") == "fake")


def _assess_generation_enabled(args) -> bool:
    """Resolve the explicit ``--generation`` switch (D-087 §2).

    Default ``on``.  ``off`` disables the model research+author branch *before* a
    drafter provider is built — it is never simulated by withholding the drafter
    key/model env vars.
    """
    mode = str(getattr(args, "generation", "on") or "on").strip().lower()
    if mode not in ("on", "off"):
        raise ValueError(f"--generation must be 'on' or 'off' (got {mode!r})")
    return mode == "on"


@contextmanager
def _assess_tool_flags(enabled: bool):
    """Set the two tool feature flags for the duration of one assessment."""
    previous = {name: os.environ.get(name) for name in ASSESS_TOOL_FLAGS}
    try:
        for name in ASSESS_TOOL_FLAGS:
            if enabled:
                os.environ[name] = "1"
            else:
                os.environ.pop(name, None)
        yield
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def _synthetic_case_view(services, cve_id: str, url: str) -> dict:
    """A label-free product/identity view built from CVE knowledge + public CPE data.

    The two public inputs are the URL and the CVE.  When the operator does not
    name an evaluator case, nothing from the benchmark case table may decide the
    deployment: the product identity comes from the frozen public knowledge
    (CPE vendor:product from the stored snapshot), and the id is a pure function
    of (CVE, target origin) — it selects no fixture and no label.

    D-085 §2: the CPE only says **which product to look for**.  It never assigns a
    version *family* to the deployment, so ``identity_family`` is left empty
    instead of the old ``"public-snapshot"`` placeholder (that placeholder could
    never appear in an HTTP response, so ``e5()`` never identified the target and
    ``B`` was always Unknown).  Identifying the deployed product/version still
    requires **accepted HTTP evidence** in the run; provenance stays in
    ``_source``.
    """
    knowledge = services.knowledge.get(cve_id)
    cpes = [str(item) for item in ((knowledge.product_scope or {}).get("cpe_products") or [])]
    tokens = set()
    leaves = set()
    for item in cpes:
        vendor, _, product = item.partition(":")
        for part in (vendor, product):
            if part and part not in ("*", "-"):
                tokens.add(part)
        if product:
            leaves.add(product)
    origin = origin_of(url) or str(url)
    digest = hashlib.sha256(f"{cve_id}|{origin}".encode("utf-8")).hexdigest()[:12]
    product_key = sorted(leaves)[0] if leaves else ""
    return {
        "case_id": f"input-{digest}",
        "cve_id": cve_id,
        "product_key": product_key,
        "cpe_vendor_product": cpes,
        "identity_tokens": sorted(tokens),
        # No family is known from public CPE data for a URL+CVE assessment: an empty
        # value means "no family constraint", so the identification decision rests on
        # the accepted HTTP evidence alone (never on borrowed case metadata).
        "identity_family": None,
        "access_model": "unauth",
        "_synthetic": True,
        "_source": "CVE knowledge + stored public CPE snapshot (no benchmark case)",
    }


def _assess_case_id(services, cve_id: str, case_id=None, *, url: Optional[str] = None):
    """Resolve the evaluator-side metadata for this assessment.

    Returns ``(case_id, source)``.  ``source="benchmark-case"`` only when the
    operator names a case explicitly (``--case-id``); a case id selects the
    evaluator/fixture replay, **never** the deployment of the input URL.  With no
    ``--case-id`` the assessment runs from URL+CVE alone: a synthetic case view is
    built from public CVE knowledge and registered in memory, so the previous
    "first case id alphabetically" default (which could silently pick a
    ``__fixed`` case) no longer exists (D-082 §5).
    """
    known = {case["case_id"]: case for case in services.cases}
    if case_id:
        if case_id not in known:
            raise ValueError(f"unknown case id {case_id!r}")
        if known[case_id].get("cve_id") != cve_id:
            raise ValueError(f"case {case_id!r} belongs to {known[case_id].get('cve_id')!r}, not {cve_id!r}")
        return str(case_id), "benchmark-case"
    if not url:
        raise ValueError(
            "a URL is required to build the label-free product view when no --case-id is given"
        )
    view = _synthetic_case_view(services, cve_id, url)
    case_id = services.bridge.register_synthetic_case(view)
    return case_id, "synthetic-url-cve"


def _assess_contracts(services, tools_enabled: bool):
    """Live v5 contracts, plus the two overlays only when tools are enabled."""
    if not tools_enabled:
        return services.live_contracts
    merged = with_nuclei_contracts(
        services.live_contracts, overlay=load_nuclei_contracts(), enabled=True,
    )
    return with_demo_contracts(merged, overlay=load_demo_contracts(), enabled=True)


def _assess_providers(provider_name: str, services, contracts, config_path: Path,
                      *, generation_enabled: bool = True):
    """Build the five role providers + the drafter; never fall back to another model.

    Returns ``(providers, drafter_reason)``.  ``drafter_reason`` is ``None`` when a
    drafter provider exists; otherwise it is the precise configuration reason kept
    in the trace (no fallback, no mock substitution).

    ``generation_enabled=False`` (``assess --generation off``, D-087 §2) skips the
    drafter entirely: no provider is constructed and no key/model is consulted.
    """
    if provider_name == "mock":
        providers = {role: MockProvider(role) for role in ROLES}
        for role in ("recon", "nuclei", "specialist"):
            providers[role] = MockContractInterpreter(role, contracts)
        if not generation_enabled:
            return providers, "generation disabled (--generation off): no drafter is built"
        # D-082 §2: the template drafter is a separate role (offline test double
        # here; the run manifest records ``provider=mock``).
        from runtime.template_research import DRAFTER_ROLE, MockTemplateDrafter

        providers[DRAFTER_ROLE] = MockTemplateDrafter()
        return providers, None
    if provider_name != "deepseek":
        raise ProviderError(f"unknown provider {provider_name!r}; expected mock or deepseek")
    config = load_agent_config(config_path)
    providers = resolve_role_providers(
        environ=os.environ,
        base_url=config["base_url"],
        models=config["models"],
        model_envs=config["model_envs"] or None,
        request_settings=config["request_settings"],
        role_request_settings=config["role_request_settings"],
        transport=_DEEPSEEK_TRANSPORT,
    )
    if not generation_enabled:
        return providers, "generation disabled (--generation off): no drafter is built"
    # The drafter has its own key/model; a missing one leaves a ``missing`` CVE
    # branch pending with the precise reason (the five-role contract is unchanged).
    from runtime.template_research import DRAFTER_ROLE, drafter_provider, drafter_request_settings

    drafter, reason = drafter_provider(
        environ=os.environ,
        base_url=config["base_url"],
        # D-097 §6: the drafter keeps the verifier's temperature and has its own
        # pinned budgets — D-100 max_tokens 32768 (no longer the verifier's 8192)
        # plus the D-097 120 s wall clock (the 30 s d095b timeout produced 5 lost
        # assessments).  Pinned in the d096 manifest.
        request_settings=drafter_request_settings(
            config["role_request_settings"]["verifier"]),
        transport=_DEEPSEEK_TRANSPORT,
    )
    providers[DRAFTER_ROLE] = drafter
    return providers, reason


def _assess_transport(mode: str, args):
    if mode == "fake":
        responses_path = getattr(args, "fake_responses", None)
        if responses_path:
            return FakeTransport(responses=load_fake_responses(responses_path),
                                 transport_location="assess-offline")
        return FakeTransport(responder=stub_response, transport_location="assess-offline")
    return HttpTransport(timeout=float(getattr(args, "timeout", None) or 10.0))


def _assess_candidate_pins(nuclei_plan) -> dict:
    """The admitted candidate's template pins, when the plan carries an action.

    Two sources are recognised (D-082 F3.3 / D-091 §3): a model draft's
    ``admission.native_action`` and an **approved catalog entry**, whose own pins
    the plan now carries in ``plan["template"]``.  The second one is what lets a
    live run hand the pinned stock template (not the 24917 defaults) to the binary.
    """
    action = ((nuclei_plan or {}).get("admission") or {}).get("native_action") or {}
    if action:
        if not action.get("template_path") or not action.get("template_sha256"):
            return {}
        return {
            "template_path": action["template_path"],
            "template_sha256": action["template_sha256"],
            "template_id": action.get("template_id"),
            "admission_id": action.get("admission_id"),
            "pinned_stock": False,
        }
    plan = nuclei_plan or {}
    template = plan.get("template") or {}
    if plan.get("status") == "approved" and plan.get("scheduled") \
            and template.get("path") and template.get("sha256"):
        return {
            "template_path": template["path"],
            "template_sha256": template["sha256"],
            "template_id": template.get("id"),
            "admission_id": None,
            "pinned_stock": True,
        }
    return {}


def _assess_adapters(mode: str, services, case_id: str, target_url: str, contracts,
                     args, out_dir: Path, run_id: str, raw_manifest: RawManifest, *,
                     tools_enabled: bool, transport=None,
                     nuclei_runner=None, wpscan_runner=None, nuclei_plan=None):
    """LiveAdapter (recon) + the flag-gated tool route (nuclei / WPScan).

    In ``fake`` mode the tools are the offline fixture runners; in ``http`` mode
    they are the pinned subprocess runners.  Nothing is executed at construction
    time.

    D-082 F3.3: the nuclei runner is built from the **candidate** the plan admitted
    (template path/hash/id), not from the 24917 defaults.  When the model authors a
    template later in the same run the coordinator binds that runner to the admitted
    artifact (``bind_candidate``); the defaults are only the starting point and are
    recorded as such (``runner_binding``).
    """
    target_config = {case_id: {"base_url": target_url}}
    transport = transport or _assess_transport(mode, args)
    # 2026-11-23: bounded per-(cve, check) view budgets (config/excerpt-budgets.json).
    # Absent file -> no overrides -> the historical 8,000-char default everywhere.
    excerpt_budgets = load_excerpt_budgets()
    base = LiveAdapter(
        bridge=services.bridge,
        knowledge=services.knowledge,
        transport=transport,
        target_config=target_config,
        raw_dir=out_dir.resolve() / "raw",
        raw_manifest=raw_manifest,
        evidence_contracts=contracts,
        repo_root=REPO,
        excerpt_budgets=excerpt_budgets["budgets"],
        excerpt_budgets_meta=excerpt_budgets["meta"],
    )
    if not tools_enabled:
        return base, None, None

    pins = _assess_candidate_pins(nuclei_plan)
    if mode == "fake":
        nuclei_runner = nuclei_runner or FixtureNucleiRunner(
            services.bridge, manifest=raw_manifest, repo_root=REPO,
        )
        wpscan_runner = wpscan_runner or FixtureWpscanRunner(
            services.bridge, manifest=raw_manifest, repo_root=REPO,
        )
    else:
        origin = origin_of(target_url)
        workdir = out_dir.resolve() / "tools"
        runner_kwargs = {}
        if pins:
            runner_kwargs = {
                "template_path": Path(pins["template_path"]),
                "template_sha256": pins["template_sha256"],
                "template_id": pins["template_id"],
                # an approved catalog template is a multi-block/multi-request stock
                # artifact: it is bound under the pinned-stock gate, not the draft gate
                "pinned_stock": bool(pins.get("pinned_stock")),
            }
        nuclei_runner = nuclei_runner or SubprocessNucleiRunner(
            services.bridge, manifest=raw_manifest, workdir=workdir, run_id=run_id,
            allowed_origin=origin,
            binary=Path(getattr(args, "nuclei_binary", None) or DEFAULT_NUCLEI_BINARY),
            **runner_kwargs,
        )
        if pins and getattr(nuclei_runner, "is_live", False) and hasattr(nuclei_runner, "bind_candidate"):
            nuclei_runner.bind_candidate(
                template_path=pins["template_path"],
                template_sha256=pins["template_sha256"],
                template_id=pins["template_id"],
                pinned_stock=bool(pins.get("pinned_stock")),
            )
        wpscan_runner = wpscan_runner or SubprocessWpscanRunner(
            services.bridge, manifest=raw_manifest, workdir=workdir,
            binary=Path(getattr(args, "wpscan_binary", None) or WPSCAN_BINARY),
            run_id=run_id, allowed_origin=origin,
        )
    adapter = WpscanRoutingAdapter(
        base,
        wpscan_runner=wpscan_runner,
        bridge=services.bridge,
        runner=nuclei_runner,
        contracts=contracts,
        manifest=raw_manifest,
        knowledge=services.knowledge,
        target_url=target_url,
    )
    binding = (
        {"bound_to": "candidate", "template_id": pins.get("template_id"),
         "template_sha256": pins.get("template_sha256"),
         "admission_id": pins.get("admission_id")}
        if pins else
        {"bound_to": "default-pinned", "template_id": TEMPLATE_ID,
         "template_sha256": TEMPLATE_SHA256, "admission_id": None}
    )
    adapter.runner_binding = binding
    try:
        nuclei_runner.binding = dict(binding)
    except Exception:  # a foreign runner object without a writable attribute
        pass
    return adapter, nuclei_runner, wpscan_runner


def _assess_profiles() -> list:
    """Provenance note for the upload-success witness (D-094; no runtime override)."""
    try:
        from runtime.profiles import profile_notes
        return profile_notes()
    except Exception as exc:  # reporting only: never fail a run
        return [{"profile": None, "enabled": False, "error": f"{type(exc).__name__}: {exc}"}]


def _assess_tools_block(tools_enabled: bool, mode: str, args, nuclei_runner, wpscan_runner,
                        case_view: dict, *, nuclei_plan: Optional[dict] = None,
                        contracts=None, decided_assertions: Optional[dict] = None) -> dict:
    eligibility = wpscan_eligibility(case_view)
    dispatch = wpscan_candidate_capability(case_view, contracts,
                                           decided_assertions=decided_assertions)
    if tools_enabled:
        note = "tool overlays loaded; the planner may choose nuclei/WPScan candidates"
    elif str(getattr(args, "tools", "auto") or "auto") == "auto":
        note = ("auto resolved to OFF: pass --allow-native-tools on a loopback origin (native) "
                "or --transport fake (fixtures); this run is recon-only")
    else:
        note = "tools off: recon-only (the previous assessment behaviour)"
    return {
        "enabled": bool(tools_enabled),
        "requested": str(getattr(args, "tools", "auto") or "auto"),
        "transport": mode,
        "allow_native_tools": bool(getattr(args, "allow_native_tools", False)),
        "note": note,
        "wpscan": {
            "runner": getattr(wpscan_runner, "name", None),
            "is_live": bool(getattr(wpscan_runner, "is_live", False)),
            "version": getattr(wpscan_runner, "version", WPSCAN_VERSION_PIN),
            "fixture": (bool(wpscan_runner) and not bool(getattr(wpscan_runner, "is_live", False))),
            #: static metadata only (report) -- NOT a dispatch capability
            "eligibility": eligibility,
            "run_eligible": bool(tools_enabled and eligibility["eligible"]),
            #: D-082 §4: the only dispatch basis is a wired wpscan_* contract
            "dispatch": {**dispatch, "runner_invoked": False},
        },
        "nuclei": {
            "runner": getattr(nuclei_runner, "name", None),
            "is_live": bool(getattr(nuclei_runner, "is_live", False)),
            "version": NUCLEI_VERSION,
            "template_id": getattr(nuclei_runner, "template_id", None) or TEMPLATE_ID,
            "template_rel": TEMPLATE_REL,
            "template_sha256": getattr(nuclei_runner, "template_sha256", None) or TEMPLATE_SHA256,
            "binary_sha256": getattr(nuclei_runner, "binary_sha256", None) or BINARY_SHA256,
            #: D-082 F3.3: was this runner built/bound for a candidate or the pin?
            "runner_binding": getattr(nuclei_runner, "binding", None)
                              or {"bound_to": ("default-pinned"
                                               if (getattr(nuclei_runner, "template_sha256", None)
                                                   in (None, TEMPLATE_SHA256))
                                               else "candidate")},
            #: per-candidate view: a draft is a model template, not the pinned one
            "candidate": {
                "scheduled_check": (nuclei_plan or {}).get("scheduled_check"),
                "template_origin": (nuclei_plan or {}).get("template_origin"),
                "catalog_status": (nuclei_plan or {}).get("status"),
                "execution_gate": (nuclei_plan or {}).get("execution"),
                "admission": ((nuclei_plan or {}).get("admission") or {}).get("state"),
                "admission_id": ((nuclei_plan or {}).get("admission") or {}).get("admission_id"),
                #: D-108: for an approved CVE the draft record lives under
                #: ``condition_draft`` (D-106 keeps the approved plan untouched), so the
                #: binding is read from there when the plan itself carries none.
                "native_binding": ((nuclei_plan or {}).get("native_binding")
                                   or ((nuclei_plan or {}).get("condition_draft") or {}
                                       ).get("native_binding")),
                "draft_execution": ((nuclei_plan or {}).get("draft_execution")
                                    or ((nuclei_plan or {}).get("condition_draft") or {}
                                        ).get("draft_execution")),
            },
        },
        "decision_policy": WPSCAN_DECISION_POLICY,
    }


def _assess_no_knowledge(run_id: str, url: str, cve_id: str) -> dict:
    """A valid CVE outside the frozen mapping: honest Unknown, not an error."""
    return {
        "ok": True,
        "command": "assess",
        "mode": "assess",
        "run_id": run_id,
        "target": url,
        "cve_id": cve_id,
        "prediction": "Unknown",
        "reason": (
            "CVE is valid but has no reviewed public mapping entry in the frozen "
            "public knowledge; the runtime cannot build B/P_i checks for it."
        ),
        "evidence_refs": [],
        "run_status": "completed",
        "stop_reason": "no-cve-knowledge",
        "missing": [{
            "assertion": "CVE knowledge",
            "needed_evidence": "a reviewed public mapping/advisory entry for this CVE",
            "blocker": "CVE not present in the frozen 32-CVE collector/mapping",
        }],
        "B": "Unknown",
        "P_i": [],
        "rounds": 0,
        "n_tasks": 0,
        "n_claims": 0,
        "tool_sequence": [],
        "steps": [],
        "nuclei_trace": {},
        "trace": {},
        "tools": {"enabled": False},
        "diagnostics": [],
        "conflicts": [],
        "not_a_benchmark": True,
    }


def _assess_validation_controls(args, cve_id: str) -> dict:
    """The trusted validator's typed control set for one CVE (D-097 §4).

    Loaded from ``--validation-controls-dir`` (default
    ``config/validation-controls``) — a **separate registry** from the
    ``--draft-fixture-dir`` static-draft lookup.  Splitting them is the point of
    D-097 §4: a directory that can supply a pre-built YAML must never be able to
    supply the material that validates the model's fresh candidate, because the
    coordinator would then "pass" a draft the model never wrote.

    Controls are *validation* material: they never become target evidence, the
    model never receives their bytes, and the run's report carries only the
    hash-bound attestation.
    """
    from runtime.template_draft import find_control_set

    directory = getattr(args, "validation_controls_dir", None)
    found = find_control_set(cve_id, Path(directory) if directory else None)
    if not found.get("found"):
        return {}
    return {str(cve_id).upper(): found["control_set"]}


def _run_assess(args, *, providers=None, transport=None, nuclei_runner=None,
                wpscan_runner=None) -> dict:
    """Run one agentic assessment: URL + CVE -> verdict + reason + evidence refs.

    The loop is the normal Coordinator loop (planner -> executor -> worker ->
    verifier -> conclusion).  No scripted sequence is used; the optional
    ``providers``/``transport``/runner arguments are the same seam the tests use
    to inject deterministic mock providers and offline fixtures.
    """
    url = str(getattr(args, "url", None) or "").strip()
    cve_id = str(getattr(args, "cve", None) or "").strip().upper()
    provider_name = str(getattr(args, "provider", None) or "deepseek")
    mode = str(getattr(args, "transport", None) or "http")
    if not url:
        return {"ok": False, "command": "assess", "error": "--url is required", "rc": 2}
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return {"ok": False, "command": "assess",
                "error": f"--url must be an http(s) URL (got {url!r})", "rc": 2}
    if (parts.username is not None or parts.password is not None or parts.query
            or parts.fragment or (parts.path or "/") not in ("", "/")):
        return {
            "ok": False, "command": "assess",
            "error": f"--url must be an origin URL with no path/query/userinfo (got {url!r})",
            "reason": "the run's probe allowlist is origin-rooted; a base path would silently "
                      "compose different request URLs",
            "rc": 2,
        }
    runtime_url = origin_of(url)
    if runtime_url is None:
        return {"ok": False, "command": "assess",
                "error": f"--url is not a usable origin (got {url!r})", "rc": 2}
    if not _CVE_ID_RE.match(cve_id):
        return {"ok": False, "command": "assess",
                "error": f"--cve must be a CVE id (got {cve_id!r})", "rc": 2}

    run_id = getattr(args, "run_id", None) or (
        "assess-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    )
    out_dir = Path(getattr(args, "out", None) or (DEFAULT_RUNS / run_id)).resolve()
    if out_dir.exists() and any(out_dir.iterdir()):
        print(json.dumps({"ok": False, "error": f"run directory already exists and is not empty: {out_dir}"},
                         indent=1), file=sys.stderr)
        return {"ok": False, "rc": 2}

    tools_enabled = _assess_tool_enabled(args)
    try:
        generation_enabled = _assess_generation_enabled(args)
    except ValueError as exc:
        payload = {"ok": False, "command": "assess", "mode": "assess",
                   "error": str(exc), "rc": 2}
        print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
        return payload
    if tools_enabled and mode == "http":
        if not getattr(args, "allow_native_tools", False):
            payload = {
                "ok": False, "command": "assess", "mode": "assess",
                "error": "native tools are enabled but --allow-native-tools is missing",
                "reason": "the pinned WPScan/nuclei binaries may only run on the approved lab "
                          "(D-074); use --tools off for a recon-only assessment, --transport fake "
                          "for the offline fixtures, or pass --allow-native-tools with a loopback URL",
                "fallback": False, "rc": 2,
            }
            print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
            return payload
        host = (parts.hostname or "").lower()
        if host not in LOOPBACK_HOSTS:
            payload = {
                "ok": False, "command": "assess", "mode": "assess",
                "error": f"--allow-native-tools requires a loopback origin (got {host!r})",
                "reason": "D-074 scopes the real WPScan/nuclei runners to the existing loopback lab",
                "fallback": False, "rc": 2,
            }
            print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
            return payload

    raw_manifest = RawManifest(run_id)
    services = Services(raw_manifest=raw_manifest)

    if cve_id not in services.knowledge.cve_ids():
        payload = _assess_no_knowledge(run_id, url, cve_id)
        print(json.dumps(payload, indent=1, ensure_ascii=False))
        return {**payload, "rc": 0}

    try:
        case_id, case_metadata_source = _assess_case_id(
            services, cve_id, getattr(args, "case_id", None), url=runtime_url,
        )
    except ValueError as exc:
        payload = {"ok": False, "command": "assess", "error": redact(str(exc)), "rc": 2}
        print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
        return payload

    knowledge = services.knowledge.get(cve_id)
    assessment_id = services.bridge.assessment_id(case_id)
    case_view = services.bridge.case_view(assessment_id)

    # D-082 F3: native authorisation is *derived* from the scope this CLI already
    # validated (tools on + live transport + explicit --allow-native-tools +
    # loopback origin), never hard-wired.  It is still only one input: a candidate
    # must also pass the gate, match its pinned YAML hash and sit inside the run's
    # request allowlist before `runtime.nuclei_admission` creates a native action.
    live_scope = bool(
        tools_enabled
        and mode == "http"
        and getattr(args, "allow_native_tools", False)
        and (parts.hostname or "").lower() in LOOPBACK_HOSTS
    )

    with _assess_tool_flags(tools_enabled):
        contracts = _assess_contracts(services, tools_enabled)
        # D-075 §2/§3: catalog lookup + scheduler plan.  A passed draft is merged
        # in memory only; the frozen live/replay/nuclei documents are not edited.
        # The transport mode is passed through so a gate-passed draft stays
        # fixture-only: on `--transport http` it is traced (lookup + gate verdict)
        # but kept pending, never merged into the executable contracts.
        nuclei_plan = build_nuclei_plan(
            cve_id=cve_id,
            knowledge=knowledge,
            case_view=case_view,
            evidence_contracts=contracts,
            enabled=tools_enabled,
            repo_root=REPO,
            transport=mode,
            target_url=runtime_url,
            # Fixture drafts are opt-in offline material (D-082 §2): the runtime
            # never picks up config/template-drafts on its own.
            drafts_dir=(Path(args.draft_fixture_dir)
                        if getattr(args, "draft_fixture_dir", None) else None),
            live_scope_approved=live_scope,
            generation_enabled=generation_enabled,
        )
        if nuclei_plan.get("contracts"):
            contracts = with_draft_contracts(
                contracts,
                contracts=nuclei_plan.get("contracts") or {},
                probe_additions=nuclei_plan.get("probe_additions") or {},
                meta={"draft_overlay": {
                    "checks": sorted(nuclei_plan.get("contracts") or {}),
                    "draft": (nuclei_plan.get("draft") or {}).get("path"),
                    "draft_sha256": (nuclei_plan.get("draft") or {}).get("sha256"),
                    "transport": mode,
                    "note": "in-memory executable draft; frozen contract documents are not edited",
                }},
            )
        groups = gate_check_groups(
            services.evidence.dependencies_doc.get("check_groups") or {},
            enabled=tools_enabled, demo=tools_enabled,
        )
        drafter_reason = None
        if providers is None:
            try:
                providers, drafter_reason = _assess_providers(
                    provider_name, services, contracts,
                    Path(getattr(args, "config", str(DEFAULT_CONFIG))),
                    generation_enabled=generation_enabled,
                )
            except ProviderError as exc:
                message = redact(str(exc))
                env_names = list(KEY_ENV_BY_ROLE.values()) + list(MODEL_ENV_BY_ROLE.values())
                payload = {
                    "ok": False, "command": "assess", "mode": "assess",
                    "provider": provider_name, "error": message,
                    "missing_env": [name for name in env_names if name in message],
                    "fallback": False, "rc": 1,
                }
                print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
                return payload
            except Exception as exc:
                payload = {
                    "ok": False, "command": "assess", "mode": "assess",
                    "provider": provider_name,
                    "error": redact(f"{type(exc).__name__}: {exc}"),
                    "missing_env": [], "fallback": False, "rc": 1,
                }
                print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
                return payload

        try:
            adapter, nuclei_runner_used, wpscan_runner_used = _assess_adapters(
                mode, services, case_id, runtime_url, contracts, args, out_dir, run_id, raw_manifest,
                tools_enabled=tools_enabled, transport=transport,
                nuclei_runner=nuclei_runner, wpscan_runner=wpscan_runner,
                nuclei_plan=nuclei_plan,
            )
        except Exception as exc:
            payload = {
                "ok": False, "command": "assess", "mode": "assess",
                "error": redact(f"{type(exc).__name__}: {exc}"),
                "fallback": False, "rc": 2,
            }
            print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
            return payload
        request = services.bridge.assessment_request(
            assessment_id,
            allowed_paths=adapter.allowed_paths_for(cve_id, knowledge),
            catalog_version=DEFAULT_CATALOG_VERSION,
            access_model="U",
            target_url=runtime_url,
        )
        executor = Executor(request, adapter, run_id, mode="live")
        ledger = Ledger(run_id)
        from runtime.template_research import DRAFTER_ROLE

        draft_provider = (providers or {}).get(DRAFTER_ROLE)
        draft_controls = _assess_validation_controls(args, cve_id)
        coordinator = Coordinator(
            request=request,
            knowledge=knowledge,
            ledger=ledger,
            providers=providers,
            executor=executor,
            replay_adapter=adapter,
            methods_ctx=services.ctx,
            bridge=services.bridge,
            worker_mode="evidence",
            skills=services.skills,
            source_dependency_groups=groups,
            b_deriver=conclusion_rules.b_from_version_claim,
            raw_manifest=raw_manifest,
            evidence_contracts=contracts,
            nuclei_plan=nuclei_plan,
            draft_provider=draft_provider,
            draft_dir=(out_dir / "drafts") if tools_enabled else None,
            draft_sources_root=getattr(args, "draft_sources_root", None),
            draft_surfaces_root=getattr(args, "draft_surfaces_root", None),
            draft_controls=draft_controls,
            draft_provider_reason=(drafter_reason if draft_provider is None
                                   else None),
            live_scope_approved=live_scope,
            generation_enabled=generation_enabled,
            # D-093 §A: the normal assessment path runs the two initial branches
            # concurrently; the sequential mode remains available and labelled for
            # offline replay/back-compat.
            scheduler_mode=SCHEDULER_PARALLEL,
        )
        try:
            result = coordinator.run()
            decision = result.decision
            analysis = result.get("result") or {}
            summary = _case_summary(ledger, assessment_id, decision, result)
        except Exception as exc:  # R5: an errored case must still write its bundle
            decision = None
            analysis = {}
            summary = _crashed_case_summary(assessment_id, cve_id, exc)
            result = {"reasons": [], "evidence": {}}
        # D-082 F3: the runner may have been (re)bound to an admitted candidate
        # during the run, so the report must name the runner that actually served it
        # instead of the placeholder built at construction time.
        nuclei_runner_used = getattr(adapter, "runner", nuclei_runner_used)
        # D-106 reporting fix (2026-11-23 targeted measure §4.1): the coordinator
        # works on its own copy of the catalog plan (``dict(nuclei_plan)``) and
        # records the run-time decisions on it — ``generation_trigger``,
        # ``condition_draft`` and, on the ``missing`` branch, ``scheduled`` /
        # ``scheduled_check`` / ``draft_execution``.  Every post-run report block
        # must describe the plan the run actually used: reading the pre-run dict
        # made ``generation_funnel`` say ``applies=false / not_applicable`` while
        # ``draft_research`` in the same report recorded
        # ``model-research-condition`` + ``drafted`` (4/4 6340 cases).
        nuclei_plan = coordinator.nuclei_plan or nuclei_plan

        steps = assessment_steps(ledger.records, assessment_id) if decision is not None else []
        if decision is None:
            missing = [{
                "assertion": "verdict",
                "needed_evidence": "a completed coordinator run",
                "blocker": summary["diagnostics"][0]["reason"] if summary.get("diagnostics") else "unhandled exception",
            }]
            refs = []
            reason = missing[0]["blocker"]
            prediction = "Unknown"
            run_status = "error"
            stop_reason = "unhandled-exception"
            B = "Unknown"
            p_values = []
            rounds = 0
        else:
            missing = build_missing(decision.unresolved_claims, knowledge)
            if decision.prediction == "Unknown" and not missing:
                missing = [{
                    "assertion": "verdict",
                    "needed_evidence": "accepted evidence for B and at least one impact path",
                    "blocker": decision.stop_reason or "no accepted evidence",
                }]
            refs = evidence_refs(decision, ledger.records, assessment_id)
            reasons = [str(item) for item in (analysis.get("reasons") or [])]
            reason = " | ".join(reasons) if reasons else (decision.stop_reason or "")
            prediction = decision.prediction
            run_status = decision.run_status
            stop_reason = decision.stop_reason
            B = decision.B
            p_values = [item.get("value") for item in (decision.P_i or [])]
            rounds = decision.rounds

        contract_meta = contracts.provenance() if hasattr(contracts, "provenance") else {}
        trace_block = (nuclei_trace(ledger.records, assessment_id)
                       if decision is not None else {})
        generation_funnel = build_generation_funnel(
            cve_id=cve_id,
            catalog_status=nuclei_plan.get("status"),
            generation_enabled=generation_enabled,
            plan=nuclei_plan,
            draft_research=trace_block.get("draft_research"),
            nuclei_trace=trace_block,
            steps=steps,
        )
        basis_view = (_evidence_basis_view(analysis) if decision is not None
                      else {"evidence_basis": None, "impact_confirmed": None})
        report = {
            "ok": run_status != "error",
            "command": "assess",
            "mode": "assess",
            "not_a_benchmark": True,
            "run_id": run_id,
            "target": url,
            "cve_id": cve_id,
            "prediction": prediction,
            #: D-093b reporting fix: the D-092 basis is a report field, not a fact a
            #: consumer has to re-derive from ``reason`` + ``decisive_evidence``.
            #: With no decision (errored run) no basis is claimed (``None``).
            "evidence_basis": basis_view["evidence_basis"],
            "impact_confirmed": basis_view["impact_confirmed"],
            "reason": reason,
            "evidence_refs": refs,
            "run_status": run_status,
            "stop_reason": stop_reason,
            "missing": missing,
            "B": B,
            "P_i": p_values,
            "rounds": rounds,
            "n_tasks": summary.get("n_tasks", 0),
            "n_claims": summary.get("n_claims", 0),
            "n_verifications": summary.get("n_verifications", 0),
            "tool_sequence": tool_sequence(steps),
            "steps": steps,
            "version_claims": version_claims(steps),
            "nuclei_trace": trace_block,
            "scheduler": (result.get("scheduler") if isinstance(result, dict) else None)
                         or {"mode": "unknown", "runtimes_overlap": None},
            "profiles": _assess_profiles(),
            "nuclei_catalog": nuclei_plan.get("catalog") or {},
            "draft_research": trace_block.get("draft_research"),
            "generation": {
                "enabled": generation_enabled,
                "flag": f"--generation {'on' if generation_enabled else 'off'}",
                "policy": "model research+author branch (D-082 §2 / D-087 §2)",
                "role": "drafter",
                "discriminator": (
                    "the explicit flag decides this branch; a missing drafter key/model is "
                    "NEVER read as generation-off"
                ),
                "drafter_reason": (None if generation_enabled
                                   else GENERATION_DISABLED_REASON) or drafter_reason,
            },
            "generation_funnel": generation_funnel,
            "trace": summary.get("trace") or {},
            "tools": _assess_tools_block(
                tools_enabled, mode, args, nuclei_runner_used, wpscan_runner_used, case_view,
                nuclei_plan=nuclei_plan, contracts=contracts,
                decided_assertions=(
                    {key: (value or {}).get("value")
                     for key, value in ledger.assertion_state(
                         assessment_id, cve_id, coordinator.scope_key).items()}
                    if decision is not None else None
                ),
            ),
            "contracts": {
                "live_v5_sha256": services.live_contracts_meta.get("sha256"),
                "nuclei_overlay": contract_meta.get("nuclei_overlay"),
                "demo_overlay": contract_meta.get("demo_overlay"),
                "draft_overlay": contract_meta.get("draft_overlay"),
                "merged_n_checks": len(contracts),
                "note": "overlays are merged in memory only; the frozen replay/live-v5 documents are not edited",
            },
            "policy": {
                "loopback_native_tools": True,
                "redirect_followed": False,
                "worker_mode": "evidence",
                "cve_knowledge": "frozen mapping + public snapshot (no lab metadata sent to a model)",
                "case_metadata": "evaluator-side label-free product/identity view only",
                "tool_flags": list(ASSESS_TOOL_FLAGS),
            },
            "case_id": case_id,
            "case_metadata_source": case_metadata_source,
            "diagnostics": summary.get("diagnostics") or [],
            "conflicts": summary.get("conflicts") or [],
            "status_note": ASSESS_STATUS_NOTE,
            "provenance_note": ASSESS_PROVENANCE_NOTE,
            "outputs": {
                "ledger": "ledger.jsonl",
                "decisions": "decisions.json",
                "raw_manifest": "raw-manifest.json",
                "api_attempts": "api-attempts.jsonl",
                "assess_report": "assess-report.json",
                "provenance": "provenance.json",
                "manifest": "manifest.json",
            },
            "generated_at_utc": now_utc(),
        }

        api_attempts = [
            dict(attempt)
            for provider in providers.values()
            for attempt in (getattr(provider, "attempts", None) or [])
        ]
        def _records(obj, name) -> list:
            """``adapter.<name>`` whether it is a list attribute or a method.

            ``LiveAdapter.failures`` is a list; ``WpscanRoutingAdapter.failures`` is a
            method.  Calling the list raised ``TypeError`` and the whole provenance
            block (adapter provenance + failures + tool records) was silently dropped
            for every recon-only run — found while wiring the D-107 ``state_changes``
            report block.
            """
            value = getattr(obj, name, None)
            if callable(value):
                value = value()
            return list(value or [])

        try:
            adapter_provenance = adapter.provenance()
            adapter_failures = _records(adapter, "failures")
            wpscan_records = _records(adapter, "wpscan_records")
            nuclei_records = _records(adapter, "nuclei_records")
        except Exception:  # provenance is diagnostic; never hide the verdict
            adapter_provenance, adapter_failures = {}, []
            wpscan_records, nuclei_records = [], []

        # D-107: a state-changing probe that ran is an obligation, not a detail.
        # The report carries it (with the exact cleanup) so no run can be read as
        # "nothing to restore"; the scanner itself never deletes the comment.
        report["state_changes"] = (adapter_provenance or {}).get("state_changes") or {
            "n": 0, "entries": [], "restore_required": False, "restore": [],
            "note": "no state-changing probe ran in this assessment",
        }

        out_dir.mkdir(parents=True, exist_ok=True)
        ledger.write(out_dir)
        with (out_dir / "api-attempts.jsonl").open("w", encoding="utf-8") as handle:
            for attempt in api_attempts:
                handle.write(json.dumps(attempt, ensure_ascii=False, sort_keys=True) + "\n")
        (out_dir / "decisions.json").write_text(
            json.dumps({"run_id": run_id, "mode": "assess",
                        "decisions": [_decision_record(decision, analysis)]
                        if decision is not None else []},
                       indent=1, ensure_ascii=False, sort_keys=True),
            encoding="utf-8",
        )
        (out_dir / "assess-report.json").write_text(
            json.dumps(report, indent=1, ensure_ascii=False, sort_keys=True), encoding="utf-8"
        )
        raw_manifest.write(out_dir)
        (out_dir / "provenance.json").write_text(
            json.dumps({
                "run_id": run_id,
                "mode": "assess",
                "adapter": adapter_provenance,
                "wpscan_records": wpscan_records,
                "nuclei_records": nuclei_records,
                "failures": adapter_failures,
                "note": ASSESS_PROVENANCE_NOTE,
            }, indent=1, ensure_ascii=False, sort_keys=True),
            encoding="utf-8",
        )
        manifest = {
            "run_id": run_id,
            "mode": "assess",
            "target": url,
            "cve_id": cve_id,
            "case_id": case_id,
            "case_metadata_source": case_metadata_source,
            "provider": provider_name,
            "deepseek_calls": any(getattr(provider, "name", "") == "deepseek"
                                  for provider in providers.values()),
            "tools": report["tools"],
            "generation": report["generation"],
            "contracts": report["contracts"],
            "n_requests": adapter.request_count() if hasattr(adapter, "request_count") else 0,
            "prediction": prediction,
            "run_status": run_status,
            "stop_reason": stop_reason,
            "outputs": report["outputs"],
            "generated_at_utc": now_utc(),
        }
        (out_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=1, ensure_ascii=False, sort_keys=True), encoding="utf-8"
        )

        payload = dict(report)
        payload["out_dir"] = str(out_dir)
        payload["manifest"] = "manifest.json"
        payload["assess_report"] = "assess-report.json"
        payload["rc"] = 0 if payload["ok"] else 1
    print(json.dumps(payload, indent=1, ensure_ascii=False))
    return payload


def cmd_assess(args) -> int:
    payload = _run_assess(args)
    return int(payload.get("rc", 1))



# --------------------------------------------------------------------------- #
# demo (CVE-2021-24917, fixed sequence: recon -> WPScan -> nuclei -> verifier)
# --------------------------------------------------------------------------- #
DEMO_SOURCES = HERE / "config" / "evidence-sources-demo.json"
#: default pinned nuclei binary path (lab VM layout; override with --nuclei-binary)
DEFAULT_NUCLEI_BINARY = Path("/home/labtest/nuclei-pinned/nuclei")
#: demo cases of CVE-2021-24917 and the build state each one carries
DEMO_CASES = {
    "CVE-2021-24917__vuln": {"state": "vuln", "build": "WPS Hide Login 1.9"},
    "CVE-2021-24917__fixed": {"state": "fixed", "build": "WPS Hide Login 1.9.1 (patched)"},
}

#: D-074 first gate — a live demo run is one build against its own origin.
DEMO_LIVE_STATE_REASON = (
    "the live demo runs ONE build against ONE verified origin per run (D-074 first gate). "
    "The vulnerable build (WPS Hide Login 1.9) and the patched build (1.9.1) live on "
    "different origins (8830 vs 8831 in DEMO-24917.md), so the default --state all would "
    "send both cases to the same --target. Pass --state vuln with the vulnerable build's "
    "origin, or --state fixed with the patched build's origin."
)

#: ``ok`` only excludes ``run_status=error``; a partial run still printed ``ok: true``.
DEMO_STATUS_NOTE = (
    "per-case run_status: completed | partial (>=1 tool_error/unavailable observation; the "
    "verdict may still be Unknown for a missing tool) | error (infrastructure). "
    "ok=false only when a case is error — check any_partial/n_tool_errors/tool_failures and "
    "the trace before trusting ok."
)


def _demo_live_state_error(target, state: str):
    """D-074 first gate: reject ``--state all`` when a live ``--target`` is set."""
    if not target or (state and str(state) != "all"):
        return None
    return {
        "ok": False,
        "mode": "demo-live",
        "error": "live demo requires an explicit --state (vuln or fixed), one origin per run",
        "reason": DEMO_LIVE_STATE_REASON,
        "accepted": ["--state vuln", "--state fixed"],
        "rejected": "--state all (the default)",
        "rc": 2,
    }


def _demo_case_ids(raw_case, state: str = "all") -> list:
    """Resolve ``--case`` to concrete demo case ids (only CVE-2021-24917)."""
    token = str(raw_case or "").strip()
    if token == DEMO_CVE:
        case_ids = list(DEMO_CASES)
    elif token in DEMO_CASES:
        case_ids = [token]
    else:
        raise ValueError(
            f"demo supports CVE-2021-24917 only (got {token!r}); "
            f"accepted: {DEMO_CVE} or one of {sorted(DEMO_CASES)}"
        )
    if state and state != "all":
        case_ids = [c for c in case_ids if DEMO_CASES[c]["state"] == state]
        if not case_ids:
            raise ValueError(f"no demo case with state {state!r}")
    return case_ids


def _demo_providers(provider_name: str, services, contracts, config_path: Path) -> dict:
    """Mock contract interpreters bound to the merged demo contracts, or DeepSeek."""
    if provider_name == "mock":
        providers = {role: MockProvider(role) for role in ROLES}
        for role in ("recon", "nuclei", "specialist"):
            providers[role] = MockContractInterpreter(role, contracts)
        return providers
    if provider_name != "deepseek":
        raise ProviderError(f"unknown provider {provider_name!r}; expected mock or deepseek")
    config = load_agent_config(config_path)
    return resolve_role_providers(
        environ=os.environ,
        base_url=config["base_url"],
        models=config["models"],
        model_envs=config["model_envs"] or None,
        request_settings=config["request_settings"],
        role_request_settings=config["role_request_settings"],
        transport=_DEEPSEEK_TRANSPORT,
    )


def _demo_adapters(mode: str, services, merged, run_id: str, raw_manifest: RawManifest,
                   out_dir: Path, target_url, args, case_ids=None):
    """Build the base adapter + both tool runners for replay or live mode."""
    if mode == "replay":
        base_adapter = EvidenceReplayAdapter(
            services.bridge, raw_manifest=raw_manifest, sources_path=DEMO_SOURCES,
        )
        nuclei_runner = FixtureNucleiRunner(
            services.bridge, manifest=raw_manifest, repo_root=REPO,
        )
        wpscan_runner = FixtureWpscanRunner(
            services.bridge, manifest=raw_manifest, repo_root=REPO,
        )
    else:
        # one build, one origin: only the requested demo case is bound to the target
        target_config = {
            case_id: {"base_url": target_url}
            for case_id in (case_ids or DEMO_CASES)
        }
        base_adapter = LiveAdapter(
            bridge=services.bridge,
            knowledge=services.knowledge,
            transport=HttpTransport(timeout=float(getattr(args, "timeout", None) or 10.0)),
            target_config=target_config,
            raw_dir=out_dir.resolve() / "raw",
            raw_manifest=raw_manifest,
            evidence_contracts=merged,
            repo_root=REPO,
        )
        nuclei_runner = SubprocessNucleiRunner(
            services.bridge, manifest=raw_manifest, workdir=out_dir.resolve() / "tools",
            run_id=run_id, allowed_origin=origin_of(target_url),
            binary=Path(getattr(args, "nuclei_binary", None) or DEFAULT_NUCLEI_BINARY),
        )
        wpscan_runner = SubprocessWpscanRunner(
            services.bridge, manifest=raw_manifest, workdir=out_dir.resolve() / "tools",
            binary=Path(getattr(args, "wpscan_binary", None) or WPSCAN_BINARY),
            run_id=run_id, allowed_origin=origin_of(target_url),
        )
    adapter = WpscanRoutingAdapter(
        base_adapter,
        wpscan_runner=wpscan_runner,
        bridge=services.bridge,
        runner=nuclei_runner,
        contracts=merged,
        manifest=raw_manifest,
        knowledge=services.knowledge,
        target_url=target_url if mode == "live" else None,
    )
    return adapter, nuclei_runner, wpscan_runner


def _demo_case_entry(case_id: str, cve_id: str, assessment_id: str, out: dict) -> dict:
    decision = out["decision"]
    result = out.get("result") or {}
    steps = out.get("steps") or []
    wpscan = next((step["tool"]["provenance"].get("wpscan") for step in steps
                   if step["check_id"] == "wpscan_24917_version"
                   and step["tool"]["provenance"].get("wpscan")), {}) or {}
    nuclei = next((step["tool"]["provenance"].get("nuclei") for step in steps
                   if step["check_id"] == "nuclei_24917"
                   and step["tool"]["provenance"].get("nuclei")), {}) or {}
    reasons = [str(item) for item in (result.get("reasons") or [])]
    return {
        "assessment_id": assessment_id,
        "case_id": case_id,
        "cve_id": cve_id,
        "build": DEMO_CASES[case_id]["build"],
        "prediction": decision.prediction,
        "B": decision.B,
        "P_i": [{"path_id": item.get("path_id"), "value": item.get("value"),
                 "conditions": item.get("conditions") or []} for item in (decision.P_i or [])],
        "stop_reason": decision.stop_reason,
        "run_status": decision.run_status,
        "n_tool_errors": int(out.get("n_tool_errors") or 0),
        "rounds": decision.rounds,
        "reasons": reasons,
        "verdict_reason": " | ".join(reasons) if reasons else decision.stop_reason,
        "claims": [
            {"assertion_id": step["claim"].get("assertion_id"), "value": step["claim"].get("value"),
             "acceptance": step["claim"].get("acceptance"), "check_id": step["check_id"],
             "independent": step["verifier"].get("independent"),
             "dependency_group": step["verifier"].get("dependency_group")}
            for step in steps if step.get("claim")
        ],
        "tool_sequence": [step["check_id"] for step in steps],
        "trace": steps,
        "evidence_labels": {
            "recon": "saved HTTP capture (D-042 captures-v4 readme)",
            "wpscan": ("SIMULATED fixture — not a captured WPScan run"
                       if wpscan and not wpscan.get("is_live")
                       else "live WPScan output (demo mode)"),
            "nuclei": ("saved V12 nuclei scan (real capture)"
                       if nuclei and not nuclei.get("is_live")
                       else "live nuclei run (demo mode)"),
        },
        "tool_evidence": {"wpscan": wpscan, "nuclei": nuclei},
        "conflicts": decision.conflicts,
        "diagnostics": out.get("diagnostics") or [],
    }


def _demo_wire_case(services, merged, groups, providers, adapter, case_id: str,
                    run_id: str, target_url: str, mode: str, ledger):
    """Wire one demo assessment (request/executor/coordinator) — shared with the tests."""
    assessment_id = services.bridge.assessment_id(case_id)
    case_view = services.bridge.case_view(assessment_id)
    knowledge = services.knowledge.get(case_view["cve_id"])
    request = services.bridge.assessment_request(
        assessment_id,
        allowed_paths=adapter.allowed_paths_for(case_view["cve_id"], knowledge),
        catalog_version=DEFAULT_CATALOG_VERSION,
        access_model="U",
        target_url=target_url,
    )
    executor = Executor(request, adapter, run_id, mode="live" if mode == "live" else "offline")
    coordinator = Coordinator(
        request=request,
        knowledge=knowledge,
        ledger=ledger,
        providers=providers,
        executor=executor,
        replay_adapter=adapter,
        methods_ctx=services.ctx,
        bridge=services.bridge,
        worker_mode="evidence",
        skills=services.skills,
        source_dependency_groups=groups,
        b_deriver=conclusion_rules.b_from_version_claim,
        raw_manifest=getattr(adapter, "manifest", None),
        evidence_contracts=merged,
    )
    return {
        "assessment_id": assessment_id,
        "case_view": case_view,
        "knowledge": knowledge,
        "request": request,
        "executor": executor,
        "coordinator": coordinator,
    }


def _run_demo(args) -> dict:
    target = getattr(args, "target", None)
    mode = "live" if target else "replay"
    provider_name = getattr(args, "provider", None) or "mock"
    state = getattr(args, "state", None) or "all"
    if target and not getattr(args, "allow_native_tools", False):
        payload = {
            "ok": False,
            "mode": "demo-live",
            "error": "live demo is not enabled",
            "reason": (
                "the real WPScan/nuclei binaries may only run on the lab after the tool scope is "
                "approved (demo spec §0/§6). Use --replay for the offline demo, or pass "
                "--allow-native-tools together with --target <loopback> once the lab scope is approved."
            ),
            "fallback": False,
            "rc": 2,
        }
        print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
        return payload
    live_state_error = _demo_live_state_error(target, state)
    if live_state_error is not None:
        print(json.dumps(live_state_error, indent=1, ensure_ascii=False), file=sys.stderr)
        return live_state_error
    try:
        case_ids = _demo_case_ids(getattr(args, "case", None), state)
    except ValueError as exc:
        payload = {"ok": False, "mode": "demo", "error": redact(str(exc)), "rc": 2}
        print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
        return payload
    if target:
        parsed_target = origin_of(target)
        if parsed_target is None:
            payload = {"ok": False, "mode": "demo-live",
                       "error": f"--target must be an http(s) origin (got {target!r})", "rc": 2}
            print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
            return payload

    run_id = getattr(args, "run_id", None) or (
        "demo-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    )
    out_dir = Path(args.out) if getattr(args, "out", None) else DEFAULT_RUNS / run_id
    out_dir = out_dir.resolve()
    if out_dir.exists() and any(out_dir.iterdir()):
        print(json.dumps({"ok": False, "error": f"run directory already exists and is not empty: {out_dir}"},
                         indent=1), file=sys.stderr)
        return {"ok": False, "rc": 2}

    raw_manifest = RawManifest(run_id)

    # The demo flags are scoped to this run: the module defaults stay OFF.
    with demo_flags():
        services = Services(raw_manifest=raw_manifest)
        merged = with_demo_contracts(
            with_nuclei_contracts(services.live_contracts, overlay=load_nuclei_contracts(), enabled=True),
            overlay=load_demo_contracts(),
            enabled=True,
        )
        groups = gate_check_groups(
            services.evidence.dependencies_doc.get("check_groups") or {},
            enabled=True,
            demo=True,
        )
        try:
            providers = _demo_providers(
                provider_name, services, merged, Path(getattr(args, "config", str(DEFAULT_CONFIG))),
            )
        except Exception as exc:
            payload = {"ok": False, "mode": f"demo-{mode}", "provider": provider_name,
                       "error": redact(f"{type(exc).__name__}: {exc}"), "rc": 1}
            print(json.dumps(payload, indent=1, ensure_ascii=False), file=sys.stderr)
            return payload

        adapter, nuclei_runner, wpscan_runner = _demo_adapters(
            mode, services, merged, run_id, raw_manifest, out_dir, target, args,
            case_ids=case_ids,
        )
        target_url = target or NEUTRAL_TARGET_URL
        ledger = Ledger(run_id)
        decisions = []
        entries = []
        for case_id in case_ids:
            assessment_id = services.bridge.assessment_id(case_id)
            case_view = services.bridge.case_view(assessment_id)
            wired = _demo_wire_case(
                services, merged, groups, providers, adapter, case_id, run_id,
                target_url, mode, ledger,
            )
            try:
                out = run_demo_case(coordinator=wired["coordinator"], executor=wired["executor"])
                decisions.append(_decision_record(out["decision"], out.get("result") or {}))
                entries.append(_demo_case_entry(case_id, case_view["cve_id"], assessment_id, out))
            except Exception as exc:
                summary = _crashed_case_summary(assessment_id, case_view.get("cve_id"), exc)
                entries.append({
                    "assessment_id": assessment_id,
                    "case_id": case_id,
                    "cve_id": case_view.get("cve_id"),
                    "build": DEMO_CASES[case_id]["build"],
                    "prediction": "Unknown",
                    "B": None,
                    "P_i": [],
                    "stop_reason": "unhandled-exception",
                    "run_status": "error",
                    "n_tool_errors": 0,
                    "rounds": 0,
                    "reasons": [summary["diagnostics"][0]["reason"]],
                    "verdict_reason": summary["diagnostics"][0]["reason"],
                    "claims": [],
                    "tool_sequence": [],
                    "trace": [],
                    "evidence_labels": {},
                    "tool_evidence": {},
                    "conflicts": [],
                    "diagnostics": summary["diagnostics"],
                })

        adapter_provenance = adapter.provenance()
        failures = list(adapter.failures())
        for entry in entries:
            entry["tool_failures"] = [
                dict(item) for item in failures
                if item.get("assessment_id") == entry["assessment_id"]
            ]
        run_statuses = {entry["case_id"]: entry["run_status"] for entry in entries}
        any_error = any(entry["run_status"] == "error" for entry in entries)
        any_partial = any(entry["run_status"] == "partial" for entry in entries)
        n_tool_errors = sum(int(entry.get("n_tool_errors") or 0) for entry in entries)
        report = {
            "run_id": run_id,
            "mode": f"demo-{mode}",
            "case": DEMO_CVE,
            "not_a_measurement": True,
            "scripted_sequence": scripted_plan(),
            "provider": provider_name,
            "deepseek_calls": any(getattr(p, "name", "") == "deepseek" for p in providers.values()),
            "generated_at_utc": now_utc(),
            "mapping": {"sha256": services.mapping_info["sha256"], "expected_sha256": MAPPING_SHA256},
            "contracts": {
                "frozen_replay": str((HERE / "config" / "evidence-contracts.json")),
                "live_v5_sha256": services.live_contracts_meta.get("sha256"),
                "demo_overlay": merged.provenance().get("demo_overlay") or {},
                "nuclei_overlay": merged.provenance().get("nuclei_overlay") or {},
                "merged_n_checks": len(merged),
                "note": "the merged object is in memory only; the frozen replay contract and "
                        "the live contract file are unchanged (anchors tested)",
            },
            "dependency_groups": {
                "gated_check_groups": groups,
                "applied_in_demo": [spec["check_id"] for spec in DEMO_SEQUENCE],
                "same_readme": {
                    "group": "same-readme:plugin_readme",
                    "checks": ["observe_plugin_readme_version", "wpscan_24917_version"],
                    "note": "WPScan reports the plugin version from the readme Stable tag, so the "
                            "two claims are one source and never counted as independent",
                },
            },
            "tools": {
                "wpscan": {
                    "runner": getattr(wpscan_runner, "name", ""),
                    "version": getattr(wpscan_runner, "version", WPSCAN_VERSION_PIN),
                    "is_live": bool(getattr(wpscan_runner, "is_live", False)),
                    "fixture": not bool(getattr(wpscan_runner, "is_live", False)),
                    "label": ("SIMULATED WPScan fixture — not a captured WPScan run"
                              if not getattr(wpscan_runner, "is_live", False)
                              else "live WPScan (loopback, passive)"),
                    "argv_pin": (merged["wpscan_24917_version"].get("tool") or {}).get("argv_pin"),
                },
                "nuclei": {
                    "runner": getattr(nuclei_runner, "name", ""),
                    "version": getattr(nuclei_runner, "version", ""),
                    "is_live": bool(getattr(nuclei_runner, "is_live", False)),
                    "label": ("saved V12 nuclei scan (real capture)"
                              if not getattr(nuclei_runner, "is_live", False)
                              else "live nuclei (loopback)"),
                },
            },
            "adapter": {
                "acquisition_mode": adapter.acquisition_mode,
                "instrument": adapter_provenance.get("instrument"),
                "wpscan": adapter_provenance.get("wpscan"),
                "nuclei_contracts": adapter_provenance.get("contracts"),
                "demo_contracts": adapter_provenance.get("demo_contracts"),
            },
            "policy": {
                "loopback_only": True,
                "redirect_followed": False,
                "wpscan": {
                    "api_token": False,
                    "enumerate": False,
                    "plugins_detection": "passive",
                    "no_update": True,
                },
                "touched_target": mode == "live",
            },
            "run_status": run_statuses,
            "any_partial": any_partial,
            "any_error": any_error,
            "n_tool_errors": n_tool_errors,
            "tool_failures": failures,
            "status_note": DEMO_STATUS_NOTE,
            "cases": entries,
        }

        out_dir.mkdir(parents=True, exist_ok=True)
        ledger.write(out_dir)
        (out_dir / "decisions.json").write_text(
            json.dumps({"run_id": run_id, "mode": report["mode"], "decisions": decisions},
                       indent=1, ensure_ascii=False, sort_keys=True),
            encoding="utf-8",
        )
        (out_dir / "demo-trace.json").write_text(
            json.dumps({"run_id": run_id, "mode": report["mode"],
                        "scripted_sequence": report["scripted_sequence"],
                        "cases": [{"case_id": e["case_id"], "trace": e["trace"]} for e in entries]},
                       indent=1, ensure_ascii=False, sort_keys=True),
            encoding="utf-8",
        )
        (out_dir / "demo-report.json").write_text(
            json.dumps(report, indent=1, ensure_ascii=False, sort_keys=True), encoding="utf-8"
        )
        raw_manifest.write(out_dir)
        (out_dir / "provenance.json").write_text(
            json.dumps({
                "run_id": run_id,
                "mode": report["mode"],
                "adapter": adapter_provenance,
                "wpscan_records": adapter.wpscan_records(),
                "nuclei_records": adapter.nuclei_records(),
                "tool_failures": adapter.failures(),
                "note": "claim -> observation -> redacted excerpt -> raw artifact; WPScan evidence "
                        "comes only from a WPScan output document (fixture labelled SIMULATED in "
                        "replay mode)",
            }, indent=1, ensure_ascii=False, sort_keys=True),
            encoding="utf-8",
        )
        manifest = {
            "run_id": run_id,
            "mode": report["mode"],
            "case": DEMO_CVE,
            "provider": provider_name,
            "n_cases": len(entries),
            "assessment_ids": [e["assessment_id"] for e in entries],
            "run_status": run_statuses,
            "any_partial": any_partial,
            "any_error": any_error,
            "n_tool_errors": n_tool_errors,
            "tools": report["tools"],
            "outputs": {
                "ledger": "ledger.jsonl",
                "ledger_summary": "ledger-summary.json",
                "decisions": "decisions.json",
                "demo_trace": "demo-trace.json",
                "demo_report": "demo-report.json",
                "raw_manifest": "raw-manifest.json",
                "provenance": "provenance.json",
            },
            "generated_at_utc": now_utc(),
        }
        (out_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=1, ensure_ascii=False, sort_keys=True), encoding="utf-8"
        )

    payload = {
        "ok": not any_error,
        "mode": report["mode"],
        "run_id": run_id,
        "case": DEMO_CVE,
        "provider": provider_name,
        "out_dir": str(out_dir),
        "ledger": str(out_dir / "ledger.jsonl"),
        "trace": str(out_dir / "demo-trace.json"),
        "report": str(out_dir / "demo-report.json"),
        "scripted_sequence": [s["check_id"] for s in DEMO_SEQUENCE],
        "not_a_measurement": True,
        "run_status": run_statuses,
        "any_partial": any_partial,
        "any_error": any_error,
        "n_tool_errors": n_tool_errors,
        "tool_failures": failures,
        "status_note": DEMO_STATUS_NOTE,
        "verdicts": [
            {
                "case_id": entry["case_id"],
                "build": entry["build"],
                "prediction": entry["prediction"],
                "B": entry["B"],
                "P_i": [p["value"] for p in entry["P_i"]],
                "run_status": entry["run_status"],
                "n_tool_errors": entry.get("n_tool_errors", 0),
                "tool_failures": entry.get("tool_failures") or [],
                "reason": entry["verdict_reason"],
                "claims": entry["claims"],
                "evidence_labels": entry["evidence_labels"],
            }
            for entry in entries
        ],
        "results": entries,
    }
    return {**payload, "rc": 0 if payload["ok"] else 1}


def cmd_demo(args) -> int:
    payload = _run_demo(args)
    if payload.get("ok") is not None:
        print(json.dumps(payload, indent=1, ensure_ascii=False))
    return payload["rc"]


def main(argv=None) -> int:
    # Load .env at CLI entry (idempotent; real environment values win).
    _autoload_dotenv()
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p_validate = sub.add_parser("validate-config", help="offline config/schema/mapping validation (no network)")
    p_validate.add_argument("--config", default=str(DEFAULT_CONFIG))
    p_validate.set_defaults(func=cmd_validate_config)

    p_replay = sub.add_parser("offline-replay", help="run the loop on the frozen replay corpus with MockProvider")
    p_replay.add_argument("--cases", nargs="*", default=None,
                          help="pilot case id(s), comma separated; default = the 10 catalog §6 cases")
    p_replay.add_argument("--run-id", default=None)
    p_replay.add_argument("--out", default=None, help="output directory (default runs/<run_id>)")
    p_replay.add_argument("--observations", default=None, help="override the frozen replay corpus path")
    p_replay.add_argument("--provider", choices=["mock", "deepseek"], default="mock")
    p_replay.add_argument("--config", default=str(DEFAULT_CONFIG))
    p_replay.set_defaults(func=cmd_offline_replay)

    p_evidence = sub.add_parser("evidence-replay",
                                help="redacted raw excerpt + contract -> worker claim -> verifier -> conclusion")
    p_evidence.add_argument("--cases", nargs="*", default=None,
                            help="pilot case id(s), comma separated; default = the 10 catalog §6 cases")
    p_evidence.add_argument("--run-id", default=None)
    p_evidence.add_argument("--out", default=None)
    p_evidence.add_argument("--observations", default=None,
                            help="override the frozen observations path (reference values stay test-side)")
    p_evidence.add_argument("--provider", choices=["mock", "deepseek"], default="mock")
    p_evidence.add_argument("--config", default=str(DEFAULT_CONFIG))
    p_evidence.set_defaults(func=cmd_evidence_replay)

    p_smoke = sub.add_parser("smoke", help="mock planning -> worker -> verifier -> conclusion smoke run (not a benchmark)")
    p_smoke.add_argument("--cases", nargs="*", default=None)
    p_smoke.add_argument("--run-id", default=None)
    p_smoke.add_argument("--out", default=None)
    p_smoke.add_argument("--observations", default=None)
    p_smoke.add_argument("--provider", choices=["mock", "deepseek"], default=None,
                         help="required: mock (offline regression) or deepseek (real HTTP; tests use a fake transport)")
    p_smoke.add_argument("--config", default=str(DEFAULT_CONFIG))
    p_smoke.set_defaults(func=cmd_smoke)

    p_assess = sub.add_parser(
        "assess",
        help="agentic assessment: one website URL + one CVE -> verdict/reason/evidence (D-075)",
    )
    p_assess.add_argument("--url", required=True, help="website URL (http/https)")
    p_assess.add_argument("--cve", required=True, help="one CVE id, e.g. CVE-2021-24917")
    p_assess.add_argument("--provider", choices=["mock", "deepseek"], default="deepseek",
                          help="role providers (default deepseek; never falls back to mock)")
    p_assess.add_argument("--transport", choices=["http", "fake"], default="http",
                          help="http = real recon transport; fake = deterministic offline transport")
    p_assess.add_argument("--tools", choices=["auto", "on", "off"], default="auto",
                          help="nuclei/WPScan overlays: auto = on with --allow-native-tools or "
                               "--transport fake; on = force; off = recon-only (old behaviour)")
    p_assess.add_argument("--generation", choices=["on", "off"], default="on",
                          help="model research+author branch for a `missing` catalog CVE: "
                               "on = default (D-082 §2); off = planned skip before any drafter "
                               "provider is built (D-087 §2; never simulated by a missing key)")
    p_assess.add_argument("--allow-native-tools", action="store_true",
                          help="actually run the pinned WPScan/nuclei binaries (loopback lab only)")
    p_assess.add_argument("--nuclei-binary", default=None,
                          help=f"pinned nuclei binary (default {DEFAULT_NUCLEI_BINARY}; sha256 must "
                               "match the c49588… pin)")
    p_assess.add_argument("--wpscan-binary", default=None,
                          help=f"WPScan binary (default {WPSCAN_BINARY}; version must match 3.8.28)")
    p_assess.add_argument("--case-id", default=None,
                          help="evaluator-side label-free case metadata / offline fixture selector ONLY; "
                               "it never decides the deployment of --url. Default: none — the assessment "
                               "runs from URL+CVE with a product view built from the public CVE snapshot")
    p_assess.add_argument("--draft-fixture-dir", default=None,
                          help="offline STATIC fixture drafts (config/template-drafts shape) for "
                               "tests/replay; the runtime never reads that directory on its own "
                               "(D-082 §2). D-097 §4: this directory is NOT the validation-controls "
                               "registry — it can supply a pre-built YAML but never the material "
                               "that validates a fresh model candidate")
    p_assess.add_argument("--validation-controls-dir", default=None,
                          help="trusted validator control-set registry (default "
                               "config/validation-controls). Separate from --draft-fixture-dir; the "
                               "gate reports controls_unavailable when a CVE has no entry (D-097 §4)")
    p_assess.add_argument("--draft-sources-root", default=None,
                          help="override the stored public-source root for the drafter (offline tests only)")
    p_assess.add_argument("--draft-surfaces-root", default=None,
                          help="override the observation-surface packet root (default "
                               "config/observation-surfaces; D-097 §2). A packet without a verified "
                               "surface leaves the branch pending instead of inventing an endpoint")
    p_assess.add_argument("--fake-responses", default=None,
                          help="offline fake-transport fixture {'METHOD URL': {status, headers, body}}")
    p_assess.add_argument("--run-id", default=None)
    p_assess.add_argument("--out", default=None, help="output directory (default runs/<run_id>)")
    p_assess.add_argument("--config", default=str(DEFAULT_CONFIG))
    p_assess.add_argument("--timeout", type=float, default=10.0,
                          help="per-request timeout in seconds (http transport)")
    p_assess.set_defaults(func=cmd_assess)

    p_demo = sub.add_parser(
        "demo",
        help="CVE-2021-24917 seminar demo: fixed sequence recon -> WPScan -> nuclei -> verifier",
    )
    p_demo.add_argument("--case", default=DEMO_CVE,
                        help=f"case to demo: {DEMO_CVE} (both builds) or one of {sorted(DEMO_CASES)}")
    p_demo.add_argument("--state", choices=["all", "vuln", "fixed"], default="all",
                        help="restrict to one build state (default all = both builds; a live "
                             "--target run REQUIRES --state vuln or --state fixed: one origin per build)")
    p_demo.add_argument("--replay", action="store_true",
                        help="offline demo (default): saved captures + SIMULATED, labelled WPScan fixture")
    p_demo.add_argument("--target", default=None,
                        help="live demo target: ONE loopback origin for the --state build "
                             "(requires the approved lab scope + --allow-native-tools)")
    p_demo.add_argument("--allow-native-tools", action="store_true",
                        help="actually run the pinned WPScan/nuclei binaries (lab scope required)")
    p_demo.add_argument("--wpscan-binary", default=None,
                        help=f"WPScan binary for the live demo (default {WPSCAN_BINARY})")
    p_demo.add_argument("--nuclei-binary", default=None,
                        help=f"pinned nuclei binary for the live demo (default {DEFAULT_NUCLEI_BINARY}; "
                             "sha256 must match the c49588… pin)")
    p_demo.add_argument("--provider", choices=["mock", "deepseek"], default="mock",
                        help="worker/verifier provider (mock = deterministic contract interpreter)")
    p_demo.add_argument("--run-id", default=None)
    p_demo.add_argument("--out", default=None, help="output directory (default runs/<run_id>)")
    p_demo.add_argument("--config", default=str(DEFAULT_CONFIG))
    p_demo.add_argument("--timeout", type=float, default=10.0,
                        help="per-request timeout in seconds (live transport)")
    p_demo.set_defaults(func=cmd_demo)


    p_live = sub.add_parser(
        "live",
        help="live Arm U acquisition over configured loopback targets (fake transport for offline checks)",
    )
    p_live.add_argument("--cases", nargs="*", default=None,
                        help="REQUIRED: one batch of case ids (comma separated). 2fa_on/2fa_off "
                             "share a container state, so live never defaults to all 10 cases")
    p_live.add_argument("--target-config", required=True,
                        help="JSON {case_id: {base_url, transport_location?}} (evaluator side)")
    p_live.add_argument("--transport", choices=["fake", "http"], default="http",
                        help="fake = deterministic offline transport (tests); http = real urllib")
    p_live.add_argument("--provider", choices=["mock", "deepseek"], default="mock")
    p_live.add_argument("--run-id", default=None)
    p_live.add_argument("--out", default=None, help="output directory (default runs/<run_id>)")
    p_live.add_argument("--config", default=str(DEFAULT_CONFIG))
    p_live.add_argument("--raw-dir", default=None,
                        help="raw capture directory (default <out>/raw)")
    p_live.add_argument("--fake-responses", default=None,
                        help="offline fake-transport fixture {'METHOD URL': {status, headers, body}}")
    p_live.add_argument("--timeout", type=float, default=10.0,
                        help="per-request timeout in seconds (http transport)")
    p_live.set_defaults(func=cmd_live)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
