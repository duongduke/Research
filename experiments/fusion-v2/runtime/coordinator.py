"""Coordinator loop: plan -> validate -> execute -> claim -> accept -> conclude.

Implements the skeleton spec §7 loop with no budget model.  The loop stops when

* (a) enough basis exists for a branch and no conflict on that branch
  (``enough-evidence``);
* (b) no allowed action can determine the missing part
  (``no-allowed-action`` / ``relevant-actions-exhausted``);
* (c) a repeated task fingerprint produced no new accepted claim
  (``no-progress``).

A hard iteration guard exists only as a liveness protection against a buggy
provider/adapter; it is **not** a research budget and no prediction depends on
it.
"""

from __future__ import annotations

import copy
import contextlib
import hashlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List, Optional

from schemas import (
    Claim,
    CVEKnowledge,
    Decision,
    Observation,
    PREDICTIONS,
    Task,
    task_fingerprint,
)
from provider.base import Provider, ProviderError
from rules import claims as claims_rules
from adapters.knowledge import public_view
from rules import conclusion as conclusion_rules
from runtime.executor import Executor, ExecutorError
from runtime.ledger import Ledger, now_utc
from runtime.nuclei_catalog import DRAFT_CHECK_PREFIX, is_nuclei_check
from runtime.generation_funnel import GENERATION_DISABLED_REASON
from runtime.nuclei_execution import (
    EVIDENCE_DERIVED_PROBE,
    EVIDENCE_FIXTURE,
    EVIDENCE_TEMPLATE,
    EVIDENCE_BINARY,
    gate_execution,
)
from runtime.nuclei_admission import (
    STATE_ADMITTED,
    admit_draft_candidate,
    native_action_summary,
    native_scope_profile,
)
from runtime.policy import redact_obj
from runtime.skills import SkillSet
from runtime.nuclei_runner import nuclei_enabled
from runtime.template_research import DRAFTER_ROLE, draft_template
from rules.versioning import normalize_version_token

__all__ = ["Coordinator", "CoordinatorResult", "COORDINATOR_SYSTEM", "WORKER_SYSTEM", "VERIFIER_SYSTEM",
           "SCHEDULER_SEQUENTIAL", "SCHEDULER_PARALLEL"]

#: D-093 §A: the two scheduler modes.  ``sequential`` is the historical
#: planner-one-task-per-round loop (offline replay / back-compat); ``parallel``
#: launches the Recon and Nuclei branches concurrently and is the normal
#: assessment path.  The mode is always recorded in the trace, never inferred.
SCHEDULER_SEQUENTIAL = "sequential"
SCHEDULER_PARALLEL = "parallel"

#: Stop reasons the coordinator itself understands.  A planner's free-text
#: ``stop_reason`` is a diagnostic, not a run-level reason: when it is not one of
#: these, an accepted no-decisive-check stop is recorded as ``no-allowed-action``.
CANONICAL_STOP_REASONS = frozenset({
    "enough-evidence",
    "no-allowed-action",
    "relevant-actions-exhausted",
    "no-progress",
    "unresolved-conflict",
    "coordinator-stop",
    "planner-stop-error",
    "hard-iteration-guard",
})

COORDINATOR_SYSTEM = (
    "You are the coordinator of a level-2 CVE applicability assessment. "
    "Choose at most one task from candidate_tasks. Return JSON only: "
    '{"kind":"plan","stop":false,"task_id":"...","discriminating_question":"...","why_useful":"..."} '
    'or {"kind":"plan","stop":true,"stop_reason":"..."}. '
    "Read conclusion_state before deciding to stop. Applicable has TWO evidence paths: "
    "(a) inferred: the product/version identity is identified, B=True and at least one "
    "impact path has every precondition True (P_i=True); (b) confirmed impact: an accepted "
    "impact_confirmed claim bound to this CVE observes the CVE-specific effect, and then "
    "the version may stay Unknown (the effect decides; the version is moot). "
    "So identity does NOT gate every conclusion: an untried identity check is decisive "
    "while the inferred path is the only route, and an impact check that could yield an "
    "accepted impact_confirmed claim is equally decisive even when identity/version is "
    "missing or B is not decided. Never invent a task id, never assume a predicate is true, "
    "never treat scanner silence as safety, and never stop while a running task could still "
    "decide a missing condition."
)

WORKER_SYSTEM = (
    "You are an evidence worker. Given one observation and the mapping's interpretation contract, "
    'return JSON only: {"kind":"claim","assertion_id":"...","value":"True|False|Unknown",'
    '"version":{"product":"<prefix or null>","version":"<bare canonical>","raw":"<original token>"} '
    'or null, "evidence_refs":["observation-id"],"source_group":"...","reason":"..."}. '
    "Use True/False only when the observation actually decided the predicate; otherwise Unknown. "
    "For a p_version_observed claim, include the structured version object: product is the "
    "prefix (e.g. Apache), version is the bare canonical token (e.g. 2.4.49), raw is the "
    "original token (e.g. Apache/2.4.49). "
    "Tool errors, no-match and missing credentials are Unknown, never false."
)

VERIFIER_SYSTEM = (
    "You cross-check a proposed claim against its evidence record. Return JSON only: "
    '{"kind":"verification","claim_id":"...","cross_check":"...","note":"..."}. '
    "You propose; the software decides acceptance."
)

_HARD_ITERATION_GUARD = 64
_NUCLEI_PREFIXES = ("nuclei_",)
_SPECIALIST_PREFIXES = ("wpscan_", "zap_", "nikto_")

#: D-075 follow-up: the execution surface that actually serves a template check.
#: ``nuclei_called`` is only true for the native binary; a saved-scan fixture run
#: and a draft executed through the HTTP/recon adapter are separate states.
RUNNER_SUBPROCESS = "subprocess-nuclei"
RUNNER_FIXTURE = "fixture-nuclei"
RUNNER_HTTP_ADAPTER = "http-adapter"

#: D-106: the scoped generation branch opened for an ``approved`` catalog entry.
#: Distinct from the D-082/D-087 ``missing`` branch so the funnel/report can tell
#: "no pinned template exists" from "a pinned template exists but a condition has
#: no deciding check".
APPROVED_TRIGGER_BRANCH = "approved-pending-condition"


def _task_id(assessment_id: str, check_id: str) -> str:
    return "task-" + hashlib.sha256(f"{assessment_id}|{check_id}".encode("utf-8")).hexdigest()[:20]


def _claim_id(observation_id: str, assertion_id: str) -> str:
    return "claim-" + hashlib.sha256(f"{observation_id}|{assertion_id}".encode("utf-8")).hexdigest()[:20]


def _role_for_check(check_id: str) -> str:
    if check_id.startswith(_NUCLEI_PREFIXES):
        return "nuclei"
    if check_id.startswith(_SPECIALIST_PREFIXES):
        return "specialist"
    return "recon"


def _b_literal(value) -> str:
    if value is True:
        return "True"
    if value is False:
        return "False"
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.capitalize()
    return "Unknown"


class CoordinatorResult(dict):
    """``{decision, result, ledger}`` with attribute access for convenience."""

    @property
    def decision(self):
        return self["decision"]

    @property
    def result(self):
        return self["result"]


class Coordinator:
    """One assessment run (one opaque assessment id)."""

    def __init__(
        self,
        *,
        request,
        knowledge: CVEKnowledge,
        ledger: Ledger,
        providers: Dict[str, Provider],
        executor: Executor,
        replay_adapter,
        methods_ctx,
        bridge,
        max_rounds: int = _HARD_ITERATION_GUARD,
        worker_mode: str = "observation",
        skills: Optional[SkillSet] = None,
        source_dependency_groups: Optional[Dict[str, str]] = None,
        b_deriver=None,
        raw_manifest=None,
        evidence_contracts=None,
        nuclei_plan: Optional[dict] = None,
        draft_provider=None,
        draft_dir=None,
        draft_sources_root=None,
        draft_surfaces_root=None,
        draft_fixtures: Optional[dict] = None,
        draft_controls: Optional[dict] = None,
        draft_provider_reason: Optional[str] = None,
        live_scope_approved: bool = False,
        generation_enabled: bool = True,
        scheduler_mode: str = SCHEDULER_SEQUENTIAL,
    ):
        self.request = request
        self.knowledge = knowledge
        self.ledger = ledger
        self.providers = providers
        self.executor = executor
        self.replay = replay_adapter
        self.ctx = methods_ctx
        self.bridge = bridge
        self.max_rounds = max_rounds
        self.assessment_id = request.assessment_id
        self.cve_id = knowledge.cve_id
        self._tasks: Dict[str, Task] = {}
        self._stop_reason: Optional[str] = None
        self._run_status = "completed"
        self._diagnostics: List[dict] = []
        self._rounds = 0
        self._max_replans = 1
        self._infra_error = False
        self._tool_errors = 0
        self._methods_case = dict(self.replay.case_for(self.assessment_id))
        self.worker_mode = worker_mode
        self.skills = skills or SkillSet()
        self.source_dependency_groups = source_dependency_groups or {}
        self.b_deriver = b_deriver
        self.raw_manifest = raw_manifest or getattr(self.replay, "manifest", None)
        self.evidence_contracts = evidence_contracts or {}
        #: D-075 §2/§4: the catalog lookup + scheduler plan for this assessment.
        #: ``None`` keeps every existing call path (replay/evidence/smoke) with no
        #: catalog records at all, so the frozen offline behaviour is unchanged.
        self.nuclei_plan = dict(nuclei_plan) if isinstance(nuclei_plan, dict) else None
        self._nuclei_scheduled: List[str] = []
        self._nuclei_called = False
        self._nuclei_call_records: List[dict] = []
        #: D-082 §2: the model research+author branch.  ``draft_provider`` is the
        #: ``drafter`` role provider; ``draft_dir`` is where the generated YAML is
        #: written (a run directory, never ``config/template-drafts``).
        #: D-097 §4: ``draft_controls`` comes from the trusted validator's own
        #: registry (``config/validation-controls``), never from the static-draft
        #: lookup directory; ``draft_fixtures`` stays for the legacy fixture path.
        self.draft_provider = draft_provider
        self.draft_dir = draft_dir
        self.draft_sources_root = draft_sources_root
        self.draft_surfaces_root = draft_surfaces_root
        self.draft_fixtures = dict(draft_fixtures or {})
        self.draft_controls = dict(draft_controls or {})
        self.draft_provider_reason = draft_provider_reason
        self.live_scope_approved = bool(live_scope_approved)
        #: D-087 §2: the explicit generation switch.  ``False`` means the model
        #: research+author branch never builds/consults a drafter (a real branch,
        #: never a missing-key simulation).
        self.generation_enabled = bool(generation_enabled)
        self._draft_research: Optional[dict] = None
        #: D-093 §A scheduler: which mode the trace/behaviour must report, the
        #: branch timing records, the one-operation state gate and the cross-branch
        #: request-signature map.  ``sequential`` is the default so every existing
        #: caller (replay/evidence/smoke) keeps the old loop byte-for-byte.
        if scheduler_mode not in (SCHEDULER_SEQUENTIAL, SCHEDULER_PARALLEL):
            raise ValueError(
                f"unknown scheduler_mode {scheduler_mode!r}; expected "
                f"{SCHEDULER_SEQUENTIAL!r} or {SCHEDULER_PARALLEL!r}"
            )
        self.scheduler_mode = scheduler_mode
        self._branch_records: List[dict] = []
        self._coordination_records: List[dict] = []
        self._scheduler_started = time.monotonic()
        self._branch_started: Dict[str, float] = {}
        self._branch_finished: Dict[str, float] = {}
        self._state_lock = threading.Lock()
        self._state_change_active = False
        self._contract_lock = threading.RLock()
        self._provider_lock = threading.RLock()
        #: ``(assessment_id, method, path, body_sha256, assertion)`` -> task id.
        #: D-093 §B: an identical request that would only duplicate an existing
        #: assertion is deduped; an identical request for a *different* assertion
        #: (e.g. readme version vs plugin-presence) is kept and traced.
        self._request_signatures: Dict[tuple, dict] = {}
        self._request_dedupe_records: List[dict] = []
        self._branch_errors: List[dict] = []
        self._last_dispatch_skip: Optional[str] = None
        #: check ids the Recon loop must not re-offer because the other branch
        #: already owns the identical request/assertion (D-093 §B dedupe).
        self._skipped_checks: set = set()
        #: D-082 F3: draft check ids that were *admitted* for the native runner.
        #: Only these route a ``draft_*`` check to the binary surface; every other
        #: draft stays a read-only HTTP (derived-probe) check.
        self._native_checks: set = set()
        self._draft_admission: Optional[dict] = None
        target_state = {
            "target_id": self.request.target_id,
            "access_model": self.request.access_model,
            "actor_scope": self.request.actor_scope,
        }
        self.claim_scope = claims_rules.scope_for(self.request, self.cve_id, target_state)
        self.claim_scope["component"] = self._methods_case.get("product_key")
        self.scope_key = claims_rules.scope_key_for(self.claim_scope)

    # ------------------------------------------------------------------ #
    # task construction (data-driven: probes/contracts come from knowledge)
    # ------------------------------------------------------------------ #
    def _probe_contracts(self) -> Dict[str, dict]:
        """Probe contracts + the `also_maps_to` conditions from executable data.

        Live contracts (``config/evidence-contracts-live.json``) declare
        ``also_assertions`` for a check whose single response decides more than
        one condition (live spec §10 F2), and ``probe_additions[cve_id]`` for a
        probe that is not in the frozen mapping (v2 §12 D-065, e.g. the RSSSL
        ``readme.txt`` version probe).  Replay contract maps have neither key, so
        the offline paths are unchanged.
        """
        probes = ((self.knowledge.interpretation_contracts or {}).get("probes") or {})
        with self._contract_lock:
            evidence_contracts = self.evidence_contracts
        merged: Dict[str, dict] = {}
        for check_id, contract in probes.items():
            item = dict(contract or {})
            extra = [
                cond for cond in ((evidence_contracts or {}).get(check_id) or {}).get("also_assertions") or []
                if isinstance(cond, str) and cond
            ]
            if extra:
                existing = [c for c in item.get("also_maps_to") or [] if isinstance(c, str)]
                item["also_maps_to"] = list(dict.fromkeys(existing + extra))
            merged[check_id] = item
        for check_id, spec in self._probe_additions().items():
            if check_id in merged:
                # the frozen mapping stays authoritative for a check it defines
                continue
            spec = spec if isinstance(spec, dict) else {}
            request = spec.get("request") if isinstance(spec.get("request"), dict) else {}
            merged[check_id] = {
                "check_id": check_id,
                "maps_to": spec.get("maps_to"),
                "request": copy.deepcopy(request),
                "interpret": {
                    "true_when": spec.get("true_when"),
                    "false_when": spec.get("false_when"),
                    "ambiguity_when": spec.get("ambiguity_when"),
                    "otherwise": spec.get("otherwise") or "Unknown",
                    # a probe addition may carry its own extractor/version marker
                    # (a model draft does); keep it with the interpretation data
                    "extract": spec.get("extract"),
                    "version_from": spec.get("version_from"),
                },
                "validation_status": spec.get("validation_status"),
                "contract_ref": spec.get("contract_ref"),
                "added_by": "live-contract",
            }
        return merged

    def _probe_additions(self) -> Dict[str, dict]:
        """``{check_id: spec}`` live-contract probe additions for this CVE.

        Read from the live contract object only; replay contracts carry no such
        mapping, so ``offline-replay`` / ``evidence-replay`` / ``smoke`` keep
        their previous task set exactly.

        The nuclei integration is flag-gated (D-073 spec §2): with
        ``FUSION_V2_ENABLE_NUCLEI`` off (default) no ``nuclei_*`` addition is
        loaded, so the coordinator never sees a nuclei check and the fix-v1 task
        set is reproduced exactly.  This is the single load-side gate; the
        contract overlay is merged in only when the flag is on.
        """
        with self._contract_lock:
            additions = getattr(self.evidence_contracts, "probe_additions", None)
        if not isinstance(additions, dict):
            return {}
        per_cve = additions.get(self.cve_id) or {}
        if not isinstance(per_cve, dict):
            return {}
        loaded = {check_id: spec for check_id, spec in per_cve.items() if isinstance(spec, dict)}
        if nuclei_enabled():
            return loaded
        # A draft is a template candidate too: with the tool flag off neither a
        # pinned ``nuclei_*`` check nor a model-authored ``draft_*`` one may be
        # loaded (D-082 §3: no candidate without the tool gate).
        return {
            check_id: spec for check_id, spec in loaded.items()
            if not str(check_id).startswith(_NUCLEI_PREFIXES + (DRAFT_CHECK_PREFIX,))
        }

    @staticmethod
    def _contract_maps_to(contract: dict, condition_id: str) -> bool:
        if (contract or {}).get("maps_to") == condition_id:
            return True
        return condition_id in ((contract or {}).get("also_maps_to") or [])

    def _assertion_state(self) -> dict:
        return self.ledger.assertion_state(self.assessment_id, self.cve_id, self.scope_key)

    def _conclusion_view(self, result: dict) -> dict:
        """Current conclusion state + missing gates, fed to the planner (D-093 §C).

        ``impact_confirmed`` is reported as its own decisive path: an accepted
        impact claim concludes Applicable even with ``B=Unknown`` (D-092 §3), so
        the planner must see it and must not treat identity as the only gate.
        """
        tier1 = (result.get("evidence") or {}).get("tier1_identity") or {}
        product_identified = bool(tier1.get("identified"))
        B = (result.get("evidence") or {}).get("B")
        try:
            impact_entry = (self._assertion_state().get(conclusion_rules.IMPACT_CONFIRMED)
                            or {})
        except Exception:
            impact_entry = {}
        impact_decided = (impact_entry.get("value") in ("True", "False")
                          and impact_entry.get("acceptance") == "accepted")
        return {
            "prediction": result.get("prediction"),
            "B": _b_literal(B),
            "product_identified": product_identified,
            "scope_determined": bool((result.get("evidence") or {}).get("P_i")),
            "paths": [
                {
                    "path_id": p.get("path_id"),
                    "P_i": p.get("P_i"),
                    "undecided": [c.get("condition") for c in p.get("conditions") or []
                                  if c.get("value") == "Unknown"],
                    "false": [c.get("condition") for c in p.get("conditions") or []
                              if c.get("value") == "False"],
                }
                for p in ((result.get("evidence") or {}).get("P_i") or [])
            ],
            "undecided_conditions": list((result.get("evidence") or {}).get("undecided_conditions") or []),
            "identity_missing": not product_identified,
            "impact_confirmed": {
                "assertion": conclusion_rules.IMPACT_CONFIRMED,
                "decided": bool(impact_decided),
                "value": impact_entry.get("value") or "Unknown",
                "acceptance": impact_entry.get("acceptance"),
                "decisive_when_undecided": not impact_decided,
                "note": ("an accepted impact_confirmed claim is the D-072 path (b): it can "
                         "conclude Applicable by itself (version may stay Unknown); a check "
                         "that could produce one is decisive while this is undecided"),
            },
            "conclusion_paths": [
                "inferred: product identity + B=True + one accepted P_i=True",
                "confirmed impact: accepted impact_confirmed for this CVE "
                "(version may stay Unknown)",
            ],
            "scheduler_mode": self.scheduler_mode,
        }

    def _identity_decided(self, state: dict) -> bool:
        for cond_id in self.knowledge.conditions or {}:
            if not conclusion_rules.v1_methods.IDENTITY_CONDITION_RE.match(cond_id):
                continue
            entry = state.get(cond_id) or {}
            if entry.get("value") in ("True", "False") and entry.get("acceptance") == "accepted":
                return True
        return False

    def _has_probe_for(self, condition_id: str) -> bool:
        return any(
            self._contract_maps_to(contract, condition_id)
            for contract in self._probe_contracts().values()
        )

    def _undecided_conditions(self) -> List[str]:
        state = self._assertion_state()
        blocked = self._blocked_or_decided_conditions(state)
        wanted = []
        for path in self.knowledge.paths or []:
            for cond_id in path.get("all_of") or []:
                if cond_id in blocked or cond_id in wanted:
                    continue
                wanted.append(cond_id)
        return wanted

    def _stop_reason_for_exhaustion(self) -> str:
        undecided = self._undecided_conditions()
        if any(not self._has_probe_for(cond_id) for cond_id in undecided):
            return "no-allowed-action"
        return "relevant-actions-exhausted"

    def _blocked_or_decided_conditions(self, state: dict) -> set:
        decided = set()
        for path in self.knowledge.paths or []:
            conditions = path.get("all_of") or []
            values = [(state.get(c) or {}).get("value") for c in conditions]
            if any(value == "False" for value in values):
                # this impact path is already blocked; no further check is useful for it
                decided.update(conditions)
                continue
            for cond_id in conditions:
                entry = state.get(cond_id) or {}
                if entry.get("value") in ("True", "False") and entry.get("acceptance") == "accepted":
                    decided.add(cond_id)
        return decided

    def _build_task(self, check_id: str, condition_id: str) -> Task:
        contract = self._probe_contracts().get(check_id) or {}
        request = contract.get("request") or {}
        target_state = {
            "target_id": self.request.target_id,
            "access_model": self.request.access_model,
            "actor_scope": self.request.actor_scope,
        }
        scope = dict(self.claim_scope)
        scope["component"] = self._methods_case.get("product_key")
        scope["probe_id"] = check_id
        params = {
            "cve_id": self.cve_id,
            "method": request.get("method"),
            "path": request.get("path") or "/",
            "headers": request.get("headers") or [],
            "body": request.get("body"),
        }
        interpret = contract.get("interpret") or {}
        condition = (self.knowledge.conditions or {}).get(condition_id) or {}
        question = (
            f"Does check {check_id} decide '{condition_id}'? "
            f"true_when: {interpret.get('true_when') or 'not recorded'}"
        )
        why = (
            f"{condition.get('description') or condition_id} "
            f"(ambiguity: {interpret.get('ambiguity_when') or 'not recorded'})"
        )
        fingerprint = task_fingerprint(_role_for_check(check_id), check_id, params, target_state, scope)
        return Task(
            task_id=_task_id(self.assessment_id, check_id),
            role=_role_for_check(check_id),
            assertions=[condition_id],
            check_id=check_id,
            params=params,
            discriminating_question=question,
            why_useful=why,
            fingerprint=fingerprint,
            run_id=self.ledger.run_id,
            assessment_id=self.assessment_id,
            target_state=target_state,
            scope=scope,
        )

    def _candidate_tasks(self) -> List[Task]:
        state = self._assertion_state()
        blocked = self._blocked_or_decided_conditions(state)
        wanted: List[str] = []
        if not self._identity_decided(state):
            for cond_id in self.knowledge.conditions or {}:
                if conclusion_rules.v1_methods.IDENTITY_CONDITION_RE.match(cond_id):
                    wanted.append(cond_id)
        # D-113: a boolean version/B condition (mapping annotation) is scheduled by
        # name while it is undecided — it is not an identity id and it is not in
        # ``paths.all_of``, so neither branch above would ever ask for it.  Its probe
        # still has to pass the same gate as the identity/version channel (the task
        # builder + G7 ``_probe_can_decide`` apply unchanged).
        for cond_id, spec in (self.knowledge.conditions or {}).items():
            if not (spec or {}).get("is_version_condition"):
                continue
            if cond_id in wanted or cond_id in blocked:
                continue
            entry = state.get(cond_id) or {}
            if entry.get("value") in ("True", "False") and entry.get("acceptance") == "accepted":
                continue
            wanted.append(cond_id)
        for path in self.knowledge.paths or []:
            for cond_id in path.get("all_of") or []:
                if cond_id in blocked or cond_id in wanted:
                    continue
                wanted.append(cond_id)
        contracts = self._probe_contracts()
        tasks: List[Task] = []
        seen_checks = set()
        # D-092 §2: an impact probe is not a ``paths.all_of`` condition, so it is
        # added explicitly when the loaded overlay registers one for this CVE and
        # the assertion is not already decided.  With the tool flag off
        # ``_probe_additions`` is empty and this branch adds nothing.
        impact = str(conclusion_rules.IMPACT_CONFIRMED)
        if any(str((spec or {}).get("maps_to") or "") == impact
               for spec in self._probe_additions().values()
               if isinstance(spec, dict)) and impact not in wanted:
            entry = state.get(impact) or {}
            decided = entry.get("value") in ("True", "False") and entry.get("acceptance") == "accepted"
            if not decided:
                wanted.append(impact)
        for condition_id in wanted:
            for check_id, contract in sorted(contracts.items()):
                if not self._contract_maps_to(contract, condition_id):
                    continue
                if check_id in seen_checks:
                    continue
                if self.ledger.fingerprint_seen(self._task_for(check_id, condition_id).fingerprint,
                                                self.assessment_id):
                    continue
                task = self._task_for(check_id, condition_id)
                seen_checks.add(check_id)
                tasks.append(task)
        return tasks

    def _task_for(self, check_id: str, condition_id: str) -> Task:
        task = self._build_task(check_id, condition_id)
        self._tasks[task.task_id] = task
        return task

    # ------------------------------------------------------------------ #
    # provider calls
    # ------------------------------------------------------------------ #
    def _messages(self, role: str, system: str, payload: dict) -> List[dict]:
        skill_text = self.skills.system_for(role, system)
        return [
            {"role": "system", "content": skill_text},
            {"role": "user", "content": json.dumps(
                redact_obj(payload, drop_secret_fields=True), ensure_ascii=False, sort_keys=True
            )},
        ]

    def _call_provider(self, role: str, system: str, payload: dict) -> dict:
        provider = self.providers.get(role)
        if provider is None:
            self._infra_error = True
            raise ProviderError(f"no provider configured for role {role!r}")
        try:
            raw = provider.complete(self._messages(role, system, payload), tools=None, json_mode=True)
        except ProviderError as exc:
            self._infra_error = True
            raise ProviderError(str(exc)) from exc
        except Exception as exc:  # provider bug/transport: infrastructure, not evidence
            self._infra_error = True
            raise ProviderError(f"provider failure for role {role!r}: {type(exc).__name__}: {exc}") from exc
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError) as exc:
            self._infra_error = True
            raise ProviderError(f"provider output for role {role!r} is not valid JSON") from exc
        if not isinstance(parsed, dict):
            self._infra_error = True
            raise ProviderError(f"provider output for role {role!r} is not a JSON object")
        return parsed

    @staticmethod
    def _probe_can_decide(contract: dict) -> bool:
        """Can this check ever produce an accepted ``True``/``False``?

        The verifier's G7 gate keeps a claim at ``Unknown`` unless the probe's
        ``validation_status`` is ``verified`` (``rules/verifier.py``).  A task
        whose contract is ``pending``/``needs_control`` therefore cannot supply
        a decisive gate, even when it maps to an undecided condition: treating it
        as decisive turns an honest "no allowed action can decide this" stop into
        a false ``planner-stop-error`` (mvz / CVE-2023-5798 ``probe_login_page``,
        ``needs_control``, "no safe true_when — a login form does not expose the
        role").
        """
        contract = contract or {}
        status = contract.get("validation_status")
        if status is None:
            status = (contract.get("validation") or {}).get("status")
        return status == "verified"

    @staticmethod
    def _decisive_candidates(candidates, result: dict, contracts=None):
        """Candidates that could still supply a missing decisive gate.

        Two conclusion paths exist (D-092 §3 / D-093 §C):

        * inferred ``B ∧ P_i``: identity (E5) gates it, and a path condition
          matters while B is not False;
        * confirmed impact: an accepted ``impact_confirmed`` claim bound to this
          CVE concludes Applicable even with version Unknown.  A candidate that
          could produce one is therefore decisive **even when identity is missing
          or B is undecided/False** — the previous guard dropped exactly these
          checks (10692/7600/28121) and let the planner stop early.

        ``contracts`` (``{check_id: contract}``) is the probe-contract map.  When
        supplied, a condition-mapped task is decisive only if its probe can
        actually decide (G7 ``validation_status == verified``); an impact check
        keeps the explicit confirmed-impact rule.  ``contracts=None`` preserves
        the legacy structural behaviour used by the unit tests.
        """
        tier1 = (result.get("evidence") or {}).get("tier1_identity") or {}
        product_identified = bool(tier1.get("identified"))
        B = (result.get("evidence") or {}).get("B")
        undecided = set((result.get("evidence") or {}).get("undecided_conditions") or [])
        # D-113: annotated boolean version/B conditions are decisive while B is
        # undeclared (they can turn B=True/False; they are not path conditions, so
        # they never appear in ``undecided_conditions``).
        version_conditions = set(
            ((result.get("evidence") or {}).get("fusion_v2") or {}).get(
                "version_conditions") or [])
        impact = str(conclusion_rules.IMPACT_CONFIRMED)
        decisive = []
        for task in candidates:
            assertions = [str(item or "") for item in (task.assertions or [])]
            assertion = assertions[0] if assertions else ""
            if impact in assertions:
                # D-093 §C: the confirmed-impact path is decisive on its own.
                decisive.append(task)
                continue
            if contracts is not None and not Coordinator._probe_can_decide(
                    (contracts or {}).get(task.check_id) or {}):
                # The G7 gate would keep any claim from this probe at Unknown, so
                # it cannot be the decisive gate the planner is asked to run.
                continue
            if not product_identified and conclusion_rules.v1_methods.IDENTITY_CONDITION_RE.match(assertion):
                decisive.append(task)
                continue
            if B is not False and assertion in undecided:
                decisive.append(task)
                continue
            if B not in (True, False) and assertion in version_conditions:
                decisive.append(task)
        return decisive

    @staticmethod
    def _stop_feedback(decisive, result: dict) -> dict:
        tier1 = (result.get("evidence") or {}).get("tier1_identity") or {}
        return {
            "kind": "feedback",
            "reason": "You stopped, but untried checks remain that could supply a decisive gate.",
            "identity_missing": not bool(tier1.get("identified")),
            "decisive_untried_checks": [
                {"task_id": t.task_id, "check_id": t.check_id, "assertions": list(t.assertions)}
                for t in decisive
            ],
            "note": (
                "Applicable has two evidence paths. (a) inferred: identity (product/version, E5) "
                "+ B=True + one accepted P_i=True; branch-b needs identity but NOT exact version. "
                "(b) confirmed impact: an accepted impact_confirmed claim for this CVE concludes "
                "Applicable even when version/B stay Unknown (D-092 §3). An untried identity "
                "check is decisive while the inferred path is the only route; an untried impact "
                "check that could yield the confirmed path is decisive too. Do not stop while "
                "such a check remains untried."
            ),
        }

    def _plan(self, candidates: List[Task]) -> Optional[Task]:
        result = self._attempt()
        payload = {
            "assessment_id": self.assessment_id,
            "cve_id": self.cve_id,
            "action_catalog_version": self.request.action_catalog_version,
            "conclusion_state": self._conclusion_view(result),
            "assertions": [
                {"assertion_id": key, "value": value.get("value")}
                for key, value in self._assertion_state().items()
            ],
            "candidate_tasks": [
                {
                    "task_id": task.task_id,
                    "check_id": task.check_id,
                    "role": task.role,
                    "assertions": task.assertions,
                    "discriminating_question": task.discriminating_question,
                    "why_useful": task.why_useful,
                }
                for task in candidates
            ],
        }
        feedback = None
        contracts = self._probe_contracts()
        for _ in range(self._max_replans + 1):
            outgoing = payload
            if feedback is not None:
                outgoing = dict(payload)
                outgoing["feedback"] = feedback
            try:
                plan = self._call_provider("coordinator", COORDINATOR_SYSTEM, outgoing)
            except ProviderError as exc:
                self._stop_reason = "provider-plan-invalid"
                self._diagnostics.append({"event": "plan_error", "reason": str(exc)})
                return None
            if plan.get("stop") is not True:
                task_id = plan.get("task_id")
                if task_id not in self._tasks:
                    self._infra_error = True
                    self._stop_reason = "plan-rejected"
                    self._diagnostics.append({"event": "plan_rejected", "reason": f"unknown task id {task_id!r}"})
                    return None
                return self._tasks[task_id]
            # stop requested -> validate against decisive untried checks
            decisive = self._decisive_candidates(candidates, result, contracts=contracts)
            if not decisive:
                # No untried check the G7 gate could turn into an accepted
                # True/False remains.  The planner's stop is supported by the
                # evidence gate, so this is evidence-collection exhaustion, not a
                # stop-decision error.  Keep a canonical stop_reason (never the
                # model's prose) and preserve that prose as a diagnostic.
                planner_reason = str(plan.get("stop_reason") or "").strip()
                self._stop_reason = (
                    planner_reason if planner_reason in CANONICAL_STOP_REASONS
                    else "no-allowed-action"
                )
                self._diagnostics.append({
                    "event": "planner_stop_accepted",
                    "reason": ("planner stopped and no untried check can supply a decisive gate "
                               "at its probe validation status (G7); evidence-collection "
                               "exhaustion, not a stop-decision error"),
                    "planner_stop_reason": planner_reason,
                    "candidates": [
                        {"task_id": t.task_id, "check_id": t.check_id,
                         "assertions": list(t.assertions),
                         "validation_status": ((contracts.get(t.check_id) or {}).get("validation_status"))}
                        for t in candidates
                    ],
                    "conclusion_state": self._conclusion_view(result),
                })
                return None
            feedback = self._stop_feedback(decisive, result)
        # bounded re-plans exhausted; the planner persisted in stopping despite decisive checks
        self._stop_reason = "planner-stop-error"
        self._diagnostics.append({
            "event": "planner_stop_error",
            "reason": ("planner stopped despite untried decisive checks; this is a stop-decision error, "
                       "NOT evidence-collection exhaustion; identity/verdict are NOT self-assigned"),
            "decisive_untried_checks": [
                {"task_id": t.task_id, "check_id": t.check_id, "assertions": list(t.assertions)}
                for t in self._decisive_candidates(candidates, result, contracts=contracts)
            ],
            "conclusion_state": self._conclusion_view(result),
        })
        return None

    # ------------------------------------------------------------------ #
    # claim path
    # ------------------------------------------------------------------ #
    def _acceptance_field(self, check_id: str, key: str, contract: dict, interpret: dict):
        """One acceptance-relevant contract field, from the source the verifier uses.

        D-093 §D4 (smoke 2026-11-16): the verifier's G7 gate reads
        ``interpretation[key] or probes[check_id][key]``, i.e. a probe addition's
        ``validation_status`` lives at the **top level** of the merged contract,
        not inside ``interpret``.  The worker payload used to read only
        ``interpret[key]``, so a verified probe reached the model as ``null`` and
        the impact claim stayed Unknown.  Every field below is resolved in the
        same order the verifier resolves it, so the worker and the verifier cannot
        disagree about the check's acceptance state.  Nothing here is a label, a
        reference value or a prediction: it is the contract's own provenance.
        """
        if isinstance(interpret, dict) and interpret.get(key) is not None:
            return interpret[key]
        if isinstance(contract, dict) and contract.get(key) is not None:
            return contract[key]
        evidence_contracts = getattr(self, "evidence_contracts", None)
        lookup = getattr(evidence_contracts, key, None)
        if isinstance(lookup, dict) and check_id in lookup:
            return lookup[check_id]
        if isinstance(evidence_contracts, dict):
            per_check = evidence_contracts.get(key)
            if isinstance(per_check, dict) and check_id in per_check:
                return per_check[check_id]
            inline = evidence_contracts.get(check_id)
            if isinstance(inline, dict) and key in inline:
                return inline[key]
        return None

    def _worker_claim(self, task: Task, observation: Observation) -> Claim:
        assertion_id = observation.result.get("condition_id") or (task.assertions or [None])[0]
        scope = dict(self.claim_scope)
        contract = self._probe_contracts().get(task.check_id) or {}
        #: D-093 §D2: an observation may name the branch contract it was acquired
        #: under (a template's version extractor).  The worker must apply that
        #: contract, exactly as a real model reading the payload would.
        branch = observation.result.get("interpretation")
        branch = branch if isinstance(branch, dict) else {}
        interpret = branch or (contract.get("interpret") or {})
        if self.worker_mode == "evidence":
            # Evidence-replay: the model sees ONLY the redacted excerpt + the
            # interpretation contract text.  No predicate value / reference / GT /
            # B / prediction is placed in the payload.
            payload = {
                "assessment_id": self.assessment_id,
                "cve_id": self.cve_id,
                "assertion_id": assertion_id,
                "check_id": task.check_id,
                "observation_id": observation.observation_id,
                "excerpt": observation.result.get("excerpt") or "",
                "contract": {
                    "true_when": interpret.get("true_when"),
                    "false_when": interpret.get("false_when"),
                    "ambiguity_when": interpret.get("ambiguity_when"),
                    "otherwise": interpret.get("otherwise"),
                    # the extractor is part of the interpretation contract (no label
                    # or reference value); a model needs it to name the token
                    "extract": (interpret.get("extract") if interpret.get("extract") is not None
                                else contract.get("extract")),
                    "version_from": (interpret.get("version_from")
                                     or contract.get("version_from")),
                    # D-093 §D2: names the assertion this branch contract decides, so
                    # a branch record is not re-read with the check's default contract
                    "assertion": interpret.get("assertion"),
                    # D-093 §D4: the SAME acceptance state the verifier's G7 gate
                    # reads.  A probe addition keeps ``validation_status`` at the
                    # top level of the merged contract, so ``interpret`` alone made
                    # a verified check look unverified to the worker.
                    "validation_status": self._acceptance_field(
                        task.check_id, "validation_status", contract, interpret),
                    "body_required": self._acceptance_field(
                        task.check_id, "body_required", contract, interpret),
                    "empty_body_required": self._acceptance_field(
                        task.check_id, "empty_body_required", contract, interpret),
                    "expected_path": self._acceptance_field(
                        task.check_id, "expected_path", contract, interpret),
                    "endpoint_path": self._acceptance_field(
                        task.check_id, "endpoint_path", contract, interpret),
                    "contract_ref": interpret.get("contract_ref") or contract.get("contract_ref"),
                },
                "scope": scope,
            }
        else:
            payload = {
                "assessment_id": self.assessment_id,
                "cve_id": self.cve_id,
                "assertion_id": assertion_id,
                "observation": public_view(observation.to_dict()),
                "contract": contract,
                "scope": scope,
            }
        try:
            proposal = self._call_provider(task.role, WORKER_SYSTEM, payload)
        except ProviderError as exc:
            self._diagnostics.append({"event": "claim_provider_error", "reason": str(exc)})
            return Claim(
                claim_id=_claim_id(observation.observation_id, assertion_id),
                run_id=self.ledger.run_id,
                assessment_id=self.assessment_id,
                assertion_id=assertion_id,
                value="Unknown",
                evidence_refs=[observation.observation_id],
                source_group=f"{self.worker_mode}:{task.check_id}",
                scope=scope,
                acceptance="rejected",
                reason=f"invalid-worker-output: worker provider error: {exc}",
                timestamp=now_utc(),
            )
        if proposal.get("kind") != "claim":
            return Claim(
                claim_id=_claim_id(observation.observation_id, assertion_id),
                run_id=self.ledger.run_id,
                assessment_id=self.assessment_id,
                assertion_id=assertion_id,
                value="Unknown",
                evidence_refs=[observation.observation_id],
                source_group=f"{self.worker_mode}:{task.check_id}",
                scope=scope,
                acceptance="rejected",
                reason=f"invalid-worker-output: kind={proposal.get('kind')!r} is not a claim",
                timestamp=now_utc(),
            )
        details = dict(proposal.get("details") or {})
        details.setdefault("check_id", task.check_id)
        if self.worker_mode == "evidence":
            details.setdefault("excerpt_sha256", observation.result.get("excerpt_sha256"))
        version_source = (
            proposal.get("version_info") or proposal.get("version")
            or details.get("version_info") or details.get("version")
        )
        version_info = normalize_version_token(version_source)
        version = version_info.get("version")
        if version:
            details["version"] = version
            details["version_info"] = version_info
            details["version_raw"] = version_info.get("raw")
            details["version_product"] = version_info.get("product")
        return Claim(
            claim_id=_claim_id(observation.observation_id, assertion_id),
            run_id=self.ledger.run_id,
            assessment_id=self.assessment_id,
            assertion_id=str(proposal.get("assertion_id") or assertion_id),
            value=proposal.get("value"),
            evidence_refs=list(proposal.get("evidence_refs") or []),
            source_group=str(proposal.get("source_group") or f"{self.worker_mode}:{task.check_id}"),
            scope=scope,
            acceptance="pending",
            reason=str(proposal.get("reason") or ""),
            details=details,
            version=version,
            version_info=version_info if version else {},
            timestamp=now_utc(),
        )

    def _verify_claim(self, claim: Claim) -> dict:
        try:
            return self._call_provider(
                "verifier",
                VERIFIER_SYSTEM,
                {"assessment_id": self.assessment_id, "claim": claim.to_dict()},
            )
        except ProviderError as exc:
            self._diagnostics.append({"event": "verifier_provider_error", "reason": str(exc)})
            return {"kind": "verification", "error": str(exc)}

    def _apply_claim(self, claim: Claim, task: Task) -> Claim:
        observations = {record["payload"]["observation_id"]: Observation.from_dict(record["payload"])
                        for record in self.ledger.records if record["kind"] == "observation"
                        and record.get("assessment_id") == self.assessment_id}
        existing_claims = self.ledger.accepted_claims_for(
            self.cve_id, claim.assertion_id, self.scope_key, self.assessment_id
        )
        if claim.acceptance == "rejected" and claim.reason.startswith("invalid-worker-output:"):
            decided = claim  # provider output failed to parse / wrong shape: never accepted
        else:
            decided = claims_rules.accept(
                claim,
                knowledge=self.knowledge,
                request=self.request,
                observations=observations,
                artifact_verifier=self.replay.verify_artifact,
                raw_manifest=self.raw_manifest,
                source_dependency_groups=self.source_dependency_groups,
                existing_claims=existing_claims,
                evidence_contracts=self.evidence_contracts,
            )
        verification = self._verify_claim(decided)
        record = self.ledger.record_claim(
            decided, verification=verification, task_fingerprint=task.fingerprint,
            cve_id=self.cve_id, scope_key=self.scope_key,
        )
        evidence = [{
            "claim_id": decided.claim_id,
            "claim_record": record["record_id"],
            "observation_id": ref,
            "check_id": observations[ref].check_id if ref in observations else None,
            "artifact_sha256": list(observations[ref].artifact_hashes) if ref in observations else [],
            "excerpt_sha256": (observations[ref].result or {}).get("excerpt_sha256") if ref in observations else None,
            "value": decided.value,
        } for ref in decided.evidence_refs]
        self.ledger.apply_claim(
            decided,
            cve_id=self.cve_id,
            scope_key=self.scope_key,
            evidence=evidence,
            assessment_id=self.assessment_id,
            claim_record_id=record["record_id"],
        )
        return decided

    # ------------------------------------------------------------------ #
    # loop
    # ------------------------------------------------------------------ #
    def _request_signature(self, task: Task) -> tuple:
        params = task.params or {}
        body = params.get("body")
        body_sha = (hashlib.sha256(str(body).encode("utf-8")).hexdigest()
                    if body not in (None, "") else None)
        return (
            self.assessment_id,
            str(params.get("method") or "").upper(),
            str(params.get("path") or "/").split("?", 1)[0],
            body_sha,
        )

    def _dedupe_request(self, task: Task, branch: str) -> Optional[dict]:
        """Dedupe identical requests across the two branches (D-093 §B).

        An identical request that would only re-derive the **same assertion** is a
        duplicate observation and is skipped (the existing evidence is enough).  An
        identical request that serves a **different assertion/contract** (e.g. the
        readme probe's version claim vs a template's presence claim) is kept: it is
        a different read, not a second run of the same probe.  Either way the
        decision is recorded in the trace.
        """
        signature = self._request_signature(task)
        assertion = str((task.assertions or [""])[0] or "")
        if self.scheduler_mode != SCHEDULER_PARALLEL:
            # Sequential mode is the frozen fix-v1 loop: no new ledger/trace
            # records may appear there.
            return None
        with self._state_lock:
            existing = self._request_signatures.get(signature)
            if existing is None:
                self._request_signatures[signature] = {
                    "task_id": task.task_id, "check_id": task.check_id,
                    "assertion": assertion, "branch": branch,
                }
                return None
            if existing.get("task_id") == task.task_id:
                return None
            record = {
                "signature": list(signature),
                "task_id": task.task_id,
                "check_id": task.check_id,
                "assertion": assertion,
                "branch": branch,
                "existing_task_id": existing.get("task_id"),
                "existing_check_id": existing.get("check_id"),
                "existing_assertion": existing.get("assertion"),
                "existing_branch": existing.get("branch"),
            }
            if existing.get("assertion") == assertion and existing.get("check_id") == task.check_id:
                record["action"] = "skip-duplicate-check"
                record["reason"] = (
                    "the identical request already served the same check/assertion; no second run"
                )
            elif existing.get("assertion") == assertion:
                record["action"] = "kept-different-check"
                record["reason"] = (
                    "the identical request is read by a different check with its own contract; "
                    "it is kept as its own read (the verifier marks the shared raw as one source)"
                )
            else:
                record["action"] = "kept-different-assertion"
                record["reason"] = (
                    "the identical request serves a different assertion/contract; it is kept "
                    "as its own read and the verifier marks the shared raw as one source"
                )
            self._request_dedupe_records.append(record)
        self._branch_event("request_dedupe", branch, **record)
        return record

    def _dispatch(self, task: Task, branch: str = "recon") -> bool:
        self._last_dispatch_skip = None
        dedupe = self._dedupe_request(task, branch)
        if dedupe and dedupe.get("action") == "skip-duplicate-check":
            self._last_dispatch_skip = "dedupe"
            self._skipped_checks.add(task.check_id)
            self.ledger.append_event(
                "request_dedupe_skipped",
                {"task_id": task.task_id, "check_id": task.check_id, **dedupe},
                assessment_id=self.assessment_id,
            )
            return False
        repeat = self.ledger.should_reject_repeat(task.fingerprint, self.assessment_id)
        if repeat["reject"]:
            self._last_dispatch_skip = "no-progress"
            self._stop_reason = "no-progress"
            self.ledger.append_event(
                "no_progress",
                {"task_id": task.task_id, "check_id": task.check_id, "fingerprint": task.fingerprint, **repeat},
                assessment_id=self.assessment_id,
            )
            self._diagnostics.append({"event": "no_progress", "task_id": task.task_id, "reason": repeat["reason"]})
            return False
        self.ledger.mark_fingerprint(task.fingerprint, task.task_id, self.assessment_id)
        self.ledger.record_task(task, assessment_id=self.assessment_id)
        return True

    def _task_is_state_changing(self, task: Task) -> bool:
        """Could this task change target state (and therefore another observation)?"""
        methods = {str((task.params or {}).get("method") or "").upper()}
        contract = self._probe_contracts().get(task.check_id) or {}
        for request in contract.get("requests") or []:
            if isinstance(request, dict):
                methods.add(str(request.get("method") or "").upper())
        method = str((task.params or {}).get("method") or "").upper()
        if method:
            methods.add(method)
        return bool(methods & {"POST", "PUT", "PATCH", "DELETE"})

    @contextlib.contextmanager
    def _coordination(self, task: Task, branch: str):
        """Coordinate **one** state-changing operation, not the whole branch pair.

        A state-changing request (upload/admin-create/password-reset) is run under
        the state lock; a concurrently-arriving Recon observation waits for that
        single operation and records the dependency.  Two read-only observations
        never serialize each other.
        """
        state_changing = self._task_is_state_changing(task)
        if state_changing:
            record = {
                "kind": "state_change",
                "branch": branch,
                "task_id": task.task_id,
                "check_id": task.check_id,
                "method": (task.params or {}).get("method"),
                "path": (task.params or {}).get("path"),
                "action": "exclusive",
                "reason": ("a state-changing request could affect a concurrent observation; "
                           "this single operation is serialized (the branches are not)"),
            }
            self._coordination_records.append(record)
            self._branch_event("state_coordination", branch, **record)
            with self._state_lock:
                self._state_change_active = True
                try:
                    yield
                finally:
                    self._state_change_active = False
            return
        if branch == "recon":
            # Wait only if a state-changing operation is actually in progress; a
            # free lock is taken for this one observation and released immediately.
            if not self._state_lock.acquire(blocking=False):
                record = {
                    "kind": "observation_dependency",
                    "branch": branch,
                    "task_id": task.task_id,
                    "check_id": task.check_id,
                    "action": "waited",
                    "reason": ("this observation waits for the single in-progress "
                               "state-changing operation, then proceeds"),
                }
                self._coordination_records.append(record)
                self._branch_event("state_coordination", branch, **record)
                self._state_lock.acquire()
            try:
                yield
            finally:
                self._state_lock.release()
            return
        yield

    def _run_task_guarded(self, task: Task, branch: str):
        with self._coordination(task, branch):
            return self.executor.run(task)

    def _attempt(self) -> dict:
        return conclusion_rules.conclude_from_ledger(
            methods_case=self._methods_case,
            ctx=self.ctx,
            ledger=self.ledger,
            knowledge=self.knowledge,
            assessment_id=self.assessment_id,
            cve_id=self.cve_id,
            scope_key=self.scope_key,
            b_deriver=self.b_deriver,
            evidence_contracts=self.evidence_contracts,
        )

    # ------------------------------------------------------------------ #
    # D-075 catalog -> schedule -> draft -> gate -> dispatch trace
    # ------------------------------------------------------------------ #
    def _append_nuclei_event(self, kind: str, payload: dict) -> None:
        self.ledger.append_event(kind, payload, assessment_id=self.assessment_id)

    def _publish_contracts(self) -> None:
        """Publish the in-memory merged contracts to the live/replay adapter.

        The adapter was constructed before the model-authored draft existed, so a
        new check would otherwise be invisible to it ("no probe contract" ->
        no_match).  Only the in-memory objects are updated; the frozen contract
        documents are untouched.
        """
        contracts = self.evidence_contracts
        checks = (contracts.get("checks")
                  if isinstance(contracts, dict) and isinstance(contracts.get("checks"), dict)
                  else contracts)
        additions = copy.deepcopy(getattr(contracts, "probe_additions", None) or {})
        overrides = copy.deepcopy(getattr(contracts, "request_overrides", None) or {})
        targets = [self.replay]
        inner = getattr(self.replay, "inner", None)
        if inner is not None:
            targets.append(inner)
        for target in targets:
            if hasattr(target, "contracts"):
                target.contracts = checks
            if hasattr(target, "probe_additions"):
                target.probe_additions = copy.deepcopy(additions)
            if hasattr(target, "request_overrides"):
                target.request_overrides = copy.deepcopy(overrides)
            # D-082 F3: an admitted draft check must reach the nuclei runner instead
            # of the HTTP adapter.  The adapter routes by check id, so the admitted
            # ids are pushed explicitly (no prefix guessing).
            if hasattr(target, "admit_native_checks"):
                try:
                    target.admit_native_checks(sorted(self._native_checks))
                except Exception:  # a routing hint must never break a run
                    pass

    def _nuclei_runner_kind(self, check_id) -> Optional[str]:
        """Which execution surface serves ``check_id`` (D-075 follow-up)?

        * :data:`RUNNER_SUBPROCESS` — the native ``SubprocessNucleiRunner``;
        * :data:`RUNNER_FIXTURE` — the saved-scan ``FixtureNucleiRunner``;
        * :data:`RUNNER_HTTP_ADAPTER` — a ``draft_*`` check: it is routed as a
          normal read-only recon probe through the HTTP adapter (a role-``recon``
          task), never through the nuclei runner;
        * ``None`` — not a template check, or no runner is attached.
        """
        if not is_nuclei_check(check_id):
            return None
        if str(check_id).startswith(DRAFT_CHECK_PREFIX):
            # An *admitted* candidate is served by the native binary runner (F3);
            # everything else is a read-only recon probe through the HTTP adapter.
            if str(check_id) in getattr(self, "_native_checks", set()):
                runner = getattr(self.replay, "runner", None)
                if runner is not None and getattr(runner, "is_live", False):
                    return RUNNER_SUBPROCESS
            return RUNNER_HTTP_ADAPTER
        runner = getattr(self.replay, "runner", None)
        if runner is None:
            return None
        runner_name = str(getattr(runner, "name", "") or "").lower()
        if getattr(runner, "is_live", False) or "subprocess" in runner_name:
            return RUNNER_SUBPROCESS
        return RUNNER_FIXTURE

    def _nuclei_candidate_source(self) -> Optional[str]:
        plan = self.nuclei_plan or {}
        if not plan.get("scheduled"):
            return None
        return "approved-overlay" if plan.get("status") == "approved" else "draft-gate"

    def _template_origin(self, check_id) -> Optional[str]:
        """Where the template came from: ``pinned`` (reviewed) or ``model`` (authored)."""
        if str(check_id or "").startswith(DRAFT_CHECK_PREFIX):
            return "model"
        if self.nuclei_plan is not None and check_id:
            return self.nuclei_plan.get("template_origin") or (
                "pinned" if self.nuclei_plan.get("status") == "approved" else None
            )
        return None

    def _evidence_types(self, check_id, runner: Optional[str]) -> List[str]:
        """The four evidence kinds this dispatch actually rests on (D-082 §3).

        ``template`` = a model-authored template artefact, ``derived-probe`` = the
        HTTP request derived from it, ``fixture`` = a stored capture replay,
        ``binary`` = the real nuclei binary.  A draft run therefore reports
        ``["template", "derived-probe"]``; a saved-scan replay ``["fixture"]``; a
        native run ``["binary"]``.
        """
        kinds: List[str] = []
        if str(check_id or "").startswith(DRAFT_CHECK_PREFIX):
            kinds.append(EVIDENCE_TEMPLATE)
        transport = str((self.nuclei_plan or {}).get("transport") or "").strip().lower()
        if runner == RUNNER_HTTP_ADAPTER:
            kinds.append(EVIDENCE_DERIVED_PROBE)
            if transport != "http":
                # the derived probe's response is a stored capture in this run
                kinds.append(EVIDENCE_FIXTURE)
        elif runner == RUNNER_SUBPROCESS:
            kinds.append(EVIDENCE_BINARY)
        elif runner == RUNNER_FIXTURE:
            kinds.append(EVIDENCE_FIXTURE)
        return kinds

    def _source_sufficiency(self) -> dict:
        """Report the stored-source stage without calling any model (D-087 §4).

        Only used by the generation-disabled branch so the funnel can still say
        whether the sources *would* have been sufficient.  This reads the same
        stored public sources ``draft_template`` reads; it never builds a provider
        and never sends a request.  A read failure is recorded, not raised: the
        funnel must not turn a reporting step into a run failure.
        """
        from runtime.template_research import collect_sources

        try:
            sources = collect_sources(
                self.cve_id,
                repo_root=Path(__file__).resolve().parents[3],
                source_roots=[Path(self.draft_sources_root)] if self.draft_sources_root else None,
                case_readme_root=None,
            )
        except Exception as exc:  # reporting only: keep the run result unchanged
            return {"source_sufficient": None,
                    "source_error": f"{type(exc).__name__}: {exc}"}
        return {
            "source_sufficient": bool(sources["sufficient"]),
            # D-097 §2: keep the two components distinguishable in the report even
            # when generation is off (no model is called on this path).
            "has_cve_description": bool(sources.get("has_cve_description")),
            "has_supported_observation": bool(sources.get("has_supported_observation")),
            "source_missing": list(sources["missing"]),
            "source_reasons": list(sources["reasons"]),
        }

    def _accepted_http_facts(self) -> List[dict]:
        """Verifier-accepted HTTP facts of this attempt (D-097 §2 input).

        Only *accepted*, non-Unknown assertions are returned, and only the fields
        the goal logic reads (assertion id, value, observed version, check id).  No
        ground truth, no expected value and no capture text is included: an accepted
        fact is the scanner's own observation, which the model may reuse instead of
        re-collecting it.
        """
        try:
            state = self.ledger.assertion_state(self.assessment_id, self.cve_id)
        except Exception:  # a reporting input must never break the branch
            return []
        facts: List[dict] = []
        for assertion_id, entry in sorted((state or {}).items()):
            if not isinstance(entry, dict):
                continue
            if str(entry.get("acceptance") or "") != "accepted":
                continue
            value = str(entry.get("value") or "")
            if value in ("", "Unknown"):
                continue
            evidence = entry.get("evidence") or []
            details = {}
            for item in evidence:
                if isinstance(item, dict) and isinstance(item.get("details"), dict):
                    details = dict(item["details"])
                    break
            facts.append({
                "assertion": assertion_id,
                "value": value,
                "version": details.get("version"),
                "check_id": details.get("check_id"),
            })
        return facts

    # ------------------------------------------------------------------ #
    # D-106: the generation trigger (catalog ``missing`` + scoped ``approved``)
    # ------------------------------------------------------------------ #
    def _generation_trigger(self, status: str) -> dict:
        """Which generation branch may open for this assessment, and why.

        ``missing`` keeps the D-082 §2 behaviour unchanged: the entry has no
        pinned template, so the research+author branch applies.  ``approved`` is
        opened **only** under the D-106 scope — a conclusion-blocking condition is
        still ``Unknown``, no *deciding* recon/nuclei check already covers it, and
        the stored packet documents a verified observation surface for exactly
        that condition.  Any other status (and every failed clause) records a
        precise reason and opens nothing.
        """
        trigger = {
            "branch": None,
            "applies": False,
            "catalog_status": status,
            "condition": None,
            "candidates": [],
            "blocked_by_existing_check": [],
            "has_cve_description": None,
            "has_supported_observation": None,
            "surfaces": [],
            "reasons": [],
            "decision": "D-106",
        }
        if status == "missing":
            trigger.update({"branch": "missing", "applies": True})
            return trigger
        if status != "approved":
            trigger["reasons"].append(
                f"catalog status {status!r} is neither `missing` nor `approved`: no "
                "generation branch applies")
            return trigger
        if not self.generation_enabled:
            trigger["reasons"].append(GENERATION_DISABLED_REASON)
            return trigger
        if not nuclei_enabled():
            trigger["reasons"].append(
                "tool flag off: no template research/authoring is scheduled")
            return trigger

        try:
            state = self._assertion_state()
        except Exception as exc:  # a trigger input must never break the nuclei branch
            trigger["reasons"].append(
                f"the assertion state could not be read: {type(exc).__name__}: {exc}")
            return trigger
        contracts = self._probe_contracts()
        pending: List[str] = []
        try:
            undecided = list(self._undecided_conditions())
        except Exception as exc:  # a trigger input must never break the nuclei branch
            trigger["reasons"].append(
                f"the assertion state could not be read: {type(exc).__name__}: {exc}")
            return trigger
        for cond_id in undecided:
            spec = (self.knowledge.conditions or {}).get(cond_id) or {}
            if spec.get("observable") is not True:
                continue
            entry = state.get(cond_id) or {}
            if str(entry.get("value") or "Unknown") not in ("", "Unknown"):
                continue
            if str(entry.get("acceptance") or "") == "accepted":
                continue
            # D-106 (c): a check that can actually DECIDE the condition already
            # covers it.  `pending`/`needs_control` checks cannot: the G7 gate keeps
            # their claims at Unknown (rules/verifier.py), so they cover nothing and
            # re-generating for them is the point of D-106 (CVE-2019-6340).
            deciding = sorted(
                check_id for check_id, contract in contracts.items()
                if self._contract_maps_to(contract, cond_id)
                and self._probe_can_decide(contract)
            )
            if deciding:
                trigger["blocked_by_existing_check"].append(
                    {"condition": cond_id, "deciding_checks": deciding})
                continue
            pending.append(cond_id)
        trigger["candidates"] = list(pending)
        if not pending:
            trigger["reasons"].append(
                "no pending observable condition: every condition on an impact path is "
                "decided, or a deciding check already covers it")
            return trigger

        from runtime.observation_goal import select_observation_goal
        from runtime.template_research import collect_sources

        try:
            sources = collect_sources(
                self.cve_id,
                repo_root=Path(__file__).resolve().parents[3],
                source_roots=[Path(self.draft_sources_root)] if self.draft_sources_root else None,
                case_readme_root=None,
                include_case_readme=False,
                surfaces_root=(Path(self.draft_surfaces_root)
                               if self.draft_surfaces_root else None),
            )
        except Exception as exc:  # a trigger input must never break the run
            trigger["reasons"].append(
                f"stored public sources could not be read: {type(exc).__name__}: {exc}")
            return trigger
        trigger["has_cve_description"] = bool(sources.get("has_cve_description"))
        trigger["has_supported_observation"] = bool(sources.get("has_supported_observation"))
        surfaces = sources.get("observation_surfaces") or {}
        accepted = self._accepted_http_facts()
        for cond_id in pending:
            goal = select_observation_goal(
                self.knowledge,
                cve_id=self.cve_id,
                surfaces=surfaces,
                accepted_facts=accepted,
                case_view=self._methods_case,
                required_channel=cond_id,
            )
            available = goal.get("surfaces") or []
            if goal.get("channel") != cond_id or not available:
                trigger["reasons"].append(
                    f"{cond_id}: {goal.get('reason') or 'no verified observation surface'}")
                continue
            if goal.get("duplicate"):
                trigger["reasons"].append(
                    f"{cond_id}: an accepted HTTP fact already exists; a new probe would "
                    "duplicate accepted recon evidence")
                continue
            trigger.update({
                "branch": APPROVED_TRIGGER_BRANCH,
                "applies": True,
                "condition": cond_id,
                "surfaces": [str(item.get("surface_id")) for item in available],
                "goal": goal,
            })
            return trigger
        if not trigger["reasons"]:
            trigger["reasons"].append(
                "no verified observation surface in the stored packet supports a pending "
                "condition; the branch stays at insufficient_sources")
        return trigger

    def _maybe_research_template(self) -> None:
        """Open the research+author task for a catalog entry (D-082 §2 + D-106).

        This is deliberately *not* a target observation: no request is sent, no
        allowed path is consulted and no executor is involved.  The step either
        produces a template artefact (then it is gated) or records a precise
        ``pending`` reason.  It never assigns a predicate value, B or a verdict.

        D-106 opens the same mechanism for an ``approved`` CVE, but only for the
        one pending condition ``_generation_trigger`` selected.  In that branch the
        approved plan's pinned fields (``draft``/``execution``/``template_origin``/
        ``scheduled``/``reason``) are **not** overwritten: the condition candidate
        is recorded under ``plan["condition_draft"]`` so the approved template stays
        exactly as pinned.
        """
        plan = self.nuclei_plan
        if not plan:
            return
        status = str(plan.get("status") or "")
        trigger = self._generation_trigger(status)
        plan["generation_trigger"] = dict(trigger)
        if not trigger.get("applies"):
            return
        approved = str(trigger.get("branch") or "") == APPROVED_TRIGGER_BRANCH
        if not approved:
            draft = plan.get("draft") or {}
            if draft.get("found"):
                return  # an explicitly supplied fixture draft is used instead
        # ``target`` is the plan for the ``missing`` branch (byte-identical
        # behaviour) and a separate sub-record for the D-106 approved branch.
        target = plan if not approved else plan.setdefault("condition_draft", {})
        cve_id = self.cve_id
        record = {
            "kind": "draft_research",
            "cve_id": cve_id,
            "branch": "model-research" if not approved else "model-research-condition",
            "role": DRAFTER_ROLE,
            "target_contacted": False,
            "observation_created": False,
            "provider": getattr(self.draft_provider, "name", None),
            "model": getattr(self.draft_provider, "model", None),
            "source": "stored public advisory/NVD/CPE (+ sanitised case README)",
            "state": "pending",
            "reasons": [],
            "generation_trigger": dict(trigger),
            "condition": trigger.get("condition"),
            # D-085 §1 counters (kept for every outcome, including a branch that
            # never calls the model because no provider is configured).
            "schema_repairs": 0,
            "transport_retries": 0,
            "draft_attempts": [],
        }

        def finish(state: str, reasons: List[str], extra: Optional[dict] = None) -> None:
            record["state"] = state
            record["reasons"] = list(reasons)
            if extra:
                record.update(extra)
            # Lift the D-085 counters out of the provenance onto the record so the
            # report's ``draft_research`` block carries them in every state.
            provenance = dict(record.get("provenance") or {})
            for key in ("schema_repairs", "transport_retries"):
                if key in provenance:
                    record[key] = provenance[key]
            if "attempts" in provenance:
                record["draft_attempts"] = list(provenance.get("attempts") or [])
            self._draft_research = dict(record)
            self._append_nuclei_event("draft_research", record)
            target["draft_research"] = dict(record)
            if state != "drafted":
                target["reason"] = "; ".join(reasons) or "draft research stayed pending"
                if approved:
                    # D-106: the approved plan keeps its own pinned reason/schedule;
                    # only the condition sub-record changes.
                    plan["generation_trigger"] = {
                        **dict(plan.get("generation_trigger") or trigger),
                        "state": state,
                        "reason": "; ".join(reasons) or "draft research stayed pending",
                    }
                if target.get("draft") is not None:
                    if state == "skipped":
                        # D-087 §2: a planned skip is not a pending branch and its
                        # gate was never evaluated — keep that state distinct.
                        target["draft"]["gate"] = {
                            "verdict": "not-scheduled",
                            "checks": [],
                            "reasons": list(reasons),
                            "uses_target_evidence": False,
                        }
                    else:
                        target["draft"]["gate"] = target["draft"].get("gate") or {
                            "verdict": "pending", "checks": [], "reasons": list(reasons)}
                target["draft_execution"] = {
                    "state": "not-scheduled" if state == "skipped" else "pending",
                    "reason": "; ".join(reasons),
                }

        # D-087 §2: the explicit generation switch is checked FIRST — before
        # `nuclei_enabled()` and before any drafter provider is consulted/built.
        # Off is a planned skip, not a provider/key failure.
        if not self.generation_enabled:
            finish("skipped", [GENERATION_DISABLED_REASON], {
                "generation_disabled": True,
                "generation_policy": "assess --generation off",
                "model_called": False,
                "provider_available": self.draft_provider is not None,
                "draft_scheduled": False,
                **self._source_sufficiency(),
            })
            return

        if not nuclei_enabled():
            finish("pending", ["tool flag off: no template research/authoring is scheduled"])
            return
        if self.draft_provider is None:
            finish("pending", [
                self.draft_provider_reason
                or ("no drafter provider is configured (D-082 §2 needs one model role); "
                    "the branch stays pending and no template is fabricated")
            ])
            return

        result = draft_template(
            cve_id,
            provider=self.draft_provider,
            knowledge=self.knowledge,
            case_view=self._methods_case,
            repo_root=Path(__file__).resolve().parents[3],
            source_roots=[Path(self.draft_sources_root)] if self.draft_sources_root else None,
            case_readme_root=None,
            surfaces_root=(Path(self.draft_surfaces_root)
                           if self.draft_surfaces_root else None),
            draft_dir=self.draft_dir,
            # D-097 §4: the trusted validator's control set (own registry), not the
            # static-draft fixture directory; the legacy shape is kept for the
            # static-fixture path only.
            controls=self.draft_controls.get(cve_id),
            fixtures=self.draft_fixtures.get(cve_id),
            accepted_facts=self._accepted_http_facts(),
            # D-106: for the approved branch the trigger already selected the one
            # pending condition; the goal must not drift to another channel.
            goal_channel=trigger.get("condition") if approved else None,
        )
        provenance = dict(result.get("provenance") or {})
        goal = result.get("goal") or provenance.get("observation_goal") or {}
        record["observation_goal"] = goal
        record["has_cve_description"] = provenance.get("has_cve_description")
        record["has_supported_observation"] = provenance.get("has_supported_observation")
        if result["state"] != "drafted":
            finish("pending", list(result.get("reasons") or ["draft research stayed pending"]),
                   {"provenance": provenance,
                    "source_artifacts": provenance.get("source_artifacts") or [],
                    "source_missing": provenance.get("source_missing") or []})
            return

        written = result.get("written") or {}
        draft_path = (written.get("draft") or {}).get("path")
        template_path = (written.get("template") or {}).get("path")
        record.update({
            "provider": provenance.get("provider"),
            "model": provenance.get("model"),
            "prompt_sha256": provenance.get("prompt_sha256"),
            "prompt_chars": provenance.get("prompt_chars"),
            "source_artifacts": provenance.get("source_artifacts") or [],
            "source_missing": provenance.get("source_missing") or [],
            "yaml_sha256": provenance.get("yaml_sha256"),
            "template_sha256": provenance.get("template_sha256"),
            "template_id": provenance.get("template_id"),
            "request": provenance.get("request"),
            "matcher": provenance.get("matcher"),
            "assertion": provenance.get("assertion"),
            "assertion_kind": provenance.get("assertion_kind"),
            "written": written,
            "no_ground_truth_inputs": True,
            "not_a_real_model": str(provenance.get("provider") or "") == "mock-drafter",
            # D-085 §1: the counters + every attempt are part of the record.
            "schema_repairs": provenance.get("schema_repairs", 0),
            "transport_retries": provenance.get("transport_retries", 0),
            "draft_attempts": list(provenance.get("attempts") or []),
        })
        self._append_nuclei_event("draft_generated", dict(record))

        if not draft_path:
            finish("pending", ["the drafter produced a template but no artefact could be written "
                               "(draft_dir is not configured)"], {"provenance": provenance})
            return
        from runtime.template_draft import (
            draft_check_id,
            draft_contracts_for_plan,
            evaluate_draft_for_plan,
            load_draft,
        )

        draft = evaluate_draft_for_plan(
            Path(draft_path), cve_id=cve_id, knowledge=self.knowledge,
            case_view=self._methods_case,
        )
        target["draft"] = draft
        target["template_origin"] = "model"
        target["observation_goal"] = goal
        gate = draft.get("gate") or {}
        execution = gate_execution(
            kind="draft",
            cve_id=cve_id,
            transport=str(plan.get("transport") or ""),
            target_url=self.request.target_url,
            draft_result={**draft, "cve_id": cve_id, "path": draft.get("path")},
            template_path=Path(template_path) if template_path else None,
            template_sha256=record.get("template_sha256"),
            template_id=record.get("template_id"),
            knowledge=self.knowledge,
            case_view=self._methods_case,
            repo_root=Path(__file__).resolve().parents[3],
            live_scope_approved=self.live_scope_approved,
            request_path=(record.get("request") or {}).get("path")[0]
            if isinstance((record.get("request") or {}).get("path"), list)
            else (record.get("request") or {}).get("path"),
            allowed_paths=list(getattr(self.request, "allowed_paths", None) or []),
        )
        target["execution"] = execution
        self._append_nuclei_event("draft_execution_gate", {
            "cve_id": cve_id,
            "verdict": execution.get("verdict"),
            "checks": execution.get("checks") or [],
            "blockers": execution.get("blockers") or [],
            "out_of_scope": execution.get("out_of_scope") or [],
            "live_authorized": execution.get("live_authorized"),
            "evidence_types": execution.get("evidence_types") or [],
            "note": execution.get("note"),
        })
        self._append_nuclei_event("draft", {
            "cve_id": cve_id,
            "path": draft.get("path"),
            "sha256": draft.get("sha256"),
            "template_id": draft.get("template_id"),
            "check_id": draft.get("check_id"),
            "claim_kind": draft.get("claim_kind"),
            "observation_goal": goal,
            "match_to_assertion": draft.get("match_to_assertion") or {},
            "gate": {
                "verdict": gate.get("verdict"),
                "checks": gate.get("checks") or [],
                "reasons": gate.get("reasons") or [],
                "uses_target_evidence": bool(gate.get("uses_target_evidence")),
                "claim_kind": gate.get("claim_kind"),
                "attested": bool(gate.get("attested")),
                "oracle": gate.get("oracle") or {},
            },
            # D-097 §4: the trace carries the hash-bound attestation, never the
            # control bytes/labels/expected values.
            "attestation": gate.get("attestation"),
            "transport": plan.get("transport"),
            "template_origin": "model",
            "evidence_types": [EVIDENCE_TEMPLATE],
            "execution_state": None,
            "note": ("model-authored template; the typed controls only validate the claim "
                     "type and are never used as target verdict evidence"),
        })
        if gate.get("verdict") != "passed":
            finish("drafted", [f"gate: {reason}" for reason in (gate.get("reasons") or [])],
                   {"provenance": provenance})
            target["draft_execution"] = {
                "state": "pending",
                "reason": "model draft did not pass the gate; kept pending with recorded reasons",
            }
            return

        # D-082 F3: a gate-passed draft is not automatically executable.  Admission
        # binds the candidate YAML/hash/assertion to the run's native scope profile
        # (loopback origin, GET/HEAD, unauthenticated, request allowlist, approved
        # lab scope).  It returns a descriptor only - nothing is executed here.
        repo_root = Path(__file__).resolve().parents[3]
        draft_document = (load_draft(Path(draft_path)).get("document") or {}) \
            if draft_path else {}
        request_path = None
        if isinstance(draft_document.get("http"), list) and draft_document["http"]:
            raw_path = (draft_document["http"][0] or {}).get("path")
            raw_path = raw_path[0] if isinstance(raw_path, list) and raw_path else raw_path
            request_path = str(raw_path).replace("{{BaseURL}}", "") if raw_path else None
        profile = native_scope_profile(
            transport=str(plan.get("transport") or ""),
            target_url=getattr(self.request, "target_url", None),
            allowed_paths=list(getattr(self.request, "allowed_paths", None) or []),
            access_model=getattr(self.request, "access_model", None),
            actor_scope=getattr(self.request, "actor_scope", None),
            live_scope_approved=self.live_scope_approved,
            contract_sha256=getattr(self.evidence_contracts, "sha256", None),
            decision_ref="D-082 F3 native admission",
        )
        admission = admit_draft_candidate(
            profile=profile,
            draft={**draft, "path": draft_path},
            gate=gate,
            template_path=template_path,
            template_sha256=record.get("template_sha256"),
            template_id=record.get("template_id"),
            cve_id=cve_id,
            repo_root=repo_root,
        )
        self._draft_admission = dict(admission)
        target["admission"] = admission
        summary = native_action_summary(admission)
        self._append_nuclei_event("draft_admission", {
            "cve_id": cve_id,
            "check_id": summary.get("check_id") or (draft.get("check_id")),
            "state": summary.get("state"),
            "admission_id": summary.get("admission_id"),
            "executed": False,
            "profile_sha256": summary.get("profile_sha256"),
            "profile_complete": summary.get("profile_complete"),
            "template_id": summary.get("template_id"),
            "template_sha256": summary.get("template_sha256"),
            "template_path": summary.get("template_path"),
            "runner": summary.get("runner"),
            "evidence_types": summary.get("evidence_types") or [],
            "assertion": summary.get("assertion"),
            "claim_kind": summary.get("claim_kind"),
            "request": summary.get("request"),
            "attestation_sha256": summary.get("attestation_sha256"),
            "validation_scope": summary.get("validation_scope"),
            "blockers": summary.get("blockers") or [],
            "checks": summary.get("checks") or [],
            "request_path": request_path,
            "note": (
                "admission descriptor only: `admitted` binds this candidate's pinned YAML/hash/"
                "assertion to the run's native scope profile AND requires a trusted "
                "validation attestation; nothing was executed and the offline gate granted "
                "no right by itself"
            ),
        })

        fixture_route = bool(plan.get("draft_executable_on_transport"))
        native_route = admission.get("state") == STATE_ADMITTED
        if not fixture_route and not native_route:
            finish("drafted", [
                "template authored and gated, but this run has no execution right for it: "
                + ("; ".join(admission.get("blockers") or [])
                   or str(plan.get("reason") or "no execution right")),
            ], {"provenance": provenance})
            target["draft_execution"] = {
                "state": "pending",
                "reason": "template authored and gated; no admitted native action and the run "
                          "transport is not a fixture",
                "admission_state": admission.get("state"),
                "admission_blockers": list(admission.get("blockers") or []),
            }
            return

        loaded = load_draft(Path(draft_path))
        check_id = draft_check_id(loaded)
        contracts, additions = draft_contracts_for_plan(loaded, check_id=check_id, gate=gate)
        from runtime.template_draft import with_draft_contracts

        trusted = bool((gate.get("attestation") or {}).get("trusted"))
        if approved and not trusted:
            # D-106: an *unattested* condition candidate must not enter the task
            # set at all.  Its G7 status would be `pending`, so it could only
            # produce Unknown while spending a request; D-106 lists the trusted
            # control set as the prerequisite that makes it decidable.  Recorded,
            # never merged into the contracts, and the approved schedule is
            # untouched.
            target["scheduled"] = False
            target["scheduled_check"] = check_id
            target["draft_execution"] = {
                "state": "not-published",
                "reason": ("D-106 condition candidate: generated for the pending condition "
                           f"{trigger.get('condition')!r} but not published (no trusted control "
                           "set -> G7 status pending); the approved plan keeps the schedule"),
                "transport": plan.get("transport"),
                "route": "native" if native_route else "fixture",
                "admission_id": admission.get("admission_id"),
                "template_sha256": record.get("template_sha256"),
            }
            plan["generation_trigger"] = {
                **dict(plan.get("generation_trigger") or trigger),
                "state": "drafted",
                "check_id": check_id,
                "scheduled": False,
                "published": False,
            }
            finish("drafted", [], {"provenance": provenance, "gate": gate.get("verdict"),
                                   "scheduled_check": check_id,
                                   "admission_state": admission.get("state")})
            self._append_nuclei_event("nuclei_candidate", {
                "nuclei_candidate": False,
                "cve_id": cve_id,
                "check_id": check_id,
                "source": "draft-gate",
                "template_origin": "model",
                "evidence_types": self._evidence_types(check_id,
                                                       self._nuclei_runner_kind(check_id)),
                "transport": plan.get("transport"),
                "reason": target["draft_execution"]["reason"],
                "admission_state": admission.get("state"),
                "generation_trigger": dict(plan.get("generation_trigger") or {}),
            })
            return

        # Keep the runtime contract's provenance honest about *which* artifact the
        # binary will be given: the pinned projection, not the draft YAML.
        pinned_tool = None
        if native_route:
            pinned_tool = {
                "name": "nuclei-draft",
                "template_id": record.get("template_id"),
                "template_sha256": record.get("template_sha256"),
                "template_rel": str(template_path) if template_path else None,
                "admission_id": admission.get("admission_id"),
                "scope_profile_sha256": profile.get("sha256"),
            }
            for per_cve in additions.values():
                for spec in per_cve.values():
                    spec["tool"] = dict(pinned_tool)

        # D-108 PROPOSED (2026-11-24, measured on the round-2 6340 run): the runner attached
        # to a live assessment is built for the approved **stock** template and
        # carries ``pinned_stock=True``.  A generated draft is never a pinned-stock
        # artefact (the stock gate refuses it by construction), so the binding must
        # switch the runner to the draft gate; and a check whose binding did NOT
        # succeed may never be routed to that runner — the preflight id check would
        # otherwise fail after the check was already claimed as dispatched.
        runner_bound = False
        if native_route:
            binding = self._bind_native_runner(admission)
            target["native_binding"] = binding
            runner_bound = bool(binding.get("bound"))
            if runner_bound:
                self._native_checks.add(check_id)
            else:
                self._native_checks.discard(check_id)
                target["native_binding"] = {
                    **binding,
                    "fallback": "read-only-http",
                    "note": ("the draft was not bound to the nuclei runner; it stays a "
                             "read-only HTTP (recon) probe instead of being dispatched to a "
                             "runner still pinned to another template"),
                }
        #: which surface this draft is actually served by (report/trace honesty)
        draft_route = ("native" if (native_route and runner_bound)
                       else ("fixture" if fixture_route else "http"))
        self.evidence_contracts = with_draft_contracts(
            self.evidence_contracts, contracts=contracts, probe_additions=additions,
            meta={"draft_overlay": {
                "checks": [check_id],
                "draft": draft_path,
                "draft_sha256": loaded["sha256"],
                "template_origin": "model",
                "template_sha256": record.get("template_sha256"),
                "admission_id": admission.get("admission_id"),
                "route": draft_route,
                "native_binding": dict(target.get("native_binding") or {}),
                "note": "in-memory executable draft; frozen contract documents are not edited",
            }},
        )
        self._publish_contracts()
        target["contracts"] = contracts
        target["probe_additions"] = additions
        if approved:
            # D-106 with a trusted attestation: publish the (now decidable) contract
            # for the Recon path, but still do not take the schedule away from the
            # approved pinned template.
            target["scheduled"] = False
            target["scheduled_check"] = check_id
            target["draft_execution"] = {
                "state": "scheduled-for-recon",
                "reason": ("D-106 condition candidate: attested, published as an additive "
                           "contract for the pending condition; the approved template keeps the "
                           "nuclei schedule and this GET is dispatched by Recon"),
                "transport": plan.get("transport"),
                "route": draft_route,
                "admission_id": admission.get("admission_id"),
                "template_sha256": record.get("template_sha256"),
            }
            plan["generation_trigger"] = {
                **dict(plan.get("generation_trigger") or trigger),
                "state": "drafted",
                "check_id": check_id,
                "scheduled": False,
                "published": True,
            }
            finish("drafted", [], {"provenance": provenance, "gate": gate.get("verdict"),
                                   "scheduled_check": check_id,
                                   "admission_state": admission.get("state")})
            self._append_nuclei_event("nuclei_candidate", {
                "nuclei_candidate": False,
                "cve_id": cve_id,
                "check_id": check_id,
                "source": "draft-gate",
                "template_origin": "model",
                "evidence_types": self._evidence_types(check_id,
                                                       self._nuclei_runner_kind(check_id)),
                "transport": plan.get("transport"),
                "reason": target["draft_execution"]["reason"],
                "admission_state": admission.get("state"),
                "generation_trigger": dict(plan.get("generation_trigger") or {}),
            })
            return
        plan["scheduled"] = True
        plan["scheduled_check"] = check_id
        target["draft_execution"] = {
            "state": "scheduled",
            "reason": ("model draft passed the gate and was admitted for the native runner"
                       if (native_route and runner_bound) else
                       "model draft passed the gate and runs as a read-only HTTP probe"
                       if not fixture_route else
                       "model draft passed the gate; executable for this offline assessment only"),
            "transport": plan.get("transport"),
            "route": draft_route,
            "executable_transports": ([] if (native_route and runner_bound)
                                      else (["fake"] if fixture_route else [])),
            "admission_id": admission.get("admission_id"),
            "runner": (admission.get("native_action") or {}).get("runner"),
            "template_sha256": record.get("template_sha256"),
        }
        target["reason"] = ("model draft passed the gate and was admitted for the native runner"
                            if (native_route and runner_bound) else
                            target["draft_execution"]["reason"])
        self._nuclei_scheduled = [check_id]
        finish("drafted", [], {"provenance": provenance, "gate": gate.get("verdict"),
                               "scheduled_check": check_id,
                               "admission_state": admission.get("state")})
        runner_kind = self._nuclei_runner_kind(check_id)
        self._append_nuclei_event("nuclei_candidate", {
            "nuclei_candidate": True,
            "cve_id": cve_id,
            "check_id": check_id,
            "source": "draft-gate",
            "template_origin": "model",
            "evidence_types": self._evidence_types(check_id, runner_kind),
            "transport": plan.get("transport"),
            "reason": plan["reason"],
            "admission_state": admission.get("state"),
        })
        self._append_nuclei_event("nuclei_scheduled", {
            "nuclei_scheduled": True,
            "cve_id": cve_id,
            "checks": [check_id],
            "check_id": check_id,
            "runner": runner_kind,
            "template_origin": "model",
            "evidence_types": self._evidence_types(check_id, runner_kind),
            "transport": plan.get("transport"),
            "draft_execution": plan["draft_execution"],
            "reason": plan["reason"],
            "assertion": record.get("assertion"),
            "template_id": record.get("template_id"),
        })

    def _bind_native_runner(self, admission: dict) -> dict:
        """Bind the attached nuclei runner to the admitted candidate (D-082 F3).

        The adapter was built before the model authored the template, so its runner
        still carried the approved template — for an ``approved`` CVE that is the
        hash-pinned **stock** template, built with ``pinned_stock=True``.  A
        generated draft is never a pinned-stock artefact: the pinned-stock gate
        refuses every model document by construction (a draft id is not the pinned
        CVE id, ``rq_c1`` is a draft-only key), so the binding switches the runner
        to the **draft** gate (D-108).  A runner that cannot be bound (fixture
        runner, or a runner without ``bind_candidate``) is recorded as ``unbound``
        so the caller does not route the check into it.
        """
        action = (admission or {}).get("native_action") or {}
        runner = getattr(self.replay, "runner", None)
        binder = getattr(runner, "bind_candidate", None)
        if runner is None or not getattr(runner, "is_live", False) or not callable(binder):
            return {
                "bound": False,
                "reason": (
                    "no live nuclei runner with candidate binding is attached; a native "
                    "action cannot be served by this adapter"
                ),
                "runner": getattr(runner, "name", None),
                "template_sha256": action.get("template_sha256"),
            }
        try:
            bound = binder(
                template_path=action.get("template_path"),
                template_sha256=action.get("template_sha256"),
                template_id=action.get("template_id"),
                admission_id=action.get("admission_id"),
                # D-108: a model-authored candidate is validated by the draft gate
                # only; the pinned-stock gate is for the upstream hash-pinned
                # templates and stays exactly as it is for them.
                pinned_stock=False,
            )
        except Exception as exc:
            return {"bound": False, "reason": f"{type(exc).__name__}: {exc}",
                    "template_kind": "draft"}
        return {"bound": True, "runner": getattr(runner, "name", None),
                "template_kind": "draft",
                "admission_id": action.get("admission_id"), **bound}

    def _record_nuclei_plan(self) -> None:
        """Write the catalog lookup + scheduler/draft decision at the start of the run.

        These are *trace* records only: candidate construction stays on the
        existing ``_probe_additions`` path (spec §2), and none of these records
        carries a predicate value, B or a prediction.
        """
        plan = self.nuclei_plan
        if not plan:
            return
        # D-082 F3: a plan that already carries an admission decision (an explicit
        # fixture draft on a live transport) records it here, in the same shape the
        # model-authored branch uses.
        if plan.get("admission"):
            summary = native_action_summary(plan.get("admission"))
            self._append_nuclei_event("draft_admission", {
                "cve_id": self.cve_id,
                "check_id": (plan.get("draft") or {}).get("check_id"),
                "state": summary.get("state"),
                "admission_id": summary.get("admission_id"),
                "executed": False,
                "profile_sha256": summary.get("profile_sha256"),
                "profile_complete": summary.get("profile_complete"),
                "template_id": summary.get("template_id"),
                "template_sha256": summary.get("template_sha256"),
                "template_path": summary.get("template_path"),
                "runner": summary.get("runner"),
                "evidence_types": summary.get("evidence_types") or [],
                "assertion": summary.get("assertion"),
                "request": summary.get("request"),
                "blockers": summary.get("blockers") or [],
                "checks": summary.get("checks") or [],
                "source": "plan",
                "note": ("admission descriptor from the catalog plan; nothing was executed "
                         "and the offline gate granted no right by itself"),
            })
        lookup = plan.get("lookup") or {}
        self._append_nuclei_event("catalog_lookup", {
            "cve_id": self.cve_id,
            "status": plan.get("status"),
            "template_id": lookup.get("template_id"),
            "assertion": lookup.get("assertion"),
            "contract_check_id": lookup.get("contract_check_id"),
            "reason": lookup.get("reason"),
            "transport": plan.get("transport"),
            "template_origin": plan.get("template_origin"),
            "catalog": plan.get("catalog") or {},
        })
        # D-093 §A: Recon + Nuclei are launched concurrently in the normal
        # assessment path; the sequential mode keeps the historical
        # one-task-per-round loop for offline replay/back-compat.
        parallel = self.scheduler_mode == SCHEDULER_PARALLEL
        self._append_nuclei_event("nuclei_branch", {
            "nuclei_branch": True,
            "cve_id": self.cve_id,
            "initialised_independently": True,
            "recon_dependency": False,
            "parallel_initialisation": True,
            "dispatch": self.scheduler_mode,
            "dispatch_note": (
                "the catalog lookup + plan + research/draft/gate/admission + binary dispatch "
                "run in the Nuclei branch concurrently with the Recon branch; nuclei does not "
                "wait for Recon to finish/fail and is not picked from the planner's task list"
                if parallel else
                "sequential mode: the catalog lookup + plan are built once, independently of "
                "recon, before the first planner round; only one task is dispatched per round, "
                "so this is independent initialisation - NOT concurrent execution"
            ),
            "research_branch": bool((plan.get("draft_research") or {}).get("required")),
            "transport": plan.get("transport"),
        })
        if plan.get("out_of_scope"):
            scope = plan.get("out_of_scope") or {}
            self._append_nuclei_event("nuclei_out_of_scope", {
                "nuclei_out_of_scope": True,
                "cve_id": self.cve_id,
                "template_id": scope.get("template_id"),
                "reason": scope.get("reason"),
                "note": scope.get("note"),
            })
        if plan.get("missing"):
            self._append_nuclei_event("nuclei_missing", {
                "nuclei_missing": True,
                "cve_id": self.cve_id,
                "reason": (plan.get("missing") or {}).get("reason"),
                "draft_found": bool((plan.get("draft") or {}).get("found")),
            })
        draft = plan.get("draft")
        if draft:
            gate = draft.get("gate") or {}
            execution = plan.get("draft_execution") or {}
            self._append_nuclei_event("draft", {
                "cve_id": self.cve_id,
                "path": draft.get("path"),
                "sha256": draft.get("sha256"),
                "template_id": draft.get("template_id"),
                "check_id": draft.get("check_id"),
                "match_to_assertion": draft.get("match_to_assertion") or {},
                "gate": {
                    "verdict": gate.get("verdict"),
                    "checks": gate.get("checks") or [],
                    "reasons": gate.get("reasons") or [],
                    "uses_target_evidence": bool(gate.get("uses_target_evidence")),
                },
                "transport": plan.get("transport"),
                "execution_state": execution.get("state"),
                "execution_reason": execution.get("reason"),
                "note": ("the control fixture only validates the template; it is never "
                         "used as target verdict evidence"),
            })
        scheduled = []
        if plan.get("scheduled") and plan.get("scheduled_check"):
            scheduled = [str(plan["scheduled_check"])]
        self._nuclei_scheduled = scheduled
        # state 1 of 6: is there an executable candidate at all?  (approved entry
        # with an overlay contract, or a gate-passed draft on a fixture transport)
        self._append_nuclei_event("nuclei_candidate", {
            "nuclei_candidate": bool(scheduled),
            "cve_id": self.cve_id,
            "check_id": scheduled[0] if scheduled else None,
            "source": self._nuclei_candidate_source(),
            "template_origin": plan.get("template_origin"),
            "evidence_types": (self._evidence_types(scheduled[0], self._nuclei_runner_kind(scheduled[0]))
                               if scheduled else []),
            "transport": plan.get("transport"),
            "reason": plan.get("reason"),
        })
        self._append_nuclei_event("nuclei_scheduled", {
            "nuclei_scheduled": bool(scheduled),
            "cve_id": self.cve_id,
            "checks": scheduled,
            "check_id": scheduled[0] if scheduled else None,
            "runner": self._nuclei_runner_kind(scheduled[0]) if scheduled else None,
            "template_origin": plan.get("template_origin"),
            "evidence_types": (self._evidence_types(scheduled[0], self._nuclei_runner_kind(scheduled[0]))
                               if scheduled else []),
            "transport": plan.get("transport"),
            "draft_execution": plan.get("draft_execution"),
            "execution_gate": plan.get("execution"),
            "reason": plan.get("reason"),
            "assertion": lookup.get("assertion"),
            "template_id": lookup.get("template_id"),
        })

    def _record_nuclei_dispatch(self, task: Task) -> None:
        """State 2/3 of 6, recorded *before* the tool runs (D-075 follow-up).

        ``nuclei_planner_chose`` proves the planner selected this template/draft
        task.  For a native binary runner the invocation is recorded as
        ``nuclei_binary_attempt`` here; the outcome arrives as
        ``nuclei_binary_result`` after the observation exists.
        """
        if not is_nuclei_check(task.check_id):
            return
        runner = self._nuclei_runner_kind(task.check_id)
        self._append_nuclei_event("nuclei_planner_chose", {
            "nuclei_planner_chose": True,
            "cve_id": self.cve_id,
            "check_id": task.check_id,
            "task_id": task.task_id,
            "role": task.role,
            "runner": runner,
            "template_origin": self._template_origin(task.check_id),
            "evidence_types": self._evidence_types(task.check_id, runner),
            "selected_by": ("nuclei-branch" if self.scheduler_mode == SCHEDULER_PARALLEL
                            else "planner"),
            "note": ("the Nuclei branch owns this template/draft task and dispatches it "
                     "directly (D-093 §A)" if self.scheduler_mode == SCHEDULER_PARALLEL
                     else "the planner selected this template/draft task; it is dispatched now"),
        })
        if runner == RUNNER_SUBPROCESS:
            self._append_nuclei_event("nuclei_binary_attempt", {
                "nuclei_binary_attempt": True,
                "cve_id": self.cve_id,
                "check_id": task.check_id,
                "task_id": task.task_id,
                "runner": runner,
                "template_origin": self._template_origin(task.check_id),
                "evidence_types": [EVIDENCE_BINARY],
                "note": ("the native nuclei runner is invoked for this task; the outcome is "
                         "recorded as nuclei_binary_result"),
            })

    @staticmethod
    def _template_outcome(*, ran: bool, observed, no_match: bool) -> str:
        if not ran:
            return "error"
        if observed is True:
            return "match"
        if observed is False or no_match:
            return "no_match"
        return "undetermined"

    def _record_nuclei_started(self, task: Task) -> None:
        """State 'process started' (D-093 §D1/§E6), recorded before the tool runs."""
        if not is_nuclei_check(task.check_id):
            return
        runner = self._nuclei_runner_kind(task.check_id)
        self._append_nuclei_event("nuclei_process_started", {
            "nuclei_process_started": True,
            "is_process": runner == RUNNER_SUBPROCESS,
            "cve_id": self.cve_id,
            "check_id": task.check_id,
            "task_id": task.task_id,
            "runner": runner,
            "template_origin": self._template_origin(task.check_id),
            "evidence_types": self._evidence_types(task.check_id, runner),
            "note": ("the native runner subprocess is started now" if runner == RUNNER_SUBPROCESS
                     else "no subprocess: this runner replays a stored fixture / read-only probe"),
        })

    def _nuclei_launch_info(self, check_id) -> dict:
        """Launch/exit/parse facts the adapter kept for a failed attempt (D-093 §D1)."""
        reader = getattr(self.replay, "launch_info", None)
        if callable(reader):
            try:
                return dict(reader(check_id) or {})
            except Exception:
                return {}
        runner = getattr(self.replay, "runner", None)
        return dict(getattr(runner, "last_attempt", None) or {})

    def _nuclei_launch_facts(self, check_id, observation: Observation) -> dict:
        """Launch/exit facts for **this** dispatch (D-093 §D1, D-093b reporting fix).

        The adapter's :meth:`launch_info` only keeps *failed* attempts, so on a
        successful run it returns ``{}`` and the real process return code was
        persisted as ``exit_code: null`` even though ``NucleiRunner.last_attempt``
        had recorded it (``nuclei.launch.returncode``).  The observation's own
        ``nuclei.launch`` block is read first — it belongs to this attempt — and the
        failure reader only fills what the observation does not carry (the error
        paths, where no observation result was produced).  Nothing is inferred: a
        field absent from both stays ``None``.
        """
        facts: dict = {}
        nuclei_block = (observation.result or {}).get("nuclei") or {}
        launch = nuclei_block.get("launch") if isinstance(nuclei_block, dict) else None
        if isinstance(launch, dict):
            facts.update(launch)
        failure = self._nuclei_launch_info(check_id) or {}
        for key in ("launched", "returncode", "stage"):
            if facts.get(key) is None and failure.get(key) is not None:
                facts[key] = failure[key]
        return facts

    def _record_nuclei_call(self, task: Task, observation: Observation, claim=None) -> None:
        """Record the dispatch outcome and which runner actually served it.

        D-075 follow-up: ``nuclei_called`` is **only** true when the native
        binary runner was invoked (states 3/4).  A fixture run (state 5) and a
        draft served by the HTTP adapter (state 6) are recorded as their own
        states and never inflate the binary count.
        """
        if not is_nuclei_check(task.check_id):
            return
        runner = self._nuclei_runner_kind(task.check_id)
        status = observation.execution_status
        ran = status == "ok"
        is_binary = runner == RUNNER_SUBPROCESS
        launch = self._nuclei_launch_facts(task.check_id, observation) if is_binary else {}
        launched = bool(launch.get("launched")) or ran
        observed = (observation.result or {}).get("observed")
        reason = str(getattr(claim, "reason", "") or "")
        no_match = ran and (
            observed is False
            or ((claim is not None and claim.value == "Unknown")
                and (reason.startswith("no true_when/false_when pattern matched")
                     or reason.startswith("contract ambiguity_when matched")))
        )
        record = {
            #: D-093 §D1: a process that **launched** is a tool call even when a
            #: later parse/matcher stage failed.  ``dispatched`` keeps the stricter
            #: "the check produced an observation" reading.
            "nuclei_called": bool(is_binary and launched),
            #: did the selected check actually execute and return an observation?
            "dispatched": bool(ran),
            "launched": bool(launched),
            "exit_code": launch.get("returncode"),
            "stage": launch.get("stage"),
            "parse_ok": bool(ran),
            "match": observed is True,
            "cve_id": self.cve_id,
            "check_id": task.check_id,
            "task_id": task.task_id,
            "observation_id": observation.observation_id,
            "execution_status": status,
            "tool": observation.tool,
            "source": (observation.result or {}).get("source"),
            "runner": runner,
            "template_origin": self._template_origin(task.check_id),
            "evidence_types": self._evidence_types(task.check_id, runner),
        }

        outcome = self._template_outcome(ran=ran, observed=observed, no_match=no_match)
        common = {
            "cve_id": self.cve_id,
            "check_id": task.check_id,
            "task_id": task.task_id,
            "observation_id": observation.observation_id,
            "runner": runner,
            "template_origin": self._template_origin(task.check_id),
            "evidence_types": self._evidence_types(task.check_id, runner),
            "execution_status": status,
            "outcome": outcome,
            "observed": observed,
        }
        # state 'process exited': kept separate from parse/match (D-093 §D1/§E6).
        # D-093b: ``exit_code``/``stage`` come from ``_nuclei_launch_facts`` — on a
        # successful run from the observation's own ``nuclei.launch`` block, so the
        # event no longer carries ``exit_code: null`` while the process ran.
        self._append_nuclei_event("nuclei_process_exited", {
            "nuclei_process_exited": True,
            "stage": launch.get("stage") or ("observation" if ran else "error"),
            "exit_code": launch.get("returncode"),
            "launched": bool(launched),
            "execution_status": status,
            **common,
        })
        # state 'parsed': the capture/JSONL was parsed and the claim decided
        claim_state = None
        if claim is not None:
            claim_state = {
                "claim_id": claim.claim_id,
                "assertion_id": claim.assertion_id,
                "value": claim.value,
                "acceptance": claim.acceptance,
            }
        self._append_nuclei_event("nuclei_parsed", {
            "nuclei_parsed": bool(ran),
            "parse_ok": bool(ran),
            "match": observed is True,
            "claim": claim_state,
            "dump_errors": list(((observation.result or {}).get("nuclei") or {}).get("dump_errors") or []),
            **common,
        })
        if claim is not None:
            self._append_nuclei_event("nuclei_claim", {
                "nuclei_claim": True,
                "accepted": claim.acceptance == "accepted",
                "value": claim.value,
                "assertion": claim.assertion_id,
                "claim_id": claim.claim_id,
                "reason": claim.reason,
                **common,
            })
        if is_binary and ran:
            self._append_nuclei_event("nuclei_binary_result", {
                "nuclei_binary_result": True, **common,
                "reason": (observation.result or {}).get("reason"),
            })
        elif runner == RUNNER_FIXTURE and ran:
            self._append_nuclei_event("nuclei_fixture_run", {
                "nuclei_fixture_run": True, **common,
                "note": ("saved-scan fixture replay: no binary, no socket; it is NOT a "
                         "nuclei_called event"),
            })
        elif runner == RUNNER_HTTP_ADAPTER and ran:
            self._append_nuclei_event("nuclei_draft_http", {
                "nuclei_draft_http": True, **common,
                "tool": observation.tool,
                "acquisition_mode": getattr(observation, "acquisition_mode", None),
                "note": ("draft executed as a read-only HTTP probe through the adapter "
                         "(role recon); it is NOT a nuclei binary call"),
            })
        elif not ran:
            # An error is not a run: keep it separate from fixture_run/draft_http so
            # "the scanner ran and did not match" is never confused with "it failed".
            self._append_nuclei_event("nuclei_runner_error", {
                "nuclei_runner_error": True, **common,
                "launched": bool(launched),
                "exit_code": launch.get("returncode"),
                "stage": launch.get("stage"),
                "reason": (observation.result or {}).get("reason"),
                "note": ("the template check could not produce an observation; the claim is "
                         "Unknown and the failed attempt stays in the ledger. A process that "
                         "launched still counts as a tool call (nuclei_called=true)."),
            })
        # the summary record is written after the runner-specific state so the
        # trace order reads: planner_chose -> (binary_attempt) -> result -> called
        self._append_nuclei_event("nuclei_called", record)
        self._nuclei_call_records.append(record)
        if record["nuclei_called"]:
            self._nuclei_called = True
        if no_match:
            self._append_nuclei_event("nuclei_no_match", {
                "nuclei_no_match": True,
                "cve_id": self.cve_id,
                "check_id": task.check_id,
                "task_id": task.task_id,
                "assertion": (task.assertions or [None])[0],
                "value": "Unknown",
                "runner": runner,
                "claim_reason": reason,
                "reason": ("the template ran and true_when did not hold; the one-sided "
                           "contract keeps the claim Unknown (never False)"),
            })

    def _finalize_nuclei_called(self) -> None:
        if not self.nuclei_plan or not self._nuclei_scheduled or self._nuclei_call_records:
            return
        self._append_nuclei_event("nuclei_called", {
            "nuclei_called": False,
            "dispatched": False,
            "cve_id": self.cve_id,
            "checks": list(self._nuclei_scheduled),
            "runner": self._nuclei_runner_kind(self._nuclei_scheduled[0]),
            "template_origin": self._template_origin(self._nuclei_scheduled[0]),
            "evidence_types": self._evidence_types(
                self._nuclei_scheduled[0], self._nuclei_runner_kind(self._nuclei_scheduled[0])
            ),
            "reason": ("the check was scheduled but the Nuclei branch did not dispatch it "
                       "(deduplicated, or the branch stopped before the run)"
                       if self.scheduler_mode == SCHEDULER_PARALLEL else
                       "the check was scheduled but the planner never selected it (another "
                       "recon check was chosen or the run stopped first)"),
        })

    def _finalize(self, result: dict, stop_reason: str, run_status: str) -> CoordinatorResult:
        # D-101 §1 (D-101 "kết luận khi đủ bằng chứng"): an infrastructure/provider
        # failure on a parallel branch must not discard a verdict that was already
        # reached on sufficient evidence.  Only an *undecided* verdict is
        # downgraded to ``error``; a decisive one stays ``completed``.  The failure
        # itself is never dropped: ``_infra_error`` is recorded as a diagnostic
        # below (with the branch errors), so the trace still shows it.
        if self._infra_error:
            if result.get("prediction") == "Unknown":
                run_status = "error"
            else:
                self._diagnostics.append({
                    "event": "infra_error_after_decisive_verdict",
                    "reason": ("an infrastructure/provider failure occurred, but the verdict "
                               "was already decisive; run_status stays 'completed' (D-101: "
                               "conclude on sufficient evidence, do not discard the verdict)"),
                    "prediction": result.get("prediction"),
                    "run_status": run_status,
                    "branch_errors": [dict(item) for item in self._branch_errors],
                })
        self._finalize_nuclei_called()
        conflicts = self.ledger.conflicts(self.assessment_id, self.cve_id, self.scope_key)
        decision = Decision(
            decision_id="dec-" + hashlib.sha256(f"{self.ledger.run_id}|{self.assessment_id}".encode()).hexdigest()[:20],
            run_id=self.ledger.run_id,
            assessment_id=self.assessment_id,
            cve_id=self.cve_id,
            B=_b_literal(result["evidence"].get("B")),
            P_i=[
                {
                    "path_id": path.get("path_id"),
                    "value": path.get("P_i"),
                    "conditions": [
                        {"condition": cond.get("condition"), "value": cond.get("value")}
                        for cond in path.get("conditions") or []
                    ],
                }
                for path in (result["evidence"].get("P_i") or [])
            ],
            prediction=result["prediction"] if result["prediction"] in PREDICTIONS else "Unknown",
            decisive_evidence=conclusion_rules.decisive_evidence(
                self.ledger, self.knowledge, result, self.assessment_id, self.cve_id, self.scope_key
            ),
            unresolved_claims=conclusion_rules.unresolved_assertions(
                self.ledger, self.knowledge, result, self.assessment_id, self.cve_id, self.scope_key
            ),
            conflicts=conflicts,
            stop_reason=stop_reason,
            run_status=run_status,
            timestamp=now_utc(),
            rounds=self._rounds,
        )
        decision.assert_valid()
        claim_ids = {
            claim_id
            for item in decision.decisive_evidence
            for claim_id in (item.get("claims") or [])
            if claim_id
        }
        record_ids = [
            record["record_id"]
            for record in self.ledger.records
            if record["kind"] == "claim"
            and record.get("assessment_id") == self.assessment_id
            and record["payload"].get("claim_id") in claim_ids
        ]
        self.ledger.record_decision(decision, evidence_record_ids=record_ids)
        out = CoordinatorResult(decision=decision, result=result, ledger=self.ledger)
        out["diagnostics"] = list(self._diagnostics)
        return out

    # ------------------------------------------------------------------ #
    # D-093 scheduler: parallel initial branches (default) / sequential
    # ------------------------------------------------------------------ #
    def _branch_event(self, event_kind: str, branch_name: str, **payload) -> None:
        record = {"kind": event_kind, "branch": branch_name,
                  "t": round(time.monotonic() - self._scheduler_started, 6), **payload}
        self._branch_records.append(record)
        # Only the parallel scheduler adds branch records to the ledger: the
        # sequential mode is the historical loop and its ledger must stay
        # byte-identical to fix-v1 (phase-15 anchor test).
        if self.scheduler_mode == SCHEDULER_PARALLEL:
            self.ledger.append_event(event_kind, record, assessment_id=self.assessment_id)

    def _branch_start(self, branch: str) -> None:
        self._branch_started[branch] = time.monotonic()
        self._branch_event("branch_started", branch, thread=threading.current_thread().name)

    def _branch_finish(self, branch: str, **payload) -> None:
        now = time.monotonic()
        self._branch_finished[branch] = now
        started = self._branch_started.get(branch, now)
        self._branch_event("branch_finished", branch,
                           duration_s=round(now - started, 6), **payload)

    def _scheduler_report(self) -> dict:
        def span(branch):
            start = self._branch_started.get(branch)
            end = self._branch_finished.get(branch)
            return {"started": round(start - self._scheduler_started, 6) if start else None,
                    "finished": round(end - self._scheduler_started, 6) if end else None}

        recon, nuclei = span("recon"), span("nuclei")
        overlap = bool(
            recon["started"] is not None and nuclei["started"] is not None
            and recon["finished"] is not None and nuclei["finished"] is not None
            and recon["started"] < nuclei["finished"]
            and nuclei["started"] < recon["finished"]
        )
        return {
            "mode": self.scheduler_mode,
            "branches": {"recon": recon, "nuclei": nuclei},
            "runtimes_overlap": overlap,
            "records": list(self._branch_records),
            "coordination": list(self._coordination_records),
            "request_dedupe": list(self._request_dedupe_records),
            "note": (
                "parallel: the Recon branch (planner loop) and the Nuclei branch (catalog "
                "lookup / research+gate+admission / binary dispatch) run in two threads; "
                "each result is verified into the shared ledger when it completes and the "
                "run does not finalize before the nuclei branch ends. A state-changing "
                "operation is coordinated as one operation (dependency recorded), not by "
                "serializing the whole pair."
                if self.scheduler_mode == SCHEDULER_PARALLEL else
                "sequential: one task per planner round (back-compat/offline replay); the "
                "catalog plan is initialised independently but no branch runs concurrently."
            ),
        }

    def _scheduled_nuclei_task(self) -> Optional[Task]:
        """The template/draft task the Nuclei branch owns (built once, if scheduled)."""
        check_ids = [str(item) for item in (self._nuclei_scheduled or []) if item]
        if not check_ids:
            return None
        check_id = check_ids[0]
        additions = self._probe_additions().get(check_id) or {}
        contracts = self._probe_contracts()
        contract = contracts.get(check_id) or {}
        condition_id = (additions.get("maps_to") or contract.get("maps_to")
                        or (self.evidence_contracts.get(check_id) or {}).get("assertion"))
        if not condition_id:
            return None
        return self._task_for(check_id, condition_id)

    def _prepare_nuclei_task(self) -> Optional[Task]:
        """Build + record the nuclei task before its branch starts (deterministic order)."""
        task = self._scheduled_nuclei_task()
        if task is None:
            return None
        if not self._dispatch(task, branch="nuclei"):
            return None
        self._record_nuclei_dispatch(task)
        return task

    def _nuclei_branch_work(self, prepared_task: Optional[Task]) -> dict:
        """The Nuclei branch: research/draft/gate/admission then immediate dispatch."""
        self._branch_start("nuclei")
        try:
            task = prepared_task
            if task is None:
                # D-093 §A: the generation branch runs here, concurrently with recon:
                # research -> draft -> gate -> admission -> binary.  It never blocks
                # the Recon branch.
                self._maybe_research_template()
                task = self._scheduled_nuclei_task()
                if task is not None:
                    if not self._dispatch(task, branch="nuclei"):
                        task = None
                    else:
                        self._record_nuclei_dispatch(task)
            if task is None:
                reason = ((self.nuclei_plan or {}).get("reason")
                          or "no nuclei template/draft was scheduled for this assessment")
                self._branch_finish("nuclei", task_id=None, check_id=None,
                                    reason=reason, dispatched=False)
                return {"dispatched": False, "reason": reason}
            self._record_nuclei_started(task)
            try:
                observations = self._run_task_guarded(task, branch="nuclei")
            except ExecutorError as exc:
                self._append_nuclei_event("nuclei_branch_error", {
                    "cve_id": self.cve_id, "check_id": task.check_id,
                    "reason": str(exc),
                    "note": "the nuclei branch failed to execute; the plan stays in the trace",
                })
                with self._state_lock:
                    self._branch_errors.append({"branch": "nuclei", "reason": str(exc)})
                self._branch_finish("nuclei", task_id=task.task_id,
                                    check_id=task.check_id, reason=f"executor-error: {exc}")
                return {"dispatched": False, "reason": f"executor-error: {exc}"}
            for observation in observations:
                self._process_observation(task, observation)
            # D-106: an *approved* plan keeps its own schedule, so the scoped
            # condition branch runs here — after the pinned template's observation,
            # so the trigger sees the ledger that observation just updated.
            self._maybe_research_approved_condition()
            self._branch_finish("nuclei", task_id=task.task_id, check_id=task.check_id,
                                dispatched=True,
                                reason=(self.nuclei_plan or {}).get("reason"))
            return {"dispatched": True, "task_id": task.task_id, "check_id": task.check_id,
                    "n_observations": len(observations)}
        finally:
            if "nuclei" not in self._branch_finished:
                self._branch_finish("nuclei", reason="branch ended")

    def _maybe_research_approved_condition(self) -> None:
        """D-106: run the condition branch after an ``approved`` template's observation.

        The parallel Nuclei branch only enters ``_maybe_research_template`` when no
        task was prepared, i.e. never for an approved entry whose pinned template is
        scheduled.  Without this hook the D-106 branch would be unreachable in the
        normal (parallel) assessment path.  It is a **no-op for every other catalog
        status**, and for ``missing`` the existing pre-dispatch call stays the only
        entry point (no double research).
        """
        plan = self.nuclei_plan or {}
        if str(plan.get("status") or "") != "approved":
            return
        self._maybe_research_template()

    def _process_observation(self, task: Task, observation: Observation) -> Claim:
        if observation.execution_status in ("tool_error", "unavailable"):
            with self._state_lock:
                self._tool_errors += 1
        self.ledger.record_observation(observation, assessment_id=self.assessment_id)
        decided = self._apply_claim(self._worker_claim(task, observation), task)
        self._record_nuclei_call(task, observation, decided)
        return decided

    def _run_loop(self, exclude_provider=None, branch: str = "recon") -> dict:
        """One planner loop over the Recon branch; never finalizes while nuclei runs."""
        result = self._attempt()
        conflicts = self.ledger.conflicts(self.assessment_id, self.cve_id, self.scope_key)
        if conclusion_rules.is_decisive(result, conflicts):
            return result
        while True:
            if self._rounds >= self.max_rounds:
                self._infra_error = True
                self._stop_reason = "hard-iteration-guard"
                break
            excluded = set(exclude_provider() if callable(exclude_provider) else (exclude_provider or ()))
            excluded |= self._skipped_checks
            candidates = [task for task in self._candidate_tasks()
                          if task.check_id not in excluded]
            if not candidates:
                if conflicts:
                    stop = "unresolved-conflict"
                elif not self._identity_decided(self._assertion_state()):
                    stop = "no-allowed-action"
                else:
                    stop = self._stop_reason_for_exhaustion()
                self._stop_reason = stop
                break
            task = self._plan(candidates)
            if task is None:
                if self._stop_reason is None:
                    self._stop_reason = "coordinator-stop"
                break
            self._rounds += 1
            if not self._dispatch(task, branch=branch):
                if self._last_dispatch_skip == "dedupe":
                    continue
                break
            try:
                observations = self._run_task_guarded(task, branch=branch)
            except ExecutorError as exc:
                self._infra_error = True
                self._stop_reason = "executor-error"
                self._diagnostics.append({"event": "executor_error", "reason": str(exc)})
                break
            for observation in observations:
                self._process_observation(task, observation)
            result = self._attempt()
            conflicts = self.ledger.conflicts(self.assessment_id, self.cve_id, self.scope_key)
            if conclusion_rules.is_decisive(result, conflicts):
                return result
        return self._attempt()

    def _final_status(self, result: dict, stop_reason: str) -> str:
        # D-101 §1: a decisive verdict is ``completed`` even when a branch failed.
        # Only a genuinely undecided (``Unknown``) verdict can be ``error``/``partial``.
        if result["prediction"] != "Unknown":
            return "completed"
        if self._infra_error:
            return "error"
        if stop_reason in ("no-progress", "unresolved-conflict", "coordinator-stop",
                           "planner-stop-error") or self._tool_errors:
            return "partial"
        return "completed"

    def _run_sequential(self) -> CoordinatorResult:
        self._branch_start("recon")
        self._maybe_research_template()
        result = self._run_loop()
        self._branch_finish("recon", reason=self._stop_reason or "sequential loop")
        conflicts = self.ledger.conflicts(self.assessment_id, self.cve_id, self.scope_key)
        decisive = conclusion_rules.is_decisive(result, conflicts)
        stop_reason = ("enough-evidence" if decisive
                       else (self._stop_reason or "unknown-stop"))
        status = "completed" if decisive else self._final_status(result, stop_reason)
        out = self._finalize(result, stop_reason, status)
        out["diagnostics"] = list(self._diagnostics)
        out["scheduler"] = self._scheduler_report()
        return out

    def _run_parallel(self) -> CoordinatorResult:
        assert self.scheduler_mode == SCHEDULER_PARALLEL
        prepared = self._prepare_nuclei_task()
        self._branch_event("scheduler", "scheduler", mode=self.scheduler_mode,
                           branches=["recon", "nuclei"],
                           note="both initial branches are launched concurrently")
        self._branch_start("recon")
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="nuclei-branch") as pool:
            future = pool.submit(self._nuclei_branch_work, prepared)
            try:
                result = self._run_loop(
                    exclude_provider=lambda: set(self._nuclei_scheduled or []),
                    branch="recon",
                )
            finally:
                # D-093 §C: never finalize without letting a running nuclei result
                # arrive and be reconciled — even if Recon already produced a verdict.
                branch = future.result()
        self._branch_finish("recon", reason=self._stop_reason or "loop-ended",
                            nuclei_dispatched=bool((branch or {}).get("dispatched")))
        result = self._attempt()
        conflicts = self.ledger.conflicts(self.assessment_id, self.cve_id, self.scope_key)
        # bounded re-plan when the nuclei result opened a decisive check
        if (not conclusion_rules.is_decisive(result, conflicts)
                and self._rounds < self.max_rounds):
            remaining = [task for task in self._candidate_tasks()
                         if task.check_id not in set(self._nuclei_scheduled or [])]
            decisive = self._decisive_candidates(
                remaining, result, contracts=self._probe_contracts())
            if decisive:
                self._branch_event("scheduler_replan", "recon",
                                   reason="a decisive check remains un-run after both branches",
                                   checks=[t.check_id for t in decisive])
                result = self._run_loop(
                    exclude_provider=lambda: set(self._nuclei_scheduled or []),
                    branch="recon",
                )
                conflicts = self.ledger.conflicts(self.assessment_id, self.cve_id, self.scope_key)
        if not conclusion_rules.is_decisive(result, conflicts):
            remaining = [task for task in self._candidate_tasks()
                         if task.check_id not in set(self._nuclei_scheduled or [])]
            decisive = self._decisive_candidates(
                remaining, result, contracts=self._probe_contracts())
            if decisive:
                # The planner insisted on stopping after bounded feedback: keep the
                # exact block reason in the trace (planner-stop-error is set by _plan).
                self._branch_event("unknown_blocked", "scheduler",
                                   reason=("Unknown is not final while a valid decisive check "
                                           "remains un-run"),
                                   checks=[t.check_id for t in decisive],
                                   stop_reason=self._stop_reason)
        decisive = conclusion_rules.is_decisive(result, conflicts)
        # a Recon stop reason recorded before the Nuclei result arrived is not the
        # reason the verdict exists (D-093 §C)
        stop_reason = ("enough-evidence" if decisive
                       else (self._stop_reason or "unknown-stop"))
        status = "completed" if decisive else self._final_status(result, stop_reason)
        out = self._finalize(result, stop_reason, status)
        out["diagnostics"] = list(self._diagnostics)
        out["scheduler"] = self._scheduler_report()
        return out

    def run(self) -> CoordinatorResult:
        assertion_ids = conclusion_rules.assertion_ids_for(self.knowledge)
        self.ledger.init_assertions(
            assertion_ids, assessment_id=self.assessment_id,
            cve_id=self.cve_id, scope_key=self.scope_key,
        )
        self._record_nuclei_plan()
        if self.scheduler_mode == SCHEDULER_PARALLEL:
            return self._run_parallel()
        return self._run_sequential()
