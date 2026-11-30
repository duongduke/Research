"""Demo orchestration for CVE-2021-24917 (demo spec §1/§5, 2026-11-06).

This module implements the **fixed demo sequence** of
``methodology/fusion-v2-demo-24917-spec-2026-11-06.md`` §1:

1. ``recon``     — identify the WordPress plugin surface / observed version
                   (``observe_plugin_readme_version`` -> ``p_version_observed``);
2. ``specialist``— WPScan plugin + version (``wpscan_24917_version`` ->
                   ``p_version_observed``; same readme source as step 1);
3. ``nuclei``    — pinned CVE-2021-24917 template, marker
                   ``redirect_to=%2Fwp-admin%2Fsomething&reauth=1`` in the
                   **Location** header (``nuclei_24917`` ->
                   ``p_secret_login_configured``);
4. ``verifier``  — the shared claim/verify/conclude path of the Coordinator
                   (hash / scope / G7 / dependency / completeness) produces the
                   verdict + reason and writes it to the ledger.

It is explicitly **not** a free planner: the order is scripted here, and the
tasks are still the Coordinator's own task objects (``_build_task``), recorded in
the same append-only ledger, claimed by the worker and decided by the verifier.
Nothing in :mod:`runtime.coordinator` changes; the demo only drives it in a fixed
order so the seminar shows all three tool steps (a verdict can become decisive
after step 2 for the patched build, which would otherwise skip the nuclei step).
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Dict, List, Optional

__all__ = [
    "DEMO_CVE",
    "DEMO_SEQUENCE",
    "DEMO_TOOL_FLAGS",
    "DemoError",
    "demo_flags",
    "scripted_plan",
    "run_demo_case",
]

DEMO_CVE = "CVE-2021-24917"

#: The fixed sequence.  ``check_id`` must exist in the merged contracts and
#: ``assertion`` must be the condition that check maps to.
DEMO_SEQUENCE = (
    {
        "step": 1,
        "stage": "recon",
        "label": "recon — WordPress plugin surface + observed version",
        "check_id": "observe_plugin_readme_version",
        "assertion": "p_version_observed",
    },
    {
        "step": 2,
        "stage": "specialist",
        "label": "specialist — WPScan plugin wps-hide-login + version",
        "check_id": "wpscan_24917_version",
        "assertion": "p_version_observed",
    },
    {
        "step": 3,
        "stage": "nuclei",
        "label": "nuclei — pinned CVE-2021-24917 template, disclosure marker in Location",
        "check_id": "nuclei_24917",
        "assertion": "p_secret_login_configured",
    },
)

#: Tool feature flags the demo turns on for the duration of a run (both default
#: OFF, so nothing else in the runtime is affected).
DEMO_TOOL_FLAGS = ("FUSION_V2_ENABLE_NUCLEI", "FUSION_V2_ENABLE_DEMO")


class DemoError(RuntimeError):
    """The demo could not run (configuration/sequence problem, not evidence)."""


@contextmanager
def demo_flags(enabled: bool = True):
    """Temporarily enable the demo tool flags, restoring the previous values.

    The demo must be explicit: nothing is enabled by importing this module, and
    after the run the environment is exactly what it was before.
    """
    previous: Dict[str, Optional[str]] = {name: os.environ.get(name) for name in DEMO_TOOL_FLAGS}
    try:
        if enabled:
            for name in DEMO_TOOL_FLAGS:
                os.environ[name] = "1"
        yield
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def scripted_plan() -> dict:
    """Machine-readable statement of the demo script (printed/written in the report)."""
    return {
        "kind": "fixed-demo-sequence",
        "not_a_free_planner": True,
        "note": (
            "The order below is scripted by the demo, not chosen by the coordinator model. "
            "Tasks are built and recorded by the Coordinator, claimed by the worker and "
            "decided by the verifier; only the selection order is fixed."
        ),
        "steps": [dict(spec) for spec in DEMO_SEQUENCE],
    }


def _tool_provenance(observation) -> dict:
    result = observation.result or {}
    out = {}
    for key in ("wpscan", "nuclei"):
        block = result.get(key)
        if isinstance(block, dict):
            out[key] = {
                name: block.get(name)
                for name in (
                    "tool", "runner", "is_live", "fixture", "fixture_label", "wpscan_version",
                    "template_id", "template_sha256", "binary_sha256", "nuclei_version",
                    "argv", "policy", "case_source", "evidence_format",
                    "plugin_present", "plugin_version", "plugin_version_found_by",
                    "matcher_status", "matcher_branch", "response_status", "location",
                    "validation_basis",
                )
                if name in block
            }
    return out


def _step_view(spec: dict, task, observations, claims: List, skipped: Optional[str] = None) -> dict:
    claim = claims[-1] if claims else None
    verification = ((claim.details or {}).get("verification") if claim is not None else None) or {}
    return {
        "step": spec["step"],
        "stage": spec["stage"],
        "label": spec["label"],
        "check_id": spec["check_id"],
        "assertion": spec["assertion"],
        "role": task.role,
        "task": {
            "task_id": task.task_id,
            "fingerprint": task.fingerprint,
            "check_id": task.check_id,
            "assertions": list(task.assertions),
            "discriminating_question": task.discriminating_question,
            "why_useful": task.why_useful,
            "skipped": skipped,
        },
        "tool": {
            "name": observations[0].tool if observations else None,
            "version": observations[0].tool_version if observations else None,
            "acquisition_mode": observations[0].acquisition_mode if observations else None,
            "provenance": _tool_provenance(observations[0]) if observations else {},
        },
        "observations": [
            {
                "observation_id": obs.observation_id,
                "execution_status": obs.execution_status,
                "artifact_refs": list(obs.artifact_refs),
                "artifact_hashes": list(obs.artifact_hashes),
                "excerpt": (obs.result or {}).get("excerpt"),
                "excerpt_sha256": (obs.result or {}).get("excerpt_sha256"),
                "predicate_value": (obs.result or {}).get("predicate_value"),
                "predicate_reason": (obs.result or {}).get("predicate_reason"),
                "reason": (obs.result or {}).get("reason"),
            }
            for obs in observations
        ],
        "claim": None if claim is None else {
            "claim_id": claim.claim_id,
            "assertion_id": claim.assertion_id,
            "value": claim.value,
            "acceptance": claim.acceptance,
            "reason": claim.reason,
            "version": claim.version,
            "version_info": dict(claim.version_info or {}),
            "evidence_refs": list(claim.evidence_refs),
        },
        "verifier": {
            "acceptance": verification.get("acceptance"),
            "reason": verification.get("reason"),
            "checks": verification.get("checks") or {},
            "independent": verification.get("independent"),
            "dependency_group": verification.get("dependency_group"),
            "conflict": verification.get("conflict", False),
            "extracted_version": verification.get("extracted_version"),
        },
    }


def run_demo_case(
    *,
    coordinator,
    executor,
    sequence=DEMO_SEQUENCE,
    stop_reason: str = "demo-script-complete",
) -> dict:
    """Drive one assessment through the fixed sequence and finalize it.

    Reuses the Coordinator's task construction, dispatch bookkeeping, worker claim
    path (``_worker_claim`` -> ``_apply_claim`` = verifier acceptance) and
    conclusion (``_attempt`` -> ``_finalize``).  The only demo-specific part is
    that the next check is taken from ``sequence`` instead of the planner model.
    """
    from rules import conclusion as conclusion_rules

    ledger = coordinator.ledger
    assessment_id = coordinator.assessment_id
    knowledge = coordinator.knowledge
    ledger.init_assertions(
        conclusion_rules.assertion_ids_for(knowledge),
        assessment_id=assessment_id,
        cve_id=coordinator.cve_id,
        scope_key=coordinator.scope_key,
    )

    contracts = coordinator._probe_contracts()
    steps: List[dict] = []
    tool_errors = 0
    for spec in sequence:
        check_id = spec["check_id"]
        if check_id not in contracts:
            raise DemoError(
                f"demo step {spec['step']} ({spec['stage']}): check {check_id!r} is not loaded. "
                "The demo flags/contract overlays were not applied."
            )
        task = coordinator._task_for(check_id, spec["assertion"])
        if not coordinator._dispatch(task):
            steps.append(_step_view(spec, task, [], [], skipped=coordinator._stop_reason))
            continue
        observations = executor.run(task)
        claims = []
        for observation in observations:
            if observation.execution_status in ("tool_error", "unavailable"):
                tool_errors += 1
            ledger.record_observation(observation, assessment_id=assessment_id)
            claims.append(coordinator._apply_claim(coordinator._worker_claim(task, observation), task))
        steps.append(_step_view(spec, task, observations, claims))

    result = coordinator._attempt()
    if coordinator._infra_error:
        run_status = "error"
    elif tool_errors:
        run_status = "partial"
    else:
        run_status = "completed"
    out = coordinator._finalize(result, stop_reason, run_status)
    return {
        "decision": out.decision,
        "result": result,
        "steps": steps,
        "diagnostics": list(out.get("diagnostics") or []),
        "n_tool_errors": tool_errors,
    }
