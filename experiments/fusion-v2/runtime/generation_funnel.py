"""D-087 §4 — the model-generation funnel as data (per assessment + cohort).

The assessment report already carries the raw evidence (``draft_research``,
``nuclei_trace``, ``steps``).  This module turns those records into the staged
funnel the campaign has to report.  **D-097 §1 rewrote the stages** because the
old output stage conflated four different things::

    missing -> sufficient_sources | insufficient_sources
            -> model_called | generation_disabled
            -> draft_emitted | model_declined | provider_error | grammar_error
            -> schema_valid | schema_invalid
            -> validation_passed | validation_rejected
            -> admitted | admission_rejected
            -> executed | not_dispatched
            -> claim_accepted | claim_rejected | claim_unknown

Why this matters (d095b audit): a JSON envelope
``{"kind": "template_draft", "state": "pending", "reason": ...}`` has **no YAML,
no contract, no check id and no artifact**.  The d087 funnel counted all 18
"output_valid" outputs as generated templates, and only the gate showed that 11 of
them were model declines.  A decline is now its own terminal: it can never be
counted as ``draft_emitted`` (or as an old ``output_valid``), and the per-stage
reason is kept so the cohort report can say *why* the model declined.

Stable names: the stage/terminal names above are the report schema of the D-097
revision (``fusion-v2/generation-funnel-2``).  ``LEGACY_ALIASES`` maps the pre-D-097
terminals onto the new ones so an old report can still be read without re-labelling
its data (the mapping is a *view*, never a count).

Reason tags (``missing_fixture``, ``scope_block``, ``planner_skip``,
``controls_unavailable``, ``model_declined``) are *not* stages: they name the cause
of a ``validation_rejected`` / ``not_dispatched`` outcome.

Everything here is a pure function of records the caller already has: no model
call, no network, no file read, and no predicate/B/verdict is produced.

``generation_disabled`` is only ever set from the explicit flag
(``--generation off`` / ``generation_enabled=False``); it is never inferred from
a missing API key.  A missing drafter key is ``provider_error`` with
``detail.provider_error_kind == "not_configured"``.
"""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional

__all__ = [
    "GENERATION_FUNNEL_SCHEMA",
    "GENERATION_FUNNEL_AGGREGATE_SCHEMA",
    "GENERATION_DISABLED_REASON",
    "FUNNEL_STAGES",
    "TERMINALS",
    "REASON_TAGS",
    "LEGACY_ALIASES",
    "OUTPUT_CLASSES",
    "classify_output",
    "build_generation_funnel",
    "aggregate_funnels",
]

GENERATION_FUNNEL_SCHEMA = "fusion-v2/generation-funnel-2"
GENERATION_FUNNEL_AGGREGATE_SCHEMA = "fusion-v2/generation-funnel-cohort-2"

#: The one reason string used wherever generation is disabled by the flag.  It is
#: a *policy* statement, not a provider/key failure.
GENERATION_DISABLED_REASON = (
    "generation disabled (--generation off): the model research+author branch is not scheduled"
)

#: The four mutually exclusive outcomes of a model call (D-097 §1).  ``draft_emitted``
#: requires an actual document; a ``state=pending`` envelope is ``model_declined``.
OUTPUT_CLASSES = ("draft_emitted", "model_declined", "provider_error", "grammar_error")

#: Ordered stage groups.  Each group is ``(stage_name, (terminal names...))``.
FUNNEL_STAGES = (
    ("catalog_status", ("missing",)),
    ("sources", ("sufficient_sources", "insufficient_sources")),
    ("generation", ("model_called", "generation_disabled")),
    ("output", OUTPUT_CLASSES),
    ("schema", ("schema_valid", "schema_invalid")),
    ("validation", ("validation_passed", "validation_rejected")),
    ("admission", ("admitted", "admission_rejected")),
    ("dispatch", ("executed", "not_dispatched")),
    ("claim", ("claim_accepted", "claim_rejected", "claim_unknown")),
)

#: Every terminal name, in funnel order (the report schema keeps all keys).
TERMINALS = tuple(terminal for _, terminals in FUNNEL_STAGES for terminal in terminals)

#: Reason tags — causes, not stages (D-087 §4 + D-097 §1/§4).
REASON_TAGS = ("missing_fixture", "scope_block", "planner_skip", "controls_unavailable",
               "model_declined")

#: Pre-D-097 terminal -> the D-097 terminal(s) it now splits into.  A *view* only:
#: the aggregate never adds a legacy alias to a new count (that would re-create the
#: very conflation D-097 §1 removed).
LEGACY_ALIASES = {
    "output_valid": ("draft_emitted", "model_declined"),
    "gate_passed": ("validation_passed",),
    "gate_rejected": ("validation_rejected",),
    "binary_dispatched": ("executed",),
    "admitted": ("admitted",),
    "admission_rejected": ("admission_rejected",),
    "not_dispatched": ("not_dispatched",),
}

#: Terminal states that are not part of the ``missing`` funnel chain.
_NOT_APPLICABLE = "not_applicable"
_UNKNOWN = "unknown"


def _reasons_text(values: Iterable) -> str:
    return "; ".join(str(item) for item in (values or []) if str(item or "").strip())


def classify_output(research: dict, attempts: List[dict],
                    provenance: Optional[dict] = None) -> tuple:
    """``(output_class, reason)`` for one model call (D-097 §1).

    The classification reads the **last** attempt (the one whose answer is the
    model's final answer) and separates:

    * ``model_declined`` — a valid JSON ``state=pending`` envelope: the model says
      it has no in-scope check, with a reason.  No YAML ⇒ not a draft;
    * ``draft_emitted`` — a parsable document (even if its schema/claims are later
      rejected).  A schema repair that succeeded still ends here;
    * ``grammar_error`` — the final output could not be parsed at all;
    * ``provider_error`` — the call itself failed (transport/HTTP/empty content).
    """
    provenance = provenance or {}
    attempts = list(attempts or [])
    last = attempts[-1] if attempts else {}
    last_state = str(last.get("state") or "")
    parse_state = str(last.get("parse_state") or "")
    if last_state == "error" or provenance.get("provider_error"):
        return "provider_error", (_reasons_text([provenance.get("provider_error")])
                                  or _reasons_text(research.get("reasons")))
    if parse_state == "pending" or last_state == "pending":
        return "model_declined", (_reasons_text(research.get("reasons"))
                                  or _reasons_text([last.get("raw_text")])[:400])
    if parse_state == "drafted" and last_state in ("drafted",):
        return "draft_emitted", ""
    if parse_state in ("unparsable", "") and last_state in ("schema_error",
                                                           "schema_error_exhausted", "error"):
        if last_state == "schema_error_exhausted" or parse_state == "unparsable":
            return "grammar_error", (_reasons_text(research.get("reasons"))
                                     or "the model output did not satisfy the draft schema")
    if parse_state == "drafted":
        return "draft_emitted", ""
    return "grammar_error", (_reasons_text(research.get("reasons"))
                             or "the model output was not a parsable draft document")


def _claim_stage(steps: List[dict], check_id: Optional[str]) -> tuple:

    """``(terminal, claims, reason)`` for the candidate's claim, or ``(None, ...)``.

    Claims are looked up by the scheduled check id (``draft_*``), never by a
    prefix guess across other checks.  Precedence: an accepted non-Unknown claim
    wins, then an accepted ``Unknown`` (one-sided no-match), then a rejected
    claim.  A dispatch with no claim at all stays ``claim_unknown``.
    """
    by_check = str(check_id or "")
    if not by_check:
        return None, [], ""
    claims = [
        claim
        for step in steps or []
        if str(step.get("check_id") or "") == by_check
        for claim in (step.get("claims") or [])
    ]
    if not claims:
        return None, [], ""
    accepted_resolved = [c for c in claims
                         if c.get("acceptance") == "accepted"
                         and str(c.get("value")) not in ("Unknown", "")]
    accepted_unknown = [c for c in claims
                        if c.get("acceptance") == "accepted"
                        and str(c.get("value")) == "Unknown"]
    rejected = [c for c in claims if c.get("acceptance") == "rejected"]
    if accepted_resolved:
        return "claim_accepted", claims, str(accepted_resolved[-1].get("reason") or "")
    if accepted_unknown:
        return "claim_unknown", claims, str(accepted_unknown[-1].get("reason") or "")
    if rejected:
        return "claim_rejected", claims, str(rejected[-1].get("reason") or "")
    return "claim_unknown", claims, "a claim was recorded without an accepted/rejected verdict"


def build_generation_funnel(
    *,
    cve_id: str,
    catalog_status: Optional[str] = None,
    generation_enabled: bool = True,
    plan: Optional[dict] = None,
    draft_research: Optional[dict] = None,
    nuclei_trace: Optional[dict] = None,
    steps: Optional[List[dict]] = None,
) -> dict:
    """Build the per-assessment ``generation_funnel`` block.

    ``plan`` is the catalog plan (status/draft/admission fallbacks), ``draft_research``
    the coordinator record, ``nuclei_trace`` the trace view and ``steps`` the
    chronological task/claim view — all records the assessment already wrote.
    """
    plan = plan if isinstance(plan, dict) else {}
    trace = nuclei_trace if isinstance(nuclei_trace, dict) else {}
    research = draft_research if isinstance(draft_research, dict) else (
        trace.get("draft_research") or {}
    )
    steps = list(steps or [])
    status = str(catalog_status or plan.get("status") or _UNKNOWN)

    stages = {name: False for name in TERMINALS}
    values: Dict[str, Optional[str]] = {group: None for group, _ in FUNNEL_STAGES}
    stage_reasons: Dict[str, Optional[str]] = {group: None for group, _ in FUNNEL_STAGES}
    tags: Dict[str, bool] = {tag: False for tag in REASON_TAGS}
    detail: Dict[str, object] = {}
    reason = ""

    #: D-106: generation can also open for an ``approved`` entry, but only through
    #: the scoped condition branch.  The plan records that decision in
    #: ``generation_trigger``; without it an ``approved`` entry still has no
    #: generation branch (``not_applicable``), exactly as before.
    #: The same trigger record is echoed on ``draft_research`` (the coordinator writes
    #: both), so a caller that hands over a *pre-run* plan still gets the branch the
    #: record proves ran.  The plan stays authoritative when it carries the key; the
    #: fallback only removes the contradiction where one block says the branch ran and
    #: this one says ``not_applicable`` (2026-11-23 targeted measure §4.1).
    trigger_record = dict(plan.get("generation_trigger") or {})
    trigger_source = "plan" if trigger_record else ""
    if not trigger_record:
        recorded = research.get("generation_trigger")
        if isinstance(recorded, dict) and recorded:
            trigger_record = dict(recorded)
            trigger_source = "draft_research"
    approved_trigger = str(trigger_record.get("branch") or "")
    approved_branch = status == "approved" and approved_trigger == "approved-pending-condition"
    if status != "missing" and not approved_branch:
        values["catalog_status"] = None
        detail["note"] = ("the catalog status is not `missing` and no D-106 condition trigger "
                          "applies; no generation branch applies")
        terminal_state = _NOT_APPLICABLE
    else:
        if status == "missing":
            values["catalog_status"] = "missing"
            stages["missing"] = True
        else:
            # the approved branch keeps its own stage name out of the `missing`
            # chain; the trigger decision is reported in `detail`.
            detail["branch"] = "approved-pending-condition"
            detail["generation_trigger_source"] = trigger_source
            detail["generation_trigger"] = {
                key: trigger_record.get(key)
                for key in ("condition", "candidates", "blocked_by_existing_check",
                            "surfaces", "state", "reason", "published")
            }

        provenance = dict(research.get("provenance") or {})
        reasons = list(research.get("reasons") or [])
        detail["draft_research_state"] = research.get("state")

        # ---- sources ---------------------------------------------------- #
        sufficient = research.get("source_sufficient")
        if sufficient is None:
            sufficient = provenance.get("source_sufficient")
        if sufficient is not None:
            values["sources"] = ("sufficient_sources" if bool(sufficient)
                                 else "insufficient_sources")
            if values["sources"] == "insufficient_sources":
                reason = (_reasons_text(research.get("reasons"))
                          or "stored public sources are insufficient")
                stage_reasons["sources"] = reason
        elif research.get("source_error"):
            detail["source_error"] = research["source_error"]
        # D-097 §2: description sufficiency and observation support are separate.
        detail["has_cve_description"] = research.get(
            "has_cve_description", provenance.get("has_cve_description"))
        detail["has_supported_observation"] = research.get(
            "has_supported_observation", provenance.get("has_supported_observation"))
        detail["observation_goal"] = {
            key: ((research.get("observation_goal") or provenance.get("observation_goal")
                   or {}).get(key))
            for key in ("goal_kind", "channel", "assertion", "duplicate", "reason")
        } or None
        if not detail["observation_goal"].get("goal_kind") and not detail["observation_goal"].get("reason"):
            detail["observation_goal"] = None
        detail["source_missing"] = list(
            research.get("source_missing") or provenance.get("source_missing") or []
        )

        # ---- generation ------------------------------------------------- #
        attempts = list(research.get("draft_attempts") or provenance.get("attempts") or [])
        detail["n_draft_attempts"] = len(attempts)
        if not generation_enabled:
            values["generation"] = "generation_disabled"
            stage_reasons["generation"] = GENERATION_DISABLED_REASON
            detail["generation_policy"] = "assess --generation off"
            reason = GENERATION_DISABLED_REASON
        elif attempts:
            values["generation"] = "model_called"
        # else: no model call and generation is on — resolved at the output stage
        # (provider not configured) or left unset (tool flag off / branch not opened).

        # ---- output (D-097 §1: four mutually exclusive classes) --------- #
        reasons_text = _reasons_text(reasons)
        provider_error = bool(provenance.get("provider_error")) or (
            "drafter provider error" in reasons_text
        )
        not_configured = bool(
            generation_enabled
            and not provider_error
            and not attempts
            and values["sources"] != "insufficient_sources"
            and str(research.get("state") or "") in ("pending", "skipped")
            and (
                "no drafter provider" in reasons_text
                or "DRAFTER" in reasons_text
                or "drafter provider could not be configured" in reasons_text
            )
        )
        if provider_error or not_configured:
            values["output"] = "provider_error"
            detail["provider_error_kind"] = (
                str(provenance.get("provider_error_kind")
                    or (attempts[-1].get("provider_error_kind") if attempts else ""))
                or ("provider_error" if provider_error else "not_configured")
            )
            reason = (_reasons_text([provenance.get("provider_error")]) or reasons_text)
            stage_reasons["output"] = reason
        elif values["generation"] == "model_called":
            output_class, output_reason = classify_output(research, attempts, provenance)
            values["output"] = output_class
            stage_reasons["output"] = output_reason or None
            last = attempts[-1] if attempts else {}
            detail["parse_state"] = str(last.get("parse_state") or "")
            detail["schema_repairs"] = research.get("schema_repairs",
                                                    provenance.get("schema_repairs", 0))
            detail["transport_retries"] = research.get("transport_retries",
                                                       provenance.get("transport_retries", 0))
            detail["n_schema_errors"] = len(provenance.get("schema_errors") or [])
            detail["output_class"] = output_class
            if output_class in ("model_declined", "grammar_error", "provider_error"):
                reason = output_reason or reason
            if output_class == "model_declined":
                tags["model_declined"] = True
            # ---- schema (D-097 §1: separate from "did the model emit a draft") --
            if output_class == "draft_emitted":
                schema_errors = list(last.get("schema_errors") or [])
                schema_ok = not schema_errors
                values["schema"] = "schema_valid" if schema_ok else "schema_invalid"
                if not schema_ok:
                    stage_reasons["schema"] = (
                        _reasons_text(schema_errors)
                        or "the model output did not satisfy the draft schema")
        elif values["generation"] is None and not attempts:
            # generation is on but the branch was never opened (e.g. the tool flag
            # is off); keep its precise reason instead of an empty funnel.
            reason = reasons_text or reason

        # ---- validation (schema + scope + matcher + claim-type oracle) --- #
        gate = ((trace.get("draft") or {}).get("gate")
                or (plan.get("draft") or {}).get("gate") or {})
        gate_verdict = gate.get("verdict")
        gate_checks = list(gate.get("checks") or [])
        gate_evaluated = bool(
            gate_verdict == "passed" or gate_checks
            or (trace.get("draft") or {}).get("sha256")
        )
        detail["gate_verdict"] = gate_verdict
        detail["attested"] = bool(gate.get("attested")
                                  or (plan.get("draft") or {}).get("attested")
                                  or (trace.get("draft") or {}).get("attested"))
        attestation = ((trace.get("draft") or {}).get("attestation")
                       or (plan.get("draft") or {}).get("attestation")
                       or (gate.get("attestation") if isinstance(gate, dict) else None) or {})
        if isinstance(attestation, dict) and attestation:
            detail["attestation"] = {
                key: attestation.get(key)
                for key in ("protocol", "claim_kind", "candidate_sha256", "contract_sha256",
                            "request_sha256", "control_set_sha256", "control_kinds",
                            "trusted", "scope", "verdict_ok")
            }
        if values["schema"] == "schema_valid" and gate_evaluated:
            if gate_verdict == "passed":
                values["validation"] = "validation_passed"
            else:
                values["validation"] = "validation_rejected"
                reason = _reasons_text(gate.get("reasons")) or "the draft gate did not pass"
                stage_reasons["validation"] = reason
                gate_reason_text = _reasons_text(gate.get("reasons")).lower()
                if "fixture" in gate_reason_text:
                    tags["missing_fixture"] = True
                if "controls_unavailable" in gate_reason_text or "control" in gate_reason_text:
                    tags["controls_unavailable"] = True

        # ---- admission -------------------------------------------------- #
        #: D-106: on the ``approved`` branch the plan's own ``admission``/``draft``
        #: describe the *pinned template*, which keeps its schedule by design.  The
        #: generated condition candidate records its own admission on
        #: ``plan["condition_draft"]``; reading the plan here would credit the draft
        #: with an admission it never received (and vice versa).
        condition_draft = (plan.get("condition_draft") or {}) if approved_branch else {}
        if approved_branch:
            admission = dict(condition_draft.get("admission") or {})
        else:
            admission = trace.get("admission") or plan.get("admission") or {}
        admission_state = str(admission.get("state") or "") or None
        detail["admission_state"] = admission_state
        if values["validation"] == "validation_passed" and admission_state:
            if admission_state == "admitted":
                values["admission"] = "admitted"
            else:
                values["admission"] = "admission_rejected"
                blockers = list(admission.get("blockers") or [])
                detail["admission_blockers"] = blockers
                blocker_text = _reasons_text(blockers)
                if any(token in blocker_text for token in
                       ("scope_profile", "request_allowlist", "read_only_method",
                        "validation_attestation", "attestation_binding",
                        "no approved native lab scope")):
                    tags["scope_block"] = True
                reason = blocker_text or "admission did not grant a native action"
                stage_reasons["admission"] = reason

        # ---- dispatch --------------------------------------------------- #
        scheduled = trace.get("scheduled") or {}
        candidate = trace.get("candidate") or {}
        called = trace.get("called") or {}
        planner = trace.get("planner_chose") or {}
        draft_execution = plan.get("draft_execution") or {}
        if approved_branch:
            #: D-106: scope every dispatch/claim input to the *condition candidate*.
            #: The approved entry legitimately stays scheduled
            #: (``plan["scheduled"]``/``scheduled_check`` + its ``nuclei_scheduled``
            #: event), so the unscoped view would report the pinned template's
            #: dispatch and the pinned template's claim as if the generated candidate
            #: had produced them.  ``condition_draft`` (or the gate record) names the
            #: drafted check even when the candidate is never published.
            condition_check = (
                str(condition_draft.get("scheduled_check") or "")
                or str((condition_draft.get("draft_research") or {}).get("scheduled_check") or "")
                or str((trace.get("draft") or {}).get("check_id") or "")
            ) or None
            scheduled = {"check_id": condition_check,
                         "nuclei_scheduled": bool(condition_draft.get("scheduled"))}
            candidate = {}
            called = {
                "called": bool(condition_check
                               and condition_check in (called.get("checks") or [])),
                "dispatched": bool(condition_check
                                   and condition_check in (called.get("dispatched_checks") or [])),
            }
            planner = {"chosen": bool(condition_check
                                      and condition_check in (planner.get("checks") or []))}
            draft_execution = condition_draft.get("draft_execution") or {}
        if approved_branch:
            # never fall back to the pinned template's scheduled check
            check_id = scheduled.get("check_id")
        else:
            check_id = (scheduled.get("check_id")
                        or plan.get("scheduled_check")
                        or (candidate.get("check_id") if candidate.get("nuclei_candidate") else None))
        detail["check_id"] = check_id
        binary_dispatched = bool(called.get("called"))
        dispatched_any = bool(called.get("dispatched"))
        detail["binary_dispatched"] = binary_dispatched
        detail["dispatched"] = dispatched_any
        detail["planner_chose"] = bool(planner.get("chosen"))
        scheduled_candidate = bool(scheduled.get("nuclei_scheduled")
                                   or candidate.get("nuclei_candidate"))
        if values["validation"] == "validation_passed" or values["admission"] in ("admitted",
                                                                                 "admission_rejected"):
            if binary_dispatched:
                values["dispatch"] = "executed"
            elif scheduled_candidate or dispatched_any:
                values["dispatch"] = "not_dispatched"
                if not planner.get("chosen"):
                    tags["planner_skip"] = True
                    reason = ("the planner never selected the scheduled nuclei/draft candidate; "
                              "the binary was not dispatched")
                else:
                    reason = (draft_execution.get("reason")
                              or "the candidate was chosen but the binary was not dispatched")
                stage_reasons["dispatch"] = reason
            elif values["validation"] == "validation_passed":
                values["dispatch"] = "not_dispatched"
                reason = (draft_execution.get("reason")
                          or "the run has no execution right for the gated draft")
                stage_reasons["dispatch"] = reason

        # ---- claim ------------------------------------------------------ #
        claim_terminal, claims, claim_reason = _claim_stage(steps, check_id)
        detail["claim_values"] = [str(item.get("value")) for item in claims]
        if claim_terminal is not None:
            if values["dispatch"] is None and dispatched_any:
                # a claim implies the candidate was dispatched somewhere (e.g. fixture)
                values["dispatch"] = "not_dispatched"
            values["claim"] = claim_terminal
            reason = claim_reason or reason
            stage_reasons["claim"] = claim_reason or stage_reasons["claim"]
        elif dispatched_any:
            values["claim"] = "claim_unknown"
            reason = "the candidate was dispatched but no claim was recorded"
            stage_reasons["claim"] = reason

        terminal_state = _terminal_state(values)

    for group, _ in FUNNEL_STAGES:
        terminal = values[group]
        if terminal:
            stages[terminal] = True
    sequence = [
        {"stage": group, "reached": values[group] is not None, "terminal": values[group],
         "reason": stage_reasons.get(group)}
        for group, _ in FUNNEL_STAGES
    ]
    reason_tags = [tag for tag in REASON_TAGS if tags[tag]]
    reason_tag = None
    if terminal_state in ("validation_rejected", "not_dispatched"):
        for tag in ("missing_fixture", "controls_unavailable", "scope_block", "planner_skip"):
            if tags[tag]:
                reason_tag = tag
                break

    return {
        "schema": GENERATION_FUNNEL_SCHEMA,
        "cve_id": str(cve_id or ""),
        "catalog_status": status,
        "applies": status == "missing" or approved_branch,
        "generation_enabled": bool(generation_enabled),
        "stages": stages,
        "sequence": sequence,
        "stage_reasons": {group: stage_reasons.get(group) for group, _ in FUNNEL_STAGES},
        "terminal_state": terminal_state,
        "reason_tag": reason_tag,
        "reason_tags": reason_tags,
        "reason": reason,
        "legacy": {
            "output_valid": bool(values.get("output") == "draft_emitted"),
            "gate_passed": bool(values.get("validation") == "validation_passed"),
            "gate_rejected": bool(values.get("validation") == "validation_rejected"),
            "binary_dispatched": bool(values.get("dispatch") == "executed"),
        },
        "legacy_note": (
            "pre-D-097 terminal view for reading old reports only; `output_valid` used to "
            "count model declines as drafts (D-097 §1) and is NOT a count here"
        ),
        "detail": detail,
    }


def _terminal_state(values: Dict[str, Optional[str]]) -> str:
    """The deepest reached terminal (the funnel stops where the chain stops)."""
    terminal = None
    for group, _ in FUNNEL_STAGES:
        if values.get(group) is not None:
            terminal = values[group]
    return terminal or _UNKNOWN


def _empty_counts() -> Dict[str, int]:
    return {name: 0 for name in TERMINALS}


def aggregate_funnels(funnels: Iterable[dict], *, cohort_label: Optional[str] = None) -> dict:
    """Count terminal states per CVE and for the whole cohort (deterministic).

    Every terminal key is present with 0 so a report diff shows a new state
    explicitly instead of a missing key.  ``not_applicable`` / ``unknown`` are
    counted as extra terminal buckets when they occur.
    """
    items = [item for item in (funnels or []) if isinstance(item, dict)]
    cohort_terminal = _empty_counts()
    cohort_stage = _empty_counts()
    cohort_tags = {tag: 0 for tag in REASON_TAGS}
    per_cve: Dict[str, dict] = {}
    n_applies = 0

    cohort_output = {name: 0 for name in OUTPUT_CLASSES}
    cohort_provider = {}
    for funnel in items:
        cve = str(funnel.get("cve_id") or _UNKNOWN)
        bucket = per_cve.setdefault(cve, {
            "cve_id": cve,
            "n_assessments": 0,
            "n_missing_catalog": 0,
            "catalog_statuses": {},
            "terminal_counts": _empty_counts(),
            "stage_counts": _empty_counts(),
            "output_class_counts": {name: 0 for name in OUTPUT_CLASSES},
            "provider_error_kind_counts": {},
            "reason_tag_counts": {tag: 0 for tag in REASON_TAGS},
        })
        bucket["n_assessments"] += 1
        status = str(funnel.get("catalog_status") or _UNKNOWN)
        bucket["catalog_statuses"][status] = bucket["catalog_statuses"].get(status, 0) + 1
        if funnel.get("applies"):
            n_applies += 1
            bucket["n_missing_catalog"] += 1
        terminal = str(funnel.get("terminal_state") or _UNKNOWN)
        bucket["terminal_counts"][terminal] = bucket["terminal_counts"].get(terminal, 0) + 1
        cohort_terminal[terminal] = cohort_terminal.get(terminal, 0) + 1
        for stage, reached in (funnel.get("stages") or {}).items():
            if reached:
                bucket["stage_counts"][stage] = bucket["stage_counts"].get(stage, 0) + 1
                cohort_stage[stage] = cohort_stage.get(stage, 0) + 1
        output_class = (funnel.get("detail") or {}).get("output_class")
        if output_class in bucket["output_class_counts"]:
            bucket["output_class_counts"][output_class] += 1
            cohort_output[output_class] = cohort_output.get(output_class, 0) + 1
        provider_kind = (funnel.get("detail") or {}).get("provider_error_kind")
        if provider_kind:
            bucket["provider_error_kind_counts"][provider_kind] = (
                bucket["provider_error_kind_counts"].get(provider_kind, 0) + 1)
            cohort_provider[provider_kind] = cohort_provider.get(provider_kind, 0) + 1
        for tag in (funnel.get("reason_tags") or []):
            if tag in bucket["reason_tag_counts"]:
                bucket["reason_tag_counts"][tag] += 1
                cohort_tags[tag] = cohort_tags.get(tag, 0) + 1

    return {
        "schema": GENERATION_FUNNEL_AGGREGATE_SCHEMA,
        "cohort_label": cohort_label,
        "n_assessments": len(items),
        "n_missing_catalog": n_applies,
        "cohort": {
            "terminal_counts": cohort_terminal,
            "stage_counts": cohort_stage,
            "output_class_counts": cohort_output,
            "provider_error_kind_counts": dict(sorted(cohort_provider.items())),
            "reason_tag_counts": cohort_tags,
        },
        "per_cve": {cve: per_cve[cve] for cve in sorted(per_cve)},
        "terminals": list(TERMINALS),
        "reason_tags": list(REASON_TAGS),
        "output_classes": list(OUTPUT_CLASSES),
        "legacy_aliases": {key: list(value) for key, value in sorted(LEGACY_ALIASES.items())},
        "note": ("counts only: every terminal key is present (0 when never reached). "
                 "`generation_disabled` means the explicit flag was off, never a missing key. "
                 "`draft_emitted` requires a parsable document; a `state=pending` JSON "
                 "envelope is `model_declined` and is never counted as a draft (D-097 §1). "
                 "`output_valid` no longer exists as a count."),
    }
