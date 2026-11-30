"""Helpers for the D-075 **agentic** assessment command (website + CVE).

The command (:func:`cli.cmd_assess`) reuses the normal :class:`runtime.coordinator.Coordinator`
loop: the planner chooses the next check, every arriving observation is claimed
by the worker and accepted/rejected by the shared verifier, and the frozen
conclusion rule decides the verdict.  Nothing here scripts a sequence.

This module only holds the pieces that are specific to the single-assessment
output contract of ``methodology/fusion-v2-agentic-flow-2026-11-06.md``:

* the **WPScan-vs-readme decision criterion** (spec §6) as data, so the report
  and the code cannot silently drift;
* the static WPScan eligibility test (WordPress plugin product + a known identity
  token) used before any tool output is observed;
* ``missing[]`` construction for an ``Unknown`` verdict;
* a chronological task -> observation -> claim -> verifier view, so a trace can
  show ``coordinator -> tool -> verifier`` and the source of any version claim.

No ground truth, label, B value or prediction is produced here.
"""

from __future__ import annotations

from typing import Dict, List, Optional

__all__ = [
    "ASSESS_TOOL_FLAGS",
    "WPSCAN_DECISION_POLICY",
    "NUCLEI_TRACE_KINDS",
    "wpscan_eligibility",
    "wpscan_contract_checks",
    "wpscan_candidate_capability",
    "build_missing",
    "assessment_steps",
    "nuclei_trace",
    "tool_sequence",
    "version_claims",
    "evidence_refs",
    "is_wordpress_plugin_product",
]

#: Feature flags the assessment path toggles for the duration of one run.  Both
#: are default-OFF at module level; ``assess --tools off`` leaves them unset.
ASSESS_TOOL_FLAGS = ("FUSION_V2_ENABLE_NUCLEI", "FUSION_V2_ENABLE_DEMO")

#: Spec §6 (methodology/fusion-v2-agentic-flow-2026-11-06.md): the decided
#: criterion for choosing passive WPScan vs. the internal readme probe.
#:
#: The readme probe is preferred whenever it is reachable and parses, because
#: WPScan reports the *same* readme Stable tag (``same-readme:plugin_readme``) —
#: running it first would add a tool call without adding a source.  WPScan is a
#: **separate channel** only when the readme channel is unavailable/ambiguous or
#: a conflict needs adjudication.  A WPScan no-match/no-version stays ``Unknown``
#: with its own raw reference and is never back-filled from an internal probe.
WPSCAN_DECISION_POLICY = {
    "version": "assess-tool-policy-2026-11-06",
    "eligible_when": [
        "recon identified the platform as WordPress",
        "the CVE product is a WordPress plugin with a known plugin token/slug",
        "the missing assertion is the plugin version/identity (p_version_observed)",
    ],
    "use_wpscan_when": [
        "the readme probe is blocked, 404/403, truncated or coverage-incomplete",
        "the readme probe returns an ambiguous or unparseable Stable tag",
        "the readme-derived version conflicts with another observation and a "
        "second channel is needed to adjudicate",
        "the readme probe's plugin token does not match the CVE product",
    ],
    "prefer_readme_when": [
        "the plugin readme is reachable and yields a parseable Stable tag version",
        "WPScan would read the same readme source (same-readme dependency), so it "
        "adds no independent confirmation",
    ],
    "no_match_semantics": (
        "passive WPScan with no plugin version -> claim Unknown with its own raw "
        "ref/reason.  The coordinator may then run the readme probe as a separate "
        "claim.  Absence in passive output is never evidence of absence, and no "
        "internal probe may be relabelled as WPScan evidence."
    ),
    "out_of_scope": [
        "non-WordPress targets",
        "unknown plugin slug",
        "precondition or impact claims (WPScan observes version/identity only)",
        "active enumeration, api-token or credential-attack profiles",
    ],
}


def _normalise(value) -> str:
    return str(value or "").strip().lower()


def is_wordpress_plugin_product(case_view: Optional[dict]) -> bool:
    """Is this CVE product a WordPress plugin (static, label-free metadata)?"""
    case_view = case_view or {}
    product = _normalise(case_view.get("product_key"))
    cpes = [_normalise(item) for item in (case_view.get("cpe_vendor_product") or [])]
    if "wp plugin" in product or ("wordpress" in product and "plugin" in product):
        return True
    # wpserveur is the WPS Hide Login vendor; keep a generic WordPress CPE check.
    return any("wordpress" in item or item.startswith("wpserveur:") for item in cpes)


def wpscan_eligibility(case_view: Optional[dict]) -> dict:
    """Static eligibility of passive WPScan for this assessment (before output).

    This is a *precondition* only: it says a WPScan run is permitted/allowed to
    observe the plugin version.  Whether it is actually useful is the planner's
    dynamic decision (see :data:`WPSCAN_DECISION_POLICY`).
    """
    case_view = case_view or {}
    tokens = [str(item).strip() for item in (case_view.get("identity_tokens") or [])
              if str(item or "").strip()]
    wp_plugin = is_wordpress_plugin_product(case_view)
    eligible = bool(wp_plugin and tokens)
    if not wp_plugin:
        reason = "CVE product is not a WordPress plugin"
    elif not tokens:
        reason = "no plugin identity token is known for this CVE product"
    else:
        reason = "WordPress plugin product with a known identity token"
    return {
        "eligible": eligible,
        "reason": reason,
        "plugin_tokens": tokens,
        "target_assertion": "p_version_observed",
        "check_id": "wpscan_24917_version",
        "rule": WPSCAN_DECISION_POLICY["use_wpscan_when"],
    }


def wpscan_contract_checks(contracts) -> List[str]:
    """``wpscan_*`` check ids that are actually wired into this run's contracts.

    This is the *dispatch* test required by D-082 §4: a specialist candidate needs
    a real ``wpscan_*`` contract (checks map and/or ``probe_additions``), not a
    report field claiming eligibility.
    """
    checks = {str(check_id) for check_id in (contracts or {})
              if str(check_id).startswith("wpscan_")}
    additions = getattr(contracts, "probe_additions", None)
    if isinstance(additions, dict):
        for per_cve in additions.values():
            if not isinstance(per_cve, dict):
                continue
            checks.update(str(check_id) for check_id in per_cve
                          if str(check_id).startswith("wpscan_"))
    return sorted(checks)


def wpscan_candidate_capability(
    case_view: Optional[dict],
    contracts,
    *,
    decided_assertions: Optional[Dict[str, str]] = None,
    target_assertion: str = "p_version_observed",
) -> dict:
    """Can the specialist branch dispatch WPScan for this assessment?

    Three conditions, all data-driven (D-082 §4):

    1. the CVE product is a WordPress plugin (static, label-free metadata);
    2. the target assertion is still missing (``decided_assertions`` has no
       accepted True/False for it);
    3. a ``wpscan_*`` contract is **wired** in the loaded contracts.

    ``wpscan_eligibility`` (the report field) is *not* consulted: it only says a
    passive WPScan run would be permitted, never that one exists in this run.
    """
    wired = wpscan_contract_checks(contracts)
    product_ok = is_wordpress_plugin_product(case_view)
    decided = str((decided_assertions or {}).get(target_assertion) or "").lower()
    assertion_missing = decided not in ("true", "false")
    reasons = []
    if not product_ok:
        reasons.append("CVE product is not a WordPress plugin")
    if not wired:
        reasons.append("no wpscan_* contract is wired in this run (a report eligibility field is not a capability)")
    if not assertion_missing:
        reasons.append(f"{target_assertion} is already decided ({decided}); no specialist need")
    return {
        "candidate": bool(product_ok and wired and assertion_missing),
        "contract_wired": bool(wired),
        "checks": wired,
        "product_is_wordpress_plugin": product_ok,
        "target_assertion": target_assertion,
        "assertion_missing": assertion_missing,
        "reasons": reasons,
        "basis": "wired wpscan_* contract + product + missing assertion (never the eligibility field)",
    }


def build_missing(unresolved: Optional[List[dict]], knowledge=None) -> List[dict]:
    """Turn the decision's unresolved assertions into ``missing[]`` (spec §4).

    Each item names the assertion, the evidence still needed and the blocker that
    prevented observing it.  For a path-level entry the assertion is the path id;
    its reason names the undecided conditions.  No value is invented: an empty
    list means the decision did not report a gap.
    """
    conditions = (getattr(knowledge, "conditions", None) or {}) if knowledge is not None else {}
    out: List[dict] = []
    seen = set()
    for item in unresolved or []:
        if not isinstance(item, dict):
            continue
        assertion = str(item.get("assertion_id") or "verdict")
        if assertion in seen:
            continue
        seen.add(assertion)
        condition = conditions.get(assertion) or {}
        reason = str(item.get("reason") or "").strip()
        if assertion == "verdict":
            needed = "accepted evidence for B and at least one impact path"
        else:
            needed = (condition.get("description")
                      or f"accepted evidence for assertion {assertion}")
        out.append({
            "assertion": assertion,
            "needed_evidence": needed,
            "blocker": reason or str(item.get("value") or "no accepted evidence"),
        })
    return out


def _verification(claim: Optional[dict]) -> dict:
    return ((claim or {}).get("details") or {}).get("verification") or {}


def assessment_steps(records: List[dict], assessment_id: str) -> List[dict]:
    """Chronological ``task -> observation -> claim -> verifier`` view.

    The order is the order the coordinator dispatched the tasks, so the trace
    proves which branch ran when (recon, nuclei, specialist, ...).  A step carries
    the raw refs/hashes the observation cites; the claim and verifier blocks come
    from the same append-only ledger records.
    """
    case_records = [record for record in records
                    if record.get("assessment_id") == assessment_id]
    observations_by_task: Dict[str, List[dict]] = {}
    for record in case_records:
        if record.get("kind") != "observation":
            continue
        payload = record.get("payload") or {}
        observations_by_task.setdefault(payload.get("task_id"), []).append(payload)
    claims_by_observation: Dict[str, List[dict]] = {}
    for record in case_records:
        if record.get("kind") != "claim":
            continue
        payload = record.get("payload") or {}
        for ref in payload.get("evidence_refs") or []:
            claims_by_observation.setdefault(ref, []).append(payload)

    steps: List[dict] = []
    for record in case_records:
        if record.get("kind") != "task":
            continue
        payload = record.get("payload") or {}
        observations = observations_by_task.get(payload.get("task_id"), [])
        claims = [claim for observation in observations
                  for claim in claims_by_observation.get(observation.get("observation_id"), [])]
        verifier = {}
        if claims:
            verification = _verification(claims[0])
            verifier = {
                "acceptance": verification.get("acceptance"),
                "reason": verification.get("reason"),
                "checks": verification.get("checks") or {},
                "independent": verification.get("independent"),
                "dependency_group": verification.get("dependency_group"),
                "conflict": verification.get("conflict", False),
                "extracted_version": verification.get("extracted_version"),
            }
        steps.append({
            "role": payload.get("role"),
            "check_id": payload.get("check_id"),
            "task_id": payload.get("task_id"),
            "assertions": list(payload.get("assertions") or []),
            "observations": [{
                "observation_id": observation.get("observation_id"),
                "execution_status": observation.get("execution_status"),
                "tool": observation.get("tool"),
                "tool_version": observation.get("tool_version"),
                "artifact_refs": list(observation.get("artifact_refs") or []),
                "artifact_hashes": list(observation.get("artifact_hashes") or []),
                "source": (observation.get("result") or {}).get("source"),
                "predicate_value": (observation.get("result") or {}).get("predicate_value"),
                "reason": (observation.get("result") or {}).get("reason"),
            } for observation in observations],
            "claims": [{
                "claim_id": claim.get("claim_id"),
                "assertion_id": claim.get("assertion_id"),
                "value": claim.get("value"),
                "acceptance": claim.get("acceptance"),
                "evidence_refs": list(claim.get("evidence_refs") or []),
                "observation_ids": list(claim.get("evidence_refs") or []),
                "version": claim.get("version") or (claim.get("details") or {}).get("version"),
                "reason": claim.get("reason"),
            } for claim in claims],
            "verifier": verifier,
        })
    return steps


#: Ledger record kinds that make up the D-075 catalog/scheduler trace.
NUCLEI_TRACE_KINDS = (
    "catalog_lookup",
    "nuclei_branch",
    "draft_research",
    "draft_generated",
    "draft_execution_gate",
    "draft_admission",
    "draft",
    "nuclei_candidate",
    "nuclei_scheduled",
    "nuclei_planner_chose",
    "nuclei_process_started",
    "nuclei_binary_attempt",
    "nuclei_process_exited",
    "nuclei_binary_result",
    "nuclei_parsed",
    "nuclei_claim",
    "nuclei_fixture_run",
    "nuclei_draft_http",
    "nuclei_runner_error",
    "nuclei_called",
    "nuclei_out_of_scope",
    "nuclei_missing",
    "nuclei_no_match",
    "nuclei_branch_error",
)

#: kinds written once per dispatch (kept as lists; the others are last-wins)
_PER_DISPATCH_KINDS = (
    "nuclei_planner_chose",
    "nuclei_process_started",
    "nuclei_binary_attempt",
    "nuclei_process_exited",
    "nuclei_binary_result",
    "nuclei_parsed",
    "nuclei_claim",
    "nuclei_fixture_run",
    "nuclei_draft_http",
    "nuclei_runner_error",
    "nuclei_called",
    "nuclei_no_match",
    "draft_execution_gate",
)


def nuclei_trace(records: List[dict], assessment_id: str) -> dict:
    """``lookup -> draft -> gate -> candidate -> scheduled -> dispatch`` view.

    The records are written by the coordinator at the start of the run (catalog +
    draft gate) and at dispatch time, so this view proves the *actual* order and
    keeps six separate states apart (D-075 follow-up):

    1. ``candidate``      — an executable candidate exists (approved entry with an
       overlay contract, or a gate-passed draft on a fixture transport);
    2. ``planner_chose``  — the planner selected the nuclei/draft task;
    3. ``binary_attempt`` — the native ``SubprocessNucleiRunner`` was invoked;
    4. ``binary_result``  — that binary returned match / no_match / error;
    5. ``fixture_run``    — the saved-scan ``FixtureNucleiRunner`` was replayed;
    6. ``draft_http``     — a draft ran as a read-only HTTP probe (role recon).

    ``called.called`` counts **only** the binary (states 3/4).  ``called.dispatched``
    keeps the older "the selected check actually ran" reading for states 5/6.
    """
    case_records = [
        record for record in records
        if record.get("assessment_id") == assessment_id
        and record.get("kind") in NUCLEI_TRACE_KINDS
    ]
    latest: Dict[str, dict] = {}
    per_dispatch: Dict[str, List[dict]] = {kind: [] for kind in _PER_DISPATCH_KINDS}
    for record in case_records:
        payload = record.get("payload") or {}
        if record.get("kind") in per_dispatch:
            per_dispatch[record["kind"]].append(payload)
        else:
            latest[record["kind"]] = payload
    calls = per_dispatch["nuclei_called"]
    binary_calls = [call for call in calls if call.get("nuclei_called")]
    dispatched = [call for call in calls if call.get("dispatched")]
    attempts = per_dispatch["nuclei_binary_attempt"]
    results = per_dispatch["nuclei_binary_result"]
    fixture_runs = per_dispatch["nuclei_fixture_run"]
    draft_http = per_dispatch["nuclei_draft_http"]
    lookup = latest.get("catalog_lookup") or {}
    calls = per_dispatch["nuclei_called"]
    launched_calls = [call for call in calls if call.get("launched")]
    return {
        "transport": lookup.get("transport"),
        "catalog_lookup": latest.get("catalog_lookup"),
        "branch": latest.get("nuclei_branch"),
        "draft_research": latest.get("draft_research"),
        "draft_generated": latest.get("draft_generated"),
        "admission": latest.get("draft_admission"),
        "execution_gate": (per_dispatch["draft_execution_gate"][-1]
                           if per_dispatch["draft_execution_gate"]
                           else (latest.get("nuclei_scheduled") or {}).get("execution_gate")),
        "candidate": latest.get("nuclei_candidate"),
        "draft": latest.get("draft"),
        "scheduled": latest.get("nuclei_scheduled"),
        "out_of_scope": latest.get("nuclei_out_of_scope"),
        "missing": latest.get("nuclei_missing"),
        "planner_chose": {
            "chosen": bool(per_dispatch["nuclei_planner_chose"]),
            "selected_by": (
                sorted({item.get("selected_by") for item in per_dispatch["nuclei_planner_chose"]
                        if item.get("selected_by")})[0]
                if any(item.get("selected_by") for item in per_dispatch["nuclei_planner_chose"])
                else None
            ),
            "checks": sorted({item.get("check_id") for item in per_dispatch["nuclei_planner_chose"]
                              if item.get("check_id")}),
            "records": per_dispatch["nuclei_planner_chose"],
        },
        "process_started": {
            "started": bool(per_dispatch["nuclei_process_started"]),
            "checks": sorted({item.get("check_id") for item in per_dispatch["nuclei_process_started"]
                              if item.get("check_id")}),
            "records": per_dispatch["nuclei_process_started"],
        },
        "process_exited": {
            "n": len(per_dispatch["nuclei_process_exited"]),
            "records": per_dispatch["nuclei_process_exited"],
        },
        "parsed": {
            "n": len(per_dispatch["nuclei_parsed"]),
            "records": per_dispatch["nuclei_parsed"],
        },
        "claims": {
            "n": len(per_dispatch["nuclei_claim"]),
            "accepted": [item for item in per_dispatch["nuclei_claim"] if item.get("accepted")],
            "rejected": [item for item in per_dispatch["nuclei_claim"] if not item.get("accepted")],
            "records": per_dispatch["nuclei_claim"],
        },
        "binary_attempt": {
            "attempted": bool(attempts),
            "checks": sorted({item.get("check_id") for item in attempts if item.get("check_id")}),
            "records": attempts,
        },
        "binary_result": {
            "n": len(results),
            "results": [item.get("outcome") for item in results],
            "records": results,
        },
        "fixture_run": {
            "ran": bool(fixture_runs),
            "checks": sorted({item.get("check_id") for item in fixture_runs if item.get("check_id")}),
            "records": fixture_runs,
        },
        "draft_http": {
            "ran": bool(draft_http),
            "checks": sorted({item.get("check_id") for item in draft_http if item.get("check_id")}),
            "records": draft_http,
        },
        "runner_error": {
            "n": len(per_dispatch["nuclei_runner_error"]),
            "records": per_dispatch["nuclei_runner_error"],
        },
        "called": {
            "called": bool(binary_calls),
            "launched": bool(launched_calls),
            "checks": sorted({call.get("check_id") for call in binary_calls if call.get("check_id")}),
            "dispatched": bool(dispatched),
            "dispatched_checks": sorted({call.get("check_id") for call in dispatched
                                         if call.get("check_id")}),
            "records": calls,
        },
        "no_match": per_dispatch["nuclei_no_match"],
        "sequence": [{"seq": record.get("seq"), "kind": record.get("kind")}
                     for record in case_records],
        "note": ("stages are separate: candidate -> scheduled -> planner_chose -> "
                 "process_started -> process_exited -> parsed -> claim accepted/rejected. "
                 "`called.called` is true when a launched native process produced an "
                 "observation; `called.launched` is true whenever the process started, even "
                 "if a later parse/matcher stage failed (D-093 §D1). A fixture replay "
                 "(fixture_run) and a draft HTTP probe (draft_http) are separate states and "
                 "never count as a binary call. A no-match keeps the claim Unknown (one-sided "
                 "contract), never False. `draft_research` is the model research+author step "
                 "(no target contact)."),
    }


def tool_sequence(steps: List[dict]) -> List[str]:
    """Check ids in dispatch order (the branch trace, not a scripted sequence)."""
    return [str(step.get("check_id")) for step in steps if step.get("check_id")]


def version_claims(steps: List[dict]) -> List[dict]:
    """Every ``p_version_observed`` claim with the source it actually came from.

    This is what keeps the trace honest about "version came from recon readme"
    versus "version came from WPScan": the check id, tool and raw artifact refs
    are the ones the accepted claim cites.
    """
    out: List[dict] = []
    for step in steps:
        observations = {item.get("observation_id"): item
                        for item in (step.get("observations") or [])}
        fallback = (step.get("observations") or [{}])[0]
        for claim in step.get("claims") or []:
            if claim.get("assertion_id") != "p_version_observed":
                continue
            refs = list(claim.get("observation_ids") or claim.get("evidence_refs") or [])
            observation = next((observations[ref] for ref in refs if ref in observations),
                               fallback)
            out.append({
                "claim_id": claim.get("claim_id"),
                "check_id": step.get("check_id"),
                "role": step.get("role"),
                "source_tool": observation.get("tool"),
                "source_check": observation.get("tool_version"),
                "value": claim.get("value"),
                "acceptance": claim.get("acceptance"),
                "version": claim.get("version"),
                "raw_refs": list(observation.get("artifact_refs") or []),
                "raw_hashes": list(observation.get("artifact_hashes") or []),
                "observation_id": observation.get("observation_id"),
            })
    return out


def evidence_refs(decision, records: List[dict], assessment_id: str) -> List[str]:
    """Claim ids that back the verdict, or every accepted claim for an Unknown.

    The contract field is a list of references; ``assessment_steps``/``version_claims``
    carry the fuller claim -> observation -> artifact chain.
    """
    refs: List[str] = []
    for item in getattr(decision, "decisive_evidence", None) or []:
        refs.extend(item.get("claims") or [])
    if not refs:
        for record in records:
            if record.get("kind") != "claim":
                continue
            if record.get("assessment_id") != assessment_id:
                continue
            payload = record.get("payload") or {}
            if payload.get("acceptance") == "accepted" and payload.get("claim_id"):
                refs.append(payload["claim_id"])
    return list(dict.fromkeys(ref for ref in refs if ref))
