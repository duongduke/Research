"""Human-readable rendering of a Fusion v2 assessment.

The renderer is deliberately **data-driven and read-only**: it takes the JSON
artefacts the method already writes (``decisions.json`` + ``assess-report.json``)
and prints a compact verdict + evidence tree.  It never re-derives a verdict and
never edits the artefacts, so what you see is a projection of the saved run.

Used by ``fusion-v2 assess`` (after a run) and ``fusion-v2 demo`` (offline
snapshot).  Stdlib only.
"""

from __future__ import annotations

import hashlib
import json
import textwrap
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

RULE = "=" * 80
THIN = "-" * 80

#: report keys copied into ``--json`` demo output (the rest is provenance noise)
JSON_REPORT_KEYS = (
    "cve_id", "case_id", "target", "prediction", "B", "P_i", "evidence_basis",
    "impact_confirmed", "reason", "missing", "run_id", "run_status",
    "stop_reason", "rounds", "generated_at_utc", "steps", "policy",
    "state_changes", "not_a_benchmark",
)


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def _read_json(path: Path) -> Optional[Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verdict_level(value: Any) -> str:
    """JSON bool / tri-state string -> display string."""
    if value is True or value == "True" or value == "true":
        return "True"
    if value is False or value == "False" or value == "false":
        return "False"
    if value is None:
        return "Unknown"
    return str(value)


def _short(value: Any, limit: int = 72) -> str:
    text = " ".join(str(value).split())
    if len(text) < limit:
        return text
    return text[: max(0, limit - 1)] + "\u2026"


def _wrapped_block(prefix: str, text: str, width: int = 80) -> List[str]:
    wrapped = textwrap.wrap(text, width=max(20, width - len(prefix))) or [""]
    return [prefix + wrapped[0]] + [" " * len(prefix) + line for line in wrapped[1:]]


def _short_hash(value: Any) -> str:
    text = str(value or "")
    return text[:12] + "\u2026" if len(text) > 12 else text


def _reason_first_line(reason: Any, limit: int = 240) -> str:
    text = " ".join(str(reason or "").split())
    # The method appends a machine suffix such as "| accepted: ..." or
    # "| inferred path ...".  Strip only that *suffix*: a literal " | " can also
    # occur inside the human text (e.g. a page title "Page not found | Drupal").
    for marker in (" | accepted:", " | rejected:", " | inferred path", " | abstention"):
        index = text.rfind(marker)
        if index > 0:
            text = text[:index]
            break
    return _short(text, limit)


def _wrap(label: str, text: str, indent: int = 2, width: int = 78) -> List[str]:
    prefix = " " * indent + label
    wrapped = textwrap.wrap(text, width=max(20, width - len(prefix))) or [""]
    return [prefix + wrapped[0]] + [" " * len(prefix) + line for line in wrapped[1:]]


# --------------------------------------------------------------------------- #
# evidence tree
# --------------------------------------------------------------------------- #
def _p_i_rows(report: Dict[str, Any], decision: Optional[Dict[str, Any]]) -> List[Tuple[str, str, List[Tuple[str, str]]]]:
    """Return ``[(path_id, path_value, [(condition, value), ...]), ...]``."""
    rows: List[Tuple[str, str, List[Tuple[str, str]]]] = []
    if decision and decision.get("P_i"):
        for entry in decision["P_i"]:
            if not isinstance(entry, dict):
                rows.append(("path", _verdict_level(entry), []))
                continue
            conditions = [
                (str(c.get("condition")), _verdict_level(c.get("value")))
                for c in (entry.get("conditions") or [])
                if isinstance(c, dict)
            ]
            rows.append((str(entry.get("path_id") or "path"), _verdict_level(entry.get("value")), conditions))
        return rows
    # fallback: assess-report carries a flattened ["Unknown", ...] list only
    for index, value in enumerate(report.get("P_i") or []):
        rows.append((f"path_{index + 1}", _verdict_level(value), []))
    return rows


def _claim_index(report: Dict[str, Any]) -> Dict[str, Tuple[Dict[str, Any], Dict[str, Any]]]:
    index: Dict[str, Tuple[Dict[str, Any], Dict[str, Any]]] = {}
    for step in report.get("steps") or []:
        for claim in step.get("claims") or []:
            claim_id = claim.get("claim_id")
            if claim_id:
                index[str(claim_id)] = (step, claim)
    return index


def _evidence_view(step: Dict[str, Any]) -> List[Dict[str, Any]]:
    verifier = step.get("verifier") or {}
    views = (verifier.get("checks") or {}).get("evidence_view") or []
    return [view for view in views if isinstance(view, dict)]


def _excerpt_for(step: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    views = _evidence_view(step)
    return views[0] if views else None


def _format_excerpt(excerpt: str, limit: int = 320) -> str:
    text = excerpt.replace("\r\n", "\n").strip()
    if len(text) <= limit:
        return " ".join(text.split())
    head = " ".join(text[: limit // 2].split())
    tail = " ".join(text[-(limit // 2):].split())
    return f"{head} ... {tail}"


def render_tree(report: Dict[str, Any], decision: Optional[Dict[str, Any]], *, verbose: bool = False) -> List[str]:
    lines = [" EVIDENCE TREE"]
    b_value = _verdict_level((decision or {}).get("B", report.get("B")))
    lines.append(f"   B (affected build) ............... {b_value}")

    rows = _p_i_rows(report, decision)
    if rows:
        lines.append("   P_i (impact-precondition paths)")
        for path_id, path_value, conditions in rows:
            lines.append(f"     {path_id:<28} {path_value}")
            for condition, value in conditions:
                lines.append(f"       {condition:<26} {value}")
    else:
        lines.append("   P_i (impact-precondition paths) ... (none recorded)")

    impact = (decision or {}).get("impact_confirmed") or report.get("impact_confirmed")
    if impact:
        basis = impact.get("basis") or report.get("evidence_basis") or "confirmed"
        lines.append(f"   impact_confirmed (path b) ........ True   <- decisive ({basis})")

        claim_index = _claim_index(report)
        step = claim = None
        for claim_id in impact.get("claims") or []:
            if claim_id in claim_index:
                step, claim = claim_index[claim_id]
                break
        if step is not None:
            lines.append(f"       check        {step.get('check_id')}")
            observation = (step.get("observations") or [{}])[0]
            tool = observation.get("tool")
            version = observation.get("tool_version")
            if tool:
                lines.append(f"       tool         {tool} {version or ''}".rstrip())
            lines.append(f"       observation  {observation.get('observation_id')}")
            hashes = observation.get("artifact_hashes") or []
            if hashes:
                lines.append(f"       artifact     sha256 {_short_hash(hashes[0])}")
            view = _excerpt_for(step)
            if view and view.get("contract", {}).get("true_when"):
                lines.append(f"       matcher      {_short(view['contract']['true_when'], 96)}")
            if view and view.get("excerpt"):
                if verbose:
                    lines.append("       excerpt      " + " ".join(str(view["excerpt"]).split()))
                else:
                    lines.append("       excerpt      " + _format_excerpt(view["excerpt"]))
        reason = impact.get("reason") or ""
        if reason:
            text = " ".join(str(reason).split())
            lines.append("       reason       " + (text if verbose else _reason_first_line(reason, 220)))
    else:
        lines.append("   impact_confirmed (path b) ........ (not asserted)")
    return lines


def render_trail(report: Dict[str, Any], *, verbose: bool = False) -> List[str]:
    steps = report.get("steps") or []
    if not steps:
        return []
    lines = [f" EVIDENCE TRAIL ({len(steps)} check{'s' if len(steps) != 1 else ''})"]
    for number, step in enumerate(steps, 1):
        claims = step.get("claims") or []
        value = _verdict_level(claims[0].get("value")) if claims else "?"
        observation = (step.get("observations") or [{}])[0]
        status = observation.get("execution_status") or "-"
        hashes = observation.get("artifact_hashes") or []
        artifact = _short_hash(hashes[0]) if hashes else "-"
        lines.append(
            f"   {number}. {str(step.get('check_id')):<30} {value:<8} {status:<10} artifact {artifact}"
        )
        if claims:
            reason = claims[0].get("reason")
            text = " ".join(str(reason or "").split())
            lines.append("      " + (text if verbose else _reason_first_line(reason, 260)))
    return lines


# --------------------------------------------------------------------------- #
# provenance summary
# --------------------------------------------------------------------------- #
def render_provenance(
    report: Dict[str, Any],
    decision: Optional[Dict[str, Any]],
    snapshot: Optional[Dict[str, Any]] = None,
) -> List[str]:
    lines = [" PROVENANCE (summary)"]
    contracts = report.get("contracts") or {}
    parts = []
    mapping = contracts.get("mapping") or {}
    if mapping.get("sha256"):
        parts.append("mapping " + _short_hash(mapping["sha256"]))
    if contracts.get("live_v5_sha256"):
        parts.append("live-contracts-v5 " + _short_hash(contracts["live_v5_sha256"]))
    for key, label in (("nuclei_overlay", "nuclei-overlay"), ("demo_overlay", "demo-overlay")):
        sha = (contracts.get(key) or {}).get("sha256")
        if sha:
            parts.append(f"{label} {_short_hash(sha)}")
    if parts:
        lines.append("   contracts   " + " | ".join(parts))
    note = contracts.get("note")
    if note:
        lines.append("               " + _short(note, 160))

    policy = report.get("policy") or {}
    flags = []
    if policy.get("loopback_native_tools"):
        flags.append("loopback native tools")
    if policy.get("redirect_followed") is False:
        flags.append("redirects not followed")
    if policy.get("tool_flags"):
        flags.append("flags " + ",".join(policy["tool_flags"]))
    if flags:
        lines.append("   policy      " + "; ".join(flags))

    if report.get("not_a_benchmark"):
        lines.append("   scope       saved evidence / targeted re-measure - not a benchmark measurement")

    state = report.get("state_changes") or {}
    if state:
        if state.get("restore_required"):
            lines.append(f"   state       {state.get('n', 0)} state-changing action(s); restore required")
        else:
            lines.append("   state       no state-changing probe ran")

    # decisive artifact -> packaged/available evidence file
    artifact_map = (snapshot or {}).get("artifact_map") or {}
    decisive = (decision or {}).get("decisive_evidence") or []
    shown = set()
    for entry in decisive:
        for sha in entry.get("artifact_sha256") or []:
            label = artifact_map.get(sha)
            if label and label not in shown:
                shown.add(label)
                lines.append(f"   evidence    {label} (sha256 {_short_hash(sha)})")
    # also show bundled captures behind the remaining checks (e.g. the version
    # probe that drives a branch-a negative)
    for step in report.get("steps") or []:
        for observation in step.get("observations") or []:
            for sha in observation.get("artifact_hashes") or []:
                label = artifact_map.get(sha)
                if label and label not in shown:
                    shown.add(label)
                    lines.append(f"   evidence    {label} (sha256 {_short_hash(sha)})")
    if snapshot and snapshot.get("source", {}).get("run_dir"):
        lines.append("   source run  " + snapshot["source"]["run_dir"])
    return lines


# --------------------------------------------------------------------------- #
# top-level
# --------------------------------------------------------------------------- #
def render_assessment(
    report: Dict[str, Any],
    decision: Optional[Dict[str, Any]] = None,
    *,
    snapshot: Optional[Dict[str, Any]] = None,
    verbose: bool = False,
) -> str:
    decision = decision or {}
    prediction = report.get("prediction") or decision.get("prediction") or "Unknown"
    basis = report.get("evidence_basis") or decision.get("evidence_basis") or "?"

    out: List[str] = [RULE, " Fusion v2 - CVE applicability assessment" + (" (offline demo)" if snapshot else ""), RULE]
    if snapshot:
        out.extend(_wrapped_block(" source      ", snapshot.get("label") or "saved assessment snapshot"))
        out.append(" snapshot    " + str(snapshot.get("sample_id") or "-"))
        out.append(THIN)

    target = report.get("target") or decision.get("target") or "-"
    out.append(f" CVE         {report.get('cve_id') or decision.get('cve_id') or '-'}")
    out.append(f" case        {report.get('case_id') or '-'}")
    out.append(f" target      {target}")
    out.append(f" run         {report.get('run_id') or decision.get('run_id') or '-'}")
    out.append(f" timestamp   {report.get('generated_at_utc') or decision.get('timestamp') or '-'}")
    status = report.get("run_status") or decision.get("run_status") or "-"
    stop = report.get("stop_reason") or decision.get("stop_reason") or "-"
    rounds = report.get("rounds", decision.get("rounds"))
    extra = f"{status} (stop: {stop}" + (f", rounds={rounds})" if rounds is not None else ")")
    out.append(f" status      {extra}")
    out.append(THIN)

    verdict_lines = [f" VERDICT     {prediction}"]
    if prediction == "Applicable" and basis == "confirmed":
        verdict_lines.append(" basis       confirmed - a minimal payload produced the CVE-specific effect")
        verdict_lines.append(" rule        impact_confirmed=True (tier-2 path b) => Applicable;")
        verdict_lines.append(
            f"             the affected-build predicate B is {_verdict_level(decision.get('B', report.get('B')))} "
            "and the observed effect decides"
        )
    elif prediction == "Applicable":
        verdict_lines.append(" basis       inferred - affected build and one impact path fully satisfied (tier-2 path a)")
    elif prediction == "Not Applicable":
        if _verdict_level(decision.get("B", report.get("B"))) == "False":
            verdict_lines.append(
                " basis       branch a - affected build B=False (outside the affected range, "
                "or a verified patched build)"
            )
        else:
            verdict_lines.append(
                " basis       branch b - a necessary impact precondition is absent on every path"
            )
    else:
        verdict_lines.append(" basis       " + basis + " - missing/undecided evidence is reported, not treated as safe")
    out.extend(verdict_lines)
    out.append(THIN)

    out.extend(render_tree(report, decision, verbose=verbose))
    out.append(THIN)
    out.extend(render_trail(report, verbose=verbose))
    out.append(THIN)

    reason = report.get("reason") or decision.get("reason")
    if reason:
        out.extend(_wrap(" reason  ", " ".join(str(reason).split()), indent=1))
        out.append(THIN)

    out.extend(render_provenance(report, decision, snapshot))
    out.append(THIN)

    missing = report.get("missing") or decision.get("unresolved_claims") or []
    if missing:
        out.append(" missing / unresolved")
        for item in missing:
            out.append("   - " + _short(item, 200))
        out.append(THIN)

    if snapshot:
        out.append(" NOTE  Offline replay of saved evidence - no network, no LLM, no scanner.")
        out.append("       Verdict fields are read verbatim from the snapshot JSON artefacts.")
    else:
        out.append(" NOTE  Verdict fields are read verbatim from decisions.json / assess-report.json.")
    out.append(RULE)
    return "\n".join(out)


def load_snapshot(sample_dir: Path) -> Tuple[Dict[str, Any], Dict[str, Any], Optional[Dict[str, Any]]]:
    """Load ``SNAPSHOT.json`` + ``decisions.json`` + ``assess-report.json``."""
    sample_dir = Path(sample_dir)
    snapshot = _read_json(sample_dir / "SNAPSHOT.json") or {}
    decisions_doc = _read_json(sample_dir / "decisions.json") or {}
    report = _read_json(sample_dir / "assess-report.json") or {}
    decisions = decisions_doc.get("decisions") or []
    decision = decisions[0] if decisions else None
    return snapshot, report, decision


def verify_snapshot(sample_dir: Path, snapshot: Dict[str, Any]) -> List[str]:
    """Re-hash every file listed in ``SNAPSHOT.json``; return mismatch messages."""
    problems = []
    files = snapshot.get("files") or {}
    for rel, meta in files.items():
        path = Path(sample_dir) / rel
        expected = (meta or {}).get("sha256")
        if not path.is_file():
            problems.append(f"missing {rel}")
            continue
        actual = sha256_file(path)
        if expected and actual != expected:
            problems.append(f"hash mismatch {rel}: {actual} != {expected}")
    return problems


def demo_json(snapshot: Dict[str, Any], report: Dict[str, Any], decision: Optional[Dict[str, Any]]) -> str:
    payload = {
        "snapshot": snapshot,
        "decision": decision,
        "report": {key: report.get(key) for key in JSON_REPORT_KEYS},
    }
    return json.dumps(payload, indent=1, ensure_ascii=False, sort_keys=True)
