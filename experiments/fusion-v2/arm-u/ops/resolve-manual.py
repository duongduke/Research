#!/usr/bin/env python3
"""Fold lab preflight evidence into `gate-spec.json` (D-079.1).

Reads:
  * `preflight-plan.json`        one entry per manual gate item (token x item)
  * `preflight-evidence.json`    lab-produced, evaluator-side:
        { "<token>::<item>": {"observed": "...", "evidence_ref": "arm-u/preflight/<f>", "ok": true|false} }
  * `gate-spec.json`             the current spec

Writes (default: in place, atomically):
  * `gate-spec.json` with each **verified** manual gate converted to
        {"check": "evaluator", "command": ..., "expect": <confirmed value>,
         "evidence_ref": ..., "manual_item": "<token>::<item>", "manual_note": ...}

Rules (D-079.1 — no blanket override):
  * only `ok: true` evidence converts an item;
  * an unverified / missing / failed item stays `manual`, so `case-gate.sh gate`
    still blocks (rc 3) on it;
  * if the plan carries a concrete `expect` and the observed value differs, the
    item is a CONFLICT: it stays `manual`, the conflict is reported, and the tool
    exits 2 (it never blesses the observed value over the expected one);
  * an already-converted `evaluator` gate is re-emitted canonically (idempotent)
    and reverts to `manual` if its evidence is no longer `ok` (the evidence file
    must be cumulative — see PREFLIGHT.md).

Run:
    python3 resolve-manual.py                     # in place
    python3 resolve-manual.py --dry-run           # report only
    python3 resolve-manual.py --out /tmp/spec.json
    python3 resolve-manual.py --check             # validate inputs, write nothing
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = HERE / "gate-spec.json"
PLAN = HERE / "preflight-plan.json"
EVIDENCE = HERE / "preflight-evidence.json"


def norm(value) -> str:
    """Trimmed, per-line-rstripped text (command stdout comparison form)."""
    text = "" if value is None else str(value)
    return "\n".join(line.rstrip() for line in text.strip().splitlines())


def load_json(path: Path, what: str):
    if not path.is_file():
        raise SystemExit(f"ERROR: {what} not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"ERROR: {what} is not valid JSON: {path}: {exc}")


def plan_index(plan: dict) -> dict:
    """(token, manual_note) -> entry, plus evidence_key -> entry."""
    by_note = {}
    by_key = {}
    for entry in plan.get("entries", []):
        key = entry["evidence_key"]
        by_key[key] = entry
        by_note[(entry["token"], entry["reason"])] = entry
    return {"by_note": by_note, "by_key": by_key}


def evaluator_gate(entry: dict, observed: str, evidence_ref: str) -> dict:
    """Canonical evaluator gate. Field order is fixed so re-runs are byte-identical."""
    return {
        "check": "evaluator",
        "command": entry["command"],
        "expect": observed,
        "evidence_ref": evidence_ref,
        "manual_item": entry["evidence_key"],
        "manual_note": entry["reason"],
        "note": "resolved from manual: " + entry["reason"],
    }


def manual_gate(note: str) -> dict:
    return {"check": "manual", "expect": None, "note": note}


def resolve(spec: dict, plan: dict, evidence: dict):
    idx = plan_index(plan)
    stats = {
        "converted": 0, "refreshed": 0, "kept_manual": 0, "reverted": 0,
        "conflicts": [], "warnings": [], "unknown_evidence": [],
    }
    used = set()

    for case in spec.get("cases", []):
        tok = case.get("token", "?")
        new_gates = []
        for gate in case.get("gates", []):
            kind = gate.get("check")

            # ---- already resolved: re-emit canonically or revert --------------
            if kind == "evaluator" and gate.get("manual_item"):
                key = gate["manual_item"]
                used.add(key)
                entry = idx["by_key"].get(key)
                ev = evidence.get(key)
                if entry is None:
                    stats["warnings"].append(f"{key}: evaluator gate has no plan entry; left as-is")
                    new_gates.append(gate)
                    continue
                if not (isinstance(ev, dict) and ev.get("ok") is True):
                    stats["reverted"] += 1
                    stats["warnings"].append(f"{key}: evidence is no longer ok -> reverted to manual")
                    new_gates.append(manual_gate(gate.get("manual_note", entry["reason"])))
                    continue
                observed = norm(ev.get("observed"))
                ref = str(ev.get("evidence_ref") or "").strip()
                if not observed or not ref:
                    stats["reverted"] += 1
                    stats["warnings"].append(f"{key}: ok evidence missing observed/evidence_ref -> reverted to manual")
                    new_gates.append(manual_gate(gate.get("manual_note", entry["reason"])))
                    continue
                if entry.get("expect") is not None and observed != norm(entry["expect"]):
                    stats["conflicts"].append(
                        f"{key}: observed {observed!r} != plan expect {norm(entry['expect'])!r} -> reverted to manual"
                    )
                    new_gates.append(manual_gate(gate.get("manual_note", entry["reason"])))
                    continue
                new_gates.append(evaluator_gate(entry, observed, ref))
                stats["refreshed"] += 1
                continue

            # ---- still manual: convert only with ok evidence ------------------
            if kind == "manual":
                note = gate.get("note", "")
                entry = idx["by_note"].get((tok, note))
                if entry is None:
                    stats["warnings"].append(
                        f"{tok}: manual gate has no plan entry (note={note!r}); left manual"
                    )
                    new_gates.append(gate)
                    stats["kept_manual"] += 1
                    continue
                key = entry["evidence_key"]
                used.add(key)
                ev = evidence.get(key)
                if not (isinstance(ev, dict) and ev.get("ok") is True):
                    new_gates.append(gate)
                    stats["kept_manual"] += 1
                    continue
                observed = norm(ev.get("observed"))
                ref = str(ev.get("evidence_ref") or "").strip()
                if not observed:
                    stats["conflicts"].append(f"{key}: ok:true but observed is empty -> stays manual")
                    new_gates.append(gate)
                    stats["kept_manual"] += 1
                    continue
                if not ref:
                    stats["conflicts"].append(f"{key}: ok:true but evidence_ref is empty -> stays manual")
                    new_gates.append(gate)
                    stats["kept_manual"] += 1
                    continue
                if entry.get("expect") is not None and observed != norm(entry["expect"]):
                    stats["conflicts"].append(
                        f"{key}: observed {observed!r} != plan expect {norm(entry['expect'])!r} -> stays manual"
                    )
                    new_gates.append(gate)
                    stats["kept_manual"] += 1
                    continue
                new_gates.append(evaluator_gate(entry, observed, ref))
                stats["converted"] += 1
                continue

            # ---- every other check kind is untouched -------------------------
            new_gates.append(gate)

        case["gates"] = new_gates

    for key in sorted(set(evidence) - used):
        stats["unknown_evidence"].append(key)

    resolved = sum(1 for c in spec["cases"] for g in c["gates"]
                   if g.get("check") == "evaluator" and g.get("manual_item"))
    remaining = sum(1 for c in spec["cases"] for g in c["gates"]
                    if g.get("check") == "manual")
    manual_cases = sorted({c.get("token", "?") for c in spec["cases"]
                           if any(g.get("check") == "manual" for g in c["gates"])})
    eval_cases = sorted({c.get("token", "?") for c in spec["cases"]
                         if any(g.get("check") == "evaluator" and g.get("manual_item")
                                for g in c["gates"])})
    counts = spec.setdefault("counts", {})
    counts["cases_with_manual_gate"] = len(manual_cases)
    counts["manual_tokens"] = manual_cases
    counts["cases_with_evaluator_gate"] = len(eval_cases)
    counts["evaluator_items"] = resolved
    counts["resolved_manual_items"] = resolved
    stats["resolved_items"] = resolved
    stats["remaining_manual_items"] = remaining
    return stats


def write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--spec", type=Path, default=SPEC)
    ap.add_argument("--plan", type=Path, default=PLAN)
    ap.add_argument("--evidence", type=Path, default=EVIDENCE)
    ap.add_argument("--out", type=Path, default=None,
                    help="output spec (default: --spec, written atomically)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--check", action="store_true",
                    help="validate plan/evidence/spec and report, write nothing")
    args = ap.parse_args()

    spec = load_json(args.spec, "gate-spec")
    plan = load_json(args.plan, "preflight plan")
    evidence = load_json(args.evidence, "preflight evidence")
    if not isinstance(evidence, dict):
        raise SystemExit("ERROR: preflight evidence must be a JSON object")
    for key, ev in evidence.items():
        if not isinstance(ev, dict):
            raise SystemExit(f"ERROR: evidence {key!r} is not an object")
        if ev.get("ok") not in (True, False):
            raise SystemExit(f"ERROR: evidence {key!r} has non-boolean ok={ev.get('ok')!r}")
        if ev.get("ok") is True and not norm(ev.get("observed")):
            raise SystemExit(f"ERROR: evidence {key!r} is ok:true but observed is empty")

    stats = resolve(spec, plan, evidence)
    spec["preflight"] = {
        "resolved_by": "experiments/fusion-v2/arm-u/ops/resolve-manual.py",
        "decision": "D-079.1 (per-item verification; no blanket override)",
        "evidence_file": str(args.evidence),
        "resolved_items": stats["resolved_items"],
        "remaining_manual_items": stats["remaining_manual_items"],
        "conflicts": stats["conflicts"],
    }

    print(f"converted this run : {stats['converted']}")
    print(f"refreshed          : {stats['refreshed']}")
    print(f"kept manual        : {stats['kept_manual']}")
    print(f"reverted to manual : {stats['reverted']}")
    print(f"resolved items     : {stats['resolved_items']}")
    print(f"remaining manual   : {stats['remaining_manual_items']}")
    for w in stats["warnings"]:
        print(f"WARN  {w}", file=sys.stderr)
    for c in stats["conflicts"]:
        print(f"CONFLICT  {c}", file=sys.stderr)
    for k in stats["unknown_evidence"]:
        print(f"WARN  evidence key not in plan: {k}", file=sys.stderr)

    if args.check or args.dry_run:
        return 2 if stats["conflicts"] else 0

    out = args.out or args.spec
    text = json.dumps(spec, indent=2, ensure_ascii=False) + "\n"
    write_atomic(out, text)
    print(f"wrote {out}")
    return 2 if stats["conflicts"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
