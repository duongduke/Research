#!/usr/bin/env python3
"""Consolidate the Arm U preflight evidence into the `resolve-manual.py` input (D-079.1).

Reads (read-only, never written):
  * `preflight-plan.json`              one entry per manual gate item (token x item)
  * `../preflight/preflight-evidence.json`   round 1 (2026-11-07): 47 items
  * `../preflight2/preflight-evidence.json`  round 2 (2026-11-09): 23 re-collected items

Writes (default):
  * `preflight-evidence.json`          { "<token>::<item>": {observed, evidence_ref, ok, ...} }

Merge rule (mechanical, no judgement, no invention):
  * the **newest** evidence for a key wins: round 2 if the key is present there,
    otherwise round 1;
  * `ok` is derived from the evidence, not copied: an item is `ok:true` only if
    the recorded run succeeded (`rc == 0` when recorded), `observed` is
    non-empty, `evidence_ref` points at an existing artifact, and
    `norm(observed) == norm(plan.expect)`; anything else is `ok:false`
    (the item then stays `manual` in `gate-spec.json`);
  * the recorded round-1 `ok` flag is compared with the derived value and any
    disagreement is reported (it is not silently overridden);
  * round-1 `observed` is carried as `prior_observed` when round 2 supersedes it,
    so the fixed items keep their before/after trace;
  * `blocker` (round 1) is carried for items that stay `ok:false`.

This script never touches `../preflight/` or `../preflight2/`, never writes
`gate-spec.json`, and is idempotent (same inputs -> byte-identical output).

Run:
    python3 consolidate-preflight-evidence.py             # write ops/preflight-evidence.json
    python3 consolidate-preflight-evidence.py --dry-run    # report only
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARM_U = HERE.parent                      # experiments/fusion-v2/arm-u
PLAN = HERE / "preflight-plan.json"
P1 = ARM_U / "preflight" / "preflight-evidence.json"
P2 = ARM_U / "preflight2" / "preflight-evidence.json"
OUT = HERE / "preflight-evidence.json"

# evidence_ref paths are written relative to experiments/fusion-v2/
REF_ROOT = ARM_U.parent


def norm(value) -> str:
    """Same normalisation resolve-manual.py applies to observed/expect."""
    text = "" if value is None else str(value)
    return "\n".join(line.rstrip() for line in text.strip().splitlines())


def load_json(path: Path, what: str):
    if not path.is_file():
        raise SystemExit(f"ERROR: {what} not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"ERROR: {what} is not valid JSON: {path}: {exc}")


def consolidate() -> tuple[dict, list[str], list[str]]:
    plan = load_json(PLAN, "preflight plan")
    p1 = load_json(P1, "round-1 preflight evidence")
    p2 = load_json(P2, "round-2 preflight evidence")

    warnings: list[str] = []
    errors: list[str] = []
    out: dict[str, dict] = {}

    entries = plan.get("entries", [])
    plan_keys = [e["evidence_key"] for e in entries]
    if len(plan_keys) != len(set(plan_keys)):
        errors.append("preflight plan has duplicate evidence_key values")
    for key in sorted(set(p1) - set(plan_keys)):
        warnings.append(f"round-1 evidence key not in plan: {key}")
    for key in sorted(set(p2) - set(plan_keys)):
        warnings.append(f"round-2 evidence key not in plan: {key}")

    for entry in entries:
        key = entry["evidence_key"]
        expect = entry.get("expect")
        src = "preflight2" if key in p2 else "preflight1" if key in p1 else None
        if src is None:
            errors.append(f"{key}: no evidence in either round")
            continue
        ev = p2[key] if src == "preflight2" else p1[key]

        observed = norm(ev.get("observed"))
        ref = str(ev.get("evidence_ref") or "").strip()
        rc = ev.get("rc")

        problems = []
        if not ref:
            problems.append("evidence_ref is empty")
        elif not os.path.isfile(REF_ROOT / ref):
            problems.append(f"evidence_ref not found on disk: {ref}")
        if rc is not None and rc != 0:
            problems.append(f"rc={rc}")
        if not observed:
            problems.append("observed is empty")
        if expect is not None and observed != norm(expect):
            problems.append(f"observed != plan expect ({norm(expect)!r})")
        ok = not problems

        # never silently disagree with the round-1 flag
        if src == "preflight1" and isinstance(p1[key].get("ok"), bool) and p1[key]["ok"] != ok:
            warnings.append(
                f"{key}: round-1 flag ok={p1[key]['ok']} but derived ok={ok} "
                f"({'; '.join(problems) or 'consistent'})"
            )

        rec = {
            "observed": observed,
            "evidence_ref": ref,
            "ok": ok,
            "check_type": ev.get("check_type") or entry.get("check_type"),
            "case_id": entry.get("case_id") or (p1.get(key) or {}).get("case_id"),
            "item": entry.get("item"),
            "expect": expect,
            "evidence_source": src,
        }
        if src == "preflight2" and key in p1:
            rec["prior_observed"] = norm(p1[key].get("observed"))
            rec["prior_evidence_ref"] = p1[key].get("evidence_ref")
            rec["prior_ok"] = p1[key].get("ok")
        if ev.get("collected_at_utc"):
            rec["collected_at_utc"] = ev["collected_at_utc"]
        if not ok and ev.get("blocker"):
            rec["blocker"] = ev["blocker"]
        out[key] = rec

    return dict(sorted(out.items())), warnings, errors


def write_atomic(path: Path, text: str) -> None:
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
    ap.add_argument("--out", type=Path, default=OUT)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    evidence, warnings, errors = consolidate()
    for w in warnings:
        print(f"WARN  {w}", file=sys.stderr)
    if errors:
        for e in errors:
            print(f"ERROR {e}", file=sys.stderr)
        return 1

    ok_keys = [k for k, v in evidence.items() if v["ok"]]
    bad_keys = [k for k, v in evidence.items() if not v["ok"]]
    by_src: dict[str, int] = {}
    for v in evidence.values():
        by_src[v["evidence_source"]] = by_src.get(v["evidence_source"], 0) + 1

    print(f"items              : {len(evidence)}")
    print(f"ok:true            : {len(ok_keys)}")
    print(f"ok:false           : {len(bad_keys)} -> {bad_keys}")
    print(f"evidence source    : {by_src}")
    if args.dry_run:
        return 0

    text = json.dumps(evidence, indent=2, ensure_ascii=False) + "\n"
    write_atomic(args.out, text)
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
