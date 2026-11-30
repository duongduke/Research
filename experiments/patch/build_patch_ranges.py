#!/usr/bin/env python3
"""build_patch_ranges.py — generate the frozen `patch_only` input (D-044 step 2).

Input (checked in, reviewed):   experiments/patch/patch_traces.json
Output (checked in, frozen):    experiments/methods/data/patch_ranges.json

This script is **offline and deterministic**: it performs no network access and
runs no git/SVN command.  The fix-commit → release traces themselves were
established once, by hand, from public sources (see the provenance notes
`experiments/methods/NOTE-patch-traces-2026-10-27.md` and
`experiments/methods/NOTE-d048-patch-expansion-2026-10-27.md`); this builder only
validates them and emits the shape `methods.py` reads, mirroring the
`advisory_ranges.json` conventions (`cves` map + per-CVE `artifact`-style
provenance).

Hard checks (a violation aborts the build — nothing is guessed):
  * every entry has a status in {resolved, no_fix_commit, untraced};
  * `status == resolved`  ⇒ a fix commit, a source URL, a fixed release and at
    least one range, and `null_reason is None`;
  * `status != resolved`  ⇒ an empty range list and a non-empty `null_reason`;
  * every range is **upper bound only** (`end_excluding` and/or `line` +
    `end_excluding`); a lower bound (`start_including` / `start_excluding`) or
    an `eq` range aborts the build — the patch channel never pins a lower bound;
  * a code revision is never made up: `resolved` entries must carry a
    `fix_commits`/`fix_commit` value and a `fix_commit_source` URL;
  * every `resolved` entry carries a `provenance_kind` in {advisory_named,
    release_diff_located} (D-048); a `release_diff_located` entry must also carry
    the `trace_method` that located the commit.

Usage:  python3 experiments/patch/build_patch_ranges.py [--check]
        --check      verify the checked-in output is what the source produces (write nothing)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
SRC = HERE / "patch_traces.json"
OUT = REPO / "experiments" / "methods" / "data" / "patch_ranges.json"

STATUSES = ("resolved", "no_fix_commit", "untraced")
PROVENANCE_KINDS = ("advisory_named", "release_diff_located")
FORBIDDEN_RANGE_KEYS = ("start_including", "start_excluding", "eq", "op")


def validate(entry_key: str, entry: dict) -> None:
    status = entry.get("status")
    if status not in STATUSES:
        raise SystemExit(f"{entry_key}: status {status!r} not in {STATUSES}")
    ranges = entry.get("ranges") or []
    for rng in ranges:
        bad = [k for k in FORBIDDEN_RANGE_KEYS if k in rng]
        if bad:
            raise SystemExit(f"{entry_key}: range {rng} pins a lower bound/exact value ({bad}) — patch ranges are upper-bound only")
        if "end_excluding" not in rng:
            raise SystemExit(f"{entry_key}: range {rng} has no end_excluding")
    if status == "resolved":
        if not (entry.get("fix_commits") or entry.get("fix_commit")):
            raise SystemExit(f"{entry_key}: resolved without a fix commit")
        if not (entry.get("fix_commit_source") or "").startswith("http"):
            raise SystemExit(f"{entry_key}: resolved without a public fix_commit_source URL")
        if not entry.get("fixed_release"):
            raise SystemExit(f"{entry_key}: resolved without a fixed_release")
        if not ranges:
            raise SystemExit(f"{entry_key}: resolved with an empty range list")
        if entry.get("null_reason"):
            raise SystemExit(f"{entry_key}: resolved with a null_reason")
        if entry.get("provenance_kind") not in PROVENANCE_KINDS:
            raise SystemExit(f"{entry_key}: resolved with provenance_kind {entry.get('provenance_kind')!r} not in {PROVENANCE_KINDS}")
        if entry["provenance_kind"] == "release_diff_located" and not entry.get("trace_method"):
            raise SystemExit(f"{entry_key}: release_diff_located without the trace_method that located the commit")
    else:
        if ranges:
            raise SystemExit(f"{entry_key}: {status} but ranges is non-empty")
        if not entry.get("null_reason"):
            raise SystemExit(f"{entry_key}: {status} without a null_reason")


def build() -> dict:
    src = json.loads(SRC.read_text(encoding="utf-8"))
    traces = src["cves"]
    for key, entry in traces.items():
        validate(key, entry)

    cves = {}
    for key in sorted(traces):
        e = traces[key]
        cves[key] = {
            "artifact": f"experiments/patch/patch_traces.json#{key}",
            "product": e.get("product"),
            "status": e["status"],
            "provenance_kind": e.get("provenance_kind"),
            "fix_commit": e.get("fix_commit"),
            "fix_commits": e.get("fix_commits"),
            "fix_commit_source": e.get("fix_commit_source"),
            "fix_commit_source_kind": e.get("fix_commit_source_kind"),
            "advisory_artifact_url": e.get("advisory_artifact_url"),
            "repo": e.get("repo"),
            "fixed_release": e.get("fixed_release"),
            "fixed_releases_by_line": e.get("fixed_releases_by_line"),
            "trace_method": e.get("trace_method"),
            "trace_evidence": e.get("trace_evidence") or [],
            "ranges": e.get("ranges") or [],
            "extraction_kind": e.get("extraction_kind", "fix_commit_to_release"),
            "null_reason": e.get("null_reason"),
            "scope_note": e.get("scope_note"),
        }

    counts = {s: sum(1 for v in cves.values() if v["status"] == s) for s in STATUSES}
    by_provenance = {k: sum(1 for v in cves.values() if v.get("provenance_kind") == k) for k in PROVENANCE_KINDS}
    # No volatile timestamp in the output: the frozen input must hash identically
    # on every rebuild (the trace date lives in `recorded_at_utc`).
    return {
        "generated_by": "experiments/patch/build_patch_ranges.py (from experiments/patch/patch_traces.json; offline, deterministic — no network, no git/SVN at build time)",
        "recorded_at_utc": src.get("_recorded"),
        "policy": src.get("policy"),
        "coverage": {
            "n_cves": len(cves),
            "resolved": counts["resolved"],
            "no_fix_commit": counts["no_fix_commit"],
            "untraced": counts["untraced"],
            "by_provenance": by_provenance,
        },
        "cves": cves,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="verify the checked-in output; write nothing")
    args = ap.parse_args(argv)

    doc = build()
    text = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        strip = lambda s: json.loads(s) if s.strip() else None  # noqa: E731
        if strip(current) != strip(text):
            print(f"MISMATCH: {OUT} is not what {SRC} produces", file=sys.stderr)
            return 1
        print(f"OK — {OUT.relative_to(REPO)} matches {SRC.relative_to(REPO)} "
              f"(sha256 {hashlib.sha256(text.encode()).hexdigest()})")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8")
    print(json.dumps(doc["coverage"], indent=1))
    print(f"wrote {OUT.relative_to(REPO)} (sha256 {hashlib.sha256(text.encode()).hexdigest()}, {len(text)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
