#!/usr/bin/env python3
"""Aggregate the D-087 §4 generation funnels of one Fusion v2 campaign (OFFLINE).

Reads ``assess-report.json`` under a runs directory (default
``../fusion-v2-live/runs/`` for the N=63 campaign) and produces a *deterministic*
per-CVE + cohort breakdown of the ``generation_funnel`` block each report already
carries:

* per CVE: number of assessments, catalog statuses, terminal-state counts (every
  stable terminal key present, 0 when never reached), stage counts, the D-097
  output-class counts (``draft_emitted`` / ``model_declined`` / ``provider_error``
  / ``grammar_error``) and the provider-error kinds, reason tags;
* whole cohort: the same counts over every assessment in the input set.

D-097 §1: a JSON ``state=pending`` envelope is **``model_declined``**, never a
draft and never an old ``output_valid``.  The stage/terminal names come from
``runtime.generation_funnel`` (schema ``generation-funnel-2``); ``LEGACY_ALIASES``
only maps a pre-D-097 report onto the new names for reading.

The script is **read-only with respect to every trace/config/frozen result**: the
only file it writes is its own output (``--out``).  A report without a
``generation_funnel`` block is listed (``reports_without_funnel``) instead of
being silently counted as a zero.

Usage:
    python3 aggregate_generation_funnel.py
    python3 aggregate_generation_funnel.py --runs <dir> --out <file> [--tsv <file>]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FUSION_ROOT = HERE.parents[2]
if str(FUSION_ROOT) not in sys.path:
    sys.path.insert(0, str(FUSION_ROOT))

from runtime.generation_funnel import (  # noqa: E402  (path set above)
    REASON_TAGS,
    TERMINALS,
    aggregate_funnels,
)

DEFAULT_RUNS = FUSION_ROOT / "arm-u" / "benchmark-n63" / "fusion-v2-live" / "runs"
DEFAULT_OUT = HERE / "generation-funnel-cohort.json"
DEFAULT_TSV = HERE / "generation-funnel-cohort.tsv"


def discover_reports(root: Path) -> list:
    """Every ``assess-report.json`` one level below ``root`` (or ``root`` itself)."""
    root = Path(root)
    if root.is_file():
        return [root]
    if not root.is_dir():
        return []
    found = set(root.glob("assess-report.json"))
    found.update(root.glob("*/assess-report.json"))
    return sorted(found)


def load_funnels(paths) -> tuple:
    """``(funnels, without_funnel, invalid)`` — never raises on a bad report."""
    funnels, without, invalid = [], [], []
    for path in paths:
        try:
            report = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            invalid.append({"path": str(path), "error": f"{type(exc).__name__}: {exc}"})
            continue
        funnel = report.get("generation_funnel") if isinstance(report, dict) else None
        if not isinstance(funnel, dict):
            without.append(str(path))
            continue
        funnels.append(funnel)
    return funnels, without, invalid


def tsv_rows(aggregate: dict) -> str:
    columns = ["cve_id", "n_assessments", "n_missing_catalog", "catalog_statuses"]
    columns += list(TERMINALS) + ["reason_tags"]
    columns += [f"out:{name}" for name in output_classes(aggregate)]
    columns += ["provider_error_kinds"]
    lines = ["\t".join(columns)]
    for cve, bucket in (aggregate.get("per_cve") or {}).items():
        row = [
            cve,
            bucket.get("n_assessments", 0),
            bucket.get("n_missing_catalog", 0),
            ",".join(f"{key}:{value}"
                     for key, value in sorted((bucket.get("catalog_statuses") or {}).items())),
        ]
        row += [str((bucket.get("terminal_counts") or {}).get(name, 0)) for name in TERMINALS]
        row.append(",".join(f"{key}:{value}"
                            for key, value in sorted((bucket.get("reason_tag_counts") or {}).items())))
        row += [str((bucket.get("output_class_counts") or {}).get(name, 0))
                for name in output_classes(aggregate)]
        row.append(",".join(f"{key}:{value}"
                            for key, value in sorted(
                                (bucket.get("provider_error_kind_counts") or {}).items())))
        lines.append("\t".join(str(item) for item in row))
    return "\n".join(lines) + "\n"


def output_classes(aggregate: dict) -> list:
    """The D-097 output classes present in the aggregate (stable order)."""
    declared = list(aggregate.get("output_classes") or [])
    return declared or ["draft_emitted", "model_declined", "provider_error", "grammar_error"]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--runs", default=str(DEFAULT_RUNS),
                        help=f"runs directory or one assess-report.json (default {DEFAULT_RUNS})")
    parser.add_argument("--out", default=str(DEFAULT_OUT),
                        help=f"aggregate JSON output (default {DEFAULT_OUT})")
    parser.add_argument("--tsv", default=None,
                        help=f"optional TSV output (e.g. {DEFAULT_TSV})")
    parser.add_argument("--cohort", default=None, help="cohort label recorded in the output")
    parser.add_argument("--dry-run", action="store_true", help="print only; write nothing")
    args = parser.parse_args(argv)

    paths = discover_reports(Path(args.runs))
    funnels, without, invalid = load_funnels(paths)
    payload = aggregate_funnels(funnels, cohort_label=args.cohort or Path(args.runs).name)
    payload.update({
        "generated_by": "offline-review/aggregate_generation_funnel.py (read-only inputs)",
        "source": str(Path(args.runs)),
        "n_reports_found": len(paths),
        "n_reports_with_funnel": len(funnels),
        "reports_without_funnel": without,
        "invalid_reports": invalid,
        "reason_tags_known": list(REASON_TAGS),
    })

    text = json.dumps(payload, indent=1, ensure_ascii=False, sort_keys=True)
    if not args.dry_run:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
        if args.tsv:
            tsv = Path(args.tsv)
            tsv.parent.mkdir(parents=True, exist_ok=True)
            tsv.write_text(tsv_rows(payload), encoding="utf-8")
    print(text)
    return 0 if funnels else 1


if __name__ == "__main__":
    sys.exit(main())
