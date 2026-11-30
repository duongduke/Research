#!/usr/bin/env python3
"""Extract the d095b generation-funnel inputs from the SAVED raw reports (OFFLINE).

D-097 §1 has to be re-verified against what the d095b run actually produced, not
against a hand-typed table.  This script reads the saved
``assess-report.json`` files of ``n63-final-d095b-2026-11-17/phase2-v2/v2-on/runs``
(read-only) and writes a small fixture that keeps **only** the fields the funnel
classifier reads:

* ``cve_id`` / ``catalog_status`` / ``generation_enabled``;
* the ``draft_research`` record (state, reasons, ``source_sufficient``, the two
  counters and every attempt's ``kind`` / ``state`` / ``parse_state`` /
  ``schema_errors`` / ``provider_error[_kind]``);
* the ``draft`` gate verdict/reasons, the admission state and the dispatch flags.

It deliberately drops model prose, prompt text, capture bytes and every label, so
the fixture carries no ground truth and no target-specific value.

Usage::

    python3 d097_extract_d095b_funnel_inputs.py [--raw <runs dir>] [--out <json>]
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
FUSION_ROOT = HERE.parents[2]
DEFAULT_RAW = (FUSION_ROOT / "arm-u" / "benchmark-n63" / "n63-final-d095b-2026-11-17"
               / "phase2-v2" / "v2-on" / "runs")
DEFAULT_OUT = FUSION_ROOT / "tests" / "fixtures" / "d097" / "d095b-generation-funnel-inputs.json"

_ATTEMPT_KEYS = ("attempt", "kind", "state", "parse_state", "schema_errors",
                 "provider_error", "provider_error_kind", "output_error")


def _attempts(research: dict) -> list:
    attempts = research.get("draft_attempts") or (research.get("provenance") or {}).get("attempts") or []
    return [{key: item.get(key) for key in _ATTEMPT_KEYS if item.get(key) is not None}
            for item in attempts if isinstance(item, dict)]


def extract(raw: Path) -> dict:
    rows = []
    for path in sorted(Path(raw).glob("*/assess-report.json")):
        data = path.read_bytes()
        report = json.loads(data.decode("utf-8"))
        funnel = report.get("generation_funnel") or {}
        if not funnel.get("applies"):
            continue  # the extraction is about the `missing` branch only
        research = report.get("draft_research") or {}
        provenance = research.get("provenance") or {}
        trace = report.get("nuclei_trace") or {}
        rows.append({
            "token": path.parent.name,
            "cve_id": report.get("cve_id"),
            "catalog_status": funnel.get("catalog_status"),
            "generation_enabled": funnel.get("generation_enabled"),
            "source_report": str(path.relative_to(FUSION_ROOT)),
            "source_report_sha256": hashlib.sha256(data).hexdigest(),
            "draft_research": {
                "state": research.get("state"),
                "reasons": list(research.get("reasons") or []),
                "source_sufficient": research.get("source_sufficient",
                                                  provenance.get("source_sufficient")),
                "schema_repairs": research.get("schema_repairs",
                                               provenance.get("schema_repairs", 0)),
                "transport_retries": research.get("transport_retries",
                                                  provenance.get("transport_retries", 0)),
                "provider_error": provenance.get("provider_error"),
                "draft_attempts": _attempts(research),
            },
            "gate": {
                "verdict": ((trace.get("draft") or {}).get("gate") or {}).get("verdict"),
                "reasons": ((trace.get("draft") or {}).get("gate") or {}).get("reasons") or [],
            },
            "admission": (trace.get("admission") or {}).get("state"),
            "dispatched": bool((trace.get("called") or {}).get("dispatched")),
            "called": bool((trace.get("called") or {}).get("called")),
            "d095b_terminal_state": funnel.get("terminal_state"),
        })
    return {
        "artifact": "d095b generation-funnel inputs (D-097 §1 re-verification)",
        "raw_runs": str(Path(raw).relative_to(FUSION_ROOT)),
        "note": ("extracted read-only from the saved d095b assess reports; model prose, prompt "
                 "text, capture bytes and labels are excluded"),
        "n_rows": len(rows),
        "rows": rows,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw", default=str(DEFAULT_RAW))
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    args = parser.parse_args(argv)
    payload = extract(Path(args.raw))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {out} ({payload['n_rows']} rows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
