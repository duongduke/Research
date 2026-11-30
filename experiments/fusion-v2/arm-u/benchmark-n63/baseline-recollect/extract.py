#!/usr/bin/env python3
"""extract.py — re-extract the fresh captures with the **existing** extractors.

The extractor code is not re-implemented here.  This module calls the frozen
``experiments/methods/build_inputs.py``:

* ``VERIFIED_EXTRACTORS[(cve, probe)]`` — the regex/kind/product spec,
* ``build_inputs._extract``  — regex search + matched line + marker-scoped body,
* ``build_inputs._observation`` — the per-``value_kind`` predicate handler
  (``version`` / ``family`` / ``rest_routes`` / ``rest_route_presence`` /
  ``form_markers`` / ``php8`` / ``fixture_asset`` / ``negative_version`` /
  ``fixture_route_exists`` / ``redirect_off_login`` / ``config_disclosure`` /
  ``empty_body_200``),
* ``build_inputs._shared_extraction`` — the R4 rule (one response, two conditions).

The only thing that changes is where the text comes from: the fresh capture
instead of the frozen artifact.  ``_observation`` stamps ``artifact_ref`` from
``build_inputs.ARTIFACTS``; that mapping is overlaid (and restored) so every
record's provenance points at the fresh capture, never at a frozen file.

No evidence is invented: a probe that ran but whose regex does not match is
recorded ``ran_no_evidence`` and its condition contributes ``Unknown`` (the G7
gate already treats a missing observation that way).

Completeness of a measurement projection (D-089 §3)
---------------------------------------------------
The ``response_bytes`` dialect (CVE-2023-6553) is handed the transport sidecar
(``<capture>.meta.json``: ``complete`` / ``received_bytes`` /
``declared_content_length`` / ``incomplete_reason``).  :func:`projection.response_framing`
accepts only a complete, self-consistent read; an incomplete capture
(``complete=false``, ``received 0 of declared 63``), a missing ``Content-Length``
or a contradictory sidecar yields **no annotation**, the probe is
``ran_no_evidence`` and the condition stays ``Unknown`` with the capture reference
and the framing reason recorded.  A truncated read is never an empty-body
success.
"""

from __future__ import annotations

import contextlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

import sys

HERE = Path(__file__).resolve().parent
FUSION_ROOT = HERE.parents[2]
REPO = FUSION_ROOT.parents[1]
METHODS_DIR = REPO / "experiments" / "methods"
for _path in (REPO, FUSION_ROOT, METHODS_DIR, HERE):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import build_inputs  # noqa: E402
import projection as projection_mod  # noqa: E402


class ExtractionError(RuntimeError):
    """The fresh evidence cannot be mapped onto the frozen extractor contract."""


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextlib.contextmanager
def _artifacts_overlay(rel_path: str):
    """Point ``build_inputs.ARTIFACTS`` at the fresh capture for one call, then restore."""
    original = build_inputs.ARTIFACTS
    build_inputs.ARTIFACTS = {rel_path: rel_path}
    try:
        yield rel_path
    finally:
        build_inputs.ARTIFACTS = original
        if build_inputs.ARTIFACTS is not original:  # pragma: no cover - defensive
            raise ExtractionError("build_inputs.ARTIFACTS was not restored after extraction")


def _conditions(mapping: dict, cve_id: str) -> dict:
    return (((mapping.get(cve_id) or {}).get("reference") or {}).get("conditions")) or {}


def _request_for_probe(acq_case: dict, probe_id: str) -> Optional[dict]:
    for entry in acq_case.get("steps") or []:
        if probe_id in (entry.get("probe_ids") or []):
            return entry
    return None


def extract_case(case: dict, recipe_case: dict, acq_case: dict, *, mapping: dict,
                 out_root: Path) -> tuple:
    """Extract one case -> (observations entry, per-probe report entry)."""
    cve_id = case["cve_id"]
    conds = _conditions(mapping, cve_id)
    observations: List[dict] = []
    unobserved: List[dict] = []
    probe_report: List[dict] = []

    for step in recipe_case.get("steps") or []:
        probe_id = step["probe_id"]
        cond = step["condition_id"]
        cond_kind = (conds.get(cond) or {}).get("kind")
        spec = build_inputs.VERIFIED_EXTRACTORS.get((cve_id, probe_id))
        if spec is None:
            raise ExtractionError(f"{cve_id}/{probe_id}: no frozen extractor spec "
                                  "(recipe must not plan a probe without one)")
        request = _request_for_probe(acq_case, probe_id)
        if request is None or request.get("status") != "ran":
            reason = (request or {}).get("reason") or "not_run: no acquisition record"
            unobserved.append(build_inputs._unobserved(probe_id, cond, cond_kind, "verified",
                                                       f"re-collection did not run this probe ({reason})"))
            probe_report.append({"probe_id": probe_id, "condition_id": cond,
                                 "status": "not_run", "reason": reason})
            for extra in step.get("also_maps_to") or []:
                unobserved.append(build_inputs._unobserved(
                    probe_id, extra, (conds.get(extra) or {}).get("kind"), "verified",
                    f"re-collection did not run this probe ({reason})"))
            continue

        capture_rel = request["capture"]
        capture_path = Path(out_root) / capture_rel
        text = capture_path.read_text(encoding="utf-8", errors="replace")
        view = projection_mod.parse_response(text)
        meta_path = capture_path.with_suffix(".meta.json")
        meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else {}
        # D-089 §3: the transport sidecar (complete / received / declared) decides
        # whether a byte-count projection may be trusted.  A missing sidecar is
        # "framing metadata missing", never "0 bytes = valid empty body".
        projection = projection_mod.apply(step.get("capture_dialect"), view,
                                          meta.get("received_bytes"), framing=meta)
        extraction_text = projection_mod.extraction_text(view, projection)

        line, value, body = build_inputs._extract(spec, extraction_text, None, None)
        projection_block = None
        if projection is not None:
            projection_block = {
                "projection_id": projection.projection_id,
                "rule": projection.rule,
                "lines": projection.lines,
                "matched": projection.matched,
                "detail": projection.detail,
            }
        if line is None:
            if projection is not None and not projection.matched:
                reason = (f"ran but no evidence: annotation omitted "
                          f"({projection.detail.get('reason') or 'wire token absent'}) for "
                          f"{spec['regex']!r} ({capture_rel}); predicate stays Unknown")
            else:
                reason = (f"ran but no evidence: pattern not found in the capture for "
                          f"{spec['regex']!r} ({capture_rel}); predicate stays Unknown")
            unobserved_entry = build_inputs._unobserved(probe_id, cond, cond_kind, "verified", reason)
            # keep the raw reference (and the framing facts) next to the reason
            unobserved_entry["capture"] = capture_rel
            if projection_block is not None:
                unobserved_entry["capture_projection"] = projection_block
            unobserved.append(unobserved_entry)
            for extra in step.get("also_maps_to") or []:
                extra_entry = build_inputs._unobserved(
                    probe_id, extra, (conds.get(extra) or {}).get("kind"), "verified", reason)
                extra_entry["capture"] = capture_rel
                if projection_block is not None:
                    extra_entry["capture_projection"] = projection_block
                unobserved.append(extra_entry)
            probe_report.append({"probe_id": probe_id, "condition_id": cond,
                                 "status": "ran_no_evidence", "reason": reason,
                                 "capture": capture_rel, "extraction_rule": spec["regex"],
                                 "capture_projection": projection_block})
            continue

        with _artifacts_overlay(capture_rel):
            rec = build_inputs._observation(
                {"case_id": case["case_id"]}, {"id": probe_id}, cond, cond_kind, spec,
                value, line, capture_rel, None, body,
            )
        rec["capture_projection"] = projection_block
        rec["capture_dialect"] = step.get("capture_dialect") or "wire"
        rec["http_status"] = request.get("http_status")
        rec["received_bytes"] = request.get("received_bytes")
        observations.append(rec)
        for extra in step.get("also_maps_to") or []:
            extra_kind = (conds.get(extra) or {}).get("kind")
            observations.append(build_inputs._shared_extraction(rec, extra, extra_kind))
        probe_report.append({
            "probe_id": probe_id, "condition_id": cond, "status": "ran",
            "capture": capture_rel, "extraction_rule": spec["regex"],
            "value_kind": spec["kind"], "artifact_line": line, "value": value,
            "version": rec.get("version"), "version_status": rec.get("version_status"),
            "predicate_value": rec.get("predicate_value"),
            "capture_projection": projection_block,
        })

    n_extracted = len(observations)
    n_no_evidence = sum(1 for p in probe_report if p["status"] == "ran_no_evidence")
    n_ran = sum(1 for p in probe_report if p["status"] in ("ran", "ran_no_evidence"))
    n_not_run = sum(1 for p in probe_report if p["status"] == "not_run")
    if n_extracted:
        status = "ran"
    elif n_ran:
        status = "ran_no_evidence"
    else:
        status = "not_run"
    entry = {
        "cve_id": cve_id,
        # provenance only: the token names the deployment, it carries no release identity
        "artifact_state_key": f"ingress-{case['token']}",
        "observations": observations,
        "unobserved": unobserved,
    }
    report = {
        "case_id": case["case_id"],
        "token": case["token"],
        "cve_id": cve_id,
        "app_group": case["app_group"],
        "status": status,
        "n_probe_steps": len(probe_report),
        "n_extracted_observations": n_extracted,
        "n_ran_no_evidence": n_no_evidence,
        "n_not_run": n_not_run,
        "probes": probe_report,
    }
    return entry, report


def build_observations(cohort: dict, recipe: dict, acquisition: dict, *, mapping: dict,
                       out_root: Path) -> tuple:
    """Extract every case -> (fresh observations document, extraction report)."""
    cases_out: Dict[str, dict] = {}
    report_cases: Dict[str, dict] = {}
    for case in cohort["cases"]:
        case_id = case["case_id"]
        recipe_case = recipe["cases"].get(case_id) or {}
        acq_case = (acquisition.get("cases") or {}).get(case_id) or {}
        entry, report = extract_case(case, recipe_case, acq_case, mapping=mapping, out_root=out_root)
        cases_out[case_id] = entry
        report_cases[case_id] = report

    counts = {
        "cases": len(cases_out),
        "cases_ran": sum(1 for r in report_cases.values() if r["status"] == "ran"),
        "cases_ran_no_evidence": sum(1 for r in report_cases.values() if r["status"] == "ran_no_evidence"),
        "cases_not_run": sum(1 for r in report_cases.values() if r["status"] == "not_run"),
        "accepted_observations": sum(len(c["observations"]) for c in cases_out.values()),
        "probe_steps": sum(r["n_probe_steps"] for r in report_cases.values()),
        "probe_steps_ran_no_evidence": sum(r["n_ran_no_evidence"] for r in report_cases.values()),
        "probe_steps_not_run": sum(r["n_not_run"] for r in report_cases.values()),
    }
    doc = {
        "schema": "rq-c1/n63-baseline-observations-recollect/1",
        "generated_at_utc": now_utc(),
        "generated_by": "experiments/fusion-v2/arm-u/benchmark-n63/baseline-recollect/extract.py",
        "policy": {
            "source": "fresh HTTP captures acquired through the shared ingress during this run",
            "extraction": "experiments/methods/build_inputs.py VERIFIED_EXTRACTORS (unchanged); "
                          "capture projections re-derive the annotation line from the wire response only",
            "shared_response": "a probe whose single response maps to several conditions emits one record "
                               "per condition from the same extraction (R4)",
            "unknown_on_missing": "ran but no evidence -> no value; the condition stays Unknown (G7)",
            "excluded_sources": ["PoC/exploit logs", "database state dumps", "dpkg -l / installed-package "
                                 "metadata", "image digests", "tarball sha256", "cases.json build/version",
                                 "ground-truth labels"],
            "not_ground_truth": "method input (observed evidence), not ground truth",
        },
        "counts": counts,
        "cases": cases_out,
    }
    report = {
        "schema": "rq-c1/n63-baseline-extraction-report/1",
        "generated_at_utc": now_utc(),
        "counts": counts,
        "cases": report_cases,
    }
    return doc, report
