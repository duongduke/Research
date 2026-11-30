#!/usr/bin/env python3
"""Attribution table for the 7 delta cases of the D-069 campaign (D-070 task 1).

Read-only over the frozen campaign artifacts.  For every (case x replicate) it
collects, straight from the run bundle, the evidence chain

    raw capture -> excerpt -> claim -> verifier acceptance -> conclusion

and classifies the defect that made the live run lose a verdict that fusion v1
reached offline.  The classification uses **only** facts recorded in the bundle:

``transport-incomplete``
    ``provenance.failures[].reason`` contains ``IncompleteRead`` (and no raw
    capture exists for that check, because the transport raised before the
    adapter could write it).
``redirect-block``
    ``provenance.blocked_hops[]`` has a 3xx hop for that check that was refused
    by scope control.
``excerpt-truncation``
    the check's excerpt carries the truncation marker **and** the check's
    contract matches the *raw response text* but not the excerpt — i.e. the
    signal was in the raw and the view dropped it.
``model-output-length``
    a provider attempt for that case reports ``finish_reason='length'``.
``planner-stop-error``
    ``stop_reason == 'planner-stop-error'``.
``other``
    an errored run whose stop reason is none of the above (recorded verbatim).

No ground truth, label or reference verdict is read; nothing is inferred that the
bundle does not record.  Outputs:

    campaign-2026-11-03/attribution-7delta-2026-11-03.json
    campaign-2026-11-03/attribution-7delta-2026-11-03.md

Usage::

    python3 build_attribution_7delta.py            # write both files
    python3 build_attribution_7delta.py --check    # compare, write nothing
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
CASES_JSON = REPO / "experiments" / "methods" / "data" / "cases.json"
#: The live contract that was in force during the D-069 campaign (v3).  v4 only
#: adds the per-check ``redirect`` flag, so verdicts are identical, but the
#: analysis stays faithful to the version that ran.
LIVE_CONTRACTS_V3 = HERE / "config" / "evidence-contracts-live-v3.json"
RUNS_DIR = HERE / "runs"
CAMPAIGN_DIR = HERE / "campaign-2026-11-03"
CASE_TABLE = CAMPAIGN_DIR / "case-table.csv"

OUT_JSON = CAMPAIGN_DIR / "attribution-7delta-2026-11-03.json"
OUT_MD = CAMPAIGN_DIR / "attribution-7delta-2026-11-03.md"

VERSION = "fusion-v2/attribution-7delta-1"
REPLICATES = (1, 2, 3)
TRUNCATION_MARKER = "...[excerpt truncated]"

DELTA_CASES = [
    "CVE-2021-24917__vuln",
    "CVE-2022-21661__vuln",
    "CVE-2022-21661__fixed",
    "CVE-2023-2745__fixed",
    "CVE-2023-3460__vuln",
    "CVE-2023-6553__1_3_7_active",
    "CVE-2023-6553__1_3_7_inactive",
]

#: The classification already stated in the D-070 spec §0 (from replicate 1).
SPEC_0 = {
    "CVE-2021-24917__vuln": "redirect-block",
    "CVE-2022-21661__vuln": "excerpt-truncation",
    "CVE-2022-21661__fixed": "excerpt-truncation",
    "CVE-2023-2745__fixed": "excerpt-truncation",
    "CVE-2023-3460__vuln": "excerpt-truncation",
    "CVE-2023-6553__1_3_7_active": "transport-incomplete",
    "CVE-2023-6553__1_3_7_inactive": "transport-incomplete",
}

DEFECT_ORDER = [
    "transport-incomplete",
    "redirect-block",
    "excerpt-truncation",
    "model-output-length",
    "planner-stop-error",
    "other",
]

#: Defects that explain a lost verdict (the others degrade run_status only).
VERDICT_DEFECTS = ("transport-incomplete", "redirect-block", "excerpt-truncation")


# --------------------------------------------------------------------------- #
# imports from the runtime (read-only helpers)
# --------------------------------------------------------------------------- #
def _import_runtime():
    for path in (HERE, REPO / "experiments" / "methods"):
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))
    from adapters.benchmark import OpaqueBridge  # noqa: WPS433
    from adapters.live import _pattern_literals  # noqa: WPS433
    from rules.verifier import _contract_verdict  # noqa: WPS433

    return OpaqueBridge, _pattern_literals, _contract_verdict


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _raw_response_text(raw_path: Path):
    raw = raw_path.read_text(encoding="utf-8", errors="replace")
    _, separator, response = raw.partition("--- response ---\n")
    return response if separator else None


def _response_start_offset(raw_path: Path) -> int:
    raw = raw_path.read_bytes()
    marker = b"--- response ---\n"
    found = raw.find(marker)
    return 0 if found < 0 else found + len(marker)


def _contract_verdict_on_raw(raw_response: str, contract: dict, verdict_fn) -> dict:
    return verdict_fn(raw_response, contract)


def _signal_offset(raw_response: str, contract: dict, verdict: dict, excerpt: str,
                   literals_fn) -> tuple:
    """``(token, byte_offset)`` of the first contract signal the excerpt dropped."""
    extract = contract.get("extract") or {}
    if verdict.get("extracted"):
        group = int(extract.get("group") or 1)
        for pattern in extract.get("patterns") or []:
            match = re.search(pattern, raw_response, re.MULTILINE)
            if not match:
                continue
            try:
                start = match.start(group)
            except IndexError:
                start = match.start(0)
            return match.group(group), len(raw_response[:start].encode("utf-8"))
    # no extractor: use the first true_when literal that the excerpt lost
    true_when = (contract.get("true_when") or {}).get("pattern") or ""
    for literal in literals_fn(true_when):
        if literal in raw_response and literal not in excerpt:
            offset = raw_response.find(literal)
            return literal, len(raw_response[:offset].encode("utf-8"))
    return None, None


def _run_dir_for(assessment_id: str, replicate: int):
    for candidate in sorted(RUNS_DIR.glob(f"bench-r{replicate}-*")):
        report = candidate / "live-report.json"
        if not report.exists():
            continue
        for case in _load_json(report)["cases"]:
            if case["assessment_id"] == assessment_id:
                return candidate, case
    return None, None


def _case_table() -> dict:
    rows = {}
    with CASE_TABLE.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            rows[row["case_id"]] = row
    return rows


def _batch_of(run_dir: Path) -> str:
    return run_dir.name.split("-", 2)[-1]


# --------------------------------------------------------------------------- #
# extraction
# --------------------------------------------------------------------------- #
def extract_entry(case_id, replicate, run_dir, case, assessment_id, *, contracts,
                  verdict_fn, literals_fn, raw_manifest):
    ledger = [json.loads(line) for line in (run_dir / "ledger.jsonl").read_text(
        encoding="utf-8").splitlines() if line.strip()]
    records = [r for r in ledger if r.get("assessment_id") == assessment_id]
    provenance = _load_json(run_dir / "provenance.json")
    failures = [f for f in provenance.get("failures") or []
                if f.get("assessment_id") == assessment_id]
    blocked = [b for b in provenance.get("blocked_hops") or []
               if b.get("assessment_id") == assessment_id]

    observations = []
    defects = []
    defect_evidence = {}

    for record in records:
        if record["kind"] != "observation":
            continue
        payload = record["payload"]
        result = payload.get("result") or {}
        excerpt = result.get("excerpt") or ""
        check_id = payload.get("check_id")
        raw_ref = (payload.get("artifact_refs") or [None])[0]
        truncated = TRUNCATION_MARKER in excerpt
        entry = {
            "check_id": check_id,
            "execution_status": payload.get("execution_status"),
            "excerpt_bytes": len(excerpt.encode("utf-8")),
            "truncated": truncated,
            "artifact_sha256": result.get("artifact_sha256")
            or (payload.get("artifact_hashes") or [None])[0],
            "condition_id": result.get("condition_id"),
        }
        if payload.get("execution_status") != "ok":
            entry["reason"] = result.get("reason")
        observations.append(entry)

        if not truncated or not raw_ref:
            continue
        contract = contracts.get(check_id)
        # artifact_refs are absolute paths on the lab VM; the same file lives under
        # this run's raw/ directory in the workspace copy of the bundle.
        raw_path = run_dir / "raw" / assessment_id / Path(raw_ref).name
        if not contract or not raw_path.exists():
            continue
        raw_response = _raw_response_text(raw_path)
        if not raw_response:
            continue
        raw_verdict = _contract_verdict_on_raw(raw_response, contract, verdict_fn)
        excerpt_verdict = verdict_fn(excerpt, contract)
        if not raw_verdict["true_match"] or excerpt_verdict["true_match"]:
            continue
        token, token_offset = _signal_offset(raw_response, contract, raw_verdict,
                                             excerpt, literals_fn)
        raw_file_offset = (_response_start_offset(raw_path) + token_offset
                           if token_offset is not None else None)
        defects.append("excerpt-truncation")
        defect_evidence.setdefault("excerpt-truncation", []).append({
            "check_id": check_id,
            "signal": token,
            "signal_response_byte_offset": token_offset,
            "signal_raw_file_byte_offset": raw_file_offset,
            "excerpt_truncated": True,
            "excerpt_bytes": entry["excerpt_bytes"],
            "raw_response_bytes": len(raw_response.encode("utf-8")),
            "contract_true_when_matches_raw": True,
            "contract_true_when_matches_excerpt": False,
            "raw_artifact_sha256": entry["artifact_sha256"],
        })

    claims = []
    for record in records:
        if record["kind"] != "claim":
            continue
        payload = record["payload"]
        claim = {
            "assertion_id": payload.get("assertion_id"),
            "value": payload.get("value"),
            "version": payload.get("version"),
            "acceptance": payload.get("acceptance"),
        }
        if payload.get("acceptance") in ("rejected", "partial"):
            claim["reject_reason"] = payload.get("reject_reason") or payload.get("reason")
        claims.append(claim)

    # -- transport incomplete read ---------------------------------------- #
    for failure in failures:
        if "IncompleteRead" in str(failure.get("reason") or ""):
            if "transport-incomplete" not in defects:
                defects.append("transport-incomplete")
            check_id = failure.get("check_id")
            raw_capture = list((run_dir / "raw" / assessment_id).glob(f"{check_id}-*"))
            defect_evidence.setdefault("transport-incomplete", []).append({
                "check_id": check_id,
                "stage": failure.get("stage"),
                "reason": failure.get("reason"),
                "raw_capture_written": bool(raw_capture),
            })

    # -- redirect refused by scope control -------------------------------- #
    for hop in blocked:
        if "redirect-block" not in defects:
            defects.append("redirect-block")
        location = hop.get("location") or ""
        defect_evidence.setdefault("redirect-block", []).append({
            "check_id": hop.get("check_id"),
            "hop": hop.get("hop"),
            "status": hop.get("status"),
            "location": location,
            "reason": hop.get("reason"),
            "target_origin": hop.get("target_origin"),
            "target_origin_is_loopback": _is_loopback(hop.get("target_origin")),
            "raw_ref": hop.get("raw_ref"),
        })

    # -- provider output truncation --------------------------------------- #
    length_attempts = [
        {"role": attempt.get("role"), "attempt": attempt.get("attempt"),
         "finish_reason": attempt.get("finish_reason"),
         "error_kind": attempt.get("error_kind")}
        for attempt in ((case.get("api") or {}).get("attempts") or [])
        if attempt.get("finish_reason") == "length"
    ]
    if length_attempts:
        # A length-truncated attempt is only causal when the retry did not recover
        # it: the bundle records that as an ``invalid_model_output`` provider error
        # (the claim was rejected).  Otherwise the defect was detected and survived.
        recovered = not any(
            (error.get("kind") == "invalid_model_output")
            for error in case.get("provider_errors") or []
        )
        for attempt in length_attempts:
            attempt["recovered_by_retry"] = recovered
        defects.append("model-output-length")
        defect_evidence["model-output-length"] = length_attempts

    # -- planner stop ------------------------------------------------------ #
    if case.get("stop_reason") == "planner-stop-error":
        defects.append("planner-stop-error")

    # -- anything else that errored the run ------------------------------- #
    if case.get("run_status") == "error" and not (
        {"transport-incomplete", "redirect-block", "model-output-length",
         "planner-stop-error"} & set(defects)
    ):
        defects.append("other")
        defect_evidence["other"] = [{
            "stop_reason": case.get("stop_reason"),
            "run_status": case.get("run_status"),
            "provider_errors": [e.get("kind") for e in case.get("provider_errors") or []],
        }]

    ordered = [d for d in DEFECT_ORDER if d in defects]
    primary = next((d for d in ordered if d in VERDICT_DEFECTS), None) \
        or (ordered[0] if ordered else None)

    entry = {
        "case_id": case_id,
        "replicate": replicate,
        "batch": _batch_of(run_dir),
        "run_dir": str(run_dir.relative_to(HERE)),
        "assessment_id": assessment_id,
        "cve_id": case.get("cve_id"),
        "conclusion": {
            "B": case.get("B"),
            "P_i": case.get("P_i"),
            "prediction": case.get("prediction"),
            "run_status": case.get("run_status"),
            "stop_reason": case.get("stop_reason"),
            "n_requests": (case.get("n_requests")),
            "n_tasks": case.get("n_tasks"),
            "n_claims": case.get("n_claims"),
        },
        "observations": observations,
        "claims": claims,
        "defects": ordered,
        "primary_defect": primary,
        "defect_evidence": defect_evidence,
        "note": _note(case_id, case, ordered, primary, defect_evidence, claims),
    }
    return entry


def _is_loopback(origin) -> bool:
    if not isinstance(origin, str) or not origin:
        return False
    host = urlsplit(origin).hostname or ""
    return host in ("127.0.0.1", "localhost", "::1")


def _note(case_id, case, defects, primary, evidence, claims) -> str:
    """One sentence: raw -> excerpt -> claim/verifier -> conclusion."""
    prediction = case.get("prediction")
    status = case.get("run_status")
    stop = case.get("stop_reason")
    claim_bits = ", ".join(
        f"{c['assertion_id']}={c['value']}"
        + (f"({c['acceptance']})" if c["acceptance"] != "accepted" else "")
        for c in claims
    ) or "no claim"

    if primary == "excerpt-truncation":
        item = (evidence.get("excerpt-truncation") or [{}])[0]
        return (
            f"the raw capture of {item.get('check_id')} "
            f"({item.get('raw_response_bytes')} B of response text) contains the contract signal "
            f"{item.get('signal')!r} at raw-file byte {item.get('signal_raw_file_byte_offset')}, "
            f"but the {item.get('excerpt_bytes')}-byte excerpt stopped at the 8000-char head cut and "
            f"lost it, so the claim came out {claim_bits} -> prediction {prediction} "
            f"({status}/{stop})."
        )
    if primary == "transport-incomplete":
        item = (evidence.get("transport-incomplete") or [{}])[0]
        return (
            f"{item.get('check_id')} never produced a raw capture: the transport raised "
            f"{item.get('reason')}, so the observation was recorded as unavailable, the claim "
            f"became {claim_bits} -> prediction {prediction} ({status}/{stop})."
        )
    if primary == "redirect-block":
        item = (evidence.get("redirect-block") or [{}])[0]
        return (
            f"{item.get('check_id')} received HTTP {item.get('status')} with a Location to "
            f"{item.get('location')} (origin loopback={item.get('target_origin_is_loopback')}), the "
            f"hop was refused ({item.get('reason')}) and the 3xx was discarded, so the claim "
            f"became {claim_bits} -> prediction {prediction} ({status}/{stop})."
        )
    if primary == "planner-stop-error":
        return (
            f"no decisive evidence was collected because the coordinator stopped with "
            f"planner-stop-error while checks were still untried; claims {claim_bits} -> "
            f"prediction {prediction} ({status}/{stop})."
        )
    if primary == "model-output-length":
        item = (evidence.get("model-output-length") or [{}])[0]
        return (
            f"the {item.get('role')} call hit finish_reason=length (max_tokens cap), so the "
            f"claim was rejected as invalid model output; claims {claim_bits} -> prediction "
            f"{prediction} ({status}/{stop})."
        )
    if primary == "other":
        item = (evidence.get("other") or [{}])[0]
        return (
            f"the run ended {item.get('run_status')}/{item.get('stop_reason')} with no transport, "
            f"redirect or truncation defect recorded; claims {claim_bits} -> prediction "
            f"{prediction} ({status}/{stop})."
        )
    return (f"no defect recorded; claims {claim_bits} -> prediction {prediction} "
            f"({status}/{stop}).")


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def build(now: str) -> dict:
    OpaqueBridge, literals_fn, verdict_fn = _import_runtime()
    cases = _load_json(CASES_JSON)["cases"]
    bridge = OpaqueBridge(cases)
    contracts = _load_json(LIVE_CONTRACTS_V3)["checks"]
    table = _case_table()

    entries = []
    for case_id in DELTA_CASES:
        assessment_id = bridge.assessment_id(case_id)
        for replicate in REPLICATES:
            run_dir, case = _run_dir_for(assessment_id, replicate)
            if run_dir is None:
                raise SystemExit(f"missing run bundle for {case_id} replicate {replicate}")
            entry = extract_entry(
                case_id, replicate, run_dir, case, assessment_id,
                contracts=contracts, verdict_fn=verdict_fn, literals_fn=literals_fn,
                raw_manifest=None,
            )
            row = table.get(case_id) or {}
            entry["conclusion"]["case_table_prediction"] = row.get(f"r{replicate}_prediction")
            entry["conclusion"]["case_table_run_status"] = row.get(f"r{replicate}_run_status")
            entry["conclusion"]["case_table_stop_reason"] = row.get(f"r{replicate}_stop_reason")
            entries.append(entry)

    # -- cross-checks ----------------------------------------------------- #
    per_case = {}
    for entry in entries:
        per_case.setdefault(entry["case_id"], []).append(entry)

    consistency = []
    for case_id, items in per_case.items():
        by_rep = {item["replicate"]: item for item in items}
        primary = {rep: item["primary_defect"] for rep, item in by_rep.items()}
        signatures = {
            rep: {
                "prediction": item["conclusion"]["prediction"],
                "run_status": item["conclusion"]["run_status"],
                "stop_reason": item["conclusion"]["stop_reason"],
                "B": item["conclusion"]["B"],
                "P_i": item["conclusion"]["P_i"],
                "primary_defect": item["primary_defect"],
                "defects": item["defects"],
                "checks": [o["check_id"] for o in item["observations"]],
            }
            for rep, item in by_rep.items()
        }
        baseline = signatures[1]
        differences = {
            rep: {key: {"r1": baseline[key], f"r{rep}": sig[key]}
                  for key in sig if sig[key] != baseline[key]}
            for rep, sig in signatures.items() if rep != 1 and sig != baseline
        }
        consistency.append({
            "case_id": case_id,
            "primary_defect_by_replicate": {f"r{rep}": value for rep, value in primary.items()},
            "spec_section_0_defect": SPEC_0[case_id],
            "matches_spec_section_0": all(value == SPEC_0[case_id] for value in primary.values()),
            "differences_vs_replicate_1": differences,
        })

    summary = {
        "n_cases": len(per_case),
        "n_entries": len(entries),
        "primary_defect_counts": _count(
            entry["primary_defect"] for entry in entries
        ),
        "defect_counts_any": _count(
            defect for entry in entries for defect in entry["defects"]
        ),
        "all_primary_match_spec_section_0": all(
            item["matches_spec_section_0"] for item in consistency
        ),
        "cases_with_replicate_differences": [
            item["case_id"] for item in consistency if item["differences_vs_replicate_1"]
        ],
    }

    return {
        "version": VERSION,
        "generated_at_utc": now,
        "scope": {
            "campaign": "D-069 (2026-11-03), 3 replicates x 65 scored cases",
            "delta_cases": list(DELTA_CASES),
            "replicates": list(REPLICATES),
            "sources": [
                "experiments/fusion-v2/runs/bench-r<rep>-<batch>/{ledger.jsonl,"
                "live-report.json,provenance.json,raw-manifest.json,raw/}",
                "experiments/fusion-v2/campaign-2026-11-03/case-table.csv",
            ],
            "live_contract_used_for_verdicts": {
                "path": str(LIVE_CONTRACTS_V3.relative_to(HERE)),
                "sha256": _sha256(LIVE_CONTRACTS_V3),
                "note": "the v3 contract that was in force during the campaign; v4 only adds "
                        "the per-check redirect flag, so contract verdicts are identical",
            },
            "defect_taxonomy": DEFECT_ORDER,
            "primary_defect_rule": "the first of "
                                   f"{list(VERDICT_DEFECTS)} present, else the first recorded defect",
            "no_ground_truth_used": True,
            "note": "every classification cites a field recorded in the run bundle; nothing "
                    "is inferred from the label or from a reference verdict",
        },
        "summary": summary,
        "cross_check_spec_section_0": consistency,
        "entries": entries,
    }


def _count(values) -> dict:
    counts = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def render_markdown(document: dict) -> str:
    entries = document["entries"]
    by_case = {}
    for entry in entries:
        by_case.setdefault(entry["case_id"], {})[entry["replicate"]] = entry

    lines = [
        "# Attribution — 7 case delta (D-069 campaign, D-070 task 1)",
        "",
        f"- Version: `{document['version']}`",
        f"- Generated: {document['generated_at_utc']}",
        "- Source: `runs/bench-r<rep>-<batch>/` (ledger, live-report, provenance, raw) + "
        "`campaign-2026-11-03/case-table.csv`",
        f"- Live contract used for the contract verdicts: `{document['scope']['live_contract_used_for_verdicts']['path']}` "
        f"(`{document['scope']['live_contract_used_for_verdicts']['sha256'][:12]}…`)",
        "- No ground truth, label or reference verdict is used anywhere in this table.",
        "",
        "## 1. Case x replicate x defect",
        "",
        "| case_id | rep | batch | prediction | run_status | stop_reason | B | P_i | primary defect | all defects |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for case_id, reps in by_case.items():
        for replicate in REPLICATES:
            entry = reps[replicate]
            conclusion = entry["conclusion"]
            lines.append(
                f"| `{case_id}` | r{replicate} | {entry['batch']} | {conclusion['prediction']} | "
                f"{conclusion['run_status']} | {conclusion['stop_reason']} | {conclusion['B']} | "
                f"{conclusion['P_i']} | {entry['primary_defect']} | "
                f"{', '.join(entry['defects'])} |"
            )

    lines += [
        "",
        "## 2. Observations per case (check level)",
        "",
        "| case_id | rep | check_id | exec | excerpt B | truncated | condition | artifact sha256 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for case_id, reps in by_case.items():
        for replicate in REPLICATES:
            for observation in reps[replicate]["observations"]:
                lines.append(
                    f"| `{case_id}` | r{replicate} | `{observation['check_id']}` | "
                    f"{observation['execution_status']} | {observation['excerpt_bytes']} | "
                    f"{observation['truncated']} | `{observation['condition_id']}` | "
                    f"{('`' + str(observation['artifact_sha256'])[:12] + '…`') if observation['artifact_sha256'] else '—'} |"
                )

    lines += [
        "",
        "## 3. Claims per case",
        "",
        "| case_id | rep | assertion | value | version | acceptance | reject reason |",
        "|---|---|---|---|---|---|---|",
    ]
    for case_id, reps in by_case.items():
        for replicate in REPLICATES:
            for claim in reps[replicate]["claims"]:
                reason = (claim.get("reject_reason") or "").replace("|", "/")
                if len(reason) > 120:
                    reason = reason[:117] + "…"
                lines.append(
                    f"| `{case_id}` | r{replicate} | `{claim['assertion_id']}` | {claim['value']} | "
                    f"{claim['version']} | {claim['acceptance']} | {reason} |"
                )

    lines += [
        "",
        "## 4. Cross-check against spec §0 (replicate 1 classification)",
        "",
        "| case_id | spec §0 | r1 | r2 | r3 | match | differences r2/r3 vs r1 |",
        "|---|---|---|---|---|---|---|",
    ]
    for item in document["cross_check_spec_section_0"]:
        by_rep = item["primary_defect_by_replicate"]
        differences = item["differences_vs_replicate_1"]
        if differences:
            diff_text = "; ".join(
                f"r{rep}: " + ", ".join(
                    f"{key} {value['r1']!r}->{value[f'r{rep}']!r}"
                    for key, value in fields.items()
                )
                for rep, fields in differences.items()
            )
        else:
            diff_text = "none"
        lines.append(
            f"| `{item['case_id']}` | {item['spec_section_0_defect']} | {by_rep['r1']} | "
            f"{by_rep['r2']} | {by_rep['r3']} | {item['matches_spec_section_0']} | {diff_text} |"
        )

    summary = document["summary"]
    lines += [
        "",
        "## 5. Summary",
        "",
        f"- entries: {summary['n_entries']} ({summary['n_cases']} cases x 3 replicates)",
        f"- primary defect counts: {summary['primary_defect_counts']}",
        f"- defect counts (any position): {summary['defect_counts_any']}",
        f"- all primary defects match spec §0: **{summary['all_primary_match_spec_section_0']}**",
        f"- cases with replicate differences: {summary['cases_with_replicate_differences'] or 'none'}",
        "",
        "## 6. Per-entry notes (raw → excerpt → claim/verifier → conclusion)",
        "",
    ]
    for case_id, reps in by_case.items():
        for replicate in REPLICATES:
            lines.append(f"- **`{case_id}` r{replicate}** — {reps[replicate]['note']}")

    lines += [
        "",
        "## 7. What this table does and does not say",
        "",
        "- It records the **evidence chain of the measured campaign**, not a re-run and not a "
        "verdict change. The frozen D-069 artifacts were read only.",
        "- The defect classes are causal for the *measurement*, not for the method: each one is "
        "a specific place where the live pipeline discarded or hid evidence that the contract "
        "declares relevant.",
        "- `planner-stop-error` / `model-output-length` degrade `run_status`; they are listed so "
        "the error taxonomy is not silently dropped, but they are not the cause of the recall "
        "delta for the cases where a verdict defect is present.",
        "",
    ]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="compare with the written files instead of writing")
    args = parser.parse_args(argv)

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    document = build(now)
    markdown = render_markdown(document)

    if args.check:
        existing = _load_json(OUT_JSON)
        stripped = dict(existing)
        stripped.pop("generated_at_utc", None)
        current = dict(document)
        current.pop("generated_at_utc", None)
        same = json.dumps(stripped, sort_keys=True) == json.dumps(current, sort_keys=True)
        print(json.dumps({"json_matches": same, "path": str(OUT_JSON)}, indent=1))
        return 0 if same else 1

    OUT_JSON.write_text(json.dumps(document, indent=1, ensure_ascii=False) + "\n",
                        encoding="utf-8")
    OUT_MD.write_text(markdown, encoding="utf-8")
    print(json.dumps({
        "written": [str(OUT_JSON.relative_to(HERE)), str(OUT_MD.relative_to(HERE))],
        "entries": len(document["entries"]),
        "summary": document["summary"],
    }, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
