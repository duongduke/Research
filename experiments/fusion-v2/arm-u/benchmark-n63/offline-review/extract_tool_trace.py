#!/usr/bin/env python3
"""OFFLINE, READ-ONLY extraction of the WPScan / Nuclei tool trace from the
63 saved Fusion v2 live runs (D-080).

Reads (never writes) under ``../fusion-v2-live/runs/<token>/``:

* ``assess-report.json``  — ``tools`` (runner/pins/eligibility), ``steps[]``,
  ``tool_sequence``, ``contracts`` metadata;
* ``decisions.json``      — verdict + decisive evidence;
* ``ledger.jsonl``        — task/observation/claim records (the dispatch trace);
* ``api-attempts.jsonl``  — planner/worker/verifier LLM attempts.  NOTE: the
  *request* payload (i.e. the candidate_tasks list) is NOT persisted, so a
  "candidate" flag can only be read from the model's own output text.

Output: ``tool-trace-63.json`` + ``tool-trace-63.tsv`` in this directory.

The script is deliberately conservative: a field is set to ``no-trace-data``
when the artifact that would prove it is absent, and a "candidate" mention is
reported as *mention-only* (never promoted to "the check was in the candidate
list").

Usage:  python3 extract_tool_trace.py
"""

from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
LIVE = HERE.parent / "fusion-v2-live"
RUNS = LIVE / "runs"

WPSCAN_PREFIX = "wpscan_"
NUCLEI_PREFIX = "nuclei_"

#: check ids that exist in the loaded overlays (config/, verified below)
WPSCAN_CHECKS = {"wpscan_24917_version": "CVE-2021-24917"}
NUCLEI_CHECKS = {"nuclei_24917": "CVE-2021-24917"}


def read_jsonl(path: Path):
    if not path.exists():
        return None
    out = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            out.append(json.loads(line))
    return out


def load_case_table():
    table = {}
    path = LIVE / "cases-n63.tsv"
    with path.open(encoding="utf-8") as fh:
        header = fh.readline().rstrip("\n").split("\t")
        for line in fh:
            row = dict(zip(header, line.rstrip("\n").split("\t")))
            if row.get("token"):
                table[row["token"]] = row
    return table


def tool_block(report, name):
    tools = report.get("tools") or {}
    block = tools.get(name) or {}
    return {
        "tools_enabled": bool(tools.get("enabled")),
        "requested": tools.get("requested"),
        "is_live": bool(block.get("is_live")),
        "runner": block.get("runner"),
        "version": block.get("version"),
        "fixture": block.get("fixture"),
        "run_eligible": block.get("run_eligible"),
        "eligibility": block.get("eligibility"),
        "pins": {
            k: block.get(k)
            for k in ("binary_sha256", "template_id", "template_sha256",
                      "template_rel", "nuclei_version")
            if block.get(k) is not None
        },
    }


def analyse_run(token: str, row: dict):
    run_dir = RUNS / token
    out = {
        "token": token,
        "case_id": row.get("case_id"),
        "cve_id": row.get("cve_id"),
        "gt": row.get("gt"),
        "run_dir": str(run_dir.relative_to(HERE.parent)),
        "files_present": {},
    }
    report_path = run_dir / "assess-report.json"
    if not report_path.exists():
        out["error"] = "no assess-report.json"
        return out
    report = json.loads(report_path.read_text(encoding="utf-8"))
    decisions_path = run_dir / "decisions.json"
    ledger_path = run_dir / "ledger.jsonl"
    attempts_path = run_dir / "api-attempts.jsonl"

    out["files_present"] = {
        "assess-report.json": True,
        "decisions.json": decisions_path.exists(),
        "ledger.jsonl": ledger_path.exists(),
        "api-attempts.jsonl": attempts_path.exists(),
        "raw/": (run_dir / "raw").is_dir(),
    }
    out["prediction"] = report.get("prediction")
    out["run_status"] = report.get("run_status")
    out["stop_reason"] = report.get("stop_reason")
    out["B"] = report.get("B")
    out["tool_sequence"] = report.get("tool_sequence")
    out["n_tasks"] = report.get("n_tasks")
    out["diagnostics"] = [d.get("event") for d in (report.get("diagnostics") or [])]

    wpscan = tool_block(report, "wpscan")
    nuclei = tool_block(report, "nuclei")
    out["wpscan_tool"] = wpscan
    out["nuclei_tool"] = nuclei

    # ---- ledger: the actual dispatch trace -------------------------------- #
    ledger = read_jsonl(ledger_path)
    tasks, observations, claims = [], [], []
    if ledger is None:
        out["ledger"] = "no-trace-data"
    else:
        for rec in ledger:
            kind = rec.get("kind")
            payload = rec.get("payload") or {}
            if kind == "task":
                tasks.append({
                    "task_id": payload.get("task_id"),
                    "role": payload.get("role"),
                    "check_id": payload.get("check_id"),
                    "assertions": payload.get("assertions"),
                })
            elif kind == "observation":
                observations.append({
                    "observation_id": payload.get("observation_id"),
                    "task_id": payload.get("task_id"),
                    "check_id": payload.get("check_id"),
                    "tool": payload.get("tool"),
                    "tool_version": payload.get("tool_version"),
                    "execution_status": payload.get("execution_status"),
                })
            elif kind == "claim":
                claims.append({
                    "claim_id": payload.get("claim_id"),
                    "assertion_id": payload.get("assertion_id"),
                    "value": payload.get("value"),
                    "acceptance": payload.get("acceptance"),
                })
    out["n_ledger_tasks"] = len(tasks)
    out["ledger_tasks"] = tasks

    # ---- api-attempts: mentions only (request payload is not persisted) --- #
    attempts = read_jsonl(attempts_path)
    mentions = {"wpscan": 0, "nuclei": 0, "texts": []}
    if attempts:
        for att in attempts:
            text = " ".join(str(att.get(k) or "") for k in
                            ("content_redacted", "response_snippet", "error"))
            low = text.lower()
            hit = []
            if "wpscan" in low:
                mentions["wpscan"] += 1
                hit.append("wpscan")
            if "nuclei" in low:
                mentions["nuclei"] += 1
                hit.append("nuclei")
            if hit:
                mentions["texts"].append({
                    "role": att.get("role"),
                    "attempt": att.get("attempt"),
                    "hits": hit,
                    "snippet": text[:400],
                })
    else:
        mentions = "no-trace-data"
    out["api_mentions"] = mentions

    # ---- per-tool state machine ------------------------------------------ #
    def state_for(prefix, checks):
        contract_hits = sorted(c for c, cve in checks.items() if cve == out["cve_id"])
        selected = [t for t in tasks if str(t.get("check_id") or "").startswith(prefix)]
        dispatched = [o for o in observations
                      if str(o.get("check_id") or "").startswith(prefix)
                      or str(o.get("tool") or "").startswith(prefix.rstrip("_"))]
        returned = [c for c in claims if c.get("acceptance") == "accepted"]
        return {
            "runner_present": (bool(out["wpscan_tool"]["is_live"]) if prefix == WPSCAN_PREFIX
                               else bool(out["nuclei_tool"]["is_live"])),
            "runner_detail": (out["wpscan_tool"]["runner"] if prefix == WPSCAN_PREFIX
                              else out["nuclei_tool"]["runner"]),
            "contract_present": bool(contract_hits),
            "contract_check_ids": contract_hits,
            "candidate": ("mention-only" if isinstance(mentions, dict)
                          and mentions.get(prefix.rstrip("_")) else "no-trace-data"),
            "selected": bool(selected),
            "selected_detail": selected,
            "dispatched": bool(dispatched),
            "dispatched_detail": dispatched,
            "returned": bool(dispatched and returned) if prefix == WPSCAN_PREFIX else bool(dispatched),
        }

    out["wpscan_trace"] = state_for(WPSCAN_PREFIX, WPSCAN_CHECKS)
    out["nuclei_trace"] = state_for(NUCLEI_PREFIX, NUCLEI_CHECKS)
    out["n_claims"] = len(claims)
    return out


def main():
    table = load_case_table()
    rows = []
    for token in sorted(table):
        rows.append(analyse_run(token, table[token]))

    # aggregates
    def count(pred):
        return sum(1 for r in rows if pred(r))

    agg = {
        "n_runs": len(rows),
        "n_with_assess_report": count(lambda r: r.get("files_present", {}).get("assess-report.json")),
        "tools_enabled_in_all_reports": count(lambda r: (r.get("wpscan_tool") or {}).get("tools_enabled")),
        "wpscan_runner_present": count(lambda r: (r.get("wpscan_trace") or {}).get("runner_present")),
        "nuclei_runner_present": count(lambda r: (r.get("nuclei_trace") or {}).get("runner_present")),
        "wpscan_contract_present": count(lambda r: (r.get("wpscan_trace") or {}).get("contract_present")),
        "nuclei_contract_present": count(lambda r: (r.get("nuclei_trace") or {}).get("contract_present")),
        "wpscan_selected": count(lambda r: (r.get("wpscan_trace") or {}).get("selected")),
        "nuclei_selected": count(lambda r: (r.get("nuclei_trace") or {}).get("selected")),
        "wpscan_dispatched": count(lambda r: (r.get("wpscan_trace") or {}).get("dispatched")),
        "nuclei_dispatched": count(lambda r: (r.get("nuclei_trace") or {}).get("dispatched")),
        "wpscan_eligible_flag_true": count(
            lambda r: bool((((r.get("wpscan_tool") or {}).get("eligibility") or {}).get("eligible")))),
        "wpscan_run_eligible_true": count(lambda r: bool((r.get("wpscan_tool") or {}).get("run_eligible"))),
        "nuclei_mentions_in_llm_text": count(
            lambda r: isinstance(r.get("api_mentions"), dict) and r["api_mentions"]["nuclei"] > 0),
        "wpscan_mentions_in_llm_text": count(
            lambda r: isinstance(r.get("api_mentions"), dict) and r["api_mentions"]["wpscan"] > 0),
        "ledger_roles": {},
        "stop_reasons": {},
        "run_status": {},
    }
    for r in rows:
        for t in r.get("ledger_tasks") or []:
            agg["ledger_roles"][t.get("role")] = agg["ledger_roles"].get(t.get("role"), 0) + 1
        agg["stop_reasons"][r.get("stop_reason")] = agg["stop_reasons"].get(r.get("stop_reason"), 0) + 1
        agg["run_status"][r.get("run_status")] = agg["run_status"].get(r.get("run_status"), 0) + 1

    payload = {
        "generated_by": "offline-review/extract_tool_trace.py (read-only)",
        "source": "arm-u/benchmark-n63/fusion-v2-live/runs/<token>/",
        "n": len(rows),
        "aggregates": agg,
        "wpscan_check_inventory": WPSCAN_CHECKS,
        "nuclei_check_inventory": NUCLEI_CHECKS,
        "rows": rows,
    }
    (HERE / "tool-trace-63.json").write_text(
        json.dumps(payload, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    cols = ["token", "case_id", "cve_id", "gt", "prediction", "run_status", "stop_reason",
            "wpscan_eligible", "wpscan_contract", "wpscan_selected", "wpscan_dispatched",
            "nuclei_contract", "nuclei_selected", "nuclei_dispatched", "ledger_roles"]
    lines = ["\t".join(cols)]
    for r in rows:
        wt = r.get("wpscan_trace") or {}
        nt = r.get("nuclei_trace") or {}
        lines.append("\t".join(str(v) for v in [
            r["token"], r["case_id"], r["cve_id"], r["gt"], r.get("prediction"),
            r.get("run_status"), r.get("stop_reason"),
            (((r.get("wpscan_tool") or {}).get("eligibility") or {}).get("eligible")),
            wt.get("contract_present"), wt.get("selected"), wt.get("dispatched"),
            nt.get("contract_present"), nt.get("selected"), nt.get("dispatched"),
            ",".join(sorted({str(t.get("role")) for t in (r.get("ledger_tasks") or [])})),
        ]))
    (HERE / "tool-trace-63.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(agg, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
