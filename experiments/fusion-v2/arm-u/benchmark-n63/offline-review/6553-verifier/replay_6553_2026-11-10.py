#!/usr/bin/env python3
"""Read-only replay of four saved D-080 assessments (2026-11-10).

Cases
-----
``amh``  CVE-2023-6553__1_3_7_active        (GT = Applicable)
``24w``  CVE-2023-6553__1_3_8_active_fixed   (GT = Not Applicable)
``jt4``  CVE-2023-23752__4_2_7_default       (GT = Applicable)
``8t9``  CVE-2023-23752__4_2_8_default_fixed (GT = Not Applicable)

For each case the script prints the five trace steps separately
(``candidate -> selected -> dispatched -> verifier-accepted -> verdict-changed``)
and labels every line FACT (read from a saved artifact), SIMULATION (a
hypothetical that was never executed) or HYPOTHESIS (an inference).

STRICTLY READ-ONLY: it opens files for reading only, writes nothing, opens no
socket, calls no scanner, and does not touch any frozen document.  It exits
non-zero if any of the pinned facts no longer holds, so it doubles as a
regression check of the replay document.

Usage
-----
    cd experiments/fusion-v2
    python3 arm-u/benchmark-n63/offline-review/6553-verifier/replay_6553_2026-11-10.py
    python3 arm-u/benchmark-n63/offline-review/6553-verifier/replay_6553_2026-11-10.py --json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

FUSION = Path(__file__).resolve().parents[4]
REPO = FUSION.parents[1]
RUNS = FUSION / "arm-u" / "benchmark-n63" / "fusion-v2-live" / "runs"
RESULTS = FUSION / "arm-u" / "benchmark-n63" / "fusion-v2-live" / "results"
FROZEN = {
    "config/evidence-contracts-live.json": FUSION / "config" / "evidence-contracts-live.json",
    "config/evidence-contracts.json": FUSION / "config" / "evidence-contracts.json",
    "config/evidence-contracts-nuclei.json": FUSION / "config" / "evidence-contracts-nuclei.json",
    "config/source-dependencies.json": FUSION / "config" / "source-dependencies.json",
    "notes/collector-mapping-30cve.md": REPO / "notes" / "collector-mapping-30cve.md",
    "freeze-manifest-n63-2026-11-09.json":
        FUSION / "arm-u" / "benchmark-n63" / "freeze-manifest-n63-2026-11-09.json",
}
EXPECTED_SHA256 = {
    "config/evidence-contracts-live.json":
        "bf2ddee0ce97035def8415d7726f5c9fae725587db68c1d3a6a7f756ab8fae22",
    "config/evidence-contracts.json":
        "d4f691c4107fda8ef47ada61cf7210319e115eead7ba7d7186c0bf58a0d726ab",
    "config/evidence-contracts-nuclei.json":
        "27029d9edd8e1753eede016ae70f5d7994de48e9104e047f995cf36cde36dd7f",
    "notes/collector-mapping-30cve.md":
        "02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3",
    "freeze-manifest-n63-2026-11-09.json":
        "0728dc9efffb2db1eddaadc8b5eeb221619af9a83a6a8e8387a61c726270b551",
}
TEMPLATE_6553 = REPO / "experiments" / "methods" / "nuclei" / "templates" / "CVE-2023-6553.yaml"
TEMPLATE_23752 = REPO / "experiments" / "methods" / "nuclei" / "templates" / "CVE-2023-23752.yaml"
NUCLEI_SCAN_23752_427 = (REPO / "experiments" / "methods" / "nuclei" / "scans"
                         / "CVE-2023-23752__4_2_7_default" / "nuclei.jsonl")

CASES = [
    ("amh", "CVE-2023-6553"),
    ("24w", "CVE-2023-6553"),
    ("jt4", "CVE-2023-23752"),
    ("8t9", "CVE-2023-23752"),
]

FAILURES: list[str] = []


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def need(condition: bool, message: str) -> None:
    if not condition:
        FAILURES.append(message)


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def load_ledger(token: str) -> list[dict]:
    path = RUNS / token / "ledger.jsonl"
    if not path.exists():
        raise SystemExit(f"missing ledger: {path} (run bundles are not in this checkout)")
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def records(ledger: list[dict], kind: str) -> list[dict]:
    return [r for r in ledger if r.get("kind") == kind]


def obs(ledger: list[dict], observation_id: str) -> dict:
    for record in records(ledger, "observation"):
        if record["payload"].get("observation_id") == observation_id:
            return record
    raise KeyError(observation_id)


def nuclei_contracts(cve_id: str) -> dict:
    """What the nuclei overlay offers: the global check inventory + this CVE's additions.

    Only ``probe_additions[cve_id]`` is what ``Coordinator._probe_additions``
    actually loads, so an empty ``additions`` means "no nuclei candidate exists
    for this CVE", whatever templates happen to sit on disk.
    """
    doc = load_json(FUSION / "config" / "evidence-contracts-nuclei.json")
    inventory = sorted(k for k in (doc.get("checks") or {}) if k.startswith("nuclei_"))
    by_cve = {cve: sorted((spec or {})) for cve, spec in (doc.get("probe_additions") or {}).items()}
    return {
        "inventory": inventory,
        "by_cve": by_cve,
        "additions": by_cve.get(cve_id, []),
    }


def template_paths(path: Path) -> list[str]:
    """Request paths of a nuclei template (plain text scan, no yaml dependency)."""
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\s*-\s*'\{\{BaseURL\}\}(/[^']*)'", line)
        if m:
            out.append(m.group(1))
    return out


def excerpt_line(excerpt: str) -> str:
    return excerpt.replace("\n", "\\n")


# --------------------------------------------------------------------------- #
# main trace
# --------------------------------------------------------------------------- #
def trace(token: str, cve_id: str) -> dict:
    ledger = load_ledger(token)
    report = load_json(RUNS / token / "assess-report.json")
    result = load_json(RESULTS / f"{token}.json")
    tasks = records(ledger, "task")
    observations = records(ledger, "observation")
    claims = records(ledger, "claim")
    decisions = records(ledger, "decision")

    nuclei = nuclei_contracts(cve_id)
    nuclei_tasks = [t for t in tasks if t["payload"]["check_id"].startswith("nuclei_")]

    print(f"\n{'=' * 100}")
    print(f"CASE {token}  ·  {report['case_id']}  ·  GT={result['gt']}  "
          f"prediction={result['prediction']}  run_status={result['run_status']}  "
          f"stop={result['stop_reason']}")
    print(f"  target={report.get('target')}  n_tasks={len(tasks)}  n_observations={len(observations)}  "
          f"n_claims={len(claims)}  rounds={report.get('rounds')}")
    print(f"  tools_enabled={report.get('tools', {}).get('enabled')}  "
          f"tool_flags={report.get('policy', {}).get('tool_flags')}  "
          f"wpscan_called={result.get('wpscan_called')}  nuclei_called={result.get('nuclei_called')}")

    print("\n  1) CANDIDATE")
    print(f"     FACT  nuclei overlay inventory (all CVEs): {nuclei['inventory'] or '[]'} · "
          f"probe additions per CVE: {nuclei['by_cve'] or '{}'}")
    if not nuclei["additions"]:
        print(f"     FACT  no nuclei_* probe addition exists for {cve_id} -> the coordinator "
              f"cannot select one (it loads only probe_additions[cve_id], flag-gated)")
    tmpl = {"CVE-2023-6553": TEMPLATE_6553, "CVE-2023-23752": TEMPLATE_23752}.get(cve_id)
    if tmpl and tmpl.exists():
        print(f"     FACT  a template file exists on disk: {tmpl.relative_to(REPO)} "
              f"(sha256 {sha256(tmpl)[:16]}…) — it is NOT wired into the fusion contracts")

    print("\n  2) SELECTED (planner tasks recorded in the ledger)")
    for t in tasks:
        p = t["payload"]
        print(f"     FACT  {p['task_id']} role={p['role']} check={p['check_id']} "
              f"assertions={p['assertions']} {p['params'].get('method')} {p['params'].get('path')}")

    print("\n  3) DISPATCHED (observations with a raw artifact)")
    for o in observations:
        p = o["payload"]
        r = p["result"]
        print(f"     FACT  {p['observation_id']} check={p['check_id']} status={p['execution_status']} "
              f"artifact_sha256={p['artifact_hashes'][0][:16]}… "
              f"complete={r.get('response_complete')} "
              f"declared={r.get('declared_content_length')} received={r.get('received_bytes')}")
        print(f"           excerpt_sha256={r.get('excerpt_sha256')}")
        print(f"           excerpt={excerpt_line(r['excerpt'])[:220]}…" if len(r['excerpt']) > 220
              else f"           excerpt={excerpt_line(r['excerpt'])}")

    print("\n  4) VERIFIER-ACCEPTED (claims)")
    for c in claims:
        p = c["payload"]
        checks = (p.get("details", {}).get("verification", {}) or {}).get("checks", {})
        print(f"     FACT  {p['claim_id']} {p['assertion_id']}={p['value']} "
              f"acceptance={p['acceptance']} evidence={p['evidence_refs']}")
        if "contract" in checks:
            cc = checks["contract"][0]
            print(f"           contract: true={cc['true_match']} false={cc['false_match']} "
                  f"ambiguity={cc['ambiguity_match']} extracted={cc['extracted']}")
        else:
            print("           contract: NOT evaluated (no executable contract for this check in v5)")
        if "duplicate_evidence" in checks:
            print(f"           duplicate_evidence: {checks['duplicate_evidence']}")
        if "completeness" in checks:
            print(f"           completeness: {checks['completeness']}")

    print("\n  5) VERDICT-CHANGED")
    for d in decisions:
        p = d["payload"]
        print(f"     FACT  {p['decision_id']} B={p['B']} P_i={[x['value'] for x in p['P_i']]} "
              f"prediction={p['prediction']} stop={p['stop_reason']} rounds={p['rounds']}")
        for path in p["P_i"]:
            print(f"           path {path['path_id']}: "
                  f"{[(c['condition'], c['value']) for c in path['conditions']]}")
        print(f"           decisive_evidence assertion(s)="
              f"{[e['assertion_id'] for e in p['decisive_evidence']]} "
              f"unresolved={[u['assertion_id'] for u in p['unresolved_claims']]}")
    print(f"     FACT  prediction {result['prediction']} vs GT {result['gt']} -> "
          f"{'MATCH' if result['prediction'] == result['gt'] else 'NOT a match'}")

    return {
        "token": token,
        "case_id": report["case_id"],
        "cve_id": cve_id,
        "gt": result["gt"],
        "prediction": result["prediction"],
        "run_status": result["run_status"],
        "stop_reason": result["stop_reason"],
        "nuclei_called": result["nuclei_called"],
        "wpscan_called": result["wpscan_called"],
        "nuclei_contract_inventory": nuclei["inventory"],
        "nuclei_contract_by_cve": nuclei["by_cve"],
        "nuclei_contract_additions": nuclei["additions"],
        "nuclei_tasks": [t["payload"]["check_id"] for t in nuclei_tasks],
        "tasks": [
            {"task_id": t["payload"]["task_id"], "check_id": t["payload"]["check_id"],
             "role": t["payload"]["role"], "assertions": t["payload"]["assertions"],
             "method": t["payload"]["params"].get("method"),
             "path": t["payload"]["params"].get("path"),
             "headers": t["payload"]["params"].get("headers") or []}
            for t in tasks
        ],
        "observations": [
            {"observation_id": o["payload"]["observation_id"],
             "check_id": o["payload"]["check_id"],
             "artifact_sha256": o["payload"]["artifact_hashes"][0],
             "excerpt_sha256": o["payload"]["result"].get("excerpt_sha256"),
             "response_complete": o["payload"]["result"].get("response_complete"),
             "received_bytes": o["payload"]["result"].get("received_bytes"),
             "declared_content_length": o["payload"]["result"].get("declared_content_length")}
            for o in observations
        ],
        "claims": [
            {"claim_id": c["payload"]["claim_id"],
             "assertion_id": c["payload"]["assertion_id"],
             "value": c["payload"]["value"],
             "acceptance": c["payload"]["acceptance"],
             "check_id": (c["payload"].get("details") or {}).get("check_id")}
            for c in claims
        ],
        "decisions": [
            {"decision_id": d["payload"]["decision_id"], "B": d["payload"]["B"],
             "P_i": [{"path_id": x["path_id"], "value": x["value"],
                      "conditions": [[c["condition"], c["value"]] for c in x["conditions"]]}
                     for x in d["payload"]["P_i"]],
             "prediction": d["payload"]["prediction"],
             "stop_reason": d["payload"]["stop_reason"],
             "rounds": d["payload"]["rounds"]}
            for d in decisions
        ],
    }


def assertions_amh(t: dict) -> None:
    """amh = the 6553 reachability signal that failed at the transport/ingress layer."""
    need(t["prediction"] == "Unknown" and t["gt"] == "Applicable", "amh: prediction/GT changed")
    need(t["nuclei_called"] is False, "amh: nuclei_called is no longer false")
    need(t["nuclei_tasks"] == [], "amh: a nuclei task appeared in the ledger")
    need(sorted(x["check_id"] for x in t["tasks"]) ==
         ["observe_plugin_readme_version", "probe_direct_file_reachable"],
         "amh: task set changed")
    need(all(x["role"] == "recon" for x in t["tasks"]), "amh: a non-recon task appeared")
    o = next(x for x in t["observations"] if x["check_id"] == "probe_direct_file_reachable")
    need((o["response_complete"], o["received_bytes"], o["declared_content_length"]) == (False, 0, 63),
         "amh: the 0-of-63 incomplete read is gone")
    need(o["excerpt_sha256"] == "ca939f3cb06d8317723d7d11b14155aed44f34f21c0b6227d4c7658e23ea487d",
         "amh: excerpt sha256 changed")
    need(o["artifact_sha256"] == "9a2fab9e46a08029b747c66d208f69972640a693ae0492b7677d38f6d934a376",
         "amh: raw artifact sha256 changed")
    d = t["decisions"][0]
    need(d["B"] == "True", "amh: B is no longer True")
    need([p["value"] for p in d["P_i"]] == ["Unknown"], "amh: P_i is no longer Unknown")
    claim = next(c for c in t["claims"] if c["assertion_id"] == "p_plugin_files_present")
    need(claim["value"] == "Unknown" and claim["acceptance"] == "accepted",
         "amh: the p_plugin_files_present claim changed")


def assertions_24w(t: dict) -> None:
    """24w = B=False from the readme Stable tag; the path was never evaluated."""
    need(t["prediction"] == "Not Applicable" and t["gt"] == "Not Applicable",
         "24w: prediction/GT changed")
    need(t["nuclei_called"] is False, "24w: nuclei_called is no longer false")
    need([x["check_id"] for x in t["tasks"]] == ["observe_plugin_readme_version"],
         "24w: the single-task set changed")
    need(t["stop_reason"] == "enough-evidence", "24w: stop_reason changed")
    d = t["decisions"][0]
    need(d["B"] == "False", "24w: B is no longer False")
    need([p["value"] for p in d["P_i"]] == ["Unknown"], "24w: the path was evaluated")
    need([c[0] for c in d["P_i"][0]["conditions"]] == ["p_plugin_files_present"],
         "24w: path condition set changed")
    version = next(o for o in t["observations"] if o["check_id"] == "observe_plugin_readme_version")
    need(version["artifact_sha256"] == "ec90d08072f35ab8f259dea3b61d6de21fb0a2612120f7358e257d51248993e8",
         "24w: readme artifact sha256 changed")


def assertions_23752(t: dict, other: dict) -> None:
    """23752 pair = the duplicate-evidence control (recon vs the same nuclei request)."""
    vuln, fixed = t, other
    need(vuln["prediction"] == "Applicable" and vuln["gt"] == "Applicable",
         "jt4: prediction/GT changed")
    need(fixed["prediction"] == "Not Applicable" and fixed["gt"] == "Not Applicable",
         "8t9: prediction/GT changed")
    need(vuln["stop_reason"] == "enough-evidence", "jt4: stop_reason changed")
    for case in (vuln, fixed):
        need(case["nuclei_called"] is False, f"{case['token']}: nuclei_called is no longer false")
        need(case["nuclei_tasks"] == [], f"{case['token']}: a nuclei task appeared")

    # jt4 ran the disclosure probe; 8t9 stopped after the version probe
    need([x["check_id"] for x in vuln["tasks"]] ==
         ["observe_joomla_version", "probe_config_application_public"],
         "jt4: task set changed")
    need([x["check_id"] for x in fixed["tasks"]] == ["observe_joomla_version"],
         "8t9: task set changed (the tool was not needed there)")

    config_task = next(x for x in vuln["tasks"] if x["check_id"] == "probe_config_application_public")
    need(config_task["method"] == "GET", "jt4: config probe method changed")
    need(config_task["path"] == "/api/index.php/v1/config/application?public=true",
         "jt4: config probe path changed")

    # the pinned nuclei template issues the same GET to the same path (http(1))
    paths = template_paths(TEMPLATE_23752)
    need("/api/index.php/v1/config/application?public=true" in paths,
         "the pinned nuclei template no longer requests the same path")
    need(paths[0] == config_task["path"], "the nuclei http(1) path is no longer the recon path")

    # but the two captures are different artifacts (different runs / targets / timestamps)
    jt4_artifact = next(o for o in vuln["observations"]
                        if o["check_id"] == "probe_config_application_public")["artifact_sha256"]
    jsonl = json.loads(NUCLEI_SCAN_23752_427.read_text(encoding="utf-8").splitlines()[0])
    need(jsonl["matcher-status"] is True, "the pinned 4.2.7 nuclei scan no longer matches")
    need("GET /api/index.php/v1/config/application?public=true" in jsonl["request"],
         "the nuclei JSONL request line changed")
    need("X-Powered-By: JoomlaAPI/1.0" in jsonl["response"],
         "the nuclei JSONL response changed")
    need(jt4_artifact != "n/a", "jt4: no artifact?")
    print("     FACT  23752 sameness is at the REQUEST/RESPONSE-SURFACE level "
          "(same method+path+response body), not at the stored-artifact-hash level:")
    print(f"           recon artifact sha256 = {jt4_artifact}")
    print("           nuclei JSONL capture  = experiments/methods/nuclei/scans/"
          "CVE-2023-23752__4_2_7_default/nuclei.jsonl (separate capture, 2026-10-27)")

    groups = load_json(FUSION / "config" / "source-dependencies.json")["check_groups"]
    need("nuclei_23752" not in groups,
         "source-dependencies.json now declares a nuclei_23752 group")
    print(f"     FACT  source-dependencies.json declares no nuclei_23752 group "
          f"(only 'probe_config_application_public' -> {groups.get('probe_config_application_public')!r})")


def assertions_contracts() -> None:
    for name, path in FROZEN.items():
        expected = EXPECTED_SHA256.get(name)
        if expected is None:
            need(path.exists(), f"{name} missing")
            continue
        need(path.exists() and sha256(path) == expected, f"frozen document changed: {name}")
    overlay = FUSION / "arm-u" / "benchmark-n63" / "offline-review" / "6553-verifier" / \
        "evidence-contracts-6553-trial.json"
    if overlay.exists():
        doc = json.loads(overlay.read_text(encoding="utf-8"))
        need(doc["runtime_integration"]["loaded_by_runtime"] is False,
             "the trial overlay claims it is loaded by the runtime")
    for name, path in (("CVE-2023-6553", TEMPLATE_6553), ("CVE-2023-23752", TEMPLATE_23752)):
        need(path.exists(), f"pinned nuclei template missing: {name}")
    print("\nFROZEN ANCHORS (read-only check)")
    for name, path in FROZEN.items():
        print(f"     FACT  {name}: sha256 {sha256(path)}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print the parsed trace as JSON")
    args = parser.parse_args()

    print("REPLAY 6553 — read-only replay of saved D-080 runs (2026-11-10)")
    print(f"runs root: {RUNS}")
    print("legend: FACT = read from a saved artifact · SIMULATION = never executed · "
          "HYPOTHESIS = inference")

    assertions_contracts()

    traces = {token: trace(token, cve) for token, cve in CASES}

    print(f"\n{'=' * 100}\nPINNED-FACT ASSERTIONS")
    assertions_amh(traces["amh"])
    assertions_24w(traces["24w"])
    assertions_23752(traces["jt4"], traces["8t9"])

    print("     FACT  amh: 2 recon tasks, 0 tool tasks, 0/63 incomplete read, prediction Unknown "
          "(GT Applicable) — the reachability signal failed at transport/ingress")
    print("     FACT  24w: 1 recon task (readme), B=False, prediction Not Applicable; the "
          "p_plugin_files_present path was never dispatched")
    print("     FACT  jt4/8t9: 23752 duplicate control — same GET as the pinned nuclei template, "
          "but nuclei was never called in these runs")

    if args.json:
        print("\n" + json.dumps(traces, indent=2, ensure_ascii=False))

    if FAILURES:
        print(f"\nFAILED — {len(FAILURES)} assertion(s):")
        for item in FAILURES:
            print(f"  - {item}")
        return 1
    print("\nOK — every pinned fact still holds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
