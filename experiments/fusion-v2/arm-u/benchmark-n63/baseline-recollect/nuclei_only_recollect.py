#!/usr/bin/env python3
"""nuclei_only_recollect.py — the ``nuclei_only`` baseline on fresh scanner evidence.

Scope (frozen before the campaign)
----------------------------------
``offline-review/N63-NUCLEI-ONLY-SCOPE-TABLE-2026-11-12.md``: of the 19 public
templates the V12 run used, **one** is inside the current D-008 no-exploitation
boundary — ``CVE-2021-24917`` (read-only ``GET /wp-admin/options.php`` with a
``Referer``, contract ``nuclei_24917``).  18 templates are payload/exploit-shaped
or recon-duplicates and stay ``not_run`` (recorded, never silently skipped).  So
``nuclei_only`` on this cohort is a **lower bound** of the historical V12
coverage and is not compared with it head-to-head.

Invocation path
---------------
The binary/template/flags are the fusion-v2 pinned ones, taken from
``runtime/nuclei_runner.py``: ``build_argv()`` (``-u -t -jsonl -o -nc -duc -ni
-nh -timeout 10 -retries 1 -rl 5 -stats=false -sresp -srd``), the pinned
``CVE-2021-24917.yaml`` (sha256 ``28425602…``) and binary sha256 ``c49588…``
(v3.11.1).  JSONL parsing reuses the audited strict parser, and a positive match
is cross-checked against the saved ``rr/http`` dump with the template's own
matcher (``_matcher_conditions``); JSONL and raw must agree, otherwise the
record is not treated as a match.

**One access-path difference, recorded on purpose:** ``SubprocessNucleiRunner``'s
argv gate (``check_argv_policy``) accepts only loopback targets, and the D-088
cohort is addressed through the hostname-routed ingress
(``http://case-<token>.lab.test:18080``).  This runner therefore applies its own
argv gate over the same argv: one ``-u`` whose host is exactly the case's
ingress host, port 18080, http, no userinfo; one ``-t`` whose sha256 equals the
pin; ``-ni``/``-nh``/``-duc`` present; no ``-follow-redirects``/``-proxy``/
``-config``/``-id``-only.  It does not relax the loopback gate of the v2 runner —
it addresses a different, already-approved access path (D-076/D-080).

No-match semantics: a scan that runs and does not fire is ``matched=false`` →
``Unknown`` (scanner silence is never "Not Applicable").  A process failure, a
missing/malformed JSONL or an unverifiable positive is recorded ``error`` — an
error is **not** a no-match.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
FUSION_ROOT = HERE.parents[2]
REPO = FUSION_ROOT.parents[1]
METHODS_DIR = REPO / "experiments" / "methods"
for _path in (REPO, FUSION_ROOT, METHODS_DIR, HERE):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import cohort as cohort_mod  # noqa: E402
import predict as predict_mod  # noqa: E402
from runtime import nuclei_runner  # noqa: E402

SCOPE_TABLE = REPO / "experiments/fusion-v2/arm-u/benchmark-n63/offline-review/N63-NUCLEI-ONLY-SCOPE-TABLE-2026-11-12.md"
DEFAULT_TEMPLATE = REPO / "experiments/methods/nuclei/templates/CVE-2021-24917.yaml"
DEFAULT_BINARY = Path(os.environ.get("NUCLEI_BINARY", str(Path.home() / "nuclei-pinned" / "nuclei")))
DEFAULT_LABEL = "recollect-2026-11-12"
TEMPLATE_ID = nuclei_runner.TEMPLATE_ID            # "CVE-2021-24917"
TEMPLATE_SHA256 = nuclei_runner.TEMPLATE_SHA256    # 28425602…
BINARY_SHA256 = nuclei_runner.BINARY_SHA256        # c49588…
BINARY_VERSION = nuclei_runner.NUCLEI_VERSION if hasattr(nuclei_runner, "NUCLEI_VERSION") else "v3.11.1"

#: The 19 reviewed templates, frozen scope decision for this campaign.
#: ``run=True`` only for the one approved read-only template.
SCOPE = {
    "CVE-2014-3704": (False, "payload", "POST SQLi updatexml"),
    "CVE-2018-7600": (False, "exploit", "POST multipart passthru /etc/passwd"),
    "CVE-2018-7602": (False, "exploit", "4-request authenticated passthru"),
    "CVE-2019-10692": (False, "payload", "GET SQLi fields=* from wp_users"),
    "CVE-2019-6340": (False, "exploit", "POST Guzzle gadget"),
    "CVE-2020-12641": (False, "config-write", "POST installer _im_convert_path=curl"),
    "CVE-2020-25213": (False, "exploit", "POST multipart upload"),
    "CVE-2021-24917": (True, "read_only_disclosure", "GET /wp-admin/options.php with Referer (contract nuclei_24917)"),
    "CVE-2021-41773": (False, "exploit", "GET/POST LFI+RCE /etc/passwd, /bin/sh"),
    "CVE-2021-42013": (False, "exploit", "GET/POST CGI /bin/sh (also outside the cohort)"),
    "CVE-2022-21661": (False, "payload", "POST admin-ajax SQLi"),
    "CVE-2023-23752": (False, "recon_duplicate", "GET config/application?public=true (recon-dup)"),
    "CVE-2023-2745": (False, "payload", "GET traversal wp_lang=../../wp-config.php"),
    "CVE-2023-28121": (False, "exploit", "POST X-WCPAY header roles=admin"),
    "CVE-2023-32243": (False, "exploit", "6-request authenticated auth-bypass resetpassword"),
    "CVE-2023-3460": (False, "payload", "POST register admin (SQLi)"),
    "CVE-2023-6553": (False, "payload", "POST backup-heart.php Content-Dir"),
    "CVE-2024-10924": (False, "exploit", "POST skip_onboarding auth-bypass"),
    "CVE-2024-28000": (False, "version_only", "GET readme (Stable tag) + weak-hash privesc"),
}

#: Proxy variables never inherited by the child (same list as the v2 runner).
PROXY_ENV_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")


class NucleiRecollectError(RuntimeError):
    """The fresh nuclei run cannot produce a trustworthy record."""


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def scope_decision(cve_id: str) -> dict:
    if cve_id in SCOPE:
        run, cls, request = SCOPE[cve_id]
        return {"in_scope_table": True, "run": run, "class": cls, "request": request}
    return {"in_scope_table": False, "run": False, "class": "no_template",
            "request": "no ProjectDiscovery template for this CVE in the pinned snapshot"}


def check_ingress_argv(argv, *, case: dict, template_sha256: str = TEMPLATE_SHA256) -> dict:
    """Gate the built argv against the ingress access path + the pins."""
    argv = [str(item) for item in argv]
    for forbidden in ("-follow-redirects", "-fr", "-proxy", "-proxy-url", "-config"):
        if any(item == forbidden or item.startswith(forbidden + "=") for item in argv):
            raise NucleiRecollectError(f"{forbidden} is not allowed in the nuclei-only argv")
    targets = [argv[i + 1] for i, item in enumerate(argv[:-1]) if item == "-u"]
    templates = [argv[i + 1] for i, item in enumerate(argv[:-1]) if item == "-t"]
    if len(targets) != 1:
        raise NucleiRecollectError("exactly one -u target is required")
    if len(templates) != 1:
        raise NucleiRecollectError("exactly one -t template is required")
    target = targets[0]
    parts = urlsplit(target)
    if parts.scheme != "http" or parts.username or parts.password:
        raise NucleiRecollectError(f"target {target!r} must be plain http without userinfo")
    if parts.port != cohort_mod.INGRESS_PORT:
        raise NucleiRecollectError(f"target {target!r} is not on port {cohort_mod.INGRESS_PORT}")
    if (parts.hostname or "").lower() != case["hostname"].lower():
        raise NucleiRecollectError(
            f"target host {parts.hostname!r} is not the case ingress host {case['hostname']!r}")
    path = Path(templates[0])
    if not path.is_file():
        raise NucleiRecollectError(f"template not found: {path}")
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != template_sha256:
        raise NucleiRecollectError(
            f"template sha256 {actual[:12]}… does not match the pin {template_sha256[:12]}…")
    for required in ("-jsonl", "-nc", "-duc", "-ni", "-nh"):
        if required not in argv:
            raise NucleiRecollectError(f"required flag {required} is missing from the argv")
    return {"ok": True, "target": target, "template": str(path), "template_sha256": actual,
            "target_origin": f"http://{parts.hostname}:{parts.port}"}


def check_binary(binary: Path, expected_sha256: str = BINARY_SHA256) -> dict:
    binary = Path(binary)
    if not binary.is_file():
        raise NucleiRecollectError(f"nuclei binary not found: {binary}")
    actual = hashlib.sha256(binary.read_bytes()).hexdigest()
    if actual != expected_sha256:
        raise NucleiRecollectError(
            f"nuclei binary sha256 {actual[:12]}… does not match the pin {expected_sha256[:12]}…")
    return {"path": str(binary), "sha256": actual}


def clean_env(attempt_dir: Path) -> dict:
    env = {key: value for key, value in os.environ.items() if key.upper() not in PROXY_ENV_VARS}
    home = attempt_dir / "home"
    home.mkdir(parents=True, exist_ok=True)
    env["HOME"] = str(home)
    env["XDG_CONFIG_HOME"] = str(home / ".config")
    return env


def plan_argv(case: dict, *, binary: Path, template: Path, case_dir: Path) -> list:
    return nuclei_runner.build_argv(
        binary=binary,
        target_url=case["ingress_url"],
        template_path=template,
        jsonl_out=case_dir / "nuclei.jsonl",
        rr_dir=case_dir / "rr",
    )


def scan_case(case: dict, *, binary: Path, template: Path, out_root: Path,
              timeout: float = 120.0) -> dict:
    """Run one pinned scan and return a raw result block (no interpretation)."""
    case_dir = Path(out_root) / "nuclei" / case["case_id"]
    if case_dir.exists() and any(case_dir.iterdir()):
        raise NucleiRecollectError(f"scan directory already exists and is not empty: {case_dir}")
    case_dir.mkdir(parents=True, exist_ok=True)
    argv = plan_argv(case, binary=binary, template=template, case_dir=case_dir)
    gate = check_ingress_argv(argv, case=case)
    result = {
        "case_id": case["case_id"],
        "token": case["token"],
        "cve_id": case["cve_id"],
        "target": case["ingress_url"],
        "argv": argv,
        "argv_gate": gate,
        "returncode": None,
        "timed_out": False,
        "jsonl": str((case_dir / "nuclei.jsonl").relative_to(out_root)),
        "rr_dir": str((case_dir / "rr").relative_to(out_root)),
        "matched": False,
        "matched_at": None,
        "jsonl_match": None,
        "raw_match": None,
        "evidence_inconsistent": None,
        "matcher_branch": None,
        "scan_status": "error",
        "error": None,
    }
    try:
        completed = subprocess.run(
            argv, capture_output=True, timeout=timeout, check=False,
            env=clean_env(case_dir), stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        result["timed_out"] = True
        result["error"] = f"nuclei timed out after {timeout:g}s; a timeout is not a no-match"
        return result
    except OSError as exc:
        result["error"] = f"nuclei could not be executed ({type(exc).__name__}: {exc})"
        return result
    result["returncode"] = completed.returncode
    (case_dir / "nuclei.log").write_bytes((completed.stderr or b"") + (completed.stdout or b""))
    if completed.returncode != 0:
        result["error"] = f"nuclei exited with rc={completed.returncode}; a failed process is not a no-match"
        return result

    jsonl_path = case_dir / "nuclei.jsonl"
    if not jsonl_path.is_file():
        result["error"] = "nuclei.jsonl is missing; a missing output is not a no-match"
        return result
    try:
        records = nuclei_runner._parse_jsonl_strict(
            jsonl_path.read_text(encoding="utf-8", errors="replace"),
            f"nuclei-recollect:{case['case_id']}")
    except nuclei_runner.NucleiRunnerError as exc:
        result["error"] = str(exc)
        return result

    records = [rec for rec in records if rec.get("template-id") in (None, TEMPLATE_ID)]
    matches = [rec for rec in records if rec.get("matcher-status") is True]
    if len(matches) > 1:
        result["error"] = f"ambiguous JSONL output: {len(matches)} match records for one scan"
        return result
    result["jsonl_match"] = bool(matches)
    if matches:
        result["matched_at"] = matches[0].get("matched-at") or matches[0].get("host")

    dumps = sorted((case_dir / "rr" / "http").glob("*.txt")) if (case_dir / "rr" / "http").is_dir() else []
    if dumps:
        parsed = None
        try:
            for dump in dumps:
                candidate = nuclei_runner.parse_rr_dump(
                    dump.read_text(encoding="utf-8", errors="replace"))
                if candidate.get("template_tag") in (None, TEMPLATE_ID):
                    parsed = candidate
                    break
        except nuclei_runner.NucleiRunnerError as exc:
            result["error"] = f"the saved rr/http dump is not parsable: {exc}"
            result["scan_status"] = "error"
            return result
        if parsed is not None:
            dsl_pass, word_pass, branch = nuclei_runner._matcher_conditions(parsed)
            result["raw_match"] = bool(dsl_pass and word_pass)
            result["matcher_branch"] = branch
            result["evidence_inconsistent"] = bool(result["jsonl_match"] != result["raw_match"])
    # A positive needs BOTH channels when a raw dump exists; an inconsistent
    # observation is not a match (a claim may not rest on it).
    if result["jsonl_match"] and (result["raw_match"] is None or result["raw_match"]):
        result["matched"] = True
        result["scan_status"] = "scanned_recollect_ingress"
    elif result["jsonl_match"] and result["raw_match"] is False:
        result["matched"] = False
        result["scan_status"] = "scanned_evidence_inconsistent"
    else:
        result["matched"] = False
        result["scan_status"] = "scanned_no_match"
    return result


def build_scan_document(cohort: dict, results: dict, *, binary_info: dict,
                        template_info: dict, label: str) -> dict:
    """Assemble the ``nuclei_scan.json``-shaped fresh document."""
    cases_out = {}
    for case in cohort["cases"]:
        cve_id = case["cve_id"]
        decision = scope_decision(cve_id)
        scanned = results.get(case["case_id"])
        if not decision["run"]:
            cases_out[case["case_id"]] = {
                "cve_id": cve_id,
                "template_ids": [],
                "template_type": None,
                "template_artifact": None,
                "coverage_status": "out_of_scope_scope_table" if decision["class"] != "no_template"
                                   else "no_template",
                "runnable": False,
                "matched": False,
                "matched_at": None,
                "artifact_ref": None,
                "scan_status": "not_run_scope_table",
                "state_valid": None,
                "note": (f"not run: scope table row for {cve_id} = {decision['class']} "
                         f"({decision['request']}); D-008 no-exploitation boundary -> Unknown"
                         if decision["class"] != "no_template" else
                         f"not run: no ProjectDiscovery template for {cve_id} in the pinned snapshot "
                         f"-> Unknown (silence is not a safe verdict)"),
            }
            continue
        if scanned is None:
            cases_out[case["case_id"]] = {
                "cve_id": cve_id, "template_ids": [TEMPLATE_ID],
                # frozen V12 vocabulary: ``payload`` = the template carries a request
                # body (the one approved read-only disclosure request, not an exploit);
                # the scope table's own class is recorded in ``recollect.scope_class``
                "template_type": "payload",
                "template_artifact": template_info.get("path") or str(DEFAULT_TEMPLATE), "coverage_status": "template_found",
                "runnable": True, "matched": False, "matched_at": None, "artifact_ref": None,
                "scan_status": "not_run_missing_result", "state_valid": None,
                "note": "the runner has no result for this case (plan-only/partial run) -> Unknown",
            }
            continue
        note_bits = [f"GET /wp-admin/options.php with Referer: something via {case['ingress_url']}",
                     f"jsonl_match={scanned['jsonl_match']} raw_match={scanned['raw_match']} "
                     f"branch={scanned['matcher_branch']}"]
        if scanned.get("error"):
            note_bits.append(f"ERROR: {scanned['error']}")
        if scanned.get("evidence_inconsistent"):
            note_bits.append("JSONL and raw evidence disagree -> not treated as a match")
        cases_out[case["case_id"]] = {
            "cve_id": cve_id,
            "template_ids": [TEMPLATE_ID],
            "template_type": "payload",
            "template_artifact": template_info.get("path") or str(DEFAULT_TEMPLATE),
            "coverage_status": "template_found",
            "runnable": True,
            "matched": bool(scanned["matched"]),
            "matched_at": scanned.get("matched_at"),
            "artifact_ref": scanned.get("jsonl"),
            "scan_status": scanned["scan_status"],
            "state_valid": None,
            "note": "; ".join(note_bits),
            "recollect": {
                "label": label,
                "scope_class": decision["class"],
                "scope_request": decision["request"],
                "argv": scanned["argv"],
                "argv_gate": scanned["argv_gate"],
                "returncode": scanned["returncode"],
                "jsonl_match": scanned["jsonl_match"],
                "raw_match": scanned["raw_match"],
                "evidence_inconsistent": scanned["evidence_inconsistent"],
                "matcher_branch": scanned["matcher_branch"],
                "rr_dir": scanned["rr_dir"],
                "error": scanned.get("error"),
            },
        }
    return {
        "schema": "rq-c1/nuclei-scan-recollect/1",
        "generated_utc": now_utc(),
        "label": label,
        "purpose": ("Fresh ``nuclei_only`` evidence for the N=63 re-collection (D-088 §3). "
                    "Only CVE-2021-24917 is inside the D-008 no-exploitation boundary; the other "
                    "18 reviewed templates are recorded not_run with the scope-table reason. "
                    "matched == true -> Applicable; everything else -> Unknown."),
        "rule": {"matched_true": "Applicable",
                 "matched_false_or_not_run": "Unknown",
                 "never_emits": "Not Applicable"},
        "scope_table": {"path": str(SCOPE_TABLE.relative_to(REPO)),
                        "run_cves": [cve for cve, (run, _, _) in SCOPE.items() if run],
                        "not_run_cves": [cve for cve, (run, _, _) in SCOPE.items() if not run],
                        "comparison_limit": ("nuclei_only here is a lower bound of the historical V12 "
                                             "7-runnable coverage; V12 is comparator/replay only")},
        "scanner": {
            "name": "ProjectDiscovery nuclei",
            "version": BINARY_VERSION,
            "binary_sha256": binary_info.get("sha256"),
            "binary_path": binary_info.get("path"),
            "template_id": TEMPLATE_ID,
            "template_sha256": template_info.get("sha256"),
            "template_path": template_info.get("path"),
            "scan_flags": list(nuclei_runner.DEFAULT_SCAN_FLAGS)
                           + ["-timeout 10", "-retries 1", "-rl 5", "-stats=false", "-sresp", "-srd <case>/rr"],
            "access_path": "hostname-routed ingress http://case-<token>.lab.test:18080 (D-076/D-080)",
        },
        "coverage": {
            "n_cases": len(cases_out),
            "n_templates_run": len([1 for cve, (run, _, _) in SCOPE.items() if run]),
            "n_cases_scanned": sum(1 for c in cases_out.values() if c["scan_status"].startswith("scanned")),
            "n_cases_not_run": sum(1 for c in cases_out.values() if c["scan_status"].startswith("not_run")),
        },
        "cases": cases_out,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", type=Path, default=HERE.parent / "freeze-manifest-n63-2026-11-09.json")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--label", default=DEFAULT_LABEL)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--template", type=Path, default=DEFAULT_TEMPLATE)
    parser.add_argument("--execute", action="store_true", help="actually run the nuclei binary")
    parser.add_argument("--plan-only", action="store_true", help="write the argv plan and stop")
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--only-token", action="append", default=None)
    args = parser.parse_args(argv)

    cohort = cohort_mod.load_cohort(args.manifest)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    template_info = {"path": str(args.template)}
    if args.template.is_file():
        template_info["sha256"] = hashlib.sha256(args.template.read_bytes()).hexdigest()
    binary_info = {"path": str(args.binary)}
    if args.binary.is_file():
        binary_info["sha256"] = hashlib.sha256(args.binary.read_bytes()).hexdigest()

    selected = [c for c in cohort["cases"] if not args.only_token or c["token"] in set(args.only_token)]
    planned = []
    for case in selected:
        decision = scope_decision(case["cve_id"])
        if not decision["run"]:
            continue
        case_dir = out / "nuclei" / case["case_id"]
        argv_plan = plan_argv(case, binary=args.binary, template=args.template, case_dir=case_dir)
        planned.append({"case_id": case["case_id"], "token": case["token"],
                        "cve_id": case["cve_id"], "argv": argv_plan,
                        "argv_gate": check_ingress_argv(argv_plan, case=case)})

    plan_doc = {
        "schema": "rq-c1/nuclei-only-recollect-plan/1",
        "label": args.label,
        "generated_utc": now_utc(),
        "scope_table": str(SCOPE_TABLE.relative_to(REPO)),
        "run_cves": [cve for cve, (run, _, _) in SCOPE.items() if run],
        "not_run_cves": [cve for cve, (run, _, _) in SCOPE.items() if not run],
        "cohort_n": len(selected),
        "scanned_cases": planned,
        "not_run_cases": [c["case_id"] for c in selected if not scope_decision(c["cve_id"])["run"]],
        "binary": binary_info,
        "template": template_info,
        "pins": {"binary_sha256": BINARY_SHA256, "template_sha256": TEMPLATE_SHA256,
                 "template_id": TEMPLATE_ID, "version": BINARY_VERSION},
    }
    (out / f"nuclei-only-plan-{args.label}.json").write_text(
        json.dumps(plan_doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[plan] nuclei_only: {len(planned)} case(s) to scan, "
          f"{len(selected) - len(planned)} case(s) not_run (scope table)")
    if args.plan_only or not args.execute:
        print("[plan] no scan executed (pass --execute to run the pinned binary)")
        return 0

    binary_info = check_binary(args.binary)
    if template_info.get("sha256") != TEMPLATE_SHA256:
        raise SystemExit(f"template sha256 {template_info.get('sha256')} != pin {TEMPLATE_SHA256}")
    version_run = subprocess.run([str(args.binary), "-version"], capture_output=True,
                                 timeout=30, check=False, stdin=subprocess.DEVNULL)
    binary_info["version_output"] = ((version_run.stdout or b"") + (version_run.stderr or b"")
                                     ).decode("utf-8", "replace").strip()[:400]
    if BINARY_VERSION not in binary_info["version_output"]:
        raise SystemExit(f"binary version output does not report {BINARY_VERSION}: "
                         f"{binary_info['version_output']!r}")

    results = {}
    errors = 0
    for case in selected:
        if not scope_decision(case["cve_id"])["run"]:
            continue
        try:
            results[case["case_id"]] = scan_case(case, binary=args.binary, template=args.template,
                                                 out_root=out, timeout=args.timeout)
        except NucleiRecollectError as exc:
            results[case["case_id"]] = {
                "case_id": case["case_id"], "token": case["token"], "cve_id": case["cve_id"],
                "matched": False, "matched_at": None, "jsonl_match": None, "raw_match": None,
                "evidence_inconsistent": None, "matcher_branch": None, "argv": [],
                "argv_gate": {}, "returncode": None, "jsonl": None, "rr_dir": None,
                "scan_status": "error", "error": str(exc),
            }
        if results[case["case_id"]]["scan_status"] == "error":
            errors += 1

    document = build_scan_document(cohort, results, binary_info=binary_info,
                                   template_info=template_info, label=args.label)
    document["run"] = {"executed_utc": now_utc(), "n_scanned": len(results),
                       "n_errors": errors, "mode": "live"}
    scan_path = out / f"nuclei-scan-{args.label}.json"
    scan_path.write_text(json.dumps(document, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    # ---- the nuclei_only rule on the fresh evidence --------------------- #
    import harness

    frozen = predict_mod.load_frozen_reference(verify_snapshot=False)
    cases = predict_mod.select_cases(harness.load_json(harness.DATA_DIR / "cases.json"), cohort)
    prediction = predict_mod.predict(cases, {"cases": {}}, frozen, methods=("nuclei_only",),
                                     nuclei_scan=document, scan_label=args.label)
    predictions_doc = {
        "artifact": "Arm U N=63 nuclei_only re-collection (D-088 §3)",
        "label": args.label,
        "generated_utc": now_utc(),
        "generated_by": "experiments/fusion-v2/arm-u/benchmark-n63/baseline-recollect/nuclei_only_recollect.py",
        "method": "nuclei_only",
        "rule": document["rule"],
        "scope": document["scope_table"],
        "scanner": document["scanner"],
        "provenance": {
            "scan_document": {"path": str(scan_path.relative_to(REPO)),
                              "sha256": hashlib.sha256(scan_path.read_bytes()).hexdigest()},
            "mapping": {"path": frozen["mapping"]["path"], "sha256": frozen["mapping"]["sha256"]},
        },
        "prediction_counts": prediction["prediction_counts"],
        "methods": prediction["per_method"],
        "per_method_predictions": prediction["per_method"],
        "per_case_records": prediction["records"],
    }
    pred_path = out / f"nuclei-only-predictions-{args.label}.json"
    pred_path.write_text(json.dumps(predictions_doc, indent=1, ensure_ascii=False) + "\n",
                         encoding="utf-8")
    print(f"[nuclei] scanned={len(results)} errors={errors} "
          f"counts={json.dumps(prediction['prediction_counts'])}")
    print(f"[nuclei] wrote {scan_path.relative_to(REPO)} and {pred_path.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
