#!/usr/bin/env python3
"""D-086 §4 — **scripted diagnostic** of the model-draft branch (gate → admission →
binary nuclei → observation → verifier → ledger), driven by the SAVED raw gen7
model output.

What this script is
-------------------
* It is a **scripted diagnostic**, not the agentic `assess` run: the candidate is
  the pinned re-serialization of the saved gen7 model answer (D-086 §1/§2), and the
  schedule (which checks run, in which order) is fixed here so the binary nuclei
  branch is actually exercised.  It is labelled separately from any
  planner-chosen run and is never mixed into a benchmark result.
* No model is called (no drafter, no coordinator/worker/verifier LLM): the worker
  and verifier *proposals* use the project's deterministic `MockProvider` /
  `MockContractInterpreter` (the documented offline stand-ins).  The authoritative
  decision is still `rules/claims.accept` → `rules/verifier.verify`, the ledger and
  the frozen conclusion rule.
* No gate is lowered: the candidate must pass the unchanged `gate_draft` (with the
  stored D-085 evaluator fixtures, which are template validation material only),
  the unchanged `gate_execution`, and the unchanged `admit_draft_candidate`.

What is *not* substituted
-------------------------
Everything downstream of the candidate pin is production code:
`SubprocessNucleiRunner` (pinned binary `c49588…` v3.11.1) → `NucleiReplayAdapter`
routing → `Executor` → observation → `rules.claims.accept`/`rules.verifier.verify`
→ `Ledger` → `rules.conclusion.conclude_from_ledger` → verdict.

Ingress exception (documented, in-memory only)
---------------------------------------------
The scanner reaches the lab through the D-076 hostname ingress
(`http://case-<token>.lab.test:18080`, hostname resolved to 127.0.0.1 → SSH
tunnel → labtest nginx).  Exactly as `~/n63-runner/runner-shim.py` did for
D-080/D-075, this script adds **only that one hostname** to the in-memory
`LOOPBACK_HOSTS` tuples and sets `FUSION_V2_INGRESS_ORIGINS` to that origin.  No
file on disk is edited; a host outside `case-<token>.lab.test:18080` is refused.

Usage (walkzz, cwd = the synced repo):
    FV2_CASE_HOST=case-q7r.lab.test python3 .../d086_native_diagnostic_2026-11-12.py \
        --assess-report .../D085-resmoke-1001000/generations/gen7/assess-report.json \
        --candidate-dir .../D086-native-gen7/candidate \
        --url http://case-q7r.lab.test:18080 --case-label q7r \
        --out .../D086-native-gen7/runs/q7r --run-binary
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve()
FUSION = HERE.parents[5]
REPO = FUSION.parents[1]
if str(FUSION) not in sys.path:
    sys.path.insert(0, str(FUSION))

CVE = "CVE-2017-1001000"
RAW_SHA_PIN = "4b6fa0d126ed4a77728d18e92e9338fc2344ce8e08d8dc407bbef26e5a8c764c"
DRAFT_SHA_PIN = "d4534b26721db9c9e6e01b8828541e5187f4c94c1fc52f8c8ee4366981900bee"
PROJECTION_SHA_PIN = "9fbf002663d5c898e4932638b2849a6db7f060ad2a44050260e061f43d79c0a8"
CHECK_ID = "draft_cve_2017_1001000_wp_rest_id"
TEMPLATE_ID = "draft_cve_2017_1001000_wp_rest_id_version"

#: the fixed schedule (scripted diagnostic): the binary nuclei draft check first,
#: then the two frozen mapping probes needed for the P_i / B control evidence.
#: The same order is used for the positive and the control target.
FIXED_SCHEDULE = (
    (CHECK_ID, "p_version_observed"),
    ("probe_rest_root", "p_rest_reachable"),
    ("observe_wp_generator", "p_version_observed"),
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- #
# ingress exception (same narrow, in-memory patch as runner-shim.py)
# --------------------------------------------------------------------------- #
def patch_ingress(host: str, port: int = 18080) -> dict:
    host = (host or "").strip().lower()
    if not host.startswith("case-") or not host.endswith(".lab.test"):
        raise SystemExit(f"FV2_CASE_HOST must be case-<token>.lab.test (got {host!r})")
    if port != 18080:
        raise SystemExit(f"ingress port must be the approved 18080 (got {port})")
    origin = f"http://{host}:{port}"
    os.environ["FUSION_V2_INGRESS_ORIGINS"] = origin
    os.environ.setdefault("no_proxy", "*")
    os.environ.setdefault("NO_PROXY", "*")

    # Patch the *source* tuple before any consumer imports it, then refresh every
    # module that already did ``from runtime.policy import LOOPBACK_HOSTS``.
    import runtime.policy as policy

    hosts = tuple(getattr(policy, "LOOPBACK_HOSTS", ()))
    if host not in hosts:
        policy.LOOPBACK_HOSTS = hosts + (host,)
    hosts = tuple(policy.LOOPBACK_HOSTS)
    patched = {"runtime.policy": list(hosts)}
    for name, module in list(sys.modules.items()):
        current = getattr(module, "LOOPBACK_HOSTS", None)
        if isinstance(current, tuple) and host not in current:
            setattr(module, "LOOPBACK_HOSTS", hosts)
            patched[name] = list(hosts)

    import cli
    import runtime.nuclei_runner as nuclei_runner
    import runtime.wpscan_runner as wpscan_runner

    for module in (cli, nuclei_runner, wpscan_runner):
        current = tuple(getattr(module, "LOOPBACK_HOSTS", ()))
        if host not in current:
            setattr(module, "LOOPBACK_HOSTS", current + (host,))
        patched[module.__name__] = list(getattr(module, "LOOPBACK_HOSTS"))
    return {"origin": origin, "host": host, "port": port,
            "modules_patched": patched, "file_edited": False,
            "note": ("same in-memory ingress exception as ~/n63-runner/runner-shim.py "
                     "(D-080/D-075); only this case hostname is added, no file is edited")}


# --------------------------------------------------------------------------- #
# candidate
# --------------------------------------------------------------------------- #
def load_candidate(assess_report: Path, candidate_dir: Path) -> dict:
    from runtime import yaml_safe
    from runtime.template_research import (
        nuclei_template_projection,
        parse_drafter_output,
        validate_draft_schema,
    )

    candidate_dir = Path(candidate_dir).resolve()
    assess_report = Path(assess_report).resolve()
    report = json.loads(assess_report.read_text(encoding="utf-8"))
    research = report.get("draft_research") or {}
    attempts = research.get("draft_attempts") or []
    if not attempts:
        raise SystemExit(f"no saved draft attempt in {assess_report}")
    raw = attempts[-1]["raw_text"]
    raw_sha = sha256(raw.encode("utf-8"))
    if raw_sha != RAW_SHA_PIN:
        raise SystemExit(f"raw envelope sha {raw_sha} != generation pin {RAW_SHA_PIN}")

    parsed = parse_drafter_output(raw)
    document = parsed["document"]
    schema_errors = validate_draft_schema(document, cve_id=CVE)
    if schema_errors:
        raise SystemExit(f"schema errors: {schema_errors}")

    draft_text = yaml_safe.dump_yaml(document)
    draft_sha = sha256(draft_text.encode("utf-8"))
    if draft_sha != DRAFT_SHA_PIN:
        raise SystemExit(f"re-serialized draft sha {draft_sha} != {DRAFT_SHA_PIN}")
    projection_text = nuclei_template_projection(document)
    projection_sha = sha256(projection_text.encode("utf-8"))
    if projection_sha != PROJECTION_SHA_PIN:
        raise SystemExit(f"projection sha {projection_sha} != pinned {PROJECTION_SHA_PIN}")

    draft_path = candidate_dir / f"draft-{CVE}.yaml"
    projection_path = candidate_dir / f"template-{CVE}.yaml"
    for path, expected in ((draft_path, DRAFT_SHA_PIN), (projection_path, PROJECTION_SHA_PIN)):
        if not path.is_file():
            raise SystemExit(f"pinned candidate artifact missing: {path}")
        actual = sha256(path.read_bytes())
        if actual != expected:
            raise SystemExit(f"{path.name} on disk is {actual}, pinned {expected}")

    return {
        "generation_provenance": {
            "assess_report": str(assess_report),
            "gen": assess_report.parent.name,
            "run_id": report.get("run_id"),
            "model": research.get("model"),
            "provider": research.get("provider"),
            "not_a_real_model": research.get("not_a_real_model"),
            "raw_envelope_sha256": raw_sha,
            "saved_attempts": len(attempts),
            "parser_fix": ("D-086 §1: raw model bytes re-parsed with runtime.yaml_safe; "
                           "the key `on` stays a string; no semantic field edited"),
            "new_generation": False,
            "model_called_in_this_run": False,
        },
        "document": document,
        "draft": {"path": str(draft_path), "sha256": draft_sha},
        "projection": {"path": str(projection_path), "sha256": projection_sha,
                       "template_id": TEMPLATE_ID},
        "check_id": CHECK_ID,
    }


def fixture_registry(path: Path) -> dict:
    document = json.loads(Path(path).resolve().read_text(encoding="utf-8"))
    entry = document.get(CVE) or {}
    if not entry:
        raise SystemExit(f"no {CVE} entry in {path}")
    return entry


# --------------------------------------------------------------------------- #
# pipeline
# --------------------------------------------------------------------------- #
def run_case(args) -> dict:
    patch = patch_ingress(args.case_host)
    import cli
    from adapters.demo import WpscanRoutingAdapter
    from adapters.live import LiveAdapter
    from rules import conclusion as conclusion_rules
    from runtime.ledger import Ledger
    from runtime.nuclei_admission import admit_draft_candidate, native_scope_profile
    from runtime.nuclei_execution import gate_execution
    from runtime.nuclei_runner import SubprocessNucleiRunner
    from runtime.raw_manifest import RawManifest
    from runtime.template_draft import (
        draft_contracts_for_plan,
        evaluate_draft_for_plan,
        gate_draft,
        load_draft,
        with_draft_contracts,
    )

    candidate = load_candidate(args.assess_report, args.candidate_dir)
    registry = fixture_registry(args.fixture_registry)
    url = args.url.rstrip("/")
    run_id = args.run_id or f"d086-{args.case_label}-{now().replace(':', '').replace('-', '')}"
    out_dir = Path(args.out).resolve()
    if out_dir.exists() and any(out_dir.iterdir()):
        raise SystemExit(f"run directory not empty: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)

    # -- services / case view / contracts --------------------------------- #
    services = cli.Services()
    knowledge = services.knowledge.get(CVE)
    case_view = cli._synthetic_case_view(services, CVE, url)
    case_id = services.bridge.register_synthetic_case(case_view)
    assessment_id = services.bridge.assessment_id(case_id)
    tools_enabled = True
    with cli._assess_tool_flags(tools_enabled):
        contracts = cli._assess_contracts(services, tools_enabled)
        args_ns = SimpleNamespace(
            url=url, cve=CVE, provider="mock", transport="http", tools="on",
            allow_native_tools=bool(args.run_binary),
            nuclei_binary=args.nuclei_binary, wpscan_binary=args.wpscan_binary,
            case_id=None, draft_fixture_dir=None, draft_sources_root=None,
            fake_responses=None, run_id=run_id, out=str(out_dir),
            config=str(cli.DEFAULT_CONFIG), timeout=args.timeout,
        )
        live_scope = True  # D-086 §4 approved lab scope; the binary is invoked only with --run-binary
        raw_manifest = RawManifest(run_id)
        # provisional plan (honest catalog answer; no candidate artifact supplied)
        provisional = cli.build_nuclei_plan(
            cve_id=CVE, knowledge=knowledge, case_view=case_view,
            evidence_contracts=contracts, enabled=tools_enabled, repo_root=REPO,
            transport="http", target_url=url, drafts_dir=None,
            live_scope_approved=live_scope,
        )
        adapter, nuclei_runner, wpscan_runner = cli._assess_adapters(
            "http", services, case_id, url, contracts, args_ns, out_dir, run_id,
            raw_manifest, tools_enabled=tools_enabled, transport=None,
            nuclei_runner=None, wpscan_runner=None, nuclei_plan=provisional,
        )
        allowed_paths = adapter.allowed_paths_for(CVE, knowledge)

        # -- candidate gate (unchanged gate_draft + stored evaluator fixtures) --
        draft = evaluate_draft_for_plan(
            Path(candidate["draft"]["path"]), cve_id=CVE, knowledge=knowledge,
            case_view=case_view, repo_root=REPO,
        )
        document_with_fixtures = copy.deepcopy(candidate["document"])
        document_with_fixtures.setdefault("rq_c1", {})["fixtures"] = copy.deepcopy(registry)
        gate = gate_draft({"document": document_with_fixtures}, cve_id=CVE,
                          knowledge=knowledge, case_view=case_view, repo_root=REPO)
        draft["gate"] = gate
        draft_abs = {**draft, "path": str(Path(candidate["draft"]["path"]).resolve())}

        # -- execution gate (unchanged) -------------------------------------- #
        execution = gate_execution(
            kind="draft", cve_id=CVE, transport="http", target_url=url,
            draft_result={**draft_abs, "cve_id": CVE},
            template_path=Path(candidate["projection"]["path"]),
            template_sha256=candidate["projection"]["sha256"],
            template_id=candidate["projection"]["template_id"],
            knowledge=knowledge, case_view=case_view, repo_root=REPO,
            live_scope_approved=live_scope,
            request_path="/", allowed_paths=allowed_paths,
        )

        # -- admission (unchanged) ------------------------------------------- #
        profile = native_scope_profile(
            transport="http", target_url=url, allowed_paths=allowed_paths,
            access_model="U", actor_scope="unauth", live_scope_approved=live_scope,
            contract_sha256=getattr(contracts, "sha256", None),
            decision_ref="D-086 §4 scripted native diagnostic",
        )
        admission = admit_draft_candidate(
            profile=profile, draft=draft_abs, gate=gate,
            template_path=Path(candidate["projection"]["path"]),
            template_sha256=candidate["projection"]["sha256"],
            template_id=candidate["projection"]["template_id"], cve_id=CVE,
            repo_root=REPO,
        )

        if admission.get("state") != "admitted":
            plan_pending = copy.deepcopy(provisional)
            plan_pending.update({
                "draft": draft, "template_origin": "model", "execution": execution,
                "admission": admission, "scheduled": False,
                "draft_execution": {"state": "pending",
                                    "reason": "admission did not admit the candidate"},
            })
            report = _report(args, run_id, url, case_id, candidate, gate, execution,
                             admission, plan_pending, {}, None, None, patch,
                             refused=True)
            _write(out_dir, report, None, raw_manifest)
            return report

        # -- final plan: the pinned candidate --------------------------------- #
        loaded = load_draft(Path(candidate["draft"]["path"]))
        check_id = candidate["check_id"]
        draft_contracts, draft_additions = draft_contracts_for_plan(loaded, check_id=check_id)
        pinned_tool = {
            "name": "nuclei-draft",
            "template_id": candidate["projection"]["template_id"],
            "template_sha256": candidate["projection"]["sha256"],
            "template_rel": str(candidate["projection"]["path"]),
            "admission_id": admission.get("admission_id"),
            "scope_profile_sha256": profile.get("sha256"),
        }
        for per_cve in draft_additions.values():
            for spec in per_cve.values():
                spec["tool"] = dict(pinned_tool)
        contracts = with_draft_contracts(
            contracts, contracts=draft_contracts, probe_additions=draft_additions,
            meta={"draft_overlay": {
                "checks": [check_id],
                "draft": candidate["draft"]["path"],
                "draft_sha256": candidate["draft"]["sha256"],
                "template_origin": "model",
                "template_sha256": candidate["projection"]["sha256"],
                "admission_id": admission.get("admission_id"),
                "route": "native",
                "note": "D-086 §4 scripted diagnostic; frozen contract documents not edited",
            }},
        )
        plan = copy.deepcopy(provisional)
        plan.update({
            "draft": draft,
            "template_origin": "model",
            "execution": execution,
            "admission": admission,
            "contracts": draft_contracts,
            "probe_additions": draft_additions,
            "scheduled": True,
            "scheduled_check": check_id,
            "reason": "pinned gen7 candidate admitted for the native runner (D-086 §4)",
            "draft_execution": {
                "state": "scheduled",
                "reason": "pinned gen7 candidate passed the gate and was admitted for the native runner",
                "transport": "http", "route": "native", "executable_transports": [],
                "admission_state": admission.get("state"),
                "admission_id": admission.get("admission_id"),
                "runner": (admission.get("native_action") or {}).get("runner"),
                "template_sha256": candidate["projection"]["sha256"],
            },
            "draft_research": {
                "kind": "draft_research",
                "branch": "saved-model-output-replay",
                "role": "drafter",
                "state": "replayed_artifact",
                "target_contacted": False,
                "model_called": False,
                "provider": candidate["generation_provenance"]["provider"],
                "model": candidate["generation_provenance"]["model"],
                "not_a_real_model": candidate["generation_provenance"]["not_a_real_model"],
                "raw_envelope_sha256": candidate["generation_provenance"]["raw_envelope_sha256"],
                "draft_sha256": candidate["draft"]["sha256"],
                "template_sha256": candidate["projection"]["sha256"],
                "check_id": check_id,
                "reasons": [],
                "note": ("D-086 §4: the model output saved by the D-085 run is re-parsed "
                         "with the fixed loader and pinned; no model was called and no "
                         "draft was written by hand"),
            },
        })

    # -- runner bound to the admitted candidate (production runner) --------- #
    # ``assess`` keeps ``_assess_tool_flags`` active for the whole coordinator run;
    # this harness is a single-run process, so the same two flags stay set here.
    for _name in cli.ASSESS_TOOL_FLAGS:
        os.environ[_name] = "1"
    if not args.run_binary:
        report = _report(args, run_id, url, case_id, candidate, gate, execution,
                         admission, plan, {}, None, None, patch, dry_run=True)
        _write(out_dir, report, None, raw_manifest)
        return report

    nuclei_runner.bind_candidate(
        template_path=candidate["projection"]["path"],
        template_sha256=candidate["projection"]["sha256"],
        template_id=candidate["projection"]["template_id"],
        admission_id=admission.get("admission_id"),
    )
    adapter.runner_binding = dict(nuclei_runner.binding)
    adapter.admit_native_checks([check_id])

    providers, drafter_reason = cli._assess_providers(
        "mock", services, contracts, Path(str(cli.DEFAULT_CONFIG))
    )
    request = services.bridge.assessment_request(
        assessment_id, allowed_paths=allowed_paths,
        catalog_version=cli.DEFAULT_CATALOG_VERSION, access_model="U",
        target_url=url,
    )
    from runtime.executor import Executor
    from runtime.coordinator import Coordinator

    executor = Executor(request, adapter, run_id, mode="live")
    ledger = Ledger(run_id)
    groups = cli.gate_check_groups(
        services.evidence.dependencies_doc.get("check_groups") or {},
        enabled=True, demo=True,
    )
    coordinator = Coordinator(
        request=request, knowledge=knowledge, ledger=ledger, providers=providers,
        executor=executor, replay_adapter=adapter, methods_ctx=services.ctx,
        bridge=services.bridge, worker_mode="evidence", skills=services.skills,
        source_dependency_groups=groups,
        b_deriver=conclusion_rules.b_from_version_claim,
        raw_manifest=raw_manifest, evidence_contracts=contracts,
        nuclei_plan=plan, draft_provider=None,
        draft_dir=out_dir / "drafts",
        draft_sources_root=None, draft_fixtures={}, draft_provider_reason=drafter_reason,
        live_scope_approved=True,
    )
    # The model-authored branch normally sets these while authoring the template.
    # Here the candidate already exists (pinned), so the same two facts are set
    # explicitly and the in-memory contracts are published to the adapter.
    coordinator._native_checks.add(check_id)
    coordinator._nuclei_scheduled = [check_id]
    coordinator._draft_research = dict(plan["draft_research"])
    coordinator._draft_admission = dict(admission)
    # The model branch writes these two trace records while it authors a template.
    # Here the candidate pre-exists, so the same records are written from the
    # pinned artifacts (execution gate + the replayed-artifact provenance), keeping
    # the report's ``nuclei_trace`` shape identical to an authored draft.
    coordinator._append_nuclei_event("draft_execution_gate", {
        "cve_id": CVE,
        "verdict": execution.get("verdict"),
        "checks": execution.get("checks") or [],
        "blockers": execution.get("blockers") or [],
        "out_of_scope": execution.get("out_of_scope") or [],
        "live_authorized": execution.get("live_authorized"),
        "evidence_types": execution.get("evidence_types") or [],
        "note": ("D-086 §4 scripted diagnostic: offline execution gate on the pinned "
                 "candidate (unchanged gate_execution)"),
    })
    coordinator._append_nuclei_event("draft_research", dict(plan["draft_research"]))
    coordinator._publish_contracts()

    # -- fixed schedule (the only scripted part) ---------------------------- #
    schedule = list(FIXED_SCHEDULE)
    schedule_log = []

    def scripted_plan(candidates):
        by_check = {task.check_id: task for task in candidates}
        while schedule:
            next_check, _assertion = schedule.pop(0)
            task = by_check.get(next_check)
            if task is not None:
                schedule_log.append({"chosen": next_check, "reason": "fixed schedule"})
                return task
            schedule_log.append({"skipped": next_check,
                                 "reason": "not a candidate at this step (already decided/blocked)"})
        return None

    coordinator._plan = scripted_plan
    result = coordinator.run()
    decision = result.decision
    analysis = result.get("result") or {}

    ledger_dump = ledger.write(out_dir)
    ledger_dump["sha256"] = sha256(Path(ledger_dump["ledger"]).read_bytes())
    nuclei_records = list(getattr(adapter, "nuclei_records", lambda: [])())
    report = _report(args, run_id, url, case_id, candidate, gate, execution, admission,
                     plan, analysis, decision, result, patch,
                     scripted_schedule=schedule_log, ledger=ledger,
                     nuclei_records=nuclei_records, providers=providers,
                     ledger_dump=ledger_dump)
    _write(out_dir, report, decision, raw_manifest)
    return report


def _report(args, run_id, url, case_id, candidate, gate, execution, admission, plan,
            analysis, decision, result, patch, *, refused=False, dry_run=False,
            scripted_schedule=None, ledger=None, nuclei_records=None, providers=None,
            ledger_dump=None) -> dict:
    from runtime.assess import (
        assessment_steps,
        build_missing,
        evidence_refs,
        nuclei_trace,
        version_claims,
    )

    records = ledger.records if ledger is not None else []
    trace = nuclei_trace(records, result_assessment_id(result)) if ledger is not None else {}
    report = {
        "kind": "d086_native_diagnostic",
        "scripted_diagnostic": True,
        "not_a_benchmark": True,
        "not_a_generation": True,
        "decision": "D-086 §4 (native diagnostic over saved gen7 output, D-083 profile)",
        "run_id": run_id,
        "generated_at_utc": now(),
        "target": url,
        "case_label": args.case_label,
        "cve_id": CVE,
        "case_id": case_id,
        "case_metadata_source": "synthetic-url-cve",
        "candidate": {
            "check_id": candidate["check_id"],
            "template_id": candidate["projection"]["template_id"],
            "draft_path": candidate["draft"]["path"],
            "draft_sha256": candidate["draft"]["sha256"],
            "projection_path": candidate["projection"]["path"],
            "projection_sha256": candidate["projection"]["sha256"],
            "generation_provenance": candidate["generation_provenance"],
        },
        "gate": {"verdict": gate.get("verdict"), "checks": gate.get("checks"),
                 "reasons": gate.get("reasons"),
                 "fixtures_are_template_validation_only": True},
        "execution_gate": {key: execution.get(key) for key in
                           ("verdict", "blockers", "out_of_scope", "live_authorized",
                            "live_scope_approved", "evidence_types", "template", "checks")},
        "admission": {
            "state": admission.get("state"),
            "checks": admission.get("checks"),
            "blockers": admission.get("blockers"),
            "profile": admission.get("profile"),
            "admission_id": admission.get("admission_id"),
            "native_action": admission.get("native_action"),
            "executed": admission.get("executed"),
        },
        "nuclei_plan": {
            "status": plan.get("status"),
            "scheduled": plan.get("scheduled"),
            "scheduled_check": plan.get("scheduled_check"),
            "draft_execution": plan.get("draft_execution"),
            "draft_research": plan.get("draft_research"),
        },
        "scripted_schedule": scripted_schedule or [],
        "ingress_exception": patch,
        "dry_run": bool(dry_run),
        "refused": bool(refused),
        "providers": {
            "roles": sorted((providers or {}).keys()),
            "kind": ("deterministic offline stand-ins (MockProvider / MockContractInterpreter); "
                     "no model was called"),
            "not_a_real_model": True,
        },
        "nuclei_trace": trace,
    }
    if refused:
        report.update({"prediction": "Unknown", "B": "Unknown", "P_i": [],
                       "run_status": "not-run", "stop_reason": "admission-refused",
                       "reason": "; ".join(admission.get("blockers") or [])})
        return report
    if dry_run:
        report.update({"prediction": None, "B": None, "P_i": [],
                       "run_status": "dry-run", "stop_reason": "dry-run",
                       "reason": "offline gate + execution gate + admission only"})
        return report

    submission_id = result_assessment_id(result)
    report.update({
        "prediction": decision.prediction if decision else None,
        "reason": " | ".join(str(item) for item in (analysis.get("reasons") or [])),
        "run_status": decision.run_status if decision else "error",
        "stop_reason": decision.stop_reason if decision else "error",
        "B": decision.B if decision else None,
        "P_i": [item.get("value") for item in (decision.P_i or [])] if decision else [],
        "missing": build_missing(decision.unresolved_claims if decision else [], None),
        "evidence_refs": evidence_refs(decision, records, submission_id) if decision else [],
        "steps": assessment_steps(records, submission_id) if decision else [],
        "version_claims": version_claims(assessment_steps(records, submission_id)) if decision else [],
        "nuclei_records": nuclei_records or [],
        "ledger": {
            "n_records": len(records),
            "path": "ledger.jsonl",
            "sha256": (ledger_dump or {}).get("sha256") if isinstance(ledger_dump, dict) else None,
        },
        "diagnostics": result.get("diagnostics") if isinstance(result, dict) else [],
    })
    return report


def result_assessment_id(result) -> str:
    decision = (result or {}).get("decision") if isinstance(result, dict) else None
    if decision is not None:
        return decision.assessment_id
    request = (result or {}).get("request") if isinstance(result, dict) else None
    return getattr(request, "assessment_id", "")


def _write(out_dir: Path, report: dict, decision, raw_manifest) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "d086-diagnostic.json").write_text(
        json.dumps(report, indent=1, ensure_ascii=False, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )
    (out_dir / "decisions.json").write_text(
        json.dumps({"run_id": report.get("run_id"),
                    "decisions": [decision.to_dict()] if decision is not None else []},
                   indent=1, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    if raw_manifest is not None:
        raw_manifest.write(out_dir)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--assess-report", required=True, type=Path)
    parser.add_argument("--candidate-dir", required=True, type=Path)
    parser.add_argument("--fixture-registry", required=True, type=Path)
    parser.add_argument("--url", required=True)
    parser.add_argument("--case-label", required=True)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--run-binary", action="store_true",
                        help="actually invoke the pinned nuclei binary (default: dry run)")
    parser.add_argument("--nuclei-binary", default="/home/walkzz/nuclei-pinned/nuclei")
    parser.add_argument("--wpscan-binary", default="/usr/local/bin/wpscan")
    parser.add_argument("--timeout", type=float, default=60.0)
    args = parser.parse_args()

    from urllib.parse import urlsplit

    args.case_host = (urlsplit(args.url).hostname or "").lower()
    report = run_case(args)
    print(json.dumps({
        "case": args.case_label,
        "gate": report["gate"]["verdict"],
        "admission": report["admission"]["state"],
        "binary_attempt": (report["nuclei_trace"] or {}).get("binary_attempt", {}).get("attempted"),
        "binary_result": (report["nuclei_trace"] or {}).get("binary_result", {}).get("results"),
        "nuclei_called": (report["nuclei_trace"] or {}).get("called", {}).get("called"),
        "prediction": report.get("prediction"),
        "B": report.get("B"),
        "run_status": report.get("run_status"),
    }, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
