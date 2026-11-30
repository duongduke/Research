#!/usr/bin/env python3
"""run_recollect.py — N=63 baseline re-collection driver (D-088 §1), five non-nuclei methods.

Pipeline (each step writes its own artifact into a **new** run directory):

    recipe  ->  acquisition  ->  re-extraction  ->  five baselines

* ``recipe-recollect-<label>.{json,md}``      — the frozen plan (Deliverable 1)
* ``acquisition-recollect-<label>.json``      — per case/probe: ran / not_run + capture ref
* ``captures/<case_id>/NN-<probe>.txt``       — raw request/response captures (fresh)
* ``observations-recollect-<label>.json``     — fresh method input (same schema as
  ``experiments/methods/data/observations.json``)
* ``extraction-report-recollect-<label>.json``— per probe: ran / ran_no_evidence / not_run
* ``predictions-recollect-<label>.{json,tsv}``— per case × method (five baselines)
* ``run-metadata-recollect-<label>.json``     — pins, hashes, policy, environment
* ``metrics-recollect-<label>.json``          — only with ``--score`` (labels after prediction)

Safety / determinism
--------------------
* Network is **off by default**: without ``--execute`` the driver writes the
  recipe plan and stops.  ``--replay-run DIR`` replaces the network with a
  deterministic ``FakeTransport`` built from a previous run's captures.
* Fresh outputs never overwrite anything: the run directory must be empty
  (unless ``--allow-existing`` for a deliberate resume).
* Loopback/ingress-only: every request passes
  ``runtime.policy.validate_check_request``; the cohort origins are registered in
  the D-076 evaluator-side ingress allowlist for the duration of the run only.

Usage (lab, after the freeze is approved):

    python3 run_recollect.py --execute --out out/recollect-2026-11-12
    python3 run_recollect.py --execute --method-policy get_head_only --out out/...
    python3 run_recollect.py --score --out out/recollect-2026-11-12   # labels, after the fact

Usage (offline, no lab)::

    python3 run_recollect.py --plan-only --out tmp/recipe-check
    python3 run_recollect.py --replay-run <previous-run-dir> --out tmp/replay-check
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
FUSION_ROOT = HERE.parents[2]
REPO = FUSION_ROOT.parents[1]
METHODS_DIR = REPO / "experiments" / "methods"
for _path in (REPO, FUSION_ROOT, METHODS_DIR, HERE):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import capture as capture_mod  # noqa: E402
import cohort as cohort_mod  # noqa: E402
import extract as extract_mod  # noqa: E402
import predict as predict_mod  # noqa: E402
import recipe as recipe_mod  # noqa: E402
import score as score_mod  # noqa: E402

DEFAULT_MANIFEST = HERE.parent / "freeze-manifest-n63-2026-11-09.json"
DEFAULT_LABEL = "recollect-2026-11-12"


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_json(path: Path, doc) -> None:
    path.write_text(json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8")


def _rel(path: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(REPO))
    except ValueError:
        return str(path)


def build_plan(args) -> dict:
    cohort = cohort_mod.load_cohort(args.manifest)
    mapping_info = _load_mapping_info()
    recipe = recipe_mod.build_recipe(mapping_info["mapping"], cohort,
                                     policy=args.method_policy,
                                     mapping_sha256=mapping_info["sha256"])
    return {"cohort": cohort, "mapping": mapping_info, "recipe": recipe}


def _load_mapping_info() -> dict:
    import harness

    loaded = harness.load_mapping()
    return {"mapping": loaded["mapping"], "sha256": loaded["sha256"], "path": loaded["path"]}


def _count_transport_errors(acquisition: dict) -> int:
    return sum(1 for case in acquisition["cases"].values() for step in case["steps"]
               if str(step.get("reason") or "").startswith("transport_error"))


def cmd_plan(args) -> int:
    plan = build_plan(args)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    recipe_path = out / f"recipe-{args.label}.json"
    write_json(recipe_path, plan["recipe"])
    table_path = out / f"recipe-{args.label}.md"
    table_path.write_text(recipe_mod.render_table(plan["recipe"]) + "\n", encoding="utf-8")
    totals = plan["recipe"]["totals"]
    print(f"[plan] {totals['n_cases']} cases · {totals['n_probe_steps']} probe steps · "
          f"{totals['n_wire_requests']} wire requests · {totals['n_not_run_probes']} not_run probes")
    print(f"[plan] method policy: {plan['recipe']['method_policy']}")
    print(f"[plan] wrote {_rel(recipe_path)} and {_rel(table_path)}")
    return 0


def cmd_collect(args) -> int:
    plan = build_plan(args)
    recipe = plan["recipe"]
    cohort = plan["cohort"]
    out = Path(args.out)
    # validate the run directory BEFORE writing anything into it
    capture_mod.ensure_fresh_dir(out, args.allow_existing)
    capture_mod.ensure_fresh_dir(out / capture_mod.CAPTURE_DIRNAME, args.allow_existing)
    write_json(out / f"recipe-{args.label}.json", recipe)
    (out / f"recipe-{args.label}.md").write_text(
        recipe_mod.render_table(recipe) + "\n", encoding="utf-8")

    if args.replay_run:
        entries = capture_mod.load_replay_entries(Path(args.replay_run))
        transport = capture_mod.fake_transport_from_entries(entries)
        mode = "replay"
    elif args.execute:
        transport = None  # acquire() builds the real HttpTransport
        mode = "live"
    else:
        raise SystemExit(
            "refusing to touch the network: pass --execute for the lab run, or --replay-run DIR, "
            "or --plan-only to write the plan only"
        )

    acquisition = capture_mod.acquire(
        recipe, cohort, out_root=out, transport=transport,
        # the run directory was validated above; the recipe file already lives there
        allow_existing=True, timeout=args.timeout,
        tokens=[t for t in (args.only_token or [])] or None,
    )
    acquisition["mode"] = mode
    write_json(out / f"acquisition-{args.label}.json", acquisition)
    attempted = acquisition["counts"]["n_requests_ran"] + acquisition["counts"]["n_requests_not_run"]
    transport_errors = _count_transport_errors(acquisition)
    if attempted and acquisition["counts"]["n_requests_ran"] == 0:
        raise SystemExit(
            "systemic acquisition failure: no request succeeded through the ingress "
            f"({transport_errors}/{attempted} transport errors). Stop per the campaign stop-policy "
            f"(D-087 §8) and preserve {out} — no predictions written."
        )
    if attempted and transport_errors * 2 > attempted:
        print(f"[collect] WARNING systemic-suspected: {transport_errors}/{attempted} transport errors; "
              "per-case failures are recorded and the campaign stop-policy decides")

    observations, extraction_report = extract_mod.build_observations(
        cohort, recipe, acquisition, mapping=plan["mapping"]["mapping"], out_root=out)
    write_json(out / f"observations-{args.label}.json", observations)
    write_json(out / f"extraction-report-{args.label}.json", extraction_report)

    frozen = predict_mod.load_frozen_reference(verify_snapshot=not args.skip_snapshot_verify)
    import harness

    cases = predict_mod.select_cases(harness.load_json(harness.DATA_DIR / "cases.json"), cohort)
    prediction = predict_mod.predict(cases, observations, frozen)
    rows = predict_mod.prediction_table(cases, prediction, extraction_report)
    predictions_doc = {
        "artifact": "Arm U N=63 baseline re-collection (D-088) — five non-nuclei methods",
        "label": args.label,
        "description": (
            "The five B/P_i baselines re-run on FRESH HTTP evidence collected through the "
            "shared ingress in this run, with their own frozen decision rules and the frozen "
            "public-source ranges.  Not comparable to the D-080 frozen-v1 re-score as a "
            "replication: the evidence was re-acquired, so every difference is a data difference."
        ),
        "generated_at_utc": now_utc(),
        "generated_by": "experiments/fusion-v2/arm-u/benchmark-n63/baseline-recollect/run_recollect.py",
        "methods": list(predict_mod.FIVE_METHODS),
        "unit": "case",
        "provenance": {
            "mapping": {"path": frozen["mapping"]["path"], "sha256": frozen["mapping"]["sha256"],
                        "expected_sha256": harness.MAPPING_SHA256},
            "snapshot": {"manifest_sha256": frozen["snapshot"]["manifest_sha256"],
                         "snapshot_date": frozen["snapshot"]["snapshot_date"],
                         "cohorts": frozen["snapshot"]["cohorts"]},
            "advisory_ranges": {"path": "experiments/methods/data/advisory_ranges.json"},
            "patch_ranges": {"path": frozen["patch_ranges"]["path"],
                             "sha256": frozen["patch_ranges"]["sha256"],
                             "expected_sha256": frozen["patch_ranges"]["expected_sha256"]},
            "observations": {"path": _rel(out / f"observations-{args.label}.json"),
                             "sha256": cohort_mod.sha256_file(out / f"observations-{args.label}.json")},
            "extraction_report": {"path": _rel(out / f"extraction-report-{args.label}.json")},
            "acquisition": {"path": _rel(out / f"acquisition-{args.label}.json"),
                            "mode": mode},
            "recipe": {"path": _rel(out / f"recipe-{args.label}.json"),
                       "sha256": cohort_mod.sha256_file(out / f"recipe-{args.label}.json")},
        },
        "cohort": {"n": cohort["n"], "manifest": cohort["manifest_path"],
                   "manifest_sha256": cohort["manifest_sha256"],
                   "n_unique_cves": cohort["n_unique_cves"]},
        "prediction_counts": prediction["prediction_counts"],
        "labels_visible_to_prediction": False,
        # ``methods`` mirrors ``predictions-n63.json`` (method -> case_id -> verdict);
        # ``per_method_predictions``/``per_case_records`` mirror the harness output.
        "methods": prediction["per_method"],
        "per_method_predictions": prediction["per_method"],
        "per_case_records": prediction["records"],
        "table": rows,
    }
    write_json(out / f"predictions-{args.label}.json", predictions_doc)
    (out / f"predictions-{args.label}.tsv").write_text(
        predict_mod.table_tsv(rows), encoding="utf-8")

    metadata = {
        "label": args.label,
        "mode": mode,
        "generated_at_utc": now_utc(),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "cwd": os.getcwd(),
        "method_policy": recipe["method_policy"],
        "counts": {"acquisition": acquisition["counts"],
                   "observations": observations["counts"],
                   "predictions": prediction["prediction_counts"]},
        "pins": {
            "mapping_sha256": frozen["mapping"]["sha256"],
            "manifest_sha256": cohort["manifest_sha256"],
            "observations_sha256": cohort_mod.sha256_file(out / f"observations-{args.label}.json"),
            "predictions_sha256": cohort_mod.sha256_file(out / f"predictions-{args.label}.json"),
        },
        "frozen_artifacts_not_modified_by_this_run": [
            "experiments/methods/methods.py", "experiments/methods/build_inputs.py",
            "experiments/methods/metrics.py", "experiments/methods/versioncmp.py",
            "experiments/methods/data/cases.json", "experiments/methods/data/observations.json",
            "experiments/methods/data/advisory_ranges.json", "experiments/methods/data/patch_ranges.json",
            "experiments/methods/data/nuclei_scan*.json", "notes/collector-mapping-30cve.md",
            "experiments/fusion-v2/arm-u/benchmark-n63/freeze-manifest-n63-2026-11-09.json",
        ],
    }
    write_json(out / f"run-metadata-{args.label}.json", metadata)

    print(f"[collect:{mode}] {json.dumps(acquisition['counts'])}")
    print(f"[extract] {json.dumps(observations['counts'])}")
    print(f"[predict] {json.dumps(prediction['prediction_counts'])}")
    return 0


def cmd_score(args) -> int:
    out = Path(args.out)
    predictions_path = out / f"predictions-{args.label}.json"
    if not predictions_path.is_file():
        raise SystemExit(f"predictions not found: {predictions_path} (run the collection first)")
    predictions_doc = json.loads(predictions_path.read_text(encoding="utf-8"))
    cohort = cohort_mod.load_cohort(args.manifest)
    import harness

    cases = predict_mod.select_cases(harness.load_json(harness.DATA_DIR / "cases.json"), cohort)
    metrics_doc = score_mod.score(predictions_doc["per_method_predictions"], cases)
    metrics_doc.update({
        "artifact": "Arm U N=63 baseline re-collection (D-088) — metrics",
        "label": args.label,
        "provenance": {
            "predictions": {"path": _rel(predictions_path),
                            "sha256": cohort_mod.sha256_file(predictions_path)},
            "labels": {"path": "experiments/methods/data/cases.json",
                       "sha256": cohort_mod.sha256_file(harness.DATA_DIR / "cases.json")},
            "metric_module": {"path": "experiments/methods/metrics.py",
                              "sha256": cohort_mod.sha256_file(METHODS_DIR / "metrics.py")},
            "labels_attached_after_prediction": True,
        },
    })
    path = out / f"metrics-{args.label}.json"
    write_json(path, metrics_doc)
    compact = {method: block["confusion"] for method, block in metrics_doc["methods"].items()}
    print(f"[score] {json.dumps(compact)}")
    print(f"[score] wrote {_rel(path)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST,
                        help="D-080 freeze manifest (read-only)")
    parser.add_argument("--out", type=Path, required=True, help="new run directory")
    parser.add_argument("--label", default=None,
                        help=f"artifact label (default {DEFAULT_LABEL}; a --replay-run defaults to "
                             f"{DEFAULT_LABEL}-replay so a replay can never masquerade as the campaign run)")
    parser.add_argument("--method-policy", choices=recipe_mod.POLICIES,
                        default=recipe_mod.POLICY_PINNED_OBSERVATION_POST,
                        help="D-089 default: GET/HEAD + the three pinned observation POST probes; "
                             "get_head_only and verified_post_allowed are the named opt-outs")
    parser.add_argument("--plan-only", action="store_true", help="write the recipe plan and stop")
    parser.add_argument("--execute", action="store_true", help="perform the live ingress acquisition")
    parser.add_argument("--replay-run", type=Path, default=None,
                        help="offline: rebuild from a previous run directory's captures")
    parser.add_argument("--score", action="store_true", help="score an existing predictions file")
    parser.add_argument("--only-token", action="append", default=None,
                        help="restrict the run to these case tokens (repeatable)")
    parser.add_argument("--timeout", type=float, default=10.0, help="per-request timeout (s)")
    parser.add_argument("--allow-existing", action="store_true",
                        help="allow writing into a non-empty output directory (deliberate resume)")
    parser.add_argument("--skip-snapshot-verify", action="store_true",
                        help="skip the snapshot manifest verification (NOT for a recorded run)")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.label is None:
        args.label = f"{DEFAULT_LABEL}-replay" if (args.replay_run and not args.plan_only) else DEFAULT_LABEL
    if args.score:
        return cmd_score(args)
    if args.plan_only:
        return cmd_plan(args)
    return cmd_collect(args)


if __name__ == "__main__":
    raise SystemExit(main())
