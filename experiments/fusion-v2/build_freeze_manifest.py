"""build_freeze_manifest.py — build a Fusion v2 benchmark freeze manifest.

Pins, before a run (freeze-before-run, D-026/D-030 discipline):
  * runtime code (all .py under experiments/fusion-v2/, excluding runs/ __pycache__ baseline/ tests/ readiness/)
  * skills/*.md  (prompt/skill)
  * non-secret config (agents.example.yaml, evidence contracts/sources, eligibility)
  * frozen inputs (mapping, cases, methods.py, metrics.py — hash only)
  * filtered baseline (baseline-v1-n65/, task 2)
  * batch schedule + readiness state
  * model/request/retry config (no secrets)

It NEVER reads .env or live-targets*.json; no key value and no per-case target URL
enter the manifest.

**The D-069 manifest is never written by this script.**  ``benchmark-freeze-manifest.json``
(sha256 ``af6beef6…``) is the frozen D-069 artifact; this builder refuses that path
and every other invocation has to name its own ``--out``.  The manifest content is
deterministic for a fixed ``--at`` (so its sha256 is reproducible).

Usage::

    python3 build_freeze_manifest.py --out benchmark-freeze-manifest-fix-v1.json \
        --label "fix-v1 post F1-F3" --contract-version 5

    python3 build_freeze_manifest.py --out <path> [--at 2026-11-03T15:00:00Z] \
        [--label <label>] [--contract-version <n>] [--decision <text>] [--scope <text>]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

FUSION_ROOT = Path(__file__).resolve().parent
REPO = FUSION_ROOT.parents[1]

#: The frozen D-069 manifest.  Read-only for this script: never regenerated.
D069_OUT = FUSION_ROOT / "benchmark-freeze-manifest.json"
D069_SHA256 = "af6beef64c686ab935618293be9ab4e41992247a54b4c09c5c401d1d84f97eea"

EXCLUDE_DIRS = {"runs", "__pycache__", "baseline", "tests", "readiness"}
EXCLUDE_NAMES = {
    ".env", ".env.example",
    "live-targets.json", "live-targets.labtest.json", "live-targets.walkzz.json",
    "live-targets.example.json", "live-demo-targets.json", "live-demo-fake-responses.json",
}


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def rel(p: Path) -> str:
    return str(p.relative_to(REPO))


def collect(py_files: list[str], skills: list[str], configs: list[str], extra: list[str]):
    files = {}
    for group, paths in (("code", py_files), ("skill", skills),
                         ("config", configs), ("frozen_input", extra)):
        for p in sorted(paths):
            fp = Path(p)
            files[rel(fp)] = {"kind": group, "sha256": sha256_file(fp)}
    # aggregate tree hash: sorted "relpath sha256" lines
    lines = sorted(f"{k} {v['sha256']}" for k, v in files.items())
    tree = sha256_text("\n".join(lines) + "\n")
    return files, tree


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build a Fusion v2 freeze manifest (never overwrites the D-069 manifest).",
    )
    parser.add_argument("--out", required=True,
                        help="output manifest path (relative to the fusion-v2 directory or absolute)")
    parser.add_argument("--at", default=None,
                        help="frozen_at_utc, ISO-8601 'YYYY-MM-DDTHH:MM:SSZ' "
                             "(default: the real current UTC time)")
    parser.add_argument("--label", default="fix-v1 post F1-F3",
                        help="short label of this version (goes into artifact/label/scope)")
    parser.add_argument("--contract-version", default=None,
                        help="live contract version integer (default: read from the contract file)")
    parser.add_argument("--decision", default=None, help="freeze decision line")
    parser.add_argument("--scope", default=None, help="scope line")
    return parser.parse_args(argv)


def _resolve_out(raw: str) -> Path:
    out = Path(raw)
    if not out.is_absolute():
        out = (FUSION_ROOT / out) if (FUSION_ROOT / out).parent.exists() else (Path.cwd() / out)
    return out.resolve()


def main(argv=None) -> int:
    args = parse_args(argv)
    out = _resolve_out(args.out)
    if out == D069_OUT.resolve():
        print("refusing to write the frozen D-069 manifest "
              f"({rel(D069_OUT)}, sha256 {D069_SHA256[:12]}…): pass a different --out",
              file=sys.stderr)
        return 2
    if D069_OUT.exists() and sha256_file(D069_OUT) != D069_SHA256:
        print(f"warning: {rel(D069_OUT)} no longer hashes to {D069_SHA256[:12]}… "
              "(not touched by this run)", file=sys.stderr)

    frozen_at = args.at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if args.at:
        # validate the shape so a typo cannot silently become the freeze point
        datetime.strptime(args.at, "%Y-%m-%dT%H:%M:%SZ")

    # 1. code files (runtime python, no tests/runs/baseline/readiness)
    py_files = []
    for p in sorted(FUSION_ROOT.rglob("*.py")):
        parts = set(p.relative_to(FUSION_ROOT).parts)
        if parts & EXCLUDE_DIRS:
            continue
        if p.name in EXCLUDE_NAMES:
            continue
        py_files.append(str(p))
    skills = sorted(str(p) for p in (FUSION_ROOT / "skills").glob("*.md"))
    configs = [
        str(FUSION_ROOT / "config/agents.example.yaml"),
        str(FUSION_ROOT / "config/evidence-contracts.json"),
        str(FUSION_ROOT / "config/evidence-contracts-live.json"),
        str(FUSION_ROOT / "config/evidence-sources.json"),
        str(FUSION_ROOT / "config/source-dependencies.json"),
        str(FUSION_ROOT / "config/benchmark-eligibility.json"),
    ]
    extra = [
        str(REPO / "notes/collector-mapping-30cve.md"),
        str(REPO / "experiments/methods/data/cases.json"),
        str(REPO / "experiments/methods/methods.py"),
        str(REPO / "experiments/methods/metrics.py"),
    ]
    files, tree = collect(py_files, skills, configs, extra)

    # 1b. the test suite of this version (pinned separately: it is evidence, not runtime)
    test_files = {
        rel(p): sha256_file(p) for p in sorted((FUSION_ROOT / "tests").rglob("*.py"))
    }
    test_tree = sha256_text(
        "\n".join(sorted(f"{k} {v}" for k, v in test_files.items())) + "\n")

    # 2. live contract / eligibility / baseline hashes
    live_contract_path = FUSION_ROOT / "config/evidence-contracts-live.json"
    live_contract = sha256_file(live_contract_path)
    live_doc = json.loads(live_contract_path.read_text(encoding="utf-8"))
    contract_version = (
        str(args.contract_version) if args.contract_version is not None
        else str(live_doc.get("version") or "").rsplit("-", 1)[-1]
    )
    contract_history = {
        p.stem.rsplit("-", 1)[-1]: sha256_file(p)
        for p in sorted((FUSION_ROOT / "config").glob("evidence-contracts-live-v*.json"))
    }
    eligibility = sha256_file(FUSION_ROOT / "config/benchmark-eligibility.json")
    replay_contract = sha256_file(FUSION_ROOT / "config/evidence-contracts.json")
    sources = sha256_file(FUSION_ROOT / "config/evidence-sources.json")
    mapping = sha256_file(REPO / "notes/collector-mapping-30cve.md")
    cases = sha256_file(REPO / "experiments/methods/data/cases.json")
    methods = sha256_file(REPO / "experiments/methods/methods.py")
    metrics = sha256_file(REPO / "experiments/methods/metrics.py")

    baseline_dir = FUSION_ROOT / "baseline" / "baseline-v1-n65"
    baseline_files = {
        rel(p): sha256_file(p)
        for p in sorted(baseline_dir.glob("*.json"))
    }
    baseline_tree = sha256_text(
        "\n".join(sorted(f"{k} {v}" for k, v in baseline_files.items())) + "\n")

    schedule_md = sha256_file(FUSION_ROOT / "BENCHMARK-RUN.md")
    readiness_json = sha256_file(FUSION_ROOT / "readiness/readiness.json")

    # 3. cohort gate: 65 scored cases all present in readiness, none excluded
    elig = json.loads((FUSION_ROOT / "config/benchmark-eligibility.json").read_text())
    scored = elig["scored_case_ids"]
    readiness = json.loads((FUSION_ROOT / "readiness/readiness.json").read_text())
    rrows = {r["case_id"]: r for r in readiness["rows"]}
    missing = [c for c in scored if c not in rrows]
    excluded_hit = [c for c in scored if rrows.get(c, {}).get("readiness") == "excluded"]
    assert not missing, f"scored cases missing from readiness: {missing}"
    assert not excluded_hit, f"scored cases marked excluded: {excluded_hit}"
    assert len(scored) == 65

    label = args.label
    manifest = {
        "artifact": f"Fusion v2 benchmark freeze manifest — {label}",
        "label": label,
        "frozen_at_utc": frozen_at,
        "decision": args.decision or (
            f"Freeze of the Fusion v2 {label} source for a separate (non-D-069) run; "
            "D-063/D-064/D-065 stay PROPOSED and the D-069 campaign stays frozen"
        ),
        "scope": args.scope or (
            f"{label}: contract v{contract_version}, D-067 unauth-only + D-068 cohort N=65; "
            "pilot/state schedule unchanged from D-069"
        ),
        "builder": {
            "script": rel(Path(__file__).resolve()),
            "d069_manifest": {"path": rel(D069_OUT), "sha256": D069_SHA256,
                              "note": "read-only: this builder never writes it"},
        },
        "method_under_test": {
            "implementation": f"experiments/fusion-v2 (contract v{contract_version}); "
                              "accepted for evaluation, not an efficacy claim",
            "roles_operational": ["coordinator", "recon", "verifier"],
            "roles_interface": ["nuclei", "specialist"],
        },
        "pins": {
            "code_tree_sha256": tree,
            "test_tree_sha256": test_tree,
            "live_contract": {
                "path": rel(live_contract_path),
                "version": live_doc.get("version"),
                "sha256": live_contract,
            },
            "live_contract_history": contract_history,
            "replay_contract": replay_contract,
            "evidence_sources": sources,
            "mapping": mapping,
            "cases": cases,
            "methods_module": methods,
            "metrics_module": metrics,
            "eligibility": eligibility,
            "baseline_v1_n65": {"dir": rel(baseline_dir), "files": baseline_files,
                                "tree_sha256": baseline_tree},
            "batch_schedule_md": schedule_md,
            "readiness_json": readiness_json,
        },
        "config": {
            "provider": "deepseek",
            "base_url": "https://api.deepseek.com",
            "model": "deepseek-flash",  # all roles; per-role key/model resolved from local .env at runtime (never pinned, never committed)
            "request_settings_global": {"temperature": 0, "max_tokens": 2048, "timeout_seconds": 30},
            "request_settings_overrides": {"coordinator": {"max_tokens": 8192},
                                           "verifier": {"max_tokens": 8192},
                                           "recon": {"max_tokens": 8192}},
            "retry": {"max_attempts": 2, "transport_retry_once": True,
                      "retry_on": "finish_reason=length | empty | invalid JSON | non-object JSON | transient transport error",
                      "no_mock_fallback": True, "target_request_never_resent": True},
        },
        "cohort": {
            "n_total_cases": 70,
            "n_scored": 65,
            "n_excluded": 5,
            "excluded": elig["excluded"],
            "scored_label_distribution": elig["scored_label_distribution"],
        },
        "gates": {
            "keys_configured": True,   # validate-config at run time; not stored here
            "scored_cases_have_prep_path": True,  # verified programmatically above
            "no_secrets": True,  # no .env / live-targets*.json read
            "loopback_and_cgi_gate": "enforced at run time per batch (BENCHMARK-RUN.md)",
            "restore_exact": "enforced per batch; restore failure stops the batch",
        },
        "files": files,
        "tests": test_files,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(manifest, indent=1, sort_keys=True)
    out.write_text(text + "\n", encoding="utf-8")

    print(f"frozen_at: {frozen_at}")
    print(f"label: {label}")
    print(f"code files: {len([f for f in files.values() if f['kind']=='code'])}")
    print(f"skills: {len(skills)}, config: {len(configs)}, frozen_inputs: {len(extra)}")
    print(f"test files: {len(test_files)}")
    print(f"code_tree_sha256: {tree}")
    print(f"test_tree_sha256: {test_tree}")
    print(f"live_contract v{contract_version}: {live_contract}")
    print(f"eligibility: {eligibility}")
    print(f"baseline_tree: {baseline_tree}")
    print(f"scored cases with prep path: {len(scored)} (gate OK)")
    print(f"manifest: {out}")
    print(f"manifest sha256: {sha256_file(out)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
