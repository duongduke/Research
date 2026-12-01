#!/usr/bin/env python3
"""Offline self-check for the Fusion v2 packaging + demo.

Runs only in-process/subprocess offline paths: no network, no lab, no DeepSeek
key, no nuclei binary.  It exercises the console entry point, the bundled demo
(rendering + snapshot hash verification), ``--from-run`` and one fake-transport
``assess`` run.

Usage:
    cd experiments/fusion-v2
    python3 packaging/smoke_packaging.py
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
FUSION_ROOT = HERE.parent
PACKAGE = FUSION_ROOT / "fusion_v2"
SAMPLE = PACKAGE / "demo_data" / "sample-6340-applicable"
SAMPLE_NA = PACKAGE / "demo_data" / "sample-7602-not-applicable"
RUN_8WR = (
    FUSION_ROOT
    / "arm-u/benchmark-n63/targeted-d103-2026-11-26/phase2-v2/v2-on/runs/8wr"
)
FAKE_URL = "http://127.0.0.1:8830"

FAILURES = []


def check(name: str, condition: bool, detail: str = "") -> None:
    status = "PASS" if condition else "FAIL"
    print(f"[{status}] {name}" + (f" - {detail}" if detail and not condition else ""))
    if not condition:
        FAILURES.append(name)


def run(args, **kwargs):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(FUSION_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "fusion_v2", *args],
        cwd=str(FUSION_ROOT),
        capture_output=True,
        text=True,
        env=env,
        **kwargs,
    )


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    # 1. help / version
    result = run(["--help"])
    check("--help exits 0", result.returncode == 0, result.stderr)
    check("--help mentions assess/demo", "assess" in result.stdout and "demo" in result.stdout)

    # 2. demo rendering (default: applicable)
    result = run(["demo"])
    check("demo exits 0", result.returncode == 0, result.stderr)
    out = result.stdout
    for needle in ("VERDICT     Applicable", "CVE-2019-6340", "impact_confirmed", "EVIDENCE TREE"):
        check(f"demo output contains {needle!r}", needle in out)

    # 2b. demo --help lists both bundled cases and the selection flags
    result = run(["demo", "--help"])
    check("demo --help exits 0", result.returncode == 0, result.stderr)
    for needle in ("--case TOKEN", "--verdict V", "not-applicable", "sample-7602-not-applicable"):
        check(f"demo --help mentions {needle!r}", needle in result.stdout)

    # 2c. not-applicable case via --case, --verdict and the short alias
    for label, args in (
        ("--case not-applicable", ["--case", "not-applicable"]),
        ("--verdict not-applicable", ["--verdict", "not-applicable"]),
        ("--case 8wr", ["--case", "8wr"]),
    ):
        result = run(["demo", *args])
        check(f"demo {label} exits 0", result.returncode == 0, result.stderr)
        check(f"demo {label} verdict Not Applicable", "VERDICT     Not Applicable" in result.stdout)
        check(f"demo {label} shows B=False", "B (affected build) ............... False" in result.stdout)
        check(f"demo {label} shows branch a", "branch a" in result.stdout)

    result = run(["demo", "--case", "applicable"])
    check("demo --case applicable exits 0", result.returncode == 0, result.stderr)
    check("demo --case applicable verdict", "VERDICT     Applicable" in result.stdout)

    # 2d. conflicting / unknown selectors fail closed
    result = run(["demo", "--case", "applicable", "--verdict", "not-applicable"])
    check("demo conflicting case/verdict exits 2", result.returncode == 2, result.stderr)
    result = run(["demo", "--case", "does-not-exist"])
    check("demo unknown case exits 2", result.returncode == 2, result.stderr)

    # 3. demo --json
    result = run(["demo", "--json"])
    check("demo --json exits 0", result.returncode == 0, result.stderr)
    try:
        payload = json.loads(result.stdout)
    except ValueError as exc:
        payload = None
        check("demo --json is valid JSON", False, str(exc))
    if payload:
        check("demo --json verdict Applicable", payload["report"]["prediction"] == "Applicable")
        check("demo --json has B/P_i", "B" in payload["decision"] and "P_i" in payload["decision"])
        check("demo --json lists 3 snapshot files", len(payload["snapshot"]["files"]) == 3)

    result = run(["demo", "--case", "not-applicable", "--json"])
    check("demo NA --json exits 0", result.returncode == 0, result.stderr)
    try:
        payload_na = json.loads(result.stdout)
    except ValueError as exc:
        payload_na = None
        check("demo NA --json is valid JSON", False, str(exc))
    if payload_na:
        check("demo NA --json verdict Not Applicable", payload_na["report"]["prediction"] == "Not Applicable")
        check("demo NA --json B is False", payload_na["decision"]["B"] in (False, "False"))
        check("demo NA --json lists 4 snapshot files", len(payload_na["snapshot"]["files"]) == 4)

    # 4. snapshot hashes (both bundled cases)
    for sample_dir in (SAMPLE, SAMPLE_NA):
        snapshot = json.loads((sample_dir / "SNAPSHOT.json").read_text(encoding="utf-8"))
        mismatches = [
            rel for rel, meta in snapshot["files"].items()
            if not (sample_dir / rel).is_file() or sha256(sample_dir / rel) != meta["sha256"]
        ]
        check(f"snapshot hashes match {sample_dir.name}", not mismatches, ", ".join(mismatches))

    # 5. --from-run on a different real verdict (Not Applicable branch a)
    if RUN_8WR.is_dir():
        result = run(["demo", "--from-run", str(RUN_8WR)])
        check("demo --from-run exits 0", result.returncode == 0, result.stderr)
        check("--from-run shows Not Applicable", "VERDICT     Not Applicable" in result.stdout)
        check("--from-run shows branch a", "branch a" in result.stdout)
    else:
        print(f"[SKIP] --from-run sample not present: {RUN_8WR}")

    # 6. assess on the frozen fake transport (no lab / no model)
    with tempfile.TemporaryDirectory(prefix="fusion-v2-smoke-") as tmp:
        tmp_path = Path(tmp)
        fake = tmp_path / "fake-responses.json"
        fake.write_text(json.dumps({
            f"GET {FAKE_URL}/wp-content/plugins/wps-hide-login/readme.txt": {
                "status": 200, "headers": {"Content-Type": "text/plain"},
                "body": "=== WPS Hide Login ===\nStable tag: 1.9\n",
            },
            f"GET {FAKE_URL}/wp-login.php": {
                "status": 302,
                "headers": {"Location": f"{FAKE_URL}/-/-/-/-/-/-/-/-/-/-/"},
            },
        }), encoding="utf-8")
        out_dir = tmp_path / "run"
        result = run([
            "assess", "--url", FAKE_URL, "--cve", "CVE-2021-24917",
            "--provider", "mock", "--transport", "fake", "--tools", "on",
            "--case-id", "CVE-2021-24917__vuln",
            "--fake-responses", str(fake), "--run-id", "packaging-smoke",
            "--out", str(out_dir),
        ])
        check("assess (fake) exits 0", result.returncode == 0, result.stderr)
        check("assess renders Applicable", "VERDICT     Applicable" in result.stdout)
        check("assess wrote assess-report.json", (out_dir / "assess-report.json").is_file())
        check("assess wrote decisions.json", (out_dir / "decisions.json").is_file())

    print()
    if FAILURES:
        print(f"FAILED: {len(FAILURES)} check(s): {FAILURES}")
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
