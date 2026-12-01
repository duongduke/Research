"""Thin packaging wrapper around the Fusion v2 CLI (``experiments/fusion-v2/cli.py``).

Why a wrapper instead of editing ``cli.py``:
    ``cli.py`` and the runtime tree are pinned by the campaign freeze manifests
    (D-102/d-103).  Editing them would move frozen anchors.  This package adds a
    presentation entry point *around* that code; it does not change the method.

Subcommands
-----------
``assess``
    Forward to the frozen ``cli.py assess`` (agentic, live or fake) and render a
    human-readable verdict + evidence tree from the run's ``assess-report.json``
    + ``decisions.json``.  Use ``--json`` for the original machine payload.
``demo``
    Render one real saved assessment from a bundled snapshot.  No network, no
    LLM, no scanner, no lab.  Default on the CVE-2019-6340 confirmed-positive
    run; ``--from-run DIR`` renders any saved run directory instead.
``cli ...``
    Passthrough to the frozen CLI (``live``, ``offline-replay``,
    ``validate-config``, legacy ``demo`` ...).  An unknown first token is also
    forwarded, so ``fusion-v2 live ...`` keeps working.

The package must be installed in editable mode (``pip install -e .`` from
``experiments/fusion-v2``) so the wrapper can find ``cli.py`` next to it; the
offline ``demo`` works without that because its data ships inside the package.
"""

from __future__ import annotations

import io
import os
import sys
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from . import __version__
from .render import (
    demo_json,
    load_snapshot,
    render_assessment,
    sha256_file,
    verify_snapshot,
)

PACKAGE_DIR = Path(__file__).resolve().parent
DEMO_ROOT = PACKAGE_DIR / "demo_data"

#: Human-facing demo tokens -> bundled sample directory.
#: (Folder names are accepted too, so `--case sample-7602-not-applicable` works.)
DEMO_CASES = {
    "applicable": "sample-6340-applicable",
    "6340": "sample-6340-applicable",
    "7fq": "sample-6340-applicable",
    "sample-6340-applicable": "sample-6340-applicable",
    "not-applicable": "sample-7602-not-applicable",
    "7602": "sample-7602-not-applicable",
    "8wr": "sample-7602-not-applicable",
    "sample-7602-not-applicable": "sample-7602-not-applicable",
}
VERDICT_TO_CASE = {
    "applicable": "sample-6340-applicable",
    "not-applicable": "sample-7602-not-applicable",
}

DEMO_HELP = """usage: fusion-v2 demo [OPTIONS]

Offline presentation of a real saved assessment. No network, no LLM, no
scanner, no lab. The bundled bytes are re-hashed against SNAPSHOT.json.

  --case TOKEN        bundled case (default: applicable)
  --verdict V         choose by verdict: applicable | not-applicable
  --from-run DIR      render any saved run dir (decisions.json + assess-report.json)
  --json              print the machine-readable snapshot/decision/report
  --verbose           full reasons and excerpts
  --no-verify         skip the bundled-snapshot hash check
  -h, --help          this help

Bundled cases
  applicable (default)   sample-6340-applicable
      CVE-2019-6340 on Drupal 8.6.9 (REST/HAL on) -> Applicable,
      confirmed by a minimal payload (uid=33(www-data)).
  not-applicable         sample-7602-not-applicable
      CVE-2018-7602 on Drupal 7.59 (fixed) -> Not Applicable, branch (a) B=False
      (the changelog shows 7.59, outside the affected <7.59 range).

Aliases
  6340, 7fq, sample-6340-applicable          -> applicable
  7602, 8wr, sample-7602-not-applicable      -> not-applicable

examples
  fusion-v2 demo
  fusion-v2 demo --case not-applicable
  fusion-v2 demo --verdict not-applicable --json
  fusion-v2 demo --case 8wr --verbose
  fusion-v2 demo --from-run runs/assess-20260101T000000Z
"""

HELP = f"""fusion-v2 {__version__} - package around the frozen method runtime

usage:
  fusion-v2 assess --url URL --cve CVE-ID [cli assess options] [--json] [--verbose]
  fusion-v2 assess --demo [--case CASE] [--json] [--verbose]
  fusion-v2 demo [--case CASE | --verdict V] [--from-run DIR] [--json] [--verbose]
  fusion-v2 cli <frozen-cli-arguments>          # live / offline-replay / validate-config ...
  fusion-v2 <frozen-cli-arguments>              # unknown first token -> same passthrough

assess:
  Runs the agentic assessment exactly as `python3 cli.py assess ...` and then
  prints VERDICT + B/P_i/impact_confirmed + a short provenance summary.  The
  full machine report remains in <out>/assess-report.json.  --json prints the
  original JSON payload instead of the rendering.

demo (offline, safe to present):
  Replays a real saved assessment bundled in fusion_v2/demo_data/.  Requires no
  lab, no network, no DeepSeek key and no nuclei binary.
    --case applicable     (default) CVE-2019-6340 -> Applicable, confirmed
    --case not-applicable          CVE-2018-7602 -> Not Applicable (B=False)
    aliases: 6340/7fq, 7602/8wr, or the full sample directory name
  --from-run DIR renders any directory that contains decisions.json +
  assess-report.json.  See `fusion-v2 demo --help` for every demo option.

examples:
  pip install -e .
  fusion-v2 demo
  fusion-v2 demo --case not-applicable
  fusion-v2 demo --json
  fusion-v2 assess --url http://127.0.0.1:8083 --cve CVE-2021-41773 \\
      --provider deepseek --transport http --tools auto --allow-native-tools
  fusion-v2 cli live --transport http --provider deepseek \\
      --target-config config/live-targets.labtest.json --cases CVE-2019-6340__rest_on_869

frozen anchors are untouched: this wrapper only reads run artefacts.
"""


def _find_root() -> Path:
    """Locate the fusion-v2 source directory that holds ``cli.py``."""
    env = os.environ.get("FUSION_V2_ROOT")
    candidates: List[Path] = []
    if env:
        candidates.append(Path(env).expanduser())
    candidates.append(PACKAGE_DIR.parent)
    candidates.extend(PACKAGE_DIR.parent.parents)
    for candidate in candidates:
        root = candidate.resolve()
        if (root / "cli.py").is_file() and (root / "runtime").is_dir():
            return root
    raise RuntimeError(
        "cannot locate the Fusion v2 runtime (cli.py next to the fusion_v2 package). "
        "Install in editable mode from experiments/fusion-v2 (`pip install -e .`) "
        "or set FUSION_V2_ROOT to that directory."
    )


def _load_frozen_cli():
    root = _find_root()
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    import cli as frozen_cli  # noqa: PLC0415  (deliberate lazy import)

    return frozen_cli


# --------------------------------------------------------------------------- #
# argument helpers
# --------------------------------------------------------------------------- #
def _pop_flag(argv: List[str], name: str) -> bool:
    present = False
    while name in argv:
        argv.remove(name)
        present = True
    return present


def _option_value(argv: List[str], name: str) -> Optional[str]:
    """Return the value of ``--name value`` / ``--name=value`` without removing it."""
    for index, token in enumerate(argv):
        if token == name and index + 1 < len(argv):
            return argv[index + 1]
        if token.startswith(name + "="):
            return token.split("=", 1)[1]
    return None


def _has_option(argv: List[str], name: str) -> bool:
    return any(token == name or token.startswith(name + "=") for token in argv)


# --------------------------------------------------------------------------- #
# assess
# --------------------------------------------------------------------------- #
def cmd_assess(argv: List[str]) -> int:
    argv = list(argv)
    as_json = _pop_flag(argv, "--json")
    verbose = _pop_flag(argv, "--verbose")
    if _pop_flag(argv, "--demo"):
        demo_argv: List[str] = []
        for option in ("--case", "--verdict", "--from-run"):
            value = _option_value(argv, option)
            if value is not None:
                demo_argv.extend([option, value])
        if as_json:
            demo_argv.append("--json")
        if verbose:
            demo_argv.append("--verbose")
        if _pop_flag(argv, "--no-verify"):
            demo_argv.append("--no-verify")
        return cmd_demo(demo_argv)

    if not argv:
        print(HELP)
        return 0

    frozen = _load_frozen_cli()
    if argv[0] in ("-h", "--help"):
        # show the frozen assess options; the wrapper adds only --json/--verbose
        try:
            frozen.main(["assess", "--help"])
        except SystemExit as exc:  # argparse --help
            return int(exc.code or 0)
        return 0

    root = _find_root()

    out_dir: Optional[Path]
    explicit_out = _option_value(argv, "--out")
    explicit_run = _option_value(argv, "--run-id")
    if explicit_out:
        out_dir = Path(explicit_out).expanduser()
    elif explicit_run:
        out_dir = root / "runs" / explicit_run
    else:
        run_id = "assess-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_dir = root / "runs" / run_id
        argv.extend(["--out", str(out_dir)])

    buffer = io.StringIO()
    try:
        with redirect_stdout(buffer):
            rc = int(frozen.main(["assess", *argv]))
    except SystemExit as exc:  # argparse errors
        sys.stderr.write(buffer.getvalue())
        return int(exc.code or 2)
    except Exception as exc:  # keep the wrapper from hiding a crash
        sys.stderr.write(buffer.getvalue())
        print(f"fusion-v2 assess: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    if as_json:
        sys.stdout.write(buffer.getvalue())
        return rc

    report_path = out_dir / "assess-report.json"
    decisions_path = out_dir / "decisions.json"
    if not report_path.is_file():
        # no run artefact (e.g. rejected URL / existing dir): show the CLI message
        sys.stdout.write(buffer.getvalue())
        return rc

    import json as _json

    report = _json.loads(report_path.read_text(encoding="utf-8"))
    decisions_doc = _json.loads(decisions_path.read_text(encoding="utf-8")) if decisions_path.is_file() else {}
    decisions = decisions_doc.get("decisions") or []
    decision = decisions[0] if decisions else None
    print(render_assessment(report, decision, verbose=verbose))
    print(f"\n run artefacts: {out_dir}")
    return rc


# --------------------------------------------------------------------------- #
# demo
# --------------------------------------------------------------------------- #
def cmd_demo(argv: List[str]) -> int:
    argv = list(argv)
    if any(token in ("-h", "--help") for token in argv):
        print(DEMO_HELP)
        return 0

    as_json = _pop_flag(argv, "--json")
    verbose = _pop_flag(argv, "--verbose")
    no_verify = _pop_flag(argv, "--no-verify")

    from_run = _option_value(argv, "--from-run")
    case_token = _option_value(argv, "--case")
    verdict = _option_value(argv, "--verdict")
    leftover = list(argv)
    # drop the recognised option + its value so a typo does not go unnoticed
    cleaned: List[str] = []
    skip = False
    for token in leftover:
        if skip:
            skip = False
            continue
        if token in ("--from-run", "--case", "--verdict"):
            skip = True
            continue
        if token.startswith(("--from-run=", "--case=", "--verdict=")):
            continue
        cleaned.append(token)
    if cleaned:
        print(f"fusion-v2 demo: unrecognised argument(s): {' '.join(cleaned)}", file=sys.stderr)
        return 2

    if from_run and (case_token or verdict):
        print("fusion-v2 demo: use either --from-run or --case/--verdict, not both", file=sys.stderr)
        return 2

    if verdict is not None and verdict not in VERDICT_TO_CASE:
        print(
            f"fusion-v2 demo: --verdict must be one of {sorted(VERDICT_TO_CASE)} (got {verdict!r})",
            file=sys.stderr,
        )
        return 2

    if case_token is not None and verdict is not None:
        case_dir = DEMO_CASES.get(case_token, case_token)
        if case_dir != VERDICT_TO_CASE[verdict]:
            print(
                f"fusion-v2 demo: --case {case_token!r} ({case_dir}) conflicts with "
                f"--verdict {verdict!r} ({VERDICT_TO_CASE[verdict]})",
                file=sys.stderr,
            )
            return 2

    if from_run:
        run_dir = Path(from_run).expanduser()
        if not (run_dir / "assess-report.json").is_file():
            print(f"fusion-v2 demo: {run_dir} has no assess-report.json", file=sys.stderr)
            return 2
        import json as _json

        report = _json.loads((run_dir / "assess-report.json").read_text(encoding="utf-8"))
        decision = None
        decisions_path = run_dir / "decisions.json"
        if decisions_path.is_file():
            decisions = (_json.loads(decisions_path.read_text(encoding="utf-8")) or {}).get("decisions") or []
            decision = decisions[0] if decisions else None
        snapshot = {
            "sample_id": run_dir.name,
            "label": "saved run directory (rendered in place; nothing copied)",
            "source": {"run_dir": str(run_dir)},
        }
        if as_json:
            print(demo_json(snapshot, report, decision))
        else:
            print(render_assessment(report, decision, snapshot=snapshot, verbose=verbose))
        return 0

    requested = case_token or (VERDICT_TO_CASE[verdict] if verdict else "applicable")
    sample_name = DEMO_CASES.get(requested)
    if sample_name is None and (DEMO_ROOT / requested).is_dir():
        sample_name = requested
    if sample_name is None:
        available = ", ".join(sorted(DEMO_CASES)) + " (or a sample directory name)"
        print(f"fusion-v2 demo: unknown case {requested!r}; accepted: {available}", file=sys.stderr)
        return 2
    sample_dir = DEMO_ROOT / sample_name
    if not sample_dir.is_dir():
        print(f"fusion-v2 demo: bundled sample missing at {sample_dir}", file=sys.stderr)
        return 2

    snapshot, report, decision = load_snapshot(sample_dir)
    if not report:
        print(f"fusion-v2 demo: {sample_dir} has no assess-report.json", file=sys.stderr)
        return 2

    if not no_verify:
        problems = verify_snapshot(sample_dir, snapshot)
        if problems:
            print("fusion-v2 demo: snapshot verification FAILED", file=sys.stderr)
            for problem in problems:
                print("  - " + problem, file=sys.stderr)
            return 3

    if as_json:
        print(demo_json(snapshot, report, decision))
    else:
        print(render_assessment(report, decision, snapshot=snapshot, verbose=verbose))
        if not no_verify:
            print(f" snapshot verified: {len((snapshot.get('files') or {}))} files match SNAPSHOT.json")
    return 0


# --------------------------------------------------------------------------- #
# passthrough
# --------------------------------------------------------------------------- #
def _passthrough(argv: List[str]) -> int:
    frozen = _load_frozen_cli()
    return int(frozen.main(list(argv)))


def _dispatch(args: List[str]) -> int:
    if not args:
        print(HELP)
        return 0
    if args[0] in ("-h", "--help", "help"):
        print(HELP)
        return 0
    if args[0] in ("-V", "--version"):
        print(f"fusion-v2 {__version__}")
        return 0
    if args[0] == "assess":
        return cmd_assess(args[1:])
    if args[0] == "demo":
        return cmd_demo(args[1:])
    if args[0] == "cli":
        if len(args) == 1:
            print(HELP)
            return 0
        return _passthrough(args[1:])
    # backward compatible: anything else is the frozen CLI
    return _passthrough(args)


def main(argv: Optional[List[str]] = None) -> int:
    # keep argparse help readable when invoked as `python -m fusion_v2`
    if sys.argv:
        sys.argv[0] = "fusion-v2"
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        return _dispatch(args)
    except RuntimeError as exc:  # runtime not found / unusable install
        print(f"fusion-v2: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
