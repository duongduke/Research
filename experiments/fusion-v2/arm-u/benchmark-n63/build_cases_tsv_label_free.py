#!/usr/bin/env python3
"""build_cases_tsv_label_free.py — the label-free N=63 scanner cases TSV.

Input (evaluator-side, read-only): the campaign freeze manifest
``freeze-manifest-n63-campaign-d095-2026-11-17.json`` (sha256 ``7b23b980…``; the
D-095 re-pin of the D-094 ``acd19207…`` / D-093c ``f1113998…`` / D-093b ``7576c335…``
/ D-091 ``6c305af5…`` / pre-D-091 ``e56fce11…`` manifests — only the code/tests pins
moved at each amendment, the ``cohort_ingress_state_restore.cases`` block this script
reads is unchanged, so the emitted TSV is byte-identical across all of them),
``cohort_ingress_state_restore.cases``.

Output: ``fusion-v2-live/cases-n63-label-free.tsv`` with exactly four columns —

    token   case_id   cve_id   hostname

Those are the only fields ``run_all.py`` needs to build the per-case ``assess``
argv (``--url http://<hostname>:18080 --cve <cve_id> --case-id <case_id>``).

Deliberately **excluded** (evaluator-side; D-087 §6 "GT + evaluator metadata never
enter the scanner"): the ground-truth label, ``build``, ``config_state``,
``clone_container``, ``clone_backend_port``, ``app_group``, ``ingress_url``.

The script fails closed: wrong row count, a duplicate token, an unexpected column,
or any forbidden substring in the emitted header aborts before writing.

Usage::

    python3 experiments/fusion-v2/arm-u/benchmark-n63/build_cases_tsv_label_free.py \
        [--out <path>] [--check]
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sys
from pathlib import Path

N63 = Path(__file__).resolve().parent
DEFAULT_MANIFEST = N63 / "freeze-manifest-n63-campaign-d095-2026-11-17.json"
DEFAULT_OUT = N63 / "fusion-v2-live" / "cases-n63-label-free.tsv"

MANIFEST_SHA256 = "7b23b980e8a61be2e52aac5b00291a7d7b440cf68a7dd39c4a91e600dbd78efb"
EXPECTED_N = 63

COLUMNS = ("token", "case_id", "cve_id", "hostname")
FORBIDDEN = (
    "gt", "ground_truth", "label", "branch", "build", "config_state",
    "clone_container", "clone_backend_port", "clone_backend", "port",
    "app_group", "ingress_url", "scored", "container", "db",
)


class CohortError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def rows_from_manifest(manifest_path: Path) -> list:
    actual = sha256_file(manifest_path)
    if actual != MANIFEST_SHA256:
        raise CohortError(
            f"campaign manifest drift: {manifest_path} sha256 {actual} != {MANIFEST_SHA256}. "
            "The label-free TSV is derived from the frozen campaign manifest; "
            "a different manifest means a different cohort.")
    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    block = doc["cohort_ingress_state_restore"]
    cohort = block["cohort"]
    cases = block["cases"]
    if cohort.get("n") != EXPECTED_N or len(cases) != EXPECTED_N:
        raise CohortError(
            f"cohort n={cohort.get('n')!r} with {len(cases)} rows; expected {EXPECTED_N}")
    rows = []
    for entry in cases:
        missing = [c for c in COLUMNS if not entry.get(c)]
        if missing:
            raise CohortError(f"case {entry.get('case_id')!r} missing {missing}")
        host = entry["hostname"]
        if not host.endswith(".lab.test") or not host.startswith("case-"):
            raise CohortError(f"case {entry['token']!r}: unexpected hostname {host!r}")
        if host != f"case-{entry['token']}.lab.test":
            raise CohortError(
                f"case {entry['token']!r}: hostname {host!r} is not case-{entry['token']}.lab.test")
        rows.append({c: entry[c] for c in COLUMNS})
    tokens = [r["token"] for r in rows]
    case_ids = [r["case_id"] for r in rows]
    if len(set(tokens)) != EXPECTED_N:
        raise CohortError(f"duplicate token(s): {sorted(t for t in set(tokens) if tokens.count(t) > 1)}")
    if len(set(case_ids)) != EXPECTED_N:
        raise CohortError("duplicate case_id in the cohort")
    return rows


def render(rows: list) -> str:
    # header tripwire: a forbidden column name can never appear
    lowered = [c.lower() for c in COLUMNS]
    leaked = [c for c in lowered for bad in FORBIDDEN if c == bad or bad in c]
    if leaked:
        raise CohortError(f"forbidden column(s) in the label-free header: {leaked}")
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(COLUMNS), delimiter="\t",
                            lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return buf.getvalue()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--check", action="store_true",
                        help="verify the existing output instead of writing it")
    args = parser.parse_args(argv)

    rows = rows_from_manifest(args.manifest)
    text = render(rows)
    if args.check:
        if not args.out.is_file():
            print(f"FAIL: {args.out} does not exist", file=sys.stderr)
            return 1
        if args.out.read_text(encoding="utf-8") != text:
            print(f"FAIL: {args.out} is not the label-free projection of the manifest",
                  file=sys.stderr)
            return 1
        print(f"OK: {args.out} ({len(rows)} rows, sha256 {sha256_file(args.out)})")
        return 0

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8")
    n_cves = len({r["cve_id"] for r in rows})
    print(f"wrote {args.out}: {len(rows)} rows, {n_cves} unique CVEs, "
          f"columns={list(COLUMNS)}, sha256={sha256_file(args.out)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
