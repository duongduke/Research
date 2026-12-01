#!/usr/bin/env python3
"""Build the bundled offline-demo snapshot from a real saved assessment.

The demo must be *real captured evidence*, not a fabricated example.  This
script copies the two method artefacts plus the decisive raw captures from an
existing run directory and records sha256 for every copied byte, so
``fusion-v2 demo`` can re-verify the snapshot before rendering.

Usage (from ``experiments/fusion-v2``)::

    python3 packaging/build_demo_snapshot.py \
        --run-dir arm-u/benchmark-n63/targeted-d103-2026-11-26/phase2-v2/v2-on/runs/7fq \
        --raw-dir arm-u/benchmark-n63/targeted-d103-2026-11-26/raw/7fq \
        --out fusion_v2/demo_data/sample-6340-applicable \
        --sample-id sample-6340-applicable \
        --label "CVE-2019-6340 on Drupal 8.6.9 (REST/HAL on): Applicable, confirmed by minimal payload"

Nothing is edited: the JSON and the exchange captures are byte-for-byte copies.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
FUSION_ROOT = HERE.parent


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def rel_to_fusion(path: Path) -> str:
    try:
        return path.resolve().relative_to(FUSION_ROOT).as_posix()
    except ValueError:
        return path.resolve().as_posix()


def copy_with_hash(src: Path, dst: Path) -> dict:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    return {
        "sha256": sha256_file(dst),
        "bytes": dst.stat().st_size,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--run-dir", required=True, help="saved run dir with decisions.json + assess-report.json")
    parser.add_argument("--raw-dir", default=None, help="dir with the raw exchange captures for the case")
    parser.add_argument(
        "--raw-glob", default="*exchange*.txt",
        help="which raw capture files to bundle (default: *exchange*.txt)",
    )
    parser.add_argument("--out", required=True, help="destination sample dir (e.g. fusion_v2/demo_data/...)")
    parser.add_argument("--sample-id", required=True)
    parser.add_argument("--label", required=True, help="one-line description shown by the demo")
    parser.add_argument("--provenance-doc", default=None, help="workspace doc that describes the run")
    parser.add_argument("--force", action="store_true", help="overwrite a non-empty destination")
    args = parser.parse_args(argv)

    run_dir = Path(args.run_dir).expanduser().resolve()
    out_dir = Path(args.out).expanduser().resolve()
    for name in ("decisions.json", "assess-report.json"):
        if not (run_dir / name).is_file():
            print(f"error: {run_dir / name} not found", file=sys.stderr)
            return 2
    if out_dir.exists() and any(out_dir.iterdir()) and not args.force:
        print(f"error: {out_dir} is not empty (use --force to overwrite)", file=sys.stderr)
        return 2
    if out_dir.exists() and args.force:
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    files = {}
    for name in ("decisions.json", "assess-report.json"):
        files[name] = copy_with_hash(run_dir / name, out_dir / name)

    artifact_map = {}
    raw_sources = []
    raw_dir = Path(args.raw_dir).expanduser().resolve() if args.raw_dir else None
    if raw_dir and raw_dir.is_dir():
        for src in sorted(raw_dir.glob(args.raw_glob)):
            dst_rel = Path("evidence") / src.name
            files[dst_rel.as_posix()] = copy_with_hash(src, out_dir / dst_rel)
            artifact_map[files[dst_rel.as_posix()]["sha256"]] = dst_rel.as_posix()
            raw_sources.append(rel_to_fusion(src))

    source = {
        "run_dir": rel_to_fusion(run_dir),
        "raw_dir": rel_to_fusion(raw_dir) if raw_dir else None,
        "raw_files": raw_sources,
        "provenance_doc": args.provenance_doc,
    }
    snapshot = {
        "sample_id": args.sample_id,
        "kind": "real saved assessment snapshot (verbatim copies; rendering only)",
        "label": args.label,
        "source": source,
        "files": files,
        "artifact_map": artifact_map,
        "built_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "note": (
            "No field was edited. decisions.json / assess-report.json are byte-identical to the "
            "source run; evidence/ holds byte-identical raw exchange captures (Authorization "
            "headers were already redacted by the method runtime). "
            "Verify with: fusion-v2 demo (re-hashes every file)."
        ),
    }
    (out_dir / "SNAPSHOT.json").write_text(
        json.dumps(snapshot, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8"
    )

    readme = f"""# Offline demo snapshot - {args.sample_id}

{args.label}

This directory is a **byte-for-byte snapshot of a real saved assessment**; no
field was edited.  It ships with `fusion-v2 demo` so the verdict + evidence tree
can be shown without a lab, network, LLM or scanner.

- source run: `{source['run_dir']}`
- raw captures: `{source['raw_dir'] or '-'}`
- provenance doc: `{source['provenance_doc'] or '-'}`
- built: {snapshot['built_at_utc']}

Files and their sha256 are listed in `SNAPSHOT.json`; `fusion-v2 demo`
re-hashes them before rendering and fails closed on a mismatch.
"""
    (out_dir / "README.md").write_text(readme, encoding="utf-8")

    print(f"snapshot written: {out_dir}")
    for rel, meta in sorted(files.items()):
        print(f"  {meta['sha256']}  {meta['bytes']:>8}  {rel}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
