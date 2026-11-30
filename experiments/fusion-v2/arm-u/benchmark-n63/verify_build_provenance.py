#!/usr/bin/env python3
"""verify_build_provenance.py — independent, stdlib-only verifier for the D-097
candidate2 build pin (``freeze-manifest-n63-campaign-d097-candidate2-2026-11-18.json``).

What it checks (fail closed — any failure is a non-zero exit with a clear message)
----------------------------------------------------------------------------------
C1 structure   the manifest loads and carries ``build_provenance`` with the required
               keys (builder path/sha256, saved builder path, inputs, build params,
               python/pyyaml versions).
C2 builder pin re-hashes the LIVE builder at ``build_provenance.builder_path`` and
               requires it to equal ``build_provenance.builder_sha256``.  A later builder
               edit therefore cannot keep emitting this revision under the same
               provenance: the verifier rejects before doing anything else.  (This is the
               only check that can be waived, and only by typing ``--allow-builder-drift``
               — it then prints a WARNING; it is never silent.)
C3 saved pin   re-hashes the SAVED builder bytes and requires them to equal both
               ``saved_builder_sha256`` and ``builder_sha256``.  A saved copy with one
               flipped byte is REJECTED HERE, before the verifier runs any builder code.
C4 stage-2 pin re-hashes the stage-2 annotator named in ``build_provenance.build_chain``.
C5 derivation  re-hashes ``derived_from_candidate`` (the base candidate), requires the
               recorded sha256, and requires ``code`` (incl. ``code.files`` and
               ``code.tests_files``) to be identical between the two manifests.
C6 inputs      re-hashes every file input in ``build_provenance.inputs`` from disk.
C7 rebuild     executes the SAVED builder bytes twice, in two isolated temp dirs, and
               requires both outputs to be byte-identical to the committed manifest.
               Skipped (``--no-rebuild``) only on explicit request.

Read-only: it writes nothing inside the workspace (only temp files).

Usage::

    python3 experiments/fusion-v2/arm-u/benchmark-n63/verify_build_provenance.py
    ... [--manifest <path>] [--saved-builder <path>] [--builder <path>]
        [--stage2 <path>] [--no-rebuild] [--allow-builder-drift]

Exit codes
----------
0 all checks passed · 2 usage/manifest problem · 3 live builder drift ·
4 saved builder drift · 5 stage-2 annotator drift · 6 derived-candidate mismatch ·
7 input drift · 8 rebuild is not byte-identical.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

N63 = Path(__file__).resolve().parent
REPO = N63.parents[3]

DEFAULT_MANIFEST = N63 / "freeze-manifest-n63-campaign-d097-candidate2-2026-11-18.json"

REQUIRED_KEYS = ("status", "builder_path", "builder_sha256", "saved_builder_path",
                 "saved_builder_sha256", "inputs", "build_params", "python_version",
                 "pyyaml_version", "build_chain", "inputs_scope")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


class Verifier:
    def __init__(self) -> None:
        self.failures = 0

    def ok(self, check: str, message: str) -> None:
        print(f"PASS {check}: {message}")

    def fail(self, check: str, code: int, message: str) -> int:
        sys.stdout.flush()
        print(f"FAIL {check}: {message}", file=sys.stderr)
        return code


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify the D-097 candidate2 build-provenance pin (stdlib only).")
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument("--saved-builder", default=None,
                        help="override the saved builder path (default: as recorded)")
    parser.add_argument("--builder", default=None,
                        help="override the live builder path (default: as recorded)")
    parser.add_argument("--stage2", default=None,
                        help="override the stage-2 annotator path (default: as recorded)")
    parser.add_argument("--no-rebuild", action="store_true", help="skip C7 (the rebuild)")
    parser.add_argument("--allow-builder-drift", action="store_true",
                        help="downgrade C2 (live builder pin) to a WARNING; never silent")
    args = parser.parse_args(argv)
    v = Verifier()

    # ---------------------------------------------------------------- C1 structure
    manifest_path = Path(args.manifest)
    if not manifest_path.is_absolute():
        manifest_path = REPO / manifest_path
    if not manifest_path.is_file():
        return v.fail("C1", 2, f"manifest not found: {manifest_path}")
    raw = manifest_path.read_bytes()
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return v.fail("C1", 2, f"manifest is not valid JSON: {exc}")
    bp = manifest.get("build_provenance")
    if not isinstance(bp, dict):
        return v.fail("C1", 2, "manifest has no build_provenance block")
    missing = [key for key in REQUIRED_KEYS if key not in bp]
    if missing:
        return v.fail("C1", 2, f"build_provenance is missing keys: {missing}")
    v.ok("C1", f"{manifest_path.name} sha256 {sha256_bytes(raw)} carries build_provenance "
               f"({len(bp['inputs'])} inputs)")

    # ---------------------------------------------------------------- C2 live builder
    builder_path = Path(args.builder) if args.builder else REPO / bp["builder_path"]
    if not builder_path.is_file():
        return v.fail("C2", 3, f"builder_path does not exist: {builder_path}")
    live_sha = sha256_file(builder_path)
    if live_sha != bp["builder_sha256"]:
        message = (f"builder drift at {bp['builder_path']}: sha256 {live_sha} != pinned "
                   f"{bp['builder_sha256']}. This revision's provenance no longer describes "
                   "the builder on disk — do NOT re-emit it under this provenance; record a "
                   "new revision instead.")
        if not args.allow_builder_drift:
            return v.fail("C2", 3, message)
        print(f"WARNING C2: {message} (--allow-builder-drift was passed)", file=sys.stderr)
        rebuild_blocked = True
    else:
        v.ok("C2", f"live builder {bp['builder_path']} still hashes to {live_sha}")
        rebuild_blocked = False

    # ---------------------------------------------------------------- C3 saved builder
    saved_path = Path(args.saved_builder) if args.saved_builder else REPO / bp["saved_builder_path"]
    if not saved_path.is_file():
        return v.fail("C3", 4, f"saved builder not found: {saved_path}")
    saved_sha = sha256_file(saved_path)
    if saved_sha != bp["saved_builder_sha256"] or saved_sha != bp["builder_sha256"]:
        return v.fail("C3", 4, f"saved builder drift at {saved_path}: sha256 {saved_sha} != "
                               f"pinned {bp['saved_builder_sha256']} (builder_sha256 "
                               f"{bp['builder_sha256']}). Refusing to execute it.")
    v.ok("C3", f"saved builder bytes hash to the pinned {saved_sha}")

    # ---------------------------------------------------------------- C4 stage-2 pin
    stage2_entry = next((entry for entry in bp["build_chain"] if entry.get("stage") == 2), None)
    if stage2_entry is None or "sha256" not in stage2_entry:
        return v.fail("C4", 5, "build_chain has no pinned stage-2 entry")
    stage2_path = Path(args.stage2) if args.stage2 else REPO / stage2_entry["path"]
    if not stage2_path.is_file():
        return v.fail("C4", 5, f"stage-2 annotator not found: {stage2_path}")
    stage2_sha = sha256_file(stage2_path)
    if stage2_sha != stage2_entry["sha256"]:
        return v.fail("C4", 5, f"stage-2 drift at {stage2_entry['path']}: sha256 {stage2_sha} "
                               f"!= pinned {stage2_entry['sha256']}")
    v.ok("C4", f"stage-2 annotator {stage2_entry['path']} hashes to {stage2_sha}")

    # ---------------------------------------------------------------- C5 derivation
    derived = manifest.get("derived_from_candidate") or {}
    if not isinstance(derived, dict) or "sha256" not in derived or "path" not in derived:
        return v.fail("C5", 6, "derived_from_candidate is missing path/sha256")
    base_path = REPO / derived["path"]
    if not base_path.is_file():
        return v.fail("C5", 6, f"derived_from_candidate file not found: {derived['path']}")
    base_raw = base_path.read_bytes()
    base_sha = sha256_bytes(base_raw)
    if base_sha != derived["sha256"]:
        return v.fail("C5", 6, f"derived candidate drift: {derived['path']} sha256 {base_sha} "
                               f"!= recorded {derived['sha256']}")
    base = json.loads(base_raw.decode("utf-8"))
    if base["code"] != manifest["code"]:
        return v.fail("C5", 6, "the code section differs from derived_from_candidate "
                               "(code.files/code.tests_files must be identical)")
    if base["previous_revision"] != manifest["previous_revision"]:
        return v.fail("C5", 6, "previous_revision differs from derived_from_candidate")
    added = set(manifest) - set(base)
    removed = set(base) - set(manifest)
    changed = {key for key in set(base) & set(manifest) if base[key] != manifest[key]}
    expected = ({"build_provenance", "derived_from_candidate"}, set(),
                {"revision", "frozen_at_note"})
    if (added, removed, changed) != expected:
        return v.fail("C5", 6, "diff scope vs the base candidate is not the declared one: "
                               f"+{sorted(added)} -{sorted(removed)} ~{sorted(changed)}")
    v.ok("C5", f"derived from {derived['path']} ({base_sha}); code section identical "
               f"({len(manifest['code']['files'])} code files, "
               f"{len(manifest['code']['tests_files'])} test files); "
               "diff is exactly +build_provenance +derived_from_candidate "
               "~revision ~frozen_at_note")

    # ---------------------------------------------------------------- C6 inputs
    drifted = []
    files = 0
    for entry in bp["inputs"]:
        if entry.get("kind") != "file":
            continue
        files += 1
        target = REPO / entry["path"]
        if not target.is_file():
            drifted.append(f"{entry['path']} (missing)")
            continue
        actual = sha256_file(target)
        if actual != entry["sha256"]:
            drifted.append(f"{entry['path']} ({actual} != {entry['sha256']})")
    if drifted:
        return v.fail("C6", 7, "input drift: " + "; ".join(drifted[:5]))
    trees = [entry for entry in bp["inputs"] if entry.get("kind") == "tree"]
    v.ok("C6", f"{files} file inputs still hash to their recorded sha256; "
               f"{len(trees)} tree inputs recorded (per-file pins live in code.files/"
               "code.tests_files, checked by C5)")

    # ---------------------------------------------------------------- C7 rebuild twice
    if args.no_rebuild or rebuild_blocked:
        reason = "--no-rebuild" if args.no_rebuild else "the live builder pin failed (C2)"
        print(f"SKIP C7: rebuild skipped ({reason})")
        return 0 if v.failures == 0 else 1

    committed = raw
    rebuilt = []
    for attempt in (1, 2):
        workdir = Path(tempfile.mkdtemp(prefix=f"verify-candidate2-{attempt}-"))
        out = workdir / "candidate2.json"
        proc = subprocess.run(
            [sys.executable, str(stage2_path), "--out", str(out),
             "--workdir", str(workdir / "stage1"), "--saved-builder", str(saved_path)],
            cwd=str(REPO), capture_output=True, text=True)
        if proc.returncode != 0:
            return v.fail("C7", 8, f"rebuild #{attempt} failed (rc={proc.returncode}):\n"
                                   f"{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}")
        data = out.read_bytes()
        rebuilt.append(sha256_bytes(data))
        if data != committed:
            diff_at = next((i for i, (x, y) in enumerate(zip(data, committed)) if x != y),
                           min(len(data), len(committed)))
            return v.fail("C7", 8, f"rebuild #{attempt} is NOT byte-identical to "
                                   f"{manifest_path.name}: rebuilt {rebuilt[-1]}, committed "
                                   f"{sha256_bytes(committed)}, first difference at byte "
                                   f"{diff_at} (lengths {len(data)}/{len(committed)})")
        print(f"PASS C7.{attempt}: rebuild #{attempt} into {out} is byte-identical "
              f"({rebuilt[-1]})")
    if len(set(rebuilt)) != 1:
        return v.fail("C7", 8, f"the two rebuilds differ from each other: {rebuilt}")
    v.ok("C7", f"two independent temp rebuilds from the saved builder bytes are "
               f"byte-identical to the committed manifest ({rebuilt[0]})")

    print(f"VERIFIER {Path(__file__).name} sha256 {sha256_file(Path(__file__).resolve())} "
          "(reader only: its hash is not embedded in the manifest)")
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
