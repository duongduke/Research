#!/usr/bin/env python3
"""verify_build_provenance_d103.py — independent, stdlib-only verifier for the
OFFICIAL d103 revision (``freeze-manifest-n63-campaign-d103-2026-11-26.json``).

The d102 verifier (``verify_build_provenance_d102.py``) checks the d102 release shape.
The d103 release has the same documented shape (``released_from`` + two repointed test
pins), so this is a separate reader with its own predecessor/decision pins.  Neither
verifier's hash is embedded in any manifest: they only read.

What it checks (fail closed — any failure is a non-zero exit with a clear message)
---------------------------------------------------------------------------------
C1 structure   manifest loads and carries ``build_provenance`` with the required keys.
C2 builder pin re-hashes the LIVE builder and requires ``builder_sha256``; a later
               builder edit fails closed (``--allow-builder-drift`` downgrades it to a
               WARNING and skips C7; never silent, never the default).
C3 saved pin   re-hashes the SAVED builder bytes and requires them to equal both
               ``saved_builder_sha256`` and ``builder_sha256``.
C4 chain pins  re-hashes every pinned annotator in ``build_chain`` (stage 1.5 and the
               stage-2 release annotator).
C5 derivation  verifies ``released_from`` (candidate sha + revision), then requires:
               ``code.files`` identical to the candidate; the test path set identical;
               exactly the two declared test pins moved; ``tests_tree_sha256`` equal to
               the hash of the released per-file map AND different from the candidate's;
               the d096 ``provenance_gap`` carried verbatim from the d099 revision
               except the two live pin fields (which must describe this revision's
               pins); the official differs from the candidate only in the two test
               pins + tree + revision/frozen_at_note/released_from/build_provenance.
C6 inputs      re-hashes every file input in ``build_provenance.inputs`` from disk.
C7 rebuild     executes the pinned release stage twice, in two isolated temp dirs, and
               requires both outputs to be byte-identical to the committed manifest
               (the release stage re-runs stage 1 from the saved builder bytes, so this
               is a rebuild of the whole release).  Skipped only on explicit request.

Usage::

    python3 experiments/fusion-v2/arm-u/benchmark-n63/verify_build_provenance_d103.py
    ... [--manifest <path>] [--saved-builder <path>] [--builder <path>]
        [--stage2 <path>] [--no-rebuild] [--allow-builder-drift]

Exit codes
----------
0 all checks passed · 2 usage/manifest problem · 3 live builder drift ·
4 saved builder drift · 5 build-chain annotator drift · 6 derivation mismatch ·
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

DEFAULT_MANIFEST = N63 / "freeze-manifest-n63-campaign-d103-2026-11-26.json"

REQUIRED_KEYS = ("status", "builder_path", "builder_sha256", "saved_builder_path",
                 "saved_builder_sha256", "inputs", "build_params", "python_version",
                 "pyyaml_version", "build_chain", "inputs_scope", "release_scope")

ALLOWED_TEST_CHANGES = (
    "experiments/fusion-v2/tests/test_phase27_d087_campaign_freeze.py",
    "experiments/fusion-v2/tests/test_phase29_d087_label_free_cases.py",
)

GAP_LIVE_KEYS = ("this_revision_pins_sha256",
                 "this_revision_pins_observation_goal_sha256")

#: allowed difference roots between the candidate (input milestone) and this release.
RELEASE_ROOTS = {"revision", "frozen_at_note", "released_from", "build_provenance"}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


def tree_hash(per_file: dict) -> str:
    return sha256_bytes(("\n".join(sorted(f"{rel} {digest}"
                                          for rel, digest in per_file.items()))
                         + "\n").encode("utf-8"))


def leaf_changes(left, right, prefix="") -> list:
    changed = []
    if isinstance(left, dict) and isinstance(right, dict):
        for key in sorted(set(left) | set(right)):
            path = f"{prefix}.{key}" if prefix else key
            if key not in left or key not in right:
                changed.append(path)
            else:
                changed.extend(leaf_changes(left[key], right[key], path))
        return changed
    if isinstance(left, list) and isinstance(right, list):
        if len(left) != len(right):
            changed.append(prefix)
            return changed
        for index, (a, b) in enumerate(zip(left, right)):
            changed.extend(leaf_changes(a, b, f"{prefix}[{index}]"))
        return changed
    if left != right:
        changed.append(prefix)
    return changed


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
        description="Verify the OFFICIAL d103 build-provenance pin (stdlib only).")
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument("--saved-builder", default=None,
                        help="override the saved builder path (default: as recorded)")
    parser.add_argument("--builder", default=None,
                        help="override the live builder path (default: as recorded)")
    parser.add_argument("--stage2", default=None,
                        help="override the stage-2 release annotator path (default: as recorded)")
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
    if not isinstance(manifest.get("released_from"), dict):
        return v.fail("C1", 2, "the d103 release must carry released_from")
    v.ok("C1", f"{manifest_path.name} sha256 {sha256_bytes(raw)} carries build_provenance "
               f"({len(bp['inputs'])} inputs) + released_from")

    # ---------------------------------------------------------------- C2 live builder
    builder_path = Path(args.builder) if args.builder else REPO / bp["builder_path"]
    if not builder_path.is_file():
        return v.fail("C2", 3, f"builder_path does not exist: {builder_path}")
    live_sha = sha256_file(builder_path)
    rebuild_blocked = False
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

    # ---------------------------------------------------------------- C4 chain pins
    chain = {entry.get("stage"): entry for entry in bp["build_chain"]}
    for stage in (1.5, 2):
        entry = chain.get(stage)
        if entry is None or "sha256" not in entry:
            return v.fail("C4", 5, f"build_chain has no pinned stage-{stage} entry")
        if stage == 2 and args.stage2:
            path = Path(args.stage2)
        else:
            path = REPO / entry["path"]
        if not path.is_file():
            return v.fail("C4", 5, f"stage-{stage} annotator not found: {path}")
        actual = sha256_file(path)
        if actual != entry["sha256"]:
            return v.fail("C4", 5, f"stage-{stage} drift at {entry['path']}: sha256 "
                                   f"{actual} != pinned {entry['sha256']}")
        v.ok(f"C4.{stage}", f"stage-{stage} annotator {entry['path']} hashes to {actual}")

    # ---------------------------------------------------------------- C5 derivation
    released_from = manifest["released_from"]
    milestone_path = REPO / released_from["path"]
    if not milestone_path.is_file():
        return v.fail("C5", 6, f"input milestone not found: {released_from['path']}")
    milestone_raw = milestone_path.read_bytes()
    if sha256_bytes(milestone_raw) != released_from["sha256"]:
        return v.fail("C5", 6, f"input milestone drift: {released_from['path']} sha256 "
                               f"{sha256_bytes(milestone_raw)} != recorded "
                               f"{released_from['sha256']}")
    milestone = json.loads(milestone_raw.decode("utf-8"))
    if milestone.get("revision") != released_from.get("revision"):
        return v.fail("C5", 6, "the input milestone's revision disagrees with released_from")
    if manifest["code"]["files"] != milestone["code"]["files"]:
        return v.fail("C5", 6, "code.files differs from the input milestone (the release "
                               "must not move runtime code)")
    if set(manifest["code"]["tests_files"]) != set(milestone["code"]["tests_files"]):
        return v.fail("C5", 6, "the test file set differs from the input milestone")
    moved = {rel for rel, digest in manifest["code"]["tests_files"].items()
             if milestone["code"]["tests_files"][rel] != digest}
    if moved != set(ALLOWED_TEST_CHANGES):
        return v.fail("C5", 6, f"the test-pin diff is not exactly the two declared "
                               f"repoints: {sorted(moved)}")
    recomputed = tree_hash(manifest["code"]["tests_files"])
    if recomputed != manifest["code"]["tests_tree_sha256"]:
        return v.fail("C5", 6, f"tests_tree_sha256 is not the hash of tests_files "
                               f"({manifest['code']['tests_tree_sha256']} != {recomputed})")
    if recomputed == milestone["code"]["tests_tree_sha256"]:
        return v.fail("C5", 6, "tests_tree_sha256 did not move at release time")

    previous = manifest["previous_revision"]
    predecessor_path = REPO / previous["superseded_manifest_path"]
    if not predecessor_path.is_file():
        return v.fail("C5", 6, "the predecessor (d102) manifest is missing")
    predecessor_raw = predecessor_path.read_bytes()
    if sha256_bytes(predecessor_raw) != previous["superseded_manifest_sha256"]:
        return v.fail("C5", 6, "the predecessor (d102) manifest sha256 does not match "
                               "previous_revision.superseded_manifest_sha256")
    predecessor = json.loads(predecessor_raw.decode("utf-8"))
    gap = previous.get("provenance_gap") or {}
    old_gap = predecessor["previous_revision"]["provenance_gap"]
    carried = {k: val for k, val in gap.items() if k not in GAP_LIVE_KEYS}
    expected = {k: val for k, val in old_gap.items() if k not in GAP_LIVE_KEYS}
    if carried != expected:
        return v.fail("C5", 6, "the d096 provenance_gap was not carried verbatim from the "
                               "d102 revision: " + str([k for k in sorted(set(carried) |
                                                                        set(expected))
                                                        if carried.get(k) != expected.get(k)]))
    if gap.get("d096_pin_reproducible") is not False:
        return v.fail("C5", 6, "the d096 gap must stay unreproducible (no fabricated "
                               "resolution)")
    if gap.get("this_revision_pins_sha256") != manifest["code"]["files"].get(
            "experiments/fusion-v2/runtime/template_research.py"):
        return v.fail("C5", 6, "the gap's live template_research.py pin does not describe "
                               "this revision")
    if gap.get("this_revision_pins_observation_goal_sha256") != manifest["code"]["files"].get(
            "experiments/fusion-v2/runtime/observation_goal.py"):
        return v.fail("C5", 6, "the gap's live observation_goal.py pin does not describe "
                               "this revision")

    for decision in ("D-103 (ACCEPTED", "D-104 (ACCEPTED", "D-105 (ACCEPTED",
                     "D-106 (ACCEPTED", "D-107 (ACCEPTED", "D-108 (ACCEPTED",
                     "D-109 (ACCEPTED", "D-110 (ACCEPTED", "D-111 (ACCEPTED",
                     "D-112 (ACCEPTED", "D-113 (ACCEPTED", "D-114 (ACCEPTED"):
        if not any(entry.startswith(decision) for entry in manifest["decisions"]):
            return v.fail("C5", 6, f"the decisions list does not record {decision}…)")

    collapsed = set()
    for path in leaf_changes(milestone, manifest):
        root = path.split(".")[0].split("[")[0]
        collapsed.add(root if root in RELEASE_ROOTS else path)
    expected_roots = ({f"code.tests_files.{rel}" for rel in ALLOWED_TEST_CHANGES}
                      | {"code.tests_tree_sha256"} | RELEASE_ROOTS)
    if collapsed != expected_roots:
        return v.fail("C5", 6, "diff scope vs the input milestone is not the declared one: "
                               f"unexpected={sorted(collapsed - expected_roots)} "
                               f"missing={sorted(expected_roots - collapsed)}")
    v.ok("C5", f"released from {released_from['path']} ({released_from['sha256'][:12]}…); "
               f"code.files identical ({len(manifest['code']['files'])} files); exactly "
               f"{len(ALLOWED_TEST_CHANGES)} test pins moved "
               f"({len(manifest['code']['tests_files'])} test files); d096 gap carried "
               "verbatim (2 live pin fields re-derived); diff is exactly the two test "
               "pins + tree + revision/frozen_at_note/released_from/build_provenance")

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
               f"{len(trees)} tree inputs recorded (per-file pins checked by C5)")

    # ---------------------------------------------------------------- C7 rebuild twice
    if args.no_rebuild or rebuild_blocked:
        reason = "--no-rebuild" if args.no_rebuild else "the live builder pin failed (C2)"
        print(f"SKIP C7: rebuild skipped ({reason})")
        return 0 if v.failures == 0 else 1

    stage2_path = Path(args.stage2) if args.stage2 else REPO / chain[2]["path"]
    committed = raw
    rebuilt = []
    for attempt in (1, 2):
        workdir = Path(tempfile.mkdtemp(prefix=f"verify-d103-{attempt}-"))
        out = workdir / "released.json"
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
    v.ok("C7", "two independent temp rebuilds from the pinned release stage are "
               f"byte-identical to the committed manifest ({rebuilt[0]})")

    print(f"VERIFIER {Path(__file__).name} sha256 {sha256_file(Path(__file__).resolve())} "
          "(reader only: its hash is not embedded in the manifest)")
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
