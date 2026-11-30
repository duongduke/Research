#!/usr/bin/env python3
"""build_d097_release_with_build_provenance.py — stage 2 of the OFFICIAL d097 release.

Why this file exists
--------------------
``build_candidate2_with_build_provenance.py`` (sha256 ``e4020e7d…``) produced the
candidate2 manifest (``381a9c59…``).  It *cannot* be reused for the official d097
release, for two structural reasons recorded in ``context/CURRENT_STATE.md`` §213:

1. it forces stage 1 to reproduce exactly ``c6f00dc3…`` (exit 5), but the release
   repoints two test files, which changes ``code.tests_files`` and therefore stage 1's
   output hash;
2. its scope check (C5-equivalent) demands ``code`` equal the base candidate at every
   depth, but the release must move exactly two test pins + ``tests_tree_sha256``.

So this is a **separate** stage-2 annotator (the historical ``e4020e7d…`` bytes are not
edited).  It emits the official d097 revision and enforces the minimal-diff property:

* ``code.files`` (the 67 runtime code files) must be **byte-identical** to candidate2's
  pins — any runtime code drift aborts the build (exit 6);
* ``code.tests_files`` may differ from candidate2 **only** in the two repointed test
  files (``test_phase27_d087_campaign_freeze.py``,
  ``test_phase29_d087_label_free_cases.py``) — any other added/removed/changed test pin
  aborts the build (exit 6);
* ``code.tests_tree_sha256`` is **recomputed** from the final ``tests_files`` map and
  must match both stage 1's value and the re-hash of every test file on disk;
* every other top-level key is unchanged, except the release metadata this stage owns
  (``revision``, ``previous_revision``, ``frozen_at_note``, ``released_from`` and
  ``build_provenance``).  Any other difference, at any depth, aborts the write (exit 6).

Build chain (recorded in ``build_provenance.build_chain``)
----------------------------------------------------------
stage 1 = ``build_freeze_manifest_n63_campaign.py`` (``de52a53f…``, executed from the
**saved** bytes ``builders-saved/build_freeze_manifest_n63_campaign.de52a53f377e.py``,
compiled with ``__file__`` = the canonical builder path so every repo-relative root is
unchanged) · stage 2 = this file.

Determinism
-----------
No wall clock, no temp path, no host path leaks into the output.  The serialisation is
stage 1's (``json.dumps(indent=1, sort_keys=True, ensure_ascii=False)`` + one trailing
newline), and every computed value is a hash or a constant, so two rebuilds are
byte-identical.

Scope guard
-----------
Read-only except for its one output file.  No API, no lab, no benchmark, no network.
D-098 stays PROPOSED: this releases the D-097 revision (ACCEPTED) that *carries* the
D-098 ingestion mechanism.

Exit codes
----------
0 ok · 2 refuse to overwrite / forbidden output path · 3 live builder drift ·
4 saved builder drift · 5 stage 1 failed or its runtime pins drifted ·
6 diff scope / invariant violation (code drift, test-pin drift, unexpected key).

Usage::

    python3 experiments/fusion-v2/arm-u/benchmark-n63/\
build_d097_release_with_build_provenance.py            # writes the official d097 path

    ... --out <path> [--force] [--saved-builder <path>] [--workdir <dir>]
        [--keep-workdir]
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

N63 = Path(__file__).resolve().parent                       # …/arm-u/benchmark-n63
FUSION_ROOT = N63.parents[1]                                # experiments/fusion-v2
REPO = N63.parents[3]                                       # workspace root

# --------------------------------------------------------------------------- #
# pinned build chain
# --------------------------------------------------------------------------- #
BUILDER_REL = "experiments/fusion-v2/arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py"
#: stage 1: the builder bytes that generated the D-097 candidate lineage.  NOT edited.
BUILDER_SHA256 = "de52a53f377e8edd156b9fe84a716330652954d5a5e4154e46c3dcbcd869e498"

SAVED_BUILDER_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/builders-saved/"
                     "build_freeze_manifest_n63_campaign.de52a53f377e.py")

CANDIDATE2_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/"
                  "freeze-manifest-n63-campaign-d097-candidate2-2026-11-18.json")
CANDIDATE2_SHA256 = "381a9c59f0eed2209de2c6b464231190dc286a49e24032a4c986df953afa4804"
CANDIDATE2_REVISION = "rev-d097-candidate2-2026-11-18"

BASE_CANDIDATE_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/"
                      "freeze-manifest-n63-campaign-d097-candidate-2026-11-18.json")
BASE_CANDIDATE_SHA256 = "c6f00dc331607319f615be28a2f8d1903191b17da97ce4a10d76b4af56b0801c"
BASE_CANDIDATE_REVISION = "rev-d097-candidate-2026-11-18"

CANDIDATE2_ANNOTATOR_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/"
                            "build_candidate2_with_build_provenance.py")
CANDIDATE2_ANNOTATOR_SHA256 = "e4020e7d4b140e09f39c76490cff007017809bfc566932dbba70fec6da7f9b97"

ANNOTATOR_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/"
                 "build_d097_release_with_build_provenance.py")
VERIFIER_REL = "experiments/fusion-v2/arm-u/benchmark-n63/verify_build_provenance.py"

DEFAULT_OUT = N63 / "freeze-manifest-n63-campaign-d097-2026-11-18.json"
REVISION = "rev-d097-2026-11-18"

#: the ONLY test pins this release may move (both repoint MANIFEST_PATH at this manifest).
ALLOWED_TEST_CHANGES = (
    "experiments/fusion-v2/tests/test_phase27_d087_campaign_freeze.py",
    "experiments/fusion-v2/tests/test_phase29_d087_label_free_cases.py",
)

#: top-level keys whose value this stage owns (everything else must be unchanged).
RELEASE_KEYS = ("revision", "previous_revision", "frozen_at_note", "released_from",
                "build_provenance")

#: stage-1 defaults in effect for this build (asserted against the stage-1 output).
STAGE1_AT = "2026-11-12T00:00:00Z"
STAGE1_FROZEN_AT = "2026-11-18T00:00:00Z"
STAGE1_MODEL = "deepseek-flash"
STAGE1_DRAFTER_MODEL = "deepseek-flash"

#: never written by this script (dated artifacts).
FORBIDDEN_OUTPUTS = (
    (FUSION_ROOT / "benchmark-freeze-manifest.json", "the D-069 manifest (af6beef6…)"),
    (FUSION_ROOT / "benchmark-freeze-manifest-fix-v1.json",
     "the D-069 fix-v1 manifest (790caf5f…)"),
    (N63 / "freeze-manifest-n63-2026-11-09.json", "the D-080 manifest (0728dc9e…)"),
    (N63 / "freeze-manifest-n63-campaign-2026-11-12.json", "the D-087 manifest"),
    (N63 / "freeze-manifest-n63-campaign-d093-2026-11-16.json", "the D-093 manifest"),
    (N63 / "freeze-manifest-n63-campaign-d093b-2026-11-17.json", "the D-093b manifest"),
    (N63 / "freeze-manifest-n63-campaign-d093c-2026-11-17.json", "the D-093c manifest"),
    (N63 / "freeze-manifest-n63-campaign-d094-2026-11-17.json", "the D-094 manifest"),
    (N63 / "freeze-manifest-n63-campaign-d095-2026-11-17.json", "the D-095 manifest"),
    (N63 / "freeze-manifest-n63-campaign-d095b-2026-11-17.json", "the D-095b manifest"),
    (N63 / "freeze-manifest-n63-campaign-d096-2026-11-18.json",
     "the d096 manifest (301ab29b…)"),
    (N63 / "freeze-manifest-n63-campaign-d097-candidate-2026-11-18.json",
     "the d097 base candidate (c6f00dc3…)"),
    (N63 / "freeze-manifest-n63-campaign-d097-candidate2-2026-11-18.json",
     "the d097 candidate2 (381a9c59…)"),
)

RELEASE_NOTE_SUFFIX = (
    " rev-d097-2026-11-18 (released 2026-11-18) promotes the candidate2 build to the "
    "official d097 revision: the two phase27/phase29 test pins are repointed at THIS "
    "manifest, test_phase29::test_2g now rebuilds BOTH pinned stages, and "
    "tests_tree_sha256 is recomputed from the repointed test files. code.files (the 67 "
    "runtime code files) is byte-identical to d097-candidate2 381a9c59…, so no runtime "
    "code moves; the D-098 ingestion the revision carries stays PROPOSED."
)

WHY_RELEASE = (
    "D-097 (ACCEPTED 2026-11-18) released on the official d097 revision. The candidate2 "
    "manifest could not be the release artifact: its stage-2 annotator forces stage 1 to "
    "reproduce c6f00dc3… and demands the whole `code` block equal the base candidate, "
    "while accepting the revision moves exactly the two test pins (they must name this "
    "manifest) plus the derived tests_tree_sha256. This stage performs that one release "
    "step under fail-closed guards and records itself in build_provenance.build_chain."
)

#: stage-1 harness: execute the SAVED bytes, but with the canonical builder path as
#: ``__file__`` so the builder's repo-relative roots are unchanged.
STAGE1_HARNESS = """import sys
saved, canonical, out = sys.argv[1], sys.argv[2], sys.argv[3]
sys.argv = [canonical, "--out", out]
src = open(saved, "rb").read()
g = {"__file__": canonical, "__name__": "__main__", "__doc__": None,
     "__package__": None, "__spec__": None, "__loader__": None,
     "__builtins__": __builtins__}
exec(compile(src, canonical, "exec"), g)
"""

#: files the stage-1 builder reads that are NOT recorded as a `path`/`sha256` (or
#: `template_path`/`template_sha256`) pair anywhere in the manifest, plus the
#: read-only anchor templates it compares against.  Roles are the builder's use.
#: (Kept byte-identical to the candidate2 annotator's inventory.)
EXPLICIT_READS = (
    ("experiments/fusion-v2/config/agents.example.yaml",
     "the only YAML the builder parses (yaml.safe_load): the five agent roles, their "
     "skill files and request settings"),
    ("experiments/methods/nuclei/templates/CVE-2021-41773.yaml",
     "stock CVE-2021-41773 template, read to confirm the CGI/RCE branch stays excluded "
     "(the approved artifact is the derived LFI-only template)"),
)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def dump_manifest(obj: dict) -> str:
    """Stage 1's exact serialisation (byte-compatible for untouched values)."""
    return json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def fail(code: int, message: str) -> "SystemExit":
    print(f"ABORT ({code}): {message}", file=sys.stderr)
    return SystemExit(code)


def require_file_hash(rel_path: str, expected: str, label: str, code: int) -> Path:
    path = REPO / rel_path
    if not path.is_file():
        raise fail(code, f"{label} is missing: {rel_path}")
    actual = sha256_file(path)
    if actual != expected:
        raise fail(code, f"{label} drift: {rel_path} sha256 {actual} != expected "
                         f"{expected}. This step never re-pins; restore the bytes or "
                         "record a new revision.")
    return path


def tree_hash(per_file: dict) -> str:
    """The builder's tree hash: sorted ``rel sha256`` lines, trailing newline."""
    return sha256_text("\n".join(sorted(f"{rel} {digest}"
                                        for rel, digest in per_file.items())) + "\n")


def leaf_changes(left, right, prefix="") -> list:
    """Every path at which two JSON trees differ (containers descend to their keys)."""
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


# --------------------------------------------------------------------------- #
# stage 1 — run the SAVED builder bytes
# --------------------------------------------------------------------------- #
def run_stage1(saved: Path, canonical: Path, out: Path) -> bytes:
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()
    proc = subprocess.run(
        [sys.executable, "-c", STAGE1_HARNESS, str(saved), str(canonical), str(out)],
        cwd=str(REPO), capture_output=True, text=True)
    if proc.returncode != 0:
        raise fail(5, "stage 1 failed (saved builder rc=%d):\n%s\n%s"
                   % (proc.returncode, proc.stdout[-4000:], proc.stderr[-4000:]))
    if not out.is_file():
        raise fail(5, "stage 1 produced no output file")
    return out.read_bytes()


# --------------------------------------------------------------------------- #
# input inventory (computed from the manifest + re-hashed from disk)
# --------------------------------------------------------------------------- #
def _scan_pins(obj, prefix="") -> list:
    """Every ``path``/``sha256`` and ``template_path``/``template_sha256`` pair."""
    found = []
    if isinstance(obj, dict):
        if isinstance(obj.get("path"), str) and isinstance(obj.get("sha256"), str):
            found.append((obj["path"], obj["sha256"], prefix, "path/sha256 pin"))
        if isinstance(obj.get("template_path"), str) and isinstance(obj.get("template_sha256"), str):
            found.append((obj["template_path"], obj["template_sha256"], prefix,
                          "template_path/template_sha256 pin"))
        for key, value in obj.items():
            found.extend(_scan_pins(value, f"{prefix}.{key}" if prefix else key))
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            found.extend(_scan_pins(value, f"{prefix}[{index}]"))
    return found


def collect_inputs(manifest: dict) -> tuple:
    """Return (files, trees).  `files` is re-hashed from disk; a mismatch aborts."""
    by_path = {}
    for path, sha, location, read_as in _scan_pins(manifest):
        entry = by_path.setdefault(path, {"sha256": set(), "pin_locations": set(),
                                          "read_as": set()})
        entry["sha256"].add(sha)
        entry["pin_locations"].add(location)
        entry["read_as"].add(read_as)

    for path, sha in sorted(manifest.get("prompts_skills", {}).get("skills", {}).items()):
        entry = by_path.setdefault(path, {"sha256": set(), "pin_locations": set(),
                                          "read_as": set()})
        entry["sha256"].add(sha)
        entry["pin_locations"].add("prompts_skills.skills")
        entry["read_as"].add("path -> sha256 map (skills/*.md)")

    # the two repointed test files are pinned by the `tests` TREE, not individually; the
    # per-file entries below must therefore NOT include them (they changed on purpose).
    for allowed in ALLOWED_TEST_CHANGES:
        if allowed in by_path:
            raise fail(6, f"{allowed} is pinned individually as an input as well as in "
                          "code.tests_files — this release cannot re-hash it against an "
                          "old pin")

    files = []
    for path in sorted(by_path):
        shas = by_path[path]["sha256"]
        if len(shas) != 1:
            raise fail(6, f"the manifest pins {path} inconsistently: {sorted(shas)}")
        pinned = next(iter(shas))
        on_disk = require_file_hash(path, pinned, f"input {path}", 6)
        files.append({
            "kind": "file",
            "path": path,
            "sha256": sha256_file(on_disk),
            "read_as": ", ".join(sorted(by_path[path]["read_as"])),
            "pin_location": sorted(by_path[path]["pin_locations"]),
        })

    for path, why in EXPLICIT_READS:
        target = REPO / path
        if not target.is_file():
            raise fail(6, f"explicit stage-1 input is missing: {path}")
        files.append({"kind": "file", "path": path, "sha256": sha256_file(target),
                      "read_as": "read directly by the builder (no other pin in this "
                                 "manifest for this use)", "why": why})

    trees = [{"kind": "tree", "name": "code_tree",
              "scope": manifest["code"]["code_tree_scope"],
              "tree_sha256": manifest["code"]["code_tree_sha256"],
              "n_files": manifest["code"]["subtrees"]["runtime_and_cli"]["n_files"]}]
    for name, subtree in sorted(manifest["code"]["subtrees"].items()):
        if name == "runtime_and_cli":       # identical to code_tree; do not duplicate it
            continue
        trees.append({"kind": "tree", "name": f"code.subtrees.{name}",
                      "scope": f"part of code_all_tree_scope ({name})",
                      "tree_sha256": subtree["tree_sha256"], "n_files": subtree["n_files"]})
    trees.append({"kind": "tree", "name": "tests",
                  "scope": manifest["code"]["tests_scope"],
                  "tree_sha256": manifest["code"]["tests_tree_sha256"],
                  "n_files": len(manifest["code"]["tests_files"])})
    return files, trees


# --------------------------------------------------------------------------- #
# build_provenance (release chain)
# --------------------------------------------------------------------------- #
def release_provenance(stage1: dict, candidate2: dict, changed_pins: dict) -> dict:
    files, trees = collect_inputs(stage1)
    annotator_sha = sha256_file(Path(__file__).resolve())
    block = copy.deepcopy(candidate2["build_provenance"])

    try:
        import yaml
        pyyaml_version = getattr(yaml, "__version__", "unknown")
    except Exception as exc:  # pragma: no cover - the builder needs yaml anyway
        pyyaml_version = f"unavailable ({exc})"

    block["status"] = (
        "release provenance for the OFFICIAL d097 revision (D-097 ACCEPTED; the D-098 "
        "ingestion this revision carries stays PROPOSED, so the d098-only parts are not "
        "accepted by this release)")
    block["why"] = (
        "the stage-1 builder is outside code.files, so without this block the manifest "
        "could not be regenerated after a builder edit — the same loss mode as the d096 "
        "pin 980a7332… for runtime/template_research.py. The release annotator is pinned "
        "in the same chain because it is the stage that turns the candidate into this "
        "revision (its hash is part of the bytes that must be reproduced).")
    block["saved_builder_sha256"] = sha256_file(REPO / SAVED_BUILDER_REL)
    block["build_chain"] = [
        {"stage": 1, "path": BUILDER_REL, "sha256": BUILDER_SHA256,
         "role": "campaign builder, executed from the SAVED bytes — emits the revision "
                 "body (code/test pins re-hashed from disk, cohort, catalog, overlay, "
                 "contracts, recipe, policy, measurement rows); not modified by this "
                 "release"},
        {"stage": 2, "path": ANNOTATOR_REL, "sha256": annotator_sha,
         "role": "release annotator — runs stage 1 from the saved bytes, re-checks that "
                 "code.files equals candidate2's pins and that exactly the two repointed "
                 "test pins differ, recomputes tests_tree_sha256, then writes the release "
                 "metadata + this build_provenance block"},
        {"stage": 2.5, "path": VERIFIER_REL,
         "role": "independent stdlib verifier for the candidate2 lineage (not a build "
                 "stage of this revision; its hash is not embedded because it only reads "
                 "manifests)"},
    ]

    params = copy.deepcopy(candidate2["build_provenance"]["build_params"])
    params["stage2_command"] = "python3 <release annotator> --out <temp file>"
    params["stage2_argv"] = ["--out", "<temp file>"]
    params["stage2_executed_bytes"] = ANNOTATOR_REL
    params["stage2_injection"] = ["build_provenance", "released_from", "revision",
                                  "previous_revision", "frozen_at_note"]
    params["stage2_carried_verbatim"] = [
        "derived_from_candidate (still names the c6f00dc3… base candidate)",
        "previous_revision.provenance_gap (the d096 gap, byte-identical to candidate2)",
    ]
    params["stage2_reads_from_disk"] = (
        "nothing: stage 1 owns every pin. stage 2 only re-checks stage 1's output "
        "(code.files vs candidate2, the two allowed test pins, the recomputed "
        "tests_tree_sha256) and re-hashes the 72 test files on disk before writing")
    params["stage2_serialisation"] = (
        "json.dumps(indent=1, sort_keys=True, ensure_ascii=False) + '\\n' (identical to "
        "stage 1)")
    block["build_params"] = params

    block["inputs"] = files + trees
    block["inputs_scope"] = (
        "file entries = every file the manifest pins individually (path/sha256, "
        "template_path/template_sha256 or path->sha256 maps), each RE-HASHED from disk "
        "when this block was written; tree entries = the per-file code/test pins, whose "
        "per-file hashes are byte-identical to this revision's code section (the tests "
        "tree is the RELEASE tree: 72 files, two pins repointed)")
    block["release_scope"] = {
        "input_milestone": {"path": CANDIDATE2_REL, "sha256": CANDIDATE2_SHA256,
                            "revision": CANDIDATE2_REVISION},
        "code_files_identical_to_input_milestone": True,
        "n_code_files": len(stage1["code"]["files"]),
        "n_test_files": len(stage1["code"]["tests_files"]),
        "allowed_test_changes": list(ALLOWED_TEST_CHANGES),
        "changed_test_pins": changed_pins,
        "tests_tree_sha256_before": candidate2["code"]["tests_tree_sha256"],
        "tests_tree_sha256_after": stage1["code"]["tests_tree_sha256"],
        "rejected": "any other code.tests_files change, ANY code.files change, or any "
                    "other key differing at any depth aborts the build (exit 6); the "
                    "release diff is therefore provably minimal",
        "reproduced_by": "tests/test_phase29_d087_label_free_cases.py::"
                         "test_2g_manifest_is_reproducible_from_its_builder (both pinned "
                         "stages, byte-compared with this manifest)",
    }
    block["python_version"] = sys.version
    block["python_version_info"] = ".".join(str(part) for part in sys.version_info[:3])
    block["python_implementation"] = sys.implementation.name
    block["pyyaml_version"] = pyyaml_version
    block["reproduce"] = (
        "python3 experiments/fusion-v2/arm-u/benchmark-n63/"
        "build_d097_release_with_build_provenance.py --out <path>"
        " (rebuild it twice into temp files and compare the bytes; the candidate2 "
        "verifier covers the c6f00dc3… lineage, not this revision)")
    return block


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Emit the OFFICIAL d097 manifest from the pinned candidate2 build "
                    "chain (release annotator, stage 2).")
    parser.add_argument("--out", default=str(DEFAULT_OUT),
                        help="output manifest path (relative to the workspace root or absolute)")
    parser.add_argument("--force", action="store_true",
                        help="overwrite an existing file at --out")
    parser.add_argument("--saved-builder", default=str(REPO / SAVED_BUILDER_REL),
                        help="saved stage-1 builder bytes to execute (default: the pinned copy)")
    parser.add_argument("--workdir", default=None,
                        help="directory for the stage-1 temp output (default: a fresh temp dir)")
    parser.add_argument("--keep-workdir", action="store_true",
                        help="keep the stage-1 temp output for inspection")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)

    out = Path(args.out)
    if not out.is_absolute():
        out = (REPO / out) if (REPO / out).parent.exists() else (Path.cwd() / out)
    out = out.resolve()

    for forbidden, label in FORBIDDEN_OUTPUTS:
        if out == forbidden.resolve():
            raise fail(2, f"refusing to write {label}: this step only emits the official "
                          "d097 revision")
    if out.exists() and not args.force:
        raise fail(2, f"refusing to overwrite {out}: pass --force to re-generate it")

    # 0. the input milestone must be the pinned candidate2 bytes.
    candidate2 = json.loads(require_file_hash(
        CANDIDATE2_REL, CANDIDATE2_SHA256, "input milestone (candidate2)", 6
    ).read_text(encoding="utf-8"))

    # 1. the live builder path must still be the pinned builder (fail closed).
    canonical = require_file_hash(BUILDER_REL, BUILDER_SHA256, "live stage-1 builder", 3)
    # 2. the saved builder bytes must be the pinned builder (fail closed).
    saved = Path(args.saved_builder).resolve()
    if sha256_file(saved) != BUILDER_SHA256:
        raise fail(4, f"saved stage-1 builder drift: {saved} sha256 {sha256_file(saved)} "
                      f"!= pinned {BUILDER_SHA256}. Refusing to execute it.")

    workdir = Path(args.workdir).resolve() if args.workdir else Path(tempfile.mkdtemp(
        prefix="d097-release-"))
    workdir.mkdir(parents=True, exist_ok=True)
    try:
        stage1_bytes = run_stage1(saved, canonical, workdir / "stage1.json")
    finally:
        if not args.keep_workdir and not args.workdir:
            shutil.rmtree(workdir, ignore_errors=True)
    stage1 = json.loads(stage1_bytes.decode("utf-8"))

    # 3. stage-1 runtime pins must be candidate2's pins, byte for byte (NO code drift).
    stage1_code = stage1["code"]
    c2_code = candidate2["code"]
    if stage1_code["files"] != c2_code["files"]:
        only_stage1 = sorted(set(stage1_code["files"]) - set(c2_code["files"]))
        only_c2 = sorted(set(c2_code["files"]) - set(stage1_code["files"]))
        moved = sorted(rel for rel in set(stage1_code["files"]) & set(c2_code["files"])
                       if stage1_code["files"][rel] != c2_code["files"][rel])
        raise fail(6, "runtime code drift: code.files must be byte-identical to "
                      f"candidate2 (added={only_stage1[:5]}, removed={only_c2[:5]}, "
                      f"changed={moved[:5]} — {len(moved)} changed)")
    if len(stage1_code["files"]) != 67:
        raise fail(6, f"expected 67 pinned runtime code files, got "
                      f"{len(stage1_code['files'])}")

    # 4. tests may differ ONLY in the two repointed pins, and they MUST be identical in
    #    path set (no added/removed test file).
    stage1_tests = stage1_code["tests_files"]
    c2_tests = c2_code["tests_files"]
    if set(stage1_tests) != set(c2_tests):
        raise fail(6, "the test file set changed: "
                      f"+{sorted(set(stage1_tests) - set(c2_tests))} "
                      f"-{sorted(set(c2_tests) - set(stage1_tests))}")
    changed_tests = sorted(rel for rel in c2_tests
                           if stage1_tests[rel] != c2_tests[rel])
    if changed_tests != sorted(ALLOWED_TEST_CHANGES):
        raise fail(6, "the test-pin diff is not exactly the two approved repoints: "
                      f"changed={changed_tests} expected={sorted(ALLOWED_TEST_CHANGES)}")
    # every test pin must equal the bytes on disk right now (TOCTOU guard)
    for rel, digest in stage1_tests.items():
        actual = sha256_file(REPO / rel)
        if actual != digest:
            raise fail(6, f"test pin drift for {rel}: {actual} != {digest}")

    # 5. the test tree hash must be the hash of the final per-file map.
    recomputed_tests_tree = tree_hash(stage1_tests)
    if stage1_code["tests_tree_sha256"] != recomputed_tests_tree:
        raise fail(6, "stage 1's tests_tree_sha256 is not the hash of its tests_files "
                      f"map ({stage1_code['tests_tree_sha256']} != "
                      f"{recomputed_tests_tree})")
    if recomputed_tests_tree == c2_code["tests_tree_sha256"]:
        raise fail(6, "tests_tree_sha256 did not move although two test pins were "
                      "repointed — the repoint did not land")

    # 6. every other stage-1 key must be identical to candidate2 (stage 1 owns them).
    untouchable = set(candidate2) - {"code", "revision", "frozen_at_note",
                                     "build_provenance", "derived_from_candidate"}
    for key in sorted(untouchable):
        if key not in stage1:
            raise fail(6, f"stage 1 dropped the key {key!r}")
        if stage1[key] != candidate2[key]:
            raise fail(6, f"stage 1 changed {key!r} — this release must not move it")
    for key in sorted(set(stage1) - set(candidate2)):
        raise fail(6, f"stage 1 added the unexpected key {key!r}")
    for key in ("build_provenance", "derived_from_candidate"):
        if key in stage1:
            raise fail(6, f"stage 1 must not emit {key!r} (that is stage 2's job)")
    if stage1["generated_at_utc"] != STAGE1_AT or stage1["frozen_at"] != STAGE1_FROZEN_AT:
        raise fail(6, "stage-1 timestamps are not the declared defaults "
                      f"({stage1['generated_at_utc']!r}, {stage1['frozen_at']!r})")
    models = {role: spec.get("model_id")
              for role, spec in sorted(stage1["model_request_retry"]["roles"].items())}
    models["drafter"] = stage1["model_request_retry"]["drafter"].get("model_id")
    if set(models.values()) != {STAGE1_MODEL} or models.get("drafter") != STAGE1_DRAFTER_MODEL:
        raise fail(6, f"stage-1 effective model ids differ from the declared defaults: {models}")
    if "D-097 (ACCEPTED" not in " ".join(stage1["decisions"]):
        raise fail(6, "the decisions list does not record D-097 (ACCEPTED)")
    if not any(decision.startswith("D-098 (PROPOSED") for decision in stage1["decisions"]):
        raise fail(6, "the decisions list does not keep D-098 PROPOSED")

    # 7. emit the release annotation.
    changed_pins = {rel: {"candidate2": c2_tests[rel], "d097": stage1_tests[rel]}
                    for rel in changed_tests}
    manifest = copy.deepcopy(stage1)
    manifest["revision"] = REVISION
    manifest["frozen_at_note"] = candidate2["frozen_at_note"] + RELEASE_NOTE_SUFFIX
    previous_c2 = candidate2["previous_revision"]
    manifest["previous_revision"] = {
        "note": "the previous file at this path is the d097-candidate2 build (381a9c59…), "
                "kept as a dated artifact; this stage only ever writes a NEW path and "
                "never overwrites it",
        "reason": WHY_RELEASE,
        "superseded_manifest_path": CANDIDATE2_REL,
        "superseded_manifest_sha256": CANDIDATE2_SHA256,
        "superseded_revision": CANDIDATE2_REVISION,
        "input_milestone_note": "candidate2 is the INPUT MILESTONE of this release, not "
                                "an earlier decision revision: code.files is "
                                "byte-identical, and only the two phase27/phase29 test "
                                "pins + tests_tree_sha256 move (see released_from)",
        "provenance_gap": copy.deepcopy(previous_c2["provenance_gap"]),
        "predecessor_reason_kept_verbatim": previous_c2["reason"],
    }
    manifest["released_from"] = {
        "path": CANDIDATE2_REL,
        "sha256": CANDIDATE2_SHA256,
        "revision": CANDIDATE2_REVISION,
        "role": "input milestone for the official d097 release: the build_provenance "
                "pin and the byte-identical runtime code come from these bytes",
        "code_files_identical": True,
        "n_code_files": len(stage1_code["files"]),
        "changed_test_pins": changed_pins,
        "tests_tree_sha256_before": c2_code["tests_tree_sha256"],
        "tests_tree_sha256_after": recomputed_tests_tree,
        "base_candidate": {"path": BASE_CANDIDATE_REL,
                           "sha256": BASE_CANDIDATE_SHA256,
                           "revision": BASE_CANDIDATE_REVISION},
        "candidate2_stage2_annotator": {"path": CANDIDATE2_ANNOTATOR_REL,
                                        "sha256": CANDIDATE2_ANNOTATOR_SHA256,
                                        "role": "the historical candidate2 stage-2 bytes; "
                                                "NOT edited and NOT part of this chain"},
        "diff_vs_candidate2": ["code.tests_files.<phase27 pin>",
                               "code.tests_files.<phase29 pin>",
                               "code.tests_tree_sha256", "revision",
                               "previous_revision", "frozen_at_note", "build_provenance",
                               "+released_from"],
    }
    # derived_from_candidate is carried verbatim: it still describes c6f00dc3… -> code.
    if "derived_from_candidate" in candidate2:
        manifest["derived_from_candidate"] = copy.deepcopy(
            candidate2["derived_from_candidate"])
    manifest["build_provenance"] = release_provenance(stage1, candidate2, changed_pins)

    # 8. the release diff must be exactly the approved set — nothing else, at any depth.
    collapsed = set()
    for path in leaf_changes(candidate2, manifest):
        root = path.split(".")[0].split("[")[0]
        collapsed.add(root if root in ("previous_revision", "build_provenance") else path)
    expected = {
        f"code.tests_files.{ALLOWED_TEST_CHANGES[0]}",
        f"code.tests_files.{ALLOWED_TEST_CHANGES[1]}",
        "code.tests_tree_sha256",
        *RELEASE_KEYS,
    }
    if collapsed != expected:
        raise fail(6, "unexpected diff scope vs candidate2: "
                      f"unexpected={sorted(collapsed - expected)} "
                      f"missing={sorted(expected - collapsed)}")
    if manifest["code"]["files"] != candidate2["code"]["files"]:
        raise fail(6, "code.files changed — that is exactly what this step must not do")
    for key in sorted(set(candidate2["code"]) - {"tests_files", "tests_tree_sha256"}):
        if manifest["code"][key] != candidate2["code"][key]:
            raise fail(6, f"code.{key} changed — only the tests pins may move")
    if manifest["previous_revision"]["provenance_gap"] != previous_c2["provenance_gap"]:
        raise fail(6, "the d096 provenance_gap was not carried verbatim")
    if len(manifest["code"]["files"]) != 67 or len(manifest["code"]["tests_files"]) != 72:
        raise fail(6, "pin counts changed: expected 67 code / 72 test files")

    text = dump_manifest(manifest)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")

    print("=== d097 official release (release annotator, stage 2) ===")
    print(f"input milestone: {CANDIDATE2_REL} ({CANDIDATE2_SHA256})")
    print(f"stage-1 builder: {BUILDER_REL} ({BUILDER_SHA256})")
    print(f"saved builder:   {SAVED_BUILDER_REL}")
    print(f"stage 1 output:  {sha256_bytes(stage1_bytes)}")
    print(f"code.files:      {len(stage1_code['files'])} pins, byte-identical to "
          "candidate2 (asserted)")
    print(f"test pins moved: {len(changed_tests)}")
    for rel in changed_tests:
        print(f"  {rel}\n    {c2_tests[rel]} -> {stage1_tests[rel]}")
    print(f"tests_tree_sha256: {c2_code['tests_tree_sha256']} -> {recomputed_tests_tree}")
    print(f"annotator: {ANNOTATOR_REL} ({sha256_file(Path(__file__).resolve())})")
    print(f"inputs: {len(manifest['build_provenance']['inputs'])} entries")
    print(f"python: {manifest['build_provenance']['python_version_info']} / "
          f"pyyaml {manifest['build_provenance']['pyyaml_version']}")
    print("diff vs candidate2: exactly 2 test pins + tests_tree_sha256 + "
          "revision/previous_revision/frozen_at_note/build_provenance/released_from")
    print(f"manifest: {out}")
    print(f"manifest sha256: {sha256_file(out)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
