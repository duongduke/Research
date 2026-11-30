#!/usr/bin/env python3
"""build_d102_release_with_build_provenance.py — stage 2 of the OFFICIAL d102 revision.

Why this file exists
--------------------
The d102 candidate (``70e1830d…``, ``rev-d102-candidate-2026-11-26``) is the INPUT
MILESTONE of this release, exactly like the d101 candidate was for ``f2b408e7…``:
it pins the d102 revision body but its two phase27/phase29 test pins still name the
**d101** manifest, because a test file cannot hash itself into the manifest it must
compare against.

This stage performs the one release step under fail-closed guards:

* stage 1 is re-run from the **saved** builder bytes (same pinned argv);
* ``code.files`` must be **byte-identical** to the candidate's pins (any runtime code
  drift aborts, exit 6);
* ``code.tests_files`` may differ from the candidate **only** in the two repointed
  test files (``test_phase27_d087_campaign_freeze.py``,
  ``test_phase29_d087_label_free_cases.py``);
* ``code.tests_tree_sha256`` is **recomputed** from the final per-file map and must
  move;
* the annotated stage-1 output must equal the committed candidate at every other key
  (``previous_revision`` and ``decisions`` are regenerated from stage 1 and compared);
* the emitted manifest may differ from the candidate only in the two test pins, the
  test tree, ``revision``, ``frozen_at_note``, ``released_from`` and
  ``build_provenance``.

Build chain (recorded in ``build_provenance.build_chain``)
----------------------------------------------------------
stage 1   = ``build_freeze_manifest_n63_campaign.py`` (``074c735b…``, executed from
            the saved bytes
            ``builders-saved/build_freeze_manifest_n63_campaign.4bdb2b762328.py``
            compiled with ``__file__`` = the canonical builder path) ·
stage 1.5 = ``build_d102_candidate_with_build_provenance.py`` (``ee98450b…``) ·
stage 2   = this file.

Determinism
-----------
No wall clock, no temp path, no host path leaks into the output.  The candidate path
recorded in ``released_from`` is the canonical artifact path, not the path this run
read, so two rebuilds are byte-identical.

Scope guard
-----------
Read-only except for its one output file.  No API, no lab, no benchmark, no network.
No methodology change: GĐ4 / D-110–D-112 opens a second (authenticated) observation
arm and corrects the 6340 request shape; the scorer, ground truth, cohort, conclusion
rules, model budget and every historical manifest stay byte-for-byte.

Exit codes
----------
0 ok · 2 refuse to overwrite / forbidden output path · 3 live builder drift ·
4 saved builder drift · 5 stage 1 failed · 6 diff scope / invariant violation
(code drift, test-pin drift, unexpected key, candidate mismatch).

Usage::

    python3 experiments/fusion-v2/arm-u/benchmark-n63/\
build_d102_release_with_build_provenance.py            # writes the official d102 path

    ... --out <path> [--force] [--saved-builder <path>] [--candidate <path>]
        [--workdir <dir>] [--keep-workdir]
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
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
BUILDER_SHA256 = "4bdb2b762328ffc7c4246afa7213163eb8db638fbe2f70392b9db5ba25978aca"

SAVED_BUILDER_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/builders-saved/"
                     "build_freeze_manifest_n63_campaign.4bdb2b762328.py")

CANDIDATE_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/"
                 "freeze-manifest-n63-campaign-d102-candidate-2026-11-26.json")
#: filled with the candidate's real sha256 once stage 1.5 has been run and reviewed.
CANDIDATE_SHA256 = "70e1830dc041eaf59cf02f657203b10346f4f303859bbfd010b57791e12d3f15"
CANDIDATE_REVISION = "rev-d102-candidate-2026-11-26"

D101_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/"
            "freeze-manifest-n63-campaign-d101-2026-11-25.json")
D101_SHA256 = "f2b408e750088eedfa39fd873d3851d95a89d758f62cd97a44a84ee1e800a3e7"
D101_REVISION = "rev-d101-2026-11-25"

CANDIDATE_ANNOTATOR_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/"
                           "build_d102_candidate_with_build_provenance.py")
CANDIDATE_ANNOTATOR_SHA256 = "2a4cdac71bad54b71780be4b048d819261cb18d4e1cf68cd07bb154b86ca6cfb"

ANNOTATOR_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/"
                 "build_d102_release_with_build_provenance.py")
VERIFIER_REL = "experiments/fusion-v2/arm-u/benchmark-n63/verify_build_provenance_d102.py"

DEFAULT_OUT = N63 / "freeze-manifest-n63-campaign-d102-2026-11-26.json"
REVISION = "rev-d102-2026-11-26"

#: the ONLY test pins this release may move (both repoint MANIFEST_PATH at this manifest).
ALLOWED_TEST_CHANGES = (
    "experiments/fusion-v2/tests/test_phase27_d087_campaign_freeze.py",
    "experiments/fusion-v2/tests/test_phase29_d087_label_free_cases.py",
)

#: top-level roots whose value this stage owns (everything else must be unchanged).
RELEASE_ROOTS = ("revision", "frozen_at_note", "released_from", "build_provenance")

#: stage-1 parameters in effect for this build (identical to the candidate stage).
STAGE1_AT = "2026-11-12T00:00:00Z"
STAGE1_FROZEN_AT = "2026-11-26T00:00:00Z"
STAGE1_MODEL = "deepseek-flash"
STAGE1_DRAFTER_MODEL = "deepseek-flash"
STAGE1_ARGV = [
    "--at", STAGE1_AT,
    "--frozen-at", STAGE1_FROZEN_AT,
    "--model", STAGE1_MODEL,
    "--drafter-model", STAGE1_DRAFTER_MODEL,
]

#: never written by this script (dated artifacts, including the input milestone).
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
    (N63 / "freeze-manifest-n63-campaign-d097-2026-11-18.json",
     "the official d097 revision (407b6868…)"),
    (N63 / "freeze-manifest-n63-campaign-d098-candidate-2026-11-19.json",
     "the d098 candidate (e25e45e3…)"),
    (N63 / "freeze-manifest-n63-campaign-d098-2026-11-19.json",
     "the official d098 revision (82cffdb5…)"),
    (N63 / "freeze-manifest-n63-campaign-d099-candidate-2026-11-22.json",
     "the d099 candidate (e2133863…)"),
    (N63 / "freeze-manifest-n63-campaign-d099-2026-11-22.json",
     "the official d099 revision (2cc2b6d1…)"),
    (N63 / "freeze-manifest-n63-campaign-d101-candidate-2026-11-25.json",
     "the d101 candidate (8e302050…)"),
    (N63 / "freeze-manifest-n63-campaign-d101-2026-11-25.json",
     "the official d101 revision (f2b408e7…) — the PREDECESSOR of this revision"),
    (N63 / "freeze-manifest-n63-campaign-d102-candidate-2026-11-26.json",
     "the d102 candidate — the INPUT MILESTONE of this release"),
)

RELEASE_NOTE_SUFFIX = (
    " rev-d102-2026-11-26 (released 2026-11-26) promotes the d102 candidate build to the "
    "official d102 revision: the two phase27/phase29 test pins are repointed at THIS "
    "manifest, test_phase29::test_2g rebuilds the FULL pinned chain (stage 1 builder -> "
    "stage 1.5 candidate annotator -> stage 2 release annotator), and tests_tree_sha256 "
    "is recomputed from the repointed test files. code.files (the 71 runtime code files) "
    "is byte-identical to the d102 candidate, so no runtime code moves at release time."
)

WHY_RELEASE = (
    "GĐ4 / D-110–D-112 (ACCEPTED 2026-11-25) released as the official d102 revision on "
    "top of d101 (f2b408e7…), together with the P3 mapping amendment and the corrected "
    "6340 derived artifact. The candidate could not be the release "
    "artifact: its two phase27/phase29 test pins must name THIS manifest, which changes "
    "their bytes and therefore code.tests_files + tests_tree_sha256. This stage performs "
    "that one release step under fail-closed guards and records itself in "
    "build_provenance.build_chain."
)

#: stage-1 harness (identical to the candidate stage): execute the SAVED bytes with the
#: canonical builder path as ``__file__`` and the explicit argv recorded in build_params.
STAGE1_HARNESS = """import json, sys
saved, canonical, out, extra = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
sys.argv = [canonical] + json.loads(extra) + ["--out", out]
src = open(saved, "rb").read()
g = {"__file__": canonical, "__name__": "__main__", "__doc__": None,
     "__package__": None, "__spec__": None, "__loader__": None,
     "__builtins__": __builtins__}
exec(compile(src, canonical, "exec"), g)
"""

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


def resolve_out(raw: str) -> Path:
    out = Path(raw)
    if not out.is_absolute():
        out = (REPO / out) if (REPO / out).parent.exists() else (Path.cwd() / out)
    return out.resolve()


# --------------------------------------------------------------------------- #
# stage 1 — run the SAVED builder bytes
# --------------------------------------------------------------------------- #
def run_stage1(saved: Path, canonical: Path, out: Path) -> bytes:
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()
    proc = subprocess.run(
        [sys.executable, "-c", STAGE1_HARNESS, str(saved), str(canonical), str(out),
         json.dumps(STAGE1_ARGV)],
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


_HEX64 = re.compile(r"^[0-9a-f]{64}$")
#: ``{repo-relative path: sha256}`` maps that are pinned directly (not as a tree).
#: ``code.*`` is excluded because those per-file pins are represented as tree inputs.
_SHA_MAP_SKIP_PREFIXES = ("code.", "prompts_skills.skills")


def _scan_sha_maps(obj, prefix="") -> list:
    """Every path-like ``{relpath: sha256}`` map (registries, snapshot files, archives)."""
    found = []
    if isinstance(obj, dict):
        path_like = (obj and all(isinstance(v, str) and _HEX64.match(v)
                                 for v in obj.values())
                     and all("/" in str(k) and not str(k).startswith(".") for k in obj))
        if path_like:
            if not any(prefix == skip or prefix.startswith(skip)
                       for skip in _SHA_MAP_SKIP_PREFIXES):
                found.append((prefix, obj))
            return found
        for key, value in obj.items():
            found.extend(_scan_sha_maps(value, f"{prefix}.{key}" if prefix else key))
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            found.extend(_scan_sha_maps(value, f"{prefix}[{index}]"))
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

    for location, mapping in _scan_sha_maps(manifest):
        for path, sha in sorted(mapping.items()):
            entry = by_path.setdefault(path, {"sha256": set(), "pin_locations": set(),
                                              "read_as": set()})
            entry["sha256"].add(sha)
            entry["pin_locations"].add(location)
            entry["read_as"].add(f"path -> sha256 map ({location})")

    for path, sha in sorted(manifest.get("prompts_skills", {}).get("skills", {}).items()):
        entry = by_path.setdefault(path, {"sha256": set(), "pin_locations": set(),
                                          "read_as": set()})
        entry["sha256"].add(sha)
        entry["pin_locations"].add("prompts_skills.skills")
        entry["read_as"].add("path -> sha256 map (skills/*.md)")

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
def release_provenance(stage1: dict, candidate: dict, changed_pins: dict) -> dict:
    files, trees = collect_inputs(stage1)
    annotator_sha = sha256_file(Path(__file__).resolve())
    block = copy.deepcopy(candidate["build_provenance"])

    try:
        import yaml
        pyyaml_version = getattr(yaml, "__version__", "unknown")
    except Exception as exc:  # pragma: no cover - the builder needs yaml anyway
        pyyaml_version = f"unavailable ({exc})"

    block["status"] = (
        "release provenance for the OFFICIAL d102 revision (GĐ4 / D-110–D-112 "
        "ACCEPTED 2026-11-25 + the P3 mapping amendment, pinned on top of the official "
        "d101 revision f2b408e7…; authenticated-arm mechanism and corrected 6340 "
        "request shape only — no methodology change)")
    block["why"] = (
        "the stage-1 builder is outside code.files and its bytes changed with GĐ4 "
        "(nuclei overlay 6774cfb5…, catalog 9be2a8cd…, the corrected derived-6340 "
        "520cca13…, the mapping c56fb643…, and the new gd4_auth input block with the "
        "mandatory auth layer), so without this block the manifest could not be "
        "regenerated: the d101 pin 99910c1b… no longer describes the builder on disk. "
        "This revision pins 074c735b… plus the saved copy, and pins the candidate and "
        "release annotators "
        "because they are the stages that turn the builder output into this revision "
        "(their hashes are part of the bytes that must be reproduced).")
    block["saved_builder_sha256"] = sha256_file(REPO / SAVED_BUILDER_REL)
    block["build_chain"] = [
        {"stage": 1, "path": BUILDER_REL, "sha256": BUILDER_SHA256,
         "role": "campaign builder, executed from the SAVED bytes with the pinned argv — "
                 "emits the revision body (code/test pins re-hashed from disk, cohort, "
                 "catalog, overlay, contracts, recipe, policy, measurement rows); its "
                 "embedded revision metadata is superseded by stage 1.5"},
        {"stage": 1.5, "path": CANDIDATE_ANNOTATOR_REL, "sha256": CANDIDATE_ANNOTATOR_SHA256,
         "role": "candidate annotator — rewrites only revision / previous_revision / "
                 "frozen_at_note / decisions and adds the candidate build_provenance; "
                 "emits the input milestone of this release"},
        {"stage": 2, "path": ANNOTATOR_REL, "sha256": annotator_sha,
         "role": "release annotator — runs stage 1 from the saved bytes, re-checks that "
                 "code.files equals the candidate's pins and that exactly the two "
                 "repointed test pins differ, recomputes tests_tree_sha256, then writes "
                 "the release metadata + this build_provenance block"},
        {"stage": 2.5, "path": VERIFIER_REL,
         "role": "independent stdlib verifier for the d102 release lineage (not a build "
                 "stage of this revision; its hash is not embedded because it only reads "
                 "manifests)"},
    ]

    params = copy.deepcopy(candidate["build_provenance"]["build_params"])
    params["stage2_command"] = "python3 <release annotator> --out <temp file>"
    params["stage2_argv"] = ["--out", "<temp file>"]
    params["stage2_executed_bytes"] = ANNOTATOR_REL
    params["stage2_injection"] = ["build_provenance", "released_from", "revision",
                                  "frozen_at_note"]
    params["stage2_carried_verbatim"] = [
        "previous_revision (built by stage 1.5: d101 f2b408e7…, with the d096 "
        "provenance_gap carried verbatim except the two live pin fields)",
        "decisions (builder list + D-103…D-109 ACCEPTED)",
        "every code/test pin and every other top-level key except the two repointed "
        "test pins + tests_tree_sha256",
    ]
    params["stage2_reads_from_disk"] = (
        "the candidate artifact named in released_from (pinned sha256) plus the same "
        "files stage 1 already pinned; stage 2 re-hashes the 90 test files on disk "
        "before writing")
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
        "tree is the RELEASE tree: 90 files, two pins repointed)")
    block["release_scope"] = {
        "input_milestone": {"path": CANDIDATE_REL, "sha256": CANDIDATE_SHA256,
                            "revision": CANDIDATE_REVISION},
        "code_files_identical_to_input_milestone": True,
        "n_code_files": len(stage1["code"]["files"]),
        "n_test_files": len(stage1["code"]["tests_files"]),
        "allowed_test_changes": list(ALLOWED_TEST_CHANGES),
        "changed_test_pins": changed_pins,
        "tests_tree_sha256_before": candidate["code"]["tests_tree_sha256"],
        "tests_tree_sha256_after": stage1["code"]["tests_tree_sha256"],
        "rejected": ("any other code.tests_files change, ANY code.files change, or any "
                     "other key differing at any depth aborts the build (exit 6); the "
                     "release diff is therefore provably minimal"),
        "reproduced_by": ("tests/test_phase29_d087_label_free_cases.py::"
                          "test_2g_manifest_is_reproducible_from_its_builder (the full "
                          "three-stage chain, byte-compared with this manifest) and "
                          "verify_build_provenance_d102.py (C7)"),
    }
    block["python_version"] = sys.version
    block["python_version_info"] = ".".join(str(part) for part in sys.version_info[:3])
    block["python_implementation"] = sys.implementation.name
    block["pyyaml_version"] = pyyaml_version
    block["reproduce"] = (
        "python3 experiments/fusion-v2/arm-u/benchmark-n63/"
        "build_d102_release_with_build_provenance.py --out <path> (rebuild it twice into "
        "temp files and compare the bytes; the independent verifier "
        "verify_build_provenance_d102.py checks the same chain)")
    return block


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Emit the OFFICIAL d102 manifest from the pinned d102 candidate "
                    "build chain (release annotator, stage 2).")
    parser.add_argument("--out", default=str(DEFAULT_OUT),
                        help="output manifest path (relative to the workspace root or absolute)")
    parser.add_argument("--force", action="store_true",
                        help="overwrite an existing file at --out")
    parser.add_argument("--saved-builder", default=str(REPO / SAVED_BUILDER_REL),
                        help="saved stage-1 builder bytes to execute (default: the pinned copy)")
    parser.add_argument("--candidate", default=str(REPO / CANDIDATE_REL),
                        help="candidate manifest to release (default: the pinned d102 candidate)")
    parser.add_argument("--workdir", default=None,
                        help="directory for the stage-1 temp output (default: a fresh temp dir)")
    parser.add_argument("--keep-workdir", action="store_true",
                        help="keep the stage-1 temp output for inspection")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)

    out = resolve_out(args.out)
    for forbidden, label in FORBIDDEN_OUTPUTS:
        if out == forbidden.resolve():
            raise fail(2, f"refusing to write {label}: this step only emits the official "
                          "d102 revision")
    if out.exists() and not args.force:
        raise fail(2, f"refusing to overwrite {out}: pass --force to re-generate it")

    # 0. the input milestone must be the pinned candidate bytes.
    candidate_path = Path(args.candidate).resolve()
    if sha256_file(candidate_path) != CANDIDATE_SHA256:
        raise fail(6, f"input milestone drift: {candidate_path} sha256 "
                      f"{sha256_file(candidate_path)} != pinned {CANDIDATE_SHA256}")
    candidate = json.loads(candidate_path.read_text(encoding="utf-8"))
    d101 = json.loads(require_file_hash(D101_REL, D101_SHA256,
                                        "predecessor revision (d101)", 6)
                      .read_text(encoding="utf-8"))

    # 1. the live builder path must still be the pinned builder (fail closed).
    canonical = require_file_hash(BUILDER_REL, BUILDER_SHA256, "live stage-1 builder", 3)
    # 2. the saved builder bytes must be the pinned builder (fail closed).
    saved = Path(args.saved_builder).resolve()
    if sha256_file(saved) != BUILDER_SHA256:
        raise fail(4, f"saved stage-1 builder drift: {saved} sha256 {sha256_file(saved)} "
                      f"!= pinned {BUILDER_SHA256}. Refusing to execute it.")

    workdir = Path(args.workdir).resolve() if args.workdir else Path(tempfile.mkdtemp(
        prefix="d102-release-"))
    workdir.mkdir(parents=True, exist_ok=True)
    try:
        stage1_bytes = run_stage1(saved, canonical, workdir / "stage1.json")
    finally:
        if not args.keep_workdir and not args.workdir:
            shutil.rmtree(workdir, ignore_errors=True)
    stage1 = json.loads(stage1_bytes.decode("utf-8"))

    # 3. the candidate's identity pins must be this revision's.
    if candidate.get("revision") != CANDIDATE_REVISION:
        raise fail(6, f"candidate revision is {candidate.get('revision')!r}, expected "
                      f"{CANDIDATE_REVISION!r}")
    bp = candidate.get("build_provenance") or {}
    if bp.get("builder_sha256") != BUILDER_SHA256 or \
            bp.get("saved_builder_sha256") != BUILDER_SHA256:
        raise fail(6, "the candidate does not pin this revision's builder bytes")
    if bp.get("saved_builder_path") != SAVED_BUILDER_REL:
        raise fail(6, "the candidate pins a different saved builder path: "
                      f"{bp.get('saved_builder_path')!r}")
    if candidate["previous_revision"].get("superseded_manifest_sha256") != D101_SHA256:
        raise fail(6, "the candidate's previous_revision does not name d101 "
                      f"({D101_SHA256})")

    # 4. stage-1 runtime pins must be the candidate's pins, byte for byte (NO drift).
    stage1_code = stage1["code"]
    c_code = candidate["code"]
    if stage1_code["files"] != c_code["files"]:
        only_stage1 = sorted(set(stage1_code["files"]) - set(c_code["files"]))
        only_c = sorted(set(c_code["files"]) - set(stage1_code["files"]))
        moved = sorted(rel for rel in set(stage1_code["files"]) & set(c_code["files"])
                       if stage1_code["files"][rel] != c_code["files"][rel])
        raise fail(6, "runtime code drift: code.files must be byte-identical to the "
                      f"candidate (added={only_stage1[:5]}, removed={only_c[:5]}, "
                      f"changed={moved[:5]} — {len(moved)} changed)")
    if len(stage1_code["files"]) != 71:
        raise fail(6, f"expected 71 pinned runtime code files, got "
                      f"{len(stage1_code['files'])}")

    # 5. tests may differ ONLY in the two repointed pins, and the path set must match.
    stage1_tests = stage1_code["tests_files"]
    c_tests = c_code["tests_files"]
    if set(stage1_tests) != set(c_tests):
        raise fail(6, "the test file set changed: "
                      f"+{sorted(set(stage1_tests) - set(c_tests))} "
                      f"-{sorted(set(c_tests) - set(stage1_tests))}")
    changed_tests = sorted(rel for rel in c_tests if stage1_tests[rel] != c_tests[rel])
    if changed_tests != sorted(ALLOWED_TEST_CHANGES):
        raise fail(6, "the test-pin diff is not exactly the two approved repoints: "
                      f"changed={changed_tests} expected={sorted(ALLOWED_TEST_CHANGES)}")
    for rel, digest in stage1_tests.items():
        actual = sha256_file(REPO / rel)
        if actual != digest:
            raise fail(6, f"test pin drift for {rel}: {actual} != {digest}")

    # 6. the test tree hash must be the hash of the final per-file map, and must move.
    recomputed_tests_tree = tree_hash(stage1_tests)
    if stage1_code["tests_tree_sha256"] != recomputed_tests_tree:
        raise fail(6, "stage 1's tests_tree_sha256 is not the hash of its tests_files map "
                      f"({stage1_code['tests_tree_sha256']} != {recomputed_tests_tree})")
    if recomputed_tests_tree == c_code["tests_tree_sha256"]:
        raise fail(6, "tests_tree_sha256 did not move although two test pins were "
                      "repointed — the repoint did not land")

    # 7. every other stage-1 key must equal the candidate (the candidate stage owns them).
    #    previous_revision and decisions are regenerated here from stage 1 and compared,
    #    so a silent change to either would be caught too.
    regenerated_previous = _regenerate_previous_revision(stage1, d101)
    if candidate["previous_revision"] != regenerated_previous:
        raise fail(6, "the candidate's previous_revision no longer regenerates from stage 1")
    regenerated_decisions = _regenerate_decisions(stage1)
    if candidate["decisions"] != regenerated_decisions:
        raise fail(6, "the candidate's decisions list no longer regenerates from stage 1")
    if candidate["frozen_at_note"] != _frozen_note():
        raise fail(6, "the candidate's frozen_at_note is not this revision's note")
    for key in sorted(set(candidate) | set(stage1)):
        if key in ("code", "revision", "frozen_at_note", "build_provenance",
                   "previous_revision", "decisions"):
            continue
        if key not in stage1 or key not in candidate:
            raise fail(6, f"top-level key {key!r} exists on one side only")
        if stage1[key] != candidate[key]:
            raise fail(6, f"stage 1 changed {key!r} — this release must not move it")
    for key in sorted(set(stage1_code) - {"tests_files", "tests_tree_sha256"}):
        if stage1_code[key] != c_code[key]:
            raise fail(6, f"code.{key} changed — only the tests pins may move")

    # 8. emit the release annotation.
    changed_pins = {rel: {"candidate": c_tests[rel], "d102": stage1_tests[rel]}
                    for rel in changed_tests}
    manifest = copy.deepcopy(candidate)
    # the ONLY code movement of this step: the two repointed test pins + the tree hash.
    # (code.files was asserted byte-identical above; every other code.* key too.)
    manifest["code"] = copy.deepcopy(stage1_code)
    manifest["revision"] = REVISION
    manifest["frozen_at_note"] = candidate["frozen_at_note"] + RELEASE_NOTE_SUFFIX
    manifest["released_from"] = {
        "path": CANDIDATE_REL,
        "sha256": CANDIDATE_SHA256,
        "revision": CANDIDATE_REVISION,
        "role": ("input milestone for the official d102 release: code.files is "
                 "byte-identical and only the two phase27/phase29 test pins + "
                 "tests_tree_sha256 move"),
        "code_files_identical": True,
        "n_code_files": len(stage1_code["files"]),
        "n_test_files": len(stage1_tests),
        "changed_test_pins": changed_pins,
        "tests_tree_sha256_before": c_code["tests_tree_sha256"],
        "tests_tree_sha256_after": recomputed_tests_tree,
        "predecessor_revision": {"path": D101_REL, "sha256": D101_SHA256,
                                 "revision": D101_REVISION},
        "candidate_stage_annotator": {
            "path": CANDIDATE_ANNOTATOR_REL, "sha256": CANDIDATE_ANNOTATOR_SHA256,
            "role": "stage 1.5, the annotator that produced this input milestone"},
        "diff_vs_candidate": ["code.tests_files.<phase27 pin>",
                              "code.tests_files.<phase29 pin>",
                              "code.tests_tree_sha256", "revision",
                              "frozen_at_note", "build_provenance", "+released_from"],
    }
    manifest["build_provenance"] = release_provenance(stage1, candidate, changed_pins)

    # 9. the release diff must be exactly the approved set — nothing else, at any depth.
    collapsed = set()
    for path in leaf_changes(candidate, manifest):
        root = path.split(".")[0].split("[")[0]
        collapsed.add(root if root in ("build_provenance",) else path)
    expected = {
        f"code.tests_files.{ALLOWED_TEST_CHANGES[0]}",
        f"code.tests_files.{ALLOWED_TEST_CHANGES[1]}",
        "code.tests_tree_sha256",
        *RELEASE_ROOTS,
    }
    if collapsed != expected:
        raise fail(6, "unexpected diff scope vs the candidate: "
                      f"unexpected={sorted(collapsed - expected)} "
                      f"missing={sorted(expected - collapsed)}")
    if manifest["code"]["files"] != c_code["files"]:
        raise fail(6, "code.files changed — that is exactly what this step must not do")
    if manifest["previous_revision"] != candidate["previous_revision"]:
        raise fail(6, "previous_revision moved at release time")
    if len(manifest["code"]["files"]) != 71 or len(manifest["code"]["tests_files"]) != 90:
        raise fail(6, "pin counts changed: expected 71 code / 90 test files")

    text = dump_manifest(manifest)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")

    print("=== d102 official release (release annotator, stage 2) ===")
    print(f"input milestone: {CANDIDATE_REL} ({CANDIDATE_SHA256})")
    print(f"predecessor:     {D101_REL} ({D101_SHA256})")
    print(f"stage-1 builder: {BUILDER_REL} ({BUILDER_SHA256})")
    print(f"saved builder:   {SAVED_BUILDER_REL}")
    print(f"stage 1 output:  {sha256_bytes(stage1_bytes)}")
    print(f"code.files:      {len(stage1_code['files'])} pins, byte-identical to the "
          "candidate (asserted)")
    print(f"test pins moved: {len(changed_tests)}")
    for rel in changed_tests:
        print(f"  {rel}\n    {c_tests[rel]} -> {stage1_tests[rel]}")
    print(f"tests_tree_sha256: {c_code['tests_tree_sha256']} -> {recomputed_tests_tree}")
    print(f"annotator: {ANNOTATOR_REL} ({sha256_file(Path(__file__).resolve())})")
    print(f"inputs: {len(manifest['build_provenance']['inputs'])} entries")
    print(f"python: {manifest['build_provenance']['python_version_info']} / "
          f"pyyaml {manifest['build_provenance']['pyyaml_version']}")
    print("diff vs candidate: exactly 2 test pins + tests_tree_sha256 + "
          "revision/frozen_at_note/build_provenance/released_from")
    print(f"manifest: {out}")
    print(f"manifest sha256: {sha256_file(out)}")
    return 0


# --------------------------------------------------------------------------- #
# regeneration of the stage-1.5 metadata (kept in sync with the candidate script)
# --------------------------------------------------------------------------- #
GAP_LIVE_KEYS = ("this_revision_pins_sha256",
                 "this_revision_pins_observation_goal_sha256")

NEW_DECISIONS = (
    "D-103 (ACCEPTED 2026-11-20)",
    "D-104 (ACCEPTED 2026-11-22)",
    "D-105 (ACCEPTED 2026-11-22)",
    "D-106 (ACCEPTED 2026-11-22)",
    "D-107 (ACCEPTED 2026-11-23)",
    "D-108 (ACCEPTED 2026-11-24)",
    "D-109 (ACCEPTED 2026-11-24)",
    "D-110 (ACCEPTED 2026-11-25)",
    "D-111 (ACCEPTED 2026-11-25)",
    "D-112 (ACCEPTED 2026-11-25)",
)

#: model/role budget movements vs d101: NONE (GĐ4 is an access-model/mechanism
#: revision; the d101 budget block is unchanged).
MODEL_BUDGET_MOVED = {}

#: how many runtime code pins moved vs d101.  d102 changed exactly three files, all for
#: the auth-layer merge: adapters/nuclei.py + adapters/demo.py (P4 fix) and
#: runtime/template_draft.py (the third instance found in review).  No module is added.
EXPECTED_CODE_MOVES = 3
EXPECTED_CODE_ADDED = []
EXPECTED_TESTS_ADDED = 1

WHY_D102 = (
    "GĐ4 follow-up (2026-11-26) on top of the official d101 revision (f2b408e7…), NOT a "
    "methodology change and not a new decision: no conclusion rule, scorer, ground "
    "truth, cohort, label, mapping, auth layer, catalog, derived artifact or model "
    "budget is altered. The two accepted changes pinned here are: (1) the auth-layer "
    "merge fix — with_nuclei_contracts / with_demo_contracts (P4) and the third instance "
    "found in review, with_draft_contracts, rebuilt the contracts object without "
    "auth/auth_meta, so under --tools on (v2-on, and the D-106 draft path) an auth probe "
    "ran unauthenticated (measured 401; the D-111 ruling-4 fail-open). The fix carries "
    "the layer (and its meta) through every merge; test_phase58 pins it end-to-end and "
    "fails if any of the three pass-throughs is removed. (2) the 6340 G7 promotion: "
    "probe_additions.CVE-2019-6340.nuclei_2019_6340 pending -> verified on the measured "
    "P4 control pair (7fq 8.6.9 REST-on -> HTTP 500 + uid=33(www-data)… match; 9j6 "
    "8.6.10 -> generic 500 without uid=; gc9 both-off and dnw REST-off/JSON:API-on -> "
    "406), n=1/case, captures in targeted-gd4-p4-2026-11-25/raw/, with the flood-"
    "throttle re-run and the 7fq no-snapshot deviation recorded verbatim. Only the "
    "status/note/refs of that one addition moved. The d096 provenance gap for "
    "runtime/template_research.py (980a7332…) is carried forward verbatim from d101: "
    "this revision does not claim to resolve it."
)

FROZEN_AT_NOTE = (
    "explicit freeze marker: the actual date of the revision that rebuilt this manifest "
    "(the d102 revision of 2026-11-26, which pins the GĐ4 merge fix and the 6340 G7 "
    "promotion on top of the d101 revision f2b408e7…; d101 2026-11-25 is the "
    "predecessor), kept separate from the builder-fixed generated_at_utc (2026-11-12) "
    "so the build stays byte-reproducible. This marker moves only with a new rebuild "
    "decision/revision."
)

def _frozen_note() -> str:
    return (
    "explicit freeze marker: the actual date of the revision that rebuilt this manifest "
    "(the d102 revision of 2026-11-26, which pins the GĐ4 merge fix and the 6340 G7 "
    "promotion on top of the d101 revision f2b408e7…; d101 2026-11-25 is the "
    "predecessor), kept separate from the builder-fixed generated_at_utc (2026-11-12) "
    "so the build stays byte-reproducible. This marker moves only with a new rebuild "
    "decision/revision."
)


def _regenerate_decisions(stage1: dict) -> list:
    return list(stage1["decisions"]) + list(NEW_DECISIONS)


def _regenerate_previous_revision(stage1: dict, d101: dict) -> dict:
    """The d101 predecessor record.  Stable across the later test repoint."""
    gap = copy.deepcopy(stage1["previous_revision"]["provenance_gap"])
    d101_gap = d101["previous_revision"]["provenance_gap"]

    # carried verbatim: every field except the two live pin values.
    carried = {k: v for k, v in gap.items() if k not in GAP_LIVE_KEYS}
    expected = {k: v for k, v in d101_gap.items() if k not in GAP_LIVE_KEYS}
    if carried != expected:
        raise fail(6, "the d096 provenance_gap was not carried verbatim from the d101 "
                      "revision: " + str([k for k in sorted(set(carried) | set(expected))
                                          if carried.get(k) != expected.get(k)]))
    # the two live fields must describe THIS revision's pins (never a fabricated fix).
    if gap.get("this_revision_pins_sha256") != stage1["code"]["files"].get(
            "experiments/fusion-v2/runtime/template_research.py"):
        raise fail(6, "provenance_gap.this_revision_pins_sha256 does not match the "
                      "template_research.py pin of this revision")
    if gap.get("this_revision_pins_observation_goal_sha256") != stage1["code"]["files"].get(
            "experiments/fusion-v2/runtime/observation_goal.py"):
        raise fail(6, "provenance_gap.this_revision_pins_observation_goal_sha256 does not "
                      "match the observation_goal.py pin of this revision")
    if gap.get("d096_pin_sha256") != d101_gap.get("d096_pin_sha256") or \
            gap.get("d096_pin_reproducible") is not False:
        raise fail(6, "the d096 980a7332… gap must stay unreproducible (no fabricated "
                      "resolution)")

    d101_code = d101["code"]["files"]
    moved = [{"path": rel, "d101": d101_code[rel], "d102": stage1["code"]["files"][rel]}
             for rel in sorted(stage1["code"]["files"])
             if rel in d101_code and d101_code[rel] != stage1["code"]["files"][rel]]
    if len(moved) != EXPECTED_CODE_MOVES:
        raise fail(6, f"expected {EXPECTED_CODE_MOVES} moved runtime code pins, found "
                      f"{len(moved)}: {[m['path'] for m in moved]}")
    added_code = sorted(rel for rel in stage1["code"]["files"] if rel not in d101_code)
    removed_code = sorted(rel for rel in d101_code if rel not in stage1["code"]["files"])
    if removed_code:
        raise fail(6, f"runtime code files were removed since d101: {removed_code}")
    if added_code != EXPECTED_CODE_ADDED:
        raise fail(6, f"expected no new runtime module, got "
                      f"{added_code}")

    d101_tests = d101["code"]["tests_files"]
    tests = stage1["code"]["tests_files"]
    added = sorted(rel for rel in tests if rel not in d101_tests)
    removed = sorted(rel for rel in d101_tests if rel not in tests)
    changed = sorted(rel for rel in tests
                     if rel in d101_tests and d101_tests[rel] != tests[rel]
                     and rel not in ALLOWED_TEST_CHANGES)
    if removed:
        raise fail(6, f"test files were removed since d101: {removed}")
    if len(added) != EXPECTED_TESTS_ADDED:
        raise fail(6, f"expected {EXPECTED_TESTS_ADDED} new test files, found "
                      f"{len(added)}: {added}")

    # GĐ4 does not touch any model/role budget: fail closed if one moved.
    if stage1["model_request_retry"] != d101["model_request_retry"]:
        raise fail(6, "the model/request/retry block moved since d101, but D-110…D-112 "
                      "declare no budget change")

    return {
        "note": ("the previous file at this path is the OFFICIAL d101 revision "
                 "(f2b408e7…, rev-d101-2026-11-25), kept as a dated artifact; this "
                 "builder only ever writes a NEW path and never overwrites it. The d102 "
                 "CANDIDATE artifact is the INPUT MILESTONE of this build, not the "
                 "predecessor revision (see released_from in the official manifest)."),
        "reason": WHY_D102,
        "superseded_manifest_path": D101_REL,
        "superseded_manifest_sha256": D101_SHA256,
        "superseded_revision": D101_REVISION,
        "superseded_role": ("previous ACCEPTED revision (d101): it pinned the GĐ4 "
                            "mechanism (auth layer 94f134ed…, mapping c56fb643…, derived "
                            "6340 520cca13…, overlay 6774cfb5…, catalog 9be2a8cd…) but "
                            "carried the contracts-merge defect (auth layer dropped under "
                            "--tools on) and the 6340 G7 status `pending`"),
        "provenance_gap": gap,
        "provenance_gap_note": (
            "the d096 gap for runtime/template_research.py (980a7332… is lost) is carried "
            "verbatim from the d101 revision (which carried it from d099, itself from d098); "
            "only the "
            f"two LIVE pin fields ({', '.join(GAP_LIVE_KEYS)}) are re-derived, because they "
            "describe the files THIS revision pins. template_research.py and "
            "observation_goal.py moved under D-106/D-108, so those two live values differ "
            "from d101; no resolution of the 980a7332… gap is claimed or fabricated."),
        "predecessor_reason_kept_verbatim": d101["previous_revision"]["reason"],
        "code_pins_added_vs_predecessor": added_code,
        "code_pins_moved_vs_predecessor": moved,
        "test_pins_added_vs_predecessor": added,
        "test_pins_changed_vs_predecessor": changed,
        "test_pins_repointed_at_release": [
            {"path": rel, "predecessor_sha256": d101_tests.get(rel)}
            for rel in ALLOWED_TEST_CHANGES],
        "model_role_budget_moved_vs_predecessor": MODEL_BUDGET_MOVED,
    }


if __name__ == "__main__":
    raise SystemExit(main())
