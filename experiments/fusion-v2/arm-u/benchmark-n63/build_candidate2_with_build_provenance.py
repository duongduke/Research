#!/usr/bin/env python3
"""build_candidate2_with_build_provenance.py — stage 2 of the D-097 candidate2 build.

Why this file exists
--------------------
Stage 1, ``build_freeze_manifest_n63_campaign.py`` (sha256 ``de52a53f…``), generated the
candidate ``freeze-manifest-n63-campaign-d097-candidate-2026-11-18.json``
(sha256 ``c6f00dc3…``).  That builder is **not pinned by any manifest** — it sits
outside ``code.files`` — so those candidate bytes could not be regenerated once the
builder changed.  That is the same failure mode that lost the d096 pin ``980a7332…``,
one level up (see ``experiments/fusion-v2/NOTE-d098-toctou-and-candidate-manifest-
2026-11-18.md`` §5.1).

Stage 2 closes it *without touching stage 1*:

1. it executes the **saved stage-1 builder bytes**
   (``builders-saved/build_freeze_manifest_n63_campaign.de52a53f377e.py``, sha256
   ``de52a53f…``), compiled with the canonical builder path as ``__file__`` so every
   repo-relative root the builder derives from ``__file__`` is unchanged;
2. it refuses to continue unless that saved copy still hashes to ``de52a53f…`` **and**
   the live builder path on disk still hashes to ``de52a53f…`` (fail closed: exit 3/4);
3. it refuses to continue unless stage 1 still reproduces ``c6f00dc3…`` byte-for-byte
   (fail closed: exit 5);
4. it emits the *same* manifest plus exactly two additions —
   ``build_provenance`` (builder path/sha256/saved copy, the input list, the effective
   build parameters, python/pyyaml versions) and ``derived_from_candidate`` — and
   re-writes only ``revision`` and ``frozen_at_note``.  Any other difference, at any
   depth, aborts the write (exit 6).

So this file is not a second manifest builder: it is a pin + re-emit step over stage 1.

Determinism
-----------
No wall clock, no temp path, no host path leaks into the output; the serialisation is
byte-for-byte stage 1's (``json.dumps(indent=1, sort_keys=True, ensure_ascii=False)``
+ one trailing newline), so building twice is byte-identical.

Scope guard
-----------
Read-only except for its one output file.  No API, no lab, no benchmark, no network.
D-098 stays PROPOSED; this emits a CANDIDATE, never a freeze.

Exit codes
----------
0 ok · 2 refuse to overwrite (``--force`` to re-generate) · 3 live builder drift ·
4 saved builder drift · 5 stage-1 output is not the expected base candidate ·
6 unexpected diff scope / internal invariant.

Usage::

    python3 experiments/fusion-v2/arm-u/benchmark-n63/\
build_candidate2_with_build_provenance.py            # writes the candidate2 path

    ... --out <path> [--force] [--saved-builder <path>] [--workdir <dir>]
        [--keep-workdir]
"""

from __future__ import annotations

import argparse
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
#: stage 1 as it exists on disk: the builder that generated the base candidate.
BUILDER_SHA256 = "de52a53f377e8edd156b9fe84a716330652954d5a5e4154e46c3dcbcd869e498"

SAVED_BUILDER_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/builders-saved/"
                     "build_freeze_manifest_n63_campaign.de52a53f377e.py")

BASE_CANDIDATE_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/"
                      "freeze-manifest-n63-campaign-d097-candidate-2026-11-18.json")
BASE_CANDIDATE_SHA256 = "c6f00dc331607319f615be28a2f8d1903191b17da97ce4a10d76b4af56b0801c"

ANNOTATOR_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/"
                 "build_candidate2_with_build_provenance.py")
VERIFIER_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/verify_build_provenance.py")

DEFAULT_OUT = N63 / "freeze-manifest-n63-campaign-d097-candidate2-2026-11-18.json"
REVISION = "rev-d097-candidate2-2026-11-18"

#: stage-1 defaults in effect for this build (asserted against the stage-1 output).
STAGE1_AT = "2026-11-12T00:00:00Z"
STAGE1_FROZEN_AT = "2026-11-18T00:00:00Z"
STAGE1_MODEL = "deepseek-flash"
STAGE1_DRAFTER_MODEL = "deepseek-flash"

FROZEN_AT_NOTE_SUFFIX = (
    " d097-candidate2 (2026-11-18) re-emits this revision byte-for-byte with build "
    "provenance only: the stage-1 builder and its saved copy are pinned in "
    "build_provenance, derived_from_candidate names the c6f00dc3… base, and no code, "
    "test, cohort, catalog, overlay, contract, recipe, policy or measurement row moves."
)

DERIVED_FROM_NOTE = (
    "code.files, code.tests_files and the whole `code` section are byte-identical to "
    "the base candidate; the only differences are +build_provenance, "
    "+derived_from_candidate, `revision` and `frozen_at_note`."
)

#: files the stage-1 builder reads that are NOT recorded as a `path`/`sha256` (or
#: `template_path`/`template_sha256`) pair anywhere in the manifest, plus the
#: read-only anchor templates it compares against.  Roles are the builder's use.
EXPLICIT_READS = (
    ("experiments/fusion-v2/config/agents.example.yaml",
     "the only YAML the builder parses (yaml.safe_load): the five agent roles, their "
     "skill files and request settings"),
    ("experiments/methods/nuclei/templates/CVE-2021-41773.yaml",
     "stock CVE-2021-41773 template, read to confirm the CGI/RCE branch stays excluded "
     "(the approved artifact is the derived LFI-only template)"),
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


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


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
        raise fail(code, f"{label} drift: {rel_path} sha256 {actual} != expected {expected}. "
                         "This step never re-pins; restore the bytes or record a new revision.")
    return path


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


def collect_inputs(base: dict) -> tuple:
    """Return (files, trees).  `files` is re-hashed from disk; a mismatch aborts."""
    by_path = {}
    for path, sha, location, read_as in _scan_pins(base):
        entry = by_path.setdefault(path, {"sha256": set(), "pin_locations": set(),
                                         "read_as": set()})
        entry["sha256"].add(sha)
        entry["pin_locations"].add(location)
        entry["read_as"].add(read_as)

    # prompts_skills.skills / .skill_sha256: path -> sha256 dicts shaped differently.
    for path, sha in sorted(base.get("prompts_skills", {}).get("skills", {}).items()):
        entry = by_path.setdefault(path, {"sha256": set(), "pin_locations": set(),
                                         "read_as": set()})
        entry["sha256"].add(sha)
        entry["pin_locations"].add("prompts_skills.skills")
        entry["read_as"].add("path -> sha256 map (skills/*.md)")

    files = []
    for path in sorted(by_path):
        shas = by_path[path]["sha256"]
        if len(shas) != 1:
            raise fail(6, f"the base manifest pins {path} inconsistently: {sorted(shas)}")
        pinned = next(iter(shas))
        on_disk = require_file_hash(
            path, pinned, f"input {path}", 6)  # the input must still be the pinned bytes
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
              "scope": base["code"]["code_tree_scope"],
              "tree_sha256": base["code"]["code_tree_sha256"],
              "n_files": base["code"]["subtrees"]["runtime_and_cli"]["n_files"]}]
    for name, subtree in sorted(base["code"]["subtrees"].items()):
        if name == "runtime_and_cli":       # identical to code_tree; do not duplicate it
            continue
        trees.append({"kind": "tree", "name": f"code.subtrees.{name}",
                      "scope": f"part of code_all_tree_scope ({name})",
                      "tree_sha256": subtree["tree_sha256"], "n_files": subtree["n_files"]})
    trees.append({"kind": "tree", "name": "tests",
                  "scope": base["code"]["tests_scope"],
                  "tree_sha256": base["code"]["tests_tree_sha256"],
                  "n_files": len(base["code"]["tests_files"])})
    return files, trees


# --------------------------------------------------------------------------- #
# build_provenance
# --------------------------------------------------------------------------- #
def build_provenance(base: dict) -> dict:
    files, trees = collect_inputs(base)
    annotator_sha = sha256_file(Path(__file__).resolve())

    models = {role: spec.get("model_id")
              for role, spec in sorted(base["model_request_retry"]["roles"].items())}
    models["drafter"] = base["model_request_retry"]["drafter"].get("model_id")
    if base["generated_at_utc"] != STAGE1_AT or base["frozen_at"] != STAGE1_FROZEN_AT:
        raise fail(6, "stage-1 timestamps are not the declared defaults "
                      f"({base['generated_at_utc']!r}, {base['frozen_at']!r})")
    if set(models.values()) != {STAGE1_MODEL} or models.get("drafter") != STAGE1_DRAFTER_MODEL:
        raise fail(6, f"stage-1 effective model ids differ from the declared defaults: {models}")

    try:
        import yaml
        pyyaml_version = getattr(yaml, "__version__", "unknown")
    except Exception as exc:  # pragma: no cover - the builder needs yaml anyway
        pyyaml_version = f"unavailable ({exc})"

    return {
        "status": "provenance record for a CANDIDATE revision (D-098 stays PROPOSED); "
                  "this block pins the bytes that GENERATE this manifest, it does not "
                  "accept the revision",
        "why": "the stage-1 builder is outside code.files, so without this block the "
               "candidate could not be regenerated after a builder edit — the same loss "
               "mode as the d096 pin 980a7332… for runtime/template_research.py",
        "builder_path": BUILDER_REL,
        "builder_sha256": BUILDER_SHA256,
        "builder_in_code_files": False,
        "saved_builder_path": SAVED_BUILDER_REL,
        "saved_builder_sha256": sha256_file(REPO / SAVED_BUILDER_REL),
        "saved_builder_role": "stage 1 executed from THESE bytes (compiled with __file__ = "
                              "builder_path, so the builder's repo-relative roots are "
                              "unchanged); the live builder path is hashed too and must "
                              "match, else the build fails closed",
        "build_chain": [
            {"stage": 1, "path": BUILDER_REL, "sha256": BUILDER_SHA256,
             "role": "emits the base manifest (derived_from_candidate.sha256) — not "
                     "modified by this revision"},
            {"stage": 2, "path": ANNOTATOR_REL, "sha256": annotator_sha,
             "role": "runs stage 1 from the saved bytes and re-emits it with this "
                     "build_provenance block + derived_from_candidate"},
            {"stage": 2.5, "path": VERIFIER_REL,
             "role": "independent stdlib verifier (not a build stage; its hash is not "
                     "embedded because it only reads this manifest)"},
        ],
        "inputs_scope": (
            "file entries = every file the builder reads that this manifest pins "
            "individually (path/sha256, template_path/template_sha256 or path->sha256 "
            "maps) plus explicit reads with no other pin, each RE-HASHED from disk when "
            "this block was written; tree entries = the per-file code/test pins, whose "
            "per-file hashes are byte-identical to derived_from_candidate.code"),
        "inputs": files + trees,
        "build_params": {
            "stage1_command": "python3 <stage-1 builder> --out <temp file>",
            "stage1_argv": ["--out", "<temp file>"],
            "stage1_defaults_in_effect": {
                "--at": STAGE1_AT,
                "--frozen-at": STAGE1_FROZEN_AT,
                "--model": STAGE1_MODEL,
                "--drafter-model": STAGE1_DRAFTER_MODEL,
                "--force": False,
            },
            "effective_model_ids": models,
            "generated_at_utc": base["generated_at_utc"],
            "frozen_at": base["frozen_at"],
            "out_is_content_independent": (
                "the output path is not recorded inside the manifest, so any --out "
                "yields the same bytes"),
            "stage1_cwd": "workspace root (irrelevant: every builder root is derived "
                          "from __file__, not from cwd)",
            "stage1_executed_bytes": SAVED_BUILDER_REL,
            "stage2_injection": ["build_provenance", "derived_from_candidate",
                                 "revision", "frozen_at_note"],
            "stage2_serialisation": "json.dumps(indent=1, sort_keys=True, "
                                    "ensure_ascii=False) + '\\n' (identical to stage 1)",
        },
        "python_version": sys.version,
        "python_version_info": ".".join(str(part) for part in sys.version_info[:3]),
        "python_implementation": sys.implementation.name,
        "pyyaml_version": pyyaml_version,
        "hash_dependencies": (
            "the builder imports runtime/template_research.py, runtime/"
            "observation_goal.py, runtime/generation_funnel.py, runtime/"
            "nuclei_runner.py, runtime/wpscan_runner.py and provider/deepseek.py; those "
            "bytes are pinned in code.files (identical to derived_from_candidate.code), "
            "so the builder's output is a function of builder_sha256 + inputs + "
            "python/pyyaml"),
        "reproduce": (
            "python3 experiments/fusion-v2/arm-u/benchmark-n63/"
            "build_candidate2_with_build_provenance.py --out <path>"
            " · verify with python3 experiments/fusion-v2/arm-u/benchmark-n63/"
            "verify_build_provenance.py"),
    }


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Re-emit the D-097 candidate with a build_provenance pin (candidate2).")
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

    for forbidden, label in (
        (REPO / BASE_CANDIDATE_REL, "the base candidate (c6f00dc3…)"),
        (N63 / "freeze-manifest-n63-campaign-d096-2026-11-18.json", "the d096 manifest (301ab29b…)"),
        (FUSION_ROOT / "benchmark-freeze-manifest.json", "the D-069 manifest (af6beef6…)"),
        (FUSION_ROOT / "benchmark-freeze-manifest-fix-v1.json", "the D-069 fix-v1 manifest (790caf5f…)"),
        (N63 / "freeze-manifest-n63-2026-11-09.json", "the D-080 manifest (0728dc9e…)"),
    ):
        if out == forbidden.resolve():
            raise fail(2, f"refusing to write {label}: this step only emits a NEW artifact")
    if out.exists() and not args.force:
        raise fail(2, f"refusing to overwrite {out}: pass --force to re-generate candidate2")

    # 1. the live builder path must still be the pinned builder (fail closed).
    canonical = require_file_hash(BUILDER_REL, BUILDER_SHA256, "live stage-1 builder", 3)
    # 2. the saved builder bytes must be the pinned builder (fail closed).
    saved = require_file_hash(SAVED_BUILDER_REL, BUILDER_SHA256, "saved stage-1 builder", 4)

    workdir = Path(args.workdir).resolve() if args.workdir else Path(tempfile.mkdtemp(
        prefix="d098-candidate2-"))
    workdir.mkdir(parents=True, exist_ok=True)
    try:
        # 3. stage 1 must still reproduce the base candidate byte-for-byte.
        base_bytes = run_stage1(saved, canonical, workdir / "base-manifest.json")
    finally:
        if not args.keep_workdir and not args.workdir:
            shutil.rmtree(workdir, ignore_errors=True)

    base_sha = sha256_bytes(base_bytes)
    if base_sha != BASE_CANDIDATE_SHA256:
        raise fail(5, f"stage 1 no longer reproduces the base candidate: {base_sha} != "
                      f"{BASE_CANDIDATE_SHA256}")
    base = json.loads(base_bytes.decode("utf-8"))

    # 4. emit: exactly two additions + two string updates.
    manifest = json.loads(base_bytes.decode("utf-8"))
    manifest["revision"] = REVISION
    manifest["frozen_at_note"] = base["frozen_at_note"] + FROZEN_AT_NOTE_SUFFIX
    manifest["derived_from_candidate"] = {
        "path": BASE_CANDIDATE_REL,
        "sha256": BASE_CANDIDATE_SHA256,
        "relation": DERIVED_FROM_NOTE,
        "diff_scope": ["+build_provenance", "+derived_from_candidate",
                       "revision", "frozen_at_note"],
        "previous_revision_kept": "previous_revision (d096 301ab29b… + its "
                                  "provenance_gap) is byte-identical to the base candidate",
    }
    manifest["build_provenance"] = build_provenance(base)

    # 5. fail closed on any other difference, at any depth.
    added = set(manifest) - set(base)
    removed = set(base) - set(manifest)
    changed = {key for key in set(base) & set(manifest) if base[key] != manifest[key]}
    expected = ({"build_provenance", "derived_from_candidate"}, set(),
                {"revision", "frozen_at_note"})
    if (added, removed, changed) != expected:
        raise fail(6, "unexpected diff scope vs the base candidate: "
                      f"+{sorted(added)} -{sorted(removed)} ~{sorted(changed)}")
    if manifest["code"] != base["code"]:
        raise fail(6, "code section changed — that is exactly what this step must not do")

    text = dump_manifest(manifest)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")

    print("=== D-097 candidate2 (build provenance pin) ===")
    print(f"base candidate: {BASE_CANDIDATE_REL} ({BASE_CANDIDATE_SHA256})")
    print(f"stage-1 builder: {BUILDER_REL} ({BUILDER_SHA256})")
    print(f"saved builder: {SAVED_BUILDER_REL}")
    print(f"inputs: {len(manifest['build_provenance']['inputs'])} entries")
    print(f"python: {manifest['build_provenance']['python_version_info']} / "
          f"pyyaml {manifest['build_provenance']['pyyaml_version']}")
    print(f"manifest: {out}")
    print(f"manifest sha256: {sha256_file(out)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
