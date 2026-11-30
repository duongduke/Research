"""build_d103_candidate_with_build_provenance.py — stage 1.5 of the d103 revision.

Why this file exists
--------------------
The campaign builder (``build_freeze_manifest_n63_campaign.py``, sha256
``1e1c8f13…`` after the D-113/D-114 pins) still *hardcodes* the d097-candidate
revision metadata: ``revision = "rev-d097-candidate-2026-11-18"`` and
``previous_revision`` naming d096 (``301ab29b…``).  Its bytes are the pinned builder
bytes of this revision, so they are NOT edited here.

This stage therefore runs the builder from its **saved** bytes and re-emits the
result as the **d103 candidate**:

* ``revision``            -> ``rev-d103-candidate-2026-11-26``
* ``previous_revision``   -> the official d102 revision (``98718b44…``), with the
  d096 ``provenance_gap`` of ``runtime/template_research.py`` carried verbatim
  from d102 (only the two *live* pin fields are re-derived — see ``GAP_LIVE_KEYS``);
* ``frozen_at_note``      -> the d103 note (generated_at_utc stays the builder-fixed
  2026-11-12T00:00:00Z, D-094 §6);
* ``decisions``           -> the builder list + D-103…D-114 (ACCEPTED 2026-11-20 …
  2026-11-26), the decisions this revision pins;
* ``build_provenance``    -> this block (new builder sha + saved copy + inputs +
  params), which is the d102→d103 audit chain.

Every other key must be byte-identical to the stage-1 output at any depth
(fail-closed, exit 6).

What d103 adds (GĐ4 authenticated-observation follow-up)
---------------------------------------------------------
d102 pinned the GĐ4 mechanism + merge fix.  This revision pins the D-113 7602
wiring, the D-114 JSON:API delivery path and the credential-redaction fix:

* **D-113 (7602)** — `p_core_version_lt_759` is annotated as the version condition
  of `p_product_drupal7` (mapping + `adapters/knowledge.py`), the conclusion engine
  derives `B = identity ∧ boolean condition` (`rules/conclusion.py`), the planner
  schedules the annotated condition while B is undecided (`runtime/coordinator.py`),
  and the 7602 authenticated-session excerpt budget is bounded at 16000 chars
  (`config/excerpt-budgets.json`).  Measured effect: 7.58 -> B=True/Applicable,
  7.59 -> B=False/Not Applicable (phase 59);
* **D-114 (6340 JSON:API)** — a second derived impact artifact
  `derived/CVE-2019-6340-jsonapi.yaml` (sha 7d758af7…), its catalog `alternates`
  pin (`runtime/nuclei_catalog.py`), the overlay check
  `nuclei_2019_6340_jsonapi` (verified on dnw 8.6.9 JSON:API-on / dev-8610-jsonapi
  8.6.10), the sha-scoped credential allowance and the per-check runner binding
  (`adapters/nuclei.py`).  The HAL artifact 520cca13… is unchanged;
* **the redaction fix** — `Php-Auth-Pw`/`X-PHP-Auth-*` patterns
  (`runtime/policy.py`) and value-level scrub of the resolved credential values
  (`runtime/auth_secrets.py`, `runtime/auth_nuclei.py`, `runtime/nuclei_runner.py`,
  `adapters/live.py`), before the JSONL/`rr` artifacts are read or hashed;
* the new regression suites `test_phase59_d113_7602_wiring.py`,
  `test_phase60_gd4_redaction.py` and `test_phase61_d114_6340_jsonapi.py`.

Nothing else moves: auth layer, live contract v7, cohort, GT, scorer, measurement
rows and the model budget are byte-identical to d102.

The candidate is an **INPUT MILESTONE**, not the release artifact: the release stage
(``build_d103_release_with_build_provenance.py``) repoints the two phase27/phase29
test pins at the official manifest, recomputes ``tests_tree_sha256`` and adds
``released_from``.  This is the same two-step discipline the d097…d102 releases used.

Determinism
-----------
No wall clock, no temp path, no host path leaks into the output.  Serialisation is
stage 1's (``json.dumps(indent=1, sort_keys=True, ensure_ascii=False)`` + one
trailing newline).  Two rebuilds are byte-identical (see ``build_params``: the
stage-1 argv is explicit and recorded).

Scope guard
-----------
Read-only except for its one output file.  No API, no lab, no benchmark, no network.
The candidate is built while phase27/phase29 still name the d102 manifest, so the
release stage can prove that exactly those two test pins move.

Exit codes
----------
0 ok · 2 refuse to overwrite / forbidden output path · 3 live builder drift ·
4 saved builder drift · 5 stage 1 failed · 6 invariant violation (unexpected diff,
pin/count drift, gap not carried verbatim).

Usage::

    python3 experiments/fusion-v2/arm-u/benchmark-n63/\
build_d103_candidate_with_build_provenance.py [--out <path>] [--force]
        [--saved-builder <path>] [--workdir <dir>] [--keep-workdir]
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
# pinned inputs
# --------------------------------------------------------------------------- #
BUILDER_REL = "experiments/fusion-v2/arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py"
#: stage 1: the builder bytes of THIS revision.  The D-098 pin was ``de52a53f…``, the
#: d098 pin ``6ea2cc3b…``, d099 ``c38001c8…``, d101 ``99910c1b…``, d102 ``4bdb2b76…``;
#: D-113/D-114 re-pinned the mapping (a6b75495…), the nuclei overlay (70d157b7…),
#: the catalog (4fbfc8bc…, with the JSON:API alternate), the excerpt budgets and the
#: derived-6340 JSON:API artifact, so the builder is now ``1e1c8f13…``.
BUILDER_SHA256 = "1e1c8f13192ad2f63c85eaf22eb55c6139eb062cb103ff3f14d9e7207e20c959"

SAVED_BUILDER_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/builders-saved/"
                     "build_freeze_manifest_n63_campaign.1e1c8f13192a.py")

D102_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/"
            "freeze-manifest-n63-campaign-d102-2026-11-26.json")
D102_SHA256 = "98718b44531c3f191fe7153d9bb9aa8a5be699261465c608e933e59c1fdfa02d"
D102_REVISION = "rev-d102-2026-11-26"

ANNOTATOR_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/"
                 "build_d103_candidate_with_build_provenance.py")

CANDIDATE_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/"
                 "freeze-manifest-n63-campaign-d103-candidate-2026-11-26.json")
CANDIDATE_REVISION = "rev-d103-candidate-2026-11-26"

OFFICIAL_REL = ("experiments/fusion-v2/arm-u/benchmark-n63/"
                "freeze-manifest-n63-campaign-d102-2026-11-26.json")

DEFAULT_OUT = N63 / "freeze-manifest-n63-campaign-d103-candidate-2026-11-26.json"

#: the ONLY test pins the release may move (both repoint MANIFEST_PATH at the official
#: d102 manifest).  They are listed here so the candidate's pin-movement report can
#: exclude them and stay identical between candidate and release.
ALLOWED_TEST_CHANGES = (
    "experiments/fusion-v2/tests/test_phase27_d087_campaign_freeze.py",
    "experiments/fusion-v2/tests/test_phase29_d087_label_free_cases.py",
)

#: fixed, explicit stage-1 argv (keeps generated_at_utc at the builder-marker date
#: 2026-11-12 and moves only the frozen_at marker, D-094 §6).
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

#: the two *live* fields of the d096 provenance gap.  They describe the files THIS
#: revision pins, so they are re-derived; every other gap field is carried verbatim.
GAP_LIVE_KEYS = ("this_revision_pins_sha256",
                 "this_revision_pins_observation_goal_sha256")

#: decisions this revision pins (ACCEPTED 2026-11-20 … 2026-11-25), appended to the
#: builder list.  D-103/D-104 are the predecessor d101 revision's two decisions: the
#: builder's static list predates them (it stops at D-098 PROPOSED), so they are
#: carried forward here to keep the accepted chain complete.  D-110/D-111/D-112 are
#: the GĐ4 decisions this revision pins.  D-098 stays PROPOSED and D-102 stays
#: DEFERRED (no bytes for them).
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
    "D-113 (ACCEPTED 2026-11-26)",
    "D-114 (ACCEPTED 2026-11-26)",
)
#: D-113 and D-114 are new ACCEPTED decisions (2026-11-26) and are appended to the
#: builder's static list; both are pinned in this revision.

#: model/role budget movements vs d102: NONE (D-113 is mapping/conclusion/planner +
#: excerpt-budget wiring; D-114 is a derived artifact + catalog/contract + redaction
#: code; the d102 budget block is unchanged).
MODEL_BUDGET_MOVED = {}

WHY_D103 = (
    "D-113 (7602 boolean version -> B + planner schedule + excerpt budget), D-114 (6340 "
    "JSON:API delivery path) and the credential-redaction fix, ACCEPTED 2026-11-26, on "
    "top of the official d102 revision (98718b44…). No scorer, ground truth, cohort, "
    "label, live contract or model budget is altered. D-113: p_core_version_lt_759 is "
    "annotated as the version condition of p_product_drupal7, the conclusion engine "
    "derives B = identity ∧ condition, the planner schedules the annotated condition "
    "while B is undecided, and the 7602 session-probe budget is bounded (7.58 -> "
    "B=True/Applicable, 7.59 -> B=False/Not Applicable). D-114: a second derived impact "
    "artifact (JSON:API, 7d758af7…), its catalog alternates pin, the check "
    "nuclei_2019_6340_jsonapi (verified on dnw 8.6.9 / dev-8610-jsonapi 8.6.10), the "
    "sha-scoped credential and the per-check runner binding; the HAL artifact 520cca13… "
    "is unchanged. Redaction: Php-Auth-Pw patterns + value-level scrub before the "
    "JSONL/rr artifacts are read or hashed. The d096 provenance gap for "
    "runtime/template_research.py (980a7332…) is carried forward verbatim from d102: "
    "this revision does not claim to resolve it."
)

FROZEN_AT_NOTE = (
    "explicit freeze marker: the actual date of the revision that rebuilt this manifest "
    "(the d103 revision of 2026-11-26, which pins D-113 7602 wiring, the D-114 JSON:API "
    "delivery path and the credential-redaction fix on top of the d102 revision "
    "98718b44…; d102 2026-11-26 is the predecessor), kept separate from the "
    "builder-fixed generated_at_utc (2026-11-12) so the build stays byte-reproducible. "
    "This marker moves only with a new rebuild decision/revision."
)

#: never written by this script (dated artifacts, including the official revision).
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
    (N63 / "freeze-manifest-n63-campaign-d101-candidate-2026-11-22.json",
     "the d101 candidate (e2133863…)"),
    (N63 / "freeze-manifest-n63-campaign-d101-2026-11-24.json",
     "the official d101 revision (f2b408e7…) — the PREDECESSOR of this revision"),
    (N63 / "freeze-manifest-n63-campaign-d101-candidate-2026-11-24.json",
     "the d101 candidate (14171f4b…) — predecessor input milestone"),
    (N63 / "freeze-manifest-n63-campaign-d102-2026-11-26.json",
     "the official d102 revision (98718b44…) — the PREDECESSOR of this revision"),
    (N63 / "freeze-manifest-n63-campaign-d102-candidate-2026-11-26.json",
     "the d102 candidate (70e1830d…) — predecessor input milestone"),
    (N63 / "freeze-manifest-n63-campaign-d103-2026-11-26.json",
     "the official d103 revision (emitted by the release stage, not this one)"),
)

#: stage-1 harness: execute the SAVED bytes, but with the canonical builder path as
#: ``__file__`` so the builder's repo-relative roots are unchanged, and with the
#: explicit argv recorded in ``build_params``.
STAGE1_HARNESS = """import json, sys
saved, canonical, out, extra = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
sys.argv = [canonical] + json.loads(extra) + ["--out", out]
src = open(saved, "rb").read()
g = {"__file__": canonical, "__name__": "__main__", "__doc__": None,
     "__package__": None, "__spec__": None, "__loader__": None,
     "__builtins__": __builtins__}
exec(compile(src, canonical, "exec"), g)
"""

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

    # the two repointed test files are pinned by the `tests` TREE, not individually, so
    # they must not appear as individual inputs (they change on purpose at release time).
    for allowed in ALLOWED_TEST_CHANGES:
        if allowed in by_path:
            raise fail(6, f"{allowed} is pinned individually as an input as well as in "
                          "code.tests_files — this revision cannot re-hash it against an "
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
# revision metadata this stage owns
# --------------------------------------------------------------------------- #
def previous_revision_block(stage1: dict, d102: dict) -> dict:
    """The d102 predecessor record.  Stable across the later test repoint."""
    gap = copy.deepcopy(stage1["previous_revision"]["provenance_gap"])
    d102_gap = d102["previous_revision"]["provenance_gap"]

    # carried verbatim: every field except the two live pin values.
    carried = {k: v for k, v in gap.items() if k not in GAP_LIVE_KEYS}
    expected = {k: v for k, v in d102_gap.items() if k not in GAP_LIVE_KEYS}
    if carried != expected:
        raise fail(6, "the d096 provenance_gap was not carried verbatim from the d102 "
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
    if gap.get("d096_pin_sha256") != d102_gap.get("d096_pin_sha256") or \
            gap.get("d096_pin_reproducible") is not False:
        raise fail(6, "the d096 980a7332… gap must stay unreproducible (no fabricated "
                      "resolution)")

    d102_code = d102["code"]["files"]
    moved = [{"path": rel, "d102": d102_code[rel], "d103": stage1["code"]["files"][rel]}
             for rel in sorted(stage1["code"]["files"])
             if rel in d102_code and d102_code[rel] != stage1["code"]["files"][rel]]
    if len(moved) != EXPECTED_CODE_MOVES:
        raise fail(6, f"expected {EXPECTED_CODE_MOVES} moved runtime code pins, found "
                      f"{len(moved)}: {[m['path'] for m in moved]}")
    added_code = sorted(rel for rel in stage1["code"]["files"] if rel not in d102_code)
    removed_code = sorted(rel for rel in d102_code if rel not in stage1["code"]["files"])
    if removed_code:
        raise fail(6, f"runtime code files were removed since d102: {removed_code}")
    if added_code != EXPECTED_CODE_ADDED:
        raise fail(6, f"expected no new runtime module, got "
                      f"{added_code}")

    d102_tests = d102["code"]["tests_files"]
    tests = stage1["code"]["tests_files"]
    added = sorted(rel for rel in tests if rel not in d102_tests)
    removed = sorted(rel for rel in d102_tests if rel not in tests)
    changed = sorted(rel for rel in tests
                     if rel in d102_tests and d102_tests[rel] != tests[rel]
                     and rel not in ALLOWED_TEST_CHANGES)
    if removed:
        raise fail(6, f"test files were removed since d102: {removed}")
    if len(added) != EXPECTED_TESTS_ADDED:
        raise fail(6, f"expected {EXPECTED_TESTS_ADDED} new test files, found "
                      f"{len(added)}: {added}")

    # GĐ4 does not touch any model/role budget: fail closed if one moved.
    if stage1["model_request_retry"] != d102["model_request_retry"]:
        raise fail(6, "the model/request/retry block moved since d102, but D-113/D-114 "
                      "declare no budget change")

    return {
        "note": ("the previous file at this path is the OFFICIAL d102 revision "
                 "(98718b44…, rev-d102-2026-11-26), kept as a dated artifact; this "
                 "builder only ever writes a NEW path and never overwrites it. The d103 "
                 "CANDIDATE artifact is the INPUT MILESTONE of this build, not the "
                 "predecessor revision (see released_from in the official manifest)."),
        "reason": WHY_D103,
        "superseded_manifest_path": D102_REL,
        "superseded_manifest_sha256": D102_SHA256,
        "superseded_revision": D102_REVISION,
        "superseded_role": ("previous ACCEPTED revision (d102): it pinned the GĐ4 "
                            "mechanism + merge fix (overlay 4ac3838b…, catalog "
                            "9be2a8cd…, derived 6340 HAL 520cca13…) but predates the "
                            "D-113 7602 wiring, the JSON:API artifact and the redaction "
                            "fix"),
        "provenance_gap": gap,
        "provenance_gap_note": (
            "the d096 gap for runtime/template_research.py (980a7332… is lost) is carried "
            "verbatim from the d102 revision (which carried it from d101, itself from "
            "d099/d098); only the "
            f"two LIVE pin fields ({', '.join(GAP_LIVE_KEYS)}) are re-derived, because they "
            "describe the files THIS revision pins. template_research.py and "
            "observation_goal.py are unchanged since d102, so those two live values match it; "
            "no resolution of the 980a7332… gap is claimed or fabricated."),
        "predecessor_reason_kept_verbatim": d102["previous_revision"]["reason"],
        "code_pins_added_vs_predecessor": added_code,
        "code_pins_moved_vs_predecessor": moved,
        "test_pins_added_vs_predecessor": added,
        "test_pins_changed_vs_predecessor": changed,
        "test_pins_repointed_at_release": [
            {"path": rel, "predecessor_sha256": d102_tests.get(rel)}
            for rel in ALLOWED_TEST_CHANGES],
        "model_role_budget_moved_vs_predecessor": MODEL_BUDGET_MOVED,
    }


def revision_decisions(stage1: dict) -> list:
    builder_list = list(stage1["decisions"])
    if "D-098 (PROPOSED" not in " ".join(builder_list):
        raise fail(6, "the builder's decisions list no longer records D-098 as PROPOSED")
    for decision in NEW_DECISIONS:
        if decision in builder_list:
            raise fail(6, f"the builder already records {decision!r}; this stage must not "
                          "double-append it")
    return builder_list + list(NEW_DECISIONS)


# --------------------------------------------------------------------------- #
# build_provenance (candidate chain)
# --------------------------------------------------------------------------- #
def candidate_provenance(stage1: dict) -> dict:
    files, trees = collect_inputs(stage1)
    annotator_sha = sha256_file(Path(__file__).resolve())

    try:
        import yaml
        pyyaml_version = getattr(yaml, "__version__", "unknown")
    except Exception as exc:  # pragma: no cover - the builder needs yaml anyway
        pyyaml_version = f"unavailable ({exc})"

    effective_models = {role: spec.get("model_id")
                        for role, spec in sorted(stage1["model_request_retry"]["roles"].items())}
    effective_models["drafter"] = stage1["model_request_retry"]["drafter"].get("model_id")

    return {
        "status": ("candidate provenance for the d103 CANDIDATE (D-113 7602 wiring + "
                   "D-114 JSON:API delivery path + the credential-redaction fix, ACCEPTED "
                   "2026-11-26, pinned on top of the official d102 revision 98718b44…). "
                   "This artifact is the INPUT MILESTONE of the release, not the freeze a "
                   "run would be executed under."),
        "why": (
            "the stage-1 builder sits OUTSIDE code.files, so without this block the "
            "manifest could not be regenerated after a builder edit — the same loss mode "
            "as the d096 pin 980a7332… for runtime/template_research.py. This revision's "
            "builder bytes differ from the d102 pin (4bdb2b76…): D-113/D-114 re-pinned the "
            "mapping (a6b75495…), the excerpt budgets, the nuclei overlay (4ac3838b… -> "
            "70d157b7…), the catalog (9be2a8cd… -> 4fbfc8bc…, with the 6340 JSON:API "
            "alternate) and added the derived JSON:API artifact (7d758af7…). The new "
            "builder is pinned here as 1e1c8f13… together with a byte-for-byte saved copy, "
            "which is what makes the d102→d103 provenance chain auditable."),
        "builder_path": BUILDER_REL,
        "builder_sha256": BUILDER_SHA256,
        "builder_in_code_files": False,
        "saved_builder_path": SAVED_BUILDER_REL,
        "saved_builder_sha256": sha256_file(REPO / SAVED_BUILDER_REL),
        "saved_builder_role": ("stage 1 executed from THESE bytes (compiled with __file__ "
                               "= builder_path, so the builder's repo-relative roots are "
                               "unchanged); the live builder path is hashed too and must "
                               "match, else the build fails closed"),
        "hash_dependencies": (
            "the builder imports runtime/template_research.py, runtime/observation_goal.py, "
            "runtime/generation_funnel.py, runtime/nuclei_runner.py, "
            "runtime/wpscan_runner.py and provider/deepseek.py; those bytes are pinned in "
            "code.files, so the builder's output is a function of builder_sha256 + inputs "
            "+ python/pyyaml"),
        "build_chain": [
            {"stage": 1, "path": BUILDER_REL, "sha256": BUILDER_SHA256,
             "role": "campaign builder, executed from the SAVED bytes — emits the revision "
                     "body (code/test pins re-hashed from disk, cohort, catalog, overlay, "
                     "contracts, recipe, policy, measurement rows); its own embedded "
                     "revision metadata is superseded by stage 1.5"},
            {"stage": 1.5, "path": ANNOTATOR_REL, "sha256": annotator_sha,
             "role": "candidate annotator — runs stage 1 from the saved bytes, rewrites "
                     "ONLY revision / previous_revision / frozen_at_note / decisions, and "
                     "adds this build_provenance block; any other diff aborts (exit 6)"},
        ],
        "build_params": {
            "generated_at_utc": stage1["generated_at_utc"],
            "frozen_at": stage1["frozen_at"],
            "effective_model_ids": effective_models,
            "stage1_executed_bytes": SAVED_BUILDER_REL,
            "stage1_argv": STAGE1_ARGV + ["--out", "<temp file>"],
            "stage1_command": ("python3 <stage-1 builder> " + " ".join(STAGE1_ARGV)
                               + " --out <temp file>"),
            "stage1_parameters_in_effect": {
                "--at": STAGE1_AT, "--frozen-at": STAGE1_FROZEN_AT,
                "--model": STAGE1_MODEL, "--drafter-model": STAGE1_DRAFTER_MODEL,
                "--force": False,
            },
            "stage1_note": (
                "the builder's own default --frozen-at is 2026-11-18T00:00:00Z (the d097 "
                "marker); this revision passes 2026-11-24T00:00:00Z explicitly, so the "
                "frozen marker moves while generated_at_utc stays the builder-fixed "
                "2026-11-12T00:00:00Z (D-094 §6)"),
            "stage1_cwd": ("workspace root (irrelevant: every builder root is derived from "
                           "__file__, not from cwd)"),
            "out_is_content_independent": ("the output path is not recorded inside the "
                                           "manifest, so any --out yields the same bytes"),
            "stage2_command": "python3 <candidate annotator> --out <candidate file>",
            "stage2_argv": ["--out", "<candidate file>"],
            "stage2_executed_bytes": ANNOTATOR_REL,
            "stage2_injection": ["build_provenance", "revision", "previous_revision",
                                 "frozen_at_note", "decisions"],
            "stage2_carried_verbatim": [
                "previous_revision.provenance_gap (the d096 980a7332… gap, every field "
                "except the two live pin fields)",
                "every other top-level key and every code/test pin of the stage-1 output",
            ],
            "stage2_reads_from_disk": (
                "nothing beyond the files stage 1 already pinned: stage 2 re-hashes each "
                "individual input against its own pin and the test files on disk"),
            "stage2_serialisation": ("json.dumps(indent=1, sort_keys=True, "
                                     "ensure_ascii=False) + '\\n' (identical to stage 1)"),
        },
        "inputs": files + trees,
        "inputs_scope": (
            "file entries = every file the manifest pins individually (path/sha256, "
            "template_path/template_sha256 or path->sha256 maps), each RE-HASHED from "
            "disk when this block was written; tree entries = the per-file code/test "
            "pins, whose per-file hashes are byte-identical to this revision's code "
            "section (the tests tree is the CANDIDATE tree: two phase27/phase29 pins "
            "still name the d102 manifest and are repointed by the release stage)"),
        "python_version": sys.version,
        "python_version_info": ".".join(str(part) for part in sys.version_info[:3]),
        "python_implementation": sys.implementation.name,
        "pyyaml_version": pyyaml_version,
        "reproduce": (
            "python3 experiments/fusion-v2/arm-u/benchmark-n63/"
            "build_d103_candidate_with_build_provenance.py --out <path> (rebuild it twice "
            "into temp files and compare the bytes; the release stage then reads this "
            "artifact as its input milestone)"),
    }


#: how many runtime code pins moved vs d102.  D-113/D-114 changed ten files (7602
#: conclusion/planner/knowledge, JSON:API catalog/adapter/runner, and the redaction
#: path); no runtime module is added or removed.
EXPECTED_CODE_MOVES = 10
EXPECTED_CODE_ADDED = []
EXPECTED_TESTS_ADDED = 3


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Emit the d103 CANDIDATE manifest (stage 1.5) from the pinned "
                    "stage-1 builder bytes.")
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

    out = resolve_out(args.out)
    for forbidden, label in FORBIDDEN_OUTPUTS:
        if out == forbidden.resolve():
            raise fail(2, f"refusing to write {label}: this step only emits the d103 "
                          "candidate")
    if out.exists() and not args.force:
        raise fail(2, f"refusing to overwrite {out}: pass --force to re-generate it")

    # 0. the predecessor revision must be the pinned d102 bytes.
    d102 = json.loads(require_file_hash(D102_REL, D102_SHA256,
                                        "predecessor revision (d102)", 6)
                      .read_text(encoding="utf-8"))

    # 1. the live builder path must still be the pinned builder (fail closed).
    canonical = require_file_hash(BUILDER_REL, BUILDER_SHA256, "live stage-1 builder", 3)
    # 2. the saved builder bytes must be the pinned builder (fail closed).
    saved = Path(args.saved_builder).resolve()
    if sha256_file(saved) != BUILDER_SHA256:
        raise fail(4, f"saved stage-1 builder drift: {saved} sha256 {sha256_file(saved)} "
                      f"!= pinned {BUILDER_SHA256}. Refusing to execute it.")

    workdir = Path(args.workdir).resolve() if args.workdir else Path(tempfile.mkdtemp(
        prefix="d103-candidate-"))
    workdir.mkdir(parents=True, exist_ok=True)
    try:
        stage1_bytes = run_stage1(saved, canonical, workdir / "stage1.json")
    finally:
        if not args.keep_workdir and not args.workdir:
            shutil.rmtree(workdir, ignore_errors=True)
    stage1 = json.loads(stage1_bytes.decode("utf-8"))

    # 3. stage-1 runtime pins / counts / timestamps / models must be this revision's.
    if len(stage1["code"]["files"]) != 71:
        raise fail(6, f"expected 71 pinned runtime code files (unchanged from d102), "
                      f"got {len(stage1['code']['files'])}")
    if len(stage1["code"]["tests_files"]) != 93:
        raise fail(6, f"expected 93 pinned test files at candidate time (90 at d102 + "
                      f"test_phase59/60/61), got "
                      f"{len(stage1['code']['tests_files'])}")
    if stage1["generated_at_utc"] != STAGE1_AT or stage1["frozen_at"] != STAGE1_FROZEN_AT:
        raise fail(6, "stage-1 timestamps are not the declared values "
                      f"({stage1['generated_at_utc']!r}, {stage1['frozen_at']!r})")
    models = {role: spec.get("model_id")
              for role, spec in sorted(stage1["model_request_retry"]["roles"].items())}
    models["drafter"] = stage1["model_request_retry"]["drafter"].get("model_id")
    if set(models.values()) != {STAGE1_MODEL} or models.get("drafter") != STAGE1_DRAFTER_MODEL:
        raise fail(6, f"stage-1 effective model ids differ from the declared values: {models}")

    # 4. the candidate body: stage 1 + exactly the metadata this stage owns.
    manifest = copy.deepcopy(stage1)
    manifest["revision"] = CANDIDATE_REVISION
    manifest["previous_revision"] = previous_revision_block(stage1, d102)
    manifest["frozen_at_note"] = FROZEN_AT_NOTE
    manifest["decisions"] = revision_decisions(stage1)
    manifest["build_provenance"] = candidate_provenance(stage1)

    # 5. fail closed on any other difference, at any depth.
    collapsed = set()
    for path in leaf_changes(stage1, manifest):
        root = path.split(".")[0].split("[")[0]
        collapsed.add(root if root == "previous_revision" else path)
    expected = {"revision", "frozen_at_note", "decisions", "build_provenance",
                "previous_revision"}
    if collapsed != expected:
        raise fail(6, "unexpected diff scope vs stage 1: "
                      f"unexpected={sorted(collapsed - expected)} "
                      f"missing={sorted(expected - collapsed)}")
    if manifest["code"] != stage1["code"]:
        raise fail(6, "this stage must not touch any code/test pin")

    text = dump_manifest(manifest)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")

    print("=== d103 candidate (stage 1.5) ===")
    print(f"predecessor:     {D102_REL} ({D102_SHA256})")
    print(f"stage-1 builder: {BUILDER_REL} ({BUILDER_SHA256})")
    print(f"saved builder:   {SAVED_BUILDER_REL}")
    print(f"stage 1 output:  {sha256_bytes(stage1_bytes)}")
    print(f"code.files:      {len(manifest['code']['files'])} pins "
          f"({len(manifest['previous_revision']['code_pins_moved_vs_predecessor'])} moved "
          "vs d102)")
    print(f"test files:      {len(manifest['code']['tests_files'])} pins")
    print(f"annotator:       {ANNOTATOR_REL} ({sha256_file(Path(__file__).resolve())})")
    print(f"inputs:          {len(manifest['build_provenance']['inputs'])} entries")
    print(f"python:          {manifest['build_provenance']['python_version_info']} / "
          f"pyyaml {manifest['build_provenance']['pyyaml_version']}")
    print(f"candidate: {out}")
    print(f"candidate sha256: {sha256_file(out)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
