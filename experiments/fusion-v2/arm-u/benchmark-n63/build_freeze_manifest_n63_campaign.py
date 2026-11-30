#!/usr/bin/env python3
"""build_freeze_manifest_n63_campaign.py — the D-087 §6 campaign freeze manifest.

Decision: **D-087 (ACCEPTED 2026-11-12)** — hold everything fixed before the first
N=63 run: code, prompts/skills, model/request/retry, contracts (live v7 + the v5/v6
history copies + nuclei overlay + D-089 post pins), the frozen template catalog, the binary/template pins,
the generation policy, the baseline re-collection recipe, the cohort/ingress and
the per-case gate/restore schedule, plus the nine measurement rows (6 baselines +
3 v2 configs).

This builder is **offline and read-only**.  It never runs the lab, the benchmark,
a scanner, a model call or a baseline; it only hashes files that already exist and
writes ONE new manifest.  It is **deterministic**: ``generated_at_utc`` defaults to
the campaign freeze timestamp (:data:`CAMPAIGN_GENERATED_AT`), not wall-clock, so
running it twice produces byte-identical output (the file is ``json.dumps(indent=1,
sort_keys=True)`` + one trailing newline).

Current revision (D-097 candidate for D-098, 2026-11-18)
--------------------------------------------------------
The builder emits ``rev-d097-candidate-2026-11-18``: a **CANDIDATE** revision that
records the D-098 (PROPOSED) public-documentation ingestion in
``runtime/template_research.py`` and the TOCTOU closure in
``runtime/template_research.py`` + ``runtime/observation_goal.py`` (the bytes that
matched the pin are the bytes quoted and hashed).  It also records the
``provenance_gap`` of the d096 pin for ``template_research.py``.  No cohort, GT,
mapping, catalog, overlay, contract, campaign runner, baseline, generation policy
or 25213 status changes.  It is NOT an accepted freeze: D-098 is still PROPOSED.

Historical artifacts stay byte-for-byte: the D-091 re-measure directory, the D-088
24917-only recollector and the D-094/D-095/D-095b/D-096 manifests (the d096
manifest is ``301ab29b…``).

New artifact only
-----------------
This manifest is a **NEW** artifact.  It is not the D-069 manifest
(``af6beef6…``), not the fix-v1 manifest (``790caf5f…``) and not the D-080 N=63
manifest (``0728dc9e…``).  The builder refuses to write to any of the three paths
and refuses to overwrite an existing file unless ``--force`` is given (re-hashing
*this* artifact only).

Usage::

    python3 experiments/fusion-v2/arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py

    ... --out <path> [--at 2026-11-12T00:00:00Z] [--force]
        [--model deepseek-flash] [--drafter-model deepseek-flash]

Output (default)::

    experiments/fusion-v2/arm-u/benchmark-n63/freeze-manifest-n63-campaign-d097-candidate-2026-11-18.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

FUSION_ROOT = Path(__file__).resolve().parents[2]      # experiments/fusion-v2
ARM_U = FUSION_ROOT / "arm-u"
N63 = Path(__file__).resolve().parent
REPO = FUSION_ROOT.parents[1]                          # workspace root
METHODS_DIR = REPO / "experiments" / "methods"
BASELINE_RECOLLECT = N63 / "baseline-recollect"

for _path in (REPO, FUSION_ROOT, METHODS_DIR, BASELINE_RECOLLECT):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import yaml  # noqa: E402

from provider.deepseek import KEY_ENV_BY_ROLE, MODEL_ENV_BY_ROLE  # noqa: E402
from runtime import template_research as tr  # noqa: E402
from runtime.generation_funnel import (  # noqa: E402
    GENERATION_FUNNEL_AGGREGATE_SCHEMA,
    GENERATION_FUNNEL_SCHEMA,
    LEGACY_ALIASES,
    OUTPUT_CLASSES,
    TERMINALS as FUNNEL_TERMINALS,
)
from runtime import wpscan_runner  # noqa: E402
from runtime.nuclei_runner import (  # noqa: E402
    BINARY_SHA256,
    NUCLEI_VERSION,
    TEMPLATE_ID,
    TEMPLATE_SHA256,
    TEMPLATES_COMMIT,
)

# --------------------------------------------------------------------------- #
# frozen anchors (read-only; a mismatch is an error, never a re-pin)
# --------------------------------------------------------------------------- #
#: D-069 manifest — never written by this builder.
D069_MANIFEST = FUSION_ROOT / "benchmark-freeze-manifest.json"
D069_SHA256 = "af6beef64c686ab935618293be9ab4e41992247a54b4c09c5c401d1d84f97eea"
#: D-069 fix-v1 manifest — never written by this builder.
D069_FIX_MANIFEST = FUSION_ROOT / "benchmark-freeze-manifest-fix-v1.json"
D069_FIX_SHA256 = "790caf5f7832ab1538cd4d7cec4e272ca7fcdf050b72f15937c0d1f6d046adc2"
#: D-080 N=63 cohort manifest — read for the cohort, never written.
D080_MANIFEST = N63 / "freeze-manifest-n63-2026-11-09.json"
D080_SHA256 = "0728dc9efffb2db1eddaadc8b5eeb221619af9a83a6a8e8387a61c726270b551"

LIVE_CONTRACT = FUSION_ROOT / "config" / "evidence-contracts-live.json"
#: D-105 (2026-11-23) appended the 3440 comment-probe allowance to the live contract
#: (v5 -> v6, ``12f1746f…``) and D-107 (2026-11-23) added the state-changing
#: ``probe_comment_content_full`` probe descriptor (v6 -> v7, ``82f7f7e7…``).  The two
#: superseded revisions are kept as byte-identical history copies and pinned with the
#: live document so the contract lineage is reproducible.
LIVE_CONTRACT_SHA256 = "82f7f7e74c995ee26db1f2ad92da12d0286f50203351aac82e04d370734261bd"
LIVE_CONTRACT_HISTORY = {
    "v5": {"path": FUSION_ROOT / "config" / "evidence-contracts-live-v5.json",
           "sha256": "bf2ddee0ce97035def8415d7726f5c9fae725587db68c1d3a6a7f756ab8fae22"},
    "v6": {"path": FUSION_ROOT / "config" / "evidence-contracts-live-v6.json",
           "sha256": "12f1746fa843c9bb9aded45a546046614ef1677b72597153c0b655f8cbf1f94c"},
}
NUCLEI_OVERLAY = FUSION_ROOT / "config" / "evidence-contracts-nuclei.json"
#: D-091/D-092 (2026-11-15): the overlay gains one ``nuclei_<year>_<id>`` check per
#: approved template (17 checks: 14 ``impact_confirmed`` + the two existing
#: config/reachability assertions + the unchanged 24917 check).
#: D-094 (2026-11-17) tightens ``nuclei_2020_25213.true_when`` in BOTH
#: ``checks`` and ``probe_additions`` (non-empty ``added`` array, no
#: ``errUploadFile``/``errPerm``) and moves its G7 ``validation_status`` from
#: ``verified`` to ``pending``; the stock template and the ``nuclei_only``
#: baseline are untouched.  D-103 (2026-11-20) then moves 6553 from
#: reachability to the derived ``impact_confirmed`` artifact (the D-103 overlay is
#: ``49590062…``; d098 still pinned the D-094 ``66f39c27…`` document), and D-104
#: (2026-11-22) promotes
#: ``probe_additions.CVE-2023-6553.nuclei_2023_6553.validation_status`` from
#: ``pending`` to ``verified`` on the measured affected-match / fixed-no-match
#: control pair.  The hash below is the D-104 document (``c198f599…``); no other
#: check's status, assertion or pin moved.
#:
#: D-109 (2026-11-24, ACCEPTED) then re-points the CVE-2019-6340 entry (checks +
#: probe_additions) at the DERIVED ``hal_json`` artifact (``8533a2d9…``): same POST
#: body/matcher, plus ``Content-Type``/``Accept: application/hal+json``.  The G7
#: ``validation_status`` of ``nuclei_2019_6340`` stays ``pending`` (no control pair
#: exists) and no other check moves, so the overlay is now ``1b470491…``.
#:
#: GĐ4 P1b (2026-11-25, D-111) then CORRECTED the 6340 derived artifact to the
#: lab-measured request (``POST /node?_format=hal_json``, ``field_link`` gadget,
#: ``uid=`` on HTTP 500) and updated the check + probe addition (path, body
#: template, true_when 500, ambiguity without 500).  No other check moved, so the
#: overlay is now ``6774cfb5…`` (version ``…-nuclei-3``).
#:
#: D-104/D-105 protocol promotion (2026-11-26, GĐ4 P4): after the lab measured the
#: discriminating pair (7fq 8.6.9 -> 500 + uid= match; 9j6 8.6.10 -> generic 500;
#: gc9/dnw -> 406) the 6340 probe addition is promoted `pending` -> `verified`
#: (status + validation_note + artifact_refs only), so the overlay is ``4ac3838b…``;
#: the document version stays ``…-nuclei-3`` (same practice as D-094/D-103/D-104).
#:
#: D-114 (2026-11-26, ACCEPTED) then ADDS the JSON:API delivery path for the same
#: CVE: a new check ``nuclei_2019_6340_jsonapi`` pinning the derived artifact
#: ``7d758af7…`` (POST /jsonapi/node/article, application/vnd.api+json, the same
#: ``system("id")`` gadget, matcher uid=+gid=+groups= AND 500), promoted to
#: ``verified`` on the measured pair dnw (8.6.9 JSON:API-on -> 500 + uid=) /
#: dev-8610-jsonapi (8.6.10 + contrib jsonapi -> 500, no uid=).  The REST/HAL
#: check ``nuclei_2019_6340`` is unchanged, so the overlay is now ``70d157b7…``.
NUCLEI_OVERLAY_SHA256 = "70d157b73b2b9451dbc693a91286bc9fee63e57c004babf8cb74aa4662e94cf0"
POST_PINS = FUSION_ROOT / "config" / "post-pins-d089.json"
POST_PINS_SHA256 = "fb99396d1f9955fa2cca729189cfb06077076b22605272c776651f9e79c0a5b6"
POST_PINS_ADAPTER = FUSION_ROOT / "adapters" / "post_pins.py"

CATALOG = FUSION_ROOT / "config" / "nuclei-template-catalog.json"
TEMPLATE_PATH = METHODS_DIR / "nuclei" / "templates" / "CVE-2021-24917.yaml"
#: D-091 §2/§4 (2026-11-15): the stock CVE-2021-41773 template mixes a read-only LFI
#: read with a ``/cgi-bin/…/bin/sh`` RCE branch the pinned-stock gate refuses.  The
#: approved artifact is a derived LFI-only template with its own name/hash; the CGI
#: branch stays out unless a separate decision opens it.
DERIVED_41773_PATH = METHODS_DIR / "nuclei" / "templates" / "derived" / "CVE-2021-41773-lfi.yaml"
DERIVED_41773_SHA256 = "9c85e38af6e811bf64f4be930804820ee0890d64538845089babd7b94a6943bc"
STOCK_41773_PATH = METHODS_DIR / "nuclei" / "templates" / "CVE-2021-41773.yaml"
AGENTS_CONFIG = FUSION_ROOT / "config" / "agents.example.yaml"

MAPPING = REPO / "notes" / "collector-mapping-30cve.md"
#: D-105 (2026-11-22) flipped ``p_comments_open_on_post`` + ``p_product_roundcube``
#: pending -> verified (28000 refused: its probe cannot discriminate 6.3.0.1 vs 6.4);
#: D-107 (2026-11-23) made ``p_content_column_is_text_64k`` observable with the bounded
#: comment probe and then promoted it after the control capture.  The chain is
#: 02eede51 -> 611bfb87 -> f1524b37 -> 5c9291c5 -> 5c611094 -> c56fb643 -> a6b75495 (GĐ4 P3 + D-113,
#: 2026-11-25: four probes + three observable flips for the authenticated arm); every
#: superseded file is kept byte-identically in ``notes/archive/`` and pinned below.
MAPPING_SHA256 = "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d"
MAPPING_ARCHIVE_PINS = {
    "D-047 (02eede51…)": "notes/archive/collector-mapping-30cve-D047-02eede51-superseded-2026-11-23.md",
    "D-105 (611bfb87…)": "notes/archive/collector-mapping-30cve-D105-611bfb87-superseded-2026-11-23.md",
    "D-107 pending (f1524b37…)": (
        "notes/archive/collector-mapping-30cve-D107-pending-f1524b37-superseded-2026-11-23.md"),
    "D-107 verified (5c9291c5…)": (
        "notes/archive/collector-mapping-30cve-D107-5c9291c5-superseded-2026-11-24.md"),
    "GĐ4 P3 (5c611094…)": (
        "notes/archive/collector-mapping-30cve-GD4-5c611094-superseded-2026-11-25.md"),
    #: full sha256 of the D-113 predecessor: c56fb643a6f0bb3dd26f614a5aaf2dbb65816c85859a740b0f82957ee31e93e4
    "D-113 (c56fb643…)": (
        "notes/archive/collector-mapping-30cve-D113-c56fb643-superseded-2026-11-26.md"),
}

#: D-105…D-109 inputs that the d099 manifest did not pin individually (it pinned only
#: the two registry READMEs, whose "EMPTY" state is no longer true).  Every hash is
#: computed from the file on disk; a missing file aborts the build.
EXCERPT_BUDGETS = FUSION_ROOT / "config" / "excerpt-budgets.json"
VALIDATION_CONTROLS_DIR = FUSION_ROOT / "config" / "validation-controls"
OBSERVATION_SURFACES_DIR = FUSION_ROOT / "config" / "observation-surfaces"
RESTORE_STATE_CHANGE_TOOL = FUSION_ROOT / "tools" / "restore_state_change.py"
PUBLIC_SNAPSHOT_6340_DIR = REPO / "data" / "public-snapshot" / "CVE-2019-6340"
DERIVED_6340_PATH = (METHODS_DIR / "nuclei" / "templates" / "derived"
                     / "CVE-2019-6340-hal.yaml")
#: D-114: the second delivery path for the same CVE (JSON:API), pinned by the
#: catalog entry's ``alternates`` list and checked out as its own file.
DERIVED_6340_JSONAPI_PATH = (METHODS_DIR / "nuclei" / "templates" / "derived"
                             / "CVE-2019-6340-jsonapi.yaml")
DERIVED_6340_JSONAPI_SHA256 = "7d758af727e3491d7a094dc8aac0b1ccc0551cd469e6611584e794dc4e08207a"

#: GĐ4 (D-110/D-111/D-112, ACCEPTED 2026-11-25) inputs.  The **auth layer** is a
#: MANDATORY runtime input: it decides which probe carries which credential
#: reference, and a scanner that runs without it must fail closed rather than run an
#: auth probe unauthenticated (D-111 ruling 4).  The registry example is pinned as the
#: committed *shape* (references only); the real registry ``config/auth-secrets.json``
#: is gitignored and the credential VALUES live outside the repository
#: (``FUSION_V2_AUTH_SECRET_DIR``) — neither is pinned, because nothing in the repo
#: may contain a secret.
AUTH_PROBE_LAYER = FUSION_ROOT / "config" / "auth-probes-d110.json"
AUTH_SECRETS_EXAMPLE = FUSION_ROOT / "config" / "auth-secrets.example.json"
ENV_EXAMPLE = FUSION_ROOT / ".env.example"
AUTH_RUNTIME_MODULES = (
    "runtime/auth_secrets.py",
    "runtime/auth_admission.py",
    "runtime/auth_nuclei.py",
)
DERIVED_6553_PATH = (METHODS_DIR / "nuclei" / "templates" / "derived"
                     / "CVE-2023-6553-impact.yaml")

METHODS_FROZEN = {
    "methods.py": METHODS_DIR / "methods.py",
    "metrics.py": METHODS_DIR / "metrics.py",
    "build_inputs.py": METHODS_DIR / "build_inputs.py",
    "harness.py": METHODS_DIR / "harness.py",
    "versioncmp.py": METHODS_DIR / "versioncmp.py",
}
CASES_JSON = METHODS_DIR / "data" / "cases.json"
#: Scanner-side label-free projection of ``cases.json`` (D-087 §6 hardening,
#: 2026-11-12): built by ``arm-u/benchmark-n63/build_cases_label_free.py`` from the
#: frozen full GT file ``504ecf92…`` + the D-080 cohort ``0728dc9e…``.  The full GT
#: file stays evaluator-side; the scanner carries only this subset.
CASES_LABEL_FREE = METHODS_DIR / "data" / "cases-label-free.json"
CASES_LABEL_FREE_SHA256 = "d6fc1e13f2d7f3045f2704bbf1978c91a033b9836c0bdd84c5890a6ce536a908"
CASES_LABEL_FREE_BUILDER = N63 / "build_cases_label_free.py"

BASELINE_RECIPE = BASELINE_RECOLLECT / "recipe.py"
NUCLEI_ONLY_RECOLLECT = BASELINE_RECOLLECT / "nuclei_only_recollect.py"
RUN_RECOLLECT = BASELINE_RECOLLECT / "run_recollect.py"

RECIPE_DOC = N63 / "offline-review" / "N63-BASELINE-RECIPE-2026-11-12.md"
NUCLEI_ONLY_TABLE_DOC = N63 / "offline-review" / "N63-NUCLEI-ONLY-SCOPE-TABLE-2026-11-12.md"
CAMPAIGN_DOC = N63 / "offline-review" / "N63-CAMPAIGN-2026-11-12.md"
D086_RESULT_DOC = N63 / "offline-review" / "D086-NATIVE-GEN7-RESULT-2026-11-12.md"

#: D-095b (2026-11-17) — the campaign directory the runner of THIS revision executes.
#: The D-095 directory (``n63-final-2026-11-17/``) and the historical D-091 re-measure
#: directory (``re-measure-d091-2026-11-16/``) stay byte-for-byte and are never
#: executed by this revision.  Review findings closed here: F2 (Phase-1 snapshot/
#: restore enforcement), F1 (Phase-2 evaluator-side state workflow + restore ledger),
#: F3 (password TSV parser), F4 (no PROFILE.json workaround), F5 (pinned scorer +
#: failed-attempt accounting).
CAMPAIGN_RUNNER_DIR = N63 / "n63-final-d095b-2026-11-17"
CAMPAIGN_RUNNER_FILES = [
    CAMPAIGN_RUNNER_DIR / "run_phase1.py",
    CAMPAIGN_RUNNER_DIR / "run_phase2.sh",
    CAMPAIGN_RUNNER_DIR / "finalize_phase2.sh",
    CAMPAIGN_RUNNER_DIR / "score_phase1.py",
    CAMPAIGN_RUNNER_DIR / "reconcile_23752_10924.py",
    CAMPAIGN_RUNNER_DIR / "g7_controls.py",
    CAMPAIGN_RUNNER_DIR / "build_scope_docs.py",
    CAMPAIGN_RUNNER_DIR / "make_sha256sums.sh",
    CAMPAIGN_RUNNER_DIR / "tools" / "nuclei_case.py",
    CAMPAIGN_RUNNER_DIR / "tools" / "state_tool.py",
    CAMPAIGN_RUNNER_DIR / "tools" / "state_action.sh",
    CAMPAIGN_RUNNER_DIR / "tools" / "restore_ledger.py",
    CAMPAIGN_RUNNER_DIR / "scorer" / "score_v2_profiles.py",
]
#: D-095b: the scope document this revision's manifest pins (regenerated from the
#: frozen catalog + cohort TSV by ``build_scope_docs.py``, which IS in the code pins).
SCOPE_TABLE_D095B = CAMPAIGN_RUNNER_DIR / "SCOPE-TABLE-D095B.md"
#: D-095b (review F5): the Phase-2 scorer the campaign executes, and the modules it
#: imports.  ``SCORER_ORIGIN`` is provenance only (the 2026-11-12 campaign copy the
#: pinned file was taken from); the campaign does not execute it.
SCORER = CAMPAIGN_RUNNER_DIR / "scorer" / "score_v2_profiles.py"
SCORER_ORIGIN = (N63 / "campaign-2026-11-12" / "phase2-resume-2026-11-12"
                 / "score_v2_profiles.py")
SCORER_DEPS = {
    "metrics.py": METHODS_DIR / "metrics.py",
    "cohort.py": N63 / "baseline-recollect" / "cohort.py",
    "predict.py": N63 / "baseline-recollect" / "predict.py",
}
#: D-095 revision kept as a historical artifact (read-only, never executed here).
D095_RUNNER_DIR = N63 / "n63-final-2026-11-17"
D095_RUN_PHASE1 = D095_RUNNER_DIR / "run_phase1.py"
D095_RUN_PHASE1_SHA256 = "d8dae31e5c0beb38c7687b441dfc4ca2717679b6db3791709b36728ce1a58fd1"
D095_MANIFEST = N63 / "freeze-manifest-n63-campaign-d095-2026-11-17.json"
D095_MANIFEST_SHA256 = "7b23b980e8a61be2e52aac5b00291a7d7b440cf68a7dd39c4a91e600dbd78efb"
#: D-095b: the pinned Phase-2 scorer copy (review F5).  ``finalize_phase2.sh`` asserts
#: the same value before it scores, so a drifted scorer fails closed in both places.
SCORER_SHA256 = "c79f505c0ffd1bf96a08e94967c0133a81edebdb7757f1a830275f40f687dca5"
#: D-091 originals kept as historical artifacts (read-only, never executed here).
D091_REMEASURE_DIR = N63 / "re-measure-d091-2026-11-16"
D091_RUN_PHASE1 = D091_REMEASURE_DIR / "run_phase1.py"
D091_RUN_PHASE1_SHA256 = "0cabc4e05349450c1f821615fa7babbc64f861980c1158ea80de86b9b85eea33"
D088_NUCLEI_ONLY_RECOLLECT = BASELINE_RECOLLECT / "nuclei_only_recollect.py"
D088_NUCLEI_ONLY_RECOLLECT_SHA256 = (
    "ef918dd1622f8e243c1f31acdcb475be40cab3541be28dd81905e96e248d9b4c")

RUNNER_DIR = N63 / "fusion-v2-live"
RUN_ALL = RUNNER_DIR / "run_all.py"
RUNNER_SHIM = RUNNER_DIR / "runner-shim.py"

#: Deterministic default for ``generated_at_utc``: this is the campaign freeze
#: timestamp, not the wall clock, so two builds are byte-identical.
CAMPAIGN_GENERATED_AT = "2026-11-12T00:00:00Z"
#: D-094 §6: the builder keeps ``generated_at_utc`` at the fixed D-087 campaign
#: stamp (byte-determinism) and records the *actual* superseding freeze time in
#: the separate ``frozen_at`` marker.  This marker is updated only by a new
#: decision that rebuilds the manifest.
CAMPAIGN_FROZEN_AT = "2026-11-18T00:00:00Z"

#: The model ids are configuration, not secrets.  They are pinned here from
#: ``LOCAL-SETUP.md`` §0; the builder never opens ``.env``.
DEFAULT_MODEL = "deepseek-flash"
DEFAULT_DRAFTER_MODEL = "deepseek-flash"

METHOD_ORDER = [
    "cpe_only",
    "advisory_only",
    "patch_only",
    "advisory_observed",
    "fusion",
    "nuclei_only",
]

#: D-087 §1 — the three v2 configs (must match run_all.PROFILES).
V2_PROFILES = {
    "v2-off": {
        "tools": "off",
        "allow_native_tools": False,
        "generation": "off",
        "assess_flags": ["--tools", "off", "--generation", "off"],
        "meaning": "recon-only Fusion v2 (no WPScan/Nuclei, no model generation)",
    },
    "v2-on-nogen": {
        "tools": "on",
        "allow_native_tools": True,
        "generation": "off",
        "assess_flags": ["--tools", "on", "--allow-native-tools", "--generation", "off"],
        "meaning": "native tools on (approved/admitted only), generation off "
                   "(ablation: existing-tool contribution without model generation)",
    },
    "v2-on": {
        "tools": "on",
        "allow_native_tools": True,
        "generation": "on",
        "assess_flags": ["--tools", "on", "--allow-native-tools", "--generation", "on"],
        "meaning": "full: native tools on + model generation on (D-086 prompt/gate)",
    },
}


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def campaign_runner_pins() -> dict:
    """``{repo-relative path: sha256}`` for the D-095b campaign runner.

    Refuses to build when a file is missing, so the manifest can never pin a runner
    that is not in the workspace.  Also verifies the pinned scorer copy, because F5
    is precisely that the scorer the campaign executes must be pinned.
    """
    missing = [rel(p) for p in CAMPAIGN_RUNNER_FILES if not Path(p).is_file()]
    if missing:
        raise SystemExit(f"D-095b campaign runner files missing: {missing}")
    if sha256_file(SCORER) != SCORER_SHA256:
        raise SystemExit(f"scorer drift: {rel(SCORER)} sha256 {sha256_file(SCORER)} "
                         f"!= pinned {SCORER_SHA256}")
    return {rel(p): sha256_file(p) for p in sorted(CAMPAIGN_RUNNER_FILES)}


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_json(obj) -> str:
    return sha256_text(json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False))


def rel(path: Path) -> str:
    return str(Path(path).resolve().relative_to(REPO))


def resolve_out(raw: str) -> Path:
    out = Path(raw)
    if not out.is_absolute():
        out = (REPO / out) if (REPO / out).parent.exists() else (Path.cwd() / out)
    return out.resolve()


def hash_tree(paths) -> tuple:
    """Deterministic tree hash over ``{relpath: sha256}`` (sorted ``rel sha`` lines)."""
    files = {rel(p): sha256_file(p) for p in sorted(paths)}
    tree = sha256_text("\n".join(sorted(f"{k} {v}" for k, v in files.items())) + "\n")
    return files, tree


def require_sha(path: Path, expected: str, label: str) -> str:
    actual = sha256_file(path)
    if actual != expected:
        raise SystemExit(
            f"anchor drift: {label} ({rel(path)}) sha256 {actual} != expected {expected}. "
            "This builder never re-pins a frozen anchor; fix the workspace or the decision first.")
    return actual


# --------------------------------------------------------------------------- #
# 1. code
# --------------------------------------------------------------------------- #
def code_pins() -> dict:
    runtime_py = [p for p in (FUSION_ROOT / "runtime").rglob("*.py")
                  if "__pycache__" not in p.parts]
    runtime_files, runtime_tree = hash_tree(runtime_py + [FUSION_ROOT / "cli.py"])

    provider_py = [p for p in (FUSION_ROOT / "provider").rglob("*.py")
                   if "__pycache__" not in p.parts]
    provider_files, provider_tree = hash_tree(provider_py)

    adapter_py = [p for p in (FUSION_ROOT / "adapters").rglob("*.py")
                  if "__pycache__" not in p.parts]
    adapter_files, adapter_tree = hash_tree(adapter_py)

    # rules/ + schemas/ are imported by the runtime at run time (e.g.
    # rules/{claims,conclusion,verifier,versioning}.py via runtime/coordinator.py and
    # cli.py, schemas/__init__.py everywhere) — they are executable, so the campaign
    # freeze pins them with the rest of the code tree (D-087 §6 hardening).
    rules_py = [p for p in (FUSION_ROOT / "rules").rglob("*.py")
                if "__pycache__" not in p.parts]
    rules_files, rules_tree = hash_tree(rules_py)

    schema_py = [p for p in (FUSION_ROOT / "schemas").rglob("*.py")
                 if "__pycache__" not in p.parts]
    schemas_files, schemas_tree = hash_tree(schema_py)
    if not rules_files or not schemas_files:
        raise SystemExit("rules/ or schemas/ has no .py file — the code tree would be incomplete")

    runner_files, runner_tree = hash_tree([RUN_ALL, RUNNER_SHIM])

    baseline_py = [p for p in BASELINE_RECOLLECT.rglob("*.py")
                   if "__pycache__" not in p.parts]
    baseline_files, baseline_tree = hash_tree(baseline_py)

    # D-095 §2/§3 + D-095b: the campaign runner this revision executes (hardened
    # copies in arm-u/benchmark-n63/n63-final-d095b-2026-11-17/).
    campaign_runner_files, campaign_runner_tree = hash_tree(CAMPAIGN_RUNNER_FILES)

    test_files, test_tree = hash_tree(
        [p for p in (FUSION_ROOT / "tests").rglob("*.py") if "__pycache__" not in p.parts])

    all_files: dict = {}
    for group in (runtime_files, provider_files, adapter_files, rules_files, schemas_files,
                  runner_files, baseline_files, campaign_runner_files):
        all_files.update(group)
    code_all_tree = sha256_text(
        "\n".join(sorted(f"{k} {v}" for k, v in all_files.items())) + "\n")

    return {
        "code_tree_sha256": runtime_tree,
        "code_tree_scope": (
            "experiments/fusion-v2/runtime/**/*.py + experiments/fusion-v2/cli.py — the "
            "method runtime + CLI actually executed by one assessment"
        ),
        "code_all_tree_sha256": code_all_tree,
        "code_all_tree_scope": (
            "runtime/**/*.py + cli.py + provider/**/*.py (DeepSeek transport) + "
            "adapters/**/*.py (D-089 post pins) + rules/**/*.py + schemas/**/*.py (both "
            "imported at run time by the runtime/CLI) + arm-u/benchmark-n63/fusion-v2-live/"
            "{run_all.py,runner-shim.py} + arm-u/benchmark-n63/baseline-recollect/*.py + "
            "arm-u/benchmark-n63/n63-final-d095b-2026-11-17/** (the D-095b campaign runner: "
            "run_phase1.py, run_phase2.sh, finalize_phase2.sh, score_phase1.py, "
            "reconcile_23752_10924.py, g7_controls.py, build_scope_docs.py, "
            "make_sha256sums.sh, tools/{nuclei_case.py,state_tool.py,state_action.sh,"
            "restore_ledger.py}, scorer/score_v2_profiles.py) — "
            "every file a campaign row executes or imports"
        ),
        "subtrees": {
            "runtime_and_cli": {"n_files": len(runtime_files), "tree_sha256": runtime_tree},
            "provider_transport": {"n_files": len(provider_files), "tree_sha256": provider_tree},
            "adapters": {"n_files": len(adapter_files), "tree_sha256": adapter_tree},
            "rules": {"n_files": len(rules_files), "tree_sha256": rules_tree},
            "schemas": {"n_files": len(schemas_files), "tree_sha256": schemas_tree},
            "runner": {"n_files": len(runner_files), "tree_sha256": runner_tree},
            "baseline_recollect": {"n_files": len(baseline_files), "tree_sha256": baseline_tree},
            "campaign_runner_d095b": {"n_files": len(campaign_runner_files),
                                      "tree_sha256": campaign_runner_tree},
        },
        "files": {k: all_files[k] for k in sorted(all_files)},
        "tests_tree_sha256": test_tree,
        "tests_scope": "experiments/fusion-v2/tests/**/*.py (evidence/reproducibility, not runtime)",
        "tests_files": {k: test_files[k] for k in sorted(test_files)},
    }


# --------------------------------------------------------------------------- #
# 2. prompts / skills
# --------------------------------------------------------------------------- #
def prompt_pins() -> dict:
    skill_paths = sorted(p for p in (FUSION_ROOT / "skills").glob("*.md"))
    skills = {rel(p): sha256_file(p) for p in skill_paths}
    drafter_system = tr.DRAFTER_SYSTEM
    grammar = dict(tr.MATCH_GRAMMAR)
    contract_schema = dict(tr.CONTRACT_SCHEMA)
    return {
        "drafter_system": {
            "symbol": "runtime.template_research.DRAFTER_SYSTEM",
            "sha256": sha256_text(drafter_system),
            "bytes": len(drafter_system.encode("utf-8")),
            "hash_note": "sha256 over the exact str value encoded UTF-8 (the bytes sent as the "
                         "drafter system message)",
        },
        "nuclei_grammar_prompt_d086": {
            "symbol": "runtime.template_research.MATCH_GRAMMAR",
            "sha256": sha256_json(grammar),
            "hash_note": "sha256 over json.dumps(MATCH_GRAMMAR, indent=1, sort_keys=True, "
                         "ensure_ascii=False) — the D-086 grammar text published inside "
                         "DRAFTER_SYSTEM and enforced by validate_draft_schema",
        },
        "contract_schema_prompt_d086": {
            "symbol": "runtime.template_research.CONTRACT_SCHEMA",
            "sha256": sha256_json(contract_schema),
            "hash_note": "sha256 over the canonical JSON of CONTRACT_SCHEMA",
        },
        "drafter_schema_constants": {
            "MAX_SCHEMA_REPAIRS": tr.MAX_SCHEMA_REPAIRS,
            "REQUIRED_TOP_LEVEL": list(tr.REQUIRED_TOP_LEVEL),
            "REQUIRED_RQ_C1": list(tr.REQUIRED_RQ_C1),
            "ALLOWED_ASSERTION_KINDS": list(tr.ALLOWED_ASSERTION_KINDS),
            "CONTRACT_ON_VALUES": list(tr.CONTRACT_ON_VALUES),
        },
        "skills": skills,
        "skills_note": (
            "Each agent's system prompt = base instruction + skills/common.md + "
            "skills/<role>.md (runtime/skills.py::SkillSet.system_for). The v2 roles are "
            "coordinator/recon/nuclei/specialist/verifier; all five skill files plus "
            "common.md are pinned by sha256."
        ),
        "prompt_files_shell": [
            {"role": "drafter", "file": "runtime/template_research.py (DRAFTER_SYSTEM)",
             "sha256": sha256_file(FUSION_ROOT / "runtime" / "template_research.py")},
        ],
    }


# --------------------------------------------------------------------------- #
# 3. model / request / retry
# --------------------------------------------------------------------------- #
def model_pins(model_id: str, drafter_model_id: str) -> dict:
    config = yaml.safe_load(AGENTS_CONFIG.read_text(encoding="utf-8"))
    global_settings = dict(config.get("request_settings") or {})
    if int(global_settings.get("temperature", -1)) != 0:
        raise SystemExit("agents.example.yaml: temperature must be 0 for this campaign")
    roles = {}
    for role, spec in (config.get("agents") or {}).items():
        settings = dict(global_settings)
        settings.update(spec.get("request_settings") or {})
        roles[role] = {
            "model_env": MODEL_ENV_BY_ROLE.get(role) or spec.get("model_env"),
            "key_env": KEY_ENV_BY_ROLE.get(role) or spec.get("key_env"),
            "model_id": model_id,
            "skill": spec.get("skill"),
            "skill_sha256": sha256_file(FUSION_ROOT / spec["skill"]),
            "temperature": settings.get("temperature", 0),
            "max_tokens": settings.get("max_tokens"),
            "timeout_seconds": settings.get("timeout_seconds"),
        }
    if sorted(roles) != ["coordinator", "nuclei", "recon", "specialist", "verifier"]:
        raise SystemExit(f"unexpected role set in agents.example.yaml: {sorted(roles)}")
    for role, expected_tokens in (("recon", 8192), ("coordinator", 8192), ("verifier", 8192),
                                  ("nuclei", 32768)):
        if roles[role]["max_tokens"] != expected_tokens:
            raise SystemExit(
                f"{role} max_tokens is {roles[role]['max_tokens']}, expected {expected_tokens}")
    drafter = {
        "role": tr.DRAFTER_ROLE,
        "separate_from_the_five_method_roles": True,
        "key_env": tr.DRAFTER_KEY_ENV,
        "model_env": tr.DRAFTER_MODEL_ENV,
        "model_id": drafter_model_id,
        "temperature": 0,
        "max_tokens": tr.DRAFTER_REQUEST_SETTINGS["max_tokens"],
        "max_tokens_inherited_from_verifier": roles["verifier"]["max_tokens"],
        "max_tokens_changed_by": "D-100 (2026-11-19)",
        # D-097 §6 (timeout) / D-100 (max_tokens): the drafter no longer inherits
        # the verifier's max_tokens.  D-100 pinned its own 32768 output budget
        # (large generated-template contexts + deepseek-flash reasoning tokens),
        # while the verifier stays at 8192; the wall clock stays the D-097 120 s.
        # Evidence (timeout): all 5 d095b provider errors were client read timeouts
        # at exactly the configured 30 s (duration_ms 30,198-30,340,
        # content_length 0), 12 more first attempts timed out and were recovered by
        # the one transport retry, and the successful drafter calls of that run took
        # up to 25,485 ms.  The retry policy (max_attempts 2) and the schema-repair
        # budget (1) are unchanged.
        "timeout_seconds": int(tr.DRAFTER_REQUEST_SETTINGS["timeout_seconds"]),
        "timeout_seconds_inherited_from_verifier": roles["verifier"]["timeout_seconds"],
        "timeout_changed_by": "D-097 §6 (2026-11-18)",
        "timeout_change_evidence": {
            "d095b_provider_errors": 5,
            "cause": "client read timeout at the 30 s budget (transport_error, "
                     "content_length=0)",
            "recovered_by_the_one_retry": 12,
            "max_successful_drafter_duration_ms": 25485,
            "source": "n63-final-d095b-2026-11-17/phase2-v2/v2-on/runs/*/api-attempts.jsonl",
            "verified_online": False,
            "note": "offline revision: the new budget is pinned but not exercised by a real "
                    "call in this turn",
        },
        "request_settings_source": (
            "runtime.template_research.drafter_request_settings(config['role_request_settings']"
            "['verifier']): the verifier's temperature plus the drafter's own pinned budgets "
            "(D-100 max_tokens 32768, D-097 §6 timeout 120 s)"
        ),
        "skill": None,
        "note": "the drafter has no skill file: its system prompt is DRAFTER_SYSTEM "
                "(pinned above) and it is never one of the five agents.* keys",
    }
    if drafter["max_tokens"] != 32768:
        raise SystemExit(f"drafter max_tokens resolved to {drafter['max_tokens']}, expected 32768")
    if drafter["timeout_seconds"] != 120:
        raise SystemExit(
            f"drafter timeout resolved to {drafter['timeout_seconds']}, expected the D-097 "
            "pinned 120 s")
    return {
        "provider": "deepseek",
        "base_url": str(config.get("base_url") or "https://api.deepseek.com"),
        "transport": "http (assess --transport http; urllib, no proxy for the ingress origin)",
        "temperature": 0,
        "roles": roles,
        "drafter": drafter,
        "request_settings_global": global_settings,
        "model_ids_source": (
            "pinned from experiments/fusion-v2/LOCAL-SETUP.md §0 (deepseek-flash); the builder "
            "never reads .env and stores no key value — only the env variable names"
        ),
        "retry": {
            "transport_retry_once": True,
            "max_attempts": 2,
            "retry_on": "transient transport error (DeepseekTransportError / URLError / timeout / "
                        "connection reset) only",
            "no_retry_on": "HTTP status errors, config/auth failures, invalid model JSON, "
                           "non-object JSON (the schema/grammar repair turn is a separate budget)",
            "counted_separately": "transport_retries != schema_repairs (D-087 §3)",
            "no_mock_fallback": True,
            "target_request_never_resent": True,
            "source": "provider/deepseek.py (max_attempts = 2, _RETRYABLE_TRANSPORT_EXC)",
        },
    }


# --------------------------------------------------------------------------- #
# 4. contracts (+ D-089 post pins)
# --------------------------------------------------------------------------- #
def contract_pins() -> dict:
    live = json.loads(LIVE_CONTRACT.read_text(encoding="utf-8"))
    overlay = json.loads(NUCLEI_OVERLAY.read_text(encoding="utf-8"))
    pins = json.loads(POST_PINS.read_text(encoding="utf-8"))
    return {
        "live_contract": {
            "path": rel(LIVE_CONTRACT),
            "version": live.get("version"),
            "sha256": require_sha(LIVE_CONTRACT, LIVE_CONTRACT_SHA256, "live contract v7"),
            "mode": "read-only: never edited in this campaign",
            "history": {
                label: {"path": rel(spec["path"]),
                        "sha256": require_sha(spec["path"], spec["sha256"],
                                              f"live contract history {label}")}
                for label, spec in sorted(LIVE_CONTRACT_HISTORY.items())
            },
            "history_note": (
                "v5 (bf2ddee0…) and v6 (12f1746f…) are the superseded live-contract "
                "revisions, kept byte-identically; the v6→v7 step is D-107's state-changing "
                "probe descriptor. Only the live document is loaded by the runtime."),
        },
        "nuclei_overlay": {
            "path": rel(NUCLEI_OVERLAY),
            "sha256": require_sha(NUCLEI_OVERLAY, NUCLEI_OVERLAY_SHA256, "nuclei overlay"),
            "note": "merged only when native tools are enabled (assess --tools on); the live "
                    "contract itself is not amended",
        },
        "post_pins_d089": {
            "path": rel(POST_PINS),
            "sha256": require_sha(POST_PINS, POST_PINS_SHA256, "D-089 post pins"),
            "adapter": {"path": rel(POST_PINS_ADAPTER), "sha256": sha256_file(POST_PINS_ADAPTER)},
            "pins": pins,
            "note": "D-089 §1/§2: three frozen verified observation POST probes with their benign "
                    "wire bodies. v2 attaches them as a separate layer (LiveContracts.post_pins); "
                    "the baselines send the same effective requests via recipe.REQUEST_PINS.",
        },
        "mapping": {
            "path": rel(MAPPING),
            "sha256": require_sha(MAPPING, MAPPING_SHA256, "collector mapping"),
            "mode": ("amended by D-105 (G7 flips), D-107 (observable content-column "
                     "probe) and the D-105-protocol 6340 amendment (probe_jsonapi_route "
                     "pending->verified + p_link_field_fixture observable:true + a new "
                     "pending probe). The file header records that the 6340 amendment's "
                     "decision entry is PENDING researcher sign-off; no probe "
                     "true_when/false_when, GT or conclusion rule changed"),
            "archives": {
                label: {"path": path, "sha256": sha256_file(REPO / path)}
                for label, path in sorted(MAPPING_ARCHIVE_PINS.items())
            },
            "lineage": "02eede51 -> 611bfb87 -> f1524b37 -> 5c9291c5 -> 5c611094 -> c56fb643 -> a6b75495",
        },
    }


# --------------------------------------------------------------------------- #
# 5. catalog
# --------------------------------------------------------------------------- #
def catalog_pin() -> dict:
    document = json.loads(CATALOG.read_text(encoding="utf-8"))
    if document.get("frozen") is not True:
        raise SystemExit(
            f"{rel(CATALOG)} is not frozen (frozen={document.get('frozen')!r}); "
            "freeze it before building the campaign manifest")
    counts = {}
    for entry in document["entries"].values():
        counts[entry["status"]] = counts.get(entry["status"], 0) + 1
    return {
        "path": rel(CATALOG),
        "sha256": sha256_file(CATALOG),
        "frozen": True,
        "frozen_at": document.get("frozen_at"),
        "frozen_by": document.get("frozen_by"),
        "amended_at": document.get("amended_at"),
        "amended_by": document.get("amended_by"),
        "version": document.get("version"),
        "n_entries": len(document["entries"]),
        "status_counts": dict(sorted(counts.items())),
        "superseded_hash": "394a2b9c8bd18cb264a4bdae18a1f7db6d5978212f2df79b1265601e116a5a73",
        "note": "the pre-freeze catalog hash 394a2b9c… is ABANDONED; the frozen hash above is "
                "the only catalog pin of this campaign",
    }


# --------------------------------------------------------------------------- #
# 5b. D-091/D-092 nuclei scope (catalog + overlay, documented for the freeze)
# --------------------------------------------------------------------------- #
def nuclei_scope_pins() -> dict:
    """The corrected 19-template scope this freeze pins (D-091 §1/§7, D-092).

    Read-only: the counts and the assertion split come from the frozen catalog and
    the pinned overlay, never from a hand-typed table.
    """
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    overlay = json.loads(NUCLEI_OVERLAY.read_text(encoding="utf-8"))
    entries = catalog.get("entries") or {}
    counts: dict = {}
    approved: dict = {}
    for cve_id, entry in sorted(entries.items()):
        status = str(entry.get("status") or "")
        counts[status] = counts.get(status, 0) + 1
        if status == "approved":
            approved[cve_id] = {
                "contract_check_id": entry.get("contract_check_id"),
                "assertion": entry.get("assertion"),
                "template_origin": entry.get("template_origin"),
                "template_path": entry.get("template_path"),
                "template_sha256": entry.get("template_sha256"),
            }
    checks = overlay.get("checks") or {}
    by_assertion: dict = {}
    for check_id, spec in sorted(checks.items()):
        assertion = str((spec or {}).get("assertion") or "")
        by_assertion.setdefault(assertion, []).append(check_id)
    return {
        "decisions": ["D-091 (ACCEPTED 2026-11-15)", "D-092 (ACCEPTED 2026-11-15)",
                      "D-093 (ACCEPTED 2026-11-16)", "D-094 (ACCEPTED 2026-11-17)"],
        "catalog_counts": dict(sorted(counts.items())),
        "catalog_amended_at": catalog.get("amended_at"),
        "catalog_amended_by": catalog.get("amended_by"),
        "n_approved": len(approved),
        "n_overlay_checks": len(checks),
        "impact_confirmed_checks": sorted(by_assertion.pop("impact_confirmed", [])),
        "existing_assertion_checks": {
            assertion: sorted(ids) for assertion, ids in sorted(by_assertion.items())},
        "per_cve": approved,
        "g7_validation_status": {
            check_id: (spec or {}).get("validation_status")
            for _cve_id, per_cve in sorted(
                ((overlay.get("probe_additions") or {}) or {}).items())
            for check_id, spec in sorted((per_cve or {}).items())
        },
        "contract_semantics_25213_d094": {
            "check_id": "nuclei_2020_25213",
            "cve_id": "CVE-2020-25213",
            "genuine_witness": (
                "HTTP 200 + application/json + a non-empty \"added\" array + no "
                "errUploadFile/errPerm (the tightened true_when in both checks and "
                "probe_additions)"
            ),
            "not_a_witness": (
                "the saved failed upload {\"added\":[],\"warning\":[\"errUploadFile\","
                "\"poc.txt\",\"errPerm\"],\"removed\":[]} — the old loose witness fired on it; "
                "it stays Unknown of the check (false_when null, one-sided)"
            ),
            "g7": ("validation_status pending: the old 'verified' rested on the loose matcher "
                   "firing on the failed upload, which is not a genuine upload-success control; "
                   "an impact_confirmed True stays Unknown until such a control exists"),
            "stock_baseline": (
                "the stock CVE-2020-25213.yaml matcher and the nuclei_only locked rule/result "
                "are unchanged (comparator only)"
            ),
        },
        "rules": {
            "baseline_nuclei_only": "the stock request/matcher + its own locked rule: "
                                    "matched -> Applicable, else Unknown (never False/Not Applicable)",
            "fusion_v2": "classify by the real matcher branch: version -> B/version evidence; "
                         "reachability/config -> the corresponding assertion; CVE-specific "
                         "effect -> impact_confirmed -> Applicable (confirmed) per D-072 path b. "
                         "A no-match is Unknown of that check and never absence.",
        },
        "safety": {
            "permission": "D-049/D-050 bounded loopback lab; D-051 V12 aggregate baseline",
            "auth": "D-067: no target credential / authenticated session (CVE-2018-7602 stays "
                    "out_of_scope)",
            "cgi": "never enabled; the only CVE-2021-41773 artifact in scope is the derived "
                   "LFI-only template",
            "restore": "state-changing templates (upload/admin-creation/password-reset/"
                       "auth-bypass) are restore-covered bounded lab actions (D-092 §7)",
        },
        "not_a_recovery_target": (
            "this correction is not a score-recovery target: no requirement that Fusion v2 "
            "beat a baseline and no goal to recover previously missed TP (D-091)."
        ),
        "note": ("the 19-template scope is the V12 pin set; 17 are approved for the v2 nuclei "
                 "tool, 2 stay out_of_scope for a specific reason, 13 catalog entries for "
                 "other CVEs are `missing` and go to the draft branch (never silently "
                 "approved)."),
    }


# --------------------------------------------------------------------------- #
# 6. binary / template
# --------------------------------------------------------------------------- #
def binary_pins() -> dict:
    if sha256_file(TEMPLATE_PATH) != TEMPLATE_SHA256:
        raise SystemExit(
            f"template drift: {rel(TEMPLATE_PATH)} sha256 {sha256_file(TEMPLATE_PATH)} "
            f"!= pinned {TEMPLATE_SHA256}")
    derived_sha = require_sha(DERIVED_41773_PATH, DERIVED_41773_SHA256,
                              "D-091 derived CVE-2021-41773 LFI-only template")
    return {
        "nuclei": {
            "version": NUCLEI_VERSION,
            "binary_sha256": BINARY_SHA256,
            "template_id": TEMPLATE_ID,
            "template_path": rel(TEMPLATE_PATH),
            "template_sha256": sha256_file(TEMPLATE_PATH),
            "templates_commit": TEMPLATES_COMMIT,
            "flags": ["-jsonl", "-nc", "-duc", "-ni", "-nh"],
            "scope": "one pinned template per scan; no interactsh (-ni), no httpx (-nh), no "
                     "update check (-duc); a no-match stays Unknown, never Not Applicable",
            "execution_gate": "only an approved/admitted candidate may reach the binary "
                              "(runtime/nuclei_admission.py; never a live_scope_approved flip)",
        },
        "nuclei_derived": {
            "template_id": "CVE-2021-41773",
            "template_path": rel(DERIVED_41773_PATH),
            "template_sha256": derived_sha,
            "derived_of": rel(STOCK_41773_PATH),
            "templates_commit": TEMPLATES_COMMIT,
            "scope": "GET /cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd only (the exact V12 GET): "
                     "a read-only LFI file read through the Apache 2.4.49 alias-traversal; no "
                     "/bin/sh, no CGI execution; matcher regex root:.*:0:0: AND status 200",
            "why": "D-091 §2: the stock 41773 artifact also sends /cgi-bin/…/bin/sh, which the "
                   "pinned-stock gate refuses (no CGI); the approved artifact is this derived "
                   "LFI-only template with its own name/profile/hash, never a silent "
                   "substitution. The CGI RCE branch stays out unless a separate decision opens it. "
                   "D-093 §D5: the request is the exact V12 GET (200 + root: direct), authorised by a "
                   "sha-scoped traversal allowance so the gate and the request policy agree; the "
                   "nginx ingress still answers it with 400 (correctly-attributed ingress limit).",
            "gate": "PINNED_STOCK_GATE, hash-pinned per CVE by the catalog "
                    "(runtime/nuclei_catalog.py)",
        },
        # D-103 (6553) and D-109 (6340): the two derived IMPACT artifacts that replace a
        # stock template in the frozen catalog.  Both are sha-scoped (loopback, that CVE
        # only) and run exactly one read-only `id`; the catalog entry — not this block —
        # decides which file the scheduler runs.
        "nuclei_derived_impact": {
            cve_id: {
                "template_id": cve_id,
                "template_path": rel(path),
                "template_sha256": sha256_file(path),
                "derived_of": rel(METHODS_DIR / "nuclei" / "templates" / f"{cve_id}.yaml"),
                "catalog_entry_sha256_matches": (
                    (json.loads(CATALOG.read_text(encoding="utf-8"))["entries"][cve_id]
                     .get("template_sha256")) == sha256_file(path)),
                "assertion": "impact_confirmed",
                "decision": decision,
            }
            for cve_id, path, decision in (
                ("CVE-2023-6553", DERIVED_6553_PATH, "D-103 (ACCEPTED 2026-11-20)"),
                ("CVE-2019-6340", DERIVED_6340_PATH, "D-109 (ACCEPTED 2026-11-24)"),
            )
        },
        # D-114 (ACCEPTED 2026-11-26): the JSON:API delivery path for 6340.  The
        # catalog's `alternates` list pins it per check id; this block pins the file
        # explicitly so a d102->d103 diff shows the artifact that was added.
        "nuclei_derived_jsonapi": {
            "template_id": "CVE-2019-6340",
            "check_id": "nuclei_2019_6340_jsonapi",
            "template_path": rel(DERIVED_6340_JSONAPI_PATH),
            "template_sha256": require_sha(
                DERIVED_6340_JSONAPI_PATH, DERIVED_6340_JSONAPI_SHA256,
                "D-114 derived CVE-2019-6340 JSON:API template"),
            "derived_of": rel(METHODS_DIR / "nuclei" / "templates" / "CVE-2019-6340.yaml"),
            "catalog_alternate_sha256_matches": (
                (json.loads(CATALOG.read_text(encoding="utf-8"))["entries"]["CVE-2019-6340"]
                 .get("alternates") or [{}])[0].get("template_sha256")
                == sha256_file(DERIVED_6340_JSONAPI_PATH)),
            "assertion": "impact_confirmed",
            "decision": "D-114 (ACCEPTED 2026-11-26)",
            "scope": (
                "POST /jsonapi/node/article with Content-Type/Accept "
                "application/vnd.api+json; attributes.field_link {uri, options} carries the "
                "same authorised Guzzle FnStream/HandlerStack gadget (one hard-coded read-only "
                "system(\"id\")); matcher uid=+gid=+groups= AND status 500. Loopback only, one "
                "request, no shell/CGI/webshell; Authorization injected at dispatch time "
                "(D-111 ruling 3, sha-scoped), never in the file."),
            "why": (
                "the HAL artifact answers 406 on a deployment whose REST resource is off even "
                "when the vulnerability is present (dnw: 8.6.9, REST off / JSON:API on). The "
                "JSON:API route is the second reviewed delivery path, measured in "
                "gd4-jsonapi-preflight-2026-11-26/ (dnw 500 + uid=; dev-8610-jsonapi 500 with "
                "no uid=). The catalog entry's own artifact (HAL, 520cca13…) is unchanged and "
                "remains the primary path."),
        },
        "nuclei_derived_scope_note": (
            "D-103: 6553 posts to backup-heart.php with a Content-Dir php://filter chain that "
            "executes one read-only `id` (matcher uid=/gid=/groups= AND 200), promoted "
            "verified in D-104. D-111/GĐ4 P1b CORRECTED 6340's HAL artifact to the "
            "lab-measured request: POST /node?_format=hal_json (the collection), the "
            "field_link Guzzle FnStream/HandlerStack gadget and matcher uid=+gid=+groups= "
            "AND status 500; the D-015 credential is injected at dispatch time (D-111 "
            "ruling 3) and the HAL check was promoted verified on the P4 pair "
            "(7fq 500+uid= / 9j6 generic 500 / gc9+dnw 406). D-114 adds the second "
            "delivery path, the JSON:API artifact 7d758af7… (POST /jsonapi/node/article, "
            "application/vnd.api+json), promoted verified on dnw (8.6.9 JSON:API-on -> "
            "500 + uid=) / dev-8610-jsonapi (8.6.10 + contrib jsonapi -> 500, no uid=); "
            "the catalog entry's `alternates` list and the check id "
            "`nuclei_2019_6340_jsonapi` select it, and the adapter binds the runner per "
            "check. All derived artifacts are admitted by sha-scoped allowance only; the "
            "stock templates stay byte-identical."),
        "wpscan": {
            "version": wpscan_runner.WPSCAN_VERSION_PIN,
            "mode": "passive",
            "binary_path": str(wpscan_runner.WPSCAN_BINARY),
            "required_flags": list(wpscan_runner.REQUIRED_FLAGS),
            "forbidden_flags": list(wpscan_runner.FORBIDDEN_FLAGS),
            "policy": "passive detection only; no API token, no --enumerate, no aggressive mode",
        },
        "comparison_note": (
            "D-091/D-092 (2026-11-15) corrected the nuclei scope: the v2 nuclei tool covers "
            "the 17 approved templates of the 19-template scope (2 out_of_scope: 7602 "
            "authenticated per D-067, 42013 pending-equivalence; 13 missing in the catalog). "
            "The V12 nuclei_only baseline runs the same 19-template pin set but keeps its own "
            "locked rule (matched -> Applicable, else Unknown). The two are measured on the "
            "same cohort but are not collapsed into one scope/rule and no score recovery is "
            "a goal."
        ),
    }


# --------------------------------------------------------------------------- #
# 7. generation policy
# --------------------------------------------------------------------------- #
def generation_policy() -> dict:
    return {
        "flag": "--generation {on,off} (assess; default on; D-087 §2)",
        "flag_semantics": {
            "off": "the model-generation branch is disabled BEFORE any drafter provider is "
                   "built/consulted; a `missing` catalog CVE is recorded skipped / "
                   "not-scheduled. It is NOT simulated by withholding "
                   "FUSION_V2_DEEPSEEK_DRAFTER_API_KEY.",
            "on": "a `missing` CVE with sufficient sources may run the drafter (D-082 §2).",
            "profiles": {"v2-off": "off", "v2-on-nogen": "off", "v2-on": "on"},
        },
        "budget_per_assessment": {
            "applies_when": "the CVE is `missing` in the catalog AND collect_sources() returns "
                            "sufficient advisory/NVD/CPE material",
            "initial_generations": 1,
            "schema_grammar_repairs": 1,
            "total_model_turns_max": 2,
            "policy": "D-085/D-086: at most one initial generation + one schema/grammar repair; "
                      "the repair feedback contains schema/grammar errors only (no GT, no verdict)",
            "transport_retry": "keeps its own configured budget (one bounded transient retry) and "
                               "is counted SEPARATELY (transport_retries != schema_repairs)",
            "transport_retry_counters": ["transport_retries", "schema_repairs"],
            "no_regeneration_until_gate": True,
            "no_verdict_based_selection": True,
            "valid_pending_or_exhausted_stays_pending": True,
        },
        "candidate_pin_rule": (
            "per assessment: the candidate produced by that assessment is pinned by sha256 "
            "(YAML bytes + projected contract) together with its generation provenance; it is "
            "never reused by another assessment in this campaign."
        ),
        "candidate_pin_exception_d086": {
            "rule": "the vuln/fixed control pair of the SAME CVE may share ONE pinned candidate",
            "why": "the two deployments answer the same read-only observation; D-086 pinned one "
                   "candidate for both q7r (vuln) and vrs (fixed) of CVE-2017-1001000",
            "recorded_explicitly": True,
            "applies_to": "control pairs only (same CVE id, __vuln + __fixed); it never lets two "
                          "different CVEs share a candidate",
            "evidence": {"path": rel(D086_RESULT_DOC), "sha256": sha256_file(D086_RESULT_DOC)},
        },
        "funnel_schema": GENERATION_FUNNEL_SCHEMA,
        "funnel_stages": list(FUNNEL_TERMINALS),
        "funnel_output_classes": list(OUTPUT_CLASSES),
        "funnel_legacy_aliases": {key: list(value)
                                  for key, value in sorted(LEGACY_ALIASES.items())},
        "funnel_note": (
            "D-097 §1 (supersedes the D-087 §4 vocabulary): draft_emitted | model_declined | "
            "provider_error | grammar_error are the four mutually exclusive outcomes of a model "
            "call, and schema_valid/invalid, validation_passed/rejected, admitted/rejected and "
            "executed/not_dispatched are separate stages. A JSON state=pending envelope is "
            "model_declined and is NEVER counted as draft_emitted (the pre-D-097 output_valid "
            "counted 11 declines as drafts). reason tags (missing_fixture, scope_block, "
            "planner_skip, controls_unavailable, model_declined) remain causes, not stages; "
            "every attempt and both counters are kept"
        ),
        "budget_per_assessment_note_d097": (
            "unchanged: 1 initial generation + at most 1 schema/grammar repair; the transport "
            "retry keeps its own bounded budget and its own counter"
        ),
    }


# --------------------------------------------------------------------------- #
# 7b. D-097 generated path (goal, oracle, trusted validation, funnel, provider audit)
# --------------------------------------------------------------------------- #
def generated_path_pins() -> dict:
    """Pin the D-097 generated-path interfaces and the D-106/D-109 registries.

    Read-only: every hash is computed from the file that exists in the workspace;
    the registries are pinned with their per-file hashes.  Only CVE-2019-6340 has a
    control set + observation surface; every other generated goal stays pending.
    """
    from runtime import observation_goal as og
    from runtime import template_draft as td

    controls_doc = FUSION_ROOT / "config" / "validation-controls" / "README.md"
    surfaces_doc = FUSION_ROOT / "config" / "observation-surfaces" / "README.md"

    def _registry_files(root: Path) -> dict:
        return {rel(p): sha256_file(p) for p in sorted(root.rglob("*")) if p.is_file()}

    controls_files = _registry_files(VALIDATION_CONTROLS_DIR)
    surfaces_files = _registry_files(OBSERVATION_SURFACES_DIR)
    if not controls_files or not surfaces_files:
        raise SystemExit("validation-controls/ or observation-surfaces/ is empty — the "
                         "D-106/D-109 registries would be pinned as missing")
    test_file = FUSION_ROOT / "tests" / "test_phase39_d097_generated_path.py"
    support_file = FUSION_ROOT / "tests" / "d097_support.py"
    funnel_fixture = FUSION_ROOT / "tests" / "fixtures" / "d097" / (
        "d095b-generation-funnel-inputs.json")
    extractor = N63 / "offline-review" / "d097_extract_d095b_funnel_inputs.py"
    return {
        "decisions": ["D-096 (ACCEPTED 2026-11-18)", "D-097 (ACCEPTED 2026-11-18)",
                      "D-105 (ACCEPTED 2026-11-22)", "D-106 (ACCEPTED 2026-11-22)",
                      "D-107 (ACCEPTED 2026-11-23)", "D-108 (ACCEPTED 2026-11-24)",
                      "D-109 (ACCEPTED 2026-11-24)"],
        "offline_only": True,
        "no_real_api_call": True,
        "observation_goal": {
            "schema": og.OBSERVATION_GOAL_SCHEMA,
            "surfaces_schema": og.OBSERVATION_SURFACES_SCHEMA,
            "goal_kinds": list(og.GOAL_KINDS),
            "surface_roles": list(og.SURFACE_ROLES),
            "version_channel": og.VERSION_CHANNEL,
            "generated_version_channel": og.GENERATED_VERSION_CHANNEL,
            "generated_identity_channel": og.GENERATED_IDENTITY_CHANNEL,
            "surfaces_root": {
                "path": rel(og.DEFAULT_SURFACES_ROOT),
                "n_files": len([p for p in og.DEFAULT_SURFACES_ROOT.glob("*.json")]),
                "readme": {"path": rel(surfaces_doc), "sha256": sha256_file(surfaces_doc)},
                "files": surfaces_files,
                "state": ("COLLECTED FOR CVE-2019-6340 ONLY (D-106/D-109): the surface names "
                          "the Drupal JSON:API route and its response signal from public "
                          "documents; no other CVE has a surface, and a generated goal stays "
                          "pending until a public source documents its endpoint and the "
                          "response signal with a verbatim quote"),
            },
        },
        "source_sufficiency": {
            "flags": ["has_cve_description", "has_supported_observation"],
            "rule": "sufficient = has_cve_description AND has_supported_observation "
                    "(advisory + range is not an observation)",
            "source_reference_roles": list(tr.REQUIRED_SOURCE_ROLES),
        },
        "public_docs_d098": {
            "status": "PROPOSED (D-098); the ingestion mechanism is pinned here, no doc is "
                      "collected",
            "manifest_filename": tr.PUBLIC_DOCS_FILENAME,
            "schema": tr.PUBLIC_DOCS_SCHEMA,
            "source_kind": "public_doc",
            "loader": ("runtime.template_research._load_public_docs (per-CVE manifest; entries "
                       "need `file` inside the CVE snapshot dir + a 64-hex `sha256` pin + at "
                       "least one of `url`/`revision`)"),
            "descriptive_only": True,
            "never_satisfies": "has_cve_description (advisory + range still required)",
            "prompt": "the doc body never reaches the prompt brief; only surface quotes travel",
            "toctou_closure": (
                "each doc is read once; the buffer that matched the pin is threaded to "
                "runtime.observation_goal.load_observation_surfaces (verified_artifacts), which "
                "checks the quote verbatim and records the provenance hash against that buffer — "
                "no second read, so a file changing after verification cannot change what was "
                "verified"),
            "registry_state": ("EMPTY: no public-docs.json is pinned for any scored CVE; the "
                              "shipped example is tests/fixtures/d098/example-packet "
                              "(CVE-1900-0001, synthetic non-control)"),
            "note": ("D-098 stays PROPOSED: this pins the mechanism and its tests, not a pilot "
                     "result, a selected candidate or a real collected document"),
        },
        "claim_oracle": {
            "protocol": td.CLAIM_ORACLE_VERSION,
            "control_set_schema": td.CONTROL_SET_SCHEMA,
            "claim_kinds": list(td.CLAIM_KINDS),
            "required_controls": {key: list(value)
                                  for key, value in sorted(td.ORACLE_REQUIRED_CONTROLS.items())},
            "semantic_change": (
                "the universal 'every matcher must be false on a patched build' rule is "
                "replaced by per-claim validation: identity vs a wrong-product decoy, version "
                "extraction on BOTH affected and fixed releases, condition positive/negative, "
                "effect only on a genuine capture (D-097 §3)"),
            "version_channel_rule": (
                "a version claim may only use p_version_observed or the generated channel, is "
                "never an impact-path predicate and therefore never sets P_i; channel B still "
                "requires HTTP product binding from the accepted evidence (identity_binding "
                "stays false)"),
        },
        "trusted_validation": {
            "registry": {
                "path": rel(td.DEFAULT_CONTROLS_DIR),
                "n_files": len([p for p in td.DEFAULT_CONTROLS_DIR.glob("*.json")]),
                "readme": {"path": rel(controls_doc), "sha256": sha256_file(controls_doc)},
                "files": controls_files,
                "state": ("COLLECTED FOR CVE-2019-6340 ONLY (D-106/D-109): one JSON control "
                          "set + two verbatim GET captures (positive/negative JSON:API "
                          "response). The two fixture captures "
                          "(CVE-2017-1001000__{vuln,fixed}) still come from the SCORED "
                          "q7r/vrs cases, so D-097 §4 forbids using them as controls; no "
                          "control exists for any other CVE"),
            },
            "separate_from_static_draft_lookup": True,
            "static_draft_lookup": rel(td.DEFAULT_DRAFTS_DIR),
            "attestation_schema": "fusion-v2/draft-validation-attestation-1",
            "attestation_binds": ["candidate_sha256", "template_sha256", "contract_sha256",
                                  "request_sha256", "control_set_sha256", "protocol"],
            "emits_control_bytes": False,
            "emits_ground_truth": False,
            "trusted_requires": "every required control declared kind=capture",
            "admission_requires_attestation": True,
            "unavailable_is": "controls_unavailable -> pending (no fabricated control)",
        },
        "generation_funnel": {
            "schema": GENERATION_FUNNEL_SCHEMA,
            "aggregate_schema": GENERATION_FUNNEL_AGGREGATE_SCHEMA,
            "terminals": list(FUNNEL_TERMINALS),
            "output_classes": list(OUTPUT_CLASSES),
            "aggregator": {
                "path": rel(N63 / "offline-review" / "aggregate_generation_funnel.py"),
                "sha256": sha256_file(N63 / "offline-review" / "aggregate_generation_funnel.py"),
            },
        },
        "d095b_reverification": {
            "n_assessments": 23,
            "n_cves": 12,
            "draft_emitted": 7,
            "model_declined": 11,
            "provider_error": 5,
            "grammar_error": 0,
            "old_output_valid_reading": 18,
            "note": "23 = 7 + 11 + 5; the old output_valid counted the 11 state=pending "
                    "envelopes as drafts. The planner is NOT changed to route them into the "
                    "gate (the review shows they were valid declines)",
            "fixture": {"path": rel(funnel_fixture), "sha256": sha256_file(funnel_fixture)},
            "extractor": {"path": rel(extractor), "sha256": sha256_file(extractor)},
            "raw_source": "n63-final-d095b-2026-11-17/phase2-v2/v2-on/runs/*/assess-report.json",
        },
        "drafter_provider_audit": {
            "n_attempts": 39,
            "n_transport_timeouts": 17,
            "n_recovered_by_the_one_retry": 12,
            "n_exhausted": 5,
            "classification": "transport_timeout (client read timeout at the 30 s budget, "
                              "content_length=0, no HTTP status); no empty content, no "
                              "finish_reason=length, no refusal, no HTTP error",
            "transport_retry_ran": True,
            "transport_retries_distinct_from_schema_repairs": True,
            "fix": "drafter timeout_seconds 30 -> 120 (pinned in model_request_retry.drafter); "
                   "retry max_attempts stays 2 and the schema/grammar repair budget stays 1",
            "kinds": ["transport_timeout", "transport_error", "http_error", "empty_content",
                      "incomplete_length", "invalid_model_output", "provider_error"],
        },
        "tests": {
            "phase39": {"path": rel(test_file), "sha256": sha256_file(test_file)},
            "support": {"path": rel(support_file), "sha256": sha256_file(support_file)},
            "note": "offline: mock drafter provider double, fake transport, synthetic packet "
                    "and synthetic/declared-capture controls written into tmp dirs; no API "
                    "call, no lab, no benchmark",
        },
        "out_of_scope_this_revision": [
            "real API calls", "lab/pilot/N=63 re-run", "admission on a real target",
            "collecting further validation controls / observation surfaces (only 6340 has "
            "them)", "any change to the frozen mapping beyond the D-105/D-107 G7 flips",
        ],
    }


# --------------------------------------------------------------------------- #
# 8. baseline recipe
# --------------------------------------------------------------------------- #
def baseline_recipe_pins() -> dict:
    import recipe as recipe_module  # noqa: E402  (frozen recipe, imported for REQUEST_PINS)

    pins = {
        f"{cve}::{probe}": dict(pin)
        for (cve, probe), pin in sorted(recipe_module.REQUEST_PINS.items())
    }
    return {
        "recipe": {
            "path": rel(BASELINE_RECIPE),
            "sha256": sha256_file(BASELINE_RECIPE),
            "version": recipe_module.RECIPE_VERSION,
            "policy": recipe_module.POLICY_PINNED_OBSERVATION_POST,
            "policies_available": list(recipe_module.POLICIES),
        },
        "request_pins": {
            "sha256": sha256_json(pins),
            "hash_note": "sha256 over the canonical JSON of recipe.REQUEST_PINS (the three benign "
                         "wire bodies every row sends)",
            "entries": pins,
        },
        "nuclei_only": {
            "scope": ("full V12 configuration — the 17 nuclei templates approved to run (of the "
                      "19-template pin set): one catalog-driven scan per cohort case, with that "
                      "case CVE's own pinned template (approved status + per-entry sha256 "
                      "re-hash, fail closed). Of the 19, 2 stay out_of_scope — CVE-2018-7602 "
                      "(authenticated, D-067) and CVE-2021-42013 (pending-equivalence; not in "
                      "the N=63 cohort) — and the 13 other catalog CVEs are `missing` (draft "
                      "branch only, never silently approved -> not_run). Locked rule: "
                      "matched -> Applicable, else Unknown (never Not Applicable)."),
            "template_pin_set": {
                "n_templates_v12_pin_set": 19,
                "n_approved_to_run": 17,
                "excluded_2": {
                    "CVE-2018-7602": "out_of_scope: authenticated template, D-067 (no target "
                                     "credential / authenticated session)",
                    "CVE-2021-42013": "out_of_scope: pending-equivalence with CVE-2021-41773; "
                                      "also outside the N=63 cohort",
                },
                "n_catalog_entries_missing": 13,
                "missing_policy": "no pinned template in the reviewed 19-template set -> draft "
                                  "branch only; a draft must pass the gate before it is "
                                  "executable and is never silently approved -> not_run",
                "rule": "matched -> Applicable, else Unknown (never Not Applicable)",
                "source": "config/nuclei-template-catalog.json (approved/out_of_scope/missing "
                          "decide execution; nothing is hand-typed)",
            },
            "recollector": {
                "path": rel(CAMPAIGN_RUNNER_DIR / "run_phase1.py"),
                "sha256": sha256_file(CAMPAIGN_RUNNER_DIR / "run_phase1.py"),
                "role": ("the runner this campaign executes for the nuclei_only row: "
                         "catalog-driven full approved scope (D-091 §7), label-free 4-column "
                         "TSV input (token/case_id/cve_id/hostname), gate -> snapshot -> "
                         "scan -> cleanup/restore/verify per D-092 §7, with the D-095b "
                         "error-branch hardening (dispatch blocked without a usable "
                         "snapshot; scan in try/finally; cleanup/restore/verify failures "
                         "set operational error/pending; 3 consecutive gate failures stop "
                         "the phase as systemic with a .status sentinel)"),
                "executed_via": ("workspace driver over SSH: scanner runs tools/nuclei_case.py "
                                 "(pinned argv + origin gate + catalog pin); lab runs "
                                 "gate_action.sh gate|restore and tools/state_action.sh "
                                 "snapshot|cleanup|verify"),
                "writes_to": (rel(CAMPAIGN_RUNNER_DIR) + "/ (phase1-nuclei/, logs/) and, scanner/"
                              "lab-side, /home/walkzz/n63-final-d095b-2026-11-17/ + "
                              "~/n63-final-d095b-2026-11-17/state/ — never "
                              "re-measure-d091-2026-11-16/, ~/campaign-n63-2026-11-16/, "
                              "n63-final-2026-11-17/ or ~/n63-final-2026-11-17/"),
                "staging_required_before_first_row": {
                    "scanner": "walkzz@192.168.153.136:/home/walkzz/n63-final-d095b-2026-11-17/"
                               "tools/nuclei_case.py (sha256 as pinned)",
                    "lab": "labtest@192.168.153.141:~/n63-final-d095b-2026-11-17/{state_action.sh,"
                           "state_tool.py} (sha256 as pinned) + ~/n63-final-d095b-2026-11-17/state/",
                    "gate_wrapper": "lab-side only, NOT a workspace file: "
                                    "~/campaign-n63-2026-11-12/gate_action.sh (documented patched "
                                    "sha 440f9b5a…; runs ops/case-gate.sh gate|restore and writes "
                                    "no campaign output). Overridable via N63_GATE_WRAPPER.",
                },
                "files": campaign_runner_pins(),
                "historical_24917_only_recollector_not_executed": {
                    "path": rel(D088_NUCLEI_ONLY_RECOLLECT),
                    "sha256": require_sha(D088_NUCLEI_ONLY_RECOLLECT,
                                          D088_NUCLEI_ONLY_RECOLLECT_SHA256,
                                          "D-088 24917-only recollector (historical)"),
                    "role": ("D-088 historical 24917-only comparator. Pinned for provenance "
                             "only: its SCOPE dict runs just CVE-2021-24917, which is NOT the "
                             "D-091 §7 full scope — this campaign does not execute it (D-095)."),
                },
                "historical_d091_runner_not_executed": {
                    "path": rel(D091_RUN_PHASE1),
                    "sha256": require_sha(D091_RUN_PHASE1, D091_RUN_PHASE1_SHA256,
                                          "D-091 re-measure runner (historical)"),
                    "role": ("the D-091 re-measure driver, kept byte-for-byte as a dated "
                             "artifact; this campaign runs the re-pointed copy above so the "
                             "D-091 output directory is never touched (D-095 §2)"),
                },
                "historical_d095_runner_not_executed": {
                    "path": rel(D095_RUN_PHASE1),
                    "sha256": require_sha(D095_RUN_PHASE1, D095_RUN_PHASE1_SHA256,
                                          "D-095 campaign runner (historical)"),
                    "role": ("the D-095 runner, kept byte-for-byte with manifest "
                             f"{D095_MANIFEST_SHA256[:8]}… as the dated artifact the review "
                             "reproduced F1–F5 against; this revision runs the hardened copy "
                             "above and never executes or rewrites it"),
                    "manifest": {"path": rel(D095_MANIFEST),
                                 "sha256": require_sha(D095_MANIFEST, D095_MANIFEST_SHA256,
                                                       "D-095 manifest (historical)")},
                },
            },
            "runner": {"path": rel(RUN_RECOLLECT), "sha256": sha256_file(RUN_RECOLLECT)},
            "scope_table": {"path": rel(SCOPE_TABLE_D095B),
                            "sha256": sha256_file(SCOPE_TABLE_D095B),
                            "note": ("D-095b regenerated scope table (build_scope_docs.py, "
                                     "catalog+TSV derived): the full 17-approved scope, "
                                     "case by case. It replaces the D-088 24917-only table "
                                     "link the D-095 manifest still carried.")},
            "note": ("CVE-2023-23752 is `approved` in the frozen catalog and is dispatched "
                     "like every other approved template (2 cases, tokens jt4/8t9); it is "
                     "NOT a not-run exception in this campaign (the D-095 manifest note "
                     "still said otherwise). The V12 19-template profile and the v2 nuclei "
                     "tool are measured on the same cohort with the same 17 approved "
                     "templates but keep their own locked rules and are not collapsed "
                     "(D-091/D-092); the D-088 24917-only recollection is historical and is "
                     "not the nuclei_only scope."),
        },
        "documents": {
            "recipe_doc": {"path": rel(RECIPE_DOC), "sha256": sha256_file(RECIPE_DOC)},
        },
        "acquisition": (
            "deterministic read-only HTTP through http://case-<token>.lab.test:18080: GET/HEAD "
            "plus exactly the three pinned observation POST probes (allowlisted by (CVE, probe)); "
            "no redirect follow; no cases.json/GT/evaluator metadata as input"
        ),
    }


# --------------------------------------------------------------------------- #
# 9. cohort / ingress / state-restore
# --------------------------------------------------------------------------- #
def cohort_pins() -> dict:
    require_sha(D080_MANIFEST, D080_SHA256, "D-080 N=63 manifest")
    document = json.loads(D080_MANIFEST.read_text(encoding="utf-8"))
    cases = document["case_ids"]
    if len(cases) != 63:
        raise SystemExit(f"D-080 cohort has {len(cases)} cases, expected 63")
    if any(str(case["case_id"]).startswith("CVE-2021-42013__") for case in cases):
        raise SystemExit("CVE-2021-42013 must not be in the N=63 cohort (D-080)")
    if len({case["token"] for case in cases}) != 63:
        raise SystemExit("D-080 cohort has duplicate tokens")
    if len({case["hostname"] for case in cases}) != 63:
        raise SystemExit("D-080 cohort has duplicate hostnames")
    exclusions = [
        {"case_id": case["case_id"], "token": case["token"], "cve_id": case["cve_id"],
         "status": "pending-equivalence (D-080; not_run)"}
        for case in document.get("excluded", []) if case.get("cve_id") == "CVE-2021-42013"
    ]
    if len(exclusions) != 2:
        raise SystemExit("D-080 manifest must record exactly the two CVE-2021-42013 exclusions")
    return {
        "cohort": {
            "n": 63,
            "n_unique_cves": 30,
            "label_distribution": {"Applicable": 29, "Not Applicable": 34},
            "source_manifest": {"path": rel(D080_MANIFEST), "sha256": D080_SHA256},
            "derivation": (
                "D-080 cohort: 65 scored D-068 cases minus CVE-2021-42013__vuln / __fixed "
                "(pending-equivalence) = 63; the non-scored CVE-2019-6341__unresolved was never "
                "in the scored set"
            ),
            "excluded": exclusions,
            "labels_source": {"path": rel(CASES_JSON), "sha256": sha256_file(CASES_JSON)},
        },
        "cases": [
            {
                "token": case["token"],
                "case_id": case["case_id"],
                "cve_id": case["cve_id"],
                "hostname": case["hostname"],
                "ingress_url": case["ingress_url"],
                "clone_container": case["clone_container"],
                "clone_backend_port": case["clone_backend_port"],
                "app_group": case["app_group"],
                "build": case["build"],
                "config_state": case["config_state"],
            }
            for case in cases
        ],
        "ingress": {
            "scheme": "hostname-routed ingress http://case-<token>.lab.test:18080",
            "scanner_port": 18080,
            "ingress_listen": "127.0.0.1:80 (lab nginx, loopback only)",
            "default_server": "421 for an unknown Host",
            "one_url_one_cve_per_assess": True,
            "case_id_role": (
                "--case-id selects the evaluator/fixture view ONLY; it never decides the "
                "deployment — the --url does"
            ),
        },
        "state_restore": {
            "gate_before_run": "bash experiments/fusion-v2/arm-u/ops/case-gate.sh <token> gate",
            "restore_after_run": "bash experiments/fusion-v2/arm-u/ops/case-gate.sh <token> restore",
            "gate_semantics": (
                "strict pre-run gate = verify + clone container Running + ingress maps the "
                "hostname to that clone's backend port; rc 0 required before any row touches the "
                "case; rc 3 (a MANUAL item remains) blocks — no ARMU_GATE_ALLOW_MANUAL override "
                "in this campaign"
            ),
            "restore_semantics": (
                "returns THIS case to its ready-for-next-run state (container up, siteurl/home = "
                "the ingress origin, neutral title, pinned per-case plugin/whl_page state); "
                "idempotent; only the clone's own tree/DB"
            ),
            "per_case_failure": "that case is recorded error/pending and the run continues (D-087 "
                                "§8 per-case stop-policy)",
            "systemic_failure": "ingress down / all cases failing one operational gate / provider "
                                "outage → stop the campaign, keep artifacts, report; no silent "
                                "resume and no scope widening",
            "evaluator_side_only": (
                "the scanner's case metadata is cases-label-free.json (product/identity view) "
                "plus the 4-column cases-n63-label-free.tsv; cases.json, GT labels, "
                "build/state metadata and gate-spec stay evaluator-side"
            ),
        },
        "visibility": "EVALUATOR-SIDE ONLY — do not hand this manifest (or gate-spec.json) to the scanner",
    }


# --------------------------------------------------------------------------- #
# 10. measurement rows
# --------------------------------------------------------------------------- #
def measurement_rows() -> dict:
    import importlib.util

    spec = importlib.util.spec_from_file_location("run_all_n63", RUN_ALL)
    run_all = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(run_all)
    if dict(run_all.PROFILES) != {
        name: {k: value[k] for k in ("tools", "allow_native_tools", "generation")}
        for name, value in V2_PROFILES.items()
    }:
        raise SystemExit(
            "run_all.PROFILES and this manifest disagree; the runner is the source of the "
            f"profile expansion: {run_all.PROFILES}")
    profiles = {}
    for name, entry in V2_PROFILES.items():
        flags = run_all.PROFILES[name]
        expanded = run_all.assess_flag_argv({**flags, "pass_generation": True})
        if expanded != entry["assess_flags"]:
            raise SystemExit(f"profile {name}: assess flags {expanded} != {entry['assess_flags']}")
        profiles[name] = {**entry, "run_all_profile": name,
                          "out_dir": f"runs/<campaign>/{name}/"}
    return {
        "n_rows": 9,
        "v2_profiles": profiles,
        "v2_common": {
            "entrypoint": "assess (production), one URL + one CVE per run",
            "provider": "deepseek",
            "transport": "http",
            "real_provider": True,
            "scripted_harness": False,
            "gen7_replay_as_substitute": False,
            "runner": {"path": rel(RUN_ALL), "sha256": sha256_file(RUN_ALL)},
            "shim": {"path": rel(RUNNER_SHIM), "sha256": sha256_file(RUNNER_SHIM)},
            "invocation": (
                "python3 run_all.py --cases cases-n63.tsv --out <out>/<profile> --profile "
                "<profile> (one --out per profile; PROFILE.json records the expansion)"
            ),
            "common_flags": [
                "--provider deepseek", "--transport http",
                "--url http://case-<token>.lab.test:18080", "--cve <cve_id>",
                "--case-id <case_id> (evaluator/fixture selection only)",
            ],
        },
        "baselines": {
            "methods": METHOD_ORDER,
            "error": "cpe_only / advisory_only / patch_only (level 1) and advisory_observed / "
                     "fusion (level 2) interpret the FRESH re-collected HTTP evidence with each "
                     "baseline's own frozen rule; nuclei_only is the V12 pinned-template scan "
                     "over the FULL approved scope (the 17 templates approved to run out of the "
                     "19-template pin set; 2 out_of_scope — 7602 authenticated per D-067, 42013 "
                     "pending-equivalence; 13 catalog CVEs missing -> not_run), one catalog-driven "
                     "scan per case with the locked rule matched -> Applicable, else Unknown. It "
                     "is no longer the D-088 24917-only recollection (D-095). No v2 LLM claim is "
                     "ever a baseline predicate.",
            "metric_module": {"path": rel(METHODS_FROZEN["metrics.py"]),
                              "sha256": sha256_file(METHODS_FROZEN["metrics.py"])},
            "metric_unit": "case; Unknown = U_A + U_N; recall keeps U_A in the denominator",
            "historical_note": "D-080 and V12 historical numbers are comparator/replay only",
        },
    }


# --------------------------------------------------------------------------- #
# 10b. Phase-2 scoring dependency pins (D-095b, review F5)
# --------------------------------------------------------------------------- #
def phase2_scoring_pins() -> dict:
    """The scorer the campaign executes, plus the modules it imports.

    Review F5: ``finalize_phase2.sh`` called
    ``campaign-2026-11-12/phase2-resume-2026-11-12/score_v2_profiles.py``, which was
    not in the D-095 ``code.files``.  This revision pins a campaign-local copy; the
    original is recorded for provenance only.
    """
    return {
        "scorer": {
            "path": rel(SCORER),
            "sha256": require_sha(SCORER, SCORER_SHA256, "D-095b Phase-2 scorer copy"),
            "role": ("the evaluator-side scorer finalize_phase2.sh executes (metrics via "
                     "experiments/methods/metrics.py, labels attached after the prediction, "
                     "execution-error/error/partial or missing result -> Unknown)"),
            "scope_changes_vs_origin": (
                "scoring path unchanged; D-095b only extends the timing/accounting block so "
                "failed and gate-failed attempts are counted (review F5) and derives REPO "
                "from __file__ instead of a hard-coded absolute path"),
        },
        "scorer_origin_provenance_only": {
            "path": rel(SCORER_ORIGIN),
            "sha256": sha256_file(SCORER_ORIGIN),
            "executed_by_this_campaign": False,
            "note": "the 2026-11-12 campaign copy the pinned file was taken from",
        },
        "scorer_dependencies": {
            name: {"path": rel(path), "sha256": sha256_file(path)}
            for name, path in sorted(SCORER_DEPS.items())
        },
        "finalizer": {
            "path": rel(CAMPAIGN_RUNNER_DIR / "finalize_phase2.sh"),
            "sha256": sha256_file(CAMPAIGN_RUNNER_DIR / "finalize_phase2.sh"),
            "note": ("fails closed (exit 6) when the scorer copy does not hash to the pin; "
                     "passes the COMPLETE attempt table to the scorer — no row filtering"),
        },
        "funnel_aggregator": {
            "path": rel(N63 / "offline-review" / "aggregate_generation_funnel.py"),
            "sha256": sha256_file(N63 / "offline-review" / "aggregate_generation_funnel.py"),
        },
        "attempt_accounting_rule": (
            "every row of logs/campaign-<profile>.tsv is counted: gate_failed, "
            "blocked_unrestored, blocked_snapshot, assess_failed, assess_ok_restore_failed "
            "and assess_ok; successful-attempt time is reported separately from failed-attempt "
            "time; the metric denominator stays the cohort (63 cases) and is never shrunk"
        ),
    }


# --------------------------------------------------------------------------- #
# 10c. D-105…D-109 inputs the d099 manifest did not pin (2026-11-24)
# --------------------------------------------------------------------------- #
def d105_d109_pins() -> dict:
    """Pin the D-105…D-109 config/tool/snapshot inputs individually.

    Read-only: every hash is computed from the file on disk; a missing file aborts.
    These are the artifacts the d099 manifest covered only indirectly (through the two
    registry READMEs) or not at all (excerpt budgets, history contracts, the restore
    tool, the 6340 public-snapshot files).  Their own status fields are quoted, not
    upgraded: ``public-docs.json`` still says PROPOSAL ONLY and
    ``excerpt-budgets.json`` still says "pending researcher sign-off".
    """
    from runtime import state_changing as sc

    budgets = json.loads(EXCERPT_BUDGETS.read_text(encoding="utf-8"))

    def _files(root: Path) -> dict:
        return {rel(p): sha256_file(p) for p in sorted(root.rglob("*")) if p.is_file()}

    snapshot_files = _files(PUBLIC_SNAPSHOT_6340_DIR)
    if not snapshot_files:
        raise SystemExit(f"no file under {rel(PUBLIC_SNAPSHOT_6340_DIR)} — refuse to pin "
                         "an empty snapshot directory")
    policy_text = (FUSION_ROOT / "runtime" / "policy.py").read_text(encoding="utf-8")
    return {
        "decisions": ["D-105 (ACCEPTED 2026-11-22)", "D-106 (ACCEPTED 2026-11-22)",
                      "D-107 (ACCEPTED 2026-11-23)", "D-108 (ACCEPTED 2026-11-24)",
                      "D-109 (ACCEPTED 2026-11-24)"],
        "excerpt_budgets": {
            "path": rel(EXCERPT_BUDGETS),
            "sha256": sha256_file(EXCERPT_BUDGETS),
            "schema": budgets.get("schema"),
            "status_quoted_verbatim": budgets.get("status"),
            "n_budgets": len(budgets.get("budgets") or []),
            "scope": ("a bounded per-(cve_id, check_id) exception to "
                      "adapters/live.py::DEFAULT_MAX_CHARS (8,000); the GLOBAL default is "
                      "NOT raised. This changes the evidence VIEW, never a predicate value, "
                      "B or a verdict."),
        },
        "restore_tool_state_change": {
            "path": rel(RESTORE_STATE_CHANGE_TOOL),
            "sha256": sha256_file(RESTORE_STATE_CHANGE_TOOL),
            "role": ("D-107 evaluator-side restore for the 3440 comment probe: --read (LENGTH "
                     "+ tail marker + comment_approved), --delete (only rows whose content "
                     "starts with the marker), --verify (COUNT must be 0). Dry run unless "
                     "--execute; the DB password is never on a command line."),
            "part_of_scanner_code_pins": False,
            "why_not": ("it is an evaluator-side lab restore step, not a runtime module; it "
                        "is pinned here as an input so the restore procedure is "
                        "reproducible"),
        },
        "public_snapshot_cve_2019_6340": {
            "dir": rel(PUBLIC_SNAPSHOT_6340_DIR),
            "files": snapshot_files,
            "n_files": len(snapshot_files),
            "status_quoted_verbatim": (
                "public-docs.json carries its own 'PROPOSAL ONLY — not applied' marker: "
                "applying it amends the frozen D-026/D-027 public snapshot and needs the "
                "snapshot owner's sign-off + a regenerated snapshot manifest. This block "
                "pins the bytes on disk; it does not claim the proposal was accepted."),
        },
        "state_changing_allowance": {
            "module": rel(FUSION_ROOT / "runtime" / "state_changing.py"),
            "sha256": sha256_file(FUSION_ROOT / "runtime" / "state_changing.py"),
            "allowance_symbol": "STATE_CHANGING_PROBE_ALLOWANCE",
            "entries": {
                cve_id: sorted(per_cve)
                for cve_id, per_cve in sorted(sc.STATE_CHANGING_PROBE_ALLOWANCE.items())
            },
            "n_entries": sum(len(per_cve)
                             for per_cve in sc.STATE_CHANGING_PROBE_ALLOWANCE.values()),
            "scope": ("D-107/D-108: one probe (CVE-2015-3440 probe_comment_content_full), one "
                      "POST, sha-scoped wire body, loopback-only after hostname resolution "
                      "(every resolved address must be loopback); mixed/non-resolving origins "
                      "fail closed; origin_admission is recorded in provenance"),
            "policy_module": rel(FUSION_ROOT / "runtime" / "policy.py"),
            "policy_sha256": sha256_file(FUSION_ROOT / "runtime" / "policy.py"),
            "policy_role": ("holds the read-only/template allowances (41773 traversal, 6553 "
                            "filter chain, 6340 hal) and wire_body(); the 3440 state-changing "
                            "allowance itself lives in runtime/state_changing.py"),
        },
    }


def gd4_auth_pins() -> dict:
    """Pin the GĐ4 authenticated-observation inputs (D-110/D-111/D-112).

    Read-only: every hash is computed from the file on disk; a missing file aborts.
    The **auth layer** is pinned as a mandatory input — the scanner's gate must refuse
    to run an auth probe when the layer is missing (D-111 ruling 4 / P5b).  The
    registry *example* is pinned as the committed shape; the live registry
    (``config/auth-secrets.json``) and the credential VALUES are deliberately NOT
    pinned: they are gitignored and live outside the repository, and this manifest
    must never be able to carry a secret.
    """
    layer = json.loads(AUTH_PROBE_LAYER.read_text(encoding="utf-8"))
    example = json.loads(AUTH_SECRETS_EXAMPLE.read_text(encoding="utf-8"))
    bindings = {}
    for cve_id, per_probe in sorted((layer.get("auth") or {}).items()):
        for probe_id, spec in sorted(per_probe.items()):
            bindings[f"{cve_id}.{probe_id}"] = {"role": spec.get("role")}
    roles = {}
    for role, spec in sorted((example.get("roles") or {}).items()):
        role_block = {"kind": spec.get("kind"), "ref_name": spec.get("ref_name")}
        if spec.get("extra_headers"):
            role_block["extra_headers"] = [
                {"name": item.get("name"), "ref_name": item.get("ref_name")}
                for item in spec["extra_headers"]]
        roles[role] = role_block
    modules = {}
    for relative in AUTH_RUNTIME_MODULES:
        path = FUSION_ROOT / relative
        modules[relative] = {"path": rel(path), "sha256": sha256_file(path)}
    return {
        "decisions": ["D-110 (ACCEPTED 2026-11-25)", "D-111 (ACCEPTED 2026-11-25)",
                      "D-112 (ACCEPTED 2026-11-25)"],
        "status": (
            "GĐ4 opens a SECOND access-model arm (authenticated observation). It does "
            "NOT replace the unauthenticated N=63 anchor: the two arms are reported "
            "paired, and only the unauthenticated arm feeds the frozen .3793 baseline."),
        "auth_probe_layer": {
            "path": rel(AUTH_PROBE_LAYER),
            "sha256": sha256_file(AUTH_PROBE_LAYER),
            "schema": layer.get("schema"),
            "decision": layer.get("decision"),
            "n_bindings": len(bindings),
            "bindings": bindings,
            "input_is_mandatory": True,
            "gate_requirement": (
                "the scanner staging gate must hash this file against the pin and refuse "
                "the run when it is missing or differs: without the layer a probe that the "
                "mapping declares as authenticated would run unauthenticated, turning a "
                "missing credential into a fabricated negative (D-111 ruling 4). The "
                "runtime enforces the same rule (auth_not_admitted: layer_missing)."),
            "runtime_layer": (
                "adapters/live.py loads it as a SEPARATE layer (LiveContracts.auth), exactly "
                "like the D-089 post pins; the pinned live contract v7 (82f7f7e7…) and the "
                "frozen mapping are NOT amended by it."),
        },
        "credential_store": {
            "selection": "environment variable FUSION_V2_AUTH_SECRET_DIR (required)",
            "no_workspace_fallback": True,
            "fail_closed_reason": "secret_dir_unset",
            "gitignore_second_line_of_defence": ["secrets/", "config/auth-secrets.json"],
            "values_never_in_repo": True,
            "why": (
                "the resolver reads the value at admission time from the selected directory; "
                "a missing variable, role, file or a malformed value refuses the probe "
                "(auth_not_available:*) before a socket is opened. No value, and no digest "
                "of a value, is ever written to a record, a provenance block, an excerpt or "
                "a raw artifact (the raw request header is redacted before it is hashed)."),
        },
        "registry_example": {
            "path": rel(AUTH_SECRETS_EXAMPLE),
            "sha256": sha256_file(AUTH_SECRETS_EXAMPLE),
            "schema": example.get("schema"),
            "roles": roles,
            "role": ("the committed SHAPE of the registry (references only: role -> "
                     "{kind, ref_name, extra_headers}). The live registry "
                     "config/auth-secrets.json is gitignored and NOT pinned; the values are "
                     "not in this repository at all."),
        },
        "env_example": {
            "path": rel(ENV_EXAMPLE),
            "sha256": sha256_file(ENV_EXAMPLE),
            "declares": "FUSION_V2_AUTH_SECRET_DIR",
            "note": "example env file; no key or secret value is present in it",
        },
        "runtime_modules": modules,
        "nuclei_runtime_injection": {
            "module": "runtime/auth_nuclei.py",
            "template_allowance": "AUTH_TEMPLATE_HEADER_ALLOWANCE",
            "scope": (
                "D-111 §4: the CVE-2019-6340 derived artifact receives Authorization with "
                "-H at DISPATCH time, sha-scoped to (cve, template sha256); the template "
                "file carries no credential, and the recorded argv is redacted."),
            "config_route_refused": ("-config/-proxy are refused by the runner argv policy, "
                                     "so -H is the only legal injection route"),
        },
        "not_pinned": ["config/auth-secrets.json (gitignored registry, references only)",
                       "the credential values under FUSION_V2_AUTH_SECRET_DIR"],
    }


# --------------------------------------------------------------------------- #
# build
# --------------------------------------------------------------------------- #
def build(args) -> dict:
    generated_at = args.at
    datetime.strptime(generated_at, "%Y-%m-%dT%H:%M:%SZ")  # shape check
    frozen_at = args.frozen_at
    datetime.strptime(frozen_at, "%Y-%m-%dT%H:%M:%SZ")  # shape check

    cohort = cohort_pins()
    manifest = {
        "artifact": "Fusion v2 N=63 campaign freeze manifest (6 baselines + 3 v2 configs)",
        "manifest_id": "arm-u-n63-campaign-2026-11-12",
        "is_new_artifact": True,
        "new_artifact_statement": (
            "NEW artifact built for the D-087 N=63 campaign. It does NOT replace the D-069 "
            "manifest (af6beef6…), the D-069 fix-v1 manifest (790caf5f…) or the D-080 N=63 "
            "manifest (0728dc9e…); those stay byte-identical and read-only."
        ),
        "supersedes": None,
        "revision": "rev-d097-candidate-2026-11-18",
        "previous_revision": {
            "reason": ("D-098 (PROPOSED 2026-11-18) — CANDIDATE revision, NOT an accepted "
                       "freeze. It records the public-documentation ingestion added to the "
                       "generated path (a per-CVE `<CVE>/public-docs.json` manifest, schema "
                       "fusion-v2/public-docs-1, naming only explicitly selected documents and "
                       "pinning each by sha256; a `public_doc` is a DESCRIPTIVE source and never "
                       "satisfies has_cve_description) plus the TOCTOU closure the 2026-11-18 "
                       "review required: each doc is read once, the buffer that matched the pin "
                       "is the buffer the surface quote and the provenance hash are computed "
                       "from (runtime/template_research.py + runtime/observation_goal.py), so a "
                       "file that changes or disappears after verification cannot change what "
                       "was verified. Nothing else in the method moves: no cohort, GT, mapping, "
                       "catalog, overlay, live contract, post pins, campaign runner, baseline "
                       "recipe, generation policy, measurement row or 25213 status changes, and "
                       "every historical manifest/directory stays byte-for-byte. D-098 stays "
                       "PROPOSED, so this file is a CANDIDATE for review, not the freeze a run "
                       "would be executed under. Predecessor reason (D-097, kept for the "
                       "record): D-097 (ACCEPTED 2026-11-18) implementation revision of the GENERATED "
                       "template path only. The five authorised semantic changes are: (1) the "
                       "generation funnel separates draft_emitted | model_declined | "
                       "provider_error | grammar_error and schema_valid | validation_passed | "
                       "admitted | executed (a JSON state=pending envelope is model_declined, "
                       "never a draft; the d095b 23 calls re-count as 7 + 11 + 5); (2) the "
                       "drafter is goal-directed behind a typed observation goal plus a pinned "
                       "observation-surface packet, and source sufficiency separates "
                       "has_cve_description from has_supported_observation; (3) a claim-type "
                       "oracle replaces the universal fixed-build no-match rule (identity vs "
                       "wrong product, version extraction on affected AND fixed, condition "
                       "positive/negative, effect only on a genuine capture) and a generated "
                       "version fact feeds channel B only with HTTP product binding and never "
                       "sets P_i; (4) trusted validation moves to its own registry "
                       "(config/validation-controls) separate from the static-draft lookup, "
                       "pins candidate/contract/request/control-set hashes and returns an "
                       "attestation that carries no control bytes or ground truth, and "
                       "admission requires a trusted attestation; (5) the drafter provider "
                       "audit shows all 5 d095b provider errors were client read timeouts at "
                       "the 30 s budget, so the drafter gets an explicit pinned 120 s "
                       "timeout (transport retry and schema repair budgets unchanged and "
                       "counted separately). No cohort, GT, mapping, catalog, overlay, "
                       "baseline or 25213 status changes; d095b (9a3b8203…) and every "
                       "historical manifest/directory stay byte-for-byte. Previous revision "
                       "reason (kept for the record): D-095b implementation fix of D-095 "
                       "change). The D-095 freeze corrected the nuclei_only SCOPE but the "
                       "runner it pinned was not safe on error branches; the review "
                       "reviews/Ra_soat_D095_truoc_khi_giao_lab_2026-11-17.md reproduced five "
                       "implementation defects offline (every external call mocked) and three "
                       "provenance defects. This revision pins the hardened campaign directory "
                       "n63-final-d095b-2026-11-17/: F2 (Phase-1 dispatch blocked without a "
                       "usable pre-state snapshot, scan in try/finally, cleanup/restore/verify "
                       "failures set operational error/pending instead of a clean match, 3 "
                       "consecutive gate failures stop the phase as systemic with a .status "
                       "sentinel), F1 (Phase-2 evaluator-side snapshot -> assess -> cleanup -> "
                       "restore -> verify for the D-092 §7 state-changing CVEs, with a "
                       "per-token restore_ok ledger the next profile blocks on), F3 (password "
                       "TSV parser preserves the empty trailing activation_key field and errors "
                       "on a short row instead of silently skipping the restore), F4 (removed "
                       "the PROFILE.json delete workaround; a profile/out/flags mismatch now "
                       "fails closed), F5 (the Phase-2 scorer is a pinned campaign-local copy "
                       "and the timing/accounting table counts failed and gate-failed "
                       "attempts with success time kept separable). Provenance: the 23752 "
                       "not-run note, the D-088 24917-only scope-table links, the EXPECTED-SCOPE "
                       "candidate hash, g7_controls.py (report-only + 25213 NOT_SUPPORTED) and "
                       "reconcile_23752_10924.py (no canned verdict) are corrected. No cohort, "
                       "GT, matcher, scoring rule, catalog count, overlay byte or 25213 status "
                       "changes; the D-095 manifest and directory stay byte-for-byte."),
            "superseded_manifest_sha256": (
                "301ab29b589d15b2fd4e0ca5465be4a8d3c6c81446f380c8f69311be328b717e"
            ),
            "superseded_revision": "rev-d096-2026-11-18",
            "provenance_gap": {
                "subject": "experiments/fusion-v2/runtime/template_research.py",
                "d096_pin_sha256": (
                    "980a7332606aa16dac6dbb9aaccf1128d559d13771f7b49d97b4af17ca84f955"
                ),
                "d096_pin_reproducible": False,
                "nearest_surviving_ancestor_sha256": (
                    "0a3d6681893336126710779d64e5944ba27a49262de789978242f23abf063ed8"
                ),
                "nearest_surviving_ancestor_role": (
                    "the working tree BEFORE the D-098 loader patch (reproduced by reversing the "
                    "diff recorded in experiments/fusion-v2/NOTE-d098-public-doc-loader-2026-11-18.md "
                    "§3); it is the nearest surviving ancestor of the lost file, NOT the d096 pin"),
                "lost_bytes_search": (
                    "not found: 0 git blobs (experiments/fusion-v2/ is untracked in git) and no "
                    "workspace copy hashes to the d096 pin; only 0a3d6681… survives"),
                "drift_predates_d098": True,
                "functional_compatibility_evidence": (
                    "test_phase39_d097_generated_path.py — the D-097 generated-path suite — passes "
                    "28/28 against this tree (see experiments/fusion-v2/NOTE-d098-toctou-and-"
                    "candidate-manifest-2026-11-18.md), so the drift is a PROVENANCE gap, not an "
                    "observed behaviour regression"),
                "this_revision_pins_sha256": sha256_file(
                    FUSION_ROOT / "runtime" / "template_research.py"),
                "this_revision_pins_observation_goal_sha256": sha256_file(
                    FUSION_ROOT / "runtime" / "observation_goal.py"),
                "this_revision_pin_relation": (
                    "de199f76… (D-098 loader) + the TOCTOU fix = the template_research.py hash "
                    "pinned here; observation_goal.py moved from its d096 pin fb674057… to the "
                    "hash pinned here for the same fix"),
                "code_pins_deviating_from_d096": [
                    "experiments/fusion-v2/runtime/template_research.py",
                    "experiments/fusion-v2/runtime/observation_goal.py",
                ],
                "statement": (
                    "The d096 pin 980a7332… for runtime/template_research.py is NOT reproducible: "
                    "those bytes are lost (no git blob, no workspace copy) and the pre-D-098 "
                    "0a3d6681… is the nearest surviving ancestor; the drift is functionally "
                    "compatible per phase39. This revision pins the current file (de199f76… + "
                    "TOCTOU) and records the gap instead of hiding it. This does NOT certify the "
                    "history of the lost bytes."),
            },
            "note": ("the previous file at this path (the D-097 rebuild, rev-d096-2026-11-18, "
                     "sha256 301ab29b…) is kept as a dated artifact; this builder only ever writes "
                     "a NEW path and never overwrites it"),
        },
        "decisions": ["D-087 (ACCEPTED 2026-11-12)", "D-088 (ACCEPTED 2026-11-12)",
                      "D-089 (ACCEPTED 2026-11-12)", "D-090 (ACCEPTED 2026-11-12)",
                      "D-091 (ACCEPTED 2026-11-15)", "D-092 (ACCEPTED 2026-11-15)",
                      "D-093 (ACCEPTED 2026-11-16)", "D-094 (ACCEPTED 2026-11-17)",
                      "D-095 (ACCEPTED 2026-11-17)", "D-096 (ACCEPTED 2026-11-18)",
                      "D-097 (ACCEPTED 2026-11-18)",
                      "D-098 (PROPOSED 2026-11-18; ingestion mechanism only — recorded as "
                      "PROPOSED, not accepted)"],
        "scope": (
            "One N=63 campaign: 6 baselines re-collected through the shared ingress + 3 v2 "
            "configs over the same cohort/state/ingress, run-and-keep. Freeze only — this "
            "builder runs no method, no scanner and no model call."
        ),
        "visibility": "EVALUATOR-SIDE ONLY",
        "generated_at_utc": generated_at,
        "generated_at_note": (
            "the campaign freeze timestamp (deterministic default), not wall-clock: building "
            "this file twice yields byte-identical output"
        ),
        "frozen_at": frozen_at,
        "frozen_at_note": (
            "explicit freeze marker: the actual date of the decision/revision that rebuilt this "
            "manifest (the rev-d097-candidate-2026-11-18 rebuild of 2026-11-18, which adds the "
            "D-098 PROPOSED public_doc ingestion + its TOCTOU closure to the D-097 generated "
            "path; d095b 2026-11-17 is the earlier predecessor), kept separate from the "
            "builder-fixed generated_at_utc (2026-11-12) so the build stays byte-reproducible. "
            "This marker moves only with a new rebuild decision/revision."
        ),
        "generated_by": "experiments/fusion-v2/arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py",
        "anchors_read_only": {
            "d069_manifest": {"path": rel(D069_MANIFEST), "sha256": D069_SHA256},
            "d069_fix_v1_manifest": {"path": rel(D069_FIX_MANIFEST), "sha256": D069_FIX_SHA256},
            "d080_manifest": {"path": rel(D080_MANIFEST), "sha256": D080_SHA256},
        },
        "code": code_pins(),
        "prompts_skills": prompt_pins(),
        "model_request_retry": model_pins(args.model, args.drafter_model),
        "contracts": contract_pins(),
        "catalog": catalog_pin(),
        "binary_template": binary_pins(),
        "nuclei_scope_d091": nuclei_scope_pins(),
        "generation_policy": generation_policy(),
        "generated_path_d097": generated_path_pins(),
        "d105_d109_inputs": d105_d109_pins(),
        "gd4_auth": gd4_auth_pins(),
        "baseline_recipe": baseline_recipe_pins(),
        "cohort_ingress_state_restore": cohort,
        "measurement_rows": measurement_rows(),
        "phase2_scoring": phase2_scoring_pins(),
        "frozen_method_inputs": {
            "files": {name: {"path": rel(path), "sha256": sha256_file(path)}
                      for name, path in sorted(METHODS_FROZEN.items())},
            "cases_json": {
                "path": rel(CASES_JSON),
                "sha256": sha256_file(CASES_JSON),
                "role": "evaluator-side GT anchor (full labels/build/config); never a scanner "
                        "input. D-090 §1: the assess path (adapters/replay.py) accepts BOTH this "
                        "full GT state (504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f) "
                        "and the label-free scanner state "
                        "(d6fc1e13f2d7f3045f2704bbf1978c91a033b9836c0bdd84c5890a6ce536a908) as "
                        "frozen: the assessment reads only the six product-scope fields, which "
                        "are byte-identical in both files, so the extra GT/build/config metadata "
                        "here is never read by a run. Any third hash is rejected.",
            },
            "scanner_cases_label_free": {
                "path": rel(CASES_LABEL_FREE),
                "sha256": require_sha(CASES_LABEL_FREE, CASES_LABEL_FREE_SHA256,
                                      "scanner-side label-free cases.json"),
                "n_cases": 65,
                "n_campaign_cohort": 63,
                "n_excluded_pending_equivalence": 2,
                "kept_fields": ["case_id", "cve_id", "product", "product_key",
                                "cpe_vendor_product", "identity_tokens", "identity_family"],
                "builder": {"path": rel(CASES_LABEL_FREE_BUILDER),
                            "sha256": sha256_file(CASES_LABEL_FREE_BUILDER)},
                "note": "the scanner carries this label-free subset; the full GT file stays "
                        "evaluator-side. Derived from the frozen cases.json (504ecf92…) + the "
                        "D-080 cohort (0728dc9e…) by build_cases_label_free.py; the 2 "
                        "CVE-2021-42013 records are kept and marked "
                        "campaign_cohort_status=excluded_pending_equivalence so the file stays a "
                        "drop-in superset of the cohort. D-090 §1: the assess-path cases.json "
                        "integrity check (adapters/replay.py) accepts BOTH this label-free state "
                        "(d6fc1e13f2d7f3045f2704bbf1978c91a033b9836c0bdd84c5890a6ce536a908) and "
                        "the full GT state "
                        "(504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f) — "
                        "the live case view reads only the six product-scope fields, identical "
                        "under either file — and rejects any third hash.",
            },
            "mapping": {"path": rel(MAPPING), "sha256": MAPPING_SHA256},
            "note": "read-only: the campaign pins them; it never edits methods/metrics/inputs",
        },
        "documents": {
            "campaign_spec": {"path": rel(CAMPAIGN_DOC), "sha256": sha256_file(CAMPAIGN_DOC)},
            "baseline_recipe_doc": {"path": rel(RECIPE_DOC), "sha256": sha256_file(RECIPE_DOC)},
            "nuclei_only_scope_table": {"path": rel(SCOPE_TABLE_D095B),
                                        "sha256": sha256_file(SCOPE_TABLE_D095B),
                                        "note": ("D-095b: the full 17-approved scope table "
                                                 "this revision pins (the D-095 manifest "
                                                 "still linked the D-088 24917-only table)")},
            "d086_native_result": {"path": rel(D086_RESULT_DOC),
                                   "sha256": sha256_file(D086_RESULT_DOC)},
        },
        "pre_run_checks": {
            "scanner_sync": "the scanner copy of the code/prompt/catalog/binary pins must match "
                            "this manifest before the first row (hash compare, not eyeballing)",
            "per_case_gate": "case-gate.sh <token> gate (rc 0) before that case is measured",
            "restore": "case-gate.sh <token> restore after that case",
            "gt_isolation": (
                "the scanner runs with cases-label-free.json (label-free product-scope subset: "
                "case_id/cve_id/product/product_key/cpe_vendor_product/identity_tokens/"
                "identity_family + the cohort marker) + the label-free 4-column cases TSV "
                "(cases-n63-label-free.tsv: token/case_id/cve_id/hostname), and never the full "
                "cases.json. The full cases.json (504ecf92…) is the evaluator-side GT anchor: it "
                "holds the labels, label_branch, build/vuln_build/fixed_build and config_state "
                "and must not be present in the scanner's run inputs. Labels are joined "
                "evaluator-side after the predictions are written (baseline-recollect/score.py). "
                "D-090 §1: the assess-path cases.json integrity check (adapters/replay.py) "
                "accepts BOTH frozen cases.json states — the label-free scanner file "
                "(d6fc1e13f2d7f3045f2704bbf1978c91a033b9836c0bdd84c5890a6ce536a908) and the "
                "full GT file "
                "(504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f) — because "
                "the live case view reads only the six product-scope fields, identical under "
                "either file; any third hash is rejected as tampering."),
            "no_mid_campaign_change": "no code/prompt/gate change between rows",
            "secrets": "no key value is read or stored by this builder; only env variable names",
        },
        "run_and_keep": {
            "order": "6 baselines first, then v2-off, v2-on-nogen, v2-on (63 assessments each, "
                     "sequential)",
            "keep": "every attempt/pending/Unknown/partial/error is kept",
            "ran_no_evidence_vs_not_run": "distinguish `ran but no evidence` from `never ran`",
            "no_recovery_target": "v2 is not required to beat a baseline; TP is not a recovery "
                                  "target of this campaign",
        },
    }
    return manifest


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build the D-087 N=63 campaign freeze manifest (new artifact; never "
                    "overwrites D-069/D-080).")
    parser.add_argument("--out", default=str(
        N63 / "freeze-manifest-n63-campaign-d097-candidate-2026-11-18.json"),
        help="output manifest path (relative to the workspace root or absolute)")
    parser.add_argument("--at", default=CAMPAIGN_GENERATED_AT,
                        help="generated_at_utc (ISO-8601 'YYYY-MM-DDTHH:MM:SSZ'); defaults to "
                             "the deterministic campaign freeze timestamp")
    parser.add_argument("--frozen-at", default=CAMPAIGN_FROZEN_AT,
                        help="explicit freeze marker (ISO-8601 'YYYY-MM-DDTHH:MM:SSZ') for the "
                             "decision that rebuilt this manifest; kept separate from --at so "
                             "generated_at_utc stays byte-deterministic (D-094 §6)")
    parser.add_argument("--model", default=DEFAULT_MODEL,
                        help="model id for the five method roles (default deepseek-flash)")
    parser.add_argument("--drafter-model", default=DEFAULT_DRAFTER_MODEL,
                        help="model id for the separate drafter (default deepseek-flash)")
    parser.add_argument("--force", action="store_true",
                        help="overwrite an existing file at --out (only ever this campaign "
                             "manifest; the D-069/fix-v1/D-080 paths are refused unconditionally)")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    out = resolve_out(args.out)

    forbidden = {p.resolve(): name for p, name in (
        (D069_MANIFEST, "D-069 manifest (af6beef6…)"),
        (D069_FIX_MANIFEST, "D-069 fix-v1 manifest (790caf5f…)"),
        (D080_MANIFEST, "D-080 N=63 manifest (0728dc9e…)"),
    )}
    if out in forbidden:
        print(f"refusing to write {forbidden[out]}: this builder only emits a NEW artifact",
              file=sys.stderr)
        return 2
    if out.exists() and not args.force:
        print(f"refusing to overwrite existing manifest {out}: pass --force to re-generate "
              "this campaign manifest", file=sys.stderr)
        return 2

    manifest = build(args)
    text = json.dumps(manifest, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")

    print("=== N=63 campaign freeze manifest (D-087 §6) ===")
    print(f"generated_at_utc: {manifest['generated_at_utc']}")
    print(f"code_tree_sha256: {manifest['code']['code_tree_sha256']}")
    print(f"code_all_tree_sha256: {manifest['code']['code_all_tree_sha256']}")
    print(f"drafter_system: {manifest['prompts_skills']['drafter_system']['sha256']}")
    print(f"catalog (frozen): {manifest['catalog']['sha256']}")
    print(f"live contract v7: {manifest['contracts']['live_contract']['sha256']} "
          f"({manifest['contracts']['live_contract']['version']})")
    print(f"nuclei overlay: {manifest['contracts']['nuclei_overlay']['sha256']}")
    print(f"post pins (D-089): {manifest['contracts']['post_pins_d089']['sha256']}")
    print(f"baseline recipe: {manifest['baseline_recipe']['recipe']['sha256']}")
    print(f"request pins: {manifest['baseline_recipe']['request_pins']['sha256']}")
    print(f"cohort: N={manifest['cohort_ingress_state_restore']['cohort']['n']} "
          f"({len(manifest['cohort_ingress_state_restore']['cases'])} cases pinned)")
    print("profiles: " + ", ".join(
        f"{name}={' '.join(entry['assess_flags'])}"
        for name, entry in manifest["measurement_rows"]["v2_profiles"].items()))
    print(f"baselines: {', '.join(manifest['measurement_rows']['baselines']['methods'])}")
    print(f"manifest: {out}")
    print(f"manifest sha256: {sha256_file(out)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
