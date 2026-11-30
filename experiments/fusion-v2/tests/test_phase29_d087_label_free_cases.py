"""Phase 29 — D-087 §6 freeze hardening (2026-11-12): code-tree coverage + label-free cases.

Two pre-run gaps found by ``arm-u/benchmark-n63/preflight-2026-11-12`` are closed here,
and this module is the offline proof for both.  Nothing here runs the lab, the ingress,
a scanner or a model.

**Fix 1 — ``rules/`` + ``schemas/`` are pinned.**  The runtime imports
``rules/{claims,conclusion,verifier,versioning}.py`` and ``schemas/__init__.py``, so the
campaign manifest's ``code_all_tree_sha256`` must cover them, not just
``runtime/ + cli.py + provider/ + adapters/ + the two runner dirs + baseline-recollect/``.
Tests (1a–1d) recompute the tree hash from ``code.files`` and check the new subtrees.

**Fix 2 — the scanner carries a label-free ``cases.json``.**  The six baselines read only
``case_id / cve_id / product_key / cpe_vendor_product / identity_tokens /
identity_family`` from the case view (``harness.case_view``) and assert
``methods.FORBIDDEN_CASE_KEYS``; the full ``cases.json`` (``504ecf92…``) additionally
holds the labels, builds and config states, which therefore never need to reach the
scanner.  Tests (2a–2g) check the derived ``cases-label-free.json``:

  (2a/2b) byte-determinism of the builder + freshness of the committed file;
  (2c)    cohort coverage: 63 ``in_cohort`` + the 2 marked ``CVE-2021-42013`` records;
  (2d)    no evaluator-side key in any record (fail-closed tripwire);
  (2e)    kept values are byte-equal to the full ``cases.json`` (a pure projection);
  (2f)    **the regression that matters**: all six methods give IDENTICAL predictions on
          the FROZEN ``observations.json`` when fed the label-free records vs the full
          records (labels stripped) — plus a control showing a build-reading method
          *would* diverge, so the equality is evidence and not a tautology;
  (2g)    the manifest pins both cases files distinctly and ``pre_run_checks.gt_isolation``
          says the scanner runs with the label-free file, never the full one.
"""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
N63 = FUSION_ROOT / "arm-u" / "benchmark-n63"
# D-093c (2026-11-17) superseded the D-087/D-089/D-093/D-093b code/prompt pins for
# that workspace state; D-094 (2026-11-17) superseded it (tightened 25213 contract +
# removed env-gated profile); D-095 (2026-11-17) corrected the stale "24917 only"
# nuclei_only scope and pinned the full-scope D-091 §7 runner.  D-095b (2026-11-17)
# is its implementation fix (runner hardening + pinned scorer + provenance text), no
# method/cohort/GT/catalog/overlay pin change.  **D-096/D-097 (2026-11-18)** is the
# offline generated-path revision: it supersedes the runtime code/prompt pins only
# (cohort, GT, label-free cases, catalog, contracts, mapping stay identical).
# Every historical manifest stays untouched as a dated artifact.  **d097 (2026-11-18)**
# was the RELEASE of that revision: `code.files` is byte-identical to d097-candidate2
# (`381a9c59…`), and only the two test files that name this manifest (phase27 + phase29)
# plus the derived `tests_tree_sha256` moved.  **d098 (2026-11-19)** is the
# operational-robustness revision on top of d097 (`407b6868…`): it pins ACCEPTED D-099 /
# D-100 / D-101 (5 runtime code files moved, 5 new test suites added, 3 edited suites)
# and keeps cohort/GT/label-free cases/catalog/contracts/mapping byte-identical.
# `test_2g` therefore rebuilds the release through the FULL pinned chain (saved builder
# bytes -> candidate annotator stage 1.5 -> release annotator stage 2).
# **d099 (2026-11-22)** is the 6553 evidence revision on top of d098 (`82cffdb5…`): it
# pins ACCEPTED D-103 (derived impact artifact) and D-104 (G7 verified on the measured
# control pair); it moves 3 runtime code pins, adds the phase-46 suite, and repoints
# this file + test_phase27 at the d099 manifest.
# **d100 (2026-11-24)** is the D-105…D-109 revision on top of d099 (`2cc2b6d1…`): it
# moves 12 runtime code pins, adds `runtime/state_changing.py` + the phase47…54 suites,
# and repoints this file + test_phase27 at the d101 manifest.  `test_2g` therefore
# rebuilds the same three-stage chain with the d101 builder/annotators.
# **d101 (2026-11-25)** is the GĐ4 revision on top of d100 (`1d9e3484…`): it moves 6
# runtime code pins, adds 3 auth modules + the phase55…57 suites, and repoints this file
# + test_phase27 at the d101 manifest.
MANIFEST_PATH = N63 / "freeze-manifest-n63-campaign-d103-2026-11-26.json"
BUILDER_PATH = N63 / "build_cases_label_free.py"
METHODS_DATA = REPO / "experiments" / "methods" / "data"
CASES_JSON = METHODS_DATA / "cases.json"
CASES_LABEL_FREE = METHODS_DATA / "cases-label-free.json"

#: The frozen full GT file (evaluator-side) this projection is derived from.
CASES_JSON_SHA256 = "504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f"
EXPECTED_N_COHORT = 63
EXPECTED_N_EXCLUDED = 2

KEPT_FIELDS = ("case_id", "cve_id", "product", "product_key", "cpe_vendor_product",
               "identity_tokens", "identity_family")
MARKER_FIELD = "campaign_cohort_status"
ALLOWED_RECORD_KEYS = set(KEPT_FIELDS) | {MARKER_FIELD}
FORBIDDEN_RECORD_KEYS = {
    "ground_truth_label", "label", "label_branch", "label_source",
    "build", "vuln_build", "fixed_build", "config_state", "config_gated", "notes",
    "scenario_tags", "scenario_tags_provenance", "artifact_state_key", "access_model",
    "clone_container", "clone_backend_port", "gate", "gate_log", "gate_evidence_ref",
    "hostname", "ingress_url", "app_group", "token",
}


def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _run_builder(out: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(BUILDER_PATH), "--out", str(out)],
        cwd=REPO, capture_output=True, text=True, check=False)


def _label_free() -> dict:
    return json.loads(CASES_LABEL_FREE.read_text(encoding="utf-8"))


def _full_cases() -> list:
    return json.loads(CASES_JSON.read_text(encoding="utf-8"))["cases"]


def _manifest() -> dict:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- #
# Fix 1 — rules/ + schemas/ are inside the pinned code tree
# --------------------------------------------------------------------------- #
def test_1a_code_all_tree_covers_rules_and_schemas():
    code = _manifest()["code"]
    files = code["files"]
    for package in ("rules", "schemas"):
        on_disk = sorted(p for p in (FUSION_ROOT / package).rglob("*.py")
                         if "__pycache__" not in p.parts)
        assert on_disk, f"{package}/ has no .py file"
        pinned = sorted(rel for rel in files if f"/fusion-v2/{package}/" in rel)
        assert len(pinned) == len(on_disk), f"{package}/: pinned {pinned} vs on-disk {on_disk}"
        for path in on_disk:
            rel = str(path.relative_to(REPO))
            assert files[rel] == _sha256(path), rel
    assert "rules/**/*.py" in code["code_all_tree_scope"]
    assert "schemas/**/*.py" in code["code_all_tree_scope"]
    assert "imports" in code["code_all_tree_scope"]


def test_1b_code_all_tree_hash_recomputes_from_the_per_file_map():
    code = _manifest()["code"]
    recomputed = hashlib.sha256(
        ("\n".join(sorted(f"{rel} {digest}" for rel, digest in code["files"].items()))
         + "\n").encode("utf-8")
    ).hexdigest()
    assert recomputed == code["code_all_tree_sha256"]
    # the pre-hardening tree (runtime/cli/provider/adapters/runner/baseline only)
    assert recomputed != "705fb8144a558a2992aaaae804cd4f9d3ae44ce91f0e39f2ef30b68a74a711d8"


def test_1c_rules_and_schemas_have_their_own_subtrees():
    subtrees = _manifest()["code"]["subtrees"]
    assert subtrees["rules"]["n_files"] == 5
    assert subtrees["schemas"]["n_files"] == 1
    for name, expected_dir in (("rules", "rules"), ("schemas", "schemas")):
        pinned = {rel: digest for rel, digest in _manifest()["code"]["files"].items()
                  if f"/fusion-v2/{expected_dir}/" in rel}
        tree = hashlib.sha256(
            ("\n".join(sorted(f"{rel} {digest}" for rel, digest in pinned.items())) + "\n"
             ).encode("utf-8")).hexdigest()
        assert tree == subtrees[name]["tree_sha256"], name


def test_1d_every_pinned_code_file_still_exists_and_hashes_to_its_pin():
    # the same invariant test_phase27 asserts, restated for the enlarged file map
    code = _manifest()["code"]
    assert len(code["files"]) == len(set(code["files"]))
    for rel, digest in code["files"].items():
        assert (REPO / rel).exists(), rel
        assert _sha256(REPO / rel) == digest, rel


# --------------------------------------------------------------------------- #
# Fix 2a/2b — deterministic builder + fresh committed artifact
# --------------------------------------------------------------------------- #
def test_2a_builder_is_byte_deterministic(tmp_path):
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    for out in (first, second):
        result = _run_builder(out)
        assert result.returncode == 0, result.stderr
    assert first.read_bytes() == second.read_bytes()
    # and the committed scanner artifact is exactly that byte-identical build
    assert first.read_bytes() == CASES_LABEL_FREE.read_bytes()


def test_2b_committed_label_free_file_passes_the_check_mode():
    result = subprocess.run(
        [sys.executable, str(BUILDER_PATH), "--check"],
        cwd=REPO, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert _sha256(CASES_LABEL_FREE) in result.stdout


# --------------------------------------------------------------------------- #
# Fix 2c/2d/2e — content of the scanner-side file
# --------------------------------------------------------------------------- #
def test_2c_carries_the_63_cohort_cases_plus_the_2_marked_exclusions():
    document = _label_free()
    rows = document["cases"]
    assert len(rows) == EXPECTED_N_COHORT + EXPECTED_N_EXCLUDED == 65
    d080 = json.loads((N63 / "freeze-manifest-n63-2026-11-09.json").read_text(encoding="utf-8"))
    cohort = [case["case_id"] for case in d080["case_ids"]]
    excluded = [case["case_id"] for case in d080["excluded"]]

    by_status = {"in_cohort": [], "excluded_pending_equivalence": []}
    for row in rows:
        by_status[row[MARKER_FIELD]].append(row["case_id"])
    assert by_status["in_cohort"] == cohort
    assert by_status["excluded_pending_equivalence"] == excluded
    assert excluded == ["CVE-2021-42013__vuln", "CVE-2021-42013__fixed"]
    assert len({row["case_id"] for row in rows}) == 65
    # the campaign manifest's cohort is the same 63 case ids
    campaign = _manifest()["cohort_ingress_state_restore"]
    assert [case["case_id"] for case in campaign["cases"]] == cohort
    assert document["counts"]["n_campaign_cohort"] == 63
    assert document["counts"]["n_unique_cves_in_cohort"] == 30
    assert document["counts"]["n_unique_cves"] == 31  # + the excluded CVE-2021-42013


def test_2d_no_record_carries_an_evaluator_side_key():
    document = _label_free()
    for row in document["cases"]:
        assert set(row) <= ALLOWED_RECORD_KEYS, sorted(set(row) - ALLOWED_RECORD_KEYS)
        assert not (set(row) & FORBIDDEN_RECORD_KEYS), sorted(set(row) & FORBIDDEN_RECORD_KEYS)
        assert row[MARKER_FIELD] in {"in_cohort", "excluded_pending_equivalence"}
    # possession-level grep: no GT/build/config token survives a record serialisation
    serialised = json.dumps(document["cases"], sort_keys=True).lower()
    for token in ("ground_truth", "\"label", "label_branch", "\"build\"", "vuln_build",
                  "fixed_build", "config_state", "config_gated", "clone_container",
                  "clone_backend_port", "ingress_url", "hostname", "app_group"):
        assert token not in serialised, token


def test_2e_kept_values_are_a_pure_projection_of_the_full_case_file():
    full = {case["case_id"]: case for case in _full_cases()}
    for row in _label_free()["cases"]:
        source = full[row["case_id"]]
        for field in KEPT_FIELDS:
            assert field in source, (row["case_id"], field)
            assert row[field] == source[field], (row["case_id"], field)
        # the source has the metadata the scanner must NOT receive
    assert all("ground_truth_label" in case for case in full.values())
    assert all("build" in case and "config_state" in case for case in full.values())


# --------------------------------------------------------------------------- #
# Fix 2f — the regression: identical predictions label-free vs full
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def methods_ctx(v1_ctx):
    """The frozen reference context (mapping/snapshot/observations/patch/nuclei).

    ``v1_ctx`` already holds the verified reference data and the FROZEN observations
    (``experiments/methods/data/observations.json``); the shallow copy only adds the
    frozen nuclei scan input so ``nuclei_only`` is exercised as well.
    """
    import harness

    ctx = copy.copy(v1_ctx)
    scan = harness.load_nuclei_scan()
    # Context.nuclei_scan is the whole loaded document (nuclei_case() reads its "cases"
    # map), exactly as harness.evaluate passes it
    ctx.nuclei_scan = scan
    ctx.nuclei_scan_version = "v10"
    return ctx


def test_2f_all_six_methods_predict_identically_label_free_vs_full(methods_ctx):
    import methods as methods_mod

    full = {case["case_id"]: case for case in _full_cases()}
    rows = _label_free()["cases"]
    # full side: the label-free view the harness itself builds (labels dropped, build/
    # config/notes kept) — if any method consulted those fields, predictions would differ
    full_views = {
        row["case_id"]: {k: v for k, v in full[row["case_id"]].items()
                         if k not in methods_mod.FORBIDDEN_CASE_KEYS}
        for row in rows
    }
    label_free_views = {row["case_id"]: dict(row) for row in rows}

    # the comparison is only meaningful if the two views really differ in the metadata
    assert any("build" in view for view in full_views.values())
    assert any("config_state" in view for view in full_views.values())
    assert any("notes" in view for view in full_views.values())
    assert all("build" not in view for view in label_free_views.values())

    compared = 0
    decided = 0
    per_method_decided = {}
    for row in rows:
        case_id = row["case_id"]
        for method in methods_mod.METHODS:
            lf = methods_mod.run_method(method, label_free_views[case_id], methods_ctx)
            full_rec = methods_mod.run_method(method, full_views[case_id], methods_ctx)
            assert lf["prediction"] == full_rec["prediction"], (case_id, method)
            assert lf["case_id"] == full_rec["case_id"] == case_id
            assert lf["cve_id"] == full_rec["cve_id"] == row["cve_id"]
            # identical reasons/evidence too: the extra full-file fields influenced nothing
            assert lf["reasons"] == full_rec["reasons"], (case_id, method)
            compared += 1
            if lf["prediction"] != "Unknown":
                decided += 1
                per_method_decided[method] = per_method_decided.get(method, 0) + 1
    assert compared == 65 * len(methods_mod.METHODS)
    assert len(methods_mod.METHODS) == 6
    # not a degenerate all-Unknown comparison: the frozen inputs decide many cases, and
    # EVERY method (nuclei_only included) has at least one decided prediction here
    assert decided >= 100, decided
    assert sorted(per_method_decided) == sorted(methods_mod.METHODS), per_method_decided


def test_2f_control_a_build_reading_method_would_diverge(methods_ctx):
    """Why the equality above is evidence: a method that read ``build`` would differ."""
    import methods as methods_mod

    full = {case["case_id"]: case for case in _full_cases()}
    rows = _label_free()["cases"]
    full_views = {
        row["case_id"]: {k: v for k, v in full[row["case_id"]].items()
                         if k not in methods_mod.FORBIDDEN_CASE_KEYS}
        for row in rows
    }

    def leaky(case, _ctx):
        return "Applicable" if "build" in case else "Unknown"

    diverged = sum(
        1 for row in rows
        if leaky(dict(row), methods_ctx) != leaky(full_views[row["case_id"]], methods_ctx))
    assert diverged == len(rows) == 65


def test_2f_the_label_free_file_is_complete_for_the_nuclei_scan_input():
    import harness

    rows = _label_free()["cases"]
    scan = harness.load_nuclei_scan()
    coverage = harness.check_nuclei_coverage(rows, scan["cases"])
    assert coverage["missing"] == []
    assert coverage["n_cases"] == 65


# --------------------------------------------------------------------------- #
# Fix 2g — the manifest pins both cases files distinctly
# --------------------------------------------------------------------------- #
def test_2g_manifest_pins_the_full_gt_file_and_the_label_free_subset_separately():
    inputs = _manifest()["frozen_method_inputs"]
    assert _sha256(CASES_JSON) == CASES_JSON_SHA256
    assert inputs["cases_json"]["sha256"] == CASES_JSON_SHA256
    assert inputs["cases_json"]["path"] == "experiments/methods/data/cases.json"
    assert "evaluator-side" in inputs["cases_json"]["role"]

    scanner = inputs["scanner_cases_label_free"]
    assert scanner["path"] == "experiments/methods/data/cases-label-free.json"
    assert scanner["sha256"] == _sha256(CASES_LABEL_FREE)
    assert scanner["sha256"] != CASES_JSON_SHA256
    assert scanner["builder"]["sha256"] == _sha256(BUILDER_PATH)
    assert scanner["n_cases"] == 65
    assert scanner["n_campaign_cohort"] == 63
    assert scanner["n_excluded_pending_equivalence"] == 2
    assert sorted(scanner["kept_fields"]) == sorted(KEPT_FIELDS)
    assert "the scanner carries this label-free subset" in scanner["note"]
    assert "the full GT file stays evaluator-side" in scanner["note"]

    isolation = _manifest()["pre_run_checks"]["gt_isolation"]
    assert "cases-label-free.json" in isolation
    assert "cases-n63-label-free.tsv" in isolation
    assert "never the full cases.json" in isolation or "never the full" in isolation
    assert "evaluator-side" in isolation


#: Stage-1 harness for ``test_2g``: execute the SAVED builder bytes recorded in the
#: manifest's ``build_provenance``, compiled with the canonical builder path as
#: ``__file__`` so every repo-relative root the builder derives from ``__file__`` is
#: unchanged (i.e. the pinned bytes run as if they were still the live builder).  The
#: fourth argument is the JSON-encoded explicit argv recorded in
#: ``build_provenance.build_params.stage1_argv`` (d098 passes ``--at``/``--frozen-at``
#: explicitly, so the d097 builder defaults cannot be assumed).
STAGE1_HARNESS = """import json, sys
saved, canonical, out, extra = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
sys.argv = [canonical] + json.loads(extra) + ["--out", out]
src = open(saved, "rb").read()
g = {"__file__": canonical, "__name__": "__main__", "__doc__": None,
     "__package__": None, "__spec__": None, "__loader__": None,
     "__builtins__": __builtins__}
exec(compile(src, canonical, "exec"), g)
"""

#: The two test files the d101 release repoints at MANIFEST_PATH.  Stage 1 (which
#: re-hashes the workspace) may move exactly these pins and nothing else.
REPOINTED_TEST_PINS = (
    "experiments/fusion-v2/tests/test_phase27_d087_campaign_freeze.py",
    "experiments/fusion-v2/tests/test_phase29_d087_label_free_cases.py",
)


def test_2g_manifest_is_reproducible_from_its_builder(tmp_path):
    """The pinned chain must regenerate this manifest byte-for-byte.

    d103 is a THREE-stage build (``build_provenance.build_chain``): stage 1 is the
    campaign builder (``1e1c8f13…``, executed from the *saved* bytes with the recorded
    argv); stage 1.5 is the candidate annotator that emits the input milestone
    (``rev-d103-candidate-2026-11-26``); stage 2 is the release annotator that repoints
    the two phase27/phase29 pins and adds the release metadata.

    The candidate itself was built while those two pins still named the d102 manifest,
    so it cannot be byte-reproduced from the released tree (its test pins are one
    revision older by design); its identity is pinned by ``released_from.sha256`` and
    checked here.  The *release* is reproducible: stage 2 re-runs stage 1 internally,
    so running it twice must yield this manifest exactly.
    """
    manifest = _manifest()
    provenance = manifest["build_provenance"]
    chain = {entry["stage"]: entry for entry in provenance["build_chain"]}
    assert {1, 1.5, 2} <= set(chain), sorted(chain)
    assert provenance["builder_in_code_files"] is False

    # ---- stage 1: the saved builder bytes, with __file__ = the canonical path ----
    stage1 = chain[1]
    builder_path = REPO / provenance["builder_path"]
    saved_path = REPO / provenance["saved_builder_path"]
    assert stage1["path"] == provenance["builder_path"]
    assert stage1["sha256"] == provenance["builder_sha256"] == _sha256(builder_path)
    assert _sha256(saved_path) == provenance["saved_builder_sha256"] == stage1["sha256"]
    params = provenance["build_params"]
    argv = params["stage1_argv"]
    assert argv[-2:] == ["--out", "<temp file>"]
    assert params["stage1_parameters_in_effect"] == {
        "--at": "2026-11-12T00:00:00Z",
        # each revision moves only the freeze marker (D-094 §6)
        "--frozen-at": "2026-11-26T00:00:00Z",
        "--model": "deepseek-flash",
        "--drafter-model": "deepseek-flash",
        "--force": False,
    }

    stage1_out = tmp_path / "stage1.json"
    result = subprocess.run(
        [sys.executable, "-c", STAGE1_HARNESS, str(saved_path), str(builder_path),
         str(stage1_out), json.dumps(argv[:-2])],
        cwd=REPO, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    stage1_manifest = json.loads(stage1_out.read_bytes())

    # stage 1 carries the SAME runtime code pins and test pins as the released manifest
    assert stage1_manifest["code"]["files"] == manifest["code"]["files"]
    assert stage1_manifest["code"]["files"], "no code file pinned"
    assert stage1_manifest["code"]["tests_files"] == manifest["code"]["tests_files"]

    # ... so the release diff against its input milestone is only the two test pins.
    released_from = manifest["released_from"]
    milestone_path = REPO / released_from["path"]
    assert _sha256(milestone_path) == released_from["sha256"]
    milestone = json.loads(milestone_path.read_text(encoding="utf-8"))
    assert milestone["revision"] == released_from["revision"]
    assert manifest["revision"] == "rev-d103-2026-11-26"
    assert milestone["revision"] == "rev-d103-candidate-2026-11-26"
    assert manifest["code"]["files"] == milestone["code"]["files"]
    moved = {rel for rel, digest in manifest["code"]["tests_files"].items()
             if milestone["code"]["tests_files"].get(rel) != digest}
    assert moved == set(REPOINTED_TEST_PINS), sorted(moved)

    # the released test-tree hash is the hash of the released per-file map
    assert hashlib.sha256(("\n".join(sorted(
        f"{rel} {digest}"
        for rel, digest in manifest["code"]["tests_files"].items())) + "\n").encode("utf-8")
    ).hexdigest() == manifest["code"]["tests_tree_sha256"]

    # ---- stage 1.5 + stage 2: both pinned annotators are the live bytes ----
    candidate_entry = chain[1.5]
    candidate_script = REPO / candidate_entry["path"]
    assert candidate_entry["sha256"] == _sha256(candidate_script), candidate_entry["path"]
    assert candidate_entry["sha256"] == released_from["candidate_stage_annotator"]["sha256"]

    stage2 = chain[2]
    annotator_path = REPO / stage2["path"]
    assert stage2["sha256"] == _sha256(annotator_path), stage2["path"]
    released = tmp_path / "released.json"
    result = subprocess.run(
        [sys.executable, str(annotator_path), "--out", str(released)],
        cwd=REPO, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert released.read_bytes() == MANIFEST_PATH.read_bytes(), (
        "the pinned release stage no longer reproduces " + MANIFEST_PATH.name)
