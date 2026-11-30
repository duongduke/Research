"""Phase 27 — D-087 §6 campaign freeze: the three v2 profiles + the frozen pins.

Offline only: no lab, no ingress, no scanner, no model call.  These tests guard the
*method-lock* of the N=63 campaign, i.e. the exact flag expansion of the three v2
configs and the fact that the freeze manifest still matches the files it pins.

  (1) ``run_all.py --profile`` expands to exactly the D-087 §1 flags, and the
      no-profile (D-080) command stays unchanged (no ``--generation`` flag);
  (2) an explicit flag that contradicts ``--profile`` is refused, never silently
      overridden;
  (3) the template catalog is frozen and ``load_catalog().provenance()`` mirrors it;
  (4) the campaign freeze manifest's re-computed hashes match (catalog, contracts,
      post pins, template) and it does not collide with D-069/D-080.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
N63 = FUSION_ROOT / "arm-u" / "benchmark-n63"
RUN_ALL_PATH = N63 / "fusion-v2-live" / "run_all.py"
# D-093c (2026-11-17) superseded the D-087/D-089/D-093/D-093b code/prompt pins for
# that workspace state; D-094 (2026-11-17) superseded it again (tightened 25213
# witness + removed env-gated profile); D-095 (2026-11-17) corrected the stale
# "24917 only" nuclei_only scope and pinned the full-scope D-091 §7 runner.  D-095b
# (2026-11-17) is the *implementation fix* of D-095 (no new decision, no pin change
# of method/cohort/GT/catalog/overlay): it pins the hardened campaign runner
# (n63-final-d095b-2026-11-17/), the Phase-2 scorer copy, and the corrected scope /
# provenance documents.  **D-096/D-097 (ACCEPTED 2026-11-18)** is the OFFLINE
# generated-path revision: it supersedes the code/prompt pins of the runtime
# (goal-directed drafter, claim-type oracle, trusted validation, funnel v2, pinned
# drafter timeout) while the campaign runner dir, catalog, contracts, cohort, GT,
# mapping and the 25213 pending status stay byte-identical.  Every historical
# manifest stays untouched as a dated artifact.  **d097 (2026-11-18)** was the RELEASE
# of that revision: code.files is byte-identical to d097-candidate2 (`381a9c59…`), and
# the only pin movement was the two test files that name this manifest
# (test_phase27 + test_phase29) plus the derived `tests_tree_sha256`.
# **d098 (2026-11-19)** is the operational-robustness revision on top of d097
# (`407b6868…`): it pins the ACCEPTED D-099 (3 bug fixes), D-100 (verifier 120 s,
# drafter max_tokens 32768) and D-101 (decisive run_status, nuclei max_tokens 32768,
# builder guard 32768) changes.  Only the runtime code pins that moved (5 files), the
# five new D-099/D-100/D-101 test suites, the three edited test files, the model/role
# budget block of the manifest, and this test file + test_phase29 (repointed at d098)
# differ from d097; cohort/GT/catalog/contracts/mapping/runner stay byte-identical.
# **d099 (2026-11-22)** is the 6553 evidence revision on top of d098 (`82cffdb5…`):
# it pins the ACCEPTED D-103 (6553 reachability -> derived impact artifact, one
# `id`) and D-104 (its G7 validation_status promoted pending -> verified on the
# measured control pair).  Only the 3 runtime code pins D-103 moved
# (policy/nuclei_matchers/nuclei_execution), the edited tests, the catalog/overlay
# pins, and this test file + test_phase29 (repointed at d099) differ from d098.
# **d100 (2026-11-24)** is the D-105…D-109 revision on top of d099 (`2cc2b6d1…`):
# mapping amendment + G7 flips (D-105/D-107), the generated-path trigger + 6340
# surface/control (D-106), the bounded state-changing probe + excerpt budget + restore
# tool (D-107), draft dispatch/report fixes (D-108) and the derived 6340 impact
# template (D-109).  12 runtime code pins moved, `runtime/state_changing.py` is new,
# 8 phase47…54 suites were added, and the live contract is v7 with its v5/v6 history.
# **d101 (2026-11-25)** is the GĐ4 revision on top of d100 (`1d9e3484…`): the
# authenticated-observation mechanism (D-110/D-111/D-112), the P3 mapping amendment
# (four verified probes, three deleted login probes, three `observable` flips), the
# corrected 6340 derived artifact + overlay v3, and the mandatory auth layer.  6 runtime
# code pins moved, 3 auth modules were added, 3 phase55…57 suites were added; the
# uneuth cohort/GT/scorer/measurement rows and the live contract v7 stay byte-identical.
MANIFEST_PATH = N63 / "freeze-manifest-n63-campaign-d103-2026-11-26.json"


def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _load_run_all():
    spec = importlib.util.spec_from_file_location("run_all_n63_phase27", RUN_ALL_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


run_all = _load_run_all()


def _args(**overrides):
    base = {"profile": None, "tools": None, "generation": None, "allow_native_tools": None}
    base.update(overrides)
    return argparse.Namespace(**base)


# --------------------------------------------------------------------------- #
# 1. profile expansion (D-087 §1)
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("profile,expected", [
    ("v2-off", ["--tools", "off", "--generation", "off"]),
    ("v2-on-nogen", ["--tools", "on", "--allow-native-tools", "--generation", "off"]),
    ("v2-on", ["--tools", "on", "--allow-native-tools", "--generation", "on"]),
])
def test_profiles_expand_to_the_locked_flags(profile, expected):
    flags = run_all.resolve_profile(_args(profile=profile))
    assert run_all.assess_flag_argv(flags) == expected
    assert flags["label"] == profile


def test_profile_table_holds_exactly_the_three_locked_configs():
    assert set(run_all.PROFILES) == {"v2-off", "v2-on-nogen", "v2-on"}
    assert run_all.PROFILES["v2-off"] == {"tools": "off", "allow_native_tools": False,
                                          "generation": "off"}
    assert run_all.PROFILES["v2-on-nogen"] == {"tools": "on", "allow_native_tools": True,
                                               "generation": "off"}
    assert run_all.PROFILES["v2-on"] == {"tools": "on", "allow_native_tools": True,
                                         "generation": "on"}


def test_no_profile_keeps_the_d080_command():
    flags = run_all.resolve_profile(_args())
    assert flags["label"] == run_all.LEGACY_LABEL
    assert flags["pass_generation"] is False
    assert run_all.assess_flag_argv(flags) == ["--tools", "on", "--allow-native-tools"]
    assert "--generation" not in run_all.assess_flag_argv(flags)


def test_explicit_generation_off_without_a_profile_is_honoured():
    flags = run_all.resolve_profile(_args(generation="off"))
    assert flags["pass_generation"] is True
    assert run_all.assess_flag_argv(flags) == [
        "--tools", "on", "--allow-native-tools", "--generation", "off"]


@pytest.mark.parametrize("profile,overrides", [
    ("v2-off", {"tools": "on"}),
    ("v2-off", {"generation": "on"}),
    ("v2-on", {"generation": "off"}),
    ("v2-on", {"allow_native_tools": False}),
    ("v2-on-nogen", {"tools": "off"}),
])
def test_conflicting_explicit_flags_are_refused(profile, overrides):
    with pytest.raises(run_all.ProfileError):
        run_all.resolve_profile(_args(profile=profile, **overrides))


def test_agreeing_explicit_flags_are_accepted():
    flags = run_all.resolve_profile(
        _args(profile="v2-on", tools="on", generation="on", allow_native_tools=True))
    assert run_all.assess_flag_argv(flags) == [
        "--tools", "on", "--allow-native-tools", "--generation", "on"]


def test_unknown_profile_is_refused():
    # argparse would already reject this; the resolver must not fall back silently.
    with pytest.raises(run_all.ProfileError):
        run_all.resolve_profile(_args(profile="v2-magic"))


# --------------------------------------------------------------------------- #
# 2. frozen catalog (Work item B)
# --------------------------------------------------------------------------- #
def test_catalog_is_frozen_and_keeps_the_d091_corrected_counts():
    from runtime.nuclei_catalog import load_catalog

    catalog = load_catalog()
    provenance = catalog.provenance()
    assert provenance["frozen"] is True
    assert provenance["frozen_at"] == "2026-11-12"
    assert provenance["n_entries"] == 32
    # D-091/D-092 (2026-11-15) corrected the scope: 15 runnable templates move
    # out_of_scope -> approved (32243 via the gate allowance, 41773 via the derived
    # LFI-only artifact); 7602 (auth) and 42013 (pending-equivalence) stay out.
    # D-103 (2026-11-20) moved 6553 to impact_confirmed on the derived impact
    # artifact; D-109 (2026-11-24) moved 6340 to a derived hal_json artifact;
    # D-111 / GĐ4 P1b (2026-11-25) corrected that 6340 artifact to the lab-measured
    # request (collection path, field_link gadget, uid= on status 500) and re-pinned
    # it.  D-114 (2026-11-26) then added the JSON:API alternate pin to the same
    # entry (the HAL artifact is unchanged).  The freeze marker is still kept and
    # `amended_at` records the latest change.
    assert provenance["counts"] == {"approved": 17, "out_of_scope": 2, "missing": 13}
    assert provenance["amended_at"] == "2026-11-26"
    assert "D-103" in provenance["amended_by"]
    assert "D-109" in provenance["amended_by"]
    assert "D-111" in provenance["amended_by"]
    assert "D-114" in provenance["amended_by"]
    assert provenance["pins"]["n_approved"] == 17
    assert provenance["pins"]["failed"] == []
    assert provenance["sha256"] == _sha256(FUSION_ROOT / "config" / "nuclei-template-catalog.json")
    # the abandoned pre-freeze hash is not what the frozen file hashes to
    assert provenance["sha256"] != "394a2b9c8bd18cb264a4bdae18a1f7db6d5978212f2df79b1265601e116a5a73"


def test_a_missing_frozen_marker_reads_as_not_frozen(tmp_path):
    from runtime.nuclei_catalog import load_catalog

    document = json.loads((FUSION_ROOT / "config" / "nuclei-template-catalog.json")
                          .read_text(encoding="utf-8"))
    document.pop("frozen")
    document.pop("frozen_at")
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    assert load_catalog(path).provenance()["frozen"] is False


# --------------------------------------------------------------------------- #
# 3. the campaign freeze manifest pins what it says it pins
# --------------------------------------------------------------------------- #
def test_campaign_manifest_is_a_new_artifact():
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert manifest["is_new_artifact"] is True
    assert manifest["supersedes"] is None
    assert manifest["generated_by"].endswith("build_freeze_manifest_n63_campaign.py")
    assert manifest["generated_at_utc"] == "2026-11-12T00:00:00Z"
    assert manifest["visibility"].startswith("EVALUATOR-SIDE")
    anchors = manifest["anchors_read_only"]
    assert anchors["d069_manifest"]["sha256"] == _sha256(
        FUSION_ROOT / "benchmark-freeze-manifest.json")
    assert anchors["d080_manifest"]["sha256"] == _sha256(
        N63 / "freeze-manifest-n63-2026-11-09.json")
    assert _sha256(MANIFEST_PATH) not in {
        anchors["d069_manifest"]["sha256"],
        anchors["d069_fix_v1_manifest"]["sha256"],
        anchors["d080_manifest"]["sha256"],
    }


def test_campaign_manifest_hashes_still_match_the_workspace():
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    assert manifest["catalog"]["sha256"] == _sha256(
        FUSION_ROOT / "config" / "nuclei-template-catalog.json")
    assert manifest["contracts"]["live_contract"]["sha256"] == _sha256(
        FUSION_ROOT / "config" / "evidence-contracts-live.json")
    assert manifest["contracts"]["nuclei_overlay"]["sha256"] == _sha256(
        FUSION_ROOT / "config" / "evidence-contracts-nuclei.json")
    assert manifest["contracts"]["post_pins_d089"]["sha256"] == _sha256(
        FUSION_ROOT / "config" / "post-pins-d089.json")
    assert manifest["contracts"]["post_pins_d089"]["adapter"]["sha256"] == _sha256(
        FUSION_ROOT / "adapters" / "post_pins.py")
    assert manifest["binary_template"]["nuclei"]["template_sha256"] == _sha256(
        REPO / "experiments" / "methods" / "nuclei" / "templates" / "CVE-2021-24917.yaml")
    assert manifest["baseline_recipe"]["recipe"]["sha256"] == _sha256(
        N63 / "baseline-recollect" / "recipe.py")

    # every pinned code/prompt file still hashes to the manifest value
    for relative, digest in manifest["code"]["files"].items():
        assert _sha256(REPO / relative) == digest, relative
    for relative, digest in manifest["prompts_skills"]["skills"].items():
        assert _sha256(REPO / relative) == digest, relative


def test_campaign_manifest_locks_the_nine_rows_and_the_cohort():
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    rows = manifest["measurement_rows"]
    assert rows["n_rows"] == 9
    assert rows["baselines"]["methods"] == [
        "cpe_only", "advisory_only", "patch_only", "advisory_observed", "fusion", "nuclei_only"]
    assert set(rows["v2_profiles"]) == {"v2-off", "v2-on-nogen", "v2-on"}
    for name, entry in rows["v2_profiles"].items():
        flags = run_all.resolve_profile(_args(profile=name))
        assert run_all.assess_flag_argv(flags) == entry["assess_flags"]
    cohort = manifest["cohort_ingress_state_restore"]
    assert cohort["cohort"]["n"] == 63
    assert len(cohort["cases"]) == 63
    assert len({case["token"] for case in cohort["cases"]}) == 63
    assert not any(case["cve_id"] == "CVE-2021-42013" for case in cohort["cases"])
    assert cohort["cohort"]["label_distribution"] == {"Applicable": 29, "Not Applicable": 34}
    assert cohort["ingress"]["scanner_port"] == 18080
    assert "gate" in cohort["state_restore"]["gate_before_run"]
    assert "restore" in cohort["state_restore"]["restore_after_run"]


def test_campaign_manifest_pins_the_generation_budget_and_the_d086_exception():
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    policy = manifest["generation_policy"]
    assert policy["budget_per_assessment"]["initial_generations"] == 1
    assert policy["budget_per_assessment"]["schema_grammar_repairs"] == 1
    assert policy["budget_per_assessment"]["total_model_turns_max"] == 2
    assert "counted SEPARATELY" in policy["budget_per_assessment"]["transport_retry"]
    assert policy["budget_per_assessment"]["transport_retry_counters"] == [
        "transport_retries", "schema_repairs"]
    exception = policy["candidate_pin_exception_d086"]
    assert exception["recorded_explicitly"] is True
    assert "same CVE" in exception["rule"] or "SAME CVE" in exception["rule"]
    model = manifest["model_request_retry"]
    assert model["provider"] == "deepseek"
    assert model["temperature"] == 0
    # D-101 §2 moved the nuclei role to 32768 (the d097/d098-drafter 32k did not cover it)
    assert {role: cfg["max_tokens"] for role, cfg in model["roles"].items()} == {
        "coordinator": 8192, "recon": 8192, "verifier": 8192,
        "nuclei": 32768, "specialist": 2048,
    }
    # D-100 §1 raised the verifier wall clock to 120 s (it stays 8192 max_tokens)
    assert model["roles"]["verifier"]["timeout_seconds"] == 120
    # D-100 §2 gave the drafter its own 32768 budget instead of inheriting 8192
    assert model["drafter"]["max_tokens"] == 32768
    assert model["drafter"]["max_tokens_inherited_from_verifier"] == 8192
    assert model["drafter"]["timeout_seconds"] == 120
    assert model["drafter"]["model_env"] == "FUSION_V2_DRAFTER_MODEL"
    assert model["drafter"]["separate_from_the_five_method_roles"] is True
    assert model["retry"]["transport_retry_once"] is True


# --------------------------------------------------------------------------- #
# 4. D-105…D-109 inputs (pinned by d100, unchanged by d101)
# --------------------------------------------------------------------------- #
def test_d100_new_inputs_still_match_the_workspace():
    """Every file pinned by the D-105…D-109 blocks still hashes to its manifest value."""
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    block = manifest["d105_d109_inputs"]

    assert _sha256(REPO / block["excerpt_budgets"]["path"]) == block["excerpt_budgets"]["sha256"]
    assert _sha256(REPO / block["restore_tool_state_change"]["path"]) == (
        block["restore_tool_state_change"]["sha256"])
    for relative, digest in block["public_snapshot_cve_2019_6340"]["files"].items():
        assert _sha256(REPO / relative) == digest, relative

    registry = manifest["generated_path_d097"]["trusted_validation"]["registry"]
    for relative, digest in registry["files"].items():
        assert _sha256(REPO / relative) == digest, relative
    surfaces = manifest["generated_path_d097"]["observation_goal"]["surfaces_root"]
    for relative, digest in surfaces["files"].items():
        assert _sha256(REPO / relative) == digest, relative

    history = manifest["contracts"]["live_contract"]["history"]
    for label, entry in history.items():
        assert _sha256(REPO / entry["path"]) == entry["sha256"], label
    assert manifest["contracts"]["live_contract"]["version"] == (
        "fusion-v2/evidence-contracts-live-7")

    derived = manifest["binary_template"]["nuclei_derived_impact"]
    assert set(derived) == {"CVE-2023-6553", "CVE-2019-6340"}
    for cve_id, entry in derived.items():
        # the d101 re-freeze restored the strict assertion: the GĐ4 P1b corrected
        # 6340 artifact (520cca13…) is now pinned by the manifest itself
        assert _sha256(REPO / entry["template_path"]) == entry["template_sha256"], cve_id
        assert entry["catalog_entry_sha256_matches"] is True, cve_id
    assert derived["CVE-2023-6553"]["template_sha256"].startswith("c702fc6b")
    assert derived["CVE-2019-6340"]["template_sha256"].startswith("520cca13")
