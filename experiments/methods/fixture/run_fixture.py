#!/usr/bin/env python3
"""run_fixture.py — synthetic fixture for step 3 (phase C).

Runs the **same** `methods.py` / `metrics.py` code path as the real benchmark, on a
hand-built synthetic dataset, and asserts the properties the researcher must be able
to rely on before step 4:

| # | property | check |
|---|---|---|
| a | inclusive / exclusive / exact version boundaries | CVE-9000-0001/0002 cases |
| b | product + source filtering (CPE not product-scoped; non-vulnerable entries) | CVE-9000-0002 cases |
| c | B / P_i separation, branch-b NA without B=True, G7 gate, missing data / conflict -> Unknown, E4 patch linkage | CVE-9000-0003/0004/0005/0006/0008 |
| c2 | 2026-10-15 review regressions: empty range list -> Unknown (not NA); E4 independence pair; advisory per-branch union | CVE-9000-0010/0011/0012 + `versioncmp` unit checks |
| c3 | D-032 / partial-scope advisory: an out-of-line version is Unknown for advisory-only (never "Not Applicable"), the in-line/patched releases still decide, and fusion resolves the out-of-line case from NVD/CPE instead of inheriting the advisory's Unknown | CVE-9000-0013 cases + `versioncmp` unit checks |
| c4 | **D-046 (2026-10-27)**: `advisory_only` is the version-only level-1 rule (in range -> Applicable even with a False/undecidable precondition, no E4 tier) while `advisory_observed` keeps the level-2 branch-b conclusion; `advisory_observed` has no `cpe` channel and no E4 tier and is prediction-identical to `fusion` on every case where the folded advisory range decides `B` | CVE-9000-0003/0004/0006/0011 + cross-method comparison |
| d | label isolation (methods never see the label) | swapped-label rerun + runtime assertion in `methods.py` |
| e | metrics with U_A and a zero denominator | `metric_fixture` block |
| f | hash mismatch (tampered mapping / tampered snapshot) -> hard failure | `harness.load_mapping` / `harness.verify_snapshot` |
| g | version parsing / range boundaries / scope mismatch | `versioncmp` unit list |
| h | the regenerated real inputs and check-mode behaviour: status200 extractor -> Unknown; real advisory unions; `mode_check` writes no benchmark result and computes no metric | `build_inputs._observation`, `data/observations.json`, `data/advisory_ranges.json`, `harness.mode_check` |
| h2 | **V2 (D-033/D-034)**: the four V2-validated probes are accepted observations from `captures-v2/` — REST root 200 + JSON `routes` (and the `/wp-json/` text/html trap is not used), the 10924 single response emits **both** `p_2fa_enabled` and `p_skip_onboarding_route` (R4), 3460 readme Stable tag -> E5 and the aligned registration-form markers; plus extractor unit checks for the three new kinds | `data/observations.json`, `build_inputs._observation`, `build_inputs._shared_extraction`, frozen mapping requests |
| i | **D-044 step 3 (2026-10-27)**: `nuclei_only` — matched -> Applicable, everything else (no match / no template / template withheld as exploit-shaped / no scan record) -> Unknown; it never emits Not Applicable, it reads only the frozen scan input, and the real `data/nuclei_scan.json` is hash-pinned | CVE-9000-0020 cases + `harness.load_nuclei_scan` |
| h6 | **V4 phase-1 (D-042, 2026-10-25)**: the three probes promoted from `captures-v4/` are accepted observations (21661 fixture route 500 = route exists on both builds; 24917 `Stable tag` 1.9/1.9.1 -> E5; 24917 301 redirect off `/wp-login.php` -> precondition True), 10692 stays pending, and the four D-042 cells move as predicted; extractor unit checks pin the semantics (500/200 -> True, 400/403 -> Unknown; 301/302 off-login -> True, on-login/200/307 -> Unknown) | `data/observations.json`, `build_inputs._observation`, frozen mapping |

Usage:  python3 run_fixture.py [out_dir]
Exit code 0 only if every check passes.

Fix round 2026-10-15 (review `reviews/Review_buoc3_implementation_2026-10-15.md`):
sections `c2`/`h` above were added so the five implementation findings cannot
silently return.  Each new check was verified to fail when its fix is reverted
(mutation check: reverting finding 1 fails 2 checks, finding 2 fails 2, finding 3
fails 4, finding 4a/4b fail 3 each, finding 5 fails 1).  This fixture is synthetic:
nothing here is a measurement or a claim about method performance.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
METHODS = HERE.parent
REPO = METHODS.parent.parent
sys.path.insert(0, str(METHODS))
sys.path.insert(0, str(HERE))

import harness  # noqa: E402
import metrics as metrics_mod  # noqa: E402

FIXTURE_DIR = HERE
OUT_DEFAULT = HERE / "output"


def load_json(p: Path) -> dict:
    return json.loads(Path(p).read_text(encoding="utf-8"))


class Checks:
    def __init__(self):
        self.results = []

    def check(self, name: str, ok: bool, detail: str = ""):
        self.results.append({"check": name, "pass": bool(ok), "detail": detail})
        return ok

    def summary(self) -> dict:
        return {
            "n_checks": len(self.results),
            "n_pass": sum(1 for r in self.results if r["pass"]),
            "n_fail": sum(1 for r in self.results if not r["pass"]),
        }


def main(out_dir: Path = OUT_DEFAULT, scan_version: str = None) -> int:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    checks = Checks()
    # the fixture asserts both frozen `nuclei_only` inputs explicitly (V10 + V11), so the
    # caller's --scan-version does not change what is checked here
    if scan_version:
        checks.check(f"fixture ignores --scan-version ({scan_version}) and checks both V10 and V11",
                     harness.methods_mod.nuclei_scan_version(scan_version) in harness.methods_mod.NUCLEI_SCAN_VERSIONS,
                     scan_version)

    mapping_doc = (FIXTURE_DIR / "fixture_mapping.md").read_text(encoding="utf-8")
    mapping = harness.parse_mapping_text(mapping_doc, expected_blocks=None)
    snapshot = load_json(FIXTURE_DIR / "fixture_snapshot.json")
    snapshot = {k: v for k, v in snapshot.items() if not k.startswith("_")}
    advisory = load_json(FIXTURE_DIR / "fixture_advisory_ranges.json")["cves"]
    patch = load_json(FIXTURE_DIR / "fixture_patch_ranges.json")["cves"]
    nuclei = load_json(FIXTURE_DIR / "fixture_nuclei_scan.json")   # whole doc: {scanner, coverage, run, cases}
    observations = load_json(FIXTURE_DIR / "fixture_observations.json")["cases"]
    cases_doc = load_json(FIXTURE_DIR / "fixture_cases.json")
    cases = cases_doc["cases"]

    # --- run every method of the D-044 step-2 set on every fixture case ------- #
    result = harness.evaluate(mapping, snapshot, advisory, observations, cases, patch, nuclei)
    per_method, records = result["per_method"], result["records"]

    for exp in cases_doc["expectations"]:
        got = per_method[exp["method"]].get(exp["case_id"])
        checks.check(
            f"expectation {exp['case_id']} / {exp['method']}",
            got == exp["expect"],
            f"expected {exp['expect']}, got {got} ({exp['why']})",
        )

    # --- (c) extra structural assertions --------------------------------------- #
    rec = {(r["case_id"], r["method"]): r for r in records}
    nb = rec[("CVE-9000-0003__f_blocked_noversion", "fusion")]
    checks.check(
        "branch b without B=True",
        nb["prediction"] == "Not Applicable" and nb["evidence"]["B"] == "Unknown"
        and all(p["P_i"] == "False" for p in nb["evidence"]["P_i"]),
        f"B={nb['evidence']['B']}, P_i={[p['P_i'] for p in nb['evidence']['P_i']]}, pred={nb['prediction']}",
    )
    pg = rec[("CVE-9000-0008__f_pending_bogus", "fusion")]
    checks.check(
        "G7 gate: pending probe yields Unknown",
        pg["prediction"] == "Unknown" and any("G7 gate" in r for r in pg["reasons"]),
        f"pred={pg['prediction']}",
    )
    nc = rec[("CVE-9000-0003__f_needs_control_bogus", "fusion")]
    checks.check(
        "G7 gate: needs_control probe yields Unknown (bogus value ignored)",
        nc["prediction"] == "Unknown" and any("G7 gate" in r for r in nc["reasons"]),
        f"pred={nc['prediction']}",
    )
    prec = rec[("CVE-9000-0004__f_precedence", "fusion")]
    checks.check(
        "precedence resolves source disagreement (advisory wins, reported)",
        prec["prediction"] == "Not Applicable"
        and prec["evidence"]["tier2_source_verdicts"]["disagreement"] is True
        and prec["evidence"]["tier2_source_verdicts"]["chosen"] == "advisory",
        f"verdicts={prec['evidence']['tier2_source_verdicts']}",
    )
    tc = rec[("CVE-9000-0005__f_tier_conflict", "fusion")]
    checks.check(
        "D-045 fold precedence: NVD affected[] fallback beats CPE for the same assertion+scope (advisory null) and the disagreement is recorded",
        tc["prediction"] == "Not Applicable"
        and tc["evidence"]["tier2_source_verdicts"]["advisory_range_source"] == "nvd_affected"
        and tc["evidence"]["tier2_source_verdicts"]["fold_fallback_used"] is True
        and tc["evidence"]["tier2_source_verdicts"]["advisory"] is False
        and tc["evidence"]["tier2_source_verdicts"]["cpe"] is True
        and tc["evidence"]["tier2_source_verdicts"]["chosen"] == "advisory"
        and tc["evidence"]["tier2_source_verdicts"]["disagreement"] is True,
        f"verdicts={tc['evidence']['tier2_source_verdicts']}, pred={tc['prediction']}",
    )
    tc_adv = rec[("CVE-9000-0005__f_tier_conflict", "advisory_only")]
    checks.check(
        "D-045 fold: status != 'affected' version entries never contribute a range (the decoy 1.0<=v<3.0 would match 1.2)",
        tc_adv["evidence"]["folded_range"]["ranges"] == [{"start_including": "0", "end_excluding": "1.0"}]
        and [i["literal"].get("status") for i in tc_adv["evidence"]["folded_range"]["nvd_affected"]["ignored"]] == ["unaffected"]
        and tc_adv["prediction"] == "Not Applicable",
        f"ranges={tc_adv['evidence']['folded_range']['ranges']}, ignored={tc_adv['evidence']['folded_range']['nvd_affected']['ignored']}",
    )
    pl = rec[("CVE-9000-0006__f_no_range", "fusion")]
    checks.check(
        "E4 patch linkage sets B=False without a readable range",
        pl["prediction"] == "Not Applicable" and pl["evidence"]["B"] is False,
        f"B={pl['evidence']['B']}, pred={pl['prediction']}",
    )
    empty = rec[("CVE-9000-0007__f_empty_path", "fusion")]
    checks.check(
        "empty impact path = True (vacuously), no precondition invented",
        empty["prediction"] == "Applicable" and empty["evidence"]["P_i"][0]["P_i"] == "True",
        f"pred={empty['prediction']}",
    )
    # --- (c2) 2026-10-15 review regressions (findings 2/3/4a) ------------------ #
    er = rec[("CVE-9000-0010__f_empty_ranges", "fusion")]
    checks.check(
        "fusion: empty folded-advisory + CPE range lists -> B Unknown, not Not Applicable",
        er["prediction"] == "Unknown"
        and er["evidence"]["B"] == "Unknown"
        and er["evidence"]["tier2_source_verdicts"]["advisory"] is None
        and er["evidence"]["tier2_source_verdicts"]["cpe"] is None
        and er["evidence"]["tier2_source_verdicts"]["chosen"] is None,
        f"B={er['evidence']['B']}, pred={er['prediction']}, verdicts={er['evidence'].get('tier2_source_verdicts')}",
    )
    linked = rec[("CVE-9000-0011__f_e4_linked", "fusion")]
    unlinked = rec[("CVE-9000-0011__f_e4_unlinked", "fusion")]
    checks.check(
        "E4 pair (A): verified patch linkage -> B=False / Not Applicable with no version and no range",
        linked["prediction"] == "Not Applicable"
        and linked["evidence"]["B"] is False
        and linked["evidence"]["tier3_patch"]["linked"] is True
        and linked["evidence"]["tier1_identity"]["version"] is None
        and any("tier 3 (E4)" in r for r in linked["evidence"]["tier2_range"]["reasons"]),
        f"B={linked['evidence']['B']}, pred={linked['prediction']}, tier3={linked['evidence']['tier3_patch']}",
    )
    checks.check(
        "E4 pair (B): identical input without the linkage -> Unknown (E4, not the empty range, drove (A))",
        unlinked["prediction"] == "Unknown"
        and unlinked["evidence"]["B"] == "Unknown"
        and unlinked["evidence"]["tier3_patch"]["linked"] is False
        and unlinked["evidence"]["tier1_identity"]["identified"] is True
        and unlinked["evidence"]["tier1_identity"]["version"] is None,
        f"B={unlinked['evidence']['B']}, pred={unlinked['prediction']}, tier3={unlinked['evidence']['tier3_patch']}",
    )
    br_v = rec[("CVE-9000-0012__f_branch_vuln", "fusion")]
    br_p = rec[("CVE-9000-0012__f_branch_patched", "fusion")]
    checks.check(
        "advisory per-branch union: mid-branch patched release (5.5.2) is out of range, 5.5.1 is in range",
        br_v["prediction"] == "Applicable" and br_p["prediction"] == "Not Applicable"
        and br_p["evidence"]["tier2_source_verdicts"]["advisory"] is False,
        f"5.5.1 -> {br_v['prediction']}, 5.5.2 -> {br_p['prediction']}",
    )
    # --- (c3) partial-scope advisory line (CVE-2023-2745 encoding) -------------- #
    ool = rec[("CVE-9000-0013__f_out_of_line", "advisory_only")]
    ool_f = rec[("CVE-9000-0013__f_out_of_line", "fusion")]
    checks.check(
        "partial-scope advisory: an out-of-line version is Unknown for advisory-only, never 'Not Applicable'",
        ool["prediction"] == "Unknown"
        and ool["prediction"] != "Not Applicable"
        and any("outside the advisory-defined line 6.2" in r for r in ool["reasons"]),
        f"pred={ool['prediction']!r}, reasons={ool['reasons']}",
    )
    checks.check(
        "partial-scope advisory: fusion does not inherit the advisory Unknown — CPE still decides",
        ool_f["prediction"] == "Applicable"
        and ool_f["evidence"]["tier2_source_verdicts"]["advisory"] is None
        and ool_f["evidence"]["tier2_source_verdicts"]["chosen"] == "cpe"
        and ool_f["evidence"]["B"] is True,
        f"pred={ool_f['prediction']}, verdicts={ool_f['evidence'].get('tier2_source_verdicts')}",
    )
    inl = rec[("CVE-9000-0013__f_in_line", "advisory_only")]
    lp = rec[("CVE-9000-0013__f_line_patched", "advisory_only")]
    checks.check(
        "partial-scope advisory: the determined 6.2 line still decides in-range and patched releases",
        inl["prediction"] == "Applicable" and lp["prediction"] == "Not Applicable",
        f"6.2.0 -> {inl['prediction']}, 6.2.1 -> {lp['prediction']}",
    )
    import versioncmp as _vc

    checks.check(
        "advisory per-branch union: a single span would have mis-classified 5.5.2",
        _vc.match_ranges("5.5.2", [{"start_including": "4.8.0", "end_excluding": "5.6.2"}])[0] is True
        and _vc.match_ranges("5.5.2", [{"start_including": "4.8.0", "end_excluding": "4.8.2"},
                                       {"start_including": "4.9.0", "end_excluding": "4.9.1"},
                                       {"start_including": "5.5.0", "end_excluding": "5.5.2"},
                                       {"start_including": "5.6.0", "end_excluding": "5.6.2"}])[0] is False,
        "single span 4.8.0<=v<5.6.2 matches 5.5.2; the per-branch union does not",
    )
    # missing data is never a negative (cases decided by positive patch evidence
    # or by their own source are excluded — those are not "negative from silence").
    # CVE-9000-0005 is no longer a missing-data case: since D-045 its advisory null
    # falls back to the structured NVD affected[] range, which decides it.
    # D-046 note: `advisory_only` is now a pure level-1 rule with no E4 tier, so
    # CVE-9000-0006__f_no_range is Unknown (not a patch-driven negative) and no longer
    # needs the exclusion — the check applies to it directly.
    silence_excluded = {
        ("CVE-9000-0006__f_no_range", "fusion"),
    }
    for cid in ("CVE-9000-0001__f_noversion", "CVE-9000-0006__f_no_range"):
        for method in ("cpe_only", "advisory_only", "patch_only", "advisory_observed", "fusion"):
            if (cid, method) in silence_excluded:
                continue
            r = rec[(cid, method)]
            checks.check(
                f"missing/undecidable data is not a negative ({cid}/{method})",
                r["prediction"] != "Not Applicable",
                f"pred={r['prediction']}",
            )
    # D-045 DD-1: a free-text / n/a affected[] is ignored (never a guessed range), so
    # advisory_only stays Unknown while fusion still decides from CPE.
    ff_adv = rec[("CVE-9000-0014__f_fold_freetext", "advisory_only")]
    ff_fus = rec[("CVE-9000-0014__f_fold_freetext", "fusion")]
    checks.check(
        "D-045 fold: free-text/n-a affected[] entries are ignored (no guessed range), changes[] kept as provenance only",
        ff_adv["prediction"] == "Unknown"
        and ff_adv["evidence"]["folded_range"]["source"] is None
        and ff_adv["evidence"]["folded_range"]["ranges"] == []
        and len(ff_adv["evidence"]["folded_range"]["nvd_affected"]["ignored"]) == 2
        and ff_adv["evidence"]["folded_range"]["nvd_affected"]["changes"] == [
            {"source": "fixture@example", "vendor": "widget", "product": "web", "at": "2.0", "status": "unaffected",
             "literal": {"version": "versions 1.0 thru 1.9.9 before 2.0", "status": "affected",
                         "changes": [{"at": "2.0", "status": "unaffected"}]}}
        ],
        f"pred={ff_adv['prediction']}, folded={ff_adv['evidence']['folded_range']}",
    )
    checks.check(
        "D-045 fold: fusion decides from CPE when the folded advisory channel has no range",
        ff_fus["prediction"] == "Applicable"
        and ff_fus["evidence"]["tier2_source_verdicts"]["advisory"] is None
        and ff_fus["evidence"]["tier2_source_verdicts"]["chosen"] == "cpe",
        f"pred={ff_fus['prediction']}, verdicts={ff_fus['evidence'].get('tier2_source_verdicts')}",
    )
    import methods as _methods

    fold_ranges, fold_structured, fold_ignored, fold_changes = _methods._cna_version_entries([
        {"version": "0", "lessThanOrEqual": "1.3.7", "versionType": "semver", "status": "affected"},
        {"version": "1.3.8", "status": "unaffected"},
        {"version": "versions 1.0 thru 2.0", "status": "affected"},
        {"version": "unspecified", "lessThan": "7.59", "versionType": "custom", "status": "affected"},
        {"version": "5.4.0", "lessThanOrEqual": "5.7.1", "versionType": "custom", "status": "affected",
         "changes": [{"at": "5.7.2", "status": "unaffected"}]},
    ])
    checks.check(
        "D-045 fold normaliser: inclusive upper bound + verbatim '0' lower bound; unaffected, free-text and non-numeric bounds ignored; changes[] provenance only",
        fold_ranges == [{"start_including": "0", "end_including": "1.3.7"},
                        {"start_including": "5.4.0", "end_including": "5.7.1"}]
        and [i["reason"] for i in fold_ignored] == ["status='unaffected' is not 'affected'",
                                                   "free text: no versionType and no lessThan*",
                                                   "lower bound is not a numeric version token"]
        and fold_changes == [{"at": "5.7.2", "status": "unaffected",
                              "literal": {"version": "5.4.0", "lessThanOrEqual": "5.7.1", "versionType": "custom",
                                          "status": "affected", "changes": [{"at": "5.7.2", "status": "unaffected"}]}}],
        f"ranges={fold_ranges}, ignored={[i['reason'] for i in fold_ignored]}, changes={fold_changes}",
    )

    # --- (c4) D-046 advisory split: level 1 vs level 2 (= fusion minus CPE/patch) -- #
    l1_blocked = rec[("CVE-9000-0003__f_blocked", "advisory_only")]
    l2_blocked = rec[("CVE-9000-0003__f_blocked", "advisory_observed")]
    checks.check(
        "D-046: advisory_only is the version-only rule (in range -> Applicable even with a False precondition), "
        "while advisory_observed keeps the level-2 branch-b conclusion",
        l1_blocked["prediction"] == "Applicable"
        and l2_blocked["prediction"] == "Not Applicable"
        and "precondition" not in " ".join(l1_blocked["reasons"]).lower()
        and l2_blocked["evidence"]["B"] is True,
        f"L1={l1_blocked['prediction']} ({l1_blocked['reasons']}), L2={l2_blocked['prediction']} (B={l2_blocked['evidence']['B']})",
    )
    l2_prec = rec[("CVE-9000-0004__f_precedence", "advisory_observed")]
    checks.check(
        "D-046: advisory_observed = fusion minus CPE minus patch — no cpe channel verdict and no E4/tier-3 evidence",
        "cpe" not in (l2_prec["evidence"].get("tier2_source_verdicts") or {})
        and "tier3_patch" not in l2_prec["evidence"]
        and l2_prec["evidence"]["tier2_source_verdicts"]["chosen"] == "advisory"
        and l2_prec["evidence"]["B"] is False,
        f"verdicts={l2_prec['evidence'].get('tier2_source_verdicts')}, keys={sorted(l2_prec['evidence'])}",
    )
    l2_e4 = rec[("CVE-9000-0011__f_e4_linked", "advisory_observed")]
    checks.check(
        "D-046: a verified E4 patch linkage is NOT used by advisory_observed (it is fusion/patch evidence)",
        l2_e4["prediction"] == "Unknown" and "tier3_patch" not in l2_e4["evidence"],
        f"pred={l2_e4['prediction']}, keys={sorted(l2_e4['evidence'])}",
    )
    disagree = []
    for c in cases:
        a2 = rec[(c["case_id"], "advisory_observed")]
        fu = rec[(c["case_id"], "fusion")]
        if ((a2["evidence"].get("tier2_source_verdicts") or {}).get("advisory")) is not None:
            if a2["prediction"] != fu["prediction"]:
                disagree.append(c["case_id"])
    checks.check(
        "D-046: advisory_observed ≡ fusion wherever the folded advisory range decides B "
        "(they can differ only where fusion falls back to the CPE/patch channel)",
        not disagree,
        f"disagree on {disagree}",
    )

    # --- (c5) D-044 step 2: patch_only (level 1) + the fusion patch channel ------- #
    # level-1 symmetry: patch_only shares _level1 with cpe_only/advisory_only, so the
    # *only* difference is the range list it passes.
    p_in = rec[("CVE-9000-0015__f_patch_in", "patch_only")]
    p_fixed = rec[("CVE-9000-0015__f_patch_fixed", "patch_only")]
    checks.check(
        "D-044 step 2: patch_only is the level-1 rule (version < fixed_release), with the fix "
        "commit/release provenance on every record",
        p_in["prediction"] == "Applicable" and p_fixed["prediction"] == "Not Applicable"
        and p_in["provenance"]["fix_commit"] == "fixture-r0015"
        and p_in["provenance"]["fixed_release"] == "3.2.0"
        and p_in["provenance"]["fix_commit_source"].startswith("fixture://")
        and p_in["provenance"]["range_artifact"].endswith("#CVE-9000-0015")
        and p_in["provenance"]["ranges"] == [{"end_excluding": "3.2.0"}],
        f"in={p_in['prediction']}, fixed={p_fixed['prediction']}, prov={p_in['provenance']}",
    )
    checks.check(
        "D-044 step 2: patch_only and advisory_only share the level-1 helper — on 9000-0015 the reason "
        "text differs only in the source label, and each method carries only its own source evidence "
        "(patch_only never reads the advisory, advisory_only never reads the patch trace)",
        (lambda a, p: a["prediction"] == p["prediction"]
         and a["reasons"][0].replace("the advisory affected range", "X")
         == p["reasons"][0].replace("the patch (fix-commit -> release) range", "X")
         and "patch" not in a["evidence"] and "ranges" not in a["evidence"]
         and "advisory" not in p["evidence"] and "folded_range" not in p["evidence"]
         and {"fix_commit", "fix_commit_source", "fixed_release", "trace_method"} <= set(p["provenance"]))(
            rec[("CVE-9000-0015__f_patch_in", "advisory_only")], p_in),
        f"advisory_ev={sorted(rec[('CVE-9000-0015__f_patch_in', 'advisory_only')]['evidence'])}, patch_ev={sorted(p_in['evidence'])}",
    )
    p_missing = rec[("CVE-9000-0016__f_patch_missing", "patch_only")]
    checks.check(
        "D-044 step 2: status=no_fix_commit -> patch_only Unknown (missing data, never 'outside the range')",
        p_missing["prediction"] == "Unknown"
        and "no_fix_commit" in " ".join(p_missing["reasons"])
        and p_missing["provenance"]["patch_status"] == "no_fix_commit"
        and p_missing["provenance"]["ranges"] == [],
        f"pred={p_missing['prediction']}, reasons={p_missing['reasons']}",
    )
    p_empty = rec[("CVE-9000-0017__f_patch_empty", "patch_only")]
    checks.check(
        "D-044 step 2: status=resolved with an EMPTY range list -> still Unknown (the empty-range guard)",
        p_empty["prediction"] == "Unknown" and p_empty["provenance"]["ranges"] == [],
        f"pred={p_empty['prediction']}, prov={p_empty['provenance']}",
    )
    conflict = rec[("CVE-9000-0018__f_adv_patch_conflict", "fusion")]
    tv = conflict["evidence"]["tier2_source_verdicts"]
    checks.check(
        "D-044 step 2: fusion precedence advisory > patch — the advisory wins, both the generic "
        "`disagreement` and the specific `advisory_patch_disagreement` flags are recorded",
        conflict["prediction"] == "Applicable" and tv["advisory"] is True and tv["patch"] is False
        and tv["chosen"] == "advisory" and tv["disagreement"] is True
        and tv["advisory_patch_disagreement"] is True
        and tv["precedence"] == ["advisory", "patch", "cpe"]
        and any("advisory" in r and "patch" in r and "disagree" in r for r in conflict["evidence"]["tier2_range"]["reasons"]),
        f"pred={conflict['prediction']}, verdicts={tv}",
    )
    beats = rec[("CVE-9000-0019__f_patch_beats_cpe", "fusion")]
    tvb = beats["evidence"]["tier2_source_verdicts"]
    checks.check(
        "D-044 step 2: fusion precedence patch > cpe — with no advisory range the patch decides B "
        "(cpe says affected, patch says fixed -> Not Applicable branch a)",
        beats["prediction"] == "Not Applicable" and tvb["advisory"] is None
        and tvb["patch"] is False and tvb["cpe"] is True and tvb["chosen"] == "patch"
        and beats["evidence"]["B"] is False,
        f"pred={beats['prediction']}, verdicts={tvb}",
    )
    # the documented limitation is pinned, not hidden: a patch range has NO lower bound,
    # so a version below the advisory's introduced release is still "inside" it.
    below = rec[("CVE-9000-0001__f_below", "patch_only")]
    below_adv = rec[("CVE-9000-0001__f_below", "advisory_only")]
    below_fus = rec[("CVE-9000-0001__f_below", "fusion")]
    checks.check(
        "D-044 step 2 (documented limitation): patch_only has an upper bound only, so 1.9.9 is "
        "Applicable for patch_only while the advisory (2.0<=v<3.0) says Not Applicable; fusion "
        "follows the advisory (precedence) and the disagreement is recorded",
        below["prediction"] == "Applicable" and below_adv["prediction"] == "Not Applicable"
        and below_fus["prediction"] == "Not Applicable"
        and below_fus["evidence"]["tier2_source_verdicts"]["advisory_patch_disagreement"] is True,
        f"patch={below['prediction']}, advisory={below_adv['prediction']}, fusion={below_fus['prediction']}",
    )
    # every record of the new method carries provenance, and fusion always records a
    # patch slot (even when the trace is unresolved) — no silent omission.
    missing_patch_prov = [r["case_id"] for r in records
                          if r["method"] == "patch_only" and ("fix_commit_source" not in r["provenance"]
                                                              or "trace_method" not in r["provenance"])]
    fusion_no_patch_slot = [c["case_id"] for c in cases
                            if (rec[(c["case_id"], "fusion")]["evidence"].get("tier2_source_verdicts") or {})
                            and "patch" not in rec[(c["case_id"], "fusion")]["evidence"]["tier2_source_verdicts"]]
    fusion_missing_patch_source = [c["case_id"] for c in cases
                                   if "e1_patch" not in (rec[(c["case_id"], "fusion")]["provenance"].get("sources") or {})]
    checks.check(
        "D-044 step 2: every patch_only record carries fix_commit/fix_commit_source/fixed_release/"
        "trace_method provenance, and fusion records the patch channel on every case (verdict slot "
        "whenever tier 2 ran, source provenance always)",
        not missing_patch_prov and not fusion_no_patch_slot and not fusion_missing_patch_source,
        f"patch_only={missing_patch_prov}, fusion_verdict={fusion_no_patch_slot}, fusion_source={fusion_missing_patch_source}",
    )

    # --- (d) label isolation --------------------------------------------------- #
    swapped = []
    for case in cases:
        c = dict(case)
        c["ground_truth_label"] = "Applicable" if c["ground_truth_label"] == "Not Applicable" else "Not Applicable"
        swapped.append(c)
    result2 = harness.evaluate(mapping, snapshot, advisory, observations, swapped, patch, nuclei)
    checks.check(
        "label isolation: predictions are invariant under label swap",
        result2["per_method"] == per_method,
        "prediction vectors differ when labels change",
    )
    leaked = 0
    try:
        from methods import _assert_label_free

        _assert_label_free({"case_id": "x", "ground_truth_label": "Applicable"})
    except AssertionError:
        leaked = 1
    checks.check("label isolation: runtime guard rejects a labelled case view", leaked == 1, "")

    # --- (e) metrics ----------------------------------------------------------- #
    mf = cases_doc["metric_fixture"]
    mcases = mf["cases"]
    per_method_preds = mf["predictions"]
    metrics_block = metrics_mod.evaluate(per_method_preds, mcases)
    for name, exp in mf["expected"].items():
        got_conf = metrics_block["methods"][name]["confusion"]
        got_scores = metrics_block["methods"][name]["scores"]
        checks.check(f"metrics confusion [{name}]", got_conf == exp["confusion"], f"got {got_conf}")
        for key, val in exp["scores"].items():
            got = got_scores[key]
            ok = (got == val) if isinstance(val, str) else abs(got - val) < 1e-9
            checks.check(f"metrics score {name}.{key}", ok, f"expected {val}, got {got}")
        checks.check(
            f"metrics: Unresolved excluded from N [{name}]",
            got_scores["N"] == 5 and len(metrics_block["methods"][name]["excluded_unresolved"]) == 1,
            f"N={got_scores['N']}, excluded={metrics_block['methods'][name]['excluded_unresolved']}",
        )
    checks.check(
        "metrics: duplicate prediction vectors reported",
        any(sorted(d) == ["all_unknown", "all_unknown_copy"] for d in metrics_block["duplicate_prediction_vectors"]),
        f"{metrics_block['duplicate_prediction_vectors']}",
    )
    checks.check(
        "metrics: U_A kept in the recall denominator (mixed)",
        metrics_block["methods"]["mixed"]["scores"]["recall"] < 1.0,
        "recall must be < 1 when a positive case abstains",
    )

    # --- (f) hash mismatch ----------------------------------------------------- #
    tmp = Path(tempfile.mkdtemp(prefix="rqc1-fixture-"))
    try:
        # the *frozen* mapping: real hash check
        real = harness.load_mapping()
        checks.check(
            "hash check: frozen mapping loads with the recorded sha256",
            real["sha256"] == harness.MAPPING_SHA256 and len(real["mapping"]) == 32,
            f"{real['sha256']}",
        )
        good = tmp / "mapping.md"
        good.write_text((REPO / "notes" / "collector-mapping-30cve.md").read_text(encoding="utf-8"), encoding="utf-8")
        sha = harness.sha256_file(good)
        try:
            harness.load_mapping(good, expected_sha=sha)
            checks.check("hash check: matching mapping hash loads", True, "")
        except harness.HashMismatch as exc:
            checks.check("hash check: matching mapping hash loads", False, str(exc))
        # tampered mapping fails hard
        good.write_text(good.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
        try:
            harness.load_mapping(good, expected_sha=sha)
            checks.check("hash check: tampered mapping fails hard", False, "no exception raised")
        except harness.HashMismatch as exc:
            checks.check("hash check: tampered mapping fails hard", True, str(exc)[:120])
        # wrong block count also fails hard
        short = tmp / "short.md"
        short.write_text("```yaml\nCVE-9000-0001: {}\n```\n", encoding="utf-8")
        try:
            harness.parse_mapping_text(short.read_text(encoding="utf-8"), expected_blocks=harness.N_CVE_SECTIONS_EXPECTED)
            checks.check("hash check: wrong block count fails hard", False, "no exception raised")
        except harness.HashMismatch as exc:
            checks.check("hash check: wrong block count fails hard", True, str(exc)[:120])
        # fixture mapping parses with the same parser (no block count expectation)
        checks.check(
            "same parser used for the fixture mapping",
            len(harness.parse_mapping_text(mapping_doc, expected_blocks=None)) == 19,
            "",
        )

        # snapshot: one-CVE manifest slice of the frozen snapshot, verified then tampered
        snap_src = REPO / "data" / "public-snapshot"
        snap_tmp = tmp / "public-snapshot"
        snap_tmp.mkdir()
        manifest = json.loads((snap_src / "manifest.json").read_text(encoding="utf-8"))
        keep = "CVE-2014-3704"
        sliced = dict(manifest)
        sliced["artifacts"] = {keep: manifest["artifacts"][keep]}
        (snap_tmp / "manifest.json").write_text(json.dumps(sliced, indent=1), encoding="utf-8")
        shutil.copytree(snap_src / keep, snap_tmp / keep)
        try:
            harness.verify_snapshot(snap_tmp)
            checks.check("hash check: clean snapshot slice verifies", True, "")
        except harness.HashMismatch as exc:
            checks.check("hash check: clean snapshot slice verifies", False, str(exc)[:160])
        tampered = snap_tmp / keep / "nvd.json"
        tampered.write_text(tampered.read_text(encoding="utf-8") + "\n ", encoding="utf-8")
        try:
            harness.verify_snapshot(snap_tmp)
            checks.check("hash check: tampered snapshot fails hard", False, "no exception raised")
        except harness.HashMismatch as exc:
            checks.check("hash check: tampered snapshot fails hard", True, str(exc)[:160])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # --- (g) versioncmp unit checks -------------------------------------------- #
    import versioncmp

    unit = [
        ("inclusive start matched", versioncmp.match_range("2.0", {"start_including": "2.0", "end_excluding": "3.0"})[0] is True),
        ("exclusive end rejected", versioncmp.match_range("3.0", {"start_including": "2.0", "end_excluding": "3.0"})[0] is False),
        ("inclusive end matched", versioncmp.match_range("3.0", {"start_including": "2.0", "end_including": "3.0"})[0] is True),
        ("exclusive start rejected", versioncmp.match_range("2.0", {"start_excluding": "2.0", "end_excluding": "3.0"})[0] is False),
        ("exact match", versioncmp.match_range("5.0", {"eq": "5.0", "strict_exact": True})[0] is True),
        ("exact non-match", versioncmp.match_range("5.0.1", {"eq": "5.0", "strict_exact": True})[0] is False),
        ("semver vs lexicographic", versioncmp.cmp_versions("1.10", "1.9") == 1 and versioncmp.cmp_versions("1.10", "1.9", mode="lex") == -1),
        ("prerelease sorts before release", versioncmp.cmp_versions("1.0-rc1", "1.0") == -1),
        ("distro revision scope mismatch -> not comparable", versioncmp.match_range("1.18.0", {"op": "lt", "version": "1.18.0-6ubuntu9"})[0] is None),
        ("line-scoped range", versioncmp.match_range("1.4.3", {"line": "1.4", "end_excluding": "1.4.4"})[0] is True),
        # out_of_scope: without the flag a line mismatch is False (a multi-line range is a
        # complete enumeration); with `out_of_scope: "unknown"` it is None (the source only
        # determines the named line, e.g. CVE-2023-2745).
        ("line mismatch without out_of_scope stays False (complete enumeration)",
         versioncmp.match_range("4.1.37", {"line": "6.2", "end_excluding": "6.2.1"})[0] is False),
        ("line mismatch with out_of_scope=unknown is None, not False (partial-scope advisory)",
         versioncmp.match_range("4.1.37", {"line": "6.2", "end_excluding": "6.2.1", "out_of_scope": "unknown"})[0] is None),
        ("out_of_scope=unknown reason states the line and the Unknown outcome",
         "outside the advisory-defined line 6.2" in versioncmp.match_range(
             "4.1.37", {"line": "6.2", "end_excluding": "6.2.1", "out_of_scope": "unknown"})[1]
         and "Unknown" in versioncmp.match_range(
             "4.1.37", {"line": "6.2", "end_excluding": "6.2.1", "out_of_scope": "unknown"})[1]),
        ("out_of_scope=unknown still matches a version on the named line",
         versioncmp.match_range("6.2.0", {"line": "6.2", "end_excluding": "6.2.1", "out_of_scope": "unknown"})[0] is True),
        ("out_of_scope=unknown still rejects the patched release of the named line",
         versioncmp.match_range("6.2.1", {"line": "6.2", "end_excluding": "6.2.1", "out_of_scope": "unknown"})[0] is False),
        ("out_of_scope=unknown inside a union does not make the union True",
         versioncmp.match_ranges("4.1.37", [{"line": "6.2", "end_excluding": "6.2.1", "out_of_scope": "unknown"}])[0] is None),
        ("zero padding equality", versioncmp.cmp_versions("5.0", "5.0.0") == 0),
        # documents *why* the fusion empty-range guard (review finding 2) is needed:
        # match_ranges() on an empty list reports False, i.e. a fabricated negative.
        ("an empty range list reports False (the reason for the fusion guard)", versioncmp.match_ranges("1.5", [])[0] is False),
    ]
    for name, ok in unit:
        checks.check(f"versioncmp: {name}", ok)

    # --- (h) 2026-10-15 review regressions on the real inputs ------------------- #
    # (h1) finding 1 — the status200 extractor must not claim a predicate the frozen
    #      capture cannot decide.  Same function that produces data/observations.json.
    import build_inputs  # module import only (main() is not called)

    spec200 = dict(regex=r"GET /wp-json/ -> (\d+)", kind="status200", product="WordPress")
    obs200 = build_inputs._observation(
        {"case_id": "status200-fixture"}, {"id": "probe_rest_root"}, "p_rest_reachable", "precondition",
        spec200, "200", "GET /wp-json/ -> 200", "batch3", "## 8711 (WP 4.7.1)")
    checks.check(
        "status200 extractor: status-only capture -> predicate Unknown (finding 1)",
        obs200["value_kind"] == "status200" and obs200["predicate_value"] is None
        and "routes" in obs200["predicate_reason"] and obs200["observed"] is True,
        f"predicate_value={obs200['predicate_value']!r}, reason={obs200['predicate_reason'][:80]!r}",
    )
    obs200_404 = build_inputs._observation(
        {"case_id": "status200-fixture"}, {"id": "probe_rest_root"}, "p_rest_reachable", "precondition",
        spec200, "404", "GET /wp-json/ -> 404", "batch3", "## 8711 (WP 4.7.1)")
    checks.check(
        "status200 extractor: 404 is also Unknown (never a decision from the status alone)",
        obs200_404["predicate_value"] is None,
        f"predicate_value={obs200_404['predicate_value']!r}",
    )

    # (h2) finding 4 — the regenerated advisory_ranges.json encodings
    real_adv = load_json(METHODS / "data" / "advisory_ranges.json")["cves"]
    r28121 = real_adv["CVE-2023-28121"]["ranges"]
    checks.check(
        "regenerated advisory: CVE-2023-28121 is a 9-branch union (not one span)",
        len(r28121) == 9 and all(set(r) == {"start_including", "end_excluding"} for r in r28121),
        f"{r28121}",
    )
    checks.check(
        "regenerated advisory: CVE-2023-28121 — 5.5.1 in range, 5.5.2 (patched mid-branch) out",
        _vc.match_ranges("5.5.1", r28121)[0] is True and _vc.match_ranges("5.5.2", r28121)[0] is False,
        f"5.5.1={_vc.match_ranges('5.5.1', r28121)[0]}, 5.5.2={_vc.match_ranges('5.5.2', r28121)[0]}",
    )
    checks.check(
        "regenerated advisory: CVE-2023-28121 — 5.6.1 in range, 5.6.2 out, 4.8.1 in range, 4.8.2 out",
        _vc.match_ranges("5.6.1", r28121)[0] is True and _vc.match_ranges("5.6.2", r28121)[0] is False
        and _vc.match_ranges("4.8.1", r28121)[0] is True and _vc.match_ranges("4.8.2", r28121)[0] is False,
        "",
    )
    r2745 = real_adv["CVE-2023-2745"]["ranges"]
    checks.check(
        "regenerated advisory: CVE-2023-2745 keeps only the 6.2 line, flagged out_of_scope=unknown (no borrowed 4.1.38 threshold)",
        r2745 == [{"line": "6.2", "end_excluding": "6.2.1", "out_of_scope": "unknown"}]
        and all(b.get("version") != "4.1.38" for b in r2745),
        f"{r2745}",
    )
    checks.check(
        "regenerated advisory: CVE-2023-2745 — 6.2.0 in range, 6.2.1 out, 4.1.37 exactly Unknown (not False / not claimed affected)",
        _vc.match_ranges("6.2.0", r2745)[0] is True and _vc.match_ranges("6.2.1", r2745)[0] is False
        and _vc.match_ranges("4.1.37", r2745)[0] is None,
        f"6.2.0={_vc.match_ranges('6.2.0', r2745)[0]}, 6.2.1={_vc.match_ranges('6.2.1', r2745)[0]}, "
        f"4.1.37={_vc.match_ranges('4.1.37', r2745)[0]!r}",
    )
    # The 6.2-only encoding is *partial scope*: the release post names the fixed 6.2.1 for
    # the 6.2 line while saying the older lines were updated too without stating their fixed
    # versions.  `out_of_scope: "unknown"` therefore makes a non-6.2 observed version
    # mechanically Unknown (the source does not determine it) instead of "outside the
    # advisory line" -> Not Applicable.  No benchmark case observes a non-6.2 version for
    # this CVE (the two cases are 6.2.0 / 6.2.1), so the change has no measured effect here;
    # the behaviour is covered by the synthetic CVE-9000-0013 cases below.

    # (h3) D-034 — the V2 captures lift 4 probes pending -> verified, so they are now
    #      accepted observations extracted from `experiments/methods/captures-v2/`.
    #      The 10924 probe must emit TWO conditions from ONE response (R4).
    real_obs = load_json(METHODS / "data" / "observations.json")
    for cid, ver in (("CVE-2017-1001000__vuln", "4.7.1"), ("CVE-2017-1001000__fixed", "4.7.2")):
        block = real_obs["cases"][cid]
        ob = next((o for o in block["observations"] if o.get("probe_id") == "probe_rest_root"), None)
        un = next((o for o in block["unobserved"] if o.get("probe_id") == "probe_rest_root"), None)
        checks.check(
            f"regenerated observations: {cid} route probe is an accepted 200+routes observation (D-034)",
            ob is not None and ob["condition_id"] == "p_rest_reachable" and ob["predicate_value"] is True
            and ob["value_kind"] == "rest_routes" and ob.get("body_has_routes") is True
            and un is None
            # the /wp-json/ text/html trap must not be the artifact used
            and ob["artifact_ref"].endswith("GET-rest-route-index-SUPPLEMENTARY.txt")
            and next((o["version"] for o in block["observations"] if o.get("value_kind") == "version"), None) == ver,
            f"accepted={ob and {k: ob.get(k) for k in ('condition_id', 'predicate_value', 'value_kind')}}, unobserved={un}",
        )
    # --- 10924: one request -> two mapped conditions, same predicate value (R4) ----
    for cid, expected in (("CVE-2024-10924__9_1_1_1_2fa_on", True),
                          ("CVE-2024-10924__9_1_1_1_2fa_off", False),
                          ("CVE-2024-10924__9_1_2_2fa_on_fixed", True)):
        block = real_obs["cases"][cid]
        twos = [o for o in block["observations"] if o.get("probe_id") == "probe_two_fa_route"]
        by_cond = {o["condition_id"]: o for o in twos}
        checks.check(
            f"regenerated observations: {cid} one probe_two_fa_route response emits BOTH "
            f"p_2fa_enabled and p_skip_onboarding_route = {expected} (R4: 1 request)",
            len(twos) == 2
            and set(by_cond) == {"p_2fa_enabled", "p_skip_onboarding_route"}
            and all(o["predicate_value"] is expected for o in twos)
            and all(o["artifact_ref"] == twos[0]["artifact_ref"] for o in twos)
            and by_cond["p_skip_onboarding_route"].get("shared_response_with") == "probe_two_fa_route"
            and not any(o.get("probe_id") == "probe_two_fa_route" for o in block["unobserved"]),
            f"records={[(o['condition_id'], o['predicate_value']) for o in twos]}, unobserved="
            f"{[o['probe_id'] for o in block['unobserved']]}",
        )
    # --- 3460: readme Stable tag (E5) + registration-form markers ------------------
    for cid, ver in (("CVE-2023-3460__vuln", "2.6.6"), ("CVE-2023-3460__fixed", "2.6.7")):
        block = real_obs["cases"][cid]
        rd = next((o for o in block["observations"] if o.get("probe_id") == "observe_plugin_readme_version"), None)
        fm = next((o for o in block["observations"] if o.get("probe_id") == "probe_um_register_form"), None)
        checks.check(
            f"regenerated observations: {cid} readme Stable tag -> E5 version {ver} (D-034)",
            rd is not None and rd.get("version") == ver and rd["predicate_value"] is True
            and ver in rd["artifact_line"] and "readme" in rd["artifact_ref"],
            f"readme={rd and {k: rd.get(k) for k in ('version', 'predicate_value', 'artifact_line')}}",
        )
        checks.check(
            f"regenerated observations: {cid} registration form -> p_open_registration_form True (D-034)",
            fm is not None and fm["condition_id"] == "p_open_registration_form" and fm["predicate_value"] is True
            and all(fm.get("form_markers", {}).values())
            and not any(o.get("probe_id") == "probe_um_register_form" for o in block["unobserved"]),
            f"form={fm and {k: fm.get(k) for k in ('predicate_value', 'form_markers')}}",
        )
    # The fixed-state 3460 artifact must be the *superseding* re-capture (aligned fixture),
    # not the STALE pre-fix `?page_id=12` file whose form id is 6.
    fixed_form = next(o for o in real_obs["cases"]["CVE-2023-3460__fixed"]["observations"]
                      if o.get("probe_id") == "probe_um_register_form")
    checks.check(
        "regenerated observations: 3460 fixed state uses the aligned page_id6 re-capture (not the STALE page_id12 file)",
        fixed_form["artifact_ref"].endswith("8831-um267-GET-page_id6-AS-SPECIFIED.txt"),
        f"{fixed_form['artifact_ref']}",
    )
    checks.check(
        "regenerated observations: build counts (D-042: 56->62 requests, 59->65 records, 3 shared-response "
        "extractions, 78->72 G7)",
        real_obs["counts"]["verified_probe_requests"] == 62
        and real_obs["counts"]["accepted_observations"] == 65
        and real_obs["counts"]["extra_condition_extractions"] == 3
        and real_obs["counts"]["unobserved_entries"] == 72,
        f"{real_obs['counts']}",
    )
    # --- V2 extractor unit checks (mutation-sensitive: a reverted kind breaks these) --
    def _obs(kind, value, body, regex):
        return build_inputs._observation(
            {"case_id": "v2-extractor-fixture"}, {"id": "probe_x"}, "p_x", "precondition",
            {"regex": regex, "kind": kind, "product": "ultimate-member"}, value,
            f"HTTP/2 000 fixture line {value}", "pilot", None, body)

    rr_true = _obs("rest_routes", "200", '{"namespaces":["wp/v2"],"routes":{"\\/wp\\/v2":{}}}', r"HTTP/1\.[01]\s+(\d{3})")
    rr_false = _obs("rest_routes", "200", "<html>front page fallback, no REST index</html>", r"HTTP/1\.[01]\s+(\d{3})")
    rr_404 = _obs("rest_routes", "404", '{"code":"rest_no_route"}', r"HTTP/1\.[01]\s+(\d{3})")
    checks.check(
        "V2 extractor: rest_routes — 200+routes True; 200 without routes False; 404 Unknown",
        rr_true["predicate_value"] is True and rr_false["predicate_value"] is False
        and rr_404["predicate_value"] is None,
        f"200+routes={rr_true['predicate_value']}, 200-plain={rr_false['predicate_value']}, 404={rr_404['predicate_value']}",
    )
    rt_400 = _obs("rest_route_presence", "400", '{"code":"rest_missing_callback_param"}', r"HTTP/1\.[01]\s+(\d{3})")
    rt_404 = _obs("rest_route_presence", "404", '{"code":"rest_no_route"}', r"HTTP/1\.[01]\s+(\d{3})")
    rt_200 = _obs("rest_route_presence", "200", "<html>front page</html>", r"HTTP/1\.[01]\s+(\d{3})")
    checks.check(
        "V2 extractor: rest_route_presence — 400 rest_missing_callback_param True; 404 rest_no_route False; 200 Unknown",
        rt_400["predicate_value"] is True and rt_404["predicate_value"] is False
        and rt_200["predicate_value"] is None,
        f"400={rt_400['predicate_value']}, 404={rt_404['predicate_value']}, 200={rt_200['predicate_value']}",
    )
    fm_true = _obs("form_markers", "200", '<form class="um-form">user_login-7 <input name="_wpnonce">', r"HTTP/1\.[01]\s+(\d{3})")
    fm_false = _obs("form_markers", "200", '<form class="um-form">user_login-6 <input name="_wpnonce">', r"HTTP/1\.[01]\s+(\d{3})")
    fm_404 = _obs("form_markers", "404", "not found", r"HTTP/1\.[01]\s+(\d{3})")
    checks.check(
        "V2 extractor: form_markers — 200 + um-form + user_login-7 + _wpnonce True; wrong form id False; 404 Unknown",
        fm_true["predicate_value"] is True and fm_false["predicate_value"] is False
        and fm_404["predicate_value"] is None,
        f"aligned={fm_true['predicate_value']}, page_id12={fm_false['predicate_value']}, 404={fm_404['predicate_value']}",
    )
    # shared-response record helper (the 10924 two-predicate fix) — mutation-sensitive
    shared = build_inputs._shared_extraction(rt_400, "p_skip_onboarding_route", "precondition")
    checks.check(
        "V2 extractor: _shared_extraction copies artifact provenance, retargets the condition (R4)",
        shared["condition_id"] == "p_skip_onboarding_route" and shared["predicate_value"] is True
        and shared["artifact_ref"] == rt_400["artifact_ref"] and shared["shared_response_with"] == "probe_x"
        and "R4" in shared["predicate_reason"],
        f"{ {k: shared.get(k) for k in ('condition_id', 'predicate_value', 'shared_response_with')} }",
    )
    # the real-data types/statuses: v2 probes are `verified`, and the D-033 requests are recorded
    real_mapping = harness.load_mapping()["mapping"]
    probes = {p["id"]: p for p in ((real_mapping["CVE-2017-1001000"].get("method") or {}).get("probes") or [])}
    checks.check(
        "regenerated observations: the three V2 probes are `verified` in the frozen mapping with the D-033 requests",
        probes["probe_rest_root"]["validation"]["status"] == "verified"
        and probes["probe_rest_root"]["request"]["path"] == "/?rest_route=/"
        and (lambda p: p["validation"]["status"] == "verified"
             and p["request"]["path"] == "/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding"
             and p["request"]["method"] == "POST")(
            {p["id"]: p for p in ((real_mapping["CVE-2024-10924"].get("method") or {}).get("probes") or [])}["probe_two_fa_route"])
        and all(p["validation"]["status"] == "verified" for p in (real_mapping["CVE-2023-3460"]["method"]["probes"])),
        "probe statuses/requests read from the frozen mapping",
    )

    # --- (h5) top-up 2026-10-17: mapping rulings, 2nd snapshot cohort, JSON advisory --
    real_mapping = harness.load_mapping()["mapping"]
    checks.check(
        "top-up mapping: CVE-2023-23752 path = [p_config_object_readable] only (subsumed conditions out)",
        [p["all_of"] for p in real_mapping["CVE-2023-23752"]["reference"]["paths"]] == [["p_config_object_readable"]]
        and "p_webservices_config_enabled" not in json.dumps(real_mapping["CVE-2023-23752"]["reference"]["paths"])
        and "p_api_entry_reachable" not in json.dumps(real_mapping["CVE-2023-23752"]["reference"]["paths"]),
        f"{real_mapping['CVE-2023-23752']['reference']['paths']}",
    )
    checks.check(
        "top-up mapping: CVE-2023-6553 path = [p_plugin_files_present]; activation/filter wrapper documented only",
        [p["all_of"] for p in real_mapping["CVE-2023-6553"]["reference"]["paths"]] == [["p_plugin_files_present"]]
        and "p_php_filter_wrapper" not in json.dumps(real_mapping["CVE-2023-6553"]["reference"]["paths"])
        and "p_plugin_active" not in json.dumps(real_mapping["CVE-2023-6553"]["reference"]["paths"])
        and real_mapping["CVE-2023-6553"]["reference"]["conditions"]["p_php_filter_wrapper"]["kind"] == "build",
        f"{real_mapping['CVE-2023-6553']['reference']['paths']}",
    )
    probe_6553 = {p["id"]: p for p in real_mapping["CVE-2023-6553"]["method"]["probes"]}
    checks.check(
        "top-up mapping: 6553 reachability probe is one-sided (no false_when) and benign (no filter chain)",
        "false_when" not in probe_6553["probe_direct_file_reachable"]["interpret"]
        and "php://filter" not in json.dumps(probe_6553["probe_direct_file_reachable"]["request"])
        and "0 byte" in probe_6553["probe_direct_file_reachable"]["interpret"]["true_when"],
        f"{probe_6553['probe_direct_file_reachable']['interpret'].keys()}",
    )
    # both snapshot cohorts verified and merged (no CVE in two cohorts)
    snap = harness.load_snapshot()
    checks.check(
        "top-up snapshot: both cohorts verified (rc 0), merged n_cves=32, cohort tagged per CVE",
        snap["n_cves"] == 32
        and [c["snapshot_date"] for c in snap["cohorts"]] == ["2026-10-11", "2026-10-17"]
        and all(c["verification"]["returncode"] == 0 for c in snap["cohorts"])
        and snap["snapshot"]["CVE-2023-6553"]["_cohort_dir"] == "data/public-snapshot-2026-10-17"
        and snap["snapshot"]["CVE-2014-3704"]["_cohort_dir"] == "data/public-snapshot",
        f"n_cves={snap['n_cves']}, cohorts={[c['snapshot_date'] for c in snap['cohorts']]}",
    )
    # advisory: vendor HTML for 23752, CVE.org CNA JSON for 6553 (ruling #8)
    r23752 = real_adv["CVE-2023-23752"]["ranges"]
    checks.check(
        "top-up advisory: CVE-2023-23752 = 4.0.0-4.2.7 from the vendor page (4.2.7 in, 4.2.8 out)",
        r23752 == [{"start_including": "4.0.0", "end_including": "4.2.7"}]
        and _vc.match_ranges("4.2.7", r23752)[0] is True and _vc.match_ranges("4.2.8", r23752)[0] is False
        and real_adv["CVE-2023-23752"]["artifact"].startswith("data/public-snapshot-2026-10-17/"),
        f"{r23752}",
    )
    adv6553 = real_adv["CVE-2023-6553"]
    checks.check(
        "top-up advisory: CVE-2023-6553 parsed from the CVE.org CNA JSON (<=1.3.7; 1.3.8 out) + fixed-version provenance",
        adv6553["extraction_kind"] == "cna_affected_versions_json"
        and adv6553["ranges"] == [{"start_including": "0", "end_including": "1.3.7"}]
        and _vc.match_ranges("1.3.7", adv6553["ranges"])[0] is True
        and _vc.match_ranges("1.3.8", adv6553["ranges"])[0] is False
        and adv6553["fixed_version_provenance"]["fixed_version"] == "1.3.8"
        and adv6553["artifact"].endswith("CVE-2023-6553/advisory-fallback.json"),
        f"{adv6553['ranges']}, kind={adv6553['extraction_kind']}",
    )
    # JSON branch unit checks (mutation-sensitive: a missing `lessThanOrEqual` branch fails them)
    with tempfile.TemporaryDirectory() as td:
        synth = Path(td) / "cna.json"
        synth.write_text(json.dumps({
            "cveMetadata": {"cveId": "CVE-9000-0099"},
            "containers": {"cna": {"title": "Synthetic <= 1.3.7",
                                   "affected": [{"versions": [
                                       {"version": "0", "status": "affected", "lessThanOrEqual": "1.3.7",
                                        "versionType": "semver"},
                                       {"version": "1.3.8", "status": "unaffected"}]}]}},
        }), encoding="utf-8")
        got = build_inputs.cna_affected_from_json(synth, "CVE-9000-0099")
        checks.check(
            "cna_affected_from_json: lessThanOrEqual -> inclusive upper bound; unaffected entries ignored",
            got["ranges"] == [{"start_including": "0", "end_including": "1.3.7"}]
            and len(got["literals"]) == 1 and got["literals"][0]["status"] == "affected",
            f"{got['ranges']}",
        )
        none = Path(td) / "none.json"
        none.write_text(json.dumps({
            "cveMetadata": {"cveId": "CVE-9000-0099"},
            "containers": {"cna": {"affected": [{"versions": [{"version": "1.0", "status": "unaffected"}]}]}},
        }), encoding="utf-8")
        raised = False
        try:
            build_inputs.cna_affected_from_json(none, "CVE-9000-0099")
        except SystemExit:
            raised = True
        checks.check("cna_affected_from_json: no affected range -> hard failure (never a guessed range)", raised, "")
    # observations for the 5 top-up cases
    jl427 = real_obs["cases"]["CVE-2023-23752__4_2_7_default"]
    v427 = next(o for o in jl427["observations"] if o["probe_id"] == "observe_joomla_version")
    c427 = next(o for o in jl427["observations"] if o["probe_id"] == "probe_config_application_public")
    checks.check(
        "top-up observations: Joomla 4.2.7 -> E5 4.2.7 + disclosure True (JConfig keys; secret keys recorded, not required)",
        v427["version"] == "4.2.7" and v427["predicate_value"] is True
        and c427["predicate_value"] is True and all(c427["jconfig_min_keys"].values())
        and c427["jconfig_secret_keys_present"]["password"] is True
        and "canary" not in json.dumps(c427.get("extraction_rule", "")) and not jl427["unobserved"],
        f"v={v427['version']}, c={c427['predicate_value']}, keys={c427.get('jconfig_min_keys')}",
    )
    jl428 = real_obs["cases"]["CVE-2023-23752__4_2_8_default_fixed"]
    v428 = next(o for o in jl428["observations"] if o["probe_id"] == "observe_joomla_version")
    c428 = next(o for o in jl428["observations"] if o["probe_id"] == "probe_config_application_public")
    checks.check(
        "top-up observations: Joomla 4.2.8 -> E5 4.2.8 + disclosure False (401 application-level envelope)",
        v428["version"] == "4.2.8" and c428["predicate_value"] is False and not jl428["unobserved"],
        f"v={v428['version']}, c={c428['predicate_value']}",
    )
    for cid, ver in (("CVE-2023-6553__1_3_7_active", "1.3.7"),
                     ("CVE-2023-6553__1_3_7_inactive", "1.3.7"),
                     ("CVE-2023-6553__1_3_8_active_fixed", "1.3.8")):
        block = real_obs["cases"][cid]
        rd = next(o for o in block["observations"] if o["probe_id"] == "observe_plugin_readme_version")
        fr = next(o for o in block["observations"] if o["probe_id"] == "probe_direct_file_reachable")
        checks.check(
            f"top-up observations: {cid} -> readme Stable tag {ver} + reachability True (HTTP 200, 0-byte body)",
            rd["version"] == ver and rd["predicate_value"] is True
            and fr["predicate_value"] is True and fr.get("response_bytes") == 0
            and not block["unobserved"],
            f"readme={rd['version']}, reachable={fr['predicate_value']}, bytes={fr.get('response_bytes')}",
        )
    checks.check(
        "top-up observations: the 1.3.7 inactive readme reuse is declared (artifact_state_note), not a second capture",
        "artifact_state_note" in next(o for o in real_obs["cases"]["CVE-2023-6553__1_3_7_inactive"]["observations"]
                                      if o["probe_id"] == "observe_plugin_readme_version"),
        "",
    )
    # end-to-end: the 5 top-up cases are decidable, in the direction the labels imply
    real_cases = load_json(METHODS / "data" / "cases.json")["cases"]
    real_patch = harness.load_patch_ranges()["cves"]
    real_ctx = harness.build_context(real_mapping, snap["snapshot"], real_adv, real_obs["cases"], real_cases, real_patch)
    topup_cases = [c for c in real_cases if c["cve_id"] in ("CVE-2023-23752", "CVE-2023-6553")]
    preds = {c["case_id"]: {m: harness.methods_mod.run_method(m, harness.case_view(c), real_ctx)["prediction"]
                            for m in harness.methods_mod.METHODS}
             for c in topup_cases}
    for cid, expected_fusion, lvl1, adv_l1, obs_l2 in (
            ("CVE-2023-23752__4_2_7_default", "Applicable", "Applicable", "Applicable", "Applicable"),
            ("CVE-2023-23752__4_2_8_default_fixed", "Not Applicable", "Not Applicable", "Not Applicable", "Not Applicable"),
            ("CVE-2023-6553__1_3_7_active", "Applicable", "Applicable", "Applicable", "Applicable"),
            ("CVE-2023-6553__1_3_7_inactive", "Applicable", "Applicable", "Applicable", "Applicable"),
            ("CVE-2023-6553__1_3_8_active_fixed", "Not Applicable", "Not Applicable", "Not Applicable", "Not Applicable")):
        p = preds[cid]
        checks.check(
            f"top-up predictions: {cid} fusion={expected_fusion}, level-1={lvl1}, "
            f"advisory_only={adv_l1} (D-046 level 1), advisory_observed={obs_l2}",
            p["fusion"] == expected_fusion
            and p["cpe_only"] == lvl1
            and p["advisory_only"] == adv_l1
            and p["advisory_observed"] == obs_l2,
            f"{p}",
        )

    # --- (h6) V4 phase-1 2026-10-25 (D-042): 3 probes promoted from captures-v4/ -----
    # Extractor unit checks (mutation-sensitive: a reverted kind/status set breaks them).
    fr_500 = _obs("fixture_route_exists", "500", "<p>There has been a critical error on this website.</p>", r"HTTP/1\.[01]\s+(\d{3})")
    fr_200 = _obs("fixture_route_exists", "200", '{"data":{"x":1}}', r"HTTP/1\.[01]\s+(\d{3})")
    fr_400 = _obs("fixture_route_exists", "400", "0", r"HTTP/1\.[01]\s+(\d{3})")
    fr_403 = _obs("fixture_route_exists", "403", "forbidden", r"HTTP/1\.[01]\s+(\d{3})")
    checks.check(
        "D-042 extractor: fixture_route_exists — 500 (fixture fatal) and 200 True; 400 action-not-found and bare 403 "
        "must NOT fire (Unknown, mapping has no safe false_when)",
        fr_500["predicate_value"] is True and fr_200["predicate_value"] is True
        and fr_400["predicate_value"] is None and fr_403["predicate_value"] is None,
        f"500={fr_500['predicate_value']}, 200={fr_200['predicate_value']}, "
        f"400={fr_400['predicate_value']}, 403={fr_403['predicate_value']}",
    )
    rd_301 = _obs("redirect_off_login", "301", "X-Redirect-By: WordPress\r\nLocation: http://127.0.0.1:8830/-/-/-/-/\r\n\r\n",
                  r"HTTP/1\.[01]\s+(\d{3})")
    rd_302 = _obs("redirect_off_login", "302", "Location: http://127.0.0.1:8830/rqsecret\r\n\r\n", r"HTTP/1\.[01]\s+(\d{3})")
    rd_login = _obs("redirect_off_login", "301", "Location: http://127.0.0.1:8830/wp-login.php\r\n\r\n", r"HTTP/1\.[01]\s+(\d{3})")
    rd_200 = _obs("redirect_off_login", "200", "<form id='loginform'></form>", r"HTTP/1\.[01]\s+(\d{3})")
    rd_307 = _obs("redirect_off_login", "307", "Location: http://127.0.0.1:8830/-/-/\r\n\r\n", r"HTTP/1\.[01]\s+(\d{3})")
    checks.check(
        "D-042 extractor: redirect_off_login — 301 (observed) and 302 both True when Location is not /wp-login.php; "
        "a redirect to /wp-login.php, a 200 form and an unlisted 3xx stay Unknown",
        rd_301["predicate_value"] is True and rd_302["predicate_value"] is True
        and rd_login["predicate_value"] is None and rd_200["predicate_value"] is None
        and rd_307["predicate_value"] is None,
        f"301={rd_301['predicate_value']}, 302={rd_302['predicate_value']}, login-redirect={rd_login['predicate_value']}, "
        f"200={rd_200['predicate_value']}, 307={rd_307['predicate_value']}",
    )
    # Mapping + real-data observations for the three promoted probes.
    m24917 = {p["id"]: p for p in real_mapping["CVE-2021-24917"]["method"]["probes"]}
    m21661 = {p["id"]: p for p in real_mapping["CVE-2022-21661"]["method"]["probes"]}
    m10692 = {p["id"]: p for p in real_mapping["CVE-2019-10692"]["method"]["probes"]}
    checks.check(
        "D-042 mapping: 21661 fixture route + 24917 readme + 24917 redirect are `verified` with captures-v4 refs; "
        "24917 true_when widened 302 -> '3xx (301/302)'; 10692 stays deferred/pending",
        m21661["probe_fixture_route"]["validation"]["status"] == "verified"
        and all("captures-v4/" in r for r in m21661["probe_fixture_route"]["validation"]["artifact_refs"])
        and all(m24917[p]["validation"]["status"] == "verified" for p in
                ("observe_plugin_readme_version", "probe_secret_login_redirect"))
        and all("captures-v4/" in r for p in ("observe_plugin_readme_version", "probe_secret_login_redirect")
                for r in m24917[p]["validation"]["artifact_refs"])
        and "3xx" in m24917["probe_secret_login_redirect"]["interpret"]["true_when"]
        and "(301/302)" in m24917["probe_secret_login_redirect"]["interpret"]["true_when"]
        and all(m10692[p]["validation"]["status"] == "pending" for p in m10692),
        f"10692={ {p: m10692[p]['validation']['status'] for p in m10692} }",
    )
    for cid, route_expected in (("CVE-2022-21661__vuln", True), ("CVE-2022-21661__fixed", True)):
        blk = real_obs["cases"][cid]
        fr = next((o for o in blk["observations"] if o["probe_id"] == "probe_fixture_route"), None)
        checks.check(
            f"D-042 observations: {cid} fixture route -> p_fixture_route_unauth {route_expected} "
            f"(HTTP 500 = route registered, both builds)",
            fr is not None and fr["predicate_value"] is route_expected
            and fr["artifact_ref"].startswith("experiments/methods/captures-v4/")
            and not any(u["probe_id"] == "probe_fixture_route" for u in blk["unobserved"]),
            f"{fr and {k: fr.get(k) for k in ('predicate_value', 'artifact_line')}}",
        )
    for cid, ver in (("CVE-2021-24917__vuln", "1.9"), ("CVE-2021-24917__fixed", "1.9.1")):
        blk = real_obs["cases"][cid]
        rd = next((o for o in blk["observations"] if o["probe_id"] == "observe_plugin_readme_version"), None)
        rj = next((o for o in blk["observations"] if o["probe_id"] == "probe_secret_login_redirect"), None)
        checks.check(
            f"D-042 observations: {cid} readme Stable tag {ver} -> E5 + redirect 301 off /wp-login.php -> "
            f"p_secret_login_configured True",
            rd is not None and rd["version"] == ver and rd["predicate_value"] is True
            and rj is not None and rj["predicate_value"] is True
            and (rj.get("location") or "").endswith("/-/-/-/-/-/-/-/-/-/-/")
            and "/wp-login.php" not in (rj.get("location") or "")
            and not any(u["probe_id"] in ("observe_plugin_readme_version", "probe_secret_login_redirect")
                        for u in blk["unobserved"]),
            f"readme={rd and rd['version']}, redirect={rj and {k: rj.get(k) for k in ('predicate_value', 'location')}}",
        )
    # End-to-end: the four D-042 cells move exactly as the amendment predicts (no FP).
    d042_cases = [c for c in real_cases if c["cve_id"] in ("CVE-2022-21661", "CVE-2021-24917")]
    preds_d042 = {c["case_id"]: {m: harness.methods_mod.run_method(m, harness.case_view(c), real_ctx)["prediction"]
                                 for m in harness.methods_mod.METHODS}
                  for c in d042_cases}
    for cid, fusion_expected, lvl1, adv_l1, obs_l2 in (
            ("CVE-2022-21661__vuln", "Applicable", "Applicable", "Applicable", "Applicable"),
            ("CVE-2022-21661__fixed", "Not Applicable", "Not Applicable", "Not Applicable", "Not Applicable"),
            ("CVE-2021-24917__vuln", "Applicable", "Applicable", "Applicable", "Applicable"),
            ("CVE-2021-24917__fixed", "Not Applicable", "Not Applicable", "Not Applicable", "Not Applicable")):
        p = preds_d042[cid]
        checks.check(
            f"D-042 predictions: {cid} fusion={fusion_expected}, level-1={lvl1}, "
            f"advisory_only={adv_l1} (D-046 level 1), advisory_observed={obs_l2}",
            p["fusion"] == fusion_expected
            and p["cpe_only"] == lvl1
            and p["advisory_only"] == adv_l1
            and p["advisory_observed"] == obs_l2,
            f"{p}",
        )

    # --- (h7) D-048 (2026-10-27): patch coverage expanded 18 -> 32 ------------- #
    # Data level: the frozen patch input resolves every benchmark CVE and keeps the two
    # provenance kinds apart (D-048: advisory_named vs release_diff_located).
    d048_cves = ("CVE-2014-3704", "CVE-2017-1001000", "CVE-2019-6340", "CVE-2019-6341",
                 "CVE-2019-8942", "CVE-2020-13671", "CVE-2021-23017", "CVE-2021-24917",
                 "CVE-2021-29447", "CVE-2023-23752", "CVE-2023-28121", "CVE-2023-3460",
                 "CVE-2023-5798", "CVE-2024-28000")
    pv_cov = harness.load_patch_ranges()["coverage"]
    checks.check(
        "D-048 coverage: patch_ranges resolves 32/32 CVEs (18 advisory_named + 14 release_diff_located), 0 no_fix_commit",
        pv_cov["n_cves"] == 32 and pv_cov["resolved"] == 32 and pv_cov["no_fix_commit"] == 0
        and pv_cov["by_provenance"] == {"advisory_named": 18, "release_diff_located": 14},
        json.dumps(pv_cov),
    )
    bad_d048 = [c for c in d048_cves
                if real_patch[c]["status"] != "resolved"
                or real_patch[c]["provenance_kind"] != "release_diff_located"
                or not real_patch[c]["fix_commit"]
                or not str(real_patch[c]["fix_commit_source"]).startswith("http")
                or not real_patch[c]["trace_method"]
                or not real_patch[c]["ranges"]]
    checks.check(
        "D-048 provenance: the 14 release-diff-located CVEs carry fix_commit + a public source URL + "
        "trace_method + ranges, and every pre-existing entry stays provenance_kind='advisory_named'",
        not bad_d048
        and all(real_patch[c]["provenance_kind"] == "advisory_named"
                for c in real_patch if c not in d048_cves),
        f"bad={bad_d048}",
    )
    # End-to-end: only the cells whose version E5 observes can be decided by the new
    # ranges; the level-2 methods keep abstaining (P_i) and fusion keeps its precedence.
    d048_cases = [c for c in real_cases if c["cve_id"] in d048_cves]
    preds_d048 = {c["case_id"]: {m: harness.methods_mod.run_method(m, harness.case_view(c), real_ctx)
                                 for m in harness.methods_mod.METHODS}
                  for c in d048_cases}
    patch_expected = {
        "CVE-2017-1001000__vuln": "Applicable",
        "CVE-2017-1001000__fixed": "Not Applicable",
        "CVE-2019-8942__vuln": "Applicable",
        # 4.9.9 / 5.0.1 two-line trace: the covered line decides in-range, but the union
        # is not decidable for the out-of-line branch -> Unknown (documented behaviour).
        "CVE-2019-8942__fixed": "Unknown",
        "CVE-2021-24917__vuln": "Applicable",
        "CVE-2021-24917__fixed": "Not Applicable",
        "CVE-2021-29447__vuln": "Applicable",
        "CVE-2021-29447__fixed": "Not Applicable",
        "CVE-2023-3460__vuln": "Applicable",
        "CVE-2023-3460__fixed": "Not Applicable",
        "CVE-2023-23752__4_2_7_default": "Applicable",
        "CVE-2023-23752__4_2_8_default_fixed": "Not Applicable",
        # no accepted version observation at Arm U -> still Unknown (not a patch gap)
        "CVE-2014-3704__vuln": "Unknown", "CVE-2014-3704__fixed": "Unknown",
        "CVE-2019-6340__rest_on_869": "Unknown", "CVE-2019-6340__rest_off_jsonapi_on_869": "Unknown",
        "CVE-2019-6340__both_off_869": "Unknown", "CVE-2019-6340__rest_on_8610_fixed": "Unknown",
        "CVE-2020-13671__config_off": "Unknown", "CVE-2020-13671__config_on_vuln": "Unknown",
        "CVE-2020-13671__config_on_fixed": "Unknown",
        # distro build outside both upstream nginx lines -> Unknown, never "outside the range"
        "CVE-2021-23017__backport_na_a": "Unknown",
        "CVE-2023-28121__vuln": "Unknown", "CVE-2023-28121__fixed": "Unknown",
        "CVE-2023-5798__vuln": "Unknown", "CVE-2023-5798__fixed": "Unknown",
        "CVE-2024-28000__vuln": "Unknown", "CVE-2024-28000__fixed": "Unknown",
    }
    wrong = {cid: (patch_expected[cid], preds_d048[cid]["patch_only"]["prediction"])
             for cid in patch_expected if preds_d048[cid]["patch_only"]["prediction"] != patch_expected[cid]}
    checks.check(
        "D-048 predictions: patch_only gains exactly the 11 observable cells (6 Applicable / 5 Not Applicable); "
        "the 15 unobservable cases and the multi-line 8942 fixed case stay Unknown (no cell forced)",
        not wrong and len(patch_expected) == len(d048_cases) - 1,
        f"wrong={wrong}",
    )
    kinds = {cid: rec["patch_only"]["provenance"].get("provenance_kind")
             for cid, rec in preds_d048.items() if cid != "CVE-2019-6341__unresolved"}
    checks.check(
        "D-048 patch_only provenance carries provenance_kind (release_diff_located for all 14 new traces)",
        kinds and all(k == "release_diff_located" for k in kinds.values()),
        json.dumps(sorted(set(kinds.values()))),
    )
    # The level-2 pair must not move on these cells: advisory_observed has no patch
    # channel, and fusion still abstains on P_i / follows the same precedence.
    l2_expected = {
        "CVE-2017-1001000__vuln": ("Applicable", "Applicable"),
        "CVE-2017-1001000__fixed": ("Not Applicable", "Not Applicable"),
        "CVE-2019-8942__vuln": ("Unknown", "Unknown"),
        "CVE-2019-8942__fixed": ("Not Applicable", "Unknown"),
        "CVE-2021-24917__vuln": ("Applicable", "Applicable"),
        "CVE-2021-24917__fixed": ("Not Applicable", "Not Applicable"),
        "CVE-2021-29447__vuln": ("Unknown", "Unknown"),
        "CVE-2021-29447__fixed": ("Not Applicable", "Not Applicable"),
        "CVE-2023-3460__vuln": ("Applicable", "Applicable"),
        "CVE-2023-3460__fixed": ("Not Applicable", "Not Applicable"),
        "CVE-2023-23752__4_2_7_default": ("Applicable", "Applicable"),
        "CVE-2023-23752__4_2_8_default_fixed": ("Not Applicable", "Not Applicable"),
    }
    wrong_l2 = {cid: (exp, (preds_d048[cid]["fusion"]["prediction"],
                            preds_d048[cid]["advisory_observed"]["prediction"]))
                for cid, exp in l2_expected.items()
                if (preds_d048[cid]["fusion"]["prediction"],
                    preds_d048[cid]["advisory_observed"]["prediction"]) != exp}
    checks.check(
        "D-048: fusion / advisory_observed do not move — fusion abstains on P_i (8942 vuln) and falls to the "
        "cpe channel where the patch union is undecidable (8942 fixed), precedence unchanged",
        not wrong_l2, f"wrong={wrong_l2}",
    )
    v8942 = preds_d048["CVE-2019-8942__vuln"]["fusion"]["evidence"]["tier2_source_verdicts"]
    checks.check(
        "D-048 fusion channel: CVE-2019-8942 (advisory null) now takes B from the PATCH channel (chosen='patch', "
        "B=True) but still abstains on the unobserved preconditions -> Unknown (no new definite answer)",
        v8942.get("chosen") == "patch" and v8942.get("patch") is True
        and preds_d048["CVE-2019-8942__vuln"]["fusion"]["evidence"]["B"] is True
        and preds_d048["CVE-2019-8942__vuln"]["fusion"]["prediction"] == "Unknown",
        f"chosen={v8942.get('chosen')}, patch={v8942.get('patch')}",
    )

    # --- (i) D-044 step 3 / D-046: `nuclei_only`, the real-scanner baseline --------- #
    # The five expectations of the synthetic CVE-9000-0020 block already assert the
    # decision rule; below are the structural properties the rule must keep.
    not_na = [r["case_id"] for r in records if r["method"] == "nuclei_only" and r["prediction"] == "Not Applicable"]
    checks.check(
        "nuclei_only never emits 'Not Applicable' on any fixture case (scanner silence is not a safe verdict)",
        not not_na, f"not-applicable cases={not_na}",
    )
    scan_only_cases = [c["case_id"] for c in cases if c["cve_id"] == "CVE-9000-0020"]
    other_methods = [m for m in harness.methods_mod.METHODS if m != "nuclei_only"]
    foreign = {m: [cid for cid in scan_only_cases if per_method[m][cid] != "Unknown"] for m in other_methods}
    checks.check(
        "nuclei_only's verdict cannot come from the other channels: on the scanner-only CVE every B/P_i method abstains "
        "(pending probe, no captures) while nuclei_only decides",
        all(not v for v in foreign.values())
        and per_method["nuclei_only"][scan_only_cases[0]] == "Applicable"
        and all(per_method["nuclei_only"][cid] == "Unknown" for cid in scan_only_cases[1:]),
        f"other={foreign}, nuclei={ {cid: per_method['nuclei_only'][cid] for cid in scan_only_cases} }",
    )
    prov_problems = []
    for c in cases:
        r = rec[(c["case_id"], "nuclei_only")]
        p = r["provenance"]
        if not {"template_ids", "template_type", "artifact_ref", "scan_status", "matched", "scanner"} <= set(p):
            prov_problems.append((c["case_id"], "missing provenance keys"))
        if r["prediction"] == "Applicable" and not (p["matched"] and p["template_ids"] and p["artifact_ref"]):
            prov_problems.append((c["case_id"], "Applicable without a matched template/artifact"))
        if r["prediction"] == "Unknown" and p["matched"]:
            prov_problems.append((c["case_id"], "Unknown while matched"))
        if not r["reasons"]:
            prov_problems.append((c["case_id"], "no reasons"))
    checks.check(
        "nuclei_only carries template_ids / template_type / artifact_ref / scan_status provenance on every record, "
        "and Applicable <=> matched",
        not prov_problems, f"{prov_problems}",
    )
    # the negative branches are distinguishable in the record (auditable abstention)
    reasons_by_case = {cid: " ".join(rec[(cid, "nuclei_only")]["reasons"]) for cid in scan_only_cases}
    checks.check(
        "nuclei_only's Unknown reasons distinguish no-match / withheld template / no template / no record",
        "no nuclei match (scanned)" in reasons_by_case["CVE-9000-0020__f_nuclei_silent"]
        and "not_run_exploit_shape" in reasons_by_case["CVE-9000-0020__f_nuclei_not_run"]
        and "not_scanned_no_template" in reasons_by_case["CVE-9000-0020__f_nuclei_no_template"]
        and "no nuclei scan record" in reasons_by_case["CVE-9000-0020__f_nuclei_missing"],
        json.dumps(reasons_by_case)[:400],
    )
    # real frozen input: hash-pinned, complete, and rule-consistent
    real_nuclei = harness.load_nuclei_scan()
    checks.check(
        "nuclei scan input: the frozen data/nuclei_scan.json loads with the recorded sha256",
        real_nuclei["sha256"] == harness.NUCLEI_SCAN_SHA256 and len(real_nuclei["cases"]) == 70,
        f"{real_nuclei['sha256'][:16]}…, n={len(real_nuclei['cases'])}",
    )
    real_cases_doc = load_json(METHODS / "data" / "cases.json")
    real_cov = harness.check_nuclei_coverage(real_cases_doc["cases"], real_nuclei["cases"])
    checks.check(
        "nuclei scan input: exactly one record per benchmark case (70/70, no gap, no extra)",
        not real_cov["missing"] and not real_cov["extra"] and real_cov["n_scan_records"] == 70,
        json.dumps(real_cov),
    )
    cov = real_nuclei["coverage"]
    checks.check(
        "nuclei coverage block is self-consistent (with+without = 32; runnable+withheld = with_template)",
        cov["n_cves_with_template"] + cov["n_cves_without_template"] == cov["n_cves"] == 32
        and cov["n_cves_runnable"] + cov["n_cves_not_run_exploit_shape"] == cov["n_cves_with_template"]
        and cov["template_type_counts"]["payload"] == cov["n_cves_with_template"],
        json.dumps(cov),
    )
    tpl_cov_doc = load_json(METHODS / "nuclei" / "template_coverage.json")
    bad_sha = [c for c, v in tpl_cov_doc["cves"].items()
               if v["template_artifact"] and harness.sha256_file(REPO / v["template_artifact"]) != v["template_sha256"]]
    checks.check(
        "nuclei templates: every frozen template copy still matches its recorded sha256 (19 files)",
        not bad_sha and tpl_cov_doc["n_templates_frozen"] == 19,
        f"bad={bad_sha}, n={tpl_cov_doc['n_templates_frozen']}",
    )
    # rule self-consistency on the real data: #Applicable == #matched (not a hardcoded number)
    real_ctx = harness.build_context(harness.load_mapping()["mapping"], snap["snapshot"], real_adv, real_obs["cases"],
                                     real_cases_doc["cases"], harness.load_patch_ranges()["cves"],
                                     real_nuclei)
    real_preds = {c["case_id"]: harness.methods_mod.run_method("nuclei_only", harness.case_view(c), real_ctx)["prediction"]
                  for c in real_cases_doc["cases"]}
    n_matched = sum(1 for r in real_nuclei["cases"].values() if r["matched"])
    checks.check(
        "nuclei_only on the real inputs: #Applicable == #matched scan records, and every other case is Unknown",
        sum(1 for p in real_preds.values() if p == "Applicable") == n_matched
        and sum(1 for p in real_preds.values() if p == "Not Applicable") == 0
        and set(real_preds.values()) <= {"Applicable", "Unknown"},
        f"applicable={sum(1 for p in real_preds.values() if p == 'Applicable')}, matched={n_matched}",
    )
    # tampered scan input fails hard
    tmp2 = Path(tempfile.mkdtemp(prefix="rqc1-nuclei-"))
    try:
        tampered = tmp2 / "nuclei_scan.json"
        tampered.write_text((METHODS / "data" / "nuclei_scan.json").read_text(encoding="utf-8") + " ", encoding="utf-8")
        try:
            harness.load_nuclei_scan(tampered)
            checks.check("hash check: tampered nuclei_scan fails hard", False, "no exception raised")
        except harness.HashMismatch as exc:
            checks.check("hash check: tampered nuclei_scan fails hard", True, str(exc)[:120])
    finally:
        shutil.rmtree(tmp2, ignore_errors=True)

    # --- (j) D-049: the V11 (detection + exploit) `nuclei_only` input -------------- #
    # V11 is an *additive* frozen input: the same rule, the same 70 cases, more evidence.
    # Nothing about the V10 path may move (output/benchmark-v10 must stay reproducible).
    mod = harness.methods_mod
    try:
        mod.nuclei_scan_version("v13")
        unknown_version_raises = False
    except ValueError:
        unknown_version_raises = True
    checks.check(
        "scan-version resolver: default is v10, 'v11'/'v12' resolve, an unknown version raises",
        harness.nuclei_scan_input(None)[2] == "v10"
        and harness.nuclei_scan_input("v11")[2] == "v11"
        and harness.nuclei_scan_input("V11")[2] == "v11"
        and harness.nuclei_scan_input("v12")[2] == "v12"
        and harness.nuclei_scan_input("V12")[2] == "v12"
        and unknown_version_raises,
        "default/v11/v12/unknown",
    )
    v10_path, v10_sha, v10_ver = harness.nuclei_scan_input("v10")
    v11_path, v11_sha, v11_ver = harness.nuclei_scan_input("v11")
    v10_doc = load_json(v10_path)
    v11_doc = load_json(v11_path)
    checks.check(
        "V11 input: frozen file loads with the recorded sha256, carries 70 case records, and its "
        "base_input points at the unmodified V10 hash",
        v11_ver == "v11" and harness.sha256_file(v11_path) == harness.NUCLEI_SCAN_V11_SHA256
        and len(v11_doc["cases"]) == 70 and v11_doc["base_input"]["sha256"] == harness.NUCLEI_SCAN_SHA256
        and harness.sha256_file(v10_path) == harness.NUCLEI_SCAN_SHA256,
        f"{v11_sha[:16]}…, base={v11_doc['base_input']['sha256'][:16]}…",
    )
    v11_cov = harness.check_nuclei_coverage(real_cases_doc["cases"], v11_doc["cases"])
    checks.check(
        "V11 input: exactly one record per benchmark case (70/70) and every V10 exploit-shaped record "
        "is either scanned (27) or documented as state-not-deployed (2) = 29",
        not v11_cov["missing"] and not v11_cov["extra"] and v11_cov["n_scan_records"] == 70
        and v11_doc["coverage"]["n_cves_with_exploit_template"] == 12
        and v11_doc["coverage"]["n_cases_exploit_scanned"] == 27
        and v11_doc["coverage"]["n_cases_exploit_matched"] == 6
        and v11_doc["coverage"]["n_cases_exploit_not_run_state_not_deployed"] == 2
        and sum(1 for r in v10_doc["cases"].values() if r["scan_status"] == "not_run_exploit_shape") == 29,
        json.dumps({k: v11_doc["coverage"][k] for k in v11_doc["coverage"] if "exploit" in k}),
    )
    exploit_scanned = [cid for cid, r in v11_doc["cases"].items() if r.get("scan_status") == "scanned_exploit"]
    checks.check(
        "V11 input: the 27 exploit runs carry template_type='exploit', an artifact_ref and a cleanup note; "
        "matched only on 6 of them",
        len(exploit_scanned) == 27
        and all(v11_doc["cases"][cid]["template_type"] == "exploit"
                and v11_doc["cases"][cid]["artifact_ref"] and v11_doc["cases"][cid]["exploit_cleanup"]
                for cid in exploit_scanned)
        and sum(1 for cid in exploit_scanned if v11_doc["cases"][cid]["matched"]) == 6,
        f"scanned={len(exploit_scanned)}",
    )
    ctx10 = harness.build_context(harness.load_mapping()["mapping"], snap["snapshot"], real_adv, real_obs["cases"],
                                  real_cases_doc["cases"], harness.load_patch_ranges()["cves"], real_nuclei,
                                  nuclei_scan_version="v10")
    ctx11 = harness.build_context(harness.load_mapping()["mapping"], snap["snapshot"], real_adv, real_obs["cases"],
                                  real_cases_doc["cases"], harness.load_patch_ranges()["cves"], v11_doc,
                                  nuclei_scan_version="v11")
    pm10, _ = harness.predict_all(ctx10, real_cases_doc["cases"])
    pm11, recs11 = harness.predict_all(ctx11, real_cases_doc["cases"])
    five = [m for m in mod.METHODS if m != "nuclei_only"]
    checks.check(
        "V11 is non-destructive: switching the scan input moves ONLY nuclei_only (5 other methods, 70 cases each)",
        all(pm10[m] == pm11[m] for m in five),
        json.dumps({m: sum(1 for c in pm10[m] if pm10[m][c] != pm11[m][c]) for m in five}),
    )
    n11_app = sum(1 for p in pm11["nuclei_only"].values() if p == "Applicable")
    n11_na = sum(1 for p in pm11["nuclei_only"].values() if p == "Not Applicable")
    n11_matched = sum(1 for r in v11_doc["cases"].values() if r["matched"])
    checks.check(
        "V11 nuclei_only: #Applicable == #matched (7 = 6 exploit + 1 detection), still never Not Applicable, "
        "and one more Applicable than V10",
        n11_app == n11_matched == 7 and n11_na == 0
        and n11_app == sum(1 for p in pm10["nuclei_only"].values() if p == "Applicable") + 6,
        f"v11 applicable={n11_app}, matched={n11_matched}, v10 applicable="
        f"{sum(1 for p in pm10['nuclei_only'].values() if p == 'Applicable')}",
    )
    checks.check(
        "V11 provenance: every nuclei_only record names its scan_version, and only exploit-scanned cases "
        "report template_type='exploit'",
        all(r["provenance"]["scan_version"] == "v11" for r in recs11 if r["method"] == "nuclei_only")
        and {cid for cid, r in v11_doc["cases"].items() if r.get("template_type") == "exploit"} == set(exploit_scanned),
        f"exploit-typed={len(exploit_scanned)}",
    )

    # --- (k) D-050: the V12 (declared-state-corrected) `nuclei_only` input ---------- #
    # V12 is V11 with exactly 11 records replaced.  It is a measurement correction, not a
    # new method: the rule, pins, templates and the other 59 records must not move.
    D050_SCOPE = {
        "CVE-2019-10692__vuln", "CVE-2019-10692__fixed",
        "CVE-2021-24917__vuln", "CVE-2021-24917__fixed",
        "CVE-2023-6553__1_3_7_active", "CVE-2023-6553__1_3_7_inactive",
        "CVE-2023-6553__1_3_8_active_fixed",
        "CVE-2019-6340__rest_off_jsonapi_on_869", "CVE-2019-6340__both_off_869",
        "CVE-2019-6340__rest_on_869", "CVE-2019-6340__rest_on_8610_fixed",
    }
    v12_path, v12_sha, v12_ver = harness.nuclei_scan_input("v12")
    v12_doc = load_json(v12_path)
    checks.check(
        "V12 input: frozen file loads with the recorded sha256, 70 case records, base_input points at "
        "V11 and V11's hash is unchanged",
        v12_ver == "v12" and harness.sha256_file(v12_path) == harness.NUCLEI_SCAN_V12_SHA256
        and len(v12_doc["cases"]) == 70
        and v12_doc["base_input"]["sha256"] == harness.NUCLEI_SCAN_V11_SHA256
        and harness.sha256_file(v11_path) == harness.NUCLEI_SCAN_V11_SHA256,
        f"{v12_sha[:16]}…, base={v12_doc['base_input']['sha256'][:16]}…",
    )
    v12_cov = harness.check_nuclei_coverage(real_cases_doc["cases"], v12_doc["cases"])
    changed12 = [cid for cid in v11_doc["cases"] if v11_doc["cases"][cid] != v12_doc["cases"][cid]]
    checks.check(
        "V12 input: exactly the 11 D-050 scoped records differ from V11; the other 59 are inherited "
        "verbatim (no silent propagation)",
        not v12_cov["missing"] and not v12_cov["extra"] and v12_cov["n_scan_records"] == 70
        and sorted(changed12) == sorted(D050_SCOPE),
        f"changed={len(changed12)} ({sorted(set(changed12) ^ D050_SCOPE)})",
    )
    scoped_ok = []
    for cid in sorted(D050_SCOPE):
        r = v12_doc["cases"][cid]
        ev = REPO / (r.get("d050_v12") or {}).get("state_evidence", "")
        scoped_ok.append(
            r.get("state_valid") is True
            and r.get("scan_status") == "scanned_v12_state_validated"
            and (r.get("artifact_ref") or "").startswith("experiments/methods/nuclei/scans-v12/")
            and ev.is_file() and "STATE_VALID: true" in ev.read_text(encoding="utf-8")
        )
    checks.check(
        "V12 input: all 11 scoped records are state-valid, carry a V12 raw artifact and a per-case "
        "state-evidence file that says STATE_VALID: true",
        all(scoped_ok),
        f"{sum(scoped_ok)}/11",
    )
    ctx12 = harness.build_context(harness.load_mapping()["mapping"], snap["snapshot"], real_adv, real_obs["cases"],
                                  real_cases_doc["cases"], harness.load_patch_ranges()["cves"], v12_doc,
                                  nuclei_scan_version="v12")
    pm12, recs12 = harness.predict_all(ctx12, real_cases_doc["cases"])
    checks.check(
        "V12 is non-destructive: switching V11 -> V12 moves ONLY nuclei_only (5 other methods, 70 cases each)",
        all(pm11[m] == pm12[m] for m in five),
        json.dumps({m: sum(1 for c in pm11[m] if pm11[m][c] != pm12[m][c]) for m in five}),
    )
    outside = {c: p for c, p in pm11["nuclei_only"].items() if c not in D050_SCOPE}
    outside12 = {c: p for c, p in pm12["nuclei_only"].items() if c not in D050_SCOPE}
    checks.check(
        "V12 nuclei_only: predictions outside the 11 scoped cases are unchanged",
        outside == outside12,
        f"{sum(1 for c in outside if outside[c] != outside12[c])} changed of {len(outside)}",
    )
    n12_app = sum(1 for p in pm12["nuclei_only"].values() if p == "Applicable")
    n12_na = sum(1 for p in pm12["nuclei_only"].values() if p == "Not Applicable")
    n12_matched = sum(1 for r in v12_doc["cases"].values() if r["matched"])
    new_matches = ({c for c, p in pm12["nuclei_only"].items() if p == "Applicable"}
                   - {c for c, p in pm11["nuclei_only"].items() if p == "Applicable"})
    checks.check(
        "V12 nuclei_only: #Applicable == #matched, still never Not Applicable, and every *new* match is "
        "inside the scoped 11",
        n12_app == n12_matched and n12_na == 0 and new_matches <= D050_SCOPE,
        f"v12 applicable={n12_app}, matched={n12_matched}, new={len(new_matches)}",
    )
    checks.check(
        "V12 provenance: every nuclei_only record names scan_version v12",
        all(r["provenance"]["scan_version"] == "v12" for r in recs12 if r["method"] == "nuclei_only"),
        "v12",
    )

    # (h4) finding 5 — check mode must not compute metrics
    chk_dir = Path(tempfile.mkdtemp(prefix="rqc1-check-"))
    try:
        rep = harness.mode_check(chk_dir)
        checks.check(
            "harness.mode_check: no benchmark result written and no metric computed (finding 5)",
            rep.get("benchmark_result_written") is False
            and rep.get("metrics_computed") is False
            and rep.get("metric_code_invoked") is False
            and rep.get("all_predictions_in_allowed_set") is True
            and rep.get("label_isolation_preserved") is True
            and not (chk_dir / "metrics.json").exists()
            and not (chk_dir / "predictions.json").exists(),
            json.dumps({k: rep.get(k) for k in ("benchmark_result_written", "metrics_computed", "metric_code_invoked")}),
        )
    except Exception as exc:  # noqa: BLE001
        checks.check(
            "harness.mode_check: no benchmark result written and no metric computed (finding 5)",
            False, repr(exc)[:200],
        )
    finally:
        shutil.rmtree(chk_dir, ignore_errors=True)


    # --- write outputs ---------------------------------------------------------- #
    run_metadata = {
        "mode": "fixture (synthetic; not the benchmark)",
        "harness": "experiments/methods/fixture/run_fixture.py",
        "inputs": {
            "mapping": {"path": "experiments/methods/fixture/fixture_mapping.md", "sha256": harness.sha256_file(FIXTURE_DIR / "fixture_mapping.md")},
            "cases": {"path": "experiments/methods/fixture/fixture_cases.json", "sha256": harness.sha256_file(FIXTURE_DIR / "fixture_cases.json")},
            "observations": {"path": "experiments/methods/fixture/fixture_observations.json", "sha256": harness.sha256_file(FIXTURE_DIR / "fixture_observations.json")},
            "advisory_ranges": {"path": "experiments/methods/fixture/fixture_advisory_ranges.json", "sha256": harness.sha256_file(FIXTURE_DIR / "fixture_advisory_ranges.json")},
        },
        "labels_visible_to_methods": False,
    }
    harness.write_outputs(out_dir, per_method, records, metrics_mod.evaluate(per_method, cases), run_metadata)
    (out_dir / "fixture-report.json").write_text(
        json.dumps({"summary": checks.summary(), "checks": checks.results, "metrics_on_fixture": metrics_mod.evaluate(per_method, cases)}, indent=1, ensure_ascii=False),
        encoding="utf-8",
    )
    summary = checks.summary()
    print(f"fixture checks: {summary['n_pass']}/{summary['n_checks']} pass, {summary['n_fail']} fail")
    for r in checks.results:
        if not r["pass"]:
            print(f"  FAIL {r['check']}: {r['detail']}")
    print(f"outputs written under {out_dir}")
    return 0 if summary["n_fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]) if len(sys.argv) > 1 else OUT_DEFAULT))
