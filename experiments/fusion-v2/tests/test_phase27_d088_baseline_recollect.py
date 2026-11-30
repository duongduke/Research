"""Phase 27 — D-088 baseline re-collection: offline regressions.

Nothing here touches the lab: no socket, no nuclei binary, no model call.  The
replay tests read **already-saved** ingress captures from the 2026-11-09/10
campaign (``arm-u/benchmark-n63/fusion-v2-live/runs/<token>/raw/...``) and the
D-075 fixed-schedule nuclei dumps, and drive the fresh pipeline over them.

Coverage:

1. the cohort projection is label-free (no ``ground_truth_label`` / ``build`` /
   ``config_state`` reaches an acquisition view) and the ingress URL form is
   enforced;
2. the recipe covers every mapping probe exactly once (run or ``not_run`` with a
   reason), declares a capture dialect for every planned probe, and stays inside
   the frozen ``max_requests_per_case``;
3. the capture projections reproduce the frozen extractor values on **real**
   ingress captures (no re-implementation of the predicate handlers);
4. the five baselines, run on the **frozen** observations, reproduce the D-080
   confusion table exactly — so the re-collection changes only the evidence;
5. the GET/HEAD-only policy is material for the two level-2 methods (documented
   as an ablation, not a result);
6. the nuclei-only path: ingress argv gate, JSONL/raw cross-check, no-match →
   Unknown, error ≠ no-match, and the ``nuclei_scan.json`` schema round-trip.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
RECOLLECT = FUSION_ROOT / "arm-u" / "benchmark-n63" / "baseline-recollect"
MANIFEST = FUSION_ROOT / "arm-u" / "benchmark-n63" / "freeze-manifest-n63-2026-11-09.json"
RUNS = FUSION_ROOT / "arm-u" / "benchmark-n63" / "fusion-v2-live" / "runs"
NUCLEI_FIXTURES = FUSION_ROOT / "arm-u" / "benchmark-n63" / "offline-review" / "D075-native-24917" / "fixed-schedule"
D080_METRICS = FUSION_ROOT / "arm-u" / "benchmark-n63" / "baselines-n63-metrics.json"
DATA = REPO / "experiments" / "methods" / "data"

for _path in (RECOLLECT, FUSION_ROOT, REPO / "experiments" / "methods"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import capture as capture_mod  # noqa: E402
import cohort as cohort_mod  # noqa: E402
import extract as extract_mod  # noqa: E402
import harness  # noqa: E402
import nuclei_only_recollect as nuclei_mod  # noqa: E402
import predict as predict_mod  # noqa: E402
import projection as projection_mod  # noqa: E402
import recipe as recipe_mod  # noqa: E402
import score as score_mod  # noqa: E402
import build_inputs  # noqa: E402
from runtime import nuclei_runner  # noqa: E402


def _module(name: str, filename: str):
    """Import a hyphen-path module by file location (no package names)."""
    spec = importlib.util.spec_from_file_location(name, RECOLLECT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def cohort():
    return cohort_mod.load_cohort(MANIFEST)


@pytest.fixture(scope="module")
def mapping_info():
    loaded = harness.load_mapping()
    return {"mapping": loaded["mapping"], "sha256": loaded["sha256"], "path": loaded["path"]}


@pytest.fixture(scope="module")
def recipe(cohort, mapping_info):
    return recipe_mod.build_recipe(mapping_info["mapping"], cohort,
                                   policy=recipe_mod.POLICY_GET_HEAD,
                                   mapping_sha256=mapping_info["sha256"])


@pytest.fixture(scope="module")
def prior_captures():
    """(token, probe_id) -> capture path for the 2026-11-09/10 campaign captures."""
    found = {}
    for case_dir in sorted(RUNS.iterdir()) if RUNS.is_dir() else []:
        for path in sorted((case_dir / "raw").glob("*/*.txt")) if (case_dir / "raw").is_dir() else []:
            probe_id = path.name.rsplit("-", 1)[0]
            found.setdefault((case_dir.name, probe_id), path)
    return found


# --------------------------------------------------------------------------- #
# 1. cohort projection is label-free
# --------------------------------------------------------------------------- #
def test_cohort_projection_is_label_free(cohort):
    assert cohort["n"] == 63
    assert len(cohort["cases"]) == 63
    for case in cohort["cases"]:
        assert set(case) == set(cohort_mod.ACQUISITION_CASE_FIELDS)
        cohort_mod.assert_acquisition_view(case)
        assert case["ingress_url"].endswith(".lab.test:18080/")
    assert cohort_mod._find_forbidden_keys(cohort) == set()


def test_raw_manifest_row_is_refused_by_the_tripwire():
    raw_row = json.loads(MANIFEST.read_text(encoding="utf-8"))["case_ids"][0]
    assert "ground_truth_label" in raw_row and "build" in raw_row
    with pytest.raises(cohort_mod.LabelLeakError):
        cohort_mod.assert_acquisition_view(raw_row)
    # the projection drops them instead of copying them
    view = cohort_mod.acquisition_view(raw_row)
    assert not (set(view) & set(cohort_mod.NOT_ACQUISITION_CASE_FIELDS))


@pytest.mark.parametrize("url", [
    "http://case-abc.lab.test:8080/",
    "https://case-abc.lab.test:18080/",
    "http://case-abc.example.test:18080/",
    "http://user:pw@case-abc.lab.test:18080/",
    "http://case-abc.lab.test:18080/extra",
    "http://case-xyz.lab.test:18080/",
])
def test_ingress_url_form_is_enforced(url):
    with pytest.raises(cohort_mod.CohortError):
        cohort_mod.validate_ingress_url(url, "abc", "case-abc.lab.test")


# --------------------------------------------------------------------------- #
# 2. the recipe is complete, explicit and bounded
# --------------------------------------------------------------------------- #
def test_recipe_covers_every_probe_exactly_once(cohort, recipe, mapping_info):
    planned, skipped = 0, 0
    for case in cohort["cases"]:
        entry = recipe["cases"][case["case_id"]]
        probes = [p["id"] for p in mapping_info["mapping"][case["cve_id"]]["method"]["probes"]]
        planned_ids = [step["probe_id"] for step in entry["steps"]]
        skipped_ids = [item["probe_id"] for item in entry["excluded_probes"]]
        assert sorted(planned_ids + skipped_ids) == sorted(probes)
        assert len(set(planned_ids)) == len(planned_ids)
        for step in entry["steps"]:
            assert step["capture_dialect"] == recipe_mod.CAPTURE_DIALECT[(case["cve_id"], step["probe_id"])]
            assert step["method"] in recipe_mod.ALLOWED_METHODS[recipe["method_policy"]]
        for item in entry["excluded_probes"]:
            assert item["reason"] and item["status"] == "not_run"
        assert len(entry["steps"]) <= recipe["limits"]["max_requests_per_case"]
        planned += len(entry["steps"])
        skipped += len(entry["excluded_probes"])
    assert planned == recipe["totals"]["n_probe_steps"] == 51
    # D-107 added one probe to CVE-2015-3440 (2 cases): the D-088 baseline is
    # GET/HEAD-only and records it as not_run by name
    # (state_changing_out_of_scope), not silently and not via the missing extractor.
    # 2026-11-24 added one probe to CVE-2019-6340 (4 cases, `pending`) = +4 not_run;
    # the promoted `probe_jsonapi_route` stayed not_run too (no extractor mapping).
    # GĐ4 P3 (2026-11-25) deleted three probes (6 case-exclusions: 29447/8942/7602 ×
    # 2 cases) and added four (8 case-exclusions: two probes × 2 cases for 7602, one
    # each for 29447/8942) — all four are recorded not_run by name with
    # `auth_arm_out_of_scope`, because the D-088 baseline is the unauthenticated arm.
    assert skipped == recipe["totals"]["n_not_run_probes"] == 79
    reasons = recipe["totals"]["n_not_run_by_reason"]
    assert reasons["auth_arm_out_of_scope"] == 8
    assert reasons["state_changing_out_of_scope"] == 2
    assert recipe["totals"]["n_wire_requests"] == 47
    assert recipe["totals"]["n_probe_steps_by_method"] == {"GET": 48, "HEAD": 3}


def test_post_policy_switch_is_explicit(cohort, mapping_info):
    recipe = recipe_mod.build_recipe(mapping_info["mapping"], cohort,
                                     policy=recipe_mod.POLICY_VERIFIED_POST,
                                     mapping_sha256=mapping_info["sha256"])
    post_steps = [s for c in recipe["cases"].values() for s in c["steps"] if s["method"] == "POST"]
    assert len(post_steps) == 8
    assert {s["probe_id"] for s in post_steps} == {
        "probe_fixture_route", "probe_direct_file_reachable", "probe_two_fa_route"}
    # the placeholder body is replaced by the body the frozen capture manifest records
    fixture_route = next(s for s in post_steps if s["probe_id"] == "probe_fixture_route")
    assert "ecs_ajax_settings={\"post_id\":1" in fixture_route["body"]
    assert fixture_route["body_source"].endswith("captures-v4/MANIFEST-2026-10-25.md")
    # R4: the 2FA probe carries its second condition
    two_fa = next(s for s in post_steps if s["probe_id"] == "probe_two_fa_route")
    assert two_fa["also_maps_to"] == ["p_skip_onboarding_route"]


def test_wire_headers_agree_with_the_scope_policy_parser():
    headers = ["Accept: text/html", "no Referer", "Content-Type: application/json"]
    from runtime import policy

    assert [list(pair) for pair in recipe_mod.wire_headers(headers)] == \
        [[name, value] for name, value in policy._header_pairs(headers)]


def test_undelcared_dialect_fails_closed(cohort, mapping_info, monkeypatch):
    broken = dict(recipe_mod.CAPTURE_DIALECT)
    broken.pop(("CVE-2022-21661", "observe_fixture_asset_version"))
    monkeypatch.setattr(recipe_mod, "CAPTURE_DIALECT", broken)
    with pytest.raises(recipe_mod.RecipeError):
        recipe_mod.build_recipe(mapping_info["mapping"], cohort, policy=recipe_mod.POLICY_GET_HEAD)


# --------------------------------------------------------------------------- #
# 3. projections reproduce the frozen extractor values on real captures
# --------------------------------------------------------------------------- #
def _extract_from_capture(capture_path: Path, cve_id: str, probe_id: str):
    spec = build_inputs.VERIFIED_EXTRACTORS[(cve_id, probe_id)]
    text = Path(capture_path).read_text(encoding="utf-8", errors="replace")
    view = projection_mod.parse_response(text)
    projection = projection_mod.apply(recipe_mod.CAPTURE_DIALECT.get((cve_id, probe_id)), view)
    line, value, body = build_inputs._extract(
        spec, projection_mod.extraction_text(view, projection), None, None)
    if line is None:
        return None, projection
    with extract_mod._artifacts_overlay(str(capture_path)):
        rec = build_inputs._observation({"case_id": "probe"}, {"id": probe_id},
                                        "p_version_observed", "build", spec, value, line,
                                        str(capture_path), None, body)
    return rec, projection


def test_projections_match_frozen_values_on_prior_ingress_captures(cohort, prior_captures):
    frozen = json.loads((DATA / "observations.json").read_text(encoding="utf-8"))["cases"]
    compared, omitted, disagreements = 0, 0, []
    for case in cohort["cases"]:
        for obs in frozen.get(case["case_id"], {}).get("observations", []):
            if (case["cve_id"], obs["probe_id"]) in recipe_mod.REQUEST_PINS:
                # the prior campaign sent the mapping's literal `{…}` placeholder body,
                # so its response is not the pinned request's response (see the
                # dedicated placeholder test below)
                continue
            path = prior_captures.get((case["token"], obs["probe_id"]))
            if path is None:
                continue
            fresh, projection = _extract_from_capture(path, case["cve_id"], obs["probe_id"])
            if fresh is None:
                # the only sanctioned no-value case: an annotated token the wire
                # response does not carry -> the annotation is omitted, never
                # emitted empty (that would turn "not seen" into an explicit False)
                assert projection is not None and projection.matched is False, \
                    f"{case['case_id']}/{obs['probe_id']}: extraction failed with no explanation"
                omitted += 1
                continue
            compared += 1
            for field in ("version", "version_status", "predicate_value"):
                if fresh.get(field) != obs.get(field):
                    disagreements.append((case["case_id"], obs["probe_id"], field,
                                          fresh.get(field), obs.get(field)))
    assert not disagreements, disagreements
    assert compared >= 30, f"only {compared} comparisons available"
    assert omitted >= 1, "the negative-observability probe should exercise the omission path"
    # the annotated dialects must all be exercised by that set
    dialects = {recipe_mod.CAPTURE_DIALECT[(c, p)] for (tok, p), path in prior_captures.items()
                for c in [next(x["cve_id"] for x in cohort["cases"] if x["token"] == tok)]
                if (c, p) in recipe_mod.CAPTURE_DIALECT}
    assert {"wp_generator_colon", "wp_generator_meta_colon", "ecs_fixture_asset", "assistant_asset"} <= dialects


def test_placeholder_body_would_destroy_the_21661_probe(cohort, prior_captures):
    """Why ``REQUEST_PINS`` exists: the mapping's literal ``{…}`` body is not the request.

    The 2026-11-09/10 campaign sent the placeholder verbatim; the lab answered
    ``400 + body "0"`` — the mapping's own ``ambiguity_when`` — so the probe would
    silently yield ``Unknown`` even on an affected build.  The recipe therefore
    pins the body documented in the frozen capture manifest.
    """
    del cohort
    path = prior_captures[("w44", "probe_fixture_route")]
    view = projection_mod.parse_response(path.read_text(encoding="utf-8", errors="replace"))
    assert view.status == 400 and view.body.strip() == "0"
    record, _ = _extract_from_capture(path, "CVE-2022-21661", "probe_fixture_route")
    assert record is not None and record["predicate_value"] is None
    pinned = recipe_mod.REQUEST_PINS[("CVE-2022-21661", "probe_fixture_route")]
    assert "{…}" not in pinned["body"] and "ecs_ajax_settings" in pinned["body"]
    assert pinned["body_source"].endswith("captures-v4/MANIFEST-2026-10-25.md")


@pytest.mark.parametrize("projection_id, body, expected_line", [    ("wp_generator_colon", '<meta name="generator" content="WordPress 4.7.1" />',
     'generator: content="WordPress 4.7.1"'),
    ("wp_generator_meta_colon", '<meta name="generator" content="WordPress 5.8.2" />',
     'generator meta: content="WordPress 5.8.2"'),
    ("wp_generator_meta_arrow", '<meta name="generator" content="WordPress 6.7.1" />',
     'generator meta   -> content="WordPress 6.7.1"'),
])
def test_generator_projection_dialects(projection_id, body, expected_line):
    text = ("GET http://case-x.lab.test:18080/ HTTP/1.1\n\n--- response ---\nHTTP/1.1 200 OK\n"
            "Content-Type: text/html\n\n" + body)
    view = projection_mod.parse_response(text)
    result = projection_mod.apply(projection_id, view)
    assert result.matched and result.lines == [expected_line]


def test_absent_wire_token_omits_the_annotation_instead_of_asserting_false():
    text = ("GET http://case-x.lab.test:18080/ HTTP/1.1\n\n--- response ---\nHTTP/1.1 200 OK\n\n<html></html>")
    view = projection_mod.parse_response(text)
    for projection_id in ("ecs_fixture_asset", "assistant_asset", "rsssl_asset_ver",
                          "wp_generator_colon"):
        result = projection_mod.apply(projection_id, view)
        assert result.matched is False and result.lines == []
    # response_bytes is a measurement, not a token — but since D-089 §3 it is only
    # emitted for a COMPLETE framing.  Without a transport sidecar there is no
    # proof that "0 bytes" is the whole body, so no empty-body-success annotation.
    assert projection_mod.apply("response_bytes", view, 0).lines == []
    measured = projection_mod.apply("response_bytes", view, 0, framing={
        "complete": True, "received_bytes": 0, "declared_content_length": 0})
    assert measured.matched is True and measured.lines == ["### RESPONSE 200 (0 bytes)"]


# --------------------------------------------------------------------------- #
# 4./5. the five baselines on frozen vs ablated evidence
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def frozen_reference():
    return predict_mod.load_frozen_reference(verify_snapshot=False)


@pytest.fixture(scope="module")
def cohort_cases(cohort):
    return predict_mod.select_cases(harness.load_json(DATA / "cases.json"), cohort)


def test_five_baselines_reproduce_d080_on_frozen_observations(cohort_cases, frozen_reference):
    frozen_obs = json.loads((DATA / "observations.json").read_text(encoding="utf-8"))["cases"]
    result = predict_mod.predict(cohort_cases, {"cases": frozen_obs}, frozen_reference)
    expected = json.loads(D080_METRICS.read_text(encoding="utf-8"))["methods"]
    scored = score_mod.score(result["per_method"], cohort_cases)
    for method in predict_mod.FIVE_METHODS:
        assert scored["methods"][method]["confusion"] == expected[method]["confusion"], method


def test_get_head_only_policy_ablation_is_material(cohort_cases, frozen_reference, mapping_info):
    """Removing the POST-derived conditions changes only the level-2 methods.

    This documents *why* the policy must be frozen: under ``get_head_only`` the
    three verified POST probes never run, so their predicates stay ``Unknown``.
    It is an ablation of frozen evidence, not a measurement.
    """
    frozen_obs = json.loads((DATA / "observations.json").read_text(encoding="utf-8"))["cases"]
    post_conditions = {}
    for cve_id, block in mapping_info["mapping"].items():
        conds = set()
        for probe in (block.get("method") or {}).get("probes") or []:
            if str((probe.get("request") or {}).get("method", "")).upper() == "POST":
                conds.add(probe.get("maps_to"))
                spec = build_inputs.VERIFIED_EXTRACTORS.get((cve_id, probe.get("id"))) or {}
                conds |= set(spec.get("also_maps_to") or [])
        if conds:
            post_conditions[cve_id] = conds
    ablated = {}
    for case_id, entry in frozen_obs.items():
        conds = post_conditions.get(entry["cve_id"], set())
        ablated[case_id] = {
            "cve_id": entry["cve_id"],
            "artifact_state_key": entry["artifact_state_key"],
            "observations": [o for o in entry["observations"] if o["condition_id"] not in conds],
            "unobserved": entry["unobserved"] + [
                {"probe_id": "post-ablated", "condition_id": c, "kind": "precondition",
                 "validation_status": "verified", "observed": None,
                 "reason": "POST probe not run under a GET/HEAD-only policy"}
                for c in sorted(conds)],
        }
    base = predict_mod.predict(cohort_cases, {"cases": frozen_obs}, frozen_reference)
    ablation = predict_mod.predict(cohort_cases, {"cases": ablated}, frozen_reference)
    level1_changes = [m for m in ("cpe_only", "advisory_only", "patch_only")
                      if base["per_method"][m] != ablation["per_method"][m]]
    assert level1_changes == []
    changed = {m: sorted(cid for cid in base["per_method"][m]
                         if base["per_method"][m][cid] != ablation["per_method"][m][cid])
               for m in ("advisory_observed", "fusion")}
    assert changed["advisory_observed"] == changed["fusion"] == [
        "CVE-2022-21661__vuln", "CVE-2023-6553__1_3_7_active", "CVE-2023-6553__1_3_7_inactive",
        "CVE-2024-10924__9_1_1_1_2fa_off", "CVE-2024-10924__9_1_1_1_2fa_on"]


# --------------------------------------------------------------------------- #
# 6. replay of the saved ingress captures through the whole pipeline
# --------------------------------------------------------------------------- #
def test_replay_pipeline_keeps_frozen_artifacts_and_reports_statuses(
        cohort, recipe, mapping_info, cohort_cases, prior_captures, tmp_path):
    frozen_hashes = {
        "observations": cohort_mod.sha256_file(DATA / "observations.json"),
        "cases": cohort_mod.sha256_file(DATA / "cases.json"),
        "methods": cohort_mod.sha256_file(REPO / "experiments" / "methods" / "methods.py"),
        "mapping": cohort_mod.sha256_file(REPO / "notes" / "collector-mapping-30cve.md"),
    }
    artifacts_before = build_inputs.ARTIFACTS
    entries = []
    for case in cohort["cases"]:
        for step in recipe["cases"][case["case_id"]]["steps"]:
            path = prior_captures.get((case["token"], step["probe_id"]))
            if path is not None:
                entries.append({"method": step["method"], "url": step["url"], "capture": path})
    assert len(entries) >= 30
    out = tmp_path / "replay"
    acquisition = capture_mod.acquire(recipe, cohort, out_root=out,
                                      transport=capture_mod.fake_transport_from_entries(entries))
    observations, report = extract_mod.build_observations(
        cohort, recipe, acquisition, mapping=mapping_info["mapping"], out_root=out)

    # the extractor's global ARTIFACTS map is restored after every observation
    assert build_inputs.ARTIFACTS is artifacts_before
    # and no frozen artifact changed
    assert cohort_mod.sha256_file(DATA / "observations.json") == frozen_hashes["observations"]
    assert cohort_mod.sha256_file(DATA / "cases.json") == frozen_hashes["cases"]
    assert cohort_mod.sha256_file(REPO / "experiments" / "methods" / "methods.py") == frozen_hashes["methods"]
    assert cohort_mod.sha256_file(REPO / "notes" / "collector-mapping-30cve.md") == frozen_hashes["mapping"]

    statuses = {entry["status"] for entry in report["cases"].values()}
    assert statuses <= {"ran", "ran_no_evidence", "not_run"}
    assert report["cases"]["CVE-2017-1001000__vuln"]["status"] == "ran"
    # a case whose captured responses were not replayed is explicitly not_run
    not_run = [c for c in report["cases"].values() if c["status"] == "not_run"]
    assert not_run and all(c["n_probe_steps"] >= 0 for c in not_run)
    # fresh observations never point at a frozen artifact
    for case_entry in observations["cases"].values():
        for obs in case_entry["observations"]:
            assert obs["artifact_ref"].startswith("captures/")
            assert "experiments/methods/data" not in obs["artifact_ref"]

    # the fresh evidence reproduces the frozen value for a known case
    frozen = json.loads((DATA / "observations.json").read_text(encoding="utf-8"))["cases"]
    fresh_471 = {o["probe_id"]: o for o in observations["cases"]["CVE-2017-1001000__vuln"]["observations"]}
    frozen_471 = {o["probe_id"]: o for o in frozen["CVE-2017-1001000__vuln"]["observations"]}
    assert fresh_471["observe_wp_generator"]["version"] == frozen_471["observe_wp_generator"]["version"] == "4.7.1"

    predictions = predict_mod.predict(cohort_cases, observations, frozen_reference_stub())
    assert set(predictions["per_method"]) == set(predict_mod.FIVE_METHODS)
    for method, by_case in predictions["per_method"].items():
        assert set(by_case) == {c["case_id"] for c in cohort_cases}


def frozen_reference_stub():
    """Reference inputs without the (slow) snapshot re-verification subprocess."""
    return predict_mod.load_frozen_reference(verify_snapshot=False)


def test_no_ground_truth_key_is_written_by_acquisition(cohort, recipe, prior_captures, tmp_path):
    entries = []
    for case in cohort["cases"]:
        for step in recipe["cases"][case["case_id"]]["steps"]:
            path = prior_captures.get((case["token"], step["probe_id"]))
            if path is not None:
                entries.append({"method": step["method"], "url": step["url"], "capture": path})
    out = tmp_path / "gt-check"
    capture_mod.acquire(recipe, cohort, out_root=out,
                        transport=capture_mod.fake_transport_from_entries(entries))
    forbidden = ("ground_truth_label", "label_branch", "label_source", "config_state")
    for path in out.rglob("*"):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        hits = [key for key in forbidden if key in text]
        assert not hits, f"{path}: acquisition artifact carries {hits}"


# --------------------------------------------------------------------------- #
# 7. nuclei-only path
# --------------------------------------------------------------------------- #
def _fixture_attempt(token: str) -> Path:
    return NUCLEI_FIXTURES / f"case-{token}" / f"nuclei-fixed-24917-case-{token}" / \
        "assessment-fixed-schedule" / "attempt-01"


def _fake_nuclei(argv, **kwargs):
    """Stand in for the binary: drop the saved JSONL + rr dump where `-o`/`-srd` point."""
    out = Path(argv[argv.index("-o") + 1])
    rr_dir = Path(argv[argv.index("-srd") + 1])
    token = argv[argv.index("-u") + 1].split("//", 1)[1].split(".", 1)[0].replace("case-", "")
    fixture = _fixture_attempt(token)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes((fixture / "nuclei.jsonl").read_bytes())
    (rr_dir / "http").mkdir(parents=True, exist_ok=True)
    for dump in (fixture / "rr" / "http").glob("*.txt"):
        (rr_dir / "http" / dump.name).write_bytes(dump.read_bytes())
    return subprocess.CompletedProcess(argv, 0, b"", b"")


@pytest.mark.parametrize("token, case_id, expected_matched", [
    ("s7h", "CVE-2021-24917__vuln", True),
    ("scm", "CVE-2021-24917__fixed", False),
])
def test_scan_case_uses_the_ingress_argv_and_cross_checks_the_raw_dump(
        token, case_id, expected_matched, cohort, tmp_path, monkeypatch):
    case = next(c for c in cohort["cases"] if c["token"] == token)
    monkeypatch.setattr(nuclei_mod.subprocess, "run", _fake_nuclei)
    result = nuclei_mod.scan_case(case, binary=Path("nuclei"), template=nuclei_mod.DEFAULT_TEMPLATE,
                                  out_root=tmp_path / case_id)
    assert result["argv_gate"]["ok"] is True
    assert result["returncode"] == 0
    assert result["jsonl_match"] is expected_matched
    assert result["raw_match"] is expected_matched
    assert result["evidence_inconsistent"] is False
    assert result["matched"] is expected_matched
    assert result["scan_status"] == ("scanned_recollect_ingress" if expected_matched
                                     else "scanned_no_match")


def test_scan_case_records_an_error_not_a_no_match(cohort, tmp_path, monkeypatch):
    case = next(c for c in cohort["cases"] if c["token"] == "s7h")

    def rc_fail(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 1, b"", b"boom")

    monkeypatch.setattr(nuclei_mod.subprocess, "run", rc_fail)
    result = nuclei_mod.scan_case(case, binary=Path("nuclei"), template=nuclei_mod.DEFAULT_TEMPLATE,
                                  out_root=tmp_path / "rc")
    assert result["scan_status"] == "error"
    assert result["matched"] is False
    assert "rc=1" in result["error"]


def test_ingress_argv_gate_rejects_a_foreign_host(cohort):
    case = next(c for c in cohort["cases"] if c["token"] == "s7h")
    argv = [str(nuclei_mod.DEFAULT_BINARY), "-u", "http://case-other.lab.test:18080/",
            "-t", str(nuclei_mod.DEFAULT_TEMPLATE), "-jsonl", "-nc", "-duc", "-ni", "-nh"]
    with pytest.raises(nuclei_mod.NucleiRecollectError):
        nuclei_mod.check_ingress_argv(argv, case=case)


def test_scan_document_round_trips_the_nuclei_scan_schema(cohort, tmp_path):
    document = nuclei_mod.build_scan_document(
        cohort, {}, binary_info={"sha256": nuclei_mod.BINARY_SHA256, "path": "nuclei"},
        template_info={"sha256": nuclei_mod.TEMPLATE_SHA256, "path": "t.yaml"},
        label="test-label")
    path = tmp_path / "nuclei-scan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    loaded = harness.load_nuclei_scan(path, expected_sha=None)
    assert set(loaded["cases"]) == {c["case_id"] for c in cohort["cases"]}
    assert all(rec["matched"] is False for rec in loaded["cases"].values())
    vuln = next(c for c in cohort["cases"] if c["token"] == "s7h")
    fixed = next(c for c in cohort["cases"] if c["token"] == "scm")
    assert loaded["cases"][vuln["case_id"]]["scan_status"] == "not_run_missing_result"
    assert loaded["cases"][fixed["case_id"]]["scan_status"] == "not_run_missing_result"
    other = next(c for c in cohort["cases"] if c["cve_id"] == "CVE-2014-3704")
    assert loaded["cases"][other["case_id"]]["scan_status"] == "not_run_scope_table"


def test_nuclei_only_rule_is_matched_applicable_else_unknown(cohort, cohort_cases,
                                                             frozen_reference):
    vuln = next(c for c in cohort["cases"] if c["token"] == "s7h")
    fixed = next(c for c in cohort["cases"] if c["token"] == "scm")
    results = {
        vuln["case_id"]: {"matched": True, "matched_at": vuln["ingress_url"] + "wp-admin/options.php",
                          "jsonl_match": True, "raw_match": True, "evidence_inconsistent": False,
                          "matcher_branch": "dsl:pass,word:pass", "argv": [], "argv_gate": {},
                          "returncode": 0, "scan_status": "scanned_recollect_ingress",
                          "jsonl": "x", "rr_dir": "y"},
        fixed["case_id"]: {"matched": False, "matched_at": None, "jsonl_match": False,
                           "raw_match": False, "evidence_inconsistent": False,
                           "matcher_branch": "dsl:pass,word:fail", "argv": [], "argv_gate": {},
                           "returncode": 0, "scan_status": "scanned_no_match",
                           "jsonl": "x", "rr_dir": "y"},
    }
    document = nuclei_mod.build_scan_document(
        cohort, results, binary_info={"sha256": nuclei_mod.BINARY_SHA256, "path": "nuclei"},
        template_info={"sha256": nuclei_mod.TEMPLATE_SHA256, "path": "t.yaml"}, label="test")
    prediction = predict_mod.predict(cohort_cases, {"cases": {}}, frozen_reference,
                                     methods=("nuclei_only",), nuclei_scan=document,
                                     scan_label="test")
    by_case = prediction["per_method"]["nuclei_only"]
    assert by_case[vuln["case_id"]] == "Applicable"
    assert by_case[fixed["case_id"]] == "Unknown"
    assert set(by_case.values()) <= {"Applicable", "Unknown"}
