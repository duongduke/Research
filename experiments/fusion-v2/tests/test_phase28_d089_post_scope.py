"""Phase 28 — D-089: three pinned observation POST probes + 6553 completeness.

Offline only: no socket, no lab, no benchmark.  The lab captures read here are
already-saved ingress exchanges from the 2026-11-09/10 campaign.

Coverage
--------
1. the D-089 pin document is hash-pinned, complete, and does not touch the frozen
   mapping / live contract v5 / replay contract;
2. **v2 wire reconciliation**: ``LiveAdapter.effective_request`` sends ``{}`` for
   ``CVE-2024-10924``, the benign pinned body for ``CVE-2022-21661`` (never the
   mapping placeholder ``{…}``) and **no body** with exactly the 18 benign
   ``Content-*`` headers for ``CVE-2023-6553`` — byte-identical to the baseline
   recipe's ``REQUEST_PINS``;
3. the baseline recipe's campaign default is ``pinned_observation_post``:
   GET/HEAD + exactly those three ``(CVE, probe)`` pairs, allowlisted (a verified
   POST probe outside the allowlist is ``not_run``, not sent);
4. the 6553 collector completeness fix through the **real** ``extract_case``:
   ``complete-empty`` -> predicate ``True``; ``complete=false, received 0 of
   declared 63`` -> ``Unknown`` with no empty-body annotation; missing
   ``Content-Length`` / contradictory framing -> ``Unknown``; and the historical
   ingress capture (0 of 63) no longer produces the frozen ``True``.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
import tempfile
from pathlib import Path

import pytest

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
RECOLLECT = FUSION_ROOT / "arm-u" / "benchmark-n63" / "baseline-recollect"
MANIFEST = FUSION_ROOT / "arm-u" / "benchmark-n63" / "freeze-manifest-n63-2026-11-09.json"
RUNS = FUSION_ROOT / "arm-u" / "benchmark-n63" / "fusion-v2-live" / "runs"

for _path in (RECOLLECT, FUSION_ROOT, REPO / "experiments" / "methods"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import build_inputs  # noqa: E402
import cohort as cohort_mod  # noqa: E402
import extract as extract_mod  # noqa: E402
import harness  # noqa: E402
import projection as projection_mod  # noqa: E402
import recipe as recipe_mod  # noqa: E402
from adapters import post_pins as post_pins_mod  # noqa: E402
from adapters.knowledge import KnowledgeAdapter  # noqa: E402
from adapters.live import LiveAdapter, load_live_contracts  # noqa: E402
from runtime.policy import wire_body  # noqa: E402

#: Frozen anchors this round must not move.
FROZEN_SHA256 = {
    REPO / "notes" / "collector-mapping-30cve.md":
        "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d",
    FUSION_ROOT / "config" / "evidence-contracts-live.json":
        "82f7f7e74c995ee26db1f2ad92da12d0286f50203351aac82e04d370734261bd",
    FUSION_ROOT / "config" / "evidence-contracts.json":
        "d4f691c4107fda8ef47ada61cf7210319e115eead7ba7d7186c0bf58a0d726ab",
}

PINNED = {
    "CVE-2024-10924": "probe_two_fa_route",
    "CVE-2022-21661": "probe_fixture_route",
    "CVE-2023-6553": "probe_direct_file_reachable",
}

#: The exact bytes each probe must put on the wire (D-089 §1).
EXPECTED_WIRE_BODY = {
    ("CVE-2024-10924", "probe_two_fa_route"): b"{}",
    ("CVE-2022-21661", "probe_fixture_route"):
        b'action=ecsload&ecs_ajax_settings={"post_id":1,"current_page":1,"max_num_pages":10,'
        b'"widget_id":"abc123","theme_id":1}&query={"tax_query":[{"field":"term_taxonomy_id",'
        b'"terms":["1"]}]}',
    ("CVE-2023-6553", "probe_direct_file_reachable"): b"",
}

#: The 18 benign Content-* headers of the frozen mapping (CVE-2023-6553).
EXPECTED_6553_HEADERS = {
    "content-dir": "/var/www/html/wp-content/plugins/backup-backup/",
    "content-abs": "/var/www/html",
    "content-content": "/var/www/html/wp-content/",
    "content-configdir": "/var/www/html/wp-content/backup-backup-config",
    "content-backups": "/var/www/html/wp-content/backup-backup-backups",
    "content-url": "http://<target>",
    "content-identy": "rq-c1",
    "content-manifest": "",
    "content-safelimit": "128",
    "content-rev": "1",
    "content-name": "rq-c1",
    "content-start": "0",
    "content-filessofar": "0",
    "content-total": "0",
    "content-bmitmp": "/tmp",
    "content-it": "0",
    "content-dbit": "0",
    "content-dblast": "0",
}


# --------------------------------------------------------------------------- #
# fixtures / helpers
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def cohort():
    return cohort_mod.load_cohort(MANIFEST)


@pytest.fixture(scope="module")
def mapping_info():
    loaded = harness.load_mapping()
    return {"mapping": loaded["mapping"], "sha256": loaded["sha256"], "path": loaded["path"]}


@pytest.fixture(scope="module")
def live_contracts():
    return load_live_contracts()


@pytest.fixture(scope="module")
def adapter(live_contracts, tmp_path_factory):
    return LiveAdapter(bridge=object(), knowledge=KnowledgeAdapter(), transport=None,
                       target_config={}, raw_dir=tmp_path_factory.mktemp("d089-raw"),
                       evidence_contracts=live_contracts)


@pytest.fixture(scope="module")
def default_recipe(cohort, mapping_info):
    return recipe_mod.build_recipe(mapping_info["mapping"], cohort,
                                   mapping_sha256=mapping_info["sha256"])


def _recipe_step(recipe, cve_id, probe_id):
    for case in recipe["cases"].values():
        if case["cve_id"] != cve_id:
            continue
        for step in case["steps"]:
            if step["probe_id"] == probe_id:
                return step
    raise AssertionError(f"{cve_id}/{probe_id} is not planned by the recipe")


def _pin_case(tmp_path: Path, name: str, *, meta: dict, header_length=None) -> tuple:
    """Write one capture + sidecar and run the real ``extract_case`` on it."""
    out = tmp_path / name
    capture_rel = f"captures/{name}.txt"
    capture = out / capture_rel
    capture.parent.mkdir(parents=True)
    if header_length is None:
        header_length = meta.get("declared_content_length")
    header = "" if header_length is None else f"Content-Length: {header_length}\n"
    capture.write_text(
        "POST http://case-review.lab.test:18080/wp-content/plugins/backup-backup/includes/"
        "backup-heart.php HTTP/1.1\n"
        "\n--- response ---\nHTTP/1.1 200 OK\n" + header + "\n", encoding="utf-8")
    capture.with_suffix(".meta.json").write_text(json.dumps(meta), encoding="utf-8")
    case = {"case_id": "review-case", "cve_id": "CVE-2023-6553",
            "token": "review", "app_group": "wp_plugin"}
    recipe_case = {"steps": [{"probe_id": "probe_direct_file_reachable",
                              "condition_id": "p_plugin_files_present",
                              "capture_dialect": "response_bytes", "also_maps_to": []}],
                   "excluded_probes": []}
    acquisition = {"steps": [{"probe_ids": ["probe_direct_file_reachable"], "status": "ran",
                              "capture": capture_rel, "http_status": 200,
                              "received_bytes": meta.get("received_bytes"),
                              "complete": meta.get("complete")}]}
    mapping = harness.load_mapping()["mapping"]
    return extract_mod.extract_case(case, recipe_case, acquisition, mapping=mapping,
                                    out_root=out)


# --------------------------------------------------------------------------- #
# 1. the pin document is hash-pinned and does not touch frozen documents
# --------------------------------------------------------------------------- #
def test_post_pin_document_is_hash_pinned_and_complete():
    loaded = post_pins_mod.load_post_pins()
    assert loaded["sha256"] == post_pins_mod.POST_PINS_SHA256
    assert hashlib.sha256(post_pins_mod.POST_PINS_PATH.read_bytes()).hexdigest() \
        == post_pins_mod.POST_PINS_SHA256
    assert set(loaded["pins"]) == post_pins_mod.POST_PIN_PROBES \
        == {(cve, check) for cve, check in PINNED.items()}
    assert loaded["version"] == "fusion-v2/post-pins/1"
    for key, spec in loaded["pins"].items():
        assert spec["body_source"] and spec["body_note"], key


def test_frozen_documents_are_untouched():
    for path, expected in FROZEN_SHA256.items():
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected, path


def test_pin_layer_is_separate_from_the_contract_request_overrides(live_contracts):
    """The D-089 layer never enters ``request_overrides`` (that inventory is frozen)."""
    assert live_contracts.meta["n_request_overrides"] == 1
    assert set(live_contracts.request_overrides) == {"probe_config_application_public"}
    assert live_contracts.meta["n_post_pins"] == 3
    assert live_contracts.meta["post_pins"]["sha256"] == post_pins_mod.POST_PINS_SHA256
    assert live_contracts.meta["sha256"] == FROZEN_SHA256[
        FUSION_ROOT / "config" / "evidence-contracts-live.json"]


# --------------------------------------------------------------------------- #
# 2. v2 wire reconciliation: the effective request v2 sends
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("cve_id, probe_id", sorted(PINNED.items()))
def test_v2_wire_body_matches_the_pin(adapter, cve_id, probe_id):
    request = adapter.effective_request(cve_id, probe_id)
    assert adapter.request_source(cve_id, probe_id) == "post_pin"
    assert wire_body(request.get("body")) == EXPECTED_WIRE_BODY[(cve_id, probe_id)]


def test_v2_10924_sends_json_and_keeps_the_second_assertion(adapter, live_contracts):
    request = adapter.effective_request("CVE-2024-10924", "probe_two_fa_route")
    assert request["method"] == "POST"
    assert request["path"] == "/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding"
    assert [h.lower() for h in request["headers"]] == ["content-type: application/json"]
    assert wire_body(request["body"]) == b"{}"
    # one response -> two records (R4 / D-034) stays on the live contract
    assert live_contracts["probe_two_fa_route"]["also_assertions"] == ["p_skip_onboarding_route"]
    assert live_contracts["probe_two_fa_route"]["assertion"] == "p_2fa_enabled"


def test_v2_21661_never_sends_the_mapping_placeholder(adapter):
    knowledge = KnowledgeAdapter()
    mapping_body = knowledge.probe_request("CVE-2022-21661", "probe_fixture_route")["body"]
    assert "{…}" in mapping_body, "the frozen mapping is expected to carry the placeholder"
    request = adapter.effective_request("CVE-2022-21661", "probe_fixture_route")
    sent = wire_body(request["body"])
    assert sent == EXPECTED_WIRE_BODY[("CVE-2022-21661", "probe_fixture_route")]
    assert "…".encode() not in sent and b"SLEEP" not in sent and b"'" not in sent
    assert request["headers"] == ["Content-Type: application/x-www-form-urlencoded"]


def test_v2_6553_sends_no_body_and_exactly_the_18_benign_headers(adapter):
    request = adapter.effective_request("CVE-2023-6553", "probe_direct_file_reachable")
    assert request["method"] == "POST"
    assert request["path"] == "/wp-content/plugins/backup-backup/includes/backup-heart.php"
    assert wire_body(request.get("body")) == b""
    headers = {}
    for entry in request["headers"]:
        name, _, value = entry.partition(":")
        headers[name.strip().lower()] = value.strip()
    assert headers == EXPECTED_6553_HEADERS
    assert len(headers) == 18
    assert headers["content-url"] == "http://<target>"
    joined = " ".join(headers.values())
    for forbidden in ("php://", "|", "SLEEP", "system(", "eval("):
        assert forbidden not in joined


def test_v2_reconciliation_is_the_only_change_for_the_three_probes(adapter):
    """Everything else still resolves exactly as before D-089."""
    assert adapter.request_source("CVE-2023-23752", "probe_config_application_public") \
        == "request_override"
    assert adapter.effective_request("CVE-2023-23752", "probe_config_application_public")[
        "headers"] == ["Accept: */*"]


# --------------------------------------------------------------------------- #
# 2b. end to end: what the live adapter actually hands to the transport
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("case_id, check_id", [
    ("CVE-2022-21661__vuln", "probe_fixture_route"),
    ("CVE-2024-10924__9_1_1_1_2fa_on", "probe_two_fa_route"),
    ("CVE-2023-6553__1_3_7_active", "probe_direct_file_reachable"),
])
def test_live_lookup_puts_the_pinned_bytes_on_the_wire(services, tmp_path,
                                                       case_id, check_id):
    from runtime.raw_manifest import RawManifest
    from runtime.transport import FakeTransport, TransportResponse

    base = "http://127.0.0.1:8830"
    transport = FakeTransport(default_response=TransportResponse(status=400, reason="Bad Request"))
    adapter = LiveAdapter(bridge=services.bridge, knowledge=services.knowledge,
                          transport=transport,
                          target_config={case_id: {"base_url": base}},
                          raw_dir=tmp_path / "raw",
                          raw_manifest=RawManifest("d089", repo_root=REPO),
                          evidence_contracts=services.live_contracts, repo_root=REPO)
    adapter.lookup(services.bridge.assessment_id(case_id), check_id)
    sent = transport.requests[0]
    cve_id = services.bridge.case_view(services.bridge.assessment_id(case_id))["cve_id"]
    assert cve_id in PINNED and PINNED[cve_id] == check_id
    assert sent["method"] == "POST"
    assert sent["body_bytes"] == len(EXPECTED_WIRE_BODY[(cve_id, check_id)])
    if EXPECTED_WIRE_BODY[(cve_id, check_id)]:
        assert sent["body"] == EXPECTED_WIRE_BODY[(cve_id, check_id)].decode("utf-8")
    else:
        assert sent["body"] == ""
    assert "…" not in (sent["body"] or "")
    if check_id == "probe_direct_file_reachable":
        assert {name.lower() for name in sent["headers"]} == set(EXPECTED_6553_HEADERS)


def test_live_lookup_keeps_two_condition_records_for_10924(services, tmp_path):
    """One response -> two records (``also_assertions``) is preserved by the pin."""
    from runtime.raw_manifest import RawManifest
    from runtime.transport import FakeTransport, TransportResponse

    case_id = "CVE-2024-10924__9_1_1_1_2fa_on"
    base = "http://127.0.0.1:8830"
    body = b'{"code":"rest_missing_callback_param","message":"Missing parameter(s): user_id"}'
    transport = FakeTransport(default_response=TransportResponse(
        status=400, reason="Bad Request", body=body,
        headers={"content-type": "application/json; charset=UTF-8",
                 "content-length": str(len(body))}))
    adapter = LiveAdapter(bridge=services.bridge, knowledge=services.knowledge,
                          transport=transport,
                          target_config={case_id: {"base_url": base}},
                          raw_dir=tmp_path / "raw",
                          raw_manifest=RawManifest("d089", repo_root=REPO),
                          evidence_contracts=services.live_contracts, repo_root=REPO)
    outcome = adapter.lookup(services.bridge.assessment_id(case_id), "probe_two_fa_route")
    assert outcome["status"] == "ok"
    assert {record["condition_id"] for record in outcome["records"]} == {
        "p_2fa_enabled", "p_skip_onboarding_route"}
    assert {record["probe_id"] for record in outcome["records"]} == {"probe_two_fa_route"}
    assert len(transport.requests) == 1
    assert transport.requests[0]["body"] == "{}"


def test_apply_post_pins_false_reproduces_the_pre_d089_behaviour():
    """Documents the bug D-089 fixes: without the pin layer v2 sends ``{…}``."""
    plain = load_live_contracts(apply_post_pins=False)
    assert getattr(plain, "post_pins") == {}
    adapter = LiveAdapter(bridge=object(), knowledge=KnowledgeAdapter(), transport=None,
                          target_config={}, raw_dir=Path(tempfile.mkdtemp(prefix="d089-")),
                          evidence_contracts=plain)
    assert adapter.request_source("CVE-2022-21661", "probe_fixture_route") == "mapping"
    assert "…".encode() in wire_body(adapter.effective_request(
        "CVE-2022-21661", "probe_fixture_route")["body"])


# --------------------------------------------------------------------------- #
# 3. the pin loader fails closed
# --------------------------------------------------------------------------- #
def _tampered(tmp_path: Path, mutate) -> Path:
    document = json.loads(post_pins_mod.POST_PINS_PATH.read_text(encoding="utf-8"))
    mutate(document)
    path = tmp_path / "post-pins.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


@pytest.mark.parametrize("mutate, reason", [
    (lambda d: d["pins"]["CVE-2024-10924"]["probe_two_fa_route"].update(
        wire_body_sha256="0" * 64), "wire body hash"),
    (lambda d: d["pins"]["CVE-2022-21661"]["probe_fixture_route"].update(
        mapping_request_sha256="0" * 64), "mapping request hash"),
    (lambda d: d["pins"]["CVE-2023-6553"]["probe_direct_file_reachable"].update(
        request={"body": None, "path": "/evil.php"}), "only 'body'"),
    (lambda d: d["pins"].update({"CVE-2019-8942": {"probe_x": {"request": {"body": None}}}}),
     "allowlist"),
])
def test_bad_pin_documents_are_refused(tmp_path, mutate, reason):
    path = _tampered(tmp_path, mutate)
    with pytest.raises(post_pins_mod.PostPinsError):
        post_pins_mod.load_post_pins(path, expected_sha256=None)


def test_a_stale_pin_file_is_refused(tmp_path):
    path = _tampered(tmp_path, lambda d: d.update({"notes": ["edited"]}))
    with pytest.raises(post_pins_mod.PostPinsError):
        post_pins_mod.load_post_pins(path)  # the recorded sha256 no longer matches


def test_a_pin_that_collides_with_a_request_override_is_refused():
    overrides = {"probe_fixture_route": {"body": "something-else"}}
    with pytest.raises(post_pins_mod.PostPinsError):
        post_pins_mod.load_post_pins(request_overrides=overrides)


# --------------------------------------------------------------------------- #
# 4. baseline recipe: the campaign default policy + the three pinned bodies
# --------------------------------------------------------------------------- #
def test_recipe_default_policy_is_the_pinned_observation_post(default_recipe):
    assert default_recipe["method_policy"] == recipe_mod.POLICY_PINNED_OBSERVATION_POST
    assert default_recipe["allowed_methods"] == ["GET", "HEAD", "POST"]
    assert default_recipe["allowed_post_probes"] == sorted(
        f"{cve}/{probe}" for cve, probe in recipe_mod.PINNED_OBSERVATION_POST_PROBES)
    assert default_recipe["totals"]["n_probe_steps"] == 59
    assert default_recipe["totals"]["n_wire_requests"] == 55
    assert default_recipe["totals"]["n_probe_steps_by_method"] == {"GET": 48, "HEAD": 3, "POST": 8}
    post_steps = [(case["cve_id"], step["probe_id"])
                  for case in default_recipe["cases"].values()
                  for step in case["steps"] if step["method"] == "POST"]
    assert set(post_steps) == set(PINNED.items())
    assert len(post_steps) == 8


@pytest.mark.parametrize("cve_id, probe_id", sorted(PINNED.items()))
def test_recipe_pin_wire_body_equals_the_v2_wire_body(default_recipe, adapter, cve_id, probe_id):
    step = _recipe_step(default_recipe, cve_id, probe_id)
    assert wire_body(step["body"]) == EXPECTED_WIRE_BODY[(cve_id, probe_id)]
    assert wire_body(step["body"]) == wire_body(
        adapter.effective_request(cve_id, probe_id).get("body"))
    assert step["body_source"] and step["body_note"]


def test_recipe_10924_pin_strips_the_mapping_note_and_sends_json(default_recipe):
    step = _recipe_step(default_recipe, "CVE-2024-10924", "probe_two_fa_route")
    assert step["body"] == "{}"
    assert step["headers"] == ["content-type: application/json"]
    assert step["also_maps_to"] == ["p_skip_onboarding_route"]


def test_recipe_21661_pin_is_the_benign_manifest_body(default_recipe):
    step = _recipe_step(default_recipe, "CVE-2022-21661", "probe_fixture_route")
    assert step["body"] == EXPECTED_WIRE_BODY[
        ("CVE-2022-21661", "probe_fixture_route")].decode("utf-8")
    assert "ecs_ajax_settings" in step["body"] and "{…}" not in step["body"]
    assert step["body_source"].endswith("captures-v4/MANIFEST-2026-10-25.md")


def test_recipe_6553_pin_is_a_bodiless_post_with_18_headers(default_recipe):
    step = _recipe_step(default_recipe, "CVE-2023-6553", "probe_direct_file_reachable")
    assert step["body"] is None
    assert wire_body(step["body"]) == b""
    headers = {}
    for entry in step["headers"]:
        name, _, value = entry.partition(":")
        headers[name.strip().lower()] = value.strip()
    assert headers == EXPECTED_6553_HEADERS


def test_policy_allowlist_is_not_a_general_post_policy(cohort, mapping_info, monkeypatch):
    """A verified POST probe outside the three pairs is ``not_run``, not sent."""
    extra_probe = "probe_extra_post_outside_allowlist"
    spec = {"regex": r"Stable tag:\s*([0-9][0-9A-Za-z.\-]*)", "kind": "version",
            "product": "wordpress"}
    monkeypatch.setitem(build_inputs.VERIFIED_EXTRACTORS, ("CVE-2017-1001000", extra_probe), spec)
    monkeypatch.setitem(recipe_mod.CAPTURE_DIALECT, ("CVE-2017-1001000", extra_probe), None)
    mapping = copy.deepcopy(mapping_info["mapping"])
    mapping["CVE-2017-1001000"]["method"]["probes"].append({
        "id": extra_probe,
        "request": {"method": "POST", "path": "/wp-admin/admin-ajax.php",
                    "headers": ["Content-Type: application/x-www-form-urlencoded"],
                    "body": "action=probe"},
        "maps_to": "p_version_observed",
        "validation": {"status": "verified"},
    })
    recipe = recipe_mod.build_recipe(mapping, cohort,
                                     policy=recipe_mod.POLICY_PINNED_OBSERVATION_POST)
    excluded = [item for case in recipe["cases"].values()
                for item in case["excluded_probes"] if item["probe_id"] == extra_probe]
    n_cve_cases = sum(1 for case in cohort["cases"] if case["cve_id"] == "CVE-2017-1001000")
    assert n_cve_cases >= 1 and len(excluded) == n_cve_cases
    assert {item["reason"] for item in excluded} == {"method_not_in_policy:POST"}
    assert {item["status"] for item in excluded} == {"not_run"}
    planned = [(case["cve_id"], step["probe_id"]) for case in recipe["cases"].values()
               for step in case["steps"] if step["method"] == "POST"]
    assert set(planned) == set(PINNED.items())
    # the opt-out that does send any verified POST still plans it
    broad = recipe_mod.build_recipe(mapping, cohort, policy=recipe_mod.POLICY_VERIFIED_POST)
    assert any(step["probe_id"] == extra_probe
               for case in broad["cases"].values() for step in case["steps"])


def test_get_head_only_policy_still_records_the_three_probes_not_run(cohort, mapping_info):
    recipe = recipe_mod.build_recipe(mapping_info["mapping"], cohort,
                                     policy=recipe_mod.POLICY_GET_HEAD)
    reasons = [item["reason"] for case in recipe["cases"].values()
               for item in case["excluded_probes"] if item["probe_id"] in
               {probe for _, probe in PINNED.items()}]
    assert reasons and set(reasons) == {"method_not_in_policy:POST"}


# --------------------------------------------------------------------------- #
# 5. 6553 completeness (D-089 §3) through the real extract_case
# --------------------------------------------------------------------------- #
def test_6553_complete_empty_is_a_valid_empty_body_success(tmp_path):
    entry, report = _pin_case(tmp_path, "complete-empty", meta={
        "complete": True, "received_bytes": 0, "declared_content_length": 0,
        "incomplete_reason": None})
    assert report["status"] == "ran"
    observation = entry["observations"][0]
    assert observation["condition_id"] == "p_plugin_files_present"
    assert observation["predicate_value"] is True
    projection = observation["capture_projection"]
    assert projection["lines"] == ["### RESPONSE 200 (0 bytes)"]
    assert projection["detail"]["framing"]["ok"] is True
    assert projection["detail"]["empty_body_success"] is True


def test_6553_incomplete_zero_of_63_is_unknown_and_annotated_as_such(tmp_path):
    entry, report = _pin_case(tmp_path, "incomplete-0-of-63", meta={
        "complete": False, "received_bytes": 0, "declared_content_length": 63,
        "incomplete_reason": "IncompleteRead(0 of 63)"})
    assert entry["observations"] == []
    assert report["status"] == "ran_no_evidence"
    probe = report["probes"][0]
    assert probe["status"] == "ran_no_evidence"
    assert probe["capture_projection"]["matched"] is False
    assert "incomplete framing" in probe["capture_projection"]["detail"]["reason"]
    entry_unobserved = entry["unobserved"][0]
    assert entry_unobserved["condition_id"] == "p_plugin_files_present"
    assert entry_unobserved["observed"] is None
    assert entry_unobserved["capture"] == "captures/incomplete-0-of-63.txt"
    assert "incomplete framing" in entry_unobserved["reason"]
    assert "0 bytes)" not in entry_unobserved["reason"]


@pytest.mark.parametrize("meta, needle, index", [
    ({"complete": True, "received_bytes": 0, "declared_content_length": None},
     "no declared Content-Length", 1),
    ({"complete": True, "received_bytes": 10, "declared_content_length": 63},
     "framing mismatch", 2),
    ({"received_bytes": 0, "declared_content_length": 0}, "'complete' flag", 3),
])
def test_6553_untrustworthy_framing_is_unknown(tmp_path, meta, needle, index):
    entry, report = _pin_case(tmp_path, f"bad-{index}", meta=meta)
    assert entry["observations"] == []
    assert report["status"] == "ran_no_evidence"
    projection = report["probes"][0]["capture_projection"]
    assert projection["matched"] is False and projection["lines"] == []
    assert needle in projection["detail"]["reason"]


def test_6553_sidecar_and_captured_content_length_must_agree(tmp_path):
    """A sidecar that agrees with itself but not with the captured header is contradictory."""
    entry, report = _pin_case(tmp_path, "sidecar-header-mismatch", meta={
        "complete": True, "received_bytes": 0, "declared_content_length": 0},
        header_length=63)
    assert entry["observations"] == []
    assert report["status"] == "ran_no_evidence"
    projection = report["probes"][0]["capture_projection"]
    assert "framing mismatch" in projection["detail"]["reason"]
    assert "Content-Length header declares 63" in projection["detail"]["reason"]


def test_6553_historical_ingress_capture_no_longer_yields_true(tmp_path):
    """The 2026-11-10 ingress capture is 0 of 63 with no sidecar -> Unknown (D-081/D-089)."""
    source = RUNS / "amh" / "raw"
    capture = next(iter(sorted(source.glob("*/probe_direct_file_reachable-0.txt"))))
    view = projection_mod.parse_response(capture.read_text(encoding="utf-8", errors="replace"))
    assert view.status == 200 and view.header("content-length") == "63"
    assert view.body == ""

    out = tmp_path / "historical"
    rel = "captures/historical-6553.txt"
    target = out / rel
    target.parent.mkdir(parents=True)
    target.write_text(capture.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
    case = {"case_id": "CVE-2023-6553__1_3_7_active", "cve_id": "CVE-2023-6553",
            "token": "amh", "app_group": "wp_plugin"}
    recipe_case = {"steps": [{"probe_id": "probe_direct_file_reachable",
                              "condition_id": "p_plugin_files_present",
                              "capture_dialect": "response_bytes", "also_maps_to": []}],
                   "excluded_probes": []}
    acquisition = {"steps": [{"probe_ids": ["probe_direct_file_reachable"], "status": "ran",
                              "capture": rel, "http_status": 200, "received_bytes": 0,
                              "complete": None}]}
    entry, report = extract_mod.extract_case(case, recipe_case, acquisition,
                                             mapping=harness.load_mapping()["mapping"],
                                             out_root=out)
    assert entry["observations"] == []
    assert report["status"] == "ran_no_evidence"
    assert report["probes"][0]["capture_projection"]["matched"] is False
