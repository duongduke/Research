"""Phase 52 — CVE-2019-6340: promote the JSON:API route probe, make the link-field
precondition observable, and keep the actor precondition unobserved.

Context (CURRENT_STATE §232).  The 6340 JSON:API path is
``path_jsonapi.all_of = [p_jsonapi_route_on, p_link_field_fixture,
p_auth_content_creation]``.  Before this amendment:

* ``probe_jsonapi_route`` was ``pending`` -> the G7 gate returned Unknown even on a
  real ``200 + data/links`` response (round-2 measure, ``dnw``);
* ``p_link_field_fixture`` was ``observable: false`` with the note "observable only
  with a permission/field list" — falsified by the D-106 control capture, whose
  positive body literally carries ``"field_link": {"uri": …}`` in an
  unauthenticated JSON:API ``node--article`` resource;
* ``p_auth_content_creation`` stays ``observable: false``: an actor's content
  creation permission has no unauthenticated HTTP signal under D-067.

What this module pins (all offline: no socket, no API, no lab, no benchmark):

1. the amendment protocol — byte-identical archive, live pins, preamble chain;
2. the structural diff is confined to the three intended leaves + one new probe,
   and the two other 6340 probes are byte-identical;
3. the control captures cited by the mapping verify against their own SHA256SUMS
   and their recorded status/body hashes;
4. the link-field signal really is in the positive body (and absent from the
   negative one), and the probe's interpretation treats ``null`` as ambiguity;
5. the runtime effect: ``probe_jsonapi_route`` now decides True (G7 open) while a
   404-derived True/False can only stay Unknown (one-sided, G7 + v7 contract), and
   the pending link-field probe still cannot decide anything.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

import pytest
import yaml

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
RECOLLECT = FUSION_ROOT / "arm-u" / "benchmark-n63" / "baseline-recollect"
for _path in (RECOLLECT, FUSION_ROOT, REPO / "experiments" / "methods"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from rules import claims  # noqa: E402
from runtime.ledger import Ledger  # noqa: E402
from schemas import Claim, Observation  # noqa: E402

CVE = "CVE-2019-6340"
CASE = "CVE-2019-6340__rest_off_jsonapi_on_869"

MAPPING = REPO / "notes" / "collector-mapping-30cve.md"
ARCHIVE = REPO / "notes" / "archive" / (
    "collector-mapping-30cve-D107-5c9291c5-superseded-2026-11-24.md")
#: the 2026-11-24 state this phase proves (the CVE-2019-6340 amendment).  It is no
#: longer the live file: GĐ4 P3 (2026-11-25) amended the mapping again under D-105 and
#: archived these bytes, so the proof compares the two **archives** and pins the live
#: file separately.
AFTER = REPO / "notes" / "archive" / (
    "collector-mapping-30cve-GD4-5c611094-superseded-2026-11-25.md")
OLD_SHA256 = "5c9291c5bd282c1cd89420306a1ddc2917e05c7680a33be935d603d7cd15b2e2"
NEW_SHA256 = "5c61109439e7b8cd3722b84c95966591ac170a47f61c9904a62eaa3567152c90"
#: the live mapping after GĐ4 P3 (phase 57 proves that amendment)
LIVE_MAPPING_SHA256 = "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d"
#: the live mapping after GĐ4 P3 (phase 57 proves that amendment)

LIVE_CONTRACTS = FUSION_ROOT / "config" / "evidence-contracts-live.json"
LIVE_V6 = FUSION_ROOT / "config" / "evidence-contracts-live-v6.json"
LIVE_SHA256 = "82f7f7e74c995ee26db1f2ad92da12d0286f50203351aac82e04d370734261bd"
LIVE_V6_SHA256 = "12f1746fa843c9bb9aded45a546046614ef1677b72597153c0b655f8cbf1f94c"

CONTROLS = (FUSION_ROOT / "arm-u" / "benchmark-n63" / "offline-review"
            / "controls-d106-6340")
PAIR = CONTROLS / "captures" / CVE / "control-pair"
POSITIVE = PAIR / "01-enabled-GET-jsonapi-node-article"
NEGATIVE = PAIR / "02-disabled-GET-jsonapi-node-article"
POSITIVE_BODY_SHA = "3f6289f38521cde54200e5c9baa152c729b5f2190a093206161232e8df2a3fa6"
NEGATIVE_BODY_SHA = "9a3b6e0c37d18fc624ba794ed190da3c711427c4035f5bf4122b03f867337306"

JSONAPI_CONDITION = "p_jsonapi_route_on"
JSONAPI_CHECK = "probe_jsonapi_route"
LINK_CONDITION = "p_link_field_fixture"
LINK_CHECK = "probe_link_field_attribute"
AUTH_CONDITION = "p_auth_content_creation"
AUTH_CHECK = "probe_login_form"
REST_CHECK = "probe_rest_route"

#: fields the promotion is allowed to touch inside ``probe_jsonapi_route.validation``
ALLOWED_PROMOTION_FIELDS = {"status", "control_state_ids", "artifact_refs", "note"}


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _parse_mapping(path: Path) -> dict:
    out: dict = {}
    for chunk in Path(path).read_text(encoding="utf-8").split("```yaml")[1:]:
        loaded = yaml.safe_load(chunk.split("```")[0])
        if isinstance(loaded, dict):
            out.update(loaded)
    return out


def _probe(mapping: dict, probe_id: str) -> dict:
    probes = [item for item in (mapping[CVE].get("method") or {}).get("probes") or []
              if item.get("id") == probe_id]
    assert len(probes) == 1, f"{probe_id} must exist exactly once"
    return probes[0]


def _walk_paths(before, after, path=""):
    out = []
    if type(before) is not type(after):
        return [path]
    if isinstance(before, dict):
        for key in set(before) | set(after):
            if key not in before or key not in after:
                out.append(f"{path}/{key}")
            else:
                out.extend(_walk_paths(before[key], after[key], f"{path}/{key}"))
    elif isinstance(before, list):
        if len(before) != len(after):
            out.append(path)
        else:
            for index, (left, right) in enumerate(zip(before, after)):
                out.extend(_walk_paths(left, right, f"{path}[{index}]"))
    elif before != after:
        out.append(path)
    return out


def _raw_text(directory: Path) -> str:
    head = (directory / "response.head").read_bytes().decode("latin-1")
    body = (directory / "response.body").read_bytes().decode("utf-8", "replace")
    return head + "\n" + body


def _meta(directory: Path) -> dict:
    return json.loads((directory / "meta.json").read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- #
# 1. the amendment protocol: archive, live pins, preamble chain
# --------------------------------------------------------------------------- #
def test_the_superseded_mapping_is_archived_byte_identical():
    assert ARCHIVE.exists()
    assert _sha256(ARCHIVE) == OLD_SHA256
    assert AFTER.exists()
    assert _sha256(AFTER) == NEW_SHA256
    assert _sha256(MAPPING) == LIVE_MAPPING_SHA256
    assert len({OLD_SHA256, NEW_SHA256, LIVE_MAPPING_SHA256}) == 3


def test_every_live_mapping_pin_follows_the_amendment():
    from adapters.knowledge import MAPPING_SHA256 as runtime_pin

    assert runtime_pin == LIVE_MAPPING_SHA256
    assert _sha256(MAPPING) == runtime_pin

    import harness as methods_harness

    assert methods_harness.MAPPING_SHA256 == LIVE_MAPPING_SHA256
    assert methods_harness.load_mapping()["sha256"] == LIVE_MAPPING_SHA256

    import build_inputs

    assert build_inputs.MAPPING_SHA256 == LIVE_MAPPING_SHA256

    builder = (FUSION_ROOT / "arm-u" / "benchmark-n63"
               / "build_freeze_manifest_n63_campaign.py")
    text = builder.read_text(encoding="utf-8")
    assert f'MAPPING_SHA256 = "{LIVE_MAPPING_SHA256}"' in text
    assert f'MAPPING_SHA256 = "{NEW_SHA256}"' not in text
    # the superseded revision stays reachable as an archive pin
    assert AFTER.name in text


def test_the_preamble_records_the_amendment_and_the_refused_condition():
    text = AFTER.read_text(encoding="utf-8")
    assert "Amendment 2026-11-24 (D-105 protocol, CVE-2019-6340" in text
    assert OLD_SHA256 in text
    assert "collector-mapping-30cve-D107-5c9291c5-superseded-2026-11-24.md" in text
    # the one-sided promotion is stated, not implied
    assert "MỘT PHÍA" in text and "404" in text
    # the untouched actor precondition is named as a pending DECISION
    assert AUTH_CONDITION in text and "KHÔNG đổi" in text and "decision riêng" in text


# --------------------------------------------------------------------------- #
# 2. the diff is confined, and the other 6340 probes do not move
# --------------------------------------------------------------------------- #
def test_the_structured_diff_is_confined_to_the_intended_leaves():
    before = _parse_mapping(ARCHIVE)
    after = _parse_mapping(AFTER)
    assert set(before) == set(after) and len(before) == 32

    # exactly one CVE block changed
    changed_blocks = [cve for cve in before if before[cve] != after[cve]]
    assert changed_blocks == [CVE]

    paths = _walk_paths(before[CVE], after[CVE])
    assert paths, "the amendment must change something"
    allowed = {
        f"/reference/conditions/{LINK_CONDITION}/observable",
        f"/reference/conditions/{LINK_CONDITION}/note",
        # the probes list grew by exactly one block
        "/method/probes",
    }
    for path in paths:
        if path.startswith("/method/probes[2]"):
            continue                      # the whole new probe block is added
        assert path in allowed, f"change outside the intended leaves: {path}"
    assert len(after[CVE]["method"]["probes"]) == len(
        before[CVE]["method"]["probes"]) + 1
    assert after[CVE]["method"]["probes"][2]["id"] == LINK_CHECK


def test_the_two_other_6340_probes_are_byte_identical():
    before = _parse_mapping(ARCHIVE)
    after = _parse_mapping(AFTER)
    for probe_id in (REST_CHECK, AUTH_CHECK):
        assert _probe(after, probe_id) == _probe(before, probe_id), probe_id
    # and literal text too (no reflow/whitespace drift inside their blocks)
    old_text = ARCHIVE.read_text(encoding="utf-8")
    new_text = AFTER.read_text(encoding="utf-8")

    def block(text, probe_id):
        start = text.index(f"      - id: {probe_id}")
        end = text.index("      - id: ", start + 10)
        return text[start:end]

    assert block(new_text, REST_CHECK) == block(old_text, REST_CHECK)
    assert block(new_text, AUTH_CHECK) == block(old_text, AUTH_CHECK)


def test_the_promotion_only_touches_validation_and_keeps_the_interpretation():
    before = _parse_mapping(ARCHIVE)
    after = _parse_mapping(AFTER)
    old = _probe(before, JSONAPI_CHECK)
    new = _probe(after, JSONAPI_CHECK)

    assert new["request"] == old["request"]
    assert new["maps_to"] == old["maps_to"] == JSONAPI_CONDITION
    assert new["interpret"] == old["interpret"]
    assert new["validation"]["status"] == "verified"
    assert old["validation"]["status"] == "pending"
    for key in set(old["validation"]) | set(new["validation"]):
        if key in ALLOWED_PROMOTION_FIELDS:
            continue
        assert new["validation"].get(key) == old["validation"].get(key)
    # the control state ids name the dev clone, never a scored case
    joined = " ".join(new["validation"]["control_state_ids"])
    assert "d106_" in joined
    for scored in ("dnw", "7fq", "gc9", "9j6"):
        assert scored not in joined


def test_the_new_probe_is_read_only_and_replays_the_captured_request():
    amended = _parse_mapping(AFTER)
    probe = _probe(amended, LINK_CHECK)
    assert probe["maps_to"] == LINK_CONDITION
    assert probe["request"] == {
        "method": "GET",
        "path": "/jsonapi/node/article",
        "headers": ["Accept: application/vnd.api+json"],
    }
    assert "body" not in probe["request"]
    assert "state_changing" not in probe["request"]
    assert probe["validation"]["status"] == "pending"
    # the capture's own effective request is exactly that
    positive_request = (POSITIVE / "request.txt").read_text(encoding="utf-8")
    assert "GET /jsonapi/node/article HTTP/1.1" in positive_request
    assert "Accept: application/vnd.api+json" in positive_request
    assert "authentication: none" in positive_request


def test_the_paths_and_the_contract_are_unchanged():
    before = _parse_mapping(ARCHIVE)
    after = _parse_mapping(AFTER)
    assert after[CVE]["reference"]["paths"] == before[CVE]["reference"]["paths"]
    assert after[CVE]["method"]["contract"] == before[CVE]["method"]["contract"]
    path_jsonapi = next(item for item in after[CVE]["reference"]["paths"]
                        if item["id"] == "path_jsonapi")
    assert path_jsonapi["all_of"] == [JSONAPI_CONDITION, LINK_CONDITION, AUTH_CONDITION]


def test_the_actor_precondition_is_not_promoted():
    """No fabricated `observable: true` and no fabricated probe for the role."""
    amended = _parse_mapping(AFTER)
    archived = _parse_mapping(ARCHIVE)
    condition = amended[CVE]["reference"]["conditions"][AUTH_CONDITION]
    assert condition["observable"] is False
    assert condition == archived[CVE]["reference"]["conditions"][AUTH_CONDITION]
    login = _probe(amended, AUTH_CHECK)
    assert login["validation"]["status"] == "needs_control"
    assert "role" in login["interpret"]["ambiguity_when"]
    # the mapping has exactly one probe mapping to the actor condition, unchanged
    mapped = [item["id"] for item in amended[CVE]["method"]["probes"]
              if item.get("maps_to") == AUTH_CONDITION]
    assert mapped == [AUTH_CHECK]


def test_the_cohort_status_counts_moved_by_exactly_one_promotion_and_one_probe():
    def counts(mapping):
        out: dict = {}
        for block in mapping.values():
            for probe in (block.get("method") or {}).get("probes") or []:
                status = (probe.get("validation") or {}).get("status")
                out[status] = out.get(status, 0) + 1
        return out

    def observable_false(mapping):
        return sum(1 for block in mapping.values()
                   for spec in ((block.get("reference") or {}).get("conditions") or {}).values()
                   if (spec or {}).get("observable") is False)

    before = counts(_parse_mapping(ARCHIVE))
    after = counts(_parse_mapping(AFTER))
    assert after["verified"] == before["verified"] + 1
    assert after["pending"] == before["pending"]          # -1 promoted, +1 new probe
    assert after["needs_control"] == before["needs_control"]
    assert sum(after.values()) == sum(before.values()) + 1
    assert observable_false(_parse_mapping(AFTER)) == \
        observable_false(_parse_mapping(ARCHIVE)) - 1


def test_the_section_a_table_matches_the_file_it_claims_to_count():
    """The statistics block is recomputed from the YAML, so it cannot drift silently."""
    text = MAPPING.read_text(encoding="utf-8")
    section = text.split("### A. Probe status tổng hợp", 1)[1]
    rows = {}
    for line in section.splitlines():
        line = line.strip()
        if not line.startswith("| CVE"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 5:
            continue
        cve = cells[0].split(" (")[0]
        try:
            rows[cve] = tuple(int(cell) for cell in cells[1:])
        except ValueError:
            continue
    assert rows, "the statistics table must be present and parseable"

    mapping = _parse_mapping(MAPPING)
    computed = {}
    for cve, block in mapping.items():
        status = {"verified": 0, "pending": 0, "needs_control": 0}
        for probe in (block.get("method") or {}).get("probes") or []:
            status[(probe.get("validation") or {}).get("status")] += 1
        false_count = sum(
            1 for spec in ((block.get("reference") or {}).get("conditions") or {}).values()
            if (spec or {}).get("observable") is False)
        computed[cve] = (status["verified"], status["pending"],
                         status["needs_control"], false_count)
    assert set(rows) == set(computed), (set(rows) ^ set(computed))
    assert rows == computed
    assert rows[CVE] == (1, 2, 1, 2)


# --------------------------------------------------------------------------- #
# 3. the cited control captures are real and complete
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("directory", [POSITIVE, NEGATIVE], ids=["positive", "negative"])
def test_the_cited_control_directory_verifies_against_its_sha256sums(directory):
    assert directory.is_dir(), directory
    checked = 0
    for line in (directory / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        digest, name = line.split(None, 1)
        target = directory / name.lstrip("*")
        assert target.is_file(), target
        if target.name == "SHA256SUMS":
            continue
        assert _sha256(target) == digest, target
        checked += 1
    assert checked >= 5
    meta = _meta(directory)
    assert meta["method"] == "GET"
    assert meta["accept"] == "application/vnd.api+json"
    assert meta["authentication"] == "-"
    assert meta["redirects_followed"] == 0
    assert meta["body_complete"] is True
    assert _sha256(directory / "response.body") == meta["body_sha256"]


def test_the_control_statuses_and_body_hashes_are_the_ones_the_mapping_quotes():
    positive, negative = _meta(POSITIVE), _meta(NEGATIVE)
    assert positive["http_status"] == 200
    assert negative["http_status"] == 404
    assert positive["body_sha256"] == POSITIVE_BODY_SHA
    assert negative["body_sha256"] == NEGATIVE_BODY_SHA
    note = _probe(_parse_mapping(AFTER), JSONAPI_CHECK)["validation"]["note"]
    assert POSITIVE_BODY_SHA[:8] in note
    assert NEGATIVE_BODY_SHA[:8] in note
    assert "COLLECTED — DISCRIMINATING" in (
        CONTROLS / "CONTROL-CAPTURES-2026-11-23.md").read_text(encoding="utf-8")


def test_the_link_field_signal_is_in_the_positive_body_and_not_in_the_negative():
    positive = json.loads((POSITIVE / "response.body").read_bytes())
    assert sorted(positive) == ["data", "jsonapi", "links"]
    fields = [resource["attributes"].get("field_link", "<absent>")
              for resource in positive["data"] if resource["type"] == "node--article"]
    # one populated link item and one empty (null) field: null alone is NOT proof
    link_items = [item for item in fields if isinstance(item, dict)]
    assert link_items and link_items[0]["uri"] == "http://example.com/benign"
    assert set(link_items[0]) >= {"uri", "title", "options"}
    assert None in fields

    negative_body = (NEGATIVE / "response.body").read_bytes()
    with pytest.raises(json.JSONDecodeError):
        json.loads(negative_body)
    assert b"field_link" not in negative_body


def test_the_link_probe_treats_null_as_ambiguity_and_link_shape_as_true():
    probe = _probe(_parse_mapping(AFTER), LINK_CHECK)
    interpret = probe["interpret"]
    assert "`uri`" in interpret["true_when"] and "link-item" in interpret["true_when"]
    assert "KHÔNG phải link-item" in interpret["false_when"]
    assert "`field_link = null`" in interpret["ambiguity_when"]
    # null must never be the False signal
    assert "null" not in interpret["false_when"]
    assert "404" in interpret["ambiguity_when"]
    assert probe["validation"]["status"] == "pending"


# --------------------------------------------------------------------------- #
# 4. the live contract v7 enforces the one-sided interpretation
# --------------------------------------------------------------------------- #
def test_the_live_contract_v7_pins_the_executable_jsonapi_contract():
    assert _sha256(LIVE_CONTRACTS) == LIVE_SHA256
    assert _sha256(LIVE_V6) == LIVE_V6_SHA256
    document = json.loads(LIVE_CONTRACTS.read_text(encoding="utf-8"))
    assert document["version"] == "fusion-v2/evidence-contracts-live-7"
    assert len(document["checks"]) == 15
    contract = document["checks"][JSONAPI_CHECK]
    assert contract["assertion"] == JSONAPI_CONDITION
    assert contract["false_when"] is None
    assert contract["ambiguity_when"]["pattern"]
    assert document["body_required"][JSONAPI_CHECK] is True
    # v7 keeps every v6 check byte-identical
    v6 = json.loads(LIVE_V6.read_text(encoding="utf-8"))
    for check_id, spec in v6["checks"].items():
        assert document["checks"][check_id] == spec, check_id


def test_the_executable_contract_matches_the_captured_responses():
    import re

    contract = json.loads(LIVE_CONTRACTS.read_text(encoding="utf-8"))["checks"][JSONAPI_CHECK]
    true_when = contract["true_when"]["pattern"]
    ambiguity = contract["ambiguity_when"]["pattern"]
    positive, negative = _raw_text(POSITIVE), _raw_text(NEGATIVE)
    assert re.search(true_when, positive, re.MULTILINE)
    assert not re.search(true_when, negative, re.MULTILINE)
    assert re.search(ambiguity, negative, re.MULTILINE)
    assert not re.search(ambiguity, positive, re.MULTILINE)
    # the Drupal 404 page carries `data-drupal-*` attributes; the true pattern must
    # require the JSON:API envelope, not the bare token `data`
    assert b"data-drupal" in (NEGATIVE / "response.body").read_bytes()


# --------------------------------------------------------------------------- #
# 5. the runtime effect (offline): G7 opens for the promoted probe only
# --------------------------------------------------------------------------- #
def _observation(services, request, cve_id, *, check_id, condition_id, excerpt):
    return Observation(
        observation_id="obs-6340", run_id="run-6340", assessment_id=request.assessment_id,
        task_id="task-6340", target_id=request.target_id, component="test", cve_id=cve_id,
        actor_scope=request.actor_scope, timestamp="2026-11-24T00:00:00Z",
        tool="live-http", tool_version="0", check_id=check_id,
        execution_status="ok", artifact_refs=[f"runs/test/raw/{check_id}.txt"],
        artifact_hashes=["a" * 64], acquisition_mode="live",
        result={"condition_id": condition_id, "excerpt": excerpt,
                "excerpt_sha256": hashlib.sha256(excerpt.encode()).hexdigest(),
                "response_complete": True},
    )


def _claim(request, cve_id, *, check_id, assertion, value, observation):
    return Claim(
        claim_id="claim-6340", run_id="run-6340", assessment_id=request.assessment_id,
        assertion_id=assertion, value=value, evidence_refs=[observation.observation_id],
        source_group=f"evidence:{check_id}",
        scope={"assessment_id": request.assessment_id, "target_id": request.target_id,
               "cve_id": cve_id, "access_model": request.access_model,
               "actor_scope": request.actor_scope},
        acceptance="pending", reason="phase 52",
        details={"check_id": check_id,
                 "excerpt_sha256": observation.result["excerpt_sha256"]},
    )


def _accept(services, *, check_id, assertion, value, excerpt):
    import cli

    assessment_id = services.bridge.assessment_id(CASE)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    knowledge = services.knowledge.get(cve_id)
    request = services.bridge.assessment_request(
        assessment_id, allowed_paths=cli._allowed_paths(knowledge))
    observation = _observation(services, request, cve_id, check_id=check_id,
                               condition_id=assertion, excerpt=excerpt)
    claim = _claim(request, cve_id, check_id=check_id, assertion=assertion, value=value,
                   observation=observation)
    return claims.accept(
        claim, knowledge=knowledge, request=request,
        observations={observation.observation_id: observation},
        artifact_verifier=lambda ref, digest: True,
        evidence_contracts=services.live_contracts,
    )


def test_the_promoted_probe_now_decides_true_on_the_jsonapi_document(services):
    decided = _accept(services, check_id=JSONAPI_CHECK, assertion=JSONAPI_CONDITION,
                      value="True", excerpt=_raw_text(POSITIVE))
    assert decided.acceptance == "accepted", decided.reason
    assert decided.value == "True"
    assert decided.details["verification"]["checks"]["g7"] == "verified"


def test_the_disabled_state_can_never_become_a_decisive_false(services):
    """One-sided by construction: the frozen mapping calls a bare 404 ambiguous (G3)."""
    excerpt = _raw_text(NEGATIVE)
    for value in ("False", "True"):
        decided = _accept(services, check_id=JSONAPI_CHECK, assertion=JSONAPI_CONDITION,
                          value=value, excerpt=excerpt)
        assert decided.acceptance == "partial", decided.reason
        assert decided.value == "Unknown"


def test_the_pending_link_field_probe_cannot_decide_yet(services):
    """`observable: true` does not bypass G7: the probe is still `pending`."""
    decided = _accept(services, check_id=LINK_CHECK, assertion=LINK_CONDITION,
                      value="True", excerpt=_raw_text(POSITIVE))
    assert decided.acceptance == "pending", decided.reason
    assert decided.value == "Unknown"
    assert "G7" in decided.reason


def test_the_verifier_rejects_a_false_named_by_ansi_text_even_without_a_real_socket(
        services, tmp_path):
    """Sanity: a 5xx/HTML excerpt cannot be turned into a True claim either."""
    decided = _accept(services, check_id=JSONAPI_CHECK, assertion=JSONAPI_CONDITION,
                      value="True", excerpt="HTTP/1.1 500 Internal Server Error\n\nboom")
    assert decided.acceptance == "partial"
    assert decided.value == "Unknown"


# --------------------------------------------------------------------------- #
# 6. the baseline recipe keeps the new probe out (it is not verified)
# --------------------------------------------------------------------------- #
def test_the_baseline_recipe_records_the_new_probe_as_not_run():
    import cohort as cohort_mod
    import harness
    import recipe as recipe_mod

    manifest = FUSION_ROOT / "arm-u" / "benchmark-n63" / "freeze-manifest-n63-2026-11-09.json"
    info = harness.load_mapping()
    recipe = recipe_mod.build_recipe(
        info["mapping"], cohort_mod.load_cohort(manifest),
        policy=recipe_mod.POLICY_GET_HEAD, mapping_sha256=info["sha256"])

    entry = recipe["cases"][CASE]
    excluded = {item["probe_id"]: item["reason"] for item in entry["excluded_probes"]}
    assert excluded[LINK_CHECK] == "probe_not_verified:pending"
    # the promoted probe is still not planned: there is no verified extractor for it
    assert excluded[JSONAPI_CHECK] == "no_verified_extractor_mapping"
    assert LINK_CHECK not in [step["probe_id"] for step in entry["steps"]]
