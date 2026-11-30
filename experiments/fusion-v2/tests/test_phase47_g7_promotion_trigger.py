"""Phase 47 — D-105 G7 controls + D-106 scoped ``approved`` generation trigger.

Status of the two decisions implemented/guarded here:

* **D-105 (ACCEPTED 2026-11-22)** promotes three recon checks *after* a control
  capture exists.  No control exists in this revision, so this file pins the
  **current** state: all three sit in the frozen mapping with
  ``validation.status == pending``, the nuclei/live overlays carry no
  ``probe_additions`` entry for them, and the trusted control registry has no
  entry.  A control-driven flip is a *mapping amendment* (different mechanism from
  D-104's overlay flip) and is not performed here.
* **D-106 (ACCEPTED 2026-11-22)** opens the research+author branch for an
  ``approved`` catalog entry, but only for one pending observable condition that
  no *deciding* check covers and for which the stored packet documents a verified
  observation surface.  The CVE-2019-6340 surfaces are declared in
  ``config/observation-surfaces/CVE-2019-6340.json`` but their endpoint/signal
  evidence is not yet in the frozen public packet, so the real case still fails
  closed while a synthetic (``test-fixture``) packet exercises the mechanism.

Everything here is offline: no API, no lab, no SSH/Docker, no nuclei binary, no
benchmark.  The only files written are under ``tmp_path``.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

import cli
from adapters.benchmark import DEFAULT_CATALOG_VERSION
from adapters.knowledge import KnowledgeAdapter
from adapters.nuclei import with_nuclei_contracts
from provider.base import MockProvider
from runtime.coordinator import APPROVED_TRIGGER_BRANCH, Coordinator
from runtime.executor import Executor
from runtime.generation_funnel import build_generation_funnel
from runtime.ledger import Ledger
from runtime.nuclei_catalog import build_nuclei_plan
from runtime.observation_goal import load_observation_surfaces, select_observation_goal
from runtime.policy import (
    READ_ONLY_CONDITION_ALLOWANCE,
    read_only_condition_allowance,
    read_only_condition_authorizes,
    read_only_condition_paths,
    validate_request,
)
from runtime.template_draft import find_control_set
from runtime.template_research import (
    MockTemplateDrafter,
    build_drafter_messages,
    collect_sources,
)

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

CVE_6340 = "CVE-2019-6340"
CASE_6340 = "CVE-2019-6340__rest_on_869"
CASE_MISSING = "CVE-2015-3440__vuln"
CVE_MISSING = "CVE-2015-3440"

REST_CONDITION = "p_rest_module_on"
JSONAPI_CONDITION = "p_jsonapi_route_on"
LINK_FIELD_CONDITION = "p_link_field_fixture"
REST_CHECK = "probe_rest_route"
JSONAPI_CHECK = "probe_jsonapi_route"
#: D-109 (2026-11-24): the approved 6340 artifact is the DERIVED hal_json template
#: (same POST path/body/matcher, + Content-Type/Accept: application/hal+json).
_DERIVED_6340_SHA256 = "520cca139e491aa6b388252c6071df17538255ae2f513d75850be25e9d8b5105"

MAPPING = REPO / "notes" / "collector-mapping-30cve.md"

#: D-105: the three recon checks whose G7 status may only move after a control
#: capture exists.  (CVE, probe id, condition id) — probe/condition read from the
#: frozen mapping, never hard-coded into a runtime contract.
#: 2026-11-23: the two *discriminating* pairs were collected
#: (``offline-review/controls-d105/``) and their probes are now ``verified``;
#: ``probe_async_handler`` stays ``pending`` because it is not discriminating.
D105_CHECKS = (
    ("CVE-2015-3440", "probe_comment_form", "p_comments_open_on_post"),
    ("CVE-2024-28000", "probe_async_handler", "p_nopriv_async_handler"),
    ("CVE-2020-12625", "probe_login_page", "p_product_roundcube"),
)
D105_PROMOTED = frozenset({("CVE-2015-3440", "probe_comment_form"),
                           ("CVE-2020-12625", "probe_login_page")})

#: D-105 explicitly names this one as NOT G7-promotable (the nonce is present on
#: both the affected and the fixed build, so there is no discriminating pair).
D105_EXCLUDED = ("CVE-2023-32243", "p_eael_nonce_unauth")

#: D-104 promoted a *nuclei overlay* entry; that mechanism must never be mistaken
#: for a recon-check promotion.
NUCLEI_OVERLAY = FUSION_ROOT / "config" / "evidence-contracts-nuclei.json"
LIVE_CONTRACT = FUSION_ROOT / "config" / "evidence-contracts-live.json"
SURFACES_DIR = FUSION_ROOT / "config" / "observation-surfaces"


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
_ADVISORY = """\
<html><body>
<h1>Drupal 8.6 security release</h1>
<p>A site is only affected when the core REST module serves the entity route:
<code>GET /node/1?_format=hal_json</code> answers HTTP 200 with a hal_json body
while the module is enabled and a 403 or 404 status line while it is disabled.</p>
<p>The JSON:API entry point <code>GET /jsonapi</code> answers HTTP 200 with a
JSON document whose links object lists the resource collections.</p>
</body></html>
"""

_NVD = {
    "vulnerabilities": [{
        "cve": {
            "id": CVE_6340,
            "descriptions": [{
                "lang": "en",
                "value": ("Some field types do not properly sanitize data from non-form "
                          "sources, allowing remote code execution in Drupal 8."),
            }],
            "configurations": [{
                "nodes": [{
                    "cpeMatch": [{
                        "criteria": "cpe:2.3:a:drupal:drupal:*:*:*:*:*:*:*:*",
                        "vulnerable": True,
                        "versionStartIncluding": "8.6.0",
                        "versionEndExcluding": "8.6.10",
                    }],
                }],
            }],
        },
    }],
}

_CPE = {
    "cpe_match": [
        {"cpeName": "cpe:2.3:a:drupal:drupal:*:*:*:*:*:*:*:*",
         "vulnerable": True, "versionStartIncluding": "8.6.0",
         "versionEndExcluding": "8.6.10"},
        {"cpeName": "cpe:2.3:a:drupal:drupal:8.6.10:*:*:*:*:*:*:*", "vulnerable": False},
    ],
}

_ENDPOINT_QUOTE = "GET /node/1?_format=hal_json"
_SIGNAL_QUOTE = "HTTP 200 with a hal_json body"


def _write_packet(root: Path, *, conditions=("rest",), full: bool = True,
                  with_surface: bool = True) -> dict:
    """A SYNTHETIC ``test-fixture`` packet: not a collected source, not a public doc."""
    directory = Path(root) / CVE_6340
    directory.mkdir(parents=True, exist_ok=True)
    advisory = directory / "advisory.html"
    advisory.write_text(_ADVISORY, encoding="utf-8")
    if full:
        (directory / "nvd.json").write_text(json.dumps(_NVD, indent=1), encoding="utf-8")
        (directory / "cpe.json").write_text(json.dumps(_CPE, indent=1), encoding="utf-8")
    surfaces = {"schema": "fusion-v2/observation-surfaces-1", "cve_id": CVE_6340,
                "packet_kind": "test-fixture", "surfaces": []}
    if with_surface:
        if "rest" in conditions:
            surfaces["surfaces"].append({
                "surface_id": "fixture_rest_entity_route",
                "condition_id": REST_CONDITION,
                "goal_kinds": ["condition"],
                "method": "GET",
                "path": "/node/1?_format=hal_json",
                "response_signal": _SIGNAL_QUOTE,
                "access_model": "unauth",
                "request_class": "read_only",
                "evidence": [
                    {"role": "endpoint", "artifact": str(advisory), "quote": _ENDPOINT_QUOTE},
                    {"role": "response_signal", "artifact": str(advisory),
                     "quote": _SIGNAL_QUOTE},
                ],
            })
        if "jsonapi" in conditions:
            surfaces["surfaces"].append({
                "surface_id": "fixture_jsonapi_entry_point",
                "condition_id": JSONAPI_CONDITION,
                "goal_kinds": ["condition"],
                "method": "GET",
                "path": "/jsonapi",
                "response_signal": "JSON document whose links object lists the resource collections",
                "access_model": "unauth",
                "request_class": "read_only",
                "evidence": [
                    {"role": "endpoint", "artifact": str(advisory),
                     "quote": "GET /jsonapi"},
                    {"role": "response_signal", "artifact": str(advisory),
                     "quote": "JSON document whose links object lists the resource collections"},
                ],
            })
    surfaces_dir = Path(root) / "surfaces"
    surfaces_dir.mkdir(parents=True, exist_ok=True)
    if with_surface:
        (surfaces_dir / f"{CVE_6340}.json").write_text(
            json.dumps(surfaces, indent=1), encoding="utf-8")
    return {"root": Path(root), "directory": directory, "advisory": advisory,
            "surfaces_dir": surfaces_dir}


def _make_coordinator(services, case_id: str, *, monkeypatch=None,
                      draft_provider=None, draft_sources_root=None,
                      draft_surfaces_root=None):
    """An offline coordinator with the real catalog plan for the case's CVE."""
    if monkeypatch is not None:
        monkeypatch.setenv("FUSION_V2_ENABLE_NUCLEI", "1")
    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    knowledge = services.knowledge.get(cve_id)
    contracts = with_nuclei_contracts(services.live_contracts, enabled=True)
    request = services.bridge.assessment_request(
        assessment_id, allowed_paths=cli._allowed_paths(knowledge),
        catalog_version=DEFAULT_CATALOG_VERSION,
    )
    plan = build_nuclei_plan(
        cve_id=cve_id, knowledge=knowledge, case_view=services.bridge.case_view(assessment_id),
        evidence_contracts=contracts, enabled=True, repo_root=REPO,
        transport="fake", target_url="http://127.0.0.1:8830",
        generation_enabled=True,
    )
    coordinator = Coordinator(
        request=request,
        knowledge=knowledge,
        ledger=Ledger("phase47-run"),
        providers=services.providers,
        executor=Executor(request, services.replay, "phase47-run", mode="offline"),
        replay_adapter=services.replay,
        methods_ctx=services.ctx,
        bridge=services.bridge,
        evidence_contracts=contracts,
        nuclei_plan=plan,
        draft_provider=draft_provider or MockTemplateDrafter(pending={CVE_6340: "declined"}),
        draft_dir=Path(draft_sources_root or "/tmp") / "drafts",
        draft_sources_root=(str(draft_sources_root) if draft_sources_root else None),
        draft_surfaces_root=(str(draft_surfaces_root) if draft_surfaces_root else None),
        generation_enabled=True,
    )
    # the coordinator deep-copies the plan it was given; assertions must read the
    # instance's own plan so a recorded branch is visible here.
    return coordinator, coordinator.nuclei_plan


class _DecliningDrafter(MockTemplateDrafter):
    """A drafter that answers with a reasoned ``state=pending`` envelope."""

    def __init__(self):
        super().__init__(pending={CVE_6340: "no endpoint in the packet"})


# --------------------------------------------------------------------------- #
# (a) the `missing` path is unchanged
# --------------------------------------------------------------------------- #
def test_the_missing_branch_still_fires_unchanged(services, monkeypatch):
    coordinator, plan = _make_coordinator(services, CASE_MISSING, monkeypatch=monkeypatch)
    trigger = coordinator._generation_trigger(plan["status"])
    assert plan["status"] == "missing"
    assert trigger["applies"] is True
    assert trigger["branch"] == "missing"
    assert trigger["condition"] is None
    assert trigger["reasons"] == []

    # the funnel still reports the D-097 `missing` chain unchanged
    funnel = build_generation_funnel(
        cve_id=CVE_MISSING, catalog_status="missing", generation_enabled=True,
        plan={"status": "missing"}, draft_research={"state": "pending",
                                                    "source_sufficient": True},
    )
    assert funnel["applies"] is True
    assert funnel["catalog_status"] == "missing"
    assert funnel["stages"]["missing"] is True


def test_a_missing_cve_does_not_read_the_ledger_or_the_packet(services, monkeypatch):
    """``missing`` must not depend on the approved-only computation (state/sources)."""
    coordinator, plan = _make_coordinator(services, CASE_MISSING, monkeypatch=monkeypatch)

    def _boom(*_args, **_kwargs):
        raise AssertionError("a `missing` entry must not read the assertion state")

    coordinator._assertion_state = _boom
    coordinator._undecided_conditions = _boom
    trigger = coordinator._generation_trigger("missing")
    assert trigger["branch"] == "missing" and trigger["applies"] is True
    assert trigger["candidates"] == [] and trigger["reasons"] == []


# --------------------------------------------------------------------------- #
# (b) an approved CVE opens the branch for a pending condition with a surface
# --------------------------------------------------------------------------- #
def test_approved_fires_for_a_pending_condition_with_a_verified_surface(
        services, tmp_path, monkeypatch):
    packet = _write_packet(tmp_path / "packet", conditions=("rest",))
    coordinator, plan = _make_coordinator(
        services, CASE_6340, monkeypatch=monkeypatch,
        draft_provider=_DecliningDrafter(),
        draft_sources_root=packet["root"], draft_surfaces_root=packet["surfaces_dir"],
    )
    assert plan["status"] == "approved"
    assert plan["scheduled_check"] == "nuclei_2019_6340"

    trigger = coordinator._generation_trigger("approved")
    assert trigger["applies"] is True
    assert trigger["branch"] == APPROVED_TRIGGER_BRANCH
    assert trigger["condition"] == REST_CONDITION
    assert trigger["surfaces"] == ["fixture_rest_entity_route"]
    assert trigger["has_supported_observation"] is True
    # 2026-11-24: `probe_jsonapi_route` is now `verified`, so the JSON:API condition
    # has a DECIDING check (D-106 clause (c)) and is reported as blocked; the REST
    # probe is still `pending`, and the newly observable link-field condition has no
    # surface, so both stay candidates.
    assert trigger["blocked_by_existing_check"] == [
        {"condition": JSONAPI_CONDITION, "deciding_checks": [JSONAPI_CHECK]}]
    assert sorted(trigger["candidates"]) == sorted(
        [REST_CONDITION, LINK_FIELD_CONDITION])

    coordinator._maybe_research_template()
    record = coordinator._draft_research
    assert record is not None
    assert record["branch"] == "model-research-condition"
    assert record["condition"] == REST_CONDITION
    assert record["observation_goal"]["channel"] == REST_CONDITION
    # the approved plan keeps its own pinned template and schedule
    assert plan["status"] == "approved"
    assert plan["scheduled_check"] == "nuclei_2019_6340"
    assert plan["template_origin"] == "pinned"
    assert plan["draft"] is None
    # the approved execution descriptor is the pinned template's, not the draft's.
    # D-109 (2026-11-24): the approved 6340 artifact is the DERIVED hal_json template
    # (derived_of CVE-2019-6340), so it has no upstream template_rel; the file handed
    # to the binary is the derived one under experiments/methods/nuclei/templates/.
    assert plan["execution"]["template_rel"] is None
    assert plan["execution"]["template"]["path"].endswith(
        "templates/derived/CVE-2019-6340-hal.yaml")
    assert plan["execution"]["template"]["id"] == "CVE-2019-6340"
    assert plan["execution"]["template"]["sha256"] == _DERIVED_6340_SHA256
    # the condition candidate is recorded, never silently scheduled
    assert plan["condition_draft"].get("scheduled") is not True
    assert plan["condition_draft"]["draft_research"]["branch"] == "model-research-condition"
    assert plan["generation_trigger"]["state"] == "pending"
    assert plan["scheduled"] is True          # the approved entry keeps its schedule


def test_the_trigger_aims_the_goal_at_the_named_condition(services, tmp_path, monkeypatch):
    """Two candidate conditions, one surface: the goal must not drift to the other."""
    packet = _write_packet(tmp_path / "packet", conditions=("rest",))
    coordinator, _plan = _make_coordinator(
        services, CASE_6340, monkeypatch=monkeypatch,
        draft_sources_root=packet["root"], draft_surfaces_root=packet["surfaces_dir"],
    )
    from runtime.observation_goal import select_observation_goal

    knowledge = coordinator.knowledge
    sources = collect_sources(
        CVE_6340, repo_root=REPO, source_roots=[packet["root"]],
        case_readme_root=None, include_case_readme=False,
        surfaces_root=packet["surfaces_dir"],
    )
    surfaces = sources["observation_surfaces"]
    rest = select_observation_goal(knowledge, cve_id=CVE_6340, surfaces=surfaces,
                                   required_channel=REST_CONDITION)
    assert rest["channel"] == REST_CONDITION
    assert [s["surface_id"] for s in rest["surfaces"]] == ["fixture_rest_entity_route"]

    jsonapi = select_observation_goal(knowledge, cve_id=CVE_6340, surfaces=surfaces,
                                      required_channel=JSONAPI_CONDITION)
    assert jsonapi["channel"] == JSONAPI_CONDITION
    assert jsonapi["surfaces"] == []                     # no surface for that condition
    assert "no verified observation surface" in (jsonapi["reason"] or "")

    unknown = select_observation_goal(knowledge, cve_id=CVE_6340, surfaces=surfaces,
                                      required_channel="p_not_a_condition")
    assert unknown["goal_kind"] is None
    assert "p_not_a_condition" in (unknown["reason"] or "")


# --------------------------------------------------------------------------- #
# (c) no duplicate: a DECIDING existing check already covers the condition
# --------------------------------------------------------------------------- #
def test_approved_does_not_fire_when_a_deciding_check_covers_the_condition(
        services, tmp_path, monkeypatch):
    packet = _write_packet(tmp_path / "packet", conditions=("rest",))
    coordinator, _plan = _make_coordinator(
        services, CASE_6340, monkeypatch=monkeypatch,
        draft_sources_root=packet["root"], draft_surfaces_root=packet["surfaces_dir"],
    )
    contracts = {key: dict(value) for key, value in coordinator._probe_contracts().items()}
    assert contracts[REST_CHECK]["validation_status"] == "pending"
    contracts[REST_CHECK]["validation_status"] = "verified"
    coordinator._probe_contracts = lambda: contracts

    trigger = coordinator._generation_trigger("approved")
    assert trigger["applies"] is False
    assert trigger["condition"] is None
    assert {"condition": REST_CONDITION,
            "deciding_checks": [REST_CHECK]} in trigger["blocked_by_existing_check"]
    # 2026-11-24: the JSON:API condition is decided by its now-verified mapping check,
    # so both path conditions are blocked and only the observable link-field condition
    # (which has no surface in this packet) remains a candidate — nothing opens.
    assert {item["condition"] for item in trigger["blocked_by_existing_check"]} == {
        REST_CONDITION, JSONAPI_CONDITION}
    assert trigger["candidates"] == [LINK_FIELD_CONDITION]
    assert any(LINK_FIELD_CONDITION in reason for reason in trigger["reasons"])


def test_a_pending_mapping_check_is_not_treated_as_coverage(services, tmp_path, monkeypatch):
    """The 6340 shape: a `pending` mapping probe covers nothing (D-106 clause (c)).

    2026-11-24: `probe_jsonapi_route` became `verified`, so the JSON:API condition is
    no longer a candidate; the REST probe is still `pending` and still covers nothing.
    """
    packet = _write_packet(tmp_path / "packet", conditions=("rest",))
    coordinator, _plan = _make_coordinator(
        services, CASE_6340, monkeypatch=monkeypatch,
        draft_sources_root=packet["root"], draft_surfaces_root=packet["surfaces_dir"],
    )
    contracts = coordinator._probe_contracts()
    assert contracts[REST_CHECK]["maps_to"] == REST_CONDITION
    assert contracts[JSONAPI_CHECK]["maps_to"] == JSONAPI_CONDITION
    assert contracts[REST_CHECK]["validation_status"] == "pending"
    assert contracts[JSONAPI_CHECK]["validation_status"] == "verified"
    assert coordinator._probe_can_decide(contracts[REST_CHECK]) is False
    assert coordinator._probe_can_decide(contracts[JSONAPI_CHECK]) is True
    trigger = coordinator._generation_trigger("approved")
    assert trigger["applies"] is True and trigger["condition"] == REST_CONDITION
    assert [item["condition"] for item in trigger["blocked_by_existing_check"]] == [
        JSONAPI_CONDITION]


# --------------------------------------------------------------------------- #
# (d) fail closed: no surface
# --------------------------------------------------------------------------- #
def test_approved_fails_closed_without_a_verified_surface(services, tmp_path, monkeypatch):
    packet = _write_packet(tmp_path / "packet", with_surface=False)
    coordinator, plan = _make_coordinator(
        services, CASE_6340, monkeypatch=monkeypatch,
        draft_provider=_DecliningDrafter(),
        draft_sources_root=packet["root"], draft_surfaces_root=packet["surfaces_dir"],
    )
    trigger = coordinator._generation_trigger("approved")
    assert trigger["applies"] is False
    assert trigger["branch"] is None
    assert any("observation surface" in reason for reason in trigger["reasons"])
    # nothing is researched, nothing is written, no model is consulted
    coordinator._maybe_research_template()
    assert coordinator._draft_research is None
    assert "condition_draft" not in plan
    assert plan["draft"] is None
    assert plan["generation_trigger"]["applies"] is False
    assert coordinator.draft_provider.calls == []


def test_the_real_6340_packet_is_now_sufficient_and_the_jsonapi_surface_is_kept(
        services, monkeypatch):
    """D-106 (2026-11-23): the jsonapi public doc was pinned -> the surface verifies.

    The REST condition stays declared-but-dropped: Drupal 8 has no documentable
    ``/rest/`` route and no public doc for the 8.6 entity endpoint is stored, so that
    one fails closed with a reason instead of being invented.

    Correction (2026-11-23, lab-measured): the ``p_jsonapi_route_on`` endpoint is the
    JSON:API **collection route** ``GET /jsonapi/node/article``.  The bare entry point
    ``GET /jsonapi`` has no trailing segment, so ``FormatSetter`` leaves the request
    format as html and the route requirement fails -> 406 unauthenticated (200 only
    with credentials).  The declared surface must name the collection route and must
    still be kept (not dropped) by the loader.
    """
    document = json.loads((SURFACES_DIR / f"{CVE_6340}.json").read_text(encoding="utf-8"))
    assert document["schema"] == "fusion-v2/observation-surfaces-1"
    assert document["cve_id"] == CVE_6340
    declared = {entry["condition_id"]: entry for entry in document["surfaces"]}
    assert set(declared) == {REST_CONDITION, JSONAPI_CONDITION}
    for entry in declared.values():
        assert entry["method"] == "GET"
        assert entry["request_class"] == "read_only"
        assert entry["access_model"] == "unauth"
        assert entry["path"].startswith("/")
        assert entry["response_signal"]

    # the JSON:API surface names the measured collection route, with its media type
    jsonapi_entry = declared[JSONAPI_CONDITION]
    assert jsonapi_entry["path"] == "/jsonapi/node/article"
    assert jsonapi_entry["path"] != "/jsonapi"          # the 406 entry point is not it
    assert jsonapi_entry["accept"] == "application/vnd.api+json"
    assert "data" in jsonapi_entry["response_signal"]
    assert "links" in jsonapi_entry["response_signal"]
    assert "404" in jsonapi_entry["response_signal"]
    endpoint_quotes = [item["quote"] for item in jsonapi_entry["evidence"]
                       if item["role"] == "endpoint"]
    assert "// Collection route like `/jsonapi/node/article`." in endpoint_quotes
    signal = [item for item in jsonapi_entry["evidence"]
              if item["role"] == "response_signal"]
    assert len(signal) == 1
    assert signal[0]["artifact"].endswith("src/Routing/Routes.php")
    assert "JsonApiDocumentTopLevel::class" in signal[0]["quote"]

    # the pinned public docs load with every sha256 matching
    sources = collect_sources(CVE_6340, repo_root=REPO, include_case_readme=False)
    assert sources["public_docs"]["found"] is True
    assert len(sources["public_docs"]["docs"]) == 3
    assert sources["public_docs"]["dropped"] == []
    assert sources["has_cve_description"] is True
    assert sources["has_supported_observation"] is True
    assert sources["sufficient"] is True
    assert sources["reasons"] == []

    surfaces = sources["observation_surfaces"]
    kept = {item["surface_id"]: item for item in surfaces["surfaces"]}
    assert set(kept) == {"drupal8_jsonapi_collection_route"}
    assert kept["drupal8_jsonapi_collection_route"]["condition_id"] == JSONAPI_CONDITION
    assert {"endpoint", "response_signal"} <= set(
        kept["drupal8_jsonapi_collection_route"]["evidence_roles"])
    dropped = {item["surface_id"]: item["reason"] for item in surfaces["dropped"]}
    assert set(dropped) == {"drupal8_rest_module_state"}
    assert "endpoint" in dropped["drupal8_rest_module_state"]
    # the kept surface is NOT dropped: no reason names it, and it carries the
    # corrected endpoint
    assert not any("drupal8_jsonapi_collection_route" in reason
                   for reason in surfaces["reasons"])

    # 2026-11-24: `probe_jsonapi_route` is now `verified`, so the D-106 clause (c)
    # guard sees a DECIDING check for the JSON:API condition and generation does not
    # open for it — the approved pinned template keeps its schedule and no research
    # call is made.  The REST condition still fails closed (declared-but-dropped
    # surface), and the newly observable link-field condition has no surface at all.
    coordinator, plan = _make_coordinator(services, CASE_6340, monkeypatch=monkeypatch)
    trigger = coordinator._generation_trigger("approved")
    assert trigger["has_supported_observation"] is True
    assert trigger["applies"] is False
    assert trigger["condition"] is None
    assert trigger["blocked_by_existing_check"] == [
        {"condition": JSONAPI_CONDITION, "deciding_checks": [JSONAPI_CHECK]}]
    assert sorted(trigger["candidates"]) == sorted(
        [REST_CONDITION, LINK_FIELD_CONDITION])
    assert any(REST_CONDITION in reason for reason in trigger["reasons"])
    assert any(LINK_FIELD_CONDITION in reason for reason in trigger["reasons"])

    # the loaded surface is still a read-only unauthenticated GET of the collection
    surface = kept["drupal8_jsonapi_collection_route"]
    assert surface["method"] == "GET"
    assert surface["request_class"] == "read_only"
    assert surface["access_model"] == "unauth"
    assert surface["path"] == "/jsonapi/node/article"
    # the declared content-negotiation header is CARRIED into the kept record: the
    # same collection route answers 406 without the JSON:API media type (lab-measured
    # FormatSetter behaviour), so dropping the field would hand the drafter a request
    # that cannot produce the documented response signal.
    assert surface["accept"] == "application/vnd.api+json"

    # ... and that kept record is what the drafter payload publishes.
    knowledge = KnowledgeAdapter().get(CVE_6340)
    goal = select_observation_goal(
        knowledge, cve_id=CVE_6340, surfaces=surfaces,
        required_channel=JSONAPI_CONDITION,
    )
    assert [item["surface_id"] for item in goal["surfaces"]] == [
        "drupal8_jsonapi_collection_route"]
    assert goal["surfaces"][0]["accept"] == "application/vnd.api+json"
    messages = build_drafter_messages(CVE_6340, sources, knowledge, goal=goal)
    payload = json.loads(messages[-1]["content"])
    assert payload["observation_goal"]["channel"] == JSONAPI_CONDITION
    sent_surface = payload["observation_goal"]["surfaces"][0]
    assert sent_surface["surface_id"] == "drupal8_jsonapi_collection_route"
    assert sent_surface["path"] == "/jsonapi/node/article"
    assert sent_surface["accept"] == "application/vnd.api+json"

    # the coordinator's own research hook records no draft: the branch is closed by
    # the deciding mapping check, and the approved plan keeps its pinned schedule.
    coordinator._maybe_research_template()
    assert coordinator._draft_research is None
    assert "condition_draft" not in plan
    assert plan["scheduled_check"] == "nuclei_2019_6340"


def test_accept_is_a_per_surface_field_never_a_global_default(tmp_path):
    """A declared ``accept`` is carried; an undeclared one invents nothing.

    Same synthetic packet shape (test-fixture, not collected evidence): the REST
    surface declares no header, the JSON:API one declares the JSON:API media type.
    The kept records must differ — a global default would attach the header to both.
    """
    packet = _write_packet(tmp_path / "packet", conditions=("rest", "jsonapi"))
    advisory = str(packet["advisory"])
    surfaces_file = packet["surfaces_dir"] / f"{CVE_6340}.json"

    # (a) no surface declares `accept` -> no kept record carries the key
    loaded = load_observation_surfaces(
        CVE_6340, repo_root=REPO, surfaces_root=packet["surfaces_dir"],
        allowed_artifacts=[advisory])
    kept = {item["surface_id"]: item for item in loaded["surfaces"]}
    assert set(kept) == {"fixture_rest_entity_route", "fixture_jsonapi_entry_point"}
    assert all("accept" not in item for item in kept.values())
    sha_without = {key: item["surface_sha256"] for key, item in kept.items()}

    # (b) declaring it on ONE surface carries it on that surface only
    document = json.loads(surfaces_file.read_text(encoding="utf-8"))
    for entry in document["surfaces"]:
        if entry["surface_id"] == "fixture_jsonapi_entry_point":
            entry["accept"] = "application/vnd.api+json"
    surfaces_file.write_text(json.dumps(document, indent=1), encoding="utf-8")

    loaded = load_observation_surfaces(
        CVE_6340, repo_root=REPO, surfaces_root=packet["surfaces_dir"],
        allowed_artifacts=[advisory])
    kept = {item["surface_id"]: item for item in loaded["surfaces"]}
    assert kept["fixture_jsonapi_entry_point"]["accept"] == "application/vnd.api+json"
    assert "accept" not in kept["fixture_rest_entity_route"]
    # the pin changes because the kept record changed (a new sha, not a stale one)
    assert kept["fixture_jsonapi_entry_point"]["surface_sha256"] != (
        sha_without["fixture_jsonapi_entry_point"])
    assert kept["fixture_rest_entity_route"]["surface_sha256"] == (
        sha_without["fixture_rest_entity_route"])

    # (c) a header value that could split the request is rejected, not sanitised
    for entry in document["surfaces"]:
        if entry["surface_id"] == "fixture_jsonapi_entry_point":
            entry["accept"] = "application/vnd.api+json\r\nX-Injected: 1"
    surfaces_file.write_text(json.dumps(document, indent=1), encoding="utf-8")
    loaded = load_observation_surfaces(
        CVE_6340, repo_root=REPO, surfaces_root=packet["surfaces_dir"],
        allowed_artifacts=[advisory])
    assert [item["surface_id"] for item in loaded["surfaces"]] == [
        "fixture_rest_entity_route"]
    rejected = [item for item in loaded["dropped"]
                if item.get("surface_id") == "fixture_jsonapi_entry_point"]
    assert rejected and "accept" in rejected[0]["reason"]


def test_the_approved_condition_hook_is_a_noop_for_other_catalog_statuses(
        services, tmp_path, monkeypatch):
    """The parallel Nuclei branch hook must not re-open research for `missing`."""
    packet = _write_packet(tmp_path / "packet", conditions=("rest",))
    coordinator, plan = _make_coordinator(
        services, CASE_MISSING, monkeypatch=monkeypatch,
        draft_sources_root=packet["root"], draft_surfaces_root=packet["surfaces_dir"],
    )
    assert plan["status"] == "missing"
    coordinator._maybe_research_approved_condition()
    assert coordinator._draft_research is None

    approved, _plan = _make_coordinator(
        services, CASE_6340, monkeypatch=monkeypatch,
        draft_sources_root=packet["root"], draft_surfaces_root=packet["surfaces_dir"],
    )
    approved._maybe_research_approved_condition()
    assert approved._draft_research is not None
    assert approved._draft_research["branch"] == "model-research-condition"
    assert approved._draft_research["condition"] == REST_CONDITION


def test_the_funnel_reports_the_approved_branch_and_its_sources_stage(
        services, tmp_path, monkeypatch):
    """A trigger that opens still stops at ``insufficient_sources`` when the packet
    carries a surface but no advisory range (description and observation stay two
    separate flags, D-097 §2)."""
    packet = _write_packet(tmp_path / "packet", conditions=("rest",), full=False)
    coordinator, plan = _make_coordinator(
        services, CASE_6340, monkeypatch=monkeypatch,
        draft_provider=_DecliningDrafter(),
        draft_sources_root=packet["root"], draft_surfaces_root=packet["surfaces_dir"],
    )
    coordinator._maybe_research_template()
    record = coordinator._draft_research
    assert record is not None and record["state"] == "pending"
    assert record["has_cve_description"] is False          # no NVD/CPE in this packet
    assert record["has_supported_observation"] is False    # the conjunction flag
    assert any("no NVD/CPE source" in reason for reason in record["reasons"])
    assert coordinator.draft_provider.calls == []          # never reached the model

    funnel = build_generation_funnel(
        cve_id=CVE_6340, catalog_status="approved", generation_enabled=True,
        plan=plan, draft_research=record,
    )
    assert funnel["applies"] is True
    assert funnel["catalog_status"] == "approved"
    assert funnel["detail"]["branch"] == "approved-pending-condition"
    assert funnel["detail"]["generation_trigger"]["condition"] == REST_CONDITION
    assert funnel["stages"]["missing"] is False
    assert funnel["stages"]["insufficient_sources"] is True
    assert funnel["sequence"][0]["terminal"] is None


def test_an_approved_entry_without_the_trigger_is_still_not_applicable(services, monkeypatch):
    funnel = build_generation_funnel(
        cve_id=CVE_6340, catalog_status="approved", generation_enabled=True,
        plan={"status": "approved"}, draft_research=None,
    )
    assert funnel["applies"] is False
    assert funnel["terminal_state"] == "not_applicable"
    assert "branch" not in funnel["detail"]
    assert "D-106" in funnel["detail"]["note"]


# --------------------------------------------------------------------------- #
# (e) the 6340 read-only endpoint allowance
# --------------------------------------------------------------------------- #
def test_the_6340_allowance_is_read_only_loopback_and_scoped():
    entry = read_only_condition_allowance(CVE_6340, JSONAPI_CONDITION)
    assert entry["loopback_only"] is True
    assert entry["state_changing"] is False
    assert entry["access_model"] == "unauth"
    assert set(entry["methods"]) <= {"GET", "HEAD"}
    assert set(entry["paths"]) == {"/jsonapi", "/jsonapi/node/article"}

    assert read_only_condition_authorizes(CVE_6340, method="GET", path="/jsonapi") is True
    assert read_only_condition_authorizes(
        CVE_6340, method="HEAD", path="/jsonapi", condition=JSONAPI_CONDITION) is True
    assert read_only_condition_authorizes(
        CVE_6340, method="GET", path="/jsonapi/node/article?page=1") is True
    assert read_only_condition_authorizes(
        CVE_6340, method="GET", path="/node/1?_format=hal_json",
        condition=REST_CONDITION) is True

    # never a mutating method, never another path, never another CVE/condition
    assert read_only_condition_authorizes(CVE_6340, method="POST", path="/jsonapi") is False
    assert read_only_condition_authorizes(
        CVE_6340, method="DELETE", path="/jsonapi/node/article") is False
    assert read_only_condition_authorizes(CVE_6340, method="GET", path="/user/login") is False
    assert read_only_condition_authorizes(
        "CVE-2015-3440", method="GET", path="/jsonapi") is False
    assert read_only_condition_authorizes(
        CVE_6340, method="GET", path="/jsonapi", condition=REST_CONDITION) is False


def test_every_allowance_entry_declares_the_read_only_shape():
    for cve_id, per_cve in READ_ONLY_CONDITION_ALLOWANCE.items():
        assert cve_id == cve_id.upper()
        for condition, entry in per_cve.items():
            assert entry["condition"] == condition
            assert entry["methods"] and set(entry["methods"]) <= {"GET", "HEAD"}
            assert entry["loopback_only"] is True
            assert entry["state_changing"] is False
            for path in entry["paths"]:
                assert path.startswith("/") and "*" not in path and "//" not in path


def test_the_allowance_never_widens_origin_or_other_cves_paths(services):
    paths = read_only_condition_paths(CVE_6340)
    assert "/jsonapi" in paths
    # the origin check still governs: an off-origin URL is refused even with the path
    ok, reason = validate_request(
        "http://evil.example/jsonapi",
        allowed_origins=["http://127.0.0.1:8830"], allowed_paths=paths,
    )
    assert ok is False and reason == "origin_not_allowed"
    ok, reason = validate_request(
        "http://127.0.0.1:8830/jsonapi",
        allowed_origins=["http://127.0.0.1:8830"], allowed_paths=paths,
    )
    assert ok is True, reason

    # another CVE's path allowlist does not inherit the 6340 endpoint
    assert read_only_condition_paths("CVE-2015-3440") == ()
    assert read_only_condition_allowance("CVE-2015-3440") == {}
    other = services.knowledge.get("CVE-2015-3440")
    from adapters.live import _allowed_paths_from_knowledge

    assert "/jsonapi" not in _allowed_paths_from_knowledge(other)

    # and the live adapter exposes the allowance only for the declaring CVE
    from adapters.live import LiveAdapter  # noqa: F401  (import keeps the module surface)

    live_paths_6340 = set(cli._allowed_paths(services.knowledge.get(CVE_6340)))
    assert {"/node/1", "/jsonapi"} <= live_paths_6340
    assert "/jsonapi" not in set(cli._allowed_paths(other))


# --------------------------------------------------------------------------- #
# (f) D-105: the three checks are NOT promoted (no control exists)
# --------------------------------------------------------------------------- #
def _mapping_probe(knowledge, probe_id: str) -> dict:
    probes = ((knowledge.interpretation_contracts or {}).get("probes") or {})
    assert probe_id in probes, f"{probe_id} is not a probe of {knowledge.cve_id}"
    return dict(probes[probe_id])


def test_the_d105_checks_follow_their_control_pair_exactly(tmp_path):
    """D-105 status == control availability: 2 promoted, the non-discriminating one not.

    ``probe_comment_form`` / ``probe_login_page`` were promoted on 2026-11-23 with a
    collected discriminating pair; ``probe_async_handler`` (28000) has no
    discriminating pair and must stay ``pending`` — a control capture for it was
    explicitly not requested and none exists.
    """
    adapter = KnowledgeAdapter()
    controls_dir = tmp_path / "validation-controls"      # empty registry
    for cve_id, probe_id, condition_id in D105_CHECKS:
        knowledge = adapter.get(cve_id)
        probe = _mapping_probe(knowledge, probe_id)
        assert probe["maps_to"] == condition_id
        expected = "verified" if (cve_id, probe_id) in D105_PROMOTED else "pending"
        assert probe["validation_status"] == expected, (
            f"{cve_id}.{probe_id}: expected {expected} (D-105 control availability)")
        assert probe["interpret"]["true_when"]
        # the *generated-draft* control registry has nothing for these CVEs; the
        # D-105 promotion rests on the recon control captures, not on that registry
        assert find_control_set(cve_id, controls_dir)["found"] is False
        assert find_control_set(cve_id)["found"] is False


def test_the_d104_mechanism_does_not_reach_a_recon_check():
    """D-104 flipped a nuclei overlay entry; a recon check's status lives elsewhere."""
    overlay = json.loads(NUCLEI_OVERLAY.read_text(encoding="utf-8"))
    live = json.loads(LIVE_CONTRACT.read_text(encoding="utf-8"))
    overlay_additions = {probe for per_cve in (overlay.get("probe_additions") or {}).values()
                         for probe in per_cve}
    live_additions = {probe for per_cve in (live.get("probe_additions") or {}).values()
                      for probe in per_cve}
    for _cve_id, probe_id, _condition in D105_CHECKS:
        assert probe_id not in overlay_additions
        assert probe_id not in live_additions
        assert probe_id not in (overlay.get("checks") or {})
        assert probe_id not in (live.get("checks") or {})

    # the frozen mapping is where a recon check's G7 status is recorded
    text = MAPPING.read_text(encoding="utf-8")
    for _cve_id, probe_id, _condition in D105_CHECKS:
        assert f"id: {probe_id}" in text


def test_the_non_discriminating_32243_check_is_not_a_promotion_candidate():
    """D-105's explicit exclusion, made checkable: the predicate is presence-only.

    The nonce endpoint answers on BOTH the affected 5.7.1 and the fixed 5.7.2 (the
    fix is in the reset handler, not in the token action), so an affected-vs-fixed
    capture pair can never show "affected match + fixed no-match" — the very test
    D-104/D-105 use.  Promotion therefore needs a state-changing reset payload (a
    separate decision), never this table's status flip.
    """
    cve_id, condition_id = D105_EXCLUDED
    knowledge = KnowledgeAdapter().get(cve_id)
    assert condition_id in (knowledge.conditions or {})
    probe = _mapping_probe(knowledge, "probe_eael_token")
    assert probe["maps_to"] == condition_id
    assert probe["validation_status"] == "pending"
    true_when = probe["interpret"]["true_when"]
    assert true_when.startswith("HTTP 200")
    # the predicate never mentions a release, so it cannot discriminate one
    assert "5.7" not in true_when and "5.7.2" not in probe["interpret"]["false_when"]


def test_a_control_spec_helper_refuses_to_promote_a_pending_check():
    """The promotion helper a future control run will use is fail-closed today."""
    from runtime.template_draft import find_control_set as _find

    def promote_if_controlled(cve_id: str, probe_id: str, controls_dir: Path) -> str:
        found = _find(cve_id, controls_dir)
        if not found["found"]:
            return "pending: no control capture"
        return "verified"

    assert promote_if_controlled("CVE-2015-3440", "probe_comment_form",
                                 FUSION_ROOT / "config" / "validation-controls") == \
        "pending: no control capture"


# --------------------------------------------------------------------------- #
# The whole thing must not touch the frozen anchors
# --------------------------------------------------------------------------- #
def test_the_frozen_anchors_are_untouched():
    import hashlib

    assert hashlib.sha256(MAPPING.read_bytes()).hexdigest() == (
        "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d")
    assert NUCLEI_OVERLAY.exists() and LIVE_CONTRACT.exists()
    overlay = json.loads(NUCLEI_OVERLAY.read_text(encoding="utf-8"))
    # 2026-11-26 (GĐ4 P4, D-104/D-105 protocol): the 6340 impact check is promoted
    # to `verified` on its measured control pair; nothing else in the overlay moved.
    assert overlay["probe_additions"][CVE_6340]["nuclei_2019_6340"]["validation_status"] == "verified"
