"""Phase 32 — D-091/D-092 chunk 2: catalog → contract → conclusion for the 19 pin.

Chunk 1 (D-091 §3) delivered the two gates, the pinned-stock DSL and the shared
origin rule.  This chunk wires the **evidence** through the rest of the chain:

* **A. catalog** — every ``approved`` entry carries its *own*
  ``template_id``/``template_origin``/``template_rel``/``template_path``/
  ``template_sha256``/``assertion``/``contract_check_id`` (the hard-coded 24917
  pins are gone) and the plan fails closed when a pin is missing or the on-disk
  sha256 disagrees;
* **B. catalog data** — 17 approved (15 ``impact_confirmed``, 2 existing
  config assertions, 1 unchanged 24917), 2 ``out_of_scope`` (7602
  authenticated / 42013 pending-equivalence), 13 ``missing``;
* **C. the narrow 32243 allowance** — one sha may declare one
  ``payloads: {password: ["{{randstr}}"]}`` field plus its redirect flags;
  every other template's ``payloads`` stays refused;
* **D. contracts** — one ``nuclei_<year>_<id>`` check + probe addition per
  approved template, transcribed from the pinned matcher;
* **E. conclusion** — the D-072 path-(b) ``impact_confirmed`` → *Applicable
  (confirmed)* branch, ``version=Unknown`` still Applicable, ``B=False`` →
  explicit ``evidence_contradiction`` (Unknown), and the inferred path untouched
  when no impact claim exists;
* **F. admission/runner** — the native scope profile accepts the pinned-stock
  method set, and the subprocess runner decides a multi-request/multi-block
  template response-by-response instead of refusing it.

Everything here is offline: pinned YAML files read from disk, a stub
``subprocess.run`` writing synthetic ``rr`` dumps, in-memory ledgers.  No socket,
no binary, no target, no benchmark, no model call.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from adapters.nuclei import load_nuclei_contracts
from runtime import yaml_safe
from runtime.ledger import Ledger
from runtime.nuclei_admission import native_scope_profile
from runtime.nuclei_catalog import (
    IMPACT_CONFIRMED,
    STATUS_APPROVED,
    STATUS_MISSING,
    STATUS_OUT_OF_SCOPE,
    CatalogError,
    build_nuclei_plan,
    classify,
    load_catalog,
)
from runtime.nuclei_matchers import (
    PINNED_ALLOWED_METHODS,
    PINNED_STOCK_GATE,
    READ_ONLY_METHODS,
    load_pinned_stock_artifact,
    sha256_bytes,
    validate_pinned_stock_artifact,
)
from runtime.nuclei_runner import (
    NucleiRunnerError,
    SubprocessNucleiRunner,
    bind_requests_to_dumps,
)
from rules import claims as claims_rules
from rules import conclusion
from rules.verifier import _impact_check_ids
from runtime.raw_manifest import RawManifest
from schemas import Claim, Observation

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
TEMPLATES = REPO / "experiments" / "methods" / "nuclei" / "templates"
CATALOG = FUSION_ROOT / "config" / "nuclei-template-catalog.json"
CONTRACTS = FUSION_ROOT / "config" / "evidence-contracts-nuclei.json"

URL = "http://127.0.0.1:8830"

#: cve -> (check id, assertion) for the 17 approved templates (D-091/D-092).
APPROVED = {
    "CVE-2014-3704": ("nuclei_2014_3704", "impact_confirmed"),
    "CVE-2018-7600": ("nuclei_2018_7600", "impact_confirmed"),
    "CVE-2019-10692": ("nuclei_2019_10692", "impact_confirmed"),
    "CVE-2019-6340": ("nuclei_2019_6340", "impact_confirmed"),
    "CVE-2020-12641": ("nuclei_2020_12641", "impact_confirmed"),
    "CVE-2020-25213": ("nuclei_2020_25213", "impact_confirmed"),
    "CVE-2021-24917": ("nuclei_24917", "p_secret_login_configured"),
    "CVE-2021-41773": ("nuclei_2021_41773", "impact_confirmed"),
    "CVE-2022-21661": ("nuclei_2022_21661", "impact_confirmed"),
    "CVE-2023-23752": ("nuclei_2023_23752", "p_config_object_readable"),
    "CVE-2023-2745": ("nuclei_2023_2745", "impact_confirmed"),
    "CVE-2023-28121": ("nuclei_2023_28121", "impact_confirmed"),
    "CVE-2023-32243": ("nuclei_2023_32243", "impact_confirmed"),
    "CVE-2023-3460": ("nuclei_2023_3460", "impact_confirmed"),
    # D-103: 6553 moved from the p_plugin_files_present reachability witness to
    # the derived impact artifact (one `id` through the Content-Dir filter chain).
    "CVE-2023-6553": ("nuclei_2023_6553", "impact_confirmed"),
    "CVE-2024-10924": ("nuclei_2024_10924", "impact_confirmed"),
    "CVE-2024-28000": ("nuclei_2024_28000", "impact_confirmed"),
}
OUT_OF_SCOPE = {"CVE-2018-7602": "authenticated", "CVE-2021-42013": "cohort"}
DERIVED_41773 = TEMPLATES / "derived" / "CVE-2021-41773-lfi.yaml"


def _doc(path: Path) -> dict:
    return yaml_safe.load_yaml(Path(path).read_bytes().decode("utf-8"))


def _sha(path: Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


# --------------------------------------------------------------------------- #
# A. the catalog loads a per-CVE pin for every approved template
# --------------------------------------------------------------------------- #
def test_every_approved_entry_carries_its_own_pin():
    catalog = load_catalog()
    assert catalog.counts() == {STATUS_APPROVED: 17, STATUS_OUT_OF_SCOPE: 2,
                                STATUS_MISSING: 13}
    for cve_id, (check_id, assertion) in APPROVED.items():
        entry = catalog.lookup(cve_id)
        assert entry["status"] == STATUS_APPROVED, cve_id
        assert entry["contract_check_id"] == check_id
        assert entry["assertion"] == assertion
        assert entry["template_origin"] in ("stock", "derived")
        assert entry["template_path"] and entry["template_sha256"]
        path = catalog.template_path(cve_id)
        assert path is not None and path.is_file(), cve_id
        assert path.name.startswith("CVE-") or "derived" in str(path)
        # the declared pin IS the file on disk (no inherited 24917 constant)
        assert _sha(path) == entry["template_sha256"], cve_id
        pin = catalog.pin(cve_id)
        assert pin["ok"] is True, (cve_id, pin)
    # the old hard-coded artifacts are no longer the default for every CVE
    assert {catalog.lookup(cve)["template_sha256"] for cve in APPROVED} != {
        "284256028761e20c97bad3ab670e6f1bd3d9e2a66cc4f897f2114fa467b6cd21"
    }


def test_the_blocked_and_missing_entries_keep_their_status():
    catalog = load_catalog()
    for cve_id, needle in OUT_OF_SCOPE.items():
        entry = catalog.lookup(cve_id)
        assert entry["status"] == STATUS_OUT_OF_SCOPE
        assert needle in entry["reason"].lower()
        assert entry["contract_check_id"] is None
        assert catalog.pin(cve_id)["ok"] is True        # nothing executable to pin
        assert classify(cve_id, catalog) == STATUS_OUT_OF_SCOPE
    assert classify("CVE-2017-1001000", catalog) == STATUS_MISSING
    assert len(catalog.entries) == 32


def test_the_41773_entry_is_the_derived_lfi_only_artifact():
    catalog = load_catalog()
    entry = catalog.lookup("CVE-2021-41773")
    assert entry["template_origin"] == "derived"
    assert entry["derived_of"] == "CVE-2021-41773"
    assert entry["template_id"] == "CVE-2021-41773"
    assert entry["template_path"].endswith("derived/CVE-2021-41773-lfi.yaml")
    assert entry["template_sha256"] == _sha(DERIVED_41773)
    # the stock artifact stays refused and is NOT what the catalog points at
    assert "derived" in entry["template_path"]
    artifact = load_pinned_stock_artifact(DERIVED_41773,
                                          expected_sha256=_sha(DERIVED_41773),
                                          cve_id="CVE-2021-41773")
    assert artifact["gate"] == PINNED_STOCK_GATE
    assert artifact["n_requests"] == 1
    document = artifact["document"]
    paths = [record["path"] for record in artifact["requests"]]
    # D-093 §D5 (native smoke 2026-11-16): the artifact now sends the exact V12 GET
    # ``/cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd`` — a read-only LFI file read
    # through the Apache 2.4.49 alias-traversal.  No shell and no CGI execution.
    assert all("/bin/sh" not in path and "/bin/bash" not in path for path in paths)
    assert paths == ["/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd"]
    assert artifact["traversal_reads"] == paths
    assert artifact["requests"][0]["traversal_allowance"] is True
    assert artifact["requests"][0]["allowed"] is True
    assert artifact["blocked_requests"] == []
    assert "unsafe" not in json.dumps(document)
    assert artifact["matchers"][0]["regex"] == ["root:.*:0:0:"]
    assert artifact["matchers"][1]["status"] == [200]

    # the same traversal on any OTHER artifact sha is still refused (allowance is
    # keyed by this one hash, not by the request shape)
    other = validate_pinned_stock_artifact(artifact["document"], cve_id="CVE-2021-41773",
                                           artifact_sha256="0" * 64)
    assert other["ok"] is False
    assert other["traversal_reads"] == []
    assert other["requests"][0]["allowed"] is False
    assert "CGI request" in other["requests"][0]["blocked_reason"]


def test_an_approved_entry_without_a_pin_is_a_catalog_error(tmp_path):
    document = json.loads(CATALOG.read_text(encoding="utf-8"))
    del document["entries"]["CVE-2018-7600"]["template_sha256"]
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(CatalogError, match="needs its own pins"):
        load_catalog(path)


def test_a_pin_that_does_not_match_the_file_fails_closed(tmp_path):
    document = json.loads(CATALOG.read_text(encoding="utf-8"))
    document["entries"]["CVE-2018-7600"]["template_sha256"] = "0" * 64
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    catalog = load_catalog(path)
    pin = catalog.pin("CVE-2018-7600")
    assert pin["ok"] is False and "does not match the catalog pin" in pin["reason"]
    plan = build_nuclei_plan(cve_id="CVE-2018-7600", enabled=True, transport="http",
                            target_url=URL, live_scope_approved=True, catalog=catalog)
    # no candidate, no execution: the binary never gets an unpinned template
    assert plan["scheduled"] is False
    assert "catalog pin unusable" in plan["reason"]
    assert plan["execution"] is None


def test_the_plan_uses_the_entry_pins_not_the_24917_constants():
    plan = build_nuclei_plan(cve_id="CVE-2023-32243", enabled=True, transport="http",
                             target_url=URL, live_scope_approved=True)
    assert plan["template"]["sha256"] == _sha(TEMPLATES / "CVE-2023-32243.yaml")
    assert plan["template"]["check_id"] == "nuclei_2023_32243"
    assert plan["template"]["assertion"] == IMPACT_CONFIRMED
    assert plan["execution"]["template"]["id"] == "CVE-2023-32243"
    assert plan["execution"]["verdict"] == "approved", plan["execution"]["blockers"]
    assert plan["execution"]["template_rel"] == "http/cves/2023/CVE-2023-32243.yaml"


# --------------------------------------------------------------------------- #
# C. the narrow 32243 password-reset allowance (sha-scoped)
# --------------------------------------------------------------------------- #
def test_the_32243_payloads_and_redirect_flags_are_allowed_for_its_sha_only():
    path = TEMPLATES / "CVE-2023-32243.yaml"
    digest = _sha(path)
    artifact = load_pinned_stock_artifact(path, expected_sha256=digest,
                                          cve_id="CVE-2023-32243")
    assert artifact["ok"] is True, artifact["problems"]
    assert artifact["payloads"] == [{"block": 1, "password": ["{{randstr}}"]}]
    assert artifact["redirect_flags"] == [
        {"block": 1, "host-redirects": True, "max-redirects": 2}
    ]
    assert "password" in artifact["variable_names"]
    assert artifact["n_requests"] == 6

    # without the sha the allowance cannot be used at all (fail closed)
    without = validate_pinned_stock_artifact(_doc(path), cve_id="CVE-2023-32243")
    assert without["ok"] is False
    assert any(".payloads is refused" in reason for reason in without["problems"])

    # another template's sha does not unlock this document either
    other_sha = _sha(TEMPLATES / "CVE-2018-7600.yaml")
    other = validate_pinned_stock_artifact(_doc(path), cve_id="CVE-2023-32243",
                                           artifact_sha256=other_sha)
    assert other["ok"] is False
    assert any(".payloads is refused" in reason for reason in other["problems"])


@pytest.mark.parametrize("payloads", [
    {"password": ["{{randstr}}"], "user": ["admin"]},      # a second field
    {"password": ["hunter2"]},                             # not the randstr literal
    {"password": ["{{randstr}}", "{{randstr}}"]},          # a variable-length set
    ["{{randstr}}"],                                       # not a named field
])
def test_the_32243_allowance_refuses_anything_but_the_single_fields(payloads):
    document = _doc(TEMPLATES / "CVE-2023-32243.yaml")
    document["http"][0]["payloads"] = payloads
    artifact = validate_pinned_stock_artifact(document, cve_id="CVE-2023-32243",
                                              artifact_sha256=_sha(
                                                  TEMPLATES / "CVE-2023-32243.yaml"))
    assert artifact["ok"] is False
    assert any(".payloads" in reason for reason in artifact["problems"])


def test_no_other_template_may_use_payloads_or_redirect_flags():
    """7602 declares host-redirects/max-redirects and stays refused under its own sha."""
    path = TEMPLATES / "CVE-2018-7602.yaml"
    artifact = validate_pinned_stock_artifact(_doc(path), cve_id="CVE-2018-7602",
                                              artifact_sha256=_sha(path))
    assert artifact["ok"] is False
    assert any(".host-redirects is refused" in reason for reason in artifact["problems"])
    # adding a payloads block to another template does not inherit the allowance
    document = _doc(TEMPLATES / "CVE-2018-7600.yaml")
    document["http"][0]["payloads"] = {"password": ["{{randstr}}"]}
    artifact = validate_pinned_stock_artifact(document, cve_id="CVE-2018-7600",
                                              artifact_sha256=_sha(
                                                  TEMPLATES / "CVE-2018-7600.yaml"))
    assert artifact["ok"] is False
    assert any(".payloads is refused" in reason for reason in artifact["problems"])


# --------------------------------------------------------------------------- #
# D. the impact contracts
# --------------------------------------------------------------------------- #
def test_the_overlay_registers_one_check_and_addition_per_approved_template():
    contracts = load_nuclei_contracts()
    # D-114 (2026-11-26): CVE-2019-6340 has a SECOND reviewed delivery path
    # (JSON:API), so it carries one extra check + addition.  Every other approved
    # CVE still has exactly its one check.
    assert set(contracts) == ({check for check, _ in APPROVED.values()}
                              | {"nuclei_2019_6340_jsonapi"})
    assert contracts.meta["n_checks"] == 18
    assert contracts.meta["n_probe_additions"] == 18
    for cve_id, (check_id, assertion) in APPROVED.items():
        check = contracts[check_id]
        addition = contracts.probe_additions[cve_id][check_id]
        assert check["assertion"] == assertion
        assert addition["maps_to"] == assertion
        assert check["redirect"] == "evidence"
        assert check["false_when"] is None            # one-sided everywhere
        assert check["otherwise"] == "Unknown"
        assert addition["tool"]["template_id"] == cve_id
        assert addition["validation_status"] in ("verified", "pending", "needs_control")
        assert contracts.requires_body(check_id) == (check_id != "nuclei_24917")
    # the D-114 alternate: same CVE, same assertion, its own file pin, and it is
    # registered as a probe addition under exactly that check id.
    alt = contracts["nuclei_2019_6340_jsonapi"]
    alt_addition = contracts.probe_additions["CVE-2019-6340"]["nuclei_2019_6340_jsonapi"]
    assert alt["assertion"] == "impact_confirmed"
    assert alt_addition["maps_to"] == "impact_confirmed"
    assert alt["false_when"] is None and alt["otherwise"] == "Unknown"
    assert alt["tool"]["template_id"] == "CVE-2019-6340"
    assert alt["tool"]["template_sha256"] != contracts["nuclei_2019_6340"]["tool"]["template_sha256"]
    assert contracts.requires_body("nuclei_2019_6340_jsonapi") is True


def test_impact_contracts_transcribe_the_matcher():
    contracts = load_nuclei_contracts()
    # 7600: /etc/passwd read through passthru()
    assert "root:" in contracts["nuclei_2018_7600"]["true_when"]["pattern"]
    # 3704: the error-based SQLi signature (PDOException + md5(999999999)) on a 500
    pattern = contracts["nuclei_2014_3704"]["true_when"]["pattern"]
    assert "PDOException" in pattern and "c8c605999f3d8352d7bb792cf3fdb25b" in pattern
    assert "500" in pattern
    # 3460: a logged-in cookie + 302 on the registration POST
    pattern = contracts["nuclei_2023_3460"]["true_when"]["pattern"]
    assert "wordpress_logged_in_" in pattern and "302" in pattern
    # 32243: the reset success envelope
    assert '"success":true' in contracts["nuclei_2023_32243"]["true_when"]["pattern"]
    # 6553 is impact since D-103: one POST whose Content-Dir filter chain runs `id`
    check = contracts["nuclei_2023_6553"]
    assert check["assertion"] == "impact_confirmed"
    pattern = check["true_when"]["pattern"]
    assert "uid=" in pattern and "gid=" in pattern
    assert "Backup Migration" not in pattern          # the reachability witness is gone
    assert "empty_body_required" not in check
    assert check["derived_of"] == "CVE-2023-6553"
    # config templates keep the existing assertion names
    assert contracts["nuclei_2023_23752"]["assertion"] == "p_config_object_readable"
    assert contracts["nuclei_24917"]["assertion"] == "p_secret_login_configured"
    # the repository never decides by itself: no version/predicate field
    for check_id, check in contracts.items():
        assert check["version_from"] is None
        assert "predicate_value" not in check


def test_28000_contract_requires_the_privesc_branch_not_the_version_branch():
    contracts = load_nuclei_contracts()
    check = contracts["nuclei_2024_28000"]
    pattern = check["true_when"]["pattern"]
    import re
    # a version-only match (readme "Stable tag") must NOT satisfy impact_confirmed
    version_only = (
        "HTTP/1.1 200 OK\nContent-Type: text/plain\n\n"
        "=== LiteSpeed Cache ===\nStable tag: 6.3.0.1\n"
    )
    assert re.search(pattern, version_only, re.MULTILINE) is None
    # the privesc chain (201 create + 200 role update) does
    privesc = (
        "HTTP/1.1 200 OK\nContent-Type: text/plain\n\nStable tag: 6.3.0.1\n\n"
        'HTTP/1.1 201 Created\nContent-Type: application/json\n\n'
        '{"id":7,"username":"bob","first_name":"b"}\n\n'
        'HTTP/1.1 200 OK\nContent-Type: application/json\n\n'
        '{"roles":["administrator"],"registered_date":"x"}'
    )
    assert re.search(pattern, privesc, re.MULTILINE) is not None


def test_the_config_templates_are_not_impact_checks():
    contracts = load_nuclei_contracts()
    impact = _impact_check_ids(contracts)
    assert "nuclei_2023_23752" not in impact
    assert "nuclei_24917" not in impact
    # D-103: 6553 is now an impact check (derived artifact, `id` witness) and the
    # sink-reachability branch no longer exists in the overlay.
    assert "nuclei_2023_6553" in impact
    # D-114 added the JSON:API delivery path for 6340: 16 impact checks now.
    assert "nuclei_2019_6340_jsonapi" in impact
    assert len(impact) == 16
    assert "nuclei_2018_7600" in impact and "nuclei_2021_41773" in impact


def _check_owner() -> dict:
    """check id -> CVE for every registered check (primary + D-114 alternates)."""
    owners = {check_id: cve_id for cve_id, (check_id, _) in APPROVED.items()}
    # the only alternate today: CVE-2019-6340's JSON:API delivery path
    owners["nuclei_2019_6340_jsonapi"] = "CVE-2019-6340"
    return owners


def test_validation_status_is_not_upgraded_to_make_a_verdict_reachable():
    """G7 stays factual: only the documented control pairs are 'verified'."""
    contracts = load_nuclei_contracts()
    owners = _check_owner()
    verified = {check_id for check_id in contracts
                if contracts.probe_additions[owners[check_id]][check_id]["validation_status"]
                == "verified"}
    # the pairs that exist under experiments/methods/nuclei/scans* only.
    # D-094: nuclei_2020_25213 is NOT here — its old "verified" rested on a
    # FAILED-upload capture (added:[] + errPerm) that the loose matcher fired on,
    # which is not a genuine upload-success control (see test_phase37).
    # D-104 (2026-11-22): nuclei_2023_6553 IS here — the derived impact artifact
    # now has its own measured control pair (affected amh/s8k id-line match +
    # fixed 24w no-match) under offline-review/6553-impact/rev2/.
    assert verified == {
        "nuclei_24917", "nuclei_2019_10692", "nuclei_2023_23752",
        "nuclei_2018_7600", "nuclei_2023_28121",
        "nuclei_2024_10924", "nuclei_2024_28000", "nuclei_2023_6553",
        # GĐ4 P4 (2026-11-26, D-104/D-105 protocol): the corrected 6340 derived
        # artifact now has its own discriminating pair (7fq 8.6.9 -> 500 + uid=
        # match; 9j6 8.6.10 -> generic 500; gc9/dnw -> 406).
        "nuclei_2019_6340",
        # D-114 (2026-11-26, same protocol): the JSON:API delivery path has its
        # own measured pair (dnw 8.6.9 JSON:API-on -> 500 + uid=; dev-8610-jsonapi
        # 8.6.10 + contrib jsonapi -> 500 with no uid=).
        "nuclei_2019_6340_jsonapi",
    }
    # 32243 / 3460 / 12641 / 21661 / 2745 / 3704 / 41773-derived have none;
    # 25213 has none either since D-094 (the tightened witness has no control yet).
    # 6553 left the pending set at D-104; 6340 (both vectors) at GĐ4 P4/D-114.
    pending = {owners[check_id] for check_id in contracts if check_id not in verified}
    assert pending == {"CVE-2023-32243", "CVE-2023-3460",
                       "CVE-2020-12641", "CVE-2022-21661", "CVE-2023-2745",
                       "CVE-2014-3704", "CVE-2021-41773", "CVE-2020-25213"}


# --------------------------------------------------------------------------- #
# E. the conclusion path (D-072 tier-2 path b)
# --------------------------------------------------------------------------- #
def _result(prediction="Unknown", b="Unknown", p_i=None):
    return {
        "prediction": prediction,
        "reasons": ["inferred reason"],
        "evidence": {"B": b, "P_i": p_i or [], "tier4_paths": []},
    }


def test_no_impact_claim_leaves_the_inferred_result_untouched():
    result = _result("Applicable", True)
    before = copy.deepcopy(result)
    assert conclusion.apply_impact_confirmed(result, {"confirmed": False}) is result
    assert result == before


def test_version_unknown_plus_impact_is_applicable_confirmed():
    result = _result("Unknown", "Unknown")
    impact = {"confirmed": True, "claims": ["c-1"], "observations": ["o-1"],
              "reason": "impact observed"}
    out = conclusion.apply_impact_confirmed(result, impact)
    assert out["prediction"] == "Applicable"
    assert out["evidence"]["evidence_basis"] == "confirmed"
    assert out["evidence"][IMPACT_CONFIRMED]["claims"] == ["c-1"]
    assert out["evidence"][IMPACT_CONFIRMED]["observations"] == ["o-1"]
    # the inferred reasons are kept, explicitly marked as superseded
    assert any("superseded by the confirmed basis" in reason for reason in out["reasons"])
    # never routed through the inferred path
    assert out["evidence"]["P_i"] == []
    assert conclusion._branch_assertions(out) == [IMPACT_CONFIRMED]


def test_b_true_plus_impact_is_applicable_confirmed():
    out = conclusion.apply_impact_confirmed(
        _result("Unknown", True), {"confirmed": True, "claims": ["c-2"]})
    assert out["prediction"] == "Applicable"
    assert out["evidence"]["evidence_basis"] == "confirmed"


def test_b_false_plus_impact_surfaces_the_contradiction():
    result = _result("Not Applicable", False)
    out = conclusion.apply_impact_confirmed(
        result, {"confirmed": True, "claims": ["c-3"], "observations": ["o-3"]})
    assert out["prediction"] == "Unknown"
    contradiction = out["evidence_contradiction"]
    assert contradiction["kind"] == "version_vs_impact"
    assert contradiction["version"]["B"] is False
    assert contradiction["impact_confirmed"]["claims"] == ["c-3"]
    assert "Neither side is dropped" in contradiction["resolution"]
    assert out["evidence"][IMPACT_CONFIRMED]["contradiction"] is True
    # both sides are still recorded: the inferred reasons are kept
    assert any("kept, not applied" in reason for reason in out["reasons"])


def _scope():
    return {
        "assessment_id": "asm-d092", "target_id": "tgt-d092",
        "cve_id": "CVE-2018-7600", "access_model": "U", "actor_scope": "unauth",
    }


def _ledger_with_impact(value="True", *, conflict=False, cve="CVE-2018-7600",
                        assertion=IMPACT_CONFIRMED):
    ledger = Ledger("run-d092", assessment_id="asm-d092")
    ledger.init_assertions([assertion], assessment_id="asm-d092", cve_id=cve,
                           scope_key="s1")
    claim = Claim(
        claim_id="impact-claim", run_id="run-d092", assessment_id="asm-d092",
        assertion_id=assertion, value=value, evidence_refs=["obs-nuclei"],
        source_group="test", scope=_scope(), acceptance="accepted",
        reason="impact observed",
    )
    ledger.record_claim(claim, cve_id=cve, scope_key="s1", assessment_id="asm-d092")
    ledger.apply_claim(claim, cve_id=cve, scope_key="s1",
                       evidence=[{"claim_id": claim.claim_id, "observation_id": "obs-nuclei"}],
                       assessment_id="asm-d092")
    if conflict:
        other = Claim(
            claim_id="impact-claim-false", run_id="run-d092", assessment_id="asm-d092",
            assertion_id=assertion, value="False", evidence_refs=["obs-nuclei-2"],
            source_group="test", scope=_scope(), acceptance="accepted",
            reason="impact not observed",
        )
        ledger.record_claim(other, cve_id=cve, scope_key="s1", assessment_id="asm-d092")
        ledger.apply_claim(other, cve_id=cve, scope_key="s1", evidence=[],
                           assessment_id="asm-d092")
    return ledger


def test_impact_confirmed_claim_reads_the_ledger():
    ledger = _ledger_with_impact()
    impact = conclusion.impact_confirmed_claim(ledger, "CVE-2018-7600", "asm-d092", "s1")
    assert impact["confirmed"] is True and impact["conflict"] is False
    assert impact["claims"] == ["impact-claim"]
    assert impact["observations"] == ["obs-nuclei"]

    # a no-match (Unknown) claim is not a confirmation
    unknown = _ledger_with_impact(value="Unknown")
    assert conclusion.impact_confirmed_claim(unknown, "CVE-2018-7600", "asm-d092",
                                             "s1")["confirmed"] is False
    # a conflicting assertion is reported, never used as confirmation
    conflicting = _ledger_with_impact(conflict=True)
    impact = conclusion.impact_confirmed_claim(conflicting, "CVE-2018-7600", "asm-d092", "s1")
    assert impact["conflict"] is True and impact["confirmed"] is False
    # another CVE's ledger has nothing
    assert conclusion.impact_confirmed_claim(ledger, "CVE-2019-6340", "asm-d092",
                                             "s1")["confirmed"] is False


def test_the_full_conclusion_uses_the_confirmed_basis(run_case, services):
    """A real case + an accepted impact claim → Applicable (confirmed); no claim → unchanged."""
    baseline_decision, baseline_out, request, knowledge = run_case(
        "CVE-2021-41773__weakened_249", run_id="phase32-baseline")
    ledger = baseline_out["ledger"]
    assessment_id = baseline_decision.assessment_id
    record = next(r for r in ledger.records
                  if r["kind"] == "claim" and r.get("assessment_id") == assessment_id)
    scope = record["payload"]["scope"]
    scope_key = record["payload"]["scope_key"]
    cve_id = baseline_decision.cve_id
    methods_case = services.replay.case_for(assessment_id)

    def conclude():
        return conclusion.conclude_from_ledger(
            methods_case=methods_case, ctx=services.ctx, ledger=ledger, knowledge=knowledge,
            assessment_id=assessment_id, cve_id=cve_id, scope_key=scope_key,
        )

    # 1. no impact claim: the inferred path is what the frozen rule produced
    without = conclude()
    assert IMPACT_CONFIRMED not in without["evidence"]
    assert "evidence_basis" not in without["evidence"]

    # 2. record an accepted impact claim for this CVE and re-conclude
    claim = Claim(
        claim_id="impact-41773", run_id=ledger.run_id, assessment_id=assessment_id,
        assertion_id=IMPACT_CONFIRMED, value="True",
        evidence_refs=["obs-41773-nuclei"], source_group="test", scope=scope,
        acceptance="accepted", reason="traversal read observed",
    )
    ledger.record_claim(claim, cve_id=cve_id, scope_key=scope_key,
                        assessment_id=assessment_id)
    ledger.apply_claim(claim, cve_id=cve_id, scope_key=scope_key,
                       evidence=[{"claim_id": claim.claim_id,
                                  "observation_id": "obs-41773-nuclei"}],
                       assessment_id=assessment_id)
    with_impact = conclude()
    assert with_impact["prediction"] == "Applicable"
    assert with_impact["evidence"]["evidence_basis"] == "confirmed"
    assert with_impact["evidence"][IMPACT_CONFIRMED]["claims"] == ["impact-41773"]
    assert conclusion._branch_assertions(with_impact) == [IMPACT_CONFIRMED]
    # the inferred evidence is still in the payload (nothing is dropped)
    assert with_impact["evidence"]["tier4_paths"] is not None


def test_b_false_via_the_full_conclusion_is_a_surfaced_contradiction(run_case, services):
    decision, out, request, knowledge = run_case("CVE-2021-41773__fixed_251",
                                                run_id="phase32-fixed")
    ledger = out["ledger"]
    assessment_id = decision.assessment_id
    record = next(r for r in ledger.records
                  if r["kind"] == "claim" and r.get("assessment_id") == assessment_id)
    scope = record["payload"]["scope"]
    scope_key = record["payload"]["scope_key"]
    cve_id = decision.cve_id
    claim = Claim(
        claim_id="impact-fixed", run_id=ledger.run_id, assessment_id=assessment_id,
        assertion_id=IMPACT_CONFIRMED, value="True",
        evidence_refs=["obs-fixed-nuclei"], source_group="test", scope=scope,
        acceptance="accepted", reason="traversal read observed",
    )
    ledger.record_claim(claim, cve_id=cve_id, scope_key=scope_key,
                        assessment_id=assessment_id)
    ledger.apply_claim(claim, cve_id=cve_id, scope_key=scope_key,
                       evidence=[{"claim_id": claim.claim_id,
                                  "observation_id": "obs-fixed-nuclei"}],
                       assessment_id=assessment_id)
    result = conclusion.conclude_from_ledger(
        methods_case=services.replay.case_for(assessment_id), ctx=services.ctx,
        ledger=ledger, knowledge=knowledge, assessment_id=assessment_id,
        cve_id=cve_id, scope_key=scope_key,
    )
    assert result["prediction"] == "Unknown"
    assert result["evidence_contradiction"]["kind"] == "version_vs_impact"
    assert result["evidence"]["B"] is False
    # not silently reported as Not Applicable either
    assert result["prediction"] != "Not Applicable"
    # an Unknown-with-contradiction verdict is not "decisive"
    assert conclusion.is_decisive(result, []) is False


def _observation(check_id: str, *, excerpt: str, digest: str, request, cve_id: str) -> Observation:
    return Observation(
        observation_id=f"obs-{check_id}", run_id="run-d092", assessment_id=request.assessment_id,
        task_id=f"task-{check_id}", target_id=request.target_id, component="component",
        cve_id=cve_id, actor_scope=request.actor_scope, timestamp="2026-11-15T00:00:00Z",
        tool="nuclei", tool_version="v3.11.1", check_id=check_id, execution_status="ok",
        artifact_refs=[f"experiments/fusion-v2/tests/{check_id}.txt"], artifact_hashes=[digest],
        acquisition_mode="replay",
        result={"condition_id": IMPACT_CONFIRMED, "predicate_value": None,
                "excerpt": excerpt, "excerpt_sha256": digest, "response_complete": True,
                "received_bytes": len(excerpt), "declared_content_length": None,
                "nuclei": {"matcher_status": True, "evidence_inconsistent": False}},
    )


def _impact_claim(assertion, ref, request, cve_id, value="True", *, check_id=None,
                  excerpt_sha256=None):
    details = {}
    if check_id:
        details["check_id"] = check_id
    if excerpt_sha256:
        details["excerpt_sha256"] = excerpt_sha256
    return Claim(
        claim_id=f"claim-{ref}", run_id="run-d092", assessment_id=request.assessment_id,
        assertion_id=assertion, value=value, evidence_refs=[ref], source_group="test",
        scope={"assessment_id": request.assessment_id, "target_id": request.target_id,
               "cve_id": cve_id, "access_model": request.access_model,
               "actor_scope": request.actor_scope},
        acceptance="pending", reason="test", details=details,
    )


def test_an_impact_check_pinned_for_another_cve_cannot_decide_this_cve():
    contracts = load_nuclei_contracts()
    assert _impact_check_ids(contracts, cve_id="CVE-2018-7600") == {"nuclei_2018_7600"}
    # D-114: 6340 has two delivery paths, both pinned to that CVE.
    assert _impact_check_ids(contracts, cve_id="CVE-2019-6340") == {
        "nuclei_2019_6340", "nuclei_2019_6340_jsonapi"}
    assert _impact_check_ids(contracts, cve_id="CVE-2099-9999") == set()
    # the config checks are not impact checks for any CVE
    assert "nuclei_2023_23752" not in _impact_check_ids(contracts, cve_id="CVE-2023-23752")
    # D-103: 6553's check is now pinned as impact for 6553 and for no other CVE
    assert _impact_check_ids(contracts, cve_id="CVE-2023-6553") == {"nuclei_2023_6553"}
    assert "nuclei_2023_6553" not in _impact_check_ids(contracts, cve_id="CVE-2018-7600")


def test_the_verifier_binds_impact_claims_to_impact_checks(services, monkeypatch):
    """A config/reachability template can never be read as impact (D-092 §1/§5)."""
    from adapters.nuclei import with_nuclei_contracts

    monkeypatch.setenv("FUSION_V2_ENABLE_NUCLEI", "1")
    contracts = with_nuclei_contracts(services.live_contracts, enabled=True)
    assessment_id = services.bridge.assessment_id("CVE-2018-7600__vuln")
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    request = services.bridge.assessment_request(assessment_id, allowed_paths=["/"])
    knowledge = services.knowledge.get(cve_id)
    excerpt = "HTTP/1.1 200 OK\nContent-Type: text/plain\n\nroot:x:0:0:root:/root:/bin/bash"
    observation = _observation("nuclei_2018_7600", excerpt=excerpt, digest="1" * 64,
                               request=request, cve_id=cve_id)
    claim = _impact_claim(IMPACT_CONFIRMED, observation.observation_id, request, cve_id,
                          check_id="nuclei_2018_7600", excerpt_sha256="1" * 64)
    decided = claims_rules.accept(
        claim, knowledge=knowledge, request=request,
        observations={observation.observation_id: observation},
        artifact_verifier=lambda ref, digest: True,
        evidence_contracts=contracts,
    )
    assert decided.acceptance == "accepted", decided.reason
    assert decided.value == "True"

    # the same claim citing a config/reachability check is rejected outright
    config_obs = _observation("nuclei_2023_6553", excerpt=excerpt, digest="2" * 64,
                              request=request, cve_id=cve_id)
    config_claim = _impact_claim(IMPACT_CONFIRMED, config_obs.observation_id, request, cve_id,
                                 check_id="nuclei_2023_6553", excerpt_sha256="2" * 64)
    rejected = claims_rules.accept(
        config_claim, knowledge=knowledge, request=request,
        observations={config_obs.observation_id: config_obs},
        artifact_verifier=lambda ref, digest: True,
        evidence_contracts=contracts,
    )
    assert rejected.acceptance == "rejected"
    assert "bound to a registered impact check" in rejected.reason

    # with no impact check registered the assertion is not valid at all
    plain = claims_rules.accept(
        _impact_claim(IMPACT_CONFIRMED, observation.observation_id, request, cve_id,
                      check_id="nuclei_2018_7600", excerpt_sha256="1" * 64),
        knowledge=knowledge, request=request,
        observations={observation.observation_id: observation},
        artifact_verifier=lambda ref, digest: True,
        evidence_contracts={},
    )
    assert plain.acceptance == "rejected"
    assert "not part of the CVE knowledge" in plain.reason


# --------------------------------------------------------------------------- #
# F. admission + runner
# --------------------------------------------------------------------------- #
def test_the_native_scope_profile_accepts_the_pinned_stock_methods():
    stock = native_scope_profile(
        transport="http", target_url=URL, allowed_paths=["/wp-json/wp/v2/users"],
        live_scope_approved=True, methods=list(PINNED_ALLOWED_METHODS), pinned_stock=True,
    )
    assert stock["complete"] is True, stock["blockers"]
    assert stock["methods"] == list(PINNED_ALLOWED_METHODS)
    assert stock["pinned_stock"] is True
    # the default profile is unchanged: read-only, no POST
    draft = native_scope_profile(
        transport="http", target_url=URL, allowed_paths=["/wp-json/wp/v2/users"],
        live_scope_approved=True,
    )
    assert draft["methods"] == list(READ_ONLY_METHODS)
    assert "pinned_stock" not in draft
    blocked = native_scope_profile(
        transport="http", target_url=URL, allowed_paths=["/x"],
        live_scope_approved=True, methods=["GET", "POST"],
    )
    assert blocked["complete"] is False
    assert any("outside the authorised set" in reason for reason in blocked["blockers"])
    # a pinned-stock profile still refuses DELETE
    refused = native_scope_profile(
        transport="http", target_url=URL, allowed_paths=["/x"],
        live_scope_approved=True, methods=["GET", "DELETE"], pinned_stock=True,
    )
    assert refused["complete"] is False


def test_the_live_runner_receives_the_approved_template_pins():
    """The approved entry's own pins reach the live runner (not the 24917 defaults)."""
    import cli

    plan = build_nuclei_plan(cve_id="CVE-2018-7600", enabled=True, transport="http",
                             target_url=URL, live_scope_approved=True,
                             evidence_contracts=load_nuclei_contracts())
    assert plan["scheduled"] is True
    pins = cli._assess_candidate_pins(plan)
    assert pins["pinned_stock"] is True
    assert Path(pins["template_path"]).name == "CVE-2018-7600.yaml"
    assert pins["template_sha256"] == _sha(TEMPLATES / "CVE-2018-7600.yaml")
    assert pins["template_id"] == "CVE-2018-7600"
    # a blocked entry has no pins, so no runner can be bound to it
    blocked = build_nuclei_plan(cve_id="CVE-2018-7602", enabled=True, transport="http",
                                target_url=URL, live_scope_approved=True)
    assert cli._assess_candidate_pins(blocked) == {}


# -- the subprocess runner decides a multi-request template, offline ---------- #
class _Completed:
    returncode = 0


def _dump(target_url: str, tag: str, request: str, status: str,
          headers, body: str) -> str:
    return (
        f"[{tag}] Dumped HTTP request for {target_url}\n\n\n{request}\n\n\n"
        f"[{tag}] Dumped HTTP response {target_url}\n\n{status}\n"
        + "\n".join(f"{name}: {value}" for name, value in headers)
        + "\n\n" + body + "\n"
    )


def _run_stub(template_name: str, cve_id: str, dumps, jsonl: str, tmp_path: Path) -> dict:
    template_path = TEMPLATES / template_name
    digest = _sha(template_path)

    def fake_subprocess(argv, **kwargs):
        out = Path(argv[argv.index("-o") + 1])
        rr = Path(argv[argv.index("-srd") + 1]) / "http"
        rr.mkdir(parents=True, exist_ok=True)
        for index, text in enumerate(dumps):
            (rr / f"dump-{index:02d}.txt").write_text(text, encoding="utf-8")
        out.write_text(jsonl, encoding="utf-8")
        return _Completed()

    runner = SubprocessNucleiRunner(
        manifest=RawManifest("phase32-stub", repo_root=REPO), template_path=template_path,
        template_sha256=digest, template_id=cve_id, subprocess_runner=fake_subprocess,
        workdir=tmp_path, verify_binary=False, run_id=f"phase32-{cve_id}", pinned_stock=True,
    )
    return runner.run(URL)


def test_the_runner_decides_a_two_path_template_on_the_right_response(tmp_path):
    cve = "CVE-2023-23752"
    first = _dump(URL + "/api/index.php/v1/config/application?public=true", cve,
                  "GET /api/index.php/v1/config/application?public=true HTTP/1.1\n"
                  "Host: 127.0.0.1:8830", "HTTP/1.1 200 OK",
                  [("Content-Type", "application/json")],
                  json.dumps({"links": {}, "attributes": {}}))
    second = _dump(URL + "/api/v1/config/application?public=true", cve,
                   "GET /api/v1/config/application?public=true HTTP/1.1\nHost: 127.0.0.1:8830",
                   "HTTP/1.1 404 Not Found", [("Content-Type", "text/html")], "nope")
    jsonl = json.dumps({
        "template-id": cve, "matcher-status": True,
        "matched-at": URL + "/api/index.php/v1/config/application?public=true", "url": URL,
        "response": "HTTP/1.1 200 OK\n",
    }) + "\n"
    finding = _run_stub("CVE-2023-23752.yaml", cve, [first, second], jsonl, tmp_path)
    assert finding["matcher_status"] is True
    assert finding["matcher_artifact"]["raw_match"] is True
    assert finding["evidence_inconsistent"] is False
    multi = finding["multi_response"]
    assert multi["blocks"][0]["matched"] is True
    assert multi["blocks"][0]["deciding_request"] == 1
    assert [entry["request"] for entry in multi["binding"]] == [1, 2]
    # the evidence view is the response of the request that matched
    assert '"links":' in finding["excerpt"]
    assert finding["response_status"] == 200


def test_the_runner_decides_a_three_block_flow(tmp_path):
    cve = "CVE-2024-10924"
    dumps = [
        _dump(URL + "/wp-login.php", cve,
              "GET /wp-login.php HTTP/1.1\nHost: 127.0.0.1:8830", "HTTP/1.1 200 OK",
              [("Content-Type", "text/html")], '<script>var a={"nonce":"abc123"}</script>'),
        _dump(URL + "/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding", cve,
              "POST /?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding HTTP/1.1\n"
              "Host: 127.0.0.1:8830", "HTTP/1.1 200 OK",
              [("Content-Type", "application/json")], '{"redirect_to":"\\/wp-admin\\/"}'),
        _dump(URL + "/wp-admin/profile.php", cve,
              "GET /wp-admin/profile.php HTTP/1.1\nHost: 127.0.0.1:8830", "HTTP/1.1 200 OK",
              [("Content-Type", "text/html; charset=UTF-8")], "<h2>Personal Options</h2>"),
    ]
    jsonl = json.dumps({"template-id": cve, "matcher-status": True,
                        "matched-at": URL + "/wp-admin/profile.php", "url": URL,
                        "response": "HTTP/1.1 200 OK\n"}) + "\n"
    finding = _run_stub("CVE-2024-10924.yaml", cve, dumps, jsonl, tmp_path)
    assert finding["matcher_artifact"]["raw_match"] is True
    assert finding["evidence_inconsistent"] is False
    blocks = {item["block"]: item["matched"] for item in finding["multi_response"]["blocks"]}
    assert blocks == {1: True, 2: True, 3: True}
    assert "Personal Options" in finding["excerpt"]


def test_the_runner_does_not_treat_a_short_circuited_flow_as_a_match(tmp_path):
    """CVE-2023-2745: block 1 fails, so block 2 is never sent → no match, no crash."""
    cve = "CVE-2023-2745"
    dumps = [_dump(URL + "/", cve, "GET / HTTP/1.1\nHost: 127.0.0.1:8830",
                   "HTTP/1.1 200 OK", [("Content-Type", "text/html")],
                   "<html>no plugin directory here</html>")]
    finding = _run_stub("CVE-2023-2745.yaml", cve, dumps, "", tmp_path)
    assert finding["matcher_status"] is False
    assert finding["matcher_artifact"]["raw_match"] is False
    assert finding["evidence_inconsistent"] is False
    assert [item["request"] for item in finding["multi_response"]["unobserved"]] == [2]


def test_the_runner_keeps_a_version_only_28000_match_out_of_impact(tmp_path):
    """Block 1 matches (readme version) but the contract still cannot call it impact."""
    cve = "CVE-2024-28000"
    dumps = [_dump(URL + "/wp-content/plugins/litespeed-cache/readme.txt", cve,
                   "GET /wp-content/plugins/litespeed-cache/readme.txt HTTP/1.1\n"
                   "Host: 127.0.0.1:8830", "HTTP/1.1 200 OK",
                   [("Content-Type", "text/plain")],
                   "=== LiteSpeed Cache ===\nStable tag: 6.3.0.1\n")]
    jsonl = json.dumps({"template-id": cve, "matcher-status": True,
                        "matched-at": URL + "/wp-content/plugins/litespeed-cache/readme.txt",
                        "url": URL, "response": "HTTP/1.1 200 OK\n"}) + "\n"
    finding = _run_stub("CVE-2024-28000.yaml", cve, dumps, jsonl, tmp_path)
    assert finding["matcher_artifact"]["raw_match"] is True     # the template matched
    assert finding["multi_response"]["variables"]["version"] == "6.3.0.1"
    import re
    check = load_nuclei_contracts()["nuclei_2024_28000"]
    assert re.search(check["true_when"]["pattern"], finding["excerpt"], re.MULTILINE) is None


def test_a_dump_that_cannot_be_attributed_uniquely_is_refused():
    """Two dumps for one request: the matcher could be attributed to the wrong one."""
    from runtime.nuclei_runner import parse_rr_dump

    artifact = {
        "gate": PINNED_STOCK_GATE,
        "requests": [{"method": "GET", "path": "/only", "block": 1, "request": 1}],
    }
    text = _dump(URL + "/only", "CVE-2099-0001", "GET /only HTTP/1.1", "HTTP/1.1 200 OK",
                 [], "x")
    parsed = parse_rr_dump(text)
    with pytest.raises(NucleiRunnerError, match="extra capture cannot be attributed"):
        bind_requests_to_dumps(artifact, [
            (Path("a.txt"), text.encode(), parsed),
            (Path("b.txt"), text.encode(), parsed),
        ])
    # a template that sends the same (method, path) twice is refused earlier
    duplicate = {
        "gate": PINNED_STOCK_GATE,
        "requests": [
            {"method": "GET", "path": "/same", "block": 1, "request": 1},
            {"method": "GET", "path": "/same", "block": 1, "request": 2},
        ],
    }
    with pytest.raises(NucleiRunnerError, match="sends GET /same twice"):
        SubprocessNucleiRunner.assert_single_response_cross_check(duplicate)
