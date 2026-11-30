"""Phase 50 — D-107: observe `p_content_column_is_text_64k` (CVE-2015-3440).

D-107 (ACCEPTED 2026-11-23) authorises **one bounded, state-changing** probe for
CVE-2015-3440 so the deployment-schema precondition ``p_content_column_is_text_64k``
(``wp_comments.comment_content`` is MySQL ``TEXT``, not a 255-byte ``VARCHAR``)
stops being unobservable:

* ``POST /wp-comments-post.php`` with a 312-char marker payload (one request);
* HTTP evidence = the insert outcome (302 + ``Location: …#comment-<id>``); the
  definitive "stored in full" read is the evaluator-side DB check;
* loopback only, sha-scoped admission (exact wire body), and a **restore is
  required** (delete the comment by its marker, verify 0 rows).

The lab has since confirmed the probe (`controls-d107-3440/`: 302 + `#comment-3`,
DB `LENGTH=312` + tail `TAILEND`, strict `VARCHAR(255)` refused, restore clean), so
the mapping now records `validation.status: verified` (D-105 protocol: the
`pending` revision is archived byte-identically and the flip is confined to that
block's `validation`).

What this file proves (offline only — no API, no lab, no docker, no benchmark):

1. **Mapping amendment + promotion** — the four mapping revisions are archived
   byte-identically, the live mapping carries the current hash, the condition is
   ``observable: true``, the promoted probe is ``verified`` and cites the D-107
   capture files + the D-105 comment-form control, the new probe matches the code's
   single source of truth (payload/body/sha), the other 3440 probes'
   ``request``/``interpret`` are byte-identical to the D-105 archive, and each
   structured diff (amendment, then promotion) is confined to its intended leaves.
2. **Admission** — the exact request is admitted for 3440 on loopback and refused
   for another CVE, another check, another method/path/body, a non-loopback
   origin, a second execution, and for a mapping-declared state-changing probe
   with no allowance.
3. **Restore requirement** — the observation record carries the two process facts
   (no schema detail), the adapter provenance carries the exact cleanup and the
   deterministic read, and the assess report surfaces ``state_changes``.
4. **Matchers** — the live contract accepts "inserted" and rejects "refused";
   every other status is ambiguous; the DB matcher accepts "stored in full" and
   rejects a 255-char cut; the restore tool builds safe SQL/argv.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import socket
import subprocess
from pathlib import Path

import pytest
import yaml

import cli
import runtime.state_changing as state_changing
from adapters.live import LiveAdapter, load_live_contracts
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter
from rules.verifier import _contract_verdict
from runtime.raw_manifest import RawManifest
from runtime.state_changing import (
    BODY,
    CHECK_ID,
    CONDITION_ID,
    CVE_ID,
    PAYLOAD,
    PAYLOAD_LENGTH,
    PAYLOAD_MARKER,
    PAYLOAD_TAIL,
    WIRE_BODY_SHA256,
    delete_sql,
    loopback_origin,
    mariadb_argv,
    read_sql,
    read_state_change_response,
    restore_descriptor,
    state_changing_probe_allowance,
    state_changing_probe_authorizes,
    stored_in_full,
    verify_sql,
)
from runtime.transport import FakeTransport

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

MAPPING = REPO / "notes" / "collector-mapping-30cve.md"
D047_ARCHIVE = REPO / "notes" / "archive" / (
    "collector-mapping-30cve-D047-02eede51-superseded-2026-11-23.md")
D105_ARCHIVE = REPO / "notes" / "archive" / (
    "collector-mapping-30cve-D105-611bfb87-superseded-2026-11-23.md")
D107_PENDING_ARCHIVE = REPO / "notes" / "archive" / (
    "collector-mapping-30cve-D107-pending-f1524b37-superseded-2026-11-23.md")
D107_FINAL_ARCHIVE = REPO / "notes" / "archive" / (
    "collector-mapping-30cve-D107-5c9291c5-superseded-2026-11-24.md")
D047_SHA256 = "02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3"
D105_SHA256 = "611bfb87730ec89bbed90c565a1bb20599720c5092fd36d2bfe18aa6d663db21"
D107_PENDING_SHA256 = "f1524b379484cabfd7c07231b91e8de0169551d9c5bcf04ee78f1378057c96b2"
D107_FINAL_SHA256 = "5c9291c5bd282c1cd89420306a1ddc2917e05c7680a33be935d603d7cd15b2e2"
CONTROLS_D107 = (FUSION_ROOT / "arm-u" / "benchmark-n63" / "offline-review"
                 / "controls-d107-3440")
#: the live mapping after the 2026-11-24 CVE-2019-6340 amendment
LIVE_SHA256 = "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d"

LIVE_CONTRACTS = FUSION_ROOT / "config" / "evidence-contracts-live.json"
LIVE_CONTRACTS_SHA256 = "82f7f7e74c995ee26db1f2ad92da12d0286f50203351aac82e04d370734261bd"
CONFIG_DIR = FUSION_ROOT / "config"
V6_CONTRACT_SHA256 = "12f1746fa843c9bb9aded45a546046614ef1677b72597153c0b655f8cbf1f94c"

BASE = "http://127.0.0.1:8830"
CASE_3440 = "CVE-2015-3440__vuln"
CASE_OTHER = "CVE-2020-12625__1_4_3"

OTHER_3440_PROBES = ("observe_wp_generator", "probe_comment_form")


def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _parse_mapping(path: Path) -> dict:
    out: dict = {}
    for chunk in Path(path).read_text(encoding="utf-8").split("```yaml")[1:]:
        loaded = yaml.safe_load(chunk.split("```")[0])
        if isinstance(loaded, dict):
            out.update(loaded)
    return out


def _probe(mapping: dict, cve_id: str, probe_id: str) -> dict:
    probes = (mapping[cve_id].get("method") or {}).get("probes") or []
    matches = [item for item in probes if item.get("id") == probe_id]
    assert len(matches) == 1, f"{cve_id}.{probe_id} must exist exactly once"
    return matches[0]


def _walk_paths(before, after, path="") -> list:
    paths = []
    if type(before) is not type(after):
        return [path]
    if isinstance(before, dict):
        for key in set(before) | set(after):
            if key not in before or key not in after:
                paths.append(f"{path}/{key}")
            else:
                paths.extend(_walk_paths(before[key], after[key], f"{path}/{key}"))
    elif isinstance(before, list):
        if len(before) != len(after):
            paths.append(path)
        else:
            for index, (x, y) in enumerate(zip(before, after)):
                paths.extend(_walk_paths(x, y, f"{path}[{index}]"))
    elif before != after:
        paths.append(path)
    return paths


def _adapter(services, tmp_path, case_id=CASE_3440, response=None, base=BASE, *,
             transport=None):
    manifest = RawManifest("phase50", repo_root=REPO)
    adapter = LiveAdapter(
        bridge=services.bridge,
        knowledge=services.knowledge,
        transport=(transport if transport is not None
                   else FakeTransport(default_response=response or {})),
        target_config={case_id: {"base_url": base}},
        raw_dir=tmp_path / "raw",
        raw_manifest=manifest,
        evidence_contracts=services.live_contracts,
        repo_root=REPO,
    )
    return adapter, manifest


def _redirect_response(status=302, location=f"{BASE}/?p=1#comment-2", body=b""):
    return {"status": status, "reason": "Found",
            "headers": {"Location": location, "Content-Length": str(len(body))},
            "body": body}


# --------------------------------------------------------------------------- #
# 1. the mapping amendment
# --------------------------------------------------------------------------- #
def test_the_four_mapping_revisions_are_archived_and_pinned():
    """D-047 -> D-105 -> D-107 (pending) -> D-107 (promotion) -> 2026-11-24 (6340)."""
    assert _sha256(D047_ARCHIVE) == D047_SHA256
    assert _sha256(D105_ARCHIVE) == D105_SHA256
    assert _sha256(D107_PENDING_ARCHIVE) == D107_PENDING_SHA256
    assert _sha256(D107_FINAL_ARCHIVE) == D107_FINAL_SHA256
    assert _sha256(MAPPING) == LIVE_SHA256
    assert len({D047_SHA256, D105_SHA256, D107_PENDING_SHA256,
                D107_FINAL_SHA256, LIVE_SHA256}) == 5
    from adapters.knowledge import MAPPING_SHA256

    assert MAPPING_SHA256 == LIVE_SHA256
    import harness  # experiments/methods on sys.path (conftest)

    assert harness.MAPPING_SHA256 == LIVE_SHA256
    assert harness.load_mapping()["sha256"] == LIVE_SHA256


def test_the_preamble_records_the_d107_amendment_chain():
    text = MAPPING.read_text(encoding="utf-8")
    assert "Amendment 2026-11-23 (D-107 ACCEPTED, execution)" in text
    assert D105_SHA256 in text
    assert "collector-mapping-30cve-D105-611bfb87-superseded-2026-11-23.md" in text
    assert "probe_comment_content_full" in text and "D-107" in text
    # the D-105 block is untouched
    assert "Amendment 2026-11-23 (D-105 ACCEPTED, execution)" in text


def test_the_promoted_probe_is_verified_and_cites_its_control_capture():
    amended = _parse_mapping(MAPPING)
    condition = amended[CVE_ID]["reference"]["conditions"][CONDITION_ID]
    assert condition["observable"] is True
    assert condition["kind"] == "precondition"
    assert "D-107" in condition["note"]
    # the condition stays inside the impact path: no conclusion-rule change
    path = amended[CVE_ID]["reference"]["paths"][0]
    assert path["id"] == "path_comment_stored_xss"
    assert path["all_of"] == ["p_comments_open_on_post", CONDITION_ID]

    probe = _probe(amended, CVE_ID, CHECK_ID)
    assert probe["maps_to"] == CONDITION_ID
    assert probe["request"]["method"] == "POST"
    assert probe["request"]["path"] == "/wp-comments-post.php"
    assert probe["request"]["state_changing"] is True
    # D-107 promotion (D-105 protocol): `pending` -> `verified` on the lab control
    assert probe["validation"]["status"] == "verified"
    states = probe["validation"]["control_state_ids"]
    assert len(states) == 3 and all(isinstance(item, str) and item for item in states)
    assert any(item.startswith("d107_") for item in states)
    assert any(item.startswith("d105_") for item in states)
    # the refs are the D-107 capture files + the D-105 comment-form control, and
    # every one of them exists
    refs = probe["validation"]["artifact_refs"]
    assert len(refs) == 6
    assert sum("controls-d107-3440/" in ref for ref in refs) == 5
    assert sum("controls-d105/" in ref for ref in refs) == 1
    for ref in refs:
        assert (REPO / ref).exists(), ref
    for name in ("03-post-response.raw", "05-db-read.txt", "06-strict-mode-control.txt",
                 "07-restore.txt"):
        assert any(name in ref for ref in refs), name
    note = probe["validation"]["note"]
    assert "n=1" in note
    assert "LENGTH(comment_content)=312" in note and "TAILEND" in note
    # the honest limits are kept in the record, not dropped on promotion
    assert "non-strict" in note and "ambiguous" in note
    assert "MEDIUMTEXT/LONGTEXT" in note
    for key in ("true_when", "false_when", "ambiguity_when", "otherwise"):
        assert probe["interpret"][key]


def test_the_mapping_request_is_the_single_source_of_truth():
    """The mapping body, the allowance hash and the module agree byte-for-byte."""
    amended = _parse_mapping(MAPPING)
    probe = _probe(amended, CVE_ID, CHECK_ID)
    assert probe["request"]["body"] == BODY
    assert len(PAYLOAD) == PAYLOAD_LENGTH == 312
    assert PAYLOAD.startswith(PAYLOAD_MARKER) and PAYLOAD.endswith(PAYLOAD_TAIL)
    assert len(PAYLOAD) > 255
    entry = state_changing_probe_allowance(CVE_ID, CHECK_ID)
    assert entry["body_sha256"] == WIRE_BODY_SHA256
    assert entry["body_bytes"] == len(BODY.encode("utf-8"))
    assert entry["path"] == probe["request"]["path"]
    assert entry["methods"] == (probe["request"]["method"],)


def test_the_other_3440_probes_are_byte_identical_to_the_d105_archive():
    # the D-107 revision is archived (2026-11-24 moved the live mapping again), so the
    # D-107 proof reads its own frozen predecessor, not the live file.
    before = _parse_mapping(D105_ARCHIVE)
    after = _parse_mapping(D107_FINAL_ARCHIVE)
    for probe_id in OTHER_3440_PROBES:
        old = _probe(before, CVE_ID, probe_id)
        new = _probe(after, CVE_ID, probe_id)
        assert new["request"] == old["request"], probe_id
        assert new["interpret"] == old["interpret"], probe_id
        assert new["validation"] == old["validation"], probe_id
        for key in ("true_when", "false_when", "ambiguity_when", "otherwise"):
            assert new["interpret"][key] == old["interpret"][key]


def test_the_structured_diff_is_confined_to_the_intended_leaves():
    before = _parse_mapping(D105_ARCHIVE)
    after = _parse_mapping(D107_FINAL_ARCHIVE)
    assert set(before) == set(after) and len(before) == 32

    paths = _walk_paths(before, after)
    assert paths, "the amendment must change something"
    allowed = {
        f"/{CVE_ID}/reference/conditions/{CONDITION_ID}/observable",
        f"/{CVE_ID}/reference/conditions/{CONDITION_ID}/note",
        # the probes list grew by exactly one block (the new probe)
        f"/{CVE_ID}/method/probes",
    }
    for path in paths:
        if path.startswith(f"/{CVE_ID}/method/probes[2]"):
            continue                      # the whole new probe block is added
        assert path in allowed, f"change outside the D-107 leaves: {path}"
    # exactly one block was appended, and it is the D-107 probe
    assert len(after[CVE_ID]["method"]["probes"]) == len(
        before[CVE_ID]["method"]["probes"]) + 1
    assert after[CVE_ID]["method"]["probes"][-1]["id"] == CHECK_ID


def test_the_cohort_status_counts_moved_by_exactly_one_probe():
    def counts(mapping):
        out: dict = {}
        for block in mapping.values():
            for probe in (block.get("method") or {}).get("probes") or []:
                status = (probe.get("validation") or {}).get("status")
                out[status] = out.get(status, 0) + 1
        return out

    d105 = counts(_parse_mapping(D105_ARCHIVE))
    pending = counts(_parse_mapping(D107_PENDING_ARCHIVE))
    live = counts(_parse_mapping(D107_FINAL_ARCHIVE))
    # D-107 step 1 (amendment): one new `pending` probe, nothing promoted.
    assert pending["verified"] == d105["verified"]
    assert pending["pending"] == d105["pending"] + 1
    # D-107 step 2 (this promotion): that probe becomes `verified`, nothing else moves.
    assert live["verified"] == pending["verified"] + 1
    assert live["pending"] == pending["pending"] - 1
    assert live["needs_control"] == d105["needs_control"] == pending["needs_control"]


def test_the_promotion_diff_is_confined_to_the_promoted_validation_block():
    before = _parse_mapping(D107_PENDING_ARCHIVE)
    after = _parse_mapping(D107_FINAL_ARCHIVE)
    paths = _walk_paths(before, after)
    assert paths, "the promotion must change something"
    for path in paths:
        assert path.startswith(f"/{CVE_ID}/method/probes[2]/validation/"), path


def test_only_the_3440_conditions_became_observable():
    before = _parse_mapping(D105_ARCHIVE)
    after = _parse_mapping(D107_FINAL_ARCHIVE)
    changed = []
    for cve_id, block in after.items():
        old_conditions = (before[cve_id].get("reference") or {}).get("conditions") or {}
        new_conditions = (block.get("reference") or {}).get("conditions") or {}
        for cond_id, spec in new_conditions.items():
            old = old_conditions.get(cond_id) or {}
            if old.get("observable") != spec.get("observable"):
                changed.append((cve_id, cond_id))
    assert changed == [(CVE_ID, CONDITION_ID)]


# --------------------------------------------------------------------------- #
# 2. the live contract (D-107 entry; the live file is v7 since 2026-11-24)
# --------------------------------------------------------------------------- #
def test_the_live_contract_carries_the_one_new_check():
    # the D-107 entry is pinned in the kept v6 revision; the live file (v7) keeps it
    # byte-identical and adds the CVE-2019-6340 JSON:API route contract.
    v6 = json.loads((CONFIG_DIR / "evidence-contracts-live-v6.json").read_text(encoding="utf-8"))
    assert _sha256(CONFIG_DIR / "evidence-contracts-live-v6.json") == V6_CONTRACT_SHA256
    check = v6["checks"][CHECK_ID]
    assert check["assertion"] == CONDITION_ID
    assert check["redirect"] == "evidence"
    assert v6["body_required"][CHECK_ID] is True

    document = json.loads(LIVE_CONTRACTS.read_text(encoding="utf-8"))
    assert document["version"] == "fusion-v2/evidence-contracts-live-7"
    assert document["checks"][CHECK_ID] == check
    assert len(document["checks"]) == 15
    live = load_live_contracts()
    assert live.meta["sha256"] == LIVE_CONTRACTS_SHA256
    assert live.meta["n_checks"] == 15


def test_the_contract_accepts_an_inserted_comment_and_rejects_a_refusal():
    contract = json.loads(LIVE_CONTRACTS.read_text(encoding="utf-8"))["checks"][CHECK_ID]
    inserted = ("HTTP/1.1 302 Found\nLocation: http://127.0.0.1:<port>/?p=1#comment-2\n"
                "Content-Length: 0")
    refused = ("HTTP/1.1 500 Internal Server Error\n\nWordPress database error "
               "Data too long for column 'comment_content' at row 1")
    generic = "HTTP/1.1 500 Internal Server Error\n\nError: please type a comment."
    closed = "HTTP/1.1 403 Forbidden\n\n"
    ok = "HTTP/1.1 200 OK\n\nYour comment is awaiting moderation."
    for text, expect_true, expect_false in (
        (inserted, True, False),
        (refused, False, True),
        (generic, False, False),
        (closed, False, False),
        (ok, False, False),
    ):
        verdict = _contract_verdict(text, contract)
        assert verdict["true_match"] is expect_true, text
        assert verdict["false_match"] is expect_false, text


def test_the_http_read_is_an_acceptance_signal_never_more():
    read = read_state_change_response(302, "", f"{BASE}/?p=1#comment-2")
    assert read["value"] is True and read["comment_id"] == 2
    assert read["basis"] == "acceptance"
    assert read_state_change_response(302, "", f"{BASE}/?p=1")["value"] is None
    refused = read_state_change_response(
        500, "WordPress database error Data too long for column 'comment_content'")
    assert refused["value"] is False and refused["basis"] == "explicit-refusal"
    for status, body in ((500, "Error: please type a comment."), (403, ""),
                         (200, "awaiting moderation")):
        ambiguous = read_state_change_response(status, body)
        assert ambiguous["value"] is None and ambiguous["basis"] == "ambiguous"


def test_the_db_matcher_accepts_stored_in_full_and_rejects_a_255_cut():
    assert stored_in_full(PAYLOAD_LENGTH, PAYLOAD_TAIL)["value"] is True
    cut = stored_in_full(255, PAYLOAD[:255][-len(PAYLOAD_TAIL):])
    assert cut["value"] is False and "255-byte cut" in cut["reason"]
    assert stored_in_full(PAYLOAD_LENGTH - 1, PAYLOAD_TAIL)["value"] is False
    assert stored_in_full(PAYLOAD_LENGTH, "WRONGXX")["value"] is False
    assert stored_in_full(PAYLOAD_LENGTH, "")["value"] is None
    assert stored_in_full(None, None)["value"] is None
    assert stored_in_full(PAYLOAD_LENGTH + 5, PAYLOAD_TAIL)["value"] is False


# --------------------------------------------------------------------------- #
# 3. admission: 3440 only, exact bytes, loopback, bounded to one
# --------------------------------------------------------------------------- #
def test_the_exact_request_is_admitted_on_loopback():
    ok, reason = state_changing_probe_authorizes(
        CVE_ID, CHECK_ID, method="POST", path="/wp-comments-post.php",
        body=BODY, url=f"{BASE}/wp-comments-post.php")
    assert (ok, reason) == (True, "ok")


@pytest.mark.parametrize("cve_id, check_id, method, path, body, url, expected", [
    ("CVE-2020-12625", CHECK_ID, "POST", "/wp-comments-post.php", BODY, BASE,
     "no_allowance"),
    (CVE_ID, "probe_comment_form", "GET", "/?p=1", None, BASE, "no_allowance"),
    (CVE_ID, CHECK_ID, "GET", "/wp-comments-post.php", None, BASE, "method_not_allowed"),
    (CVE_ID, CHECK_ID, "POST", "/wp-comments-post.php/", BODY, BASE, "path_not_allowed"),
    (CVE_ID, CHECK_ID, "POST", "/wp-comments-post.php", BODY.replace("TAILEND", "TAILENX"),
     BASE, "body_not_allowed"),
    # the campaign hostname does not resolve in this test environment: fail closed
    (CVE_ID, CHECK_ID, "POST", "/wp-comments-post.php", BODY,
     "http://case-x.lab.test:18080", "origin_unresolved"),
])
def test_the_allowance_refuses_everything_else(cve_id, check_id, method, path, body, url,
                                               expected):
    ok, reason = state_changing_probe_authorizes(
        cve_id, check_id, method=method, path=path, body=body, url=url)
    assert ok is False
    assert reason == expected


# --------------------------------------------------------------------------- #
# 3b. origin admission resolves the hostname (the campaign runs on case-*.lab.test)
# --------------------------------------------------------------------------- #
def _resolver(mapping: dict):
    """A deterministic resolver hook: host -> addresses, unknown -> gaierror."""
    def resolve(host, port=None):
        key = str(host).lower()
        if key not in mapping:
            raise socket.gaierror(f"test resolver: {host} does not resolve")
        return list(mapping[key])
    return resolve


def _authorize_case_host(resolved, *, detail=None):
    return state_changing_probe_authorizes(
        CVE_ID, CHECK_ID, method="POST", path="/wp-comments-post.php", body=BODY,
        url="http://case-dkg.lab.test:18080/wp-comments-post.php",
        detail=detail, resolver=_resolver({"case-dkg.lab.test": resolved}))


def test_a_hostname_that_resolves_to_loopback_is_admitted_and_recorded():
    """The campaign origin resolves to 127.0.0.1 (the SSH tunnel) and is admitted."""
    detail = {}
    ok, reason = _authorize_case_host(["127.0.0.1"], detail=detail)
    assert (ok, reason) == (True, "ok")
    assert detail["ok"] is True and detail["reason"] == "ok"
    assert detail["host"] == "case-dkg.lab.test" and detail["port"] == 18080
    assert detail["resolved_ips"] == ["127.0.0.1"]
    assert detail["basis"] == "resolved-loopback"


def test_a_hostname_resolving_to_a_non_loopback_address_is_refused():
    detail = {}
    ok, reason = _authorize_case_host(["10.1.2.3"], detail=detail)
    assert ok is False and reason == "origin_not_loopback"
    assert detail["resolved_ips"] == ["10.1.2.3"] and detail["basis"] is None


def test_a_mixed_resolution_is_refused():
    """One non-loopback answer is enough to refuse: the admission is not "any of them"."""
    detail = {}
    ok, reason = _authorize_case_host(["127.0.0.1", "10.1.2.3"], detail=detail)
    assert ok is False and reason == "origin_not_loopback"
    assert detail["resolved_ips"] == ["10.1.2.3", "127.0.0.1"]


def test_a_non_resolving_hostname_is_refused():
    ok, reason = state_changing_probe_authorizes(
        CVE_ID, CHECK_ID, method="POST", path="/wp-comments-post.php", body=BODY,
        url="http://case-dkg.lab.test:18080/wp-comments-post.php",
        resolver=_resolver({}))
    assert (ok, reason) == (False, "origin_unresolved")


def test_an_empty_resolution_is_refused():
    ok, reason = _authorize_case_host([])
    assert (ok, reason) == (False, "origin_unresolved")


def test_ipv6_loopback_and_ipv4_mapped_loopback_are_admitted():
    for addresses in (["::1"], ["::ffff:127.0.0.1"], ["127.0.0.1", "::1"]):
        ok, reason = _authorize_case_host(addresses)
        assert (ok, reason) == (True, "ok"), addresses
    # a literal IPv6 loopback URL needs no lookup at all
    detail = {}
    assert loopback_origin("http://[::1]:8830/x", resolver=_resolver({}))["ok"] is True
    detail = {}
    ok, _reason = state_changing_probe_authorizes(
        CVE_ID, CHECK_ID, method="POST", path="/wp-comments-post.php", body=BODY,
        url="http://[::1]:8830/wp-comments-post.php", detail=detail,
        resolver=_resolver({}))
    assert ok is True and detail["basis"] == "literal" and detail["resolved_ips"] == ["::1"]


def test_a_non_loopback_ip_literal_is_refused_without_a_lookup():
    called = []

    def resolver(host, port=None):
        called.append(host)
        return ["127.0.0.1"]

    ok, reason = state_changing_probe_authorizes(
        CVE_ID, CHECK_ID, method="POST", path="/wp-comments-post.php", body=BODY,
        url="http://10.1.2.3/wp-comments-post.php", resolver=resolver)
    assert (ok, reason) == (False, "origin_not_loopback")
    assert called == []


def test_the_campaign_hostname_is_admitted_end_to_end_and_audited(
        services, tmp_path, monkeypatch):
    """The exact failure from the targeted measure: case-<token>.lab.test:18080."""
    import runtime.state_changing as state_changing_module
    monkeypatch.setattr(state_changing_module, "RESOLVER",
                        _resolver({"case-dkg.lab.test": ["127.0.0.1"]}))
    # the D-076 ingress allowlist still has to name the origin (unchanged)
    monkeypatch.setenv("FUSION_V2_INGRESS_ORIGINS", "http://case-dkg.lab.test:18080")
    base = "http://case-dkg.lab.test:18080"
    response = _redirect_response(location=f"{base}/?p=1#comment-3")
    adapter, _manifest = _adapter(services, tmp_path, response=response, base=base)
    outcome = adapter.lookup(services.bridge.assessment_id(CASE_3440), CHECK_ID)
    assert outcome["status"] == "ok", outcome.get("reason")
    entry = adapter.provenance()["state_changes"]["entries"][0]
    assert entry["origin_admission"]["host"] == "case-dkg.lab.test"
    assert entry["origin_admission"]["resolved_ips"] == ["127.0.0.1"]
    assert entry["origin_admission"]["basis"] == "resolved-loopback"
    assert entry["deterministic_read"]["value"] is True


def test_a_non_loopback_resolution_is_refused_at_the_adapter(
        services, tmp_path, monkeypatch):
    import runtime.state_changing as state_changing_module
    monkeypatch.setattr(state_changing_module, "RESOLVER",
                        _resolver({"case-dkg.lab.test": ["10.9.9.9"]}))
    monkeypatch.setenv("FUSION_V2_INGRESS_ORIGINS", "http://case-dkg.lab.test:18080")
    base = "http://case-dkg.lab.test:18080"
    adapter, _manifest = _adapter(services, tmp_path, base=base,
                                  response=_redirect_response(location=f"{base}/?p=1#comment-1"))
    outcome = adapter.lookup(services.bridge.assessment_id(CASE_3440), CHECK_ID)
    assert outcome["status"] == "unavailable"
    assert "state_change_not_allowed: origin_not_loopback" in outcome["reason"]
    assert adapter.provenance()["state_changes"]["n"] == 0
    failure = adapter.failures[-1]
    assert failure["origin_admission"]["resolved_ips"] == ["10.9.9.9"]


def test_the_probe_runs_once_and_records_the_restore_obligation(services, tmp_path):
    adapter, _manifest = _adapter(services, tmp_path, response=_redirect_response())
    assessment_id = services.bridge.assessment_id(CASE_3440)
    outcome = adapter.lookup(assessment_id, CHECK_ID)
    assert outcome["status"] == "ok", outcome.get("reason")
    record = outcome["records"][0]
    assert record["condition_id"] == CONDITION_ID
    # the record (model-visible) carries only the process facts
    assert record["state_changing"] is True
    assert record["restore_required"] is True
    assert "restore" not in record and "delete_sql" not in json.dumps(record)
    # the 3xx is the evidence: it was not followed
    assert record["redirect_followed"] is False
    assert "#comment-2" in record["excerpt"]

    provenance = adapter.provenance()
    block = provenance["state_changes"]
    assert block["n"] == 1 and block["restore_required"] is True
    entry = block["entries"][0]
    assert entry["check_id"] == CHECK_ID and entry["wire_body_sha256"] == WIRE_BODY_SHA256
    assert entry["restore"]["delete_sql"] == delete_sql()
    assert entry["restore"]["verify_sql"] == verify_sql()
    assert entry["restore"]["read_sql"] == read_sql()
    assert entry["restore"]["expected_after"] == 0
    assert entry["deterministic_read"]["value"] is True

    second = adapter.lookup(assessment_id, CHECK_ID)
    assert second["status"] == "unavailable"
    assert "state_change_already_executed" in second["reason"]
    assert adapter.provenance()["state_changes"]["n"] == 1


def test_a_transport_failure_still_consumes_the_single_attempt(services, tmp_path):
    """The bound is one *attempt*: a timeout may already have posted the comment."""
    adapter, _manifest = _adapter(services, tmp_path, transport=FakeTransport())
    assessment_id = services.bridge.assessment_id(CASE_3440)
    first = adapter.lookup(assessment_id, CHECK_ID)
    assert first["status"] == "unavailable"
    assert "transport error" in first["reason"]
    assert adapter.provenance()["state_changes"]["n"] == 0   # nothing observed
    second = adapter.lookup(assessment_id, CHECK_ID)
    assert second["status"] == "unavailable"
    assert "state_change_already_executed" in second["reason"]


def test_a_tampered_contract_body_is_refused_before_any_request(services, tmp_path):
    adapter, _manifest = _adapter(services, tmp_path, response=_redirect_response())
    real = adapter.effective_request

    def tampered(cve_id, check_id):
        request = dict(real(cve_id, check_id))
        request["body"] = str(request.get("body") or "").replace("TAILEND", "TAILENX")
        return request

    adapter.effective_request = tampered
    outcome = adapter.lookup(services.bridge.assessment_id(CASE_3440), CHECK_ID)
    assert outcome["status"] == "unavailable"
    assert "state_change_not_allowed: body_not_allowed" in outcome["reason"]
    assert adapter.provenance()["state_changes"]["n"] == 0


def test_a_declared_state_change_without_an_allowance_is_refused(services, tmp_path,
                                                               monkeypatch):
    """The mapping flag and the registry must agree; a missing entry fails closed."""
    adapter, _manifest = _adapter(services, tmp_path, response=_redirect_response())
    monkeypatch.setattr(state_changing, "STATE_CHANGING_PROBE_ALLOWANCE", {})
    import adapters.live as live_module

    monkeypatch.setattr(live_module, "state_changing_probe_allowance",
                        lambda cve, check=None: {})
    outcome = adapter.lookup(services.bridge.assessment_id(CASE_3440), CHECK_ID)
    assert outcome["status"] == "unavailable"
    assert "no D-107 allowance" in outcome["reason"]


def test_another_cve_cannot_use_the_probe(services, tmp_path):
    adapter, _manifest = _adapter(services, tmp_path, case_id=CASE_OTHER,
                                  response=_redirect_response())
    outcome = adapter.lookup(services.bridge.assessment_id(CASE_OTHER), CHECK_ID)
    assert outcome["status"] == "no_match"          # not a probe of that CVE
    assert state_changing_probe_allowance("CVE-2020-12625", CHECK_ID) == {}


def test_the_probe_path_is_on_the_3440_allowlist_only(services):
    adapter, _manifest = _adapter(services, Path("/tmp"), response=_redirect_response())
    assert "/wp-comments-post.php" in adapter.allowed_paths_for(CVE_ID)
    assert "/wp-comments-post.php" not in adapter.allowed_paths_for("CVE-2020-12625")


# --------------------------------------------------------------------------- #
# 4. the assess report surfaces the obligation (end to end, offline)
# --------------------------------------------------------------------------- #
class _Planner(MockProvider):
    role = "coordinator"

    def __init__(self, preference):
        super().__init__(self.role)
        self.preference = list(preference)

    def _coordinator(self, ctx: dict) -> dict:
        candidates = ctx.get("candidate_tasks") or []
        if not candidates:
            return {"kind": "plan", "stop": True, "stop_reason": "no-candidate-task"}
        chosen = next((item for item in candidates
                       if item.get("check_id") in self.preference), None) or candidates[0]
        return {"kind": "plan", "stop": False, "task_id": chosen.get("task_id"),
                "discriminating_question": chosen.get("discriminating_question"),
                "why_useful": chosen.get("why_useful")}


def _assess_args(tmp_path) -> argparse.Namespace:
    return argparse.Namespace(
        url=BASE, cve=CVE_ID, provider="mock", transport="fake", tools="off",
        allow_native_tools=False, nuclei_binary=None, wpscan_binary=None,
        case_id=CASE_3440, fake_responses=None, run_id="phase50-d107",
        out=str(tmp_path / "run"), config=str(cli.DEFAULT_CONFIG), timeout=5.0,
        draft_fixture_dir=None, draft_sources_root=None, validation_controls_dir=None,
        draft_surfaces_root=None, generation="off",
    )


def _run_assess(tmp_path) -> dict:
    args = _assess_args(tmp_path)
    system = cli.Services(raw_manifest=cli.RawManifest(args.run_id))
    contracts = cli._assess_contracts(system, False)
    providers = {"coordinator": _Planner([CHECK_ID]),
                 "verifier": MockProvider("verifier")}
    for role in ("recon", "nuclei", "specialist"):
        providers[role] = MockContractInterpreter(role, contracts)
    responses = {
        f"GET {BASE}/": {"status": 200, "headers": {"Content-Type": "text/html"},
                         "body": b'<meta name="generator" content="WordPress 4.2-src">'},
        f"GET {BASE}/?p=1": {"status": 200, "headers": {"Content-Type": "text/html"},
                             "body": b'<form id="commentform"><textarea name="comment">'},
        f"POST {BASE}/wp-comments-post.php": _redirect_response(),
    }
    with contextlib.redirect_stdout(io.StringIO()):
        return cli._run_assess(args, providers=providers,
                               transport=FakeTransport(responses=responses))


def test_the_assess_report_carries_the_state_change_and_the_restore(tmp_path):
    report = _run_assess(tmp_path)
    state_changes = report["state_changes"]
    assert state_changes["n"] == 1
    assert state_changes["restore_required"] is True
    entry = state_changes["entries"][0]
    assert entry["check_id"] == CHECK_ID
    assert entry["restore"]["marker"] == PAYLOAD_MARKER
    assert entry["restore"]["table"] == "wp_comments"
    assert entry["deterministic_read"]["value"] is True

    # the probe really ran once.  With `validation.status: verified` the G7 gate is
    # open and the live-contract matcher decides the condition True from the 302.
    assert report["tool_sequence"].count(CHECK_ID) == 1
    claims = [claim for step in report["steps"] if step.get("check_id") == CHECK_ID
              for claim in (step.get("claims") or [])]
    assert claims, "the probe must produce a claim record"
    decided = [claim for claim in claims if claim.get("assertion_id") == CONDITION_ID]
    assert len(decided) == 1
    assert str(decided[0].get("value")) == "True"
    assert decided[0].get("acceptance") == "accepted"
    assert "true_when" in (decided[0].get("reason") or "")
    # the verdict stays Unknown for a different, honest reason: in this synthetic run
    # the prose-only comment-form probe has no executable contract, so
    # `p_comments_open_on_post` is the remaining undecided precondition.
    assert report["prediction"] == "Unknown"
    assert any("p_comments_open_on_post" in str(item.get("assertion"))
               for item in (report.get("missing") or []))
    assert not any(str(item.get("assertion")) == CONDITION_ID
                   for item in (report.get("missing") or []))


# --------------------------------------------------------------------------- #
# 5. the restore step (lab tool) — pure construction, no docker
# --------------------------------------------------------------------------- #
def test_the_restore_tool_builds_safe_statements_and_argv():
    from tools.restore_state_change import build_plan, parse_rows

    plan = build_plan(container="b3-db", db="wp_3440_vuln", user="root",
                      password_env="MARIADB_ROOT_PASSWORD")
    assert plan["statements"]["delete"] == delete_sql()
    assert plan["statements"]["verify"] == verify_sql()
    assert plan["statements"]["read"] == read_sql()
    for name in ("read", "delete", "verify"):
        argv = plan["argv"][name]
        assert argv[:6] == ["docker", "exec", "-e", "MARIADB_ROOT_PASSWORD", "b3-db",
                            "mariadb"]
        # the password is forwarded by NAME; no value can appear on the command line
        assert "MARIADB_ROOT_PASSWORD" in argv
        assert not any("=" in item for item in argv[:5])
    assert parse_rows("2\t312\tTAILEND\t0\n") == [["2", "312", "TAILEND", "0"]]


@pytest.mark.parametrize("kwargs", [
    {"container": "b3-db; rm -rf /", "user": "root", "sql": "SELECT 1"},
    {"container": "b3-db", "user": "root --password=x", "sql": "SELECT 1"},
    {"container": "b3-db", "user": "root", "sql": "SELECT 1", "password_env": "A B"},
    {"container": "b3-db", "user": "root", "sql": ""},
])
def test_the_restore_tool_rejects_unsafe_identifiers(kwargs):
    with pytest.raises(ValueError):
        mariadb_argv(password_env=kwargs.pop("password_env", "MARIADB_ROOT_PASSWORD"),
                     **kwargs)


def test_the_restore_tool_reads_deletes_and_verifies(monkeypatch):
    from tools.restore_state_change import build_plan, execute_plan

    plan = build_plan(container="b3-db", db="wp_3440_vuln", user="root",
                      password_env="MARIADB_ROOT_PASSWORD")
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        sql = argv[-1]
        if sql.startswith("SELECT comment_ID"):
            stdout = f"2\t{PAYLOAD_LENGTH}\t{PAYLOAD_TAIL}\t0\n"
        elif sql.startswith("DELETE"):
            stdout = ""
        else:
            stdout = "0\n"
        return subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = execute_plan(plan, db="wp_3440_vuln", steps=["read", "delete", "verify"])
    assert result["read"]["verdict"]["value"] is True
    assert result["delete"]["rc"] == 0
    assert result["verify"]["count"] == 0
    assert result["verify"]["verdict"]["value"] is True
    assert all("wp_3440_vuln" in argv for argv in calls)


def test_a_truncated_restore_read_is_reported_as_not_stored_in_full(monkeypatch):
    from tools.restore_state_change import build_plan, execute_plan

    plan = build_plan(container="b3-db", db="wp_3440_vuln", user="root",
                      password_env="MARIADB_ROOT_PASSWORD")

    def fake_run(argv, **kwargs):
        sql = argv[-1]
        if sql.startswith("SELECT comment_ID"):
            stdout = "2\t255\tTAILEND\t0\n"          # a 255-byte cut
        elif sql.startswith("DELETE"):
            stdout = ""
        else:
            stdout = "1\n"                            # still present -> not clean
        return subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = execute_plan(plan, db="wp_3440_vuln", steps=["read", "delete", "verify"])
    assert result["read"]["verdict"]["value"] is False
    assert "255-byte cut" in result["read"]["verdict"]["reason"]
    assert result["verify"]["verdict"]["value"] is False


def test_the_restore_descriptor_is_scoped_to_the_one_probe():
    assert restore_descriptor()["marker"] == PAYLOAD_MARKER
    assert restore_descriptor(table_prefix="wp_")["table"] == "wp_comments"
    assert restore_descriptor(table_prefix="xyz_")["table"] == "xyz_comments"
    assert restore_descriptor("CVE-2020-12625", CHECK_ID) == {}
    assert state_changing_probe_allowance(CVE_ID, CHECK_ID)["max_requests"] == 1
    # no other CVE/check pair is registered anywhere
    registered = {(cve, check)
                  for cve, per_cve in state_changing.STATE_CHANGING_PROBE_ALLOWANCE.items()
                  for check in per_cve}
    assert registered == {(CVE_ID, CHECK_ID)}
