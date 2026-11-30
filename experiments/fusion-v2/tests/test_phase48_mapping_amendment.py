"""Phase 48 — D-105 mapping amendment: two recon probes `pending` → `verified`.

D-105 (ACCEPTED 2026-11-22) promotes a recon check only after a **discriminating**
control pair exists.  On 2026-11-23 the lab collected both pairs
(`arm-u/benchmark-n63/offline-review/controls-d105/`), so exactly two probes moved:

* `CVE-2015-3440.probe_comment_form` — comments open vs closed, same post, non-scored
  4.2-src clone;
* `CVE-2020-12625.probe_login_page` — Roundcube 1.4.3 vs SnappyMail 3.0.1, same
  effective request.

`CVE-2024-28000.probe_async_handler` stays `pending`: it answers 200 on **both**
6.3.0.1 and 6.4, so no affected/fixed pair can discriminate it (the spec refused to
request a capture).  `CVE-2023-32243` is untouched for the same reason.

This file is the **amendment proof**: it compares the amended mapping against the
byte-identical pre-amendment archive and pins the new hash.  Everything is offline:
no API, no lab, no benchmark.  A checksum check of the cited capture files is
performed against their own `SHA256SUMS` (no network).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
import yaml

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

MAPPING = REPO / "notes" / "collector-mapping-30cve.md"
#: D-105's predecessor (the D-047 revision) and D-107's predecessor (the D-105
#: revision).  The D-105 proof below compares the **two archives**, so it stays
#: exactly the D-105 statement even after a later amendment.
ARCHIVE = REPO / "notes" / "archive" / (
    "collector-mapping-30cve-D047-02eede51-superseded-2026-11-23.md")
D105_ARCHIVE = REPO / "notes" / "archive" / (
    "collector-mapping-30cve-D105-611bfb87-superseded-2026-11-23.md")
#: D-107's promotion revision (the 2026-11-24 predecessor) — archived when the
#: CVE-2019-6340 amendment moved the live mapping again.
D107_FINAL_ARCHIVE = REPO / "notes" / "archive" / (
    "collector-mapping-30cve-D107-5c9291c5-superseded-2026-11-24.md")
OLD_SHA256 = "02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3"
D105_SHA256 = "611bfb87730ec89bbed90c565a1bb20599720c5092fd36d2bfe18aa6d663db21"
D107_FINAL_SHA256 = "5c9291c5bd282c1cd89420306a1ddc2917e05c7680a33be935d603d7cd15b2e2"
#: the live mapping (GĐ4 P3, 2026-11-25); the D-105/D-107 proof below compares the
#: archives, so it stays exactly that statement after a later amendment
NEW_SHA256 = "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d"

CONTROLS = (FUSION_ROOT / "arm-u" / "benchmark-n63" / "offline-review" / "controls-d105")

PROMOTED = {
    ("CVE-2015-3440", "probe_comment_form"): {
        "condition": "p_comments_open_on_post",
        "captures": ("captures/CVE-2015-3440/01-comments-open",
                     "captures/CVE-2015-3440/02-comments-closed"),
    },
    ("CVE-2020-12625", "probe_login_page"): {
        "condition": "p_product_roundcube",
        "captures": ("captures/CVE-2020-12625/01-roundcube-positive",
                     "captures/CVE-2020-12625/02-snappymail-wrong-product"),
    },
}
#: the two probes that must NOT move, with the reason they cannot
NOT_PROMOTED = {
    ("CVE-2024-28000", "probe_async_handler"):
        "HTTP 200 on both 6.3.0.1 and 6.4 -> no affected/fixed pair",
    ("CVE-2023-32243", "probe_eael_token"):
        "the nonce is present on both 5.7.1 and 5.7.2 -> no affected/fixed pair",
}

#: fields the amendment is allowed to touch inside a promoted probe's ``validation``
ALLOWED_VALIDATION_FIELDS = {"status", "control_state_ids", "artifact_refs", "note"}


def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _parse_mapping(path: Path) -> dict:
    """All ```yaml fenced blocks of the mapping, merged (32 CVE blocks)."""
    text = Path(path).read_text(encoding="utf-8")
    out: dict = {}
    for chunk in text.split("```yaml")[1:]:
        body = chunk.split("```")[0]
        loaded = yaml.safe_load(body)
        if isinstance(loaded, dict):
            out.update(loaded)
    return out


def _probe(mapping: dict, cve_id: str, probe_id: str) -> dict:
    probes = (mapping[cve_id].get("method") or {}).get("probes") or []
    matches = [item for item in probes if item.get("id") == probe_id]
    assert len(matches) == 1, f"{cve_id}.{probe_id} must exist exactly once"
    return matches[0]


# --------------------------------------------------------------------------- #
# 1. the archive + the new hash
# --------------------------------------------------------------------------- #
def test_the_superseded_mappings_are_archived_byte_identical():
    assert ARCHIVE.exists(), "the pre-D-105 mapping must stay archived"
    assert _sha256(ARCHIVE) == OLD_SHA256
    assert D105_ARCHIVE.exists(), "the pre-D-107 mapping must stay archived"
    assert _sha256(D105_ARCHIVE) == D105_SHA256
    assert D107_FINAL_ARCHIVE.exists(), "the D-107 promotion mapping must stay archived"
    assert _sha256(D107_FINAL_ARCHIVE) == D107_FINAL_SHA256
    assert _sha256(MAPPING) == NEW_SHA256
    assert len({OLD_SHA256, D105_SHA256, D107_FINAL_SHA256, NEW_SHA256}) == 4


def test_every_live_mapping_pin_follows_the_amendment():
    """The runtime, the method harness and the manifest builder accept the new bytes."""
    from adapters.knowledge import MAPPING_SHA256 as runtime_pin

    assert runtime_pin == NEW_SHA256
    assert _sha256(MAPPING) == runtime_pin

    import harness as methods_harness  # experiments/methods on sys.path (conftest)

    assert methods_harness.MAPPING_SHA256 == NEW_SHA256
    # the harness really re-hashes the file (a mismatch is a hard error there)
    assert methods_harness.load_mapping()["sha256"] == NEW_SHA256

    builder = (FUSION_ROOT / "arm-u" / "benchmark-n63"
               / "build_freeze_manifest_n63_campaign.py")
    text = builder.read_text(encoding="utf-8")
    assert f'MAPPING_SHA256 = "{NEW_SHA256}"' in text
    assert OLD_SHA256 not in text and D105_SHA256 not in text
    assert D107_FINAL_SHA256 not in text


def test_the_preamble_records_the_amendment_chain():
    text = MAPPING.read_text(encoding="utf-8")
    assert "Amendment 2026-11-23 (D-105 ACCEPTED, execution)" in text
    assert OLD_SHA256 in text
    assert "collector-mapping-30cve-D047-02eede51-superseded-2026-11-23.md" in text
    # the refused check is named in the record, not silently omitted
    assert "probe_async_handler" in text and "D-105 từ chối promote" in text
    # D-107 appended its own block and archived *its* predecessor
    assert "Amendment 2026-11-23 (D-107 ACCEPTED, execution)" in text
    assert D105_SHA256 in text
    assert "collector-mapping-30cve-D105-611bfb87-superseded-2026-11-23.md" in text
    assert "probe_comment_content_full" in text
    # 2026-11-24 appended the CVE-2019-6340 amendment and archived its predecessor
    assert "Amendment 2026-11-24 (D-105 protocol, CVE-2019-6340" in text
    assert D107_FINAL_SHA256 in text
    assert "collector-mapping-30cve-D107-5c9291c5-superseded-2026-11-24.md" in text
    assert "probe_link_field_attribute" in text


# --------------------------------------------------------------------------- #
# 2. exactly two probes moved, and only their validation metadata
# --------------------------------------------------------------------------- #
def test_the_two_promoted_probes_are_verified_and_cite_their_captures():
    amended = _parse_mapping(D105_ARCHIVE)
    for (cve_id, probe_id), spec in PROMOTED.items():
        probe = _probe(amended, cve_id, probe_id)
        assert probe["maps_to"] == spec["condition"]
        validation = probe["validation"]
        assert validation["status"] == "verified"
        refs = validation["artifact_refs"]
        assert len(refs) == 2
        for ref in refs:
            assert ref.startswith(
                "experiments/fusion-v2/arm-u/benchmark-n63/offline-review/controls-d105/")
        assert any(name in " ".join(refs) for name in spec["captures"])
        assert "D-105" in validation["note"]
        assert "2026-11-23" in validation["note"]
        # the control state ids name the dev-clone states, never the scored pair
        joined = " ".join(validation["control_state_ids"])
        assert "d105_" in joined
        assert "wp420_src" not in joined and "rc144" not in joined


def test_the_interpretation_text_is_byte_identical_to_the_archive():
    """`true_when`/`false_when`/request/etc. must not move — only the validation block."""
    before = _parse_mapping(ARCHIVE)
    after = _parse_mapping(D105_ARCHIVE)
    for cve_id, probe_id in PROMOTED:
        old = _probe(before, cve_id, probe_id)
        new = _probe(after, cve_id, probe_id)
        for key in ("request", "maps_to", "interpret"):
            assert new[key] == old[key], f"{cve_id}.{probe_id}.{key} changed"
        # the note must have changed (it now cites the control), and only the four
        # allowed validation fields may differ
        assert new["validation"]["note"] != old["validation"]["note"]
        for key in set(old["validation"]) | set(new["validation"]):
            if key in ALLOWED_VALIDATION_FIELDS:
                continue
            assert new["validation"].get(key) == old["validation"].get(key)


def test_the_structured_diff_is_confined_to_the_two_validation_blocks():
    before = _parse_mapping(ARCHIVE)
    after = _parse_mapping(D105_ARCHIVE)
    assert set(before) == set(after)
    assert len(before) == len(after) == 32

    paths = []

    def walk(a, b, path=""):
        if type(a) is not type(b):
            paths.append(path)
            return
        if isinstance(a, dict):
            for key in set(a) | set(b):
                if key not in a or key not in b:
                    paths.append(f"{path}/{key}")
                else:
                    walk(a[key], b[key], f"{path}/{key}")
        elif isinstance(a, list):
            if len(a) != len(b):
                paths.append(path)
            else:
                for index, (x, y) in enumerate(zip(a, b)):
                    walk(x, y, f"{path}[{index}]")
        elif a != b:
            paths.append(path)

    walk(before, after)
    assert paths, "the amendment must change something"
    for path in paths:
        owner = ("/CVE-2015-3440/method/probes[1]/validation/" in path
                 or "/CVE-2020-12625/method/probes[0]/validation/" in path)
        assert owner, f"change outside the two promoted validation blocks: {path}"


def test_the_unpromoted_checks_are_untouched():
    before = _parse_mapping(ARCHIVE)
    after = _parse_mapping(D105_ARCHIVE)
    for cve_id, probe_id in NOT_PROMOTED:
        old = _probe(before, cve_id, probe_id)
        new = _probe(after, cve_id, probe_id)
        assert new == old, f"{cve_id}.{probe_id} must not change"
        assert new["validation"]["status"] == "pending"


def test_the_whole_cohort_keeps_its_status_counts():
    """Only the two flips: 30 verified -> 32, 26 pending -> 24 (32 blocks)."""
    def counts(mapping):
        out = {"verified": 0, "pending": 0, "needs_control": 0}
        for block in mapping.values():
            for probe in (block.get("method") or {}).get("probes") or []:
                status = ((probe.get("validation") or {}).get("status"))
                out[status] = out.get(status, 0) + 1
        return out

    before, after = counts(_parse_mapping(ARCHIVE)), counts(_parse_mapping(D105_ARCHIVE))
    assert after["verified"] == before["verified"] + 2
    assert after["pending"] == before["pending"] - 2
    assert after["needs_control"] == before["needs_control"]


# --------------------------------------------------------------------------- #
# 3. the runtime G7 view follows (and only for the promoted checks)
# --------------------------------------------------------------------------- #
def test_the_knowledge_view_reports_the_new_status():
    from adapters.knowledge import KnowledgeAdapter

    adapter = KnowledgeAdapter()
    for cve_id, probe_id in PROMOTED:
        knowledge = adapter.get(cve_id)
        probes = knowledge.interpretation_contracts["probes"]
        assert probes[probe_id]["validation_status"] == "verified"
        assert probes[probe_id]["maps_to"] == PROMOTED[(cve_id, probe_id)]["condition"]
    knowledge = adapter.get("CVE-2024-28000")
    probes = knowledge.interpretation_contracts["probes"]
    assert probes["probe_async_handler"]["validation_status"] == "pending"


# --------------------------------------------------------------------------- #
# 4. the cited controls are real, complete and hash to their own manifest
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("cve_id,probe_id", sorted(PROMOTED))
def test_the_cited_capture_directories_verify_against_their_sha256sums(cve_id, probe_id):
    spec = PROMOTED[(cve_id, probe_id)]
    for relative in spec["captures"]:
        directory = CONTROLS / relative
        assert directory.is_dir(), directory
        sums = (directory / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
        checked = 0
        for line in sums:
            line = line.strip()
            if not line:
                continue
            digest, name = line.split(None, 1)
            name = name.lstrip("*")
            target = directory / name
            assert target.is_file(), f"missing capture file {target}"
            assert _sha256(target) == digest, f"capture bytes changed: {target}"
            checked += 1
        assert checked >= 5
        # the two files the mapping note cites by body hash
        meta = json.loads((directory / "meta.json").read_text(encoding="utf-8"))
        assert meta["method"] == "GET"
        assert meta["http_status"] == 200
        assert meta["redirects_followed"] == 0
        assert meta["body_complete"] is True
        assert _sha256(directory / "response.body") == meta["body_sha256"]


def test_the_control_capture_document_is_present_and_names_both_pairs():
    doc = (CONTROLS / "CONTROL-CAPTURES-2026-11-23.md").read_text(encoding="utf-8")
    assert "probe_comment_form" in doc and "probe_login_page" in doc
    assert "SnappyMail" in doc
    assert "probe_async_handler" in doc and "not" in doc.lower()
    assert "2026-11-22T17:37:3" in doc            # the measured window
    # the document itself records that nothing was promoted by the lab
    assert "Nothing was promoted" in doc


def test_the_mapping_note_body_hashes_match_the_capture_bytes():
    """The hashes quoted in the two `validation.note` strings are the real ones."""
    amended = _parse_mapping(D105_ARCHIVE)
    expected = {
        ("CVE-2015-3440", "probe_comment_form"): (
            "0d024f883e41016eba5a2135f7668f0c082cc3655c0663ad463aa19a23b0c16e",
            "f4c6a543dc84b5ed8aaa9ec44a3154094b36f027b9d5e964c31802d7c0cbb675"),
        ("CVE-2020-12625", "probe_login_page"): (
            "78d8292a24f6b4c54c12ba1d2ab85931df1bb36e4bc72c7fe13768fc41610351",
            "ea897cdf167c90b3b96cb2f7b951963d9bd795436e873a9e401b791498c4e572"),
    }
    for key, (first, second) in expected.items():
        note = _probe(amended, *key)["validation"]["note"]
        assert first[:8] in note and second[:8] in note
        for relative, digest in zip(PROMOTED[key]["captures"], (first, second)):
            body = (CONTROLS / relative / "response.body").read_bytes()
            assert hashlib.sha256(body).hexdigest() == digest


# --------------------------------------------------------------------------- #
# 5. D-106 snapshot amendment applied with the same pass (6340 public docs)
# --------------------------------------------------------------------------- #
SNAPSHOT = REPO / "data" / "public-snapshot" / "CVE-2019-6340"
PUBLIC_DOCS = SNAPSHOT / "public-docs.json"
SURFACE_FILE = FUSION_ROOT / "config" / "observation-surfaces" / "CVE-2019-6340.json"

#: the three pinned upstream files (jsonapi 8.x-1.24) and their sha256
PINNED_DOCS = {
    "jsonapi.routing.yml":
        "5278e08b65c8bb1c20f781604b541bc5b06ab1e9c8576f38516b458f571daf38",
    "src/Routing/Routes.php":
        "0d018b9a5cc9b9935d6e51954ea6c6bb0a060d215f572d4569e720a55faed8f1",
    "src/Controller/EntryPoint.php":
        "9e978cd01aaba6283b445239291337de7e1e39c24ac53730b253d9989314bc3b",
}


def test_the_6340_public_docs_manifest_is_pinned_and_loads_with_no_drops():
    document = json.loads(PUBLIC_DOCS.read_text(encoding="utf-8"))
    assert document["schema"] == "fusion-v2/public-docs-1"
    assert document["cve_id"] == "CVE-2019-6340"
    files = {entry["file"]: entry["sha256"] for entry in document["docs"]}
    assert files == PINNED_DOCS
    for relative, digest in PINNED_DOCS.items():
        assert _sha256(SNAPSHOT / relative) == digest
        entry = next(item for item in document["docs"] if item["file"] == relative)
        assert entry["url"] or entry["revision"]

    from runtime.template_research import collect_sources

    sources = collect_sources("CVE-2019-6340", repo_root=REPO, include_case_readme=False)
    assert len(sources["public_docs"]["docs"]) == 3
    assert sources["public_docs"]["dropped"] == []
    assert sources["has_supported_observation"] is True
    assert sources["sufficient"] is True


def test_the_surface_quotes_are_verbatim_substrings_of_the_pinned_docs():
    from runtime.observation_goal import load_observation_surfaces

    document = json.loads(SURFACE_FILE.read_text(encoding="utf-8"))
    loaded = load_observation_surfaces(
        "CVE-2019-6340", repo_root=REPO,
        allowed_artifacts=[str(path.relative_to(REPO)) for path in SNAPSHOT.rglob("*")
                           if path.is_file()],
    )
    assert [item["surface_id"] for item in loaded["surfaces"]] == [
        "drupal8_jsonapi_collection_route"]
    kept = loaded["surfaces"][0]
    assert kept["condition_id"] == "p_jsonapi_route_on"
    assert {"endpoint", "response_signal"} <= set(kept["evidence_roles"])
    # 2026-11-23 correction: the documented endpoint is the collection route, not the
    # unauthenticated-406 entry point
    assert kept["path"] == "/jsonapi/node/article"
    # the JSON:API media type is a per-surface declared field; the loader must carry
    # it so the drafter's request keeps the header the lab measured (without it the
    # collection route answers 406).  NOT a global default: the dropped REST surface
    # declares none.
    assert kept["accept"] == "application/vnd.api+json"
    declared_jsonapi = next(entry for entry in document["surfaces"]
                            if entry["condition_id"] == "p_jsonapi_route_on")
    assert declared_jsonapi["accept"] == "application/vnd.api+json"
    endpoints = [item for item in kept["evidence"] if item["role"] == "endpoint"]
    assert {item["artifact"] for item in endpoints} == {
        "data/public-snapshot/CVE-2019-6340/src/Routing/Routes.php"}
    quotes = " ".join(item["quote"] for item in endpoints)
    assert "jsonapi/node/article" in quotes
    assert "$collection_route = new Route(" in quotes
    # the entry-point route registration is no longer cited as the endpoint
    assert "jsonapi.resource_list" not in quotes
    signal = next(item for item in kept["evidence"] if item["role"] == "response_signal")
    # the response quote is the collection route's own serialization, NOT the entry
    # point controller that produced the 200-data-links/406 mismatch
    assert signal["artifact"].endswith("src/Routing/Routes.php")
    assert "JsonApiDocumentTopLevel::class" in signal["quote"]
    assert "'links' => $urls," not in signal["quote"]
    # each recorded artifact hash is the pinned file's hash
    assert signal["artifact_sha256"] == PINNED_DOCS["src/Routing/Routes.php"]
    assert all(item["artifact_sha256"] == PINNED_DOCS["src/Routing/Routes.php"]
               for item in endpoints)

    # the REST vector is honestly dropped, not repaired; the JSON:API surface is NOT
    dropped = {item["surface_id"]: item["reason"] for item in loaded["dropped"]}
    assert set(dropped) == {"drupal8_rest_module_state"}
    assert "endpoint" in dropped["drupal8_rest_module_state"]
    assert not any("drupal8_jsonapi_collection_route" in reason
                   for reason in loaded["reasons"])


def test_the_surfaces_stay_read_only_and_loopback_scoped():
    from runtime.policy import read_only_condition_paths

    document = json.loads(SURFACE_FILE.read_text(encoding="utf-8"))
    for surface in document["surfaces"]:
        assert surface["method"] in ("GET", "HEAD")
        assert surface["request_class"] == "read_only"
        assert surface["access_model"] == "unauth"
        assert surface["path"].startswith("/")
    assert set(read_only_condition_paths("CVE-2019-6340")) == {
        "/node/1", "/jsonapi", "/jsonapi/node/article"}
