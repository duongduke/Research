"""Phase 57 — GĐ4 P3 mapping amendment (D-105 protocol): four authenticated probes.

D-110/D-111 open a second access-model arm; the GĐ4 preflight measured four
discriminating signals on non-scored dev clones.  This phase applies the SPEC
(`arm-u/benchmark-n63/offline-review/GD4-PROBE-SPEC-2026-11-25.md`) to the frozen
mapping — under the **D-105 protocol**, i.e. archive byte-identically, change the
minimum, promote only on a measured control pair, re-pin the hash:

* **added / verified**: `CVE-2021-29447.probe_author_upload`,
  `CVE-2019-8942.probe_upload_capable_author` (REST capability read-only with the
  author session + `X-WP-Nonce`), `CVE-2018-7602.probe_authenticated_session`
  (`GET /user/1/cancel` with the uid-1 session), `CVE-2018-7602.observe_changelog_version`
  (unauth `GET /CHANGELOG.txt`);
* **deleted**: the semantically wrong login-page / login-form probes in those three
  blocks only (`probe_login_page` survives in CVE-2020-12625/12640/12641/…, and
  `probe_login_form` survives in CVE-2014-3704 and CVE-2019-6340);
* **flipped**: `p_author_upload`, `p_upload_capable_author`, `p_core_version_lt_759`
  → `observable: true`; `p_image_editor_and_self_fetch` stays `false` (D-112).

Everything is offline.  The proof below is deliberately stricter than "the file
parses": every other CVE block must be **byte-identical** to the archive, the three
changed blocks must differ only in the named leaves, and the statistics table must
equal a recount of the file.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

import pytest
import yaml

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

MAPPING = REPO / "notes" / "collector-mapping-30cve.md"
#: the P3 RESULT (== the D-113 predecessor) — archived byte-identically when the
#: 2026-11-26 D-113 amendment touched CVE-2018-7602.  This file's proof therefore
#: compares the two **archives** (5c611094 -> c56fb643), so it stays exactly the P3
#: statement after later amendments; the live file is only pinned.
AFTER = REPO / "notes" / "archive" / (
    "collector-mapping-30cve-D113-c56fb643-superseded-2026-11-26.md")
ARCHIVE = REPO / "notes" / "archive" / (
    "collector-mapping-30cve-GD4-5c611094-superseded-2026-11-25.md")
OLD_SHA256 = "5c61109439e7b8cd3722b84c95966591ac170a47f61c9904a62eaa3567152c90"
NEW_SHA256 = "c56fb643a6f0bb3dd26f614a5aaf2dbb65816c85859a740b0f82957ee31e93e4"
#: the live mapping after the D-113 amendment (phase 59 proves that one)
LIVE_MAPPING_SHA256 = "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d"
PREFLIGHT = (FUSION_ROOT / "arm-u" / "benchmark-n63" / "offline-review"
             / "gd4-preflight-2026-11-25")

CHANGED_BLOCKS = {"CVE-2021-29447", "CVE-2019-8942", "CVE-2018-7602"}

#: probe id -> (cve, condition, expected request, auth role or None)
NEW_PROBES = {
    "probe_author_upload": (
        "CVE-2021-29447", "p_author_upload",
        {"method": "GET", "path": "/?rest_route=/wp/v2/users/me&context=edit",
         "headers": ["Accept: application/json"]},
        "wp_author"),
    "probe_upload_capable_author": (
        "CVE-2019-8942", "p_upload_capable_author",
        {"method": "GET", "path": "/?rest_route=/wp/v2/users/me&context=edit",
         "headers": ["Accept: application/json"]},
        "wp_author"),
    "probe_authenticated_session": (
        "CVE-2018-7602", "p_authenticated_session",
        {"method": "GET", "path": "/user/1/cancel", "headers": ["Accept: text/html"]},
        "drupal_uid1_cookie"),
    "observe_changelog_version": (
        "CVE-2018-7602", "p_core_version_lt_759",
        {"method": "GET", "path": "/CHANGELOG.txt", "headers": ["Accept: text/plain"]},
        None),
}

#: the probes the amendment removes, and the blocks whose same-named probe must survive
DELETED = {
    ("CVE-2021-29447", "probe_login_page"),
    ("CVE-2019-8942", "probe_login_page"),
    ("CVE-2018-7602", "probe_login_form"),
}
SURVIVING_SAME_ID = {
    "probe_login_page": ("CVE-2020-12625", "CVE-2020-12640", "CVE-2020-12641",
                         "CVE-2021-44026", "CVE-2023-5631", "CVE-2023-5798",
                         "CVE-2024-37383"),
    "probe_login_form": ("CVE-2014-3704", "CVE-2019-6340"),
}

FLIPPED = {
    ("CVE-2021-29447", "p_author_upload"): True,
    ("CVE-2019-8942", "p_upload_capable_author"): True,
    ("CVE-2018-7602", "p_core_version_lt_759"): True,
}
UNCHANGED_OBSERVABLE = {
    ("CVE-2019-8942", "p_image_editor_and_self_fetch"): False,
    ("CVE-2018-7602", "p_authenticated_session"): True,
}

STATS_COUNTS = {"verified": 36, "pending": 25, "needs_control": 2}
N_PROBES = 63
N_OBS_FALSE = 65
#: the frozen ground-truth case list (must not move in a mapping amendment)
CASES_JSON_SHA256 = "504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f"


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _parse(path: Path) -> dict:
    merged = {}
    text = Path(path).read_text(encoding="utf-8")
    for chunk in text.split("```yaml")[1:]:
        loaded = yaml.safe_load(chunk.split("```")[0])
        if isinstance(loaded, dict):
            merged.update(loaded)
    return merged


def _regions(path: Path) -> dict:
    """``{cve: exact text of its section}`` (``## CVE-…`` up to the next ``## `` heading)."""
    text = Path(path).read_text(encoding="utf-8")
    headings = [(match.start(), match.group(1))
                for match in re.finditer(r"^## (.+)$", text, re.MULTILINE)]
    out = {}
    for index, (start, title) in enumerate(headings):
        match = re.match(r"(CVE-\d{4}-\d{4,7})\b", title)
        if not match:
            continue
        end = headings[index + 1][0] if index + 1 < len(headings) else len(text)
        out[match.group(1)] = text[start:end]
    return out


def _probes(block: dict) -> dict:
    return {probe["id"]: probe
            for probe in ((block.get("method") or {}).get("probes") or [])}


def _diff(a, b, path=""):
    """Leaf paths where two YAML values differ (lists compared element-wise)."""
    out = []
    if type(a) is not type(b):
        return [path]
    if isinstance(a, dict):
        for key in sorted(set(a) | set(b)):
            if key not in a or key not in b:
                out.append(f"{path}/{key}")
            else:
                out.extend(_diff(a[key], b[key], f"{path}/{key}"))
        return out
    if isinstance(a, list):
        if len(a) != len(b):
            return [path]
        for index, (x, y) in enumerate(zip(a, b)):
            out.extend(_diff(x, y, f"{path}[{index}]"))
        return out
    return [] if a == b else [path]


def _counts(path: Path) -> dict:
    """Recount probe statuses + `observable: false` conditions from the file itself."""
    text = Path(path).read_text(encoding="utf-8").split("\n## Open items")[0]
    parts = re.split(r"\n## (CVE-\d{4}-\d{4,7})\b", text)
    totals = {"verified": 0, "pending": 0, "needs_control": 0, "observable_false": 0}
    per_cve = {}
    for index in range(1, len(parts), 2):
        cve, segment = parts[index], parts[index + 1]
        row = {
            "verified": len(re.findall(r"\n\s+status: verified\b", segment)),
            "pending": len(re.findall(r"\n\s+status: pending\b", segment)),
            "needs_control": len(re.findall(r"\n\s+status: needs_control\b", segment)),
            "observable_false": len(re.findall(r"observable: false", segment)),
        }
        per_cve[cve] = row
        for key in totals:
            totals[key] += row[key]
    return {"totals": totals, "per_cve": per_cve}


def _table_rows(path: Path) -> dict:
    text = Path(path).read_text(encoding="utf-8")
    rows = {}
    for line in text.splitlines():
        match = re.match(r"\|\s*(CVE-\d{4}-\d{4,7})(?:\s*\(top-up\))?\s*\|"
                         r"\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|", line)
        if match:
            rows[match.group(1)] = tuple(int(match.group(i)) for i in range(2, 6))
    return rows


# --------------------------------------------------------------------------- #
# 1. archive + hash
# --------------------------------------------------------------------------- #
def test_the_amendment_archived_the_previous_bytes_byte_identically():
    assert ARCHIVE.is_file(), ARCHIVE
    assert AFTER.is_file(), AFTER
    assert _sha256(ARCHIVE) == OLD_SHA256
    assert AFTER.read_bytes() != ARCHIVE.read_bytes()
    assert _sha256(AFTER) == NEW_SHA256
    # the live file moved again under D-113; this phase's proof is archive-to-archive
    assert _sha256(MAPPING) == LIVE_MAPPING_SHA256
    assert LIVE_MAPPING_SHA256 != NEW_SHA256
    # the archive is a version of the same document: same block count, same CVE set
    assert set(_parse(ARCHIVE)) == set(_parse(AFTER))
    assert len(_parse(AFTER)) == 32
    # and it is registered in the campaign builder's lineage pins
    builder = (FUSION_ROOT / "arm-u" / "benchmark-n63"
               / "build_freeze_manifest_n63_campaign.py").read_text(encoding="utf-8")
    assert ARCHIVE.name in builder
    assert NEW_SHA256 in builder
    assert "5c611094" in builder          # the lineage keeps the superseded hash


def test_every_runtime_pin_moved_to_the_new_hash():
    from adapters import knowledge

    assert knowledge.MAPPING_SHA256 == LIVE_MAPPING_SHA256
    assert knowledge.KnowledgeAdapter().mapping_meta["sha256"] == LIVE_MAPPING_SHA256
    import harness  # experiments/methods (conftest puts it on sys.path)

    assert harness.MAPPING_SHA256 == LIVE_MAPPING_SHA256
    assert harness.load_mapping()["sha256"] == LIVE_MAPPING_SHA256
    import build_inputs

    assert build_inputs.MAPPING_SHA256 == LIVE_MAPPING_SHA256
    # the parsed mapping is the file the pin names
    assert knowledge.load_mapping()["sha256"] == LIVE_MAPPING_SHA256


# --------------------------------------------------------------------------- #
# 2. the diff is confined to the named blocks and leaves
# --------------------------------------------------------------------------- #
def test_only_the_three_blocks_changed_and_the_other_29_are_byte_identical():
    old_regions = _regions(ARCHIVE)
    new_regions = _regions(AFTER)
    assert set(old_regions) == set(new_regions) and len(new_regions) == 32
    unchanged = sorted(set(new_regions) - CHANGED_BLOCKS)
    assert len(unchanged) == 29
    for cve in unchanged:
        assert new_regions[cve] == old_regions[cve], cve
    for cve in CHANGED_BLOCKS:
        assert new_regions[cve] != old_regions[cve], cve


def test_the_changed_blocks_differ_only_in_the_named_leaves():
    old = _parse(ARCHIVE)
    new = _parse(AFTER)
    for cve in sorted(CHANGED_BLOCKS):
        before, after = old[cve], new[cve]
        # 1. ranges are untouched (the amendment is not a CVE-source change)
        assert after["reference"]["ranges_by_source"] == before["reference"]["ranges_by_source"], cve
        # 2. paths.all_of untouched (no conclusion-rule change)
        assert after["reference"]["paths"] == before["reference"]["paths"], cve
        # 3. the access-model contract itself untouched
        assert after["method"]["contract"] == before["method"]["contract"], cve
        # 4. decision inputs / development-use untouched
        assert after.get("decision_inputs") == before.get("decision_inputs"), cve
        assert after.get("development_use") == before.get("development_use"), cve
        # 5. conditions: only the flipped one may differ
        old_conditions = before["reference"]["conditions"]
        new_conditions = after["reference"]["conditions"]
        assert set(old_conditions) == set(new_conditions), cve
        for condition_id in old_conditions:
            if (cve, condition_id) in FLIPPED:
                changed = _diff(old_conditions[condition_id], new_conditions[condition_id],
                                f"/{cve}/reference/conditions/{condition_id}")
                # only `observable` and its explanatory note may move
                assert changed, (cve, condition_id)
                assert set(changed) <= {
                    f"/{cve}/reference/conditions/{condition_id}/observable",
                    f"/{cve}/reference/conditions/{condition_id}/note",
                }, (cve, condition_id, changed)
            else:
                assert new_conditions[condition_id] == old_conditions[condition_id], (
                    cve, condition_id)
        # 6. probes: compare by id — deleted / added / survivors must be exact
        old_probes, new_probes = _probes(before), _probes(after)
        removed = set(old_probes) - set(new_probes)
        added = set(new_probes) - set(old_probes)
        assert removed == {probe for (block, probe) in DELETED if block == cve}, cve
        assert added == {probe for probe, spec in NEW_PROBES.items() if spec[0] == cve}, cve
        for probe_id in set(old_probes) & set(new_probes):
            assert new_probes[probe_id] == old_probes[probe_id], (cve, probe_id)


def test_the_preamble_gained_the_amendment_and_nothing_before_it_changed():
    old_text = ARCHIVE.read_text(encoding="utf-8")
    new_text = AFTER.read_text(encoding="utf-8")
    marker = "> **Amendment 2026-11-25 (GĐ4 P3"
    # everything before the inserted amendment paragraph is untouched (the anchor is
    # the line that follows it in the amended file)
    anchor = "> Theo `notes/collector-mapping-spec-2026-10-11.md`"
    assert old_text.split(anchor, 1)[0] == new_text.split(marker, 1)[0]
    assert marker in new_text
    assert OLD_SHA256 in new_text
    assert ARCHIVE.name in new_text
    # the amendment names the four probes, the three deletions and the four CVEs
    for token in ("probe_author_upload", "probe_upload_capable_author",
                  "probe_authenticated_session", "observe_changelog_version",
                  "probe_login_page", "probe_login_form", "D-110", "D-111", "D-112"):
        assert token in new_text


# --------------------------------------------------------------------------- #
# 3. the four new probes (request + interpret + verified + control)
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("probe_id", sorted(NEW_PROBES))
def test_each_new_probe_is_verified_with_its_measured_request_and_control(probe_id):
    cve, condition, request, role = NEW_PROBES[probe_id]
    block = _parse(AFTER)[cve]
    probe = _probes(block)[probe_id]

    assert probe["maps_to"] == condition
    assert probe["request"] == request
    assert probe.get("auth") == ({"role": role} if role else None)
    assert role or "auth" not in probe     # the CHANGELOG probe stays unauthenticated

    # interpret: four branches, and the False branch is a positive absence signal
    interpret = probe["interpret"]
    assert set(interpret) == {"true_when", "false_when", "ambiguity_when", "otherwise"}
    assert interpret["otherwise"] == "Unknown"
    for key in ("true_when", "false_when", "ambiguity_when"):
        assert isinstance(interpret[key], str) and interpret[key].strip(), key

    validation = probe["validation"]
    assert validation["status"] == "verified"
    states = validation["control_state_ids"]
    assert isinstance(states, list) and len(states) >= 2
    assert all(state.startswith("gd4_") for state in states)
    refs = validation["artifact_refs"]
    assert isinstance(refs, list) and len(refs) >= 2
    for ref in refs:
        assert (REPO / ref).is_file(), ref
        assert "gd4-preflight-2026-11-25" in ref, ref
    note = validation["note"]
    assert "n=1" in note and "D-105" in note
    assert "non-scored" in note


def test_the_capability_probes_carry_the_measured_polarity_notes():
    merged = _parse(AFTER)
    author = _probes(merged["CVE-2021-29447"])["probe_author_upload"]["interpret"]
    assert '"upload_files":true' in author["true_when"]
    # REST context=edit drops the key for a non-capable role: the False branch must
    # say "key absent", never "false" only
    assert "VẮNG" in author["false_when"]
    # a credential-bearing 401 is ambiguity, not a negative
    assert "401" in author["ambiguity_when"]
    assert "401" in _probes(merged["CVE-2019-8942"])["probe_upload_capable_author"][
        "interpret"]["ambiguity_when"]

    session = _probes(merged["CVE-2018-7602"])["probe_authenticated_session"]["interpret"]
    assert "form_build_id" in session["true_when"]
    assert "user_cancel_confirm_form" in session["true_when"]
    assert "403" in session["false_when"]

    version = _probes(merged["CVE-2018-7602"])["observe_changelog_version"]["interpret"]
    assert "Drupal 7." in version["true_when"]
    assert "Drupal 7." in version["false_when"]
    # missing token must be ambiguity, not False (missing != absence)
    assert "KHÔNG parse" in version["ambiguity_when"] or "không parse" in version[
        "ambiguity_when"]

    # 8942: the control's false pole is a role toggle, and the note must say so
    note = _probes(merged["CVE-2019-8942"])["probe_upload_capable_author"][
        "validation"]["note"]
    assert "role-toggle" in note
    assert "KHÔNG phải session subscriber độc lập" in note


def test_the_deleted_probes_are_gone_only_where_the_spec_says():
    merged = _parse(AFTER)
    for cve, probe_id in DELETED:
        assert probe_id not in _probes(merged[cve]), (cve, probe_id)
    for probe_id, cves in SURVIVING_SAME_ID.items():
        for cve in cves:
            assert probe_id in _probes(merged[cve]), (cve, probe_id)


# --------------------------------------------------------------------------- #
# 4. the observable flips (and the one that must NOT move)
# --------------------------------------------------------------------------- #
def test_the_three_conditions_are_observable_and_the_image_editor_stays_closed():
    merged = _parse(AFTER)
    for (cve, condition), observable in FLIPPED.items():
        spec = merged[cve]["reference"]["conditions"][condition]
        assert spec["observable"] is observable, (cve, condition)
        # the two capability conditions are preconditions (P_i); the D7 version is a
        # build fact (B) — the amendment must not move either `kind`
        expected_kind = "build" if condition == "p_core_version_lt_759" else "precondition"
        assert spec["kind"] == expected_kind, (cve, condition)
        assert "GĐ4" in spec["note"]
    for (cve, condition), observable in UNCHANGED_OBSERVABLE.items():
        assert merged[cve]["reference"]["conditions"][condition]["observable"] is observable
    # 8942's impact path still contains the closed precondition: the auth arm alone
    # cannot make 8942 Applicable (D-112)
    path = merged["CVE-2019-8942"]["reference"]["paths"][0]
    assert path["all_of"] == ["p_upload_capable_author", "p_image_editor_and_self_fetch"]
    # 7602's path is the session precondition only
    assert merged["CVE-2018-7602"]["reference"]["paths"][0]["all_of"] == [
        "p_authenticated_session"]
    # 29447's path is PHP-8 + author upload
    assert merged["CVE-2021-29447"]["reference"]["paths"][0]["all_of"] == [
        "p_php8_runtime", "p_author_upload"]


# --------------------------------------------------------------------------- #
# 5. the statistics table is a recount of the file, not a guess
# --------------------------------------------------------------------------- #
def test_the_status_table_matches_a_recount_of_the_file():
    counted = _counts(AFTER)
    assert counted["totals"] | {} == {
        "verified": STATS_COUNTS["verified"],
        "pending": STATS_COUNTS["pending"],
        "needs_control": STATS_COUNTS["needs_control"],
        "observable_false": N_OBS_FALSE,
    }
    assert sum(STATS_COUNTS.values()) == N_PROBES
    rows = _table_rows(AFTER)
    assert len(rows) == 32
    for cve, row in rows.items():
        assert row == (counted["per_cve"][cve]["verified"],
                       counted["per_cve"][cve]["pending"],
                       counted["per_cve"][cve]["needs_control"],
                       counted["per_cve"][cve]["observable_false"]), cve
    text = AFTER.read_text(encoding="utf-8")
    assert "| **TỔNG** | **36** | **25** | **2** | **65** |" in text
    assert "Tổng probe = **63**" in text


def test_the_before_state_is_what_the_archive_records():
    """The delta is exactly: +4 verified probes, -1 pending, -2 needs_control."""
    old = _counts(ARCHIVE)["totals"]
    new = _counts(AFTER)["totals"]
    assert old == {"verified": 32, "pending": 26, "needs_control": 4,
                   "observable_false": 68}
    assert new["verified"] == old["verified"] + 4
    assert new["pending"] == old["pending"] - 1
    assert new["needs_control"] == old["needs_control"] - 2
    assert new["observable_false"] == old["observable_false"] - 3


# --------------------------------------------------------------------------- #
# 6. nothing outside the mapping moved
# --------------------------------------------------------------------------- #
def test_ground_truth_labels_and_the_live_contract_are_untouched():
    assert _sha256(REPO / "experiments" / "methods" / "data" / "cases.json") == (
        CASES_JSON_SHA256)
    assert _sha256(FUSION_ROOT / "config" / "evidence-contracts-live.json") == (
        "82f7f7e74c995ee26db1f2ad92da12d0286f50203351aac82e04d370734261bd")
    # the nuclei catalog + derived template of P1b are unchanged by P3
    assert _sha256(REPO / "experiments" / "methods" / "nuclei" / "templates"
                   / "derived" / "CVE-2019-6340-hal.yaml") == (
        "520cca139e491aa6b388252c6071df17538255ae2f513d75850be25e9d8b5105")
