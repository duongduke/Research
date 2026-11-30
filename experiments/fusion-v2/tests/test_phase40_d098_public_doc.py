"""Phase 40 — D-098 (PROPOSED) pinned public-documentation ingestion (OFFLINE).

D-098 §"loader" (methodology/fusion-v2-d097-passive-pilot-proposal-2026-11-18.md)
asks the *production packet loader* to accept a new, explicitly selected and
SHA256-pinned public-documentation source (``public_doc``) so that an identity /
version observation surface may cite vendor or API documentation.

Everything here is offline: synthetic packets written into ``tmp_path``, no API,
no network, no lab, no capture, no benchmark, no pilot.  No frozen artifact,
manifest or ground truth is read for a value.

Coverage map:

1. **Pinned doc accepted.** correct CVE + correct pin + a verbatim quote → the
   ``public_doc`` artifact joins ``allowed_artifacts`` and the surface is kept.
2. **Order: bytes before quote.** the file's bytes are hashed first; a doc whose
   bytes changed is dropped even though every quote is still verbatim, so the
   surface is rejected at the allowlist step with the pin reason recorded.
3. **Wrong CVE / unlisted doc.** a document outside this CVE's manifest never
   enters the packet; a manifest that declares another CVE is refused whole.
4. **Quote absent.** a doc that passes the pin but does not contain the surface
   quote is rejected at the surface step (never repaired).
5. **Backward compatibility.** no ``public-docs.json`` (or an empty ``docs``
   list) leaves the previous packet path byte-identical apart from the new
   ``public_docs`` record.
6. **`public_doc` is descriptive.** it never satisfies ``has_cve_description``
   (that still needs advisory + range) and never reaches the prompt brief.
7. **Shipped example.** ``tests/fixtures/d098/example-packet`` loads end to end
   and its manifest pin matches the doc bytes on disk.
8. **TOCTOU closure (review 2026-11-18).** the doc is read once; the bytes that
   matched the pin are the bytes quoted and hashed.  A file rewritten or deleted
   *after* the pin check cannot change what the surface verified, and a quote that
   exists only in the rewritten file is still rejected.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import d097_support
from runtime import template_research as tr
from runtime.template_research import (
    PUBLIC_DOCS_FILENAME,
    PUBLIC_DOCS_SCHEMA,
    collect_sources,
)

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

EXAMPLE_PACKET = FUSION_ROOT / "tests" / "fixtures" / "d098" / "example-packet"
EXAMPLE_CVE = "CVE-1900-0001"

CVE = "CVE-2017-1001000"
DOC_FILE = "docs/wp-generator.md"

DOC_TEXT = """\
# Synthetic vendor documentation: wp_generator()

This text is written by the test; it is not collected documentation and describes
no real deployment.

`wp_generator()` is attached to `wp_head`, so the generator meta tag is printed in
the document head:

    <meta name="generator" content="<product> <version>">

The tag is present on a read-only `GET /` of the site front page.
"""

ENDPOINT_QUOTE = "read-only `GET /` of the site front page."
SIGNAL_QUOTE = '<meta name="generator" content="<product> <version>">'
ABSENT_QUOTE = '<meta name="generator" content="WordPress 4.2.0">'


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _repo_relative(path: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(REPO.resolve()))
    except ValueError:
        return str(path)


def _sources(root: Path, cve_id: str = CVE) -> dict:
    return collect_sources(cve_id, source_roots=[str(root)], include_case_readme=False)


def _public_doc_packet(
    tmp_path: Path,
    *,
    doc_text: str = DOC_TEXT,
    pin: str | None = None,
    manifest_cve: str | None = None,
    manifest_file: str = DOC_FILE,
    manifest_extra: dict | None = None,
    write_manifest: bool = True,
    endpoint_quote: str = ENDPOINT_QUOTE,
    signal_quote: str = SIGNAL_QUOTE,
    surface_artifact: str | None = None,
) -> dict:
    """Synthetic packet whose single surface cites one pinned public document."""
    packet = d097_support.write_packet(tmp_path / "packet", cve_id=CVE)
    directory = packet["directory"]
    doc_path = directory / DOC_FILE
    doc_path.parent.mkdir(parents=True, exist_ok=True)
    doc_path.write_text(doc_text, encoding="utf-8")
    doc_sha = _sha256(doc_path.read_bytes())
    doc_rel = _repo_relative(doc_path)

    entry = {
        "file": manifest_file,
        "url": "https://example.invalid/vendor/wp-generator",
        "revision": "synthetic-1",
        "sha256": pin or doc_sha,
        "product": "WordPress core",
        "release": "4.2.0",
    }
    entry.update(manifest_extra or {})
    manifest = {"schema": PUBLIC_DOCS_SCHEMA, "cve_id": manifest_cve or CVE, "docs": [entry]}
    if write_manifest:
        (directory / PUBLIC_DOCS_FILENAME).write_text(
            json.dumps(manifest, indent=1), encoding="utf-8")

    surfaces = json.loads(packet["surfaces_path"].read_text(encoding="utf-8"))
    surface = surfaces["surfaces"][0]
    surface["surface_id"] = "wp_generator_public_doc"
    cited = surface_artifact or doc_rel
    surface["evidence"][0].update({"artifact": cited, "quote": endpoint_quote})
    surface["evidence"][1].update({"artifact": cited, "quote": signal_quote})
    packet["surfaces_path"].write_text(json.dumps(surfaces, indent=1), encoding="utf-8")

    packet.update({
        "doc_path": doc_path,
        "doc_rel": doc_rel,
        "doc_sha256": doc_sha,
    })
    return packet


def _doc_artifacts(sources: dict) -> list:
    return [item for item in sources["artifacts"] if item["kind"] == "public_doc"]


# --------------------------------------------------------------------------- #
# 1. correct CVE + correct pin + verbatim quote → accepted
# --------------------------------------------------------------------------- #
def test_a_pinned_public_doc_is_loaded_and_its_verbatim_surface_is_accepted(tmp_path):
    packet = _public_doc_packet(tmp_path)
    sources = _sources(packet["root"])

    assert sources["has_cve_description"] is True
    assert sources["has_supported_observation"] is True
    assert sources["sufficient"] is True

    docs = sources["public_docs"]
    assert docs["schema"] == PUBLIC_DOCS_SCHEMA
    assert docs["found"] is True and docs["reasons"] == [] and docs["dropped"] == []
    assert [item["file"] for item in docs["docs"]] == [packet["doc_rel"]]
    assert docs["docs"][0]["sha256"] == packet["doc_sha256"]

    # the pinned doc is the only new artifact, and it is in the packet allowlist
    artifacts = _doc_artifacts(sources)
    assert len(artifacts) == 1
    assert artifacts[0]["path"] == packet["doc_rel"]
    assert artifacts[0]["sha256"] == packet["doc_sha256"]
    assert artifacts[0]["pinned_sha256"] == packet["doc_sha256"]
    assert artifacts[0]["url"].startswith("https://")
    assert artifacts[0]["revision"] == "synthetic-1"

    kept = sources["observation_surfaces"]["surfaces"]
    assert [item["surface_id"] for item in kept] == ["wp_generator_public_doc"]
    assert {item["artifact"] for item in kept[0]["evidence"]} == {packet["doc_rel"]}
    assert {item["artifact_sha256"] for item in kept[0]["evidence"]} == {packet["doc_sha256"]}
    assert set(kept[0]["evidence_roles"]) == {"endpoint", "response_signal"}


# --------------------------------------------------------------------------- #
# 2. bytes are hashed before any quote is trusted
# --------------------------------------------------------------------------- #
def test_changed_bytes_with_the_quote_intact_are_dropped_by_the_pin(tmp_path):
    packet = _public_doc_packet(tmp_path)
    # Append bytes only: every quoted sentence is still verbatim in the file.
    with packet["doc_path"].open("a", encoding="utf-8") as handle:
        handle.write("\n<!-- appended by the test: bytes changed, quotes unchanged -->\n")
    assert all(quote in packet["doc_path"].read_text(encoding="utf-8")
               for quote in (ENDPOINT_QUOTE, SIGNAL_QUOTE))

    sources = _sources(packet["root"])

    dropped = sources["public_docs"]["dropped"]
    assert len(dropped) == 1
    assert dropped[0]["file"] == DOC_FILE
    assert "sha256 mismatch" in dropped[0]["reason"]
    assert dropped[0]["pinned_sha256"] == packet["doc_sha256"]
    assert dropped[0]["actual_sha256"] != packet["doc_sha256"]

    # never loaded, never allowlisted, so the surface cannot be verified
    assert _doc_artifacts(sources) == []
    assert sources["public_docs"]["docs"] == []
    assert sources["observation_surfaces"]["surfaces"] == []
    assert any("not part of this CVE's stored" in item["reason"]
               for item in sources["observation_surfaces"]["dropped"])
    assert sources["has_supported_observation"] is False

    # an optional documentation drop must not invalidate the CVE description
    assert sources["has_cve_description"] is True
    # and the doc text never becomes prompt material
    assert "wp_generator" not in json.dumps(sources["brief"], ensure_ascii=False)


def test_the_sha_pin_is_checked_before_the_quote(tmp_path):
    """Wrong bytes *and* a missing quote: the recorded reason is the pin."""
    packet = _public_doc_packet(tmp_path, signal_quote=ABSENT_QUOTE)
    with packet["doc_path"].open("a", encoding="utf-8") as handle:
        handle.write("\n<!-- off-pin copy -->\n")

    sources = _sources(packet["root"])

    assert "sha256 mismatch" in sources["public_docs"]["dropped"][0]["reason"]
    surface_reasons = [item["reason"] for item in sources["observation_surfaces"]["dropped"]]
    assert surface_reasons
    assert not any("verbatim" in reason for reason in surface_reasons)


# --------------------------------------------------------------------------- #
# 3. wrong CVE / unlisted document
# --------------------------------------------------------------------------- #
def test_a_document_outside_this_cves_manifest_is_rejected(tmp_path):
    packet = _public_doc_packet(tmp_path)
    # Same bytes, same quotes — but the file is not in the manifest.
    unlisted = packet["doc_path"].parent / "unlisted.md"
    unlisted.write_text(DOC_TEXT, encoding="utf-8")
    unlisted_rel = _repo_relative(unlisted)
    surfaces = json.loads(packet["surfaces_path"].read_text(encoding="utf-8"))
    for evidence in surfaces["surfaces"][0]["evidence"]:
        evidence["artifact"] = unlisted_rel
    packet["surfaces_path"].write_text(json.dumps(surfaces, indent=1), encoding="utf-8")

    sources = _sources(packet["root"])

    # the manifest's own doc is still loaded ...
    assert [item["path"] for item in _doc_artifacts(sources)] == [packet["doc_rel"]]
    # ... but the unlisted file is not, so the surface citing it is dropped
    assert sources["observation_surfaces"]["surfaces"] == []
    assert any(unlisted_rel in item["reason"]
               and "not part of this CVE's stored" in item["reason"]
               for item in sources["observation_surfaces"]["dropped"])
    assert sources["has_supported_observation"] is False


def test_a_manifest_for_another_cve_is_refused_whole(tmp_path):
    packet = _public_doc_packet(tmp_path, manifest_cve="CVE-2020-13671")
    sources = _sources(packet["root"])

    assert sources["public_docs"]["found"] is True
    assert any("CVE-2020-13671" in reason and "CVE-2017-1001000" in reason
               for reason in sources["public_docs"]["reasons"])
    assert _doc_artifacts(sources) == []
    assert sources["observation_surfaces"]["surfaces"] == []
    assert sources["has_supported_observation"] is False


def test_a_manifest_file_outside_the_cve_directory_is_refused(tmp_path):
    outside = tmp_path / "outside.md"
    outside.write_text(DOC_TEXT, encoding="utf-8")
    packet = _public_doc_packet(
        tmp_path, manifest_file="../../outside.md",
        pin=_sha256(outside.read_bytes()))
    sources = _sources(packet["root"])

    assert sources["public_docs"]["dropped"]
    assert "escapes the CVE snapshot dir" in sources["public_docs"]["dropped"][0]["reason"]
    assert _doc_artifacts(sources) == []
    assert sources["has_supported_observation"] is False


def test_a_manifest_entry_whose_file_is_missing_is_dropped(tmp_path):
    packet = _public_doc_packet(tmp_path, manifest_file="docs/not-collected.md")
    sources = _sources(packet["root"])

    assert sources["public_docs"]["dropped"]
    assert "is missing from the CVE snapshot dir" in sources["public_docs"]["dropped"][0]["reason"]
    assert _doc_artifacts(sources) == []
    assert sources["observation_surfaces"]["surfaces"] == []
    assert sources["has_supported_observation"] is False


def test_an_unpinned_or_unattributed_entry_is_dropped(tmp_path):
    no_pin = _public_doc_packet(tmp_path / "no-pin", manifest_extra={"sha256": ""})
    sources = _sources(no_pin["root"])
    assert "64-hex" in sources["public_docs"]["dropped"][0]["reason"]
    assert _doc_artifacts(sources) == []

    no_url = _public_doc_packet(tmp_path / "no-url",
                                manifest_extra={"url": "", "revision": ""})
    sources = _sources(no_url["root"])
    assert "`url` or a `revision`" in sources["public_docs"]["dropped"][0]["reason"]
    assert _doc_artifacts(sources) == []


# --------------------------------------------------------------------------- #
# 4. quote absent from the pinned doc
# --------------------------------------------------------------------------- #
def test_a_quote_absent_from_the_pinned_doc_is_rejected_at_the_surface_step(tmp_path):
    packet = _public_doc_packet(tmp_path, signal_quote=ABSENT_QUOTE)
    sources = _sources(packet["root"])

    # the pin itself is fine: the doc is loaded ...
    assert sources["public_docs"]["dropped"] == []
    assert [item["path"] for item in _doc_artifacts(sources)] == [packet["doc_rel"]]
    # ... but the surface quote is not verbatim, so it is dropped, never repaired
    assert sources["observation_surfaces"]["surfaces"] == []
    assert any("verbatim" in item["reason"]
               for item in sources["observation_surfaces"]["dropped"])
    assert sources["has_supported_observation"] is False
    assert sources["has_cve_description"] is True


# --------------------------------------------------------------------------- #
# 5. backward compatibility
# --------------------------------------------------------------------------- #
def _without_public_docs(sources: dict) -> dict:
    return {key: value for key, value in sources.items() if key != "public_docs"}


def test_a_packet_without_a_public_docs_manifest_is_unchanged(tmp_path):
    packet = d097_support.write_packet(tmp_path / "packet", cve_id=CVE)
    before = _sources(packet["root"])

    assert before["public_docs"] == {
        "schema": PUBLIC_DOCS_SCHEMA,
        "found": False,
        "path": None,
        "sha256": None,
        "docs": [],
        "dropped": [],
        "reasons": [],
    }
    # the pre-D-098 path still works: the advisory-quoted surface is kept
    assert before["has_cve_description"] is True
    assert before["has_supported_observation"] is True
    assert [item["kind"] for item in before["artifacts"]] == ["advisory", "nvd", "cpe"]
    assert [item["surface_id"] for item in before["observation_surfaces"]["surfaces"]] == [
        "product_generator_meta"]

    # an empty docs list is equivalent to no manifest at all
    (packet["directory"] / PUBLIC_DOCS_FILENAME).write_text(
        json.dumps({"schema": PUBLIC_DOCS_SCHEMA, "cve_id": CVE, "docs": []}),
        encoding="utf-8")
    after = _sources(packet["root"])

    assert after["public_docs"]["found"] is True and after["public_docs"]["docs"] == []
    assert _without_public_docs(after) == _without_public_docs(before)


def test_a_malformed_manifest_is_recorded_and_ignored(tmp_path):
    packet = d097_support.write_packet(tmp_path / "packet", cve_id=CVE)
    baseline = _sources(packet["root"])

    (packet["directory"] / PUBLIC_DOCS_FILENAME).write_text("{not json", encoding="utf-8")
    sources = _sources(packet["root"])

    assert sources["public_docs"]["found"] is True
    assert any("not valid JSON" in reason for reason in sources["public_docs"]["reasons"])
    assert _without_public_docs(sources) == _without_public_docs(baseline)


# --------------------------------------------------------------------------- #
# 6. public_doc is descriptive, never a description
# --------------------------------------------------------------------------- #
def test_a_public_doc_never_satisfies_has_cve_description(tmp_path):
    packet = _public_doc_packet(tmp_path)
    (packet["directory"] / "nvd.json").unlink()
    (packet["directory"] / "cpe.json").unlink()

    sources = _sources(packet["root"])

    # the pin itself is valid and the surface quote verifies ...
    assert sources["public_docs"]["dropped"] == []
    assert len(sources["observation_surfaces"]["surfaces"]) == 1
    # ... but advisory + range is still required for a *description*
    assert sources["has_cve_description"] is False
    assert sources["has_supported_observation"] is False
    assert sources["sufficient"] is False
    assert "public_doc" not in sources["brief"]


# --------------------------------------------------------------------------- #
# 7. the shipped synthetic example loads end to end
# --------------------------------------------------------------------------- #
def test_the_shipped_d098_example_packet_is_pinned_and_accepted():
    directory = EXAMPLE_PACKET / EXAMPLE_CVE
    manifest = json.loads((directory / PUBLIC_DOCS_FILENAME).read_text(encoding="utf-8"))
    assert manifest["schema"] == PUBLIC_DOCS_SCHEMA
    assert manifest["cve_id"] == EXAMPLE_CVE
    assert len(manifest["docs"]) == 1
    entry = manifest["docs"][0]
    doc_path = directory / entry["file"]
    assert _sha256(doc_path.read_bytes()) == entry["sha256"], (
        "tests/fixtures/d098 example doc changed without updating its pin")
    # the surface quotes are verbatim substrings of the shipped doc
    doc_text = doc_path.read_text(encoding="utf-8")
    surfaces = json.loads((directory / "observation-surfaces.json").read_text(encoding="utf-8"))
    for evidence in surfaces["surfaces"][0]["evidence"]:
        assert evidence["quote"] in doc_text
        assert (REPO / evidence["artifact"]).is_file()

    sources = collect_sources(EXAMPLE_CVE, source_roots=[str(EXAMPLE_PACKET)],
                              include_case_readme=False)
    assert sources["has_cve_description"] is True
    assert sources["has_supported_observation"] is True
    assert [item["file"] for item in sources["public_docs"]["docs"]] == [
        _repo_relative(doc_path)]
    assert [item["path"] for item in _doc_artifacts(sources)] == [_repo_relative(doc_path)]
    assert [item["surface_id"] for item in sources["observation_surfaces"]["surfaces"]] == [
        "example_generator_meta"]


# --------------------------------------------------------------------------- #
# 8. TOCTOU — the verified bytes, not a re-read, are authoritative
# --------------------------------------------------------------------------- #
REWRITTEN_TEXT = """\
# Synthetic vendor documentation (rewritten after the pin check)

This replacement text was written by the test *after* the SHA256 pin was verified.
It deliberately contains neither original quote.

The rewritten page is fetched with a HEAD request to /status.
Header X-Synthetic-Rewritten-Build reports the build string.
"""

REWRITTEN_ENDPOINT_QUOTE = "fetched with a HEAD request to /status."
REWRITTEN_SIGNAL_QUOTE = "Header X-Synthetic-Rewritten-Build reports the build string."


def _add_surface(packet: dict, *, surface_id: str, endpoint_quote: str,
                 signal_quote: str, artifact: str | None = None) -> None:
    """Append a second evidence surface (same request, different quotes)."""
    surfaces = json.loads(packet["surfaces_path"].read_text(encoding="utf-8"))
    surface = json.loads(json.dumps(surfaces["surfaces"][0]))
    surface["surface_id"] = surface_id
    cited = artifact or packet["doc_rel"]
    surface["evidence"][0].update({"artifact": cited, "quote": endpoint_quote})
    surface["evidence"][1].update({"artifact": cited, "quote": signal_quote})
    surfaces["surfaces"].append(surface)
    packet["surfaces_path"].write_text(json.dumps(surfaces, indent=1), encoding="utf-8")


def _mutate_after_the_pin_check(monkeypatch, mutate):
    """Run ``mutate`` inside the call that follows pin verification.

    ``collect_sources`` verifies the pin and then hands the packet to
    ``load_observation_surfaces``, which performs the quote check and writes the
    provenance hash.  Wrapping that call is exactly the window the loader must be
    immune to: the file is changed between the read that was pinned and the read
    that would otherwise happen for the quote.
    """
    real = tr.load_observation_surfaces
    calls: list[int] = []

    def hook(*args, **kwargs):
        calls.append(1)
        mutate()
        return real(*args, **kwargs)

    monkeypatch.setattr(tr, "load_observation_surfaces", hook)
    return calls


def test_a_file_changed_after_the_pin_check_cannot_change_the_verified_bytes(
        tmp_path, monkeypatch):
    """Append-only change mid-processing: quote and provenance stay the pinned bytes."""
    packet = _public_doc_packet(tmp_path)
    pin = packet["doc_sha256"]
    mutated: dict = {}

    def mutate():
        with packet["doc_path"].open("a", encoding="utf-8") as handle:
            handle.write("\n<!-- appended after the pin check -->\n")
        mutated["sha256"] = _sha256(packet["doc_path"].read_bytes())

    calls = _mutate_after_the_pin_check(monkeypatch, mutate)
    sources = _sources(packet["root"])

    # the mutation really happened between verification and the quote check
    assert calls == [1]
    assert mutated["sha256"] != pin

    # the surface is still verified — against the bytes the pin matched
    kept = sources["observation_surfaces"]["surfaces"]
    assert [item["surface_id"] for item in kept] == ["wp_generator_public_doc"]
    assert {item["artifact_sha256"] for item in kept[0]["evidence"]} == {pin}
    assert sources["has_supported_observation"] is True
    assert sources["sufficient"] is True

    # the doc record and the artifact provenance also describe the verified bytes only
    assert sources["public_docs"]["dropped"] == []
    assert [item["sha256"] for item in sources["public_docs"]["docs"]] == [pin]
    assert [item["sha256"] for item in _doc_artifacts(sources)] == [pin]
    assert sources["public_docs"]["docs"][0]["bytes"] == len(DOC_TEXT.encode("utf-8"))


def test_a_quote_that_exists_only_in_the_file_rewritten_after_the_pin_check_is_rejected(
        tmp_path, monkeypatch):
    """The rewritten text is not evidence: verified bytes decide both directions."""
    packet = _public_doc_packet(tmp_path)
    pin = packet["doc_sha256"]
    # A second surface cites sentences that exist ONLY in the post-verification text.
    _add_surface(packet, surface_id="rewritten_after_pin",
                 endpoint_quote=REWRITTEN_ENDPOINT_QUOTE,
                 signal_quote=REWRITTEN_SIGNAL_QUOTE)

    def mutate():
        packet["doc_path"].write_text(REWRITTEN_TEXT, encoding="utf-8")
        assert all(quote in REWRITTEN_TEXT for quote in (
            REWRITTEN_ENDPOINT_QUOTE, REWRITTEN_SIGNAL_QUOTE))
        assert all(quote not in REWRITTEN_TEXT for quote in (
            ENDPOINT_QUOTE, SIGNAL_QUOTE))

    calls = _mutate_after_the_pin_check(monkeypatch, mutate)
    sources = _sources(packet["root"])

    assert calls == [1]
    # the original quotes are no longer on disk at all, but they are still the
    # verified bytes, so that surface stays
    assert [item["surface_id"] for item in sources["observation_surfaces"]["surfaces"]] == [
        "wp_generator_public_doc"]
    assert {item["artifact_sha256"]
            for item in sources["observation_surfaces"]["surfaces"][0]["evidence"]} == {pin}
    # and the quote drawn from the rewritten file is refused: it was never pinned
    dropped = sources["observation_surfaces"]["dropped"]
    assert any(item.get("surface_id") == "rewritten_after_pin"
               and "verbatim" in item["reason"] for item in dropped)


def test_a_doc_deleted_after_the_pin_check_still_verifies_against_the_buffer(
        tmp_path, monkeypatch):
    """Filesystem presence is not re-checked once the bytes are pin-verified."""
    packet = _public_doc_packet(tmp_path)
    pin = packet["doc_sha256"]

    calls = _mutate_after_the_pin_check(monkeypatch, packet["doc_path"].unlink)
    sources = _sources(packet["root"])

    assert calls == [1]
    assert not packet["doc_path"].exists()
    kept = sources["observation_surfaces"]["surfaces"]
    assert [item["surface_id"] for item in kept] == ["wp_generator_public_doc"]
    assert {item["artifact_sha256"] for item in kept[0]["evidence"]} == {pin}
    assert [item["sha256"] for item in _doc_artifacts(sources)] == [pin]
    assert sources["has_supported_observation"] is True


def test_a_packet_with_no_manifest_yields_no_verified_buffer(tmp_path):
    """Backward compatibility: no manifest → no buffer, so the old read path is kept."""
    packet = d097_support.write_packet(tmp_path / "packet", cve_id=CVE)
    artifacts, report, verified = tr._load_public_docs(
        packet["directory"], CVE, repo_root=REPO)
    assert artifacts == []
    assert verified == {}
    assert report["found"] is False

    baseline = _sources(packet["root"])
    assert baseline["has_supported_observation"] is True
    assert [item["kind"] for item in baseline["artifacts"]] == ["advisory", "nvd", "cpe"]
    assert [item["surface_id"] for item in baseline["observation_surfaces"]["surfaces"]] == [
        "product_generator_meta"]

