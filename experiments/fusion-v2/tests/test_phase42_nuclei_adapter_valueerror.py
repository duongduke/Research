"""Phase 42 — nuclei adapter ``ValueError`` on a truncated evidence view.

Pre-fix symptom (d095b N=63, v2-on and v2-on-nogen):

    run_status=partial
    note: "1 adapter failure(s): [... error: 'ValueError: dictionary update
           sequence element #0 has length 1; 2 is required', launched: false,
           returncode: null, stage: null]"

Root cause (verified by replaying the saved rr/http dumps through the real
runner): ``RuntimeError``-free path until the matcher stage.  When a captured
response body exceeds ``MAX_EVIDENCE_BODY_BYTES`` (64 KiB) *and* the template's
matcher reads the body, ``_evidence_excerpt`` returns ``truncated=True`` and the
runner records a human-readable gap string::

    coverage_gaps=(["body truncated at 65536 bytes (435 bytes dropped)"] if truncated else [])

``RawManifest.record_excerpt`` then did ``[dict(item) for item in coverage_gaps]``,
i.e. ``dict("body truncated …")`` -> ``ValueError: dictionary update sequence
element #0 has length 1; 2 is required``.  It aborted the adapter call after the
binary had already run.

This module reproduces the old failure against the same shape (an inert stub
subprocess writes the dump; no binary, no socket) and asserts the fix turns it
into a clean record: ``coverage_gaps=[{"reason": "…"}]``, the truncated flag set,
and the matcher still evaluated (no fabricated match).
"""

from __future__ import annotations

from pathlib import Path

import pytest

import runtime.raw_manifest as raw_manifest_module
from runtime.nuclei_matchers import PINNED_STOCK_GATE, sha256_bytes
from runtime.nuclei_runner import MAX_EVIDENCE_BODY_BYTES, SubprocessNucleiRunner
from runtime.raw_manifest import RawManifest

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
TEMPLATES = REPO / "experiments" / "methods" / "nuclei" / "templates"

CVE_ID = "CVE-2020-25213"
TEMPLATE = TEMPLATES / f"{CVE_ID}.yaml"
#: The pin recorded in the d095/d097 campaign manifests (read-only here).
TEMPLATE_SHA256 = "807e1ba2f1f4023a3e56169ca404f7f6265a9118b9ccec05fc4281d257fe290d"

URL = "http://127.0.0.1:8830"
CHECK = "nuclei_2020_25213"
DUMP_NAME = "127.0.0.1_8830_CVE_2020_25213.txt"

GAP = "body truncated at 65536 bytes (435 bytes dropped)"


def _dump(body: str, *, status: str = "HTTP/1.1 200 OK",
          headers=("Content-Type: text/html", "Content-Length: 66000")) -> str:
    request = (
        "POST /wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php HTTP/1.1\n"
        f"Host: 127.0.0.1:8830\n"
        "Content-Type: multipart/form-data; boundary=----x\n"
        "Content-Length: 5\n\n"
        "hello"
    )
    return (
        f"[{CVE_ID}] Dumped HTTP request for {URL}\n\n\n{request}\n\n\n"
        f"[{CVE_ID}] Dumped HTTP response {URL}\n\n{status}\n"
        + "\n".join(headers)
        + "\n\n" + body + "\n"
    )


def _runner(tmp_path: Path, *, body: str, jsonl: str = "", run_id: str = "phase42") -> SubprocessNucleiRunner:
    """The real runner's gate/parse/decide code with an inert stub process."""
    digest = sha256_bytes(TEMPLATE.read_bytes())
    assert digest == TEMPLATE_SHA256, "the stock template must still hash to its pin"

    def fake_subprocess(argv, **_kwargs):
        out = Path(argv[argv.index("-o") + 1])
        rr = Path(argv[argv.index("-srd") + 1]) / "http"
        rr.mkdir(parents=True, exist_ok=True)
        (rr / DUMP_NAME).write_text(_dump(body), encoding="utf-8")
        out.write_text(jsonl, encoding="utf-8")

        class _Result:
            returncode = 0

        return _Result()

    return SubprocessNucleiRunner(
        None,
        workdir=tmp_path,
        run_id=run_id,
        allowed_origin=URL,
        binary=Path("/bin/true"),
        verify_binary=False,
        template_path=TEMPLATE,
        template_sha256=TEMPLATE_SHA256,
        template_id=CVE_ID,
        pinned_stock=True,
        subprocess_runner=fake_subprocess,
    )


# --------------------------------------------------------------------------- #
# 1. the pre-fix coercion, exactly as it was written
# --------------------------------------------------------------------------- #
def test_prefix_coercion_raises_the_reported_valueerror():
    """``[dict(item) for item in coverage_gaps]`` on a reason string used to die."""
    with pytest.raises(ValueError, match=r"dictionary update sequence element #0 has length 1"):
        [dict(item) for item in [GAP]]


def test_record_excerpt_normalises_reason_strings_and_keeps_offsets():
    manifest = RawManifest("phase42-unit")

    string_entry = manifest.record_excerpt(
        "raw.txt", "excerpt", source="test", coverage_incomplete=True,
        coverage_gaps=[GAP],
    )
    assert string_entry["coverage_incomplete"] is True
    assert string_entry["coverage_gaps"] == [{"reason": GAP}]

    offset_entry = manifest.record_excerpt(
        "raw.txt", "excerpt", source="test", coverage_incomplete=True,
        coverage_gaps=[{"raw_offset": 42, "length": 7}],
    )
    # the live-adapter shape is passed through unchanged (no behaviour change)
    assert offset_entry["coverage_gaps"] == [{"raw_offset": 42, "length": 7}]


# --------------------------------------------------------------------------- #
# 2. end-to-end: the old shape raises inside the real runner
# --------------------------------------------------------------------------- #
def test_old_coercion_aborts_the_real_runner_but_annotates_the_attempt(monkeypatch, tmp_path):
    """Restore the pre-fix coercion and replay the >64 KiB capture through it."""
    monkeypatch.setattr(raw_manifest_module, "_coverage_gap_entry", lambda item: dict(item))
    runner = _runner(tmp_path, body="A" * (MAX_EVIDENCE_BODY_BYTES + 1000))

    with pytest.raises(ValueError, match=r"dictionary update sequence element #0 has length 1") as excinfo:
        runner.run(target_url=URL, template_id=CVE_ID, assessment_id="asm-phase42-prefix")

    # The binary did launch and exit 0; the new catch-all annotates the raw
    # exception with the attempt facts the adapter reports (D-099).
    exc = excinfo.value
    assert getattr(exc, "launched", None) is True
    assert getattr(exc, "returncode", None) == 0
    assert getattr(exc, "stage", None) == "matcher"


# --------------------------------------------------------------------------- #
# 3. the fix: the same capture records a clean diagnostic and no match
# --------------------------------------------------------------------------- #
def test_truncated_evidence_view_is_recorded_cleanly(tmp_path):
    body = "A" * (MAX_EVIDENCE_BODY_BYTES + 1000)
    runner = _runner(tmp_path, body=body)

    finding = runner.run(target_url=URL, template_id=CVE_ID, assessment_id="asm-phase42-fixed")

    assert finding["matcher_status"] is False       # no fabricated match
    assert finding["raw_match"] is False
    assert finding["launch"]["launched"] is True
    assert finding["launch"]["returncode"] == 0
    assert finding["launch"]["stage"] == "matcher"
    assert finding["evidence_view"]["truncated"] is True
    assert finding["evidence_view"]["dropped_bytes"] > 0

    excerpts = runner.manifest.excerpts
    assert len(excerpts) == 1
    gaps = excerpts[0]["coverage_gaps"]
    assert len(gaps) == 1
    assert set(gaps[0]) == {"reason"}
    assert "body truncated at" in gaps[0]["reason"]
    assert "bytes dropped" in gaps[0]["reason"]
    assert excerpts[0]["coverage_incomplete"] is True


def test_long_body_that_is_not_truncated_still_records_no_gaps(tmp_path):
    body = "B" * 1024
    runner = _runner(tmp_path, body=body, run_id="phase42-short")

    finding = runner.run(target_url=URL, template_id=CVE_ID, assessment_id="asm-phase42-short")

    assert finding["matcher_status"] is False
    assert finding["evidence_view"]["truncated"] is False
    assert runner.manifest.excerpts[0]["coverage_gaps"] == []


# --------------------------------------------------------------------------- #
# 4. the saved d095b capture is the same shape (real-artifact control)
# --------------------------------------------------------------------------- #
D095B = (FUSION_ROOT / "arm-u" / "benchmark-n63" / "n63-final-d095b-2026-11-17"
         / "phase2-v2" / "v2-on" / "runs")


@pytest.mark.skipif(not (D095B / "m3s").is_dir(), reason="saved d095b capture not in this checkout")
def test_saved_m3s_capture_exceeds_the_evidence_window():
    dumps = list((D095B / "m3s").glob("tools/*/*/attempt-01/rr/http/*.txt"))
    assert dumps, "the saved m3s rr dump must exist"
    text = dumps[0].read_text(encoding="utf-8", errors="replace")
    assert "Dumped HTTP response" in text
    # the response body that triggered the truncation is > 64 KiB
    from runtime.nuclei_runner import parse_rr_exchanges

    exchanges = parse_rr_exchanges(text, template_tag=CVE_ID)
    body = exchanges[0]["response_body"]
    assert len(body.encode("utf-8")) > MAX_EVIDENCE_BODY_BYTES
    assert exchanges[0]["status"] == 200
