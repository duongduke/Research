#!/usr/bin/env python3
"""projection.py — raw ingress response -> the capture dialect each frozen extractor reads.

Why this module exists
----------------------
``experiments/methods/build_inputs.py::VERIFIED_EXTRACTORS`` holds one regex per
``(CVE, probe)``.  Most of those regexes read the **wire response** directly
(``Server: Apache/2.4.49``, ``X-Generator: Drupal 8``, ``Stable tag: 1.9``,
``<version>4.2.7</version>``, ``HTTP/1.1 200``, ``X-Powered-By: PHP/8.0.3``).

Seven of those regexes (covering eleven ``(CVE, probe)`` pairs in the N=63 cohort)
instead read a **one-line annotation** that the original lab scripts printed next
to the response (``generator meta: content="WordPress 5.8.2"``,
``plugin asset ver -> ver=9.1.1.1``, ``ECS fixture asset: …``,
``assistant asset: …``, ``### RESPONSE 200 (0 bytes)``).  Those annotations are a
mechanical projection of the wire response; D-088 keeps the extractor **byte-
identical** and re-derives the projection here, from the fresh capture only.

Every projection records:

* ``projection_id``  — which rule ran,
* ``rule``           — the wire-level regex / measurement it used,
* ``lines``          — the annotation line(s) handed to the frozen extractor,
* ``matched``        — whether the wire token was found.  When it was **not**
  found, the annotation is **omitted** (never emitted empty): the frozen
  extractor then finds no match and the probe is recorded ``ran_no_evidence``
  (predicate ``Unknown``).  Emitting an empty annotation would let a
  ``fixture_asset``-style handler turn "we did not see the token" into an
  explicit ``False``, which the mapping's ``ambiguity_when`` does not sanction.

Original annotation sources (for audit):

* ``generator meta:`` / ``generator:`` / ``generator meta   ->`` —
  ``experiments/26cve/_batch0-stack/artifacts/http-observations.txt``,
  ``experiments/26cve/_batch3-stack/artifacts/http-observations.txt`` (line
  ``generator: content="WordPress 5.0"``) and
  ``experiments/pilot-3cve/artifacts/http-verification.txt`` (line
  ``generator meta   -> content="WordPress 6.7.1"``).
* ``plugin asset ver ->`` — ``experiments/pilot-3cve/scripts/90-http-checks.sh``:
  ``grep -oE 'really-simple-ssl[^"]*ver=[0-9.]+' | grep -oE 'ver=[0-9.]+' |
  sort -u | paste -sd, -``.
* ``ECS fixture asset:`` — ``_batch0-stack/artifacts/http-observations.txt``.
* ``assistant asset:`` — ``experiments/26cve/CVE-2023-5798/artifacts/
  5798-http-observations.txt`` (README §P1: "front/login page exposes no
  `assistant` asset `ver=`").
* ``### RESPONSE <status> (<n> bytes)`` —
  ``experiments/topup-2026-10-17/cases/CVE-2023-6553/artifacts/
  d-137-active-benign-include.raw.txt``.

Completeness rule for the measurement projection (D-089 §3)
------------------------------------------------------------
``response_bytes`` is a **measurement**, not a token: the frozen
``empty_body_200`` extractor turns ``### RESPONSE 200 (0 bytes)`` into ``True``.
The annotation is therefore emitted only for a **trustworthy** capture
(:func:`response_framing`: transport ``complete=true`` and
``received_bytes == declared Content-Length``).  An incomplete or contradictory
capture — ``complete=false``, ``received 0 of declared 63``, no
``Content-Length``, a sidecar/header mismatch — emits **no** annotation, so the
extractor finds nothing and the condition stays ``Unknown`` with the raw capture,
its reference and the reason kept.  Before D-089 the projection always emitted the
line, reproducing the F1/D-081 hole (a truncated read read as a valid empty-body
success).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

#: Separator that the fusion-v2 live adapter writes between request and response
#: (``runtime/…/adapters/live.py::_raw_text``).  The re-collection reuses the
#: same capture format so a capture can be read by both tooling paths.
RESPONSE_MARKER = "--- response ---"


class CaptureFormatError(RuntimeError):
    """A capture file is not in the expected request/response format."""


@dataclass
class ResponseView:
    """One parsed response section (status line + headers + body)."""

    status: int
    reason: str
    header_lines: List[str]
    body: str
    raw: str
    headers: dict = field(default_factory=dict)

    def header(self, name: str) -> Optional[str]:
        return self.headers.get(name.lower())


@dataclass
class ProjectionResult:
    projection_id: str
    rule: str
    lines: List[str]
    matched: bool
    detail: dict = field(default_factory=dict)


def response_section(text: str) -> str:
    """Return the response half of a capture (verbatim, without the marker line)."""
    index = text.find(RESPONSE_MARKER)
    if index < 0:
        raise CaptureFormatError(f"capture has no {RESPONSE_MARKER!r} marker")
    return text[index + len(RESPONSE_MARKER):].lstrip("\n")


def parse_response(text: str) -> ResponseView:
    """Parse a capture's response section.

    The response section is the raw wire text the frozen extractors already
    expect: ``HTTP/1.1 <code> <reason>``, the response headers verbatim, a blank
    line, then the body (``adapters/live.py::_raw_text``).
    """
    raw = response_section(text)
    lines = raw.split("\n")
    if not lines or not lines[0].startswith("HTTP/"):
        raise CaptureFormatError(f"response section does not start with a status line: {lines[:1]!r}")
    status_line = lines[0]
    match = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})\s*(.*)$", status_line)
    if not match:
        raise CaptureFormatError(f"unparseable status line {status_line!r}")
    status, reason = int(match.group(1)), match.group(2).strip()
    header_lines: List[str] = []
    body_start = len(lines)
    for index in range(1, len(lines)):
        if lines[index].strip() == "":
            body_start = index + 1
            break
        header_lines.append(lines[index])
    headers: dict = {}
    for line in header_lines:
        name, _, value = line.partition(":")
        if name:
            headers[name.strip().lower()] = value.strip()
    body = "\n".join(lines[body_start:])
    return ResponseView(status=status, reason=reason, header_lines=header_lines,
                        body=body, raw=raw, headers=headers)


# --------------------------------------------------------------------------- #
# wire-level rules used by the annotated dialects
# --------------------------------------------------------------------------- #
#: WordPress core emits ``<meta name="generator" content="WordPress 5.8.2" />``.
#: ``name`` first is what core does; the second pattern covers a reordered tag.
_WIRE_WP_GENERATOR = (
    re.compile(r"""<meta[^>]*\bname=["']generator["'][^>]*\bcontent=["']WordPress\s+([^"']+)["']""", re.I),
    re.compile(r"""<meta[^>]*\bcontent=["']WordPress\s+([^"']+)["'][^>]*\bname=["']generator["']""", re.I),
)

#: ``90-http-checks.sh``: any ``really-simple-ssl…ver=<digits/dots>`` on the page.
_WIRE_RSSSL_ASSET = re.compile(r"""really-simple-ssl[^"'\s>]*?ver=([0-9][0-9.]*)""")

#: The Elementor "Ele Custom Skin" fixture (mapping: ``wp-content/plugins/
#: ele-custom-skin/assets/`` … ``?ver=3.1.3``).
_WIRE_ECS_ASSET = re.compile(r"""[^"'\s>]*ele-custom-skin[^"'\s>]*""")

#: The "Assistant" plugin asset refs (CVE-2023-5798 negative-observability probe).
_WIRE_ASSISTANT_ASSET = re.compile(r"""[^"'\s>]*plugins/assistant/[^"'\s>]*""")


def _wp_generator_version(view: ResponseView) -> Tuple[Optional[str], str]:
    for pattern in _WIRE_WP_GENERATOR:
        match = pattern.search(view.body)
        if match:
            return match.group(1).strip(), pattern.pattern
    return None, _WIRE_WP_GENERATOR[0].pattern


def _annotated_wp_generator(view: ResponseView, projection_id: str, template: str) -> ProjectionResult:
    version, rule = _wp_generator_version(view)
    if version is None:
        return ProjectionResult(projection_id, rule, [], False,
                                {"reason": "no <meta name=generator content=\"WordPress …\"> in the body"})
    return ProjectionResult(projection_id, rule, [template.format(version=version)], True,
                            {"version": version})


def project_wp_generator_colon(view: ResponseView) -> ProjectionResult:
    """``generator: content="WordPress X"`` (CVE-2015-3440 / 2017-1001000 / 2023-2745)."""
    return _annotated_wp_generator(view, "wp_generator_colon", 'generator: content="WordPress {version}"')


def project_wp_generator_meta_colon(view: ResponseView) -> ProjectionResult:
    """``generator meta: content="WordPress X"`` (CVE-2019-8942 / 2021-29447 / 2022-21661)."""
    return _annotated_wp_generator(view, "wp_generator_meta_colon",
                                   'generator meta: content="WordPress {version}"')


def project_wp_generator_meta_arrow(view: ResponseView) -> ProjectionResult:
    """``generator meta   -> content="WordPress X"`` (CVE-2024-10924, pilot dialect)."""
    return _annotated_wp_generator(view, "wp_generator_meta_arrow",
                                   'generator meta   -> content="WordPress {version}"')


def project_rsssl_asset_ver(view: ResponseView) -> ProjectionResult:
    """``plugin asset ver -> ver=A[,ver=B]`` (CVE-2024-10924)."""
    found = sorted({m.group(1) for m in _WIRE_RSSSL_ASSET.finditer(view.body)})
    if not found:
        return ProjectionResult("rsssl_asset_ver", _WIRE_RSSSL_ASSET.pattern, [], False,
                                {"reason": "no really-simple-ssl asset with a ver= token on the page"})
    line = "plugin asset ver -> " + ",".join(f"ver={value}" for value in found)
    return ProjectionResult("rsssl_asset_ver", _WIRE_RSSSL_ASSET.pattern, [line], True,
                            {"versions": found})


def project_ecs_fixture_asset(view: ResponseView) -> ProjectionResult:
    """``ECS fixture asset: <refs>`` (CVE-2022-21661)."""
    refs: List[str] = []
    for match in _WIRE_ECS_ASSET.finditer(view.body):
        ref = match.group(0).rstrip(")").strip()
        if ref and ref not in refs:
            refs.append(ref)
    if not refs:
        return ProjectionResult("ecs_fixture_asset", _WIRE_ECS_ASSET.pattern, [], False,
                                {"reason": "no ele-custom-skin asset reference in the body"})
    return ProjectionResult("ecs_fixture_asset", _WIRE_ECS_ASSET.pattern,
                            ["ECS fixture asset: " + " ".join(refs)], True, {"refs": refs})


def project_assistant_asset(view: ResponseView) -> ProjectionResult:
    """``assistant asset: <refs>`` (CVE-2023-5798 negative-observability probe)."""
    refs: List[str] = []
    for match in _WIRE_ASSISTANT_ASSET.finditer(view.body):
        ref = match.group(0).rstrip(")").strip()
        if ref and ref not in refs:
            refs.append(ref)
    if not refs:
        return ProjectionResult("assistant_asset", _WIRE_ASSISTANT_ASSET.pattern, [], False,
                                {"reason": "no /plugins/assistant/ asset reference in the body"})
    return ProjectionResult("assistant_asset", _WIRE_ASSISTANT_ASSET.pattern,
                            ["assistant asset: " + " ".join(refs)], True, {"refs": refs})


@dataclass
class ResponseFraming:
    """The transport's completeness facts for one response (D-089 §3)."""

    ok: bool
    reason: str
    complete: Optional[bool] = None
    received_bytes: Optional[int] = None
    declared_content_length: Optional[int] = None

    def to_dict(self) -> dict:
        return {"ok": self.ok, "reason": self.reason, "complete": self.complete,
                "received_bytes": self.received_bytes,
                "declared_content_length": self.declared_content_length}


def _as_byte_count(value) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def response_framing(framing: Optional[dict], received_bytes: Optional[int] = None) -> ResponseFraming:
    """Decide whether a response's byte count is trustworthy (D-089 §3).

    The projection of CVE-2023-6553 is a **measurement**, not a token: the frozen
    ``empty_body_200`` extractor turns ``### RESPONSE 200 (0 bytes)`` into
    ``True`` ("a PHP file at that exact path executed and discarded its output").
    A capture that is missing framing facts, or that contradicts itself, must
    therefore **not** yield that annotation: the condition stays ``Unknown``.

    Legitimate (``ok=True``) requires all of:

    * the transport reported ``complete is True`` (identity, not truthiness);
    * ``received_bytes`` is a byte count;
    * a declared ``Content-Length`` exists and equals ``received_bytes``.

    Everything else is ``ok=False`` with a reason: ``complete`` missing or False
    (e.g. ``received 0 of declared 63``), no declared length, a mismatch between
    the declared length and the sidecar / the captured header, or a metadata
    value of the wrong type.  In those cases the caller keeps the raw capture,
    the reference and the reason, and the predicate stays ``Unknown``.
    """
    meta = framing if isinstance(framing, dict) else {}
    complete = meta.get("complete")
    received = _as_byte_count(meta.get("received_bytes"))
    if received is None:
        received = _as_byte_count(received_bytes)
    declared = _as_byte_count(meta.get("declared_content_length"))
    incomplete_reason = meta.get("incomplete_reason")

    if "complete" not in meta:
        return ResponseFraming(False, "framing metadata missing: the capture has no transport "
                                      "'complete' flag (an older capture cannot prove completeness)",
                               complete=None, received_bytes=received,
                               declared_content_length=declared)
    if complete is not True:
        if complete is False:
            detail = f" (transport: {incomplete_reason})" if incomplete_reason else ""
            return ResponseFraming(
                False,
                f"incomplete framing: transport reported complete=false, received {received} "
                f"of declared {declared} bytes{detail}",
                complete=False, received_bytes=received, declared_content_length=declared)
        return ResponseFraming(False, f"framing metadata invalid: 'complete' is {complete!r}, not a boolean",
                               complete=None, received_bytes=received,
                               declared_content_length=declared)
    if received is None:
        return ResponseFraming(False, "framing metadata missing: received_bytes is not a byte count",
                               complete=True, received_bytes=None, declared_content_length=declared)
    if declared is None:
        return ResponseFraming(
            False, "framing metadata missing: no declared Content-Length (a 0-byte read cannot be "
                   "distinguished from an unfinished read)",
            complete=True, received_bytes=received, declared_content_length=None)
    if declared != received:
        return ResponseFraming(
            False, f"framing mismatch: received {received} bytes but Content-Length declares {declared}",
            complete=True, received_bytes=received, declared_content_length=declared)
    return ResponseFraming(True, f"complete framing: received {received} of declared {declared} bytes",
                           complete=True, received_bytes=received, declared_content_length=declared)


def project_response_bytes(view: ResponseView, received_bytes: Optional[int] = None,
                           framing: Optional[dict] = None) -> ProjectionResult:
    """``### RESPONSE <status> (<n> bytes)`` — the response measurement itself.

    ``received_bytes`` comes from the transport record (exact), not from the
    decoded body stored in the capture: CVE-2023-6553's ``backup-heart.php``
    declares ``Content-Length: 63`` and sends **0** bytes (D-081).  The frozen
    annotation recorded the received count.

    D-089 §3: the annotation is emitted **only** when :func:`response_framing`
    accepts the capture.  An incomplete/contradictory/metadata-less capture
    produces **no** annotation (``matched=False``) with the reason in
    ``detail["reason"]``, so the frozen extractor finds nothing and the condition
    stays ``Unknown``.  Without this, ``complete=false, received 0 of 63`` would
    be read as a valid empty-body success (the F1/D-081 hole).
    """
    fm = response_framing(framing, received_bytes)
    header_length = view.header("content-length")
    if fm.ok and header_length is not None and _as_byte_count(header_length) is not None \
            and _as_byte_count(header_length) != fm.received_bytes:
        fm = ResponseFraming(
            False,
            f"framing mismatch: the captured Content-Length header declares {header_length} "
            f"but the transport received {fm.received_bytes} bytes",
            complete=fm.complete, received_bytes=fm.received_bytes,
            declared_content_length=fm.declared_content_length)
    detail = {
        "status": view.status,
        "declared_content_length": fm.declared_content_length,
        "content_length_header": header_length,
        "framing": fm.to_dict(),
    }
    if not fm.ok:
        detail["reason"] = fm.reason
        return ProjectionResult("response_bytes", "transport received_bytes + status + framing", [],
                                False, detail)
    line = f"### RESPONSE {view.status} ({fm.received_bytes} bytes)"
    detail["received_bytes"] = fm.received_bytes
    detail["empty_body_success"] = bool(view.status == 200 and fm.received_bytes == 0)
    return ProjectionResult("response_bytes", "transport received_bytes + status + framing", [line], True,
                            detail)


#: Projection id -> callable.  ``recipe.CAPTURE_DIALECT`` names the id per
#: ``(CVE, probe)``; :func:`apply` refuses an unknown id (fail closed).
PROJECTIONS = {
    "wp_generator_colon": project_wp_generator_colon,
    "wp_generator_meta_colon": project_wp_generator_meta_colon,
    "wp_generator_meta_arrow": project_wp_generator_meta_arrow,
    "rsssl_asset_ver": project_rsssl_asset_ver,
    "ecs_fixture_asset": project_ecs_fixture_asset,
    "assistant_asset": project_assistant_asset,
    "response_bytes": project_response_bytes,
}


def apply(projection_id: Optional[str], view: ResponseView,
          received_bytes: Optional[int] = None,
          framing: Optional[dict] = None) -> Optional[ProjectionResult]:
    """Run ``projection_id`` (``None`` = the extractor reads the wire text as-is).

    ``framing`` is the transport sidecar (``complete`` / ``received_bytes`` /
    ``declared_content_length`` / ``incomplete_reason``) for the ``response_bytes``
    projection (D-089 §3).  A projection that cannot be trusted returns
    ``matched=False`` and no annotation line, never an empty one.
    """
    if projection_id is None:
        return None
    func = PROJECTIONS.get(projection_id)
    if func is None:
        raise CaptureFormatError(f"unknown capture projection {projection_id!r}")
    if projection_id == "response_bytes":
        return func(view, received_bytes, framing)
    return func(view)


def extraction_text(view: ResponseView, projection: Optional[ProjectionResult]) -> str:
    """The text handed to the frozen extractor: wire response + any annotation lines."""
    if projection is None or not projection.lines:
        return view.raw
    return view.raw.rstrip("\n") + "\n" + "\n".join(projection.lines) + "\n"
