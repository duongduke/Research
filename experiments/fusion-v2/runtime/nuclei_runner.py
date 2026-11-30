"""Nuclei runner interface + offline fixture runner (D-073 PROPOSED, spec §3/§4.1/§8).

Three responsibilities, all offline:

* :func:`nuclei_enabled` — the integration flag.  **Default OFF**: with
  ``FUSION_V2_ENABLE_NUCLEI`` unset/0 the runtime loads no ``nuclei_*`` check, so
  the fix-v1 behaviour is reproduced exactly (spec §2).
* :class:`FixtureNucleiRunner` — replays the saved **V12** scan pair
  (``experiments/methods/nuclei/scans-v12/CVE-2021-24917__{vuln,fixed}/``): the
  dumped ``rr/http/*.txt`` response, the ``nuclei.jsonl`` match record (absent for
  the fixed case) and ``case-meta.txt`` (template/binaries pins).  Both cases
  return a :data:`Finding`: a scanner that ran and did not match is an
  **observation**, not a missing one (spec §6).
* :class:`SubprocessNucleiRunner` — the real runner, **prepared and never
  executed here** (spec §8): builds the pinned argv, enforces the loopback /
  no-redirect-follow / explicit-template policy, and parses JSONL.  Running it
  needs a separate lab-scope decision.

No module here opens a socket, calls a binary or reads a secret.  The runner
returns *records*; it never interprets a signal (no predicate value, no B, no
label).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Sequence
from urllib.parse import urlsplit

from runtime.policy import (
    LOOPBACK_HOSTS,
    is_allowed_native_origin,
    native_origin_reason,
    normalise_path,
    origin_of,
    redact,
)
from runtime.nuclei_matchers import (
    DRAFT_GATE,
    PINNED_STOCK_GATE,
    MatcherError,
    evaluate_native_matchers,
    load_pinned_artifact,
)
from runtime.raw_manifest import RawManifest

__all__ = [
    "NUCLEI_FLAG_ENV",
    "nuclei_enabled",
    "NucleiRunnerError",
    "NucleiPolicyError",
    "NUCLEI_CHECK_PREFIX",
    "TEMPLATE_ID",
    "TEMPLATE_SHA256",
    "TEMPLATE_REL",
    "BINARY_SHA256",
    "TEMPLATES_COMMIT",
    "SCANS_DIR",
    "DEFAULT_TEMPLATE_PATH",
    "REDACTED",
    "SECRET_MARKERS",
    "parse_rr_dump",
    "parse_rr_exchanges",
    "redact_fixture_text",
    "FixtureNucleiRunner",
    "NativeCaptureNucleiRunner",
    "SubprocessNucleiRunner",
    "build_argv",
    "check_argv_policy",
    "parse_jsonl_lines",
]

# --------------------------------------------------------------------------- #
# Feature flag (spec §2)
# --------------------------------------------------------------------------- #
NUCLEI_FLAG_ENV = "FUSION_V2_ENABLE_NUCLEI"
_TRUE_VALUES = ("1", "true", "yes", "on")


def nuclei_enabled(environ=None) -> bool:
    """Is the nuclei integration enabled?  **Default OFF** (spec §2)."""
    env = os.environ if environ is None else environ
    value = env.get(NUCLEI_FLAG_ENV, "")
    return str(value).strip().lower() in _TRUE_VALUES


# --------------------------------------------------------------------------- #
# Pins (experiments/methods/nuclei/pins.txt + V12 case-meta.txt)
# --------------------------------------------------------------------------- #
REPO = Path(__file__).resolve().parents[3]
NUCLEI_CHECK_PREFIX = "nuclei_"
TEMPLATE_ID = "CVE-2021-24917"
TEMPLATE_REL = "http/cves/2021/CVE-2021-24917.yaml"
#: pinned `CVE-2021-24917.yaml` (pins.txt; identical on both V12 cases)
TEMPLATE_SHA256 = "284256028761e20c97bad3ab670e6f1bd3d9e2a66cc4f897f2114fa467b6cd21"
#: pinned nuclei binary v3.11.1
BINARY_SHA256 = "c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251"
NUCLEI_VERSION = "v3.11.1"
TEMPLATES_COMMIT = "ecfecad2dec6d5d0ea506b8a3329f0e5a0f792f5"
SCANS_DIR = REPO / "experiments" / "methods" / "nuclei" / "scans-v12"
#: local, hash-verified copy of the pinned template (never re-downloaded)
DEFAULT_TEMPLATE_PATH = REPO / "experiments" / "methods" / "nuclei" / "templates" / "CVE-2021-24917.yaml"

#: Lab canaries that must never reach an excerpt/observation (spec §5).
SECRET_MARKERS = ("rqsecret",)
REDACTED = "[REDACTED]"

_RR_TAG_RE = re.compile(
    r"^\[(?P<tag>[^\]]+)\]\s+Dumped HTTP (?P<kind>request|response)(?: for)?\s+(?P<url>\S+)\s*$",
    re.MULTILINE,
)
_STATUS_LINE_RE = re.compile(r"^HTTP/(?P<version>\d\.\d)\s+(?P<status>\d{3})(?:\s+(?P<reason>.*))?$")


class NucleiRunnerError(RuntimeError):
    """The runner could not produce an observation (never a negative result)."""


class NucleiPolicyError(NucleiRunnerError):
    """An argv violates the runner policy (target/redirect/template rules)."""


# --------------------------------------------------------------------------- #
# Parsing / redaction
# --------------------------------------------------------------------------- #
def redact_fixture_text(text: str, secrets=None) -> str:
    """Remove the lab canary and credential-shaped material (spec §5).

    The matcher-decisive marker (``redirect_to=%2Fwp-admin%2Fsomething&reauth=1``)
    is preserved: only the secret slug becomes ``[REDACTED]``.

    ``secrets`` are concrete credential values resolved for THIS run (D-111 §3 /
    GĐ4 JSON:API preflight, 2026-11-26): a Drupal error trace echoes the request,
    including ``Authorization: Basic …`` and the *plaintext* ``Php-Auth-Pw``, so
    the pattern rules alone are not enough — the actual values are erased too.
    """
    if not text:
        return ""
    for marker in SECRET_MARKERS:
        text = re.sub(re.escape(marker), REDACTED, text, flags=re.IGNORECASE)
    return redact(text, secrets=list(secrets or []))


def _headers_from_lines(lines: Sequence[str]) -> List[tuple]:
    pairs = []
    for line in lines:
        if not line or line[0] in (" ", "\t"):
            continue  # folded continuation / noise
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        name = name.strip()
        if name:
            pairs.append((name, value.strip()))
    return pairs


def _split_head_block(lines: Sequence[str]) -> tuple:
    """Split a dumped message into (start line, header lines, body lines)."""
    index = 0
    while index < len(lines) and not lines[index].strip():
        index += 1
    if index >= len(lines):
        return None, [], []
    start = lines[index].strip()
    index += 1
    headers: List[str] = []
    while index < len(lines) and lines[index].strip():
        headers.append(lines[index].strip())
        index += 1
    body = list(lines[index + 1:]) if index < len(lines) else []
    return start, headers, body


def _parse_rr_exchange(text: str, request_marker, response_marker, *, exchange: int,
                       section_start: int, section_end: int) -> dict:
    """Parse one request/response exchange of a nuclei ``rr/http`` dump."""
    request_start = request_marker.end() if request_marker else 0
    request_lines = text[request_start:response_marker.start()].splitlines()
    response_lines = text[response_marker.end():section_end].splitlines()

    request_line, request_header_lines, _ = _split_head_block(request_lines)
    status_line, response_header_lines, response_body_lines = _split_head_block(response_lines)
    if not status_line:
        raise NucleiRunnerError("fixture response has no status line")
    status_match = _STATUS_LINE_RE.match(status_line.strip())
    if not status_match:
        raise NucleiRunnerError(f"fixture status line is not HTTP-shaped: {status_line!r}")

    response_headers = _headers_from_lines(response_header_lines)
    header_map = {}
    for name, value in response_headers:
        header_map.setdefault(name.lower(), value)
    request_headers = _headers_from_lines(request_header_lines)
    body_text = "\n".join(line for line in response_body_lines if line is not None)
    declared_raw = header_map.get("content-length")
    try:
        declared = int(str(declared_raw).strip()) if declared_raw is not None else None
    except ValueError:
        declared = None
    # byte offsets into the whole dump file: nuclei writes one file per
    # template/host that may hold several exchanges, and an excerpt offset must
    # point into the artifact the verifier hashes.
    return {
        "exchange": int(exchange),
        "template_tag": response_marker.group("tag"),
        "target_url": response_marker.group("url"),
        "request_line": request_line,
        "request_headers": request_headers,
        "status_line": status_line.strip(),
        "status": int(status_match.group("status")),
        "reason": (status_match.group("reason") or "").strip(),
        "response_headers": response_headers,
        "response_header_map": header_map,
        "response_body": body_text,
        "declared_content_length": declared,
        "received_bytes": len(body_text.encode("utf-8")),
        #: [start, end) of this exchange in the decoded dump text
        "section_start": int(section_start),
        "section_end": int(section_end),
        #: approximate byte offset of ``section_start`` in the encoded artifact
        "section_byte_start": len(text[:section_start].encode("utf-8")),
        "section_byte_end": len(text[:section_end].encode("utf-8")),
    }


def parse_rr_exchanges(text: str, *, template_tag: Optional[str] = None) -> List[dict]:
    """Parse **every** request/response exchange in one nuclei rr dump.

    A multi-request template (e.g. CVE-2023-6553) writes all exchanges into a
    single ``rr/http/<host>_<template>.txt`` file.  Reading only the first
    exchange pairs a later JSONL match with the wrong raw response (D-093 §D1),
    so the runner splits the file on the ``[...] Dumped HTTP request`` markers
    and attributes each response to the request that produced it.

    ``template_tag`` filters out a dump whose tag names another template (the
    caller still verifies the origin).  ``error`` entries keep an unparsable
    exchange visible instead of silently dropping it.
    """
    if not isinstance(text, str) or "Dumped HTTP response" not in text:
        raise NucleiRunnerError("fixture has no 'Dumped HTTP response' section")
    marked = list(_RR_TAG_RE.finditer(text))
    requests = [m for m in marked if m.group("kind") == "request"]
    responses = [m for m in marked if m.group("kind") == "response"]
    if not responses:
        raise NucleiRunnerError("fixture has no parsable response marker")
    if template_tag is not None:
        requests = [m for m in requests if m.group("tag") == template_tag]
        responses = [m for m in responses if m.group("tag") == template_tag]
        if not responses:
            raise NucleiRunnerError(
                f"fixture has no parsable response marker for template {template_tag!r}"
            )

    exchanges: List[dict] = []
    if not requests:
        # legacy response-only shape: one exchange, no request line
        exchanges.append(_parse_rr_exchange(
            text, None, responses[0], exchange=1, section_start=0, section_end=len(text),
        ))
        return exchanges

    for index, request_marker in enumerate(requests, 1):
        section_start = request_marker.start()
        section_end = requests[index].start() if index < len(requests) else len(text)
        response_marker = next(
            (m for m in responses
             if request_marker.end() <= m.start() < section_end
             and (template_tag is None or m.group("tag") == template_tag)),
            None,
        )
        if response_marker is None:
            exchanges.append({
                "exchange": index,
                "template_tag": request_marker.group("tag"),
                "target_url": request_marker.group("url"),
                "error": "no response marker for this request (lost capture / flow short-circuit)",
                "section_start": section_start,
                "section_end": section_end,
                "section_byte_start": len(text[:section_start].encode("utf-8")),
                "section_byte_end": len(text[:section_end].encode("utf-8")),
            })
            continue
        exchanges.append(_parse_rr_exchange(
            text, request_marker, response_marker, exchange=index,
            section_start=section_start, section_end=section_end,
        ))
    return exchanges


def parse_rr_dump(text: str) -> dict:
    """Parse the **first** saved nuclei ``rr/http/*.txt`` exchange (legacy view).

    Kept for callers that only need one head/response (the single-request 24917
    route).  A multi-exchange dump is handled by :func:`parse_rr_exchanges`.
    """
    exchanges = parse_rr_exchanges(text)
    return exchanges[0]


def _header_block(response: dict) -> str:
    lines = [response["status_line"]]
    lines.extend(f"{name}: {value}" for name, value in response["response_headers"])
    return "\n".join(lines)


#: Cap on the body kept in an evidence excerpt.  Above it the excerpt is marked
#: truncated/coverage-incomplete rather than silently shortened.
MAX_EVIDENCE_BODY_BYTES = 64 * 1024


def _evidence_excerpt(response: dict, *, needs_body: bool) -> tuple:
    """The redacted evidence view for one raw response (D-082 F2).

    The old runner always kept **headers only**, so a template whose contract
    decides on a body token produced an excerpt that could not decide it (and the
    worker/extractor then saw ``dsl:pass, word:fail`` style disagreements).  The
    view now keeps a part only when the candidate's own matcher needs it:
    ``part: header`` / status matchers stay header-only (the 24917 route is
    therefore byte-identical), a body/dsl-body matcher keeps the body.

    Returns ``(excerpt, truncated, dropped_bytes)``.
    """
    header = _header_block(response)
    if not needs_body:
        return header, False, 0
    body = response.get("response_body") or ""
    data = body.encode("utf-8")
    if len(data) <= MAX_EVIDENCE_BODY_BYTES:
        return header + "\n\n" + body, False, 0
    kept = data[:MAX_EVIDENCE_BODY_BYTES].decode("utf-8", errors="ignore")
    return header + "\n\n" + kept, True, len(data) - len(kept.encode("utf-8"))


#: Matcher-decisive token of the pinned template (see CVE-2021-24917.yaml).
MATCHER_MARKER = "redirect_to=%2Fwp-admin%2Fsomething&reauth=1"


def _matcher_conditions(parsed: dict) -> tuple:
    """Re-derive the pinned 24917 template's matcher conditions from a raw response.

    Returns ``(dsl_pass, word_pass, branch)``.  This is the pinned 24917 route:
    the DSL reads the Location header and the word matcher reads
    ``part: header``, so the header-only evidence view stays valid here.
    """
    location_raw = parsed["response_header_map"].get("location") or ""
    # Matches the pinned DSL: !contains(tolower(location), 'wp-login.php').
    dsl_pass = "wp-login.php" not in location_raw.lower()
    word_pass = bool(location_raw) and MATCHER_MARKER in location_raw
    branch = f"dsl:{'pass' if dsl_pass else 'fail'},word:{'pass' if word_pass else 'fail'}"
    return dsl_pass, word_pass, branch


def _response_complete(parsed: dict):
    """``True`` only when the capture *proves* the body arrived in full.

    A missing ``Content-Length`` cannot prove completeness, so it yields ``None``
    (unknown) rather than the old default ``True`` (addendum A2).
    """
    declared = parsed.get("declared_content_length")
    received = parsed.get("received_bytes")
    if declared is None:
        return None
    return declared == received


def _parse_jsonl_strict(text: str, label: str) -> List[dict]:
    """Parse nuclei ``-jsonl`` output; a malformed line is an **error**.

    Unlike :func:`parse_jsonl_lines` (whose lenient behaviour is kept for the
    prepared/legacy call sites), the runner path must not silently drop a line:
    a corrupted JSONL cannot be reported as a no-match (addendum A2/A3).
    """
    records: List[dict] = []
    for line_number, line in enumerate((text or "").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except ValueError as exc:
            raise NucleiRunnerError(f"{label}: nuclei.jsonl line {line_number} is not JSON") from exc
        if not isinstance(parsed, dict):
            raise NucleiRunnerError(f"{label}: nuclei.jsonl line {line_number} is not an object")
        records.append(parsed)
    return records


def _read_jsonl_strict(path: Path, *, manifest: RawManifest, source: str, label: str) -> List[dict]:
    """Read a JSONL file, distinguishing *missing* from *exists-but-empty*.

    ``path`` missing or unreadable is an infrastructure error, never a no-match.
    An existing zero-byte file is a valid no-match (addendum A3).
    """
    path = Path(path)
    if not path.exists():
        raise NucleiRunnerError(
            f"{label}: nuclei.jsonl is missing ({path}); a missing output file is not a no-match"
        )
    if not path.is_file():
        raise NucleiRunnerError(f"{label}: nuclei.jsonl is not a file ({path})")
    try:
        text = manifest.read_text(path, source=source)
    except OSError as exc:
        raise NucleiRunnerError(
            f"{label}: nuclei.jsonl is unreadable ({type(exc).__name__})"
        ) from exc
    return _parse_jsonl_strict(text, label)


# --------------------------------------------------------------------------- #
# Fixture runner (offline replay of the saved V12 pair)
# --------------------------------------------------------------------------- #
class FixtureNucleiRunner:
    """Replay the saved V12 scan of one case; **never** touches the network."""

    is_live = False
    name = "nuclei-fixture"
    version = NUCLEI_VERSION

    def __init__(
        self,
        bridge,
        *,
        scans_dir: Optional[Path] = None,
        repo_root: Path = REPO,
        manifest: Optional[RawManifest] = None,
        case_dirs: Optional[Dict[str, Path]] = None,
        template_id: Optional[str] = None,
        template_sha256: Optional[str] = TEMPLATE_SHA256,
        template_rel: Optional[str] = None,
        case_meta: Optional[Dict[str, str]] = None,
    ):
        self.bridge = bridge
        self.repo_root = Path(repo_root)
        self.scans_dir = Path(scans_dir) if scans_dir is not None else SCANS_DIR
        self.manifest = manifest or RawManifest("adhoc-nuclei-fixture", repo_root=self.repo_root)
        #: ``{case_id: fixture dir}`` override (tests).  Empty -> ``scans_dir/case_id``.
        self.case_dirs = dict(case_dirs or {})
        #: Per-candidate pins (D-082 §3): a runner now serves any candidate
        #: template, not just the CVE-2021-24917 default.  ``None`` means "take the
        #: value recorded by the saved scan's case-meta"; the defaults keep the
        #: historical 24917 behaviour byte-identical.
        self.template_id = str(template_id) if template_id else None
        self.template_sha256 = str(template_sha256) if template_sha256 else None
        self.template_rel = str(template_rel) if template_rel else None
        #: Explicitly supplied case pins (native-capture replay): when set, the
        #: directory is the authority for *files*, this dict for *pins*.
        self.case_meta = dict(case_meta) if case_meta is not None else None
        #: The fixture replay never holds a credential, so the value-level scrub
        #: (D-114) is empty; the attribute exists so the shared excerpt redaction
        #: path is the same for both runners.
        self.auth_redaction_values: List[str] = []

    # -- paths ------------------------------------------------------------ #
    def case_dir(self, case_id: str) -> Path:
        directory = self.case_dirs.get(case_id) or (self.scans_dir / case_id)
        directory = Path(directory)
        if not directory.is_dir():
            raise NucleiRunnerError(f"no saved nuclei scan for case {case_id!r} under {self.scans_dir}")
        return directory

    def _ref(self, path: Path) -> str:
        path = Path(path)
        try:
            return str(path.resolve().relative_to(self.repo_root.resolve()))
        except ValueError:
            return str(path)

    def read_case_meta(self, case_id: str) -> dict:
        if self.case_meta is not None:
            return dict(self.case_meta)
        path = self.case_dir(case_id) / "case-meta.txt"
        try:
            text = self.manifest.read_text(path, source=f"nuclei-fixture:{case_id}:case-meta")
        except OSError as exc:
            raise NucleiRunnerError(f"case metadata unreadable for {case_id!r}: {type(exc).__name__}") from exc
        meta: Dict[str, str] = {}
        for line in text.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                meta[key.strip()] = value.strip()
        return meta

    def _read_jsonl(self, case_id: str) -> List[dict]:
        path = self.case_dir(case_id) / "nuclei.jsonl"
        return _read_jsonl_strict(
            path,
            manifest=self.manifest,
            source=f"nuclei-fixture:{case_id}:jsonl",
            label=f"nuclei-fixture:{case_id}",
        )

    def _rr_file(self, case_id: str) -> Path:
        directory = self.case_dir(case_id) / "rr" / "http"
        if not directory.is_dir():
            raise NucleiRunnerError(f"no rr/http response dump for case {case_id!r}")
        files = sorted(p for p in directory.iterdir() if p.is_file())
        if not files:
            raise NucleiRunnerError(f"rr/http is empty for case {case_id!r}")
        return files[0]

    # -- runner interface -------------------------------------------------- #
    def run(self, target_url: Optional[str] = None, template_id: Optional[str] = None,
            assessment_id: Optional[str] = None) -> dict:
        """Return the :data:`Finding` of the saved scan for this assessment.

        The case id comes from the opaque bridge (evaluator side); the fixture is
        the saved V12 artifact, so no target is contacted.
        """
        if not assessment_id:
            raise NucleiRunnerError("FixtureNucleiRunner needs an assessment_id")
        case_id = self.bridge.real_case_id(assessment_id)
        if case_id is None:
            raise NucleiRunnerError("assessment id not in the opaque map")

        meta = self.read_case_meta(case_id)
        meta_template_sha = meta.get("template_sha256")
        if not meta_template_sha:
            raise NucleiRunnerError(
                f"case metadata for {case_id!r} records no template_sha256 pin; "
                "refusing to describe evidence from an unpinned template"
            )
        expected_sha = self.template_sha256 or meta_template_sha
        if meta_template_sha != expected_sha:
            raise NucleiRunnerError(
                "saved case template sha256 does not match the pin "
                f"({meta_template_sha[:12]}… != {expected_sha[:12]}…)"
            )
        if not meta.get("nuclei_binary_sha256"):
            raise NucleiRunnerError(
                f"case metadata for {case_id!r} records no nuclei binary pin"
            )
        meta_template_id = Path(
            meta.get("template_rel") or self.template_rel or TEMPLATE_REL
        ).stem
        if self.template_id and meta_template_id != self.template_id:
            raise NucleiRunnerError(
                f"case template {meta_template_id!r} is not the pinned candidate {self.template_id!r}"
            )
        if template_id and template_id != (self.template_id or meta_template_id):
            raise NucleiRunnerError(
                f"template {template_id!r} does not match the saved case template {meta_template_id!r}"
            )

        rr_path = self._rr_file(case_id)
        rr_ref = self._ref(rr_path)
        raw_bytes = self.manifest.read_bytes(rr_path, source=f"nuclei-fixture:{case_id}:rr")
        raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        parsed = parse_rr_dump(raw_text)
        if parsed["template_tag"] and parsed["template_tag"] != meta_template_id:
            raise NucleiRunnerError(
                f"dump template tag {parsed['template_tag']!r} != case meta {meta_template_id!r}"
            )

        jsonl_records = self._read_jsonl(case_id)
        match_record = next(
            (r for r in jsonl_records if r.get("matcher-status") is True), None
        )
        matcher_status = match_record is not None
        location_raw = parsed["response_header_map"].get("location")

        # Re-derive the pinned 24917 matcher conditions from the raw dump so the two
        # evidence channels can be cross-checked.  For another candidate template
        # the re-derivation is not implemented offline, so it is explicitly
        # reported as unavailable instead of being guessed from 24917's marker.
        # A disagreement is recorded as `evidence_inconsistent` (the verifier must
        # then keep the claim Unknown), never silently resolved in favour of either
        # channel (addendum A3).
        if meta_template_id == TEMPLATE_ID:
            dsl_pass, word_pass, matcher_branch = _matcher_conditions(parsed)
            raw_match = dsl_pass and word_pass
        else:
            matcher_branch = f"raw-cross-check:unavailable({meta_template_id})"
            raw_match = matcher_status
        evidence_inconsistent = matcher_status != raw_match
        inconsistency_reason = None
        if evidence_inconsistent:
            inconsistency_reason = (
                f"nuclei.jsonl matcher_status={matcher_status} but the raw response "
                f"evaluates to {raw_match} ({matcher_branch}); the two evidence channels "
                "disagree, so no decisive claim may rest on this observation"
            )
        if matcher_status and not raw_match:
            inconsistency_reason = (
                "recorded match contradicts the pinned matcher conditions "
                f"({matcher_branch}) — refusing to report an unexplained match"
            )

        excerpt = redact_fixture_text(_header_block(parsed))
        status_line_bytes = parsed["status_line"].encode("utf-8")
        offset = raw_bytes.find(status_line_bytes)
        declared = parsed["declared_content_length"]
        received = parsed["received_bytes"]
        response_complete = _response_complete(parsed)

        excerpt_entry = self.manifest.record_excerpt(
            rr_path, excerpt, source=f"nuclei-fixture:{case_id}:excerpt",
            check_id=None, assertion_id=None, artifact_sha256=raw_sha256, raw_sha256=raw_sha256,
            excerpt_offset=offset if offset >= 0 else None,
            truncated=False, windows=[], coverage_incomplete=False, coverage_gaps=[],
        )

        extracted = []
        if match_record:
            for item in match_record.get("extracted-results") or []:
                extracted.append(redact_fixture_text(str(item)))

        fixture_files = [{"path": rr_ref, "sha256": raw_sha256, "bytes": len(raw_bytes)}]
        for name in ("nuclei.jsonl", "case-meta.txt"):
            path = self.case_dir(case_id) / name
            try:
                digest = self.manifest.sha256(path, source=f"nuclei-fixture:{case_id}:{name}")
            except OSError:
                continue
            fixture_files.append({"path": self._ref(path), "sha256": digest,
                                  "bytes": len(self.manifest.read_bytes(path, source="nuclei-fixture"))})

        return {
            "template_id": meta_template_id,
            "template_sha256": expected_sha,
            "template_rel": meta.get("template_rel") or self.template_rel or TEMPLATE_REL,
            "templates_commit": meta.get("templates_commit") or TEMPLATES_COMMIT,
            "binary_sha256": meta.get("nuclei_binary_sha256"),
            "runner": self.name,
            "is_live": False,
            "argv": None,
            "case_source": "saved V12 scan (D-050); no target contacted",
            "evidence_source": "nuclei-fixture",
            "matcher_status": matcher_status,
            "matcher_branch": matcher_branch,
            "matcher_source": ("nuclei.jsonl:matcher-status=true" if matcher_status
                               else "nuclei.jsonl:no-match-record+raw-response"),
            "evidence_inconsistent": evidence_inconsistent,
            "evidence_inconsistency_reason": inconsistency_reason,
            "request": redact_fixture_text(
                "\n".join([parsed["request_line"]] +
                          [f"{name}: {value}" for name, value in parsed["request_headers"]])
            ),
            "response_status": parsed["status"],
            "response_reason": parsed["reason"],
            "response_headers": {name: redact_fixture_text(
                                     value, secrets=self.auth_redaction_values)
                                 for name, value in parsed["response_headers"]},
            "location": redact_fixture_text(location_raw) if location_raw else None,
            "location_origin": origin_of(location_raw) if location_raw else None,
            "extracted_results": extracted,
            "response_complete": response_complete,
            "declared_content_length": declared,
            "received_bytes": received,
            "excerpt": excerpt,
            "excerpt_sha256": excerpt_entry["excerpt_sha256"],
            "excerpt_offset": offset if offset >= 0 else None,
            "raw_ref": rr_ref,
            "raw_sha256": raw_sha256,
            "raw_bytes": len(raw_bytes),
            "fixture_files": fixture_files,
            "target_url_recorded": parsed["target_url"],
        }


# --------------------------------------------------------------------------- #
# Stored native-capture replay (D-082 §1) — REPLAY, not a new native round
# --------------------------------------------------------------------------- #
class NativeCaptureNucleiRunner(FixtureNucleiRunner):
    """Replay **one stored D-075 native capture** (``nuclei.jsonl`` + ``rr/http/``).

    This is a *replay* of a capture that a real ``SubprocessNucleiRunner`` produced
    earlier (see ``offline-review/D075-native-24917/fixed-schedule/case-scm/``).
    No binary is executed and no target is contacted in this milestone.  It reuses
    the fixture runner's parsing/redaction/raw-manifest path so the saved JSONL +
    raw dump are cross-checked exactly like the V12 fixture.

    The pins come from the stored ``case-<token>.json`` sidecar (template id,
    template sha256, binary sha256) and are validated against the repository pins
    when the template is CVE-2021-24917; the sidecar's own ``matcher_status`` is
    **not** trusted — the JSONL and the raw response are re-read.
    """

    name = "nuclei-native-capture"
    is_live = False

    def __init__(self, bridge, *, capture_dir: Path, pins: Dict[str, str],
                 case_id: Optional[str] = None, repo_root: Path = REPO,
                 manifest: Optional[RawManifest] = None):
        pins = {str(key): str(value) for key, value in (pins or {}).items() if value not in (None, "")}
        missing = [key for key in ("template_sha256", "nuclei_binary_sha256") if not pins.get(key)]
        if missing:
            raise NucleiRunnerError(
                f"native capture pins are incomplete ({missing}); a replay needs the stored pins"
            )
        template_id = pins.get("template_id")
        if template_id == TEMPLATE_ID:
            if pins["template_sha256"] != TEMPLATE_SHA256:
                raise NucleiRunnerError(
                    "native capture names the 24917 template but its sha256 does not match the pin "
                    f"({pins['template_sha256'][:12]}… != {TEMPLATE_SHA256[:12]}…)"
                )
            if pins["nuclei_binary_sha256"] != BINARY_SHA256:
                raise NucleiRunnerError(
                    "native capture binary sha256 does not match the pinned nuclei binary "
                    f"({pins['nuclei_binary_sha256'][:12]}… != {BINARY_SHA256[:12]}…)"
                )
        if case_id is None:
            raise NucleiRunnerError(
                "NativeCaptureNucleiRunner needs the case_id whose assessment replays this capture"
            )
        super().__init__(
            bridge,
            repo_root=repo_root,
            manifest=manifest,
            case_dirs={case_id: Path(capture_dir)},
            template_id=template_id,
            template_sha256=pins["template_sha256"],
            template_rel=pins.get("template_rel"),
            case_meta=pins,
        )
        self.capture_dir = Path(capture_dir)
        self.case_id = case_id
        self.pins = dict(pins)

    def run(self, target_url: Optional[str] = None, template_id: Optional[str] = None,
            assessment_id: Optional[str] = None) -> dict:
        finding = super().run(target_url=target_url, template_id=template_id,
                              assessment_id=assessment_id)
        finding["evidence_source"] = "nuclei-native-capture"
        finding["case_source"] = (
            "stored D-075 native capture replayed offline (no binary executed, no target "
            "contacted); this is NOT a new end-to-end native round"
        )
        finding["native_capture_dir"] = self._ref(self.capture_dir)
        return finding


# --------------------------------------------------------------------------- #
# Real runner — prepared, NEVER executed by the offline adapter (spec §8)
# --------------------------------------------------------------------------- #
#: the fixed V12 argv (order matters for the policy tests)
DEFAULT_SCAN_FLAGS = ("-jsonl", "-nc", "-duc", "-ni", "-nh")


def build_argv(
    *,
    binary: Path,
    target_url: str,
    template_path: Path,
    jsonl_out: Path,
    rr_dir: Path,
    timeout: int = 10,
    retries: int = 1,
    rate_limit: int = 5,
    stats: bool = False,
    save_response: bool = True,
    extra_headers: Optional[Sequence[Tuple[str, str]]] = None,
) -> List[str]:
    """Build the pinned argv (V12 cmd line, spec §8).

    ``-t <yaml>`` is **always** present: ``-id`` is only a filter over a template
    set, so it is never accepted as the sole selector.  ``-follow-redirects`` is
    never added: the 3xx itself is the evidence (D-070 v4 / spec §5).

    ``extra_headers`` (GĐ4-B, D-111 §4) is the **runtime** credential injection:
    each ``(name, value)`` becomes a ``-H "name: value"`` pair, so the secret never
    enters the template file.  It is empty by default, which keeps the argv of
    every other template byte-identical.  ``-config`` is not an option: the policy
    below refuses it outright.
    """
    argv = [str(binary), "-u", str(target_url), "-t", str(template_path)]
    argv.extend(DEFAULT_SCAN_FLAGS)
    argv.extend(["-o", str(jsonl_out)])
    argv.extend(["-timeout", str(int(timeout)), "-retries", str(int(retries)),
                 "-rl", str(int(rate_limit))])
    argv.append("-stats=true" if stats else "-stats=false")
    if save_response:
        argv.extend(["-sresp", "-srd", str(rr_dir)])
    for name, value in extra_headers or ():
        argv.extend(["-H", f"{name}: {value}"])
    return argv


def _parse_loopback_target(target: str, *, allowed_origin: Optional[str] = None) -> dict:
    """Parse a ``-u`` target and bind it to the loopback lab origin (A1).

    The old implementation stripped the scheme and split on ``:``, so a URL such
    as ``http://127.0.0.1:8830@evil.invalid/`` passed the gate even though its
    real host is ``evil.invalid``.  This parses with :func:`urllib.parse.urlsplit`
    and rejects userinfo, ambiguous URLs and any scheme/host/port that does not
    match the configured lab origin.
    """
    if not isinstance(target, str) or not target:
        raise NucleiPolicyError("empty -u target")
    if target != target.strip():
        raise NucleiPolicyError(f"target {target!r} has surrounding whitespace (ambiguous)")
    if any(ch in target for ch in ("\r", "\n", "\t", " ")):
        raise NucleiPolicyError(
            f"target {target!r} contains whitespace/control characters (ambiguous)"
        )
    if "\\" in target:
        raise NucleiPolicyError(f"target {target!r} contains a backslash (ambiguous)")
    try:
        parts = urlsplit(target)
    except ValueError as exc:
        raise NucleiPolicyError(f"target {target!r} is not a parsable URL") from exc

    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise NucleiPolicyError(f"target {target!r} has no http(s) scheme (ambiguous)")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise NucleiPolicyError(
            "target URL carries userinfo; a scan may only address the lab origin directly"
        )
    hostname = (parts.hostname or "").lower()
    if not hostname:
        raise NucleiPolicyError(f"target {target!r} has no hostname (ambiguous)")
    try:
        port = parts.port
    except ValueError as exc:
        raise NucleiPolicyError(f"target {target!r} has an invalid port (ambiguous)") from exc
    if normalise_path(parts.path or "/") is None:
        raise NucleiPolicyError(f"target path escapes the lab origin: {target!r}")
    if not is_allowed_native_origin(target):
        raise NucleiPolicyError(
            f"target {target!r} is not loopback and is not in the gated ingress allowlist "
            f"({native_origin_reason(target)}); a scan may only touch the authorised lab origin"
        )

    origin = origin_of(target)
    if origin is None:
        raise NucleiPolicyError(f"target {target!r} does not resolve to an http(s) origin")
    if allowed_origin is not None:
        expected = origin_of(allowed_origin)
        if expected is None:
            raise NucleiPolicyError(
                f"configured lab origin {allowed_origin!r} is not a valid http(s) origin"
            )
        if origin != expected:
            raise NucleiPolicyError(
                f"target {target!r} is not the configured lab origin {expected!r} "
                "(scheme/host/port must match exactly)"
            )
    return {"scheme": scheme, "hostname": hostname, "port": port, "origin": origin,
            "loopback": hostname in LOOPBACK_HOSTS,
            "origin_kind": native_origin_reason(target)}



def check_argv_policy(argv: Sequence[str], *, template_sha256: str = TEMPLATE_SHA256,
                      verify_template: bool = True,
                      allowed_origin: Optional[str] = None,
                      auth_header_names: Sequence[str] = ()) -> dict:
    """Enforce the runner policy on a built argv; raise :class:`NucleiPolicyError`.

    Rules (spec §8 / live spec §10 F4, hardened by addendum A1):

    * the target (``-u``) is parsed with :func:`urllib.parse.urlsplit`; userinfo
      and ambiguous URLs are rejected, and the scheme/host/port must match the
      loopback origin (``allowed_origin`` when the caller pins one);
    * the template (``-t``) must name an existing file whose sha256 matches the
      pin, so a template-set scan cannot silently substitute another template;
    * redirect following is never allowed (the Location is the evidence);
    * ``-proxy`` / ``-config`` are rejected: a scan may not inherit an egress or
      proxy configuration that changes the destination;
    * an ``-id`` filter never replaces an explicit ``-t``.

    ``-H`` (GĐ4-B, D-111 §4) is the one sanctioned runtime header injection.  It
    is refused by default: a ``-H`` pair is accepted only when its header name is
    listed in ``auth_header_names`` (the registry entry for this exact template
    sha) and its value carries no CR/LF.  So a template or a caller can never
    inject an arbitrary header, and a credential header is bound to the artifact
    that was reviewed.
    """
    argv = [str(item) for item in (argv or [])]
    if not argv:
        raise NucleiPolicyError("empty argv")

    def values(flag: str) -> List[str]:
        out = []
        for index, item in enumerate(argv[:-1]):
            if item == flag:
                out.append(argv[index + 1])
        return out

    if any(item in ("-follow-redirects", "-fr") or item.startswith("-follow-redirects=")
           for item in argv):
        raise NucleiPolicyError("redirect following is not allowed: the 3xx + Location is the evidence")

    for flag in ("-proxy", "-proxy-url", "-config"):
        if any(item == flag or item.startswith(flag + "=") for item in argv):
            raise NucleiPolicyError(
                f"{flag} is not allowed: the runner must not take an egress/proxy configuration"
            )

    # -- credential headers (GĐ4-B): name allowlist, no control characters ----- #
    allowed_headers = {str(name) for name in (auth_header_names or ())}
    header_pairs = values("-H")
    if header_pairs and not allowed_headers:
        raise NucleiPolicyError(
            "-H is not allowed for this template: no credential-injection allowance is "
            "registered for its sha256"
        )
    parsed_headers = []
    for pair in header_pairs:
        name, sep, value = str(pair).partition(":")
        name = name.strip()
        if not sep or not name:
            raise NucleiPolicyError(f"malformed -H value {pair!r} (expected 'Name: value')")
        if name not in allowed_headers:
            raise NucleiPolicyError(
                f"header {name!r} is not in the credential-injection allowance for this template"
            )
        if any(ch in value for ch in ("\r", "\n")):
            raise NucleiPolicyError(f"header {name!r} carries a control character")
        parsed_headers.append({"name": name, "value_length": len(value.strip())})

    targets = values("-u")
    if len(targets) != 1:
        raise NucleiPolicyError("exactly one -u target is required")
    target = targets[0]
    parsed_target = _parse_loopback_target(target, allowed_origin=allowed_origin)

    templates = values("-t")
    if not templates:
        raise NucleiPolicyError("an explicit -t <template> is required (-id is only a filter)")
    template_ok = []
    for item in templates:
        path = Path(item)
        if not path.is_file():
            raise NucleiPolicyError(f"template file not found: {item}")
        if verify_template:
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            if actual != template_sha256:
                raise NucleiPolicyError(
                    f"template {item} sha256 {actual[:12]}… does not match the pin {template_sha256[:12]}…"
                )
        template_ok.append({"path": item, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})

    return {
        "ok": True,
        "target": target,
        "target_origin": parsed_target["origin"],
        "allowed_origin": origin_of(allowed_origin) if allowed_origin is not None else None,
        "loopback": bool(parsed_target.get("loopback", True)),
        "origin_kind": parsed_target.get("origin_kind"),
        "templates": template_ok,
        "redirects_followed": False,
        "id_filter_alone": False,
        "credential_headers": parsed_headers,
    }


def parse_jsonl_lines(lines: Sequence[str]) -> List[dict]:
    """Parse nuclei ``-jsonl`` output lines (blank/invalid lines are skipped)."""
    records = []
    for line in lines or []:
        line = str(line).strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except ValueError:
            continue
        if isinstance(parsed, dict):
            records.append(parsed)
    return records


def _safe_slug(value: Optional[str], *, fallback: str = "none") -> str:
    """Filesystem-safe component for an attempt output directory."""
    text = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(value or "")).strip("._-")
    return text or fallback


def _match_request_identity(record: dict) -> Tuple[str, str]:
    """``(METHOD, path?query)`` of the request a JSONL match names (D-093 §D1).

    nuclei records the matched request's raw HTTP block under ``request``; the
    ``matched-at`` URL alone identifies the endpoint but not the method, so the
    raw request line is preferred.  Returns ``("", path)`` when only the URL is
    available.
    """
    raw = record.get("request")
    if isinstance(raw, str) and raw.strip():
        first = raw.strip().splitlines()[0].split()
        if len(first) >= 2:
            method = first[0].upper()
            target = first[1]
            if "://" in target:
                split = urlsplit(target)
                return method, (split.path or "/") + (("?" + split.query) if split.query else "")
            return method, target
    matched = record.get("matched-at")
    if isinstance(matched, str) and matched:
        split = urlsplit(matched)
        return "", (split.path or "/") + (("?" + split.query) if split.query else "")
    return "", "/"


def _bind_jsonl_match(record: dict, *, target_url: str, template_id: str, parsed: dict) -> None:
    """Bind a JSONL match record to the raw dump of the **same** exchange (A2).

    Raises :class:`NucleiRunnerError` when the JSONL record names another
    template/origin or disagrees with the raw dump, so the verifier never sees a
    match from one request paired with the response of another.  For a
    multi-request template the caller passes the exchange that the match's own
    request identity selected (D-093 §D1), so a ``backup-heart.php`` match can
    never be checked against the ``readme.txt`` dump.
    """
    record_template = record.get("template-id")
    if record_template != template_id:
        raise NucleiRunnerError(
            f"JSONL match template-id {record_template!r} does not match the pinned template "
            f"{template_id!r}"
        )
    target_origin = origin_of(target_url)
    target_path = urlsplit(str(parsed.get("target_url") or "")).path or "/"
    for key in ("url", "matched-at"):
        value = record.get(key)
        if not isinstance(value, str) or not value:
            raise NucleiRunnerError(f"JSONL match has no {key!r} to bind to the scanned target")
        if origin_of(value) != target_origin:
            raise NucleiRunnerError(
                f"JSONL {key}={value!r} is not on the scanned target origin {target_origin!r}"
            )
    method, matched_path = _match_request_identity(record)
    if not matched_path:
        matched_path = urlsplit(str(record.get("matched-at") or "")).path or "/"
    matched_path_only = matched_path.split("?", 1)[0]
    if matched_path_only != target_path:
        raise NucleiRunnerError(
            f"JSONL matched-at path {matched_path_only!r} does not match the raw dump path {target_path!r}"
        )
    dump_method, dump_path = _dump_request_identity(parsed)
    if method and dump_method and method != dump_method:
        raise NucleiRunnerError(
            f"JSONL match request method {method!r} does not match the raw dump request "
            f"method {dump_method!r}"
        )
    if dump_path.split("?", 1)[0] != matched_path_only:
        raise NucleiRunnerError(
            f"JSONL matched-at path {matched_path_only!r} does not match the raw dump request "
            f"path {dump_path!r}"
        )
    response = record.get("response")
    if not isinstance(response, str) or not response.strip():
        raise NucleiRunnerError("JSONL match carries no raw response to bind to the dump")
    first_line = response.splitlines()[0].strip()
    status_match = _STATUS_LINE_RE.match(first_line)
    if not status_match:
        raise NucleiRunnerError(f"JSONL match response is not HTTP-shaped: {first_line!r}")
    if int(status_match.group("status")) != parsed["status"]:
        raise NucleiRunnerError(
            "JSONL match response status disagrees with the raw response dump "
            f"({status_match.group('status')} != {parsed['status']})"
        )


def _dump_request_identity(parsed: dict) -> Tuple[str, str]:
    """``(METHOD, path?query)`` of the request that produced one dump."""
    line = str(parsed.get("request_line") or "").strip()
    parts = line.split()
    if len(parts) >= 2:
        method = parts[0].upper()
        target = parts[1]
        if "://" in target:
            split = urlsplit(target)
            return method, (split.path or "/") + (("?" + split.query) if split.query else "")
        return method, target
    split = urlsplit(str(parsed.get("target_url") or ""))
    return "", (split.path or "/") + (("?" + split.query) if split.query else "")


def bind_requests_to_dumps(artifact: dict, dumps: Sequence[tuple]) -> dict:
    """Attribute each captured response dump to the template request that sent it.

    A multi-request template decides across responses (``body_N``/``header_N``/
    ``status_code_N``), so the raw re-derivation needs the responses **in the
    template's request order**.  nuclei writes one ``rr/http/*.txt`` dump per
    request without an order marker, so the binding is done on the identity the
    gate already enumerated: ``(method, path)`` from the dump's request line.  A
    request whose path carries an unbound ``{{var}}`` is matched on its literal
    prefix (and its method).

    Fail closed: a dump that cannot be attributed uniquely raises instead of being
    assigned to a request it may not belong to.  A request with **no** dump is
    recorded in ``unobserved`` (a ``flow`` short-circuit legitimately sends fewer
    requests); its matchers then evaluate to no-match, never to a match.

    Returns ``{"bound", "unobserved", "responses", "ambiguous"}`` where
    ``responses[i]`` is the parsed dump for request ``i+1`` (or ``None``).
    """
    requests = [dict(item) for item in (artifact.get("requests") or [])]
    dumps = list(dumps or [])
    if len(dumps) > len(requests):
        raise NucleiRunnerError(
            f"the scan produced {len(dumps)} response dumps for a template that declares "
            f"{len(requests)} request(s); the extra capture cannot be attributed"
        )
    used = set()
    responses: List[Optional[dict]] = [None] * len(requests)
    bound: List[dict] = []
    unobserved: List[dict] = []
    request_positions: Dict[int, int] = {}

    def identity(parsed: dict) -> Tuple[str, str]:
        return _dump_request_identity(parsed)

    for index, request in enumerate(requests, 1):
        method = str(request.get("method") or "").upper()
        path = str(request.get("path") or "/")
        literal = path.split("{{", 1)[0] if "{{" in path else path
        exact, prefixed = [], []
        for position, (_path, _raw, parsed) in enumerate(dumps):
            if position in used:
                continue
            dump_method, dump_path = identity(parsed)
            if method and dump_method and method != dump_method:
                continue
            dump_no_query = dump_path.split("?", 1)[0]
            if dump_path == path or dump_no_query == path.split("?", 1)[0]:
                exact.append(position)
            elif literal and (dump_path.startswith(literal) or dump_no_query.startswith(literal)):
                prefixed.append(position)
            elif not literal:
                prefixed.append(position)
        candidates = exact or prefixed
        if len(candidates) > 1:
            raise NucleiRunnerError(
                f"ambiguous capture: {len(candidates)} response dumps could be the response of "
                f"request {index} ({method} {path}); refusing to attribute a matcher to the "
                "wrong response"
            )
        if not candidates:
            unobserved.append({"request": index, "method": method, "path": path,
                               "reason": "no response dump for this request (flow short-circuit "
                                         "or a lost capture); its matchers cannot match"})
            continue
        position = candidates[0]
        used.add(position)
        dump_path, raw_bytes, parsed = dumps[position]
        responses[index - 1] = parsed
        request_positions[index] = position
        bound.append({
            "request": index,
            "block": request.get("block"),
            "method": method,
            "path": path,
            "dump": str(dump_path),
            "exchange": parsed.get("exchange"),
            "dump_request": "{} {}".format(*identity(parsed)),
            "status": parsed["status"],
            "raw_sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "position": position,
        })
    return {"bound": bound, "unobserved": unobserved, "responses": responses,
            "ambiguous": [], "request_positions": request_positions}


def _extractor_text(part: str, responses: Sequence[Optional[dict]], block_last: int) -> str:
    """The response field an extractor reads (``body``/``body_N``/``header_N``/``location_N``)."""
    lowered = str(part or "body").strip().lower()
    index = block_last
    match = re.match(r"^(body|header|location|all)_(\d+)$", lowered)
    if match:
        lowered, index = match.group(1), int(match.group(2))
    if index < 1 or index > len(responses) or responses[index - 1] is None:
        return ""
    parsed = responses[index - 1] or {}
    if lowered == "body":
        return str(parsed.get("response_body") or "")
    if lowered == "header":
        return "\n".join(f"{name}: {value}" for name, value in parsed["response_headers"])
    if lowered == "all":
        return _header_block(parsed) + "\n\n" + str(parsed.get("response_body") or "")
    if lowered == "location":
        return parsed["response_header_map"].get("location") or ""
    return ""


def extract_template_variables(artifact: dict, responses: Sequence[Optional[dict]]) -> dict:
    """Resolve the template's extractor variables from the captured responses.

    Only the extractor shapes the pinned-stock gate accepted are implemented, and
    only the ones a **matcher** can read: ``regex`` (with ``part``/``group``) and
    ``kval``.  ``json``/``dsl`` extractors feed request substitution only, so they
    are reported as ``unresolved`` rather than guessed; if a matcher's DSL actually
    reads an unresolved name the caller refuses the re-derivation (fail closed).
    """
    document = artifact.get("document") or {}
    blocks = document.get("http") or []
    requests = artifact.get("requests") or []
    block_last = {}
    for index, request in enumerate(requests, 1):
        block_last[int(request.get("block") or 1)] = index
    values = {name: "" for name in (artifact.get("variable_names") or [])}
    unresolved: List[str] = []
    for block_index, block in enumerate(blocks, 1):
        if not isinstance(block, dict):
            continue
        for extractor in block.get("extractors") or []:
            if not isinstance(extractor, dict) or not extractor.get("name"):
                continue
            name = str(extractor["name"])
            kind = str(extractor.get("type") or "")
            text = _extractor_text(extractor.get("part") or "body", responses,
                                   block_last.get(block_index, len(responses)))
            if kind == "regex":
                patterns = extractor.get("regex")
                patterns = patterns if isinstance(patterns, list) else [patterns]
                for pattern in patterns:
                    if not pattern:
                        continue
                    found = re.search(str(pattern), text, re.MULTILINE)
                    if not found:
                        continue
                    group = extractor.get("group")
                    try:
                        values[name] = found.group(int(group or 0))
                    except (IndexError, ValueError):
                        values[name] = found.group(0)
                    break
            elif kind == "kval":
                keys = extractor.get("kval")
                keys = keys if isinstance(keys, list) else [keys]
                for key in keys:
                    if not key:
                        continue
                    found = re.search(rf"^{re.escape(str(key))}:\s*(.*)$", text,
                                      re.MULTILINE | re.IGNORECASE)
                    if found:
                        values[name] = found.group(1).strip()
                        break
            else:
                if name not in unresolved:
                    unresolved.append(name)
    return {"values": values, "unresolved": unresolved}


def evaluate_flow_expression(text: str, results: Dict[int, bool]) -> bool:
    """Evaluate a pinned ``flow`` (``http(1) && (http(2) || http(3))``) over blocks."""
    rendered = re.sub(r"http\((\d+)\)", lambda m: "B" + m.group(1), str(text or ""))
    tokens = re.findall(r"B\d+|&&|\|\||\(|\)", rendered)
    if not tokens:
        raise NucleiRunnerError(f"flow {text!r} has no http(N) term")
    position = [0]

    def peek():
        return tokens[position[0]] if position[0] < len(tokens) else None

    def take(expected=None):
        token = peek()
        if token is None or (expected is not None and token != expected):
            raise NucleiRunnerError(f"flow {text!r} is malformed at token {position[0]}")
        position[0] += 1
        return token

    def factor():
        token = peek()
        if token == "(":
            take("(")
            value = expression()
            take(")")
            return value
        if token is None or not token.startswith("B"):
            raise NucleiRunnerError(f"flow {text!r} is malformed at token {position[0]}")
        take()
        return bool(results.get(int(token[1:]), False))

    def term():
        value = factor()
        while peek() == "&&":
            take("&&")
            value = factor() and value
        return value

    def expression():
        value = term()
        while peek() == "||":
            take("||")
            value = term() or value
        return value

    value = expression()
    if position[0] != len(tokens):
        raise NucleiRunnerError(f"flow {text!r} has trailing tokens")
    return value


def _strip_string_literals(expression: str) -> str:
    """Remove quoted literals so a variable name inside a word is not a reference."""
    return re.sub(r"'[^']*'|\"[^\"]*\"", "''", str(expression or ""))


def evaluate_pinned_stock_document(artifact: dict, responses: Sequence[Optional[dict]]) -> dict:
    """Evaluate every ``http`` block of a pinned-stock template over its responses.

    ``responses[i]`` is the captured response of request ``i+1`` (``None`` when the
    request was not sent).  The matchers of a block are applied to **each request of
    that block** (that is what nuclei does: a block with two paths matches if either
    response satisfies it), with the full response list available to
    ``body_N``/``header_N``/``status_code_N``/``location_N``.  The block results are
    then combined by the template's ``flow`` (or by "any block matches" when the
    template has no flow).

    Nothing is invented: a block whose requests produced no captured response is
    ``False`` (no match), and a DSL matcher that reads an extractor variable the
    re-derivation could not resolve makes the evaluation refuse instead of silently
    comparing against ``""``.
    """
    document = artifact.get("document") or {}
    blocks = document.get("http") or []
    requests = artifact.get("requests") or []
    positions_by_block: Dict[int, List[int]] = {}
    for index, request in enumerate(requests, 1):
        positions_by_block.setdefault(int(request.get("block") or 1), []).append(index)
    extracted = extract_template_variables(artifact, responses)
    variables = dict(extracted["values"])
    referenced = set()
    for block in blocks:
        if not isinstance(block, dict):
            continue
        for matcher in block.get("matchers") or []:
            if not isinstance(matcher, dict) or str(matcher.get("type")) != "dsl":
                continue
            expressions = matcher.get("dsl")
            expressions = expressions if isinstance(expressions, list) else [expressions]
            for expression in expressions:
                outside_literals = _strip_string_literals(expression)
                for name in variables:
                    if re.search(rf"\b{re.escape(name)}\b", outside_literals):
                        referenced.add(name)
    undecidable = sorted(name for name in referenced
                         if name in extracted["unresolved"] or variables.get(name) == "")
    if undecidable:
        raise NucleiRunnerError(
            "the template matcher reads extractor variable(s) "
            f"{sorted(referenced)} that this raw re-derivation could not resolve "
            f"({undecidable}); refusing to decide the matcher on an empty value"
        )
    block_results: Dict[int, bool] = {}
    block_deciding: Dict[int, Optional[int]] = {}
    details: List[dict] = []
    branches: List[str] = []
    for block_index, block in enumerate(blocks, 1):
        positions = positions_by_block.get(block_index) or []
        if not isinstance(block, dict):
            block_results[block_index] = False
            details.append({"block": block_index, "matched": False,
                            "reason": "block is not a mapping"})
            continue
        per_request: List[dict] = []
        deciding = None
        for position in positions:
            base = responses[position - 1] if position <= len(responses) else None
            if base is None:
                per_request.append({"request": position, "matched": False,
                                    "reason": "no captured response for this request"})
                continue
            if not block.get("matchers"):
                # a block with no matcher is a prerequisite request (nuclei: it always
                # "matches"); only its response has to exist
                per_request.append({"request": position, "matched": True,
                                    "branch": "no-matcher", "condition": None})
                if deciding is None:
                    deciding = position
                continue
            try:
                native = evaluate_native_matchers(
                    block.get("matchers") or [],
                    status=base["status"], body=base.get("response_body") or "",
                    headers=base["response_headers"],
                    condition=str(block.get("matchers-condition") or "or"),
                    responses=list(responses), variables=variables, pinned_stock=True,
                )
            except MatcherError as exc:
                raise NucleiRunnerError(
                    f"http[{block_index}] matcher cannot be evaluated on the captured "
                    f"responses: {exc}"
                ) from exc
            per_request.append({
                "request": position, "matched": bool(native["matched"]),
                "branch": native["branch"], "condition": native["condition"],
            })
            if native["matched"] and deciding is None:
                deciding = position
        matched = any(item.get("matched") for item in per_request)
        observed = [item["request"] for item in per_request if "branch" in item]
        if deciding is None and observed:
            deciding = observed[-1]
        block_results[block_index] = bool(matched)
        block_deciding[block_index] = deciding
        branch = ",".join(
            f"req{item['request']}:{item.get('branch', 'unobserved')}" for item in per_request
        )
        branches.append(f"http{block_index}:{branch or 'no request'}")
        details.append({
            "block": block_index, "matched": bool(matched), "branch": branch,
            "requests": per_request, "deciding_request": deciding,
        })
    flow = (artifact.get("flow") or {}).get("flow")
    if flow:
        matched = evaluate_flow_expression(flow, block_results)
        combined = f"flow {flow}"
    else:
        matched = any(block_results.values()) if block_results else False
        combined = "any http block"
    return {
        "matched": bool(matched),
        "blocks": block_results,
        "deciding_request_by_block": block_deciding,
        "branch": "; ".join(branches),
        "condition": combined,
        "per_block": details,
        "variables": variables,
        "unresolved_variables": list(extracted["unresolved"]),
    }


def version_extractor_specs(artifact: dict) -> List[dict]:
    """Named ``version`` extractors declared by a pinned-stock template.

    D-093 §D2: a template's **version branch** (e.g. CVE-2024-28000 block 1
    ``Stable tag``) is version/B evidence, never ``impact_confirmed``.  The
    runner re-derives the extractor value from the captured response; this helper
    names where it came from (block/request/pattern) so the adapter can route it
    to the identity channel with its own raw reference.

    Only ``regex`` extractors whose name contains ``version`` are returned: the
    gate accepted them, and the matcher re-derivation already carries the
    resolved value under that name.  Anything else stays unavailable rather than
    being guessed.
    """
    document = artifact.get("document") or {}
    blocks = document.get("http") or []
    requests = artifact.get("requests") or []
    block_last: Dict[int, int] = {}
    for index, request in enumerate(requests, 1):
        block_last[int(request.get("block") or 1)] = index
    specs: List[dict] = []
    for block_index, block in enumerate(blocks, 1):
        if not isinstance(block, dict):
            continue
        for extractor in block.get("extractors") or []:
            if not isinstance(extractor, dict):
                continue
            name = str(extractor.get("name") or "")
            if "version" not in name.lower() or str(extractor.get("type")) != "regex":
                continue
            patterns = extractor.get("regex")
            patterns = patterns if isinstance(patterns, list) else [patterns]
            patterns = [str(item) for item in patterns if item]
            if not patterns:
                continue
            specs.append({
                "name": name,
                "block": block_index,
                "request": block_last.get(block_index),
                "patterns": patterns,
                "group": int(extractor.get("group") or 0) or 1,
                "part": str(extractor.get("part") or "body"),
            })
    return specs


class SubprocessNucleiRunner:  # pragma: no cover - never executed by the offline path
    """The **real** runner: pinned binary + pinned YAML, loopback only.

    Prepared from ``experiments/methods/nuclei/pins.txt`` but deliberately not
    used by the offline adapter.  Executing it needs a separate lab-scope
    decision (D-073: "lab execution ... requires a separate decision").

    Each call uses its own ``<workdir>/nuclei-<run>/assessment-<id>/attempt-NN``
    directory.  A process failure, a missing capture, an unreadable/malformed
    JSONL or a JSONL/raw disagreement raises :class:`NucleiRunnerError`; an old
    attempt is never read (addendum A2/A3).
    """

    is_live = True
    name = "nuclei-subprocess"
    version = NUCLEI_VERSION
    #: proxy variables that must not steer the scan away from the lab origin
    PROXY_ENV_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")

    def __init__(
        self,
        bridge=None,
        *,
        manifest: Optional[RawManifest] = None,
        repo_root: Path = REPO,
        binary: Path = Path("/home/labtest/nuclei-pinned/nuclei"),
        template_path: Path = DEFAULT_TEMPLATE_PATH,
        binary_sha256: str = BINARY_SHA256,
        template_sha256: str = TEMPLATE_SHA256,
        template_id: Optional[str] = None,
        subprocess_runner=None,
        workdir: Optional[Path] = None,
        verify_binary: bool = True,
        run_id: Optional[str] = None,
        allowed_origin: Optional[str] = None,
        timeout: float = 120,
        pinned_stock: bool = False,
    ):
        self.bridge = bridge
        self.repo_root = Path(repo_root)
        self.manifest = manifest or RawManifest("adhoc-nuclei-subprocess", repo_root=self.repo_root)
        self.binary = Path(binary)
        self.template_path = Path(template_path)
        self.binary_sha256 = binary_sha256
        self.template_sha256 = template_sha256
        #: candidate identity: defaults to the YAML file stem so the 24917 path is
        #: unchanged, but a model-authored projection names its own template id.
        self.template_id = str(template_id) if template_id else Path(self.template_path).stem
        #: verify the pinned binary sha256 before executing it (a run must not use
        #: a swapped binary); tests inject a fake binary and disable it explicitly
        self.verify_binary = bool(verify_binary)
        #: injectable for tests: ``subprocess.run`` by default, never called here
        self.subprocess_runner = subprocess_runner or subprocess.run
        self.workdir = Path(workdir) if workdir is not None else self.repo_root / "runs"
        #: run identity + the pinned lab origin (addendum A2); the attempt counter
        #: makes every retry use a fresh output directory.
        self.run_id = run_id or "adhoc"
        self.allowed_origin = allowed_origin
        self.timeout = float(timeout)
        #: which gate validates the pinned YAML: the **draft** gate by default
        #: (single read-only request), or the **pinned-stock** gate for a
        #: hash-pinned upstream template (multi-block/multi-request/flow).  The
        #: flag never widens the draft path; only a caller that already holds the
        #: D-049/D-050 pin sets it.
        self.pinned_stock = bool(pinned_stock)
        self._attempt = 0
        #: GĐ4-B (D-111 §4): the credential headers injected with ``-H`` at
        #: dispatch time (empty = no injection, the default for every template).
        #: The values live only in this list and in the argv handed to the
        #: subprocess; the recorded argv is redacted first.
        self.auth_headers: List[Tuple[str, str]] = []
        self.auth_provenance: dict = {"injected": False, "values_recorded": False}
        self.auth_values: List[str] = []
        self.auth_redaction_values: List[str] = []
        #: ``{artifact path: occurrences}`` scrubbed before the artifact is hashed.
        self.last_scrub: Dict[str, int] = {}
        #: D-093 §D1: the launch/exit/parse/match stages are separate facts; a
        #: subprocess that started is a tool call even when a later parse fails.
        self.last_attempt: dict = {
            "launched": False, "returncode": None, "stage": "not-started",
        }
        #: unparsable exchanges kept from the last run (never silently dropped)
        self.last_dump_errors: List[dict] = []

    @property
    def template_gate(self) -> str:
        return PINNED_STOCK_GATE if self.pinned_stock else DRAFT_GATE

    def argv_for(self, target_url: str, *, jsonl_out: Path, rr_dir: Path) -> List[str]:
        return build_argv(
            binary=self.binary, target_url=target_url, template_path=self.template_path,
            jsonl_out=Path(jsonl_out), rr_dir=Path(rr_dir),
            extra_headers=tuple(self.auth_headers or ()),
        )

    # -- GĐ4: credential scrub of the run's own artifacts ------------------ #
    def _scrub_artifacts(self, paths: Sequence[Path]) -> int:
        """Redact the resolved credential values out of files nuclei wrote.

        A file is rewritten only when a value occurs in it; the manifest is NOT
        consulted here (the caller reads/hashes afterwards, so the recorded sha256
        is the hash of the redacted bytes).  Returns the number of files changed.
        """
        values = [str(v) for v in (self.auth_redaction_values or []) if v]
        if not values:
            return 0
        changed = 0
        for path in paths:
            try:
                if not path.is_file():
                    continue
                raw = path.read_bytes()
            except OSError:
                continue
            text = raw.decode("utf-8", errors="replace")
            hits = sum(text.count(value) for value in values)
            if not hits:
                continue
            scrubbed = redact(text, secrets=values)
            path.write_bytes(scrubbed.encode("utf-8"))
            self.last_scrub[str(path)] = int(hits)
            changed += 1
        return changed

    def _scrub_total(self) -> int:
        return sum(self.last_scrub.values())

    # -- GĐ4-B: runtime credential injection (D-111 §4) ------------------- #
    def _recorded_argv(self, argv: Sequence[str]) -> dict:
        """The argv as it may be recorded: credential values redacted.

        ``argv_recorded`` is the redacted copy (what a report may show), and the
        ``auth`` block carries the reference (role/kind/ref_name + header names)
        plus how many values were removed.  The value is never recorded, and no
        digest of it is recorded either.
        """
        from runtime.auth_nuclei import redact_argv

        recorded, hits = redact_argv(argv, values=self.auth_values)
        return {
            "argv": recorded,
            "auth": {**dict(self.auth_provenance or {}),
                     "values_redacted": int(hits),
                     "artifact_occurrences_redacted": int(self._scrub_total()),
                     "values_recorded": False},
        }

    def bind_auth(self, cve_id: str, *, template_sha256: Optional[str] = None,
                  registry: Optional[dict] = None, secret_directory=None) -> dict:
        """Attach the lab credential this artifact is allowlisted for, if any.

        The registry (``runtime.auth_nuclei``) is keyed by ``(cve, template
        sha256)``, so only the sha-pinned artifact that was reviewed can receive a
        header.  An artifact that is **not** listed is left untouched (the normal
        case).  An artifact that **is** listed but whose credential cannot be
        resolved raises :class:`NucleiRunnerError` — the impact is never executed
        unauthenticated, which would turn a missing credential into a no-match.
        """
        from runtime.auth_nuclei import resolve_template_auth

        sha = str(template_sha256 or self.template_sha256 or "")
        decision = resolve_template_auth(
            cve_id, sha, registry=registry, secret_directory=secret_directory)
        if not decision.get("ok"):
            raise NucleiRunnerError(
                f"credential injection refused for {cve_id} ({sha[:12]}…): "
                f"{decision.get('reason')} — the impact is not run unauthenticated"
            )
        self.auth_headers = [(str(h["name"]), str(h["value"]))
                             for h in decision.get("headers") or []]
        self.auth_values = [value for _name, value in self.auth_headers]
        #: Every concrete credential value (token, header value, and — for basic —
        #: the decoded plaintext password): scrubbed from the run's own artifacts.
        self.auth_redaction_values = list(decision.get("redaction_values")
                                          or self.auth_values)
        self.auth_provenance = dict(decision.get("provenance") or {})
        return dict(self.auth_provenance)


    # -- candidate binding (D-082 F3) ------------------------------------- #
    def bind_candidate(self, *, template_path, template_sha256: str, template_id: str,
                       admission_id: Optional[str] = None,
                       pinned_stock: Optional[bool] = None) -> dict:
        """Bind this runner to one **candidate** template (its YAML + hash + id).

        D-082 F3: the runner must not stay on the 24917 defaults when the
        assessment admitted a different candidate.  Binding is a structural change
        only — the caller has already established the execution right through
        :func:`runtime.nuclei_admission.admit_draft_candidate`; nothing here
        executes anything.  The next ``run`` builds ``-t <candidate>`` and
        re-verifies the hash, so a swap after binding is refused.
        """
        if pinned_stock is not None:
            self.pinned_stock = bool(pinned_stock)
        path = Path(template_path)
        artifact = load_pinned_artifact(path, expected_sha256=template_sha256,
                                        mode=self.template_gate)
        if str(artifact["template_id"]) != str(template_id):
            raise NucleiRunnerError(
                f"candidate template id {artifact['template_id']!r} does not match the "
                f"admission record {template_id!r}"
            )
        self.template_path = path
        self.template_sha256 = str(template_sha256)
        self.template_id = str(template_id)
        binding = {
            "template_path": str(path),
            "template_sha256": self.template_sha256,
            "template_id": self.template_id,
            "request": artifact["request"],
            "matchers_condition": artifact["matchers_condition"],
            "gate": artifact.get("gate", DRAFT_GATE),
            "n_blocks": artifact.get("n_blocks", 1),
            "n_requests": artifact.get("n_requests", 1),
        }
        self.binding = {"bound_to": "candidate", "admission_id": admission_id, **binding}
        return binding

    def _candidate_artifact(self) -> dict:
        """Load the pinned candidate template and re-verify it before use."""
        try:
            artifact = load_pinned_artifact(self.template_path,
                                            expected_sha256=self.template_sha256,
                                            mode=self.template_gate)
        except MatcherError as exc:
            raise NucleiRunnerError(
                f"the pinned candidate template cannot be used: {exc}"
            ) from exc
        if str(artifact["template_id"]) != str(self.template_id):
            raise NucleiRunnerError(
                f"pinned template id {artifact['template_id']!r} does not match the bound "
                f"candidate {self.template_id!r}"
            )
        return artifact

    @staticmethod
    def assert_single_response_cross_check(artifact: dict) -> None:
        """Refuse only a pinned template whose requests cannot be told apart.

        Superseded for the multi-request case by :func:`bind_requests_to_dumps`
        (D-091 §3): a multi-block/multi-request stock template is now decided
        response-by-response, so it is no longer refused for having several
        requests.  What still cannot be cross-checked is a template that sends the
        *same* ``(method, path)`` twice: the dumps carry no order marker, so a
        matcher could be attributed to the wrong response.  That case is refused.
        """
        if artifact.get("gate") != PINNED_STOCK_GATE:
            return
        seen: Dict[Tuple[str, str], int] = {}
        for index, request in enumerate(artifact.get("requests") or [], 1):
            key = (str(request.get("method") or "").upper(), str(request.get("path") or ""))
            if key in seen:
                raise NucleiRunnerError(
                    f"the pinned template sends {key[0]} {key[1]} twice (requests "
                    f"{seen[key]} and {index}): the response dumps carry no order marker, so "
                    "a matcher could be attributed to the wrong response - refusing rather "
                    "than recording a match evaluated on the wrong response"
                )
            seen[key] = index

    def check_binary(self) -> dict:
        actual = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        if actual != self.binary_sha256:
            raise NucleiPolicyError(
                f"binary sha256 {actual[:12]}… does not match the pin {self.binary_sha256[:12]}…"
            )
        return {"path": str(self.binary), "sha256": actual}

    def _environment(self, out_dir: Path) -> dict:
        """The child environment: no proxy redirection, no inherited config.

        Proxy variables are removed and ``HOME``/``XDG_CONFIG_HOME`` point at a
        fresh directory inside the attempt, so a user-level ``nuclei`` config (or
        a ``-proxy`` entry in it) cannot silently change the destination.  The
        explicit ``-config``/``-proxy`` flags are rejected by the argv policy.
        """
        env = {
            key: value for key, value in os.environ.items()
            if key.upper() not in self.PROXY_ENV_VARS
        }
        home = Path(out_dir) / "home"
        home.mkdir(parents=True, exist_ok=True)
        env["HOME"] = str(home)
        env["XDG_CONFIG_HOME"] = str(home / ".config")
        return env

    def _attempt_dir(self, assessment_id: Optional[str]) -> Path:
        self._attempt += 1
        return (
            self.workdir
            / f"nuclei-{_safe_slug(self.run_id)}"
            / f"assessment-{_safe_slug(assessment_id)}"
            / f"attempt-{self._attempt:02d}"
        )

    def _select_raw_captures(self, rr_dir: Path, *, target_url: str,
                             template_id: str) -> List[tuple]:
        """Every raw **exchange** that belongs to this target + template.

        nuclei writes one ``rr/http/*.txt`` file per template/host; a
        multi-request template (CVE-2023-6553, CVE-2024-28000) puts several
        request/response exchanges in that file.  Each exchange becomes its own
        candidate ``(path, section_bytes, parsed, whole_bytes)`` so a matcher or
        a JSONL match is bound to the response of **its own** request (D-093 §D1).
        An unparsable exchange is kept in ``self.last_dump_errors`` rather than
        silently dropped.
        """
        http_dir = rr_dir / "http"
        files = sorted(p for p in http_dir.glob("*.txt") if p.is_file()) if http_dir.is_dir() else []
        if not files:
            raise NucleiRunnerError(
                "nuclei produced no response dump (no rr/http/*.txt capture); "
                "a missing capture is an infrastructure error, not a no-match"
            )
        target_origin = origin_of(target_url)
        candidates = []
        parse_errors = []
        dump_errors: List[dict] = []
        for path in files:
            raw_bytes = self.manifest.read_bytes(path, source=f"nuclei-live:{target_url}:rr")
            text = raw_bytes.decode("utf-8", errors="replace")
            try:
                exchanges = parse_rr_exchanges(text, template_tag=template_id)
            except NucleiRunnerError as exc:
                parse_errors.append(path)
                dump_errors.append({"dump": str(path), "exchange": None,
                                    "error": f"{type(exc).__name__}: {exc}"})
                continue
            for parsed in exchanges:
                if parsed.get("error"):
                    dump_errors.append({"dump": str(path), "exchange": parsed.get("exchange"),
                                        "error": parsed["error"]})
                    continue
                if parsed["template_tag"] != template_id:
                    continue
                if origin_of(parsed["target_url"]) != target_origin:
                    continue
                section = text[parsed["section_start"]:parsed["section_end"]].encode("utf-8")
                candidates.append((path, section, parsed, raw_bytes))
        self.last_dump_errors = list(dump_errors)
        if not candidates:
            if parse_errors and len(parse_errors) == len(files):
                names = ", ".join(str(path) for path in parse_errors)
                raise NucleiRunnerError(
                    f"the response dump(s) under {http_dir} are not parsable: {names}"
                )
            raise NucleiRunnerError(
                f"no response dump under {http_dir} matches target {target_origin!r} "
                f"and template {template_id!r}"
            )
        return candidates

    def _select_raw_capture(self, rr_dir: Path, *, target_url: str,
                            template_id: str) -> tuple:
        """Pick the one raw exchange that belongs to this target + template."""
        candidates = self._select_raw_captures(rr_dir, target_url=target_url,
                                               template_id=template_id)
        if len(candidates) > 1:
            raise NucleiRunnerError(
                f"ambiguous capture: {len(candidates)} response dumps match target "
                f"{origin_of(target_url)!r} and template {template_id!r}"
            )
        return candidates[0]


    def run(self, target_url: Optional[str] = None, template_id: Optional[str] = None,
            assessment_id: Optional[str] = None) -> dict:
        """Execute the pinned binary and annotate every failure with its stage.

        D-093 §D1: a process that **launched and ran** is a tool call even when a
        later stage fails, so :attr:`last_attempt` records
        ``launched``/``returncode``/``stage`` separately; the exception carries
        the same facts for the adapter/coordinator trace.
        """
        self.last_attempt = {"launched": False, "returncode": None, "stage": "preflight"}
        self.last_dump_errors = []
        #: per-run scrub counts (a shared runner may have scrubbed an earlier attempt)
        self.last_scrub = {}
        try:
            return self._run_impl(
                target_url=target_url, template_id=template_id, assessment_id=assessment_id,
            )
        except NucleiRunnerError as exc:
            exc.launched = bool(self.last_attempt.get("launched"))
            exc.returncode = self.last_attempt.get("returncode")
            exc.stage = self.last_attempt.get("stage")
            exc.dump_errors = list(self.last_dump_errors)
            raise
        except Exception as exc:
            # D-099: an unexpected exception in a later stage (exit/parse/matcher)
            # is still an infrastructure error, never a no-match.  Attach the same
            # attempt facts the adapter reads, so the failure record cannot claim
            # ``launched: false`` / ``stage: null`` for a process that did run.
            try:
                exc.launched = bool(self.last_attempt.get("launched"))
                exc.returncode = self.last_attempt.get("returncode")
                exc.stage = self.last_attempt.get("stage")
                exc.dump_errors = list(self.last_dump_errors)
            except Exception:  # a foreign exception type that refuses attributes
                pass
            raise

    def _run_impl(self, target_url: Optional[str] = None, template_id: Optional[str] = None,
                  assessment_id: Optional[str] = None) -> dict:
        if not target_url:
            raise NucleiRunnerError("SubprocessNucleiRunner needs a target_url")
        if self.verify_binary:
            self.check_binary()

        expected_template_id = self.template_id
        if template_id and template_id != expected_template_id:
            raise NucleiRunnerError(
                f"requested template {template_id!r} does not match the pinned template "
                f"{expected_template_id!r}"
            )

        out_dir = self._attempt_dir(assessment_id)
        if out_dir.exists():
            # Never fall back to artifacts of an earlier attempt.
            raise NucleiRunnerError(
                f"attempt output directory already exists: {out_dir}; refusing to reuse it"
            )
        jsonl_out = out_dir / "nuclei.jsonl"
        rr_dir = out_dir / "rr"
        argv = self.argv_for(target_url, jsonl_out=jsonl_out, rr_dir=rr_dir)
        policy = check_argv_policy(
            argv,
            template_sha256=self.template_sha256,
            allowed_origin=self.allowed_origin or target_url,
            auth_header_names=tuple(name for name, _ in (self.auth_headers or ())),
        )
        out_dir.mkdir(parents=True)

        try:
            completed = self.subprocess_runner(
                argv, capture_output=True, timeout=self.timeout, check=False,
                env=self._environment(out_dir),
            )
        except subprocess.TimeoutExpired as exc:
            raise NucleiRunnerError(
                f"nuclei timed out after {self.timeout:g}s; a timeout is not a no-match"
            ) from exc
        except OSError as exc:
            raise NucleiRunnerError(
                f"nuclei could not be executed ({type(exc).__name__}: {exc})"
            ) from exc

        returncode = getattr(completed, "returncode", None)
        # D-093 §D1: the process did launch and exit; that fact is recorded before
        # any parsing, so a parse failure cannot be reported as "never ran".
        self.last_attempt.update({
            "launched": True, "returncode": returncode, "stage": "exit",
        })
        if returncode != 0:
            self.last_attempt["stage"] = "exit-nonzero"
            raise NucleiRunnerError(
                f"nuclei exited with rc={returncode!r}; a failed process is not a no-match"
            )

        # --- credential scrub (D-111 §3 / GĐ4 JSON:API preflight) ---------- #
        # nuclei writes the exchanges and the JSONL line verbatim; a PHP/Drupal
        # error body can echo the whole request, so EVERY artifact this run writes
        # is scrubbed with the resolved values BEFORE it is read or hashed.
        self._scrub_artifacts([jsonl_out, *sorted(rr_dir.rglob("*"))])
        self.last_attempt["stage"] = "parse"
        records = _read_jsonl_strict(
            jsonl_out,
            manifest=self.manifest,
            source=f"nuclei-live:{target_url}:jsonl",
            label=f"nuclei-live:{target_url}",
        )
        dumps = self._select_raw_captures(
            rr_dir, target_url=target_url, template_id=expected_template_id,
        )

        matches = [record for record in records if record.get("matcher-status") is True]
        if len(matches) > 1:
            raise NucleiRunnerError(
                f"ambiguous JSONL output: {len(matches)} match records for one scan"
            )
        match = matches[0] if matches else None

        # D-082 F2: the raw-side cross-check uses the **candidate's own** matcher,
        # read from the pinned YAML that ``-t`` named, not the 24917 constants.
        # The pinned 24917 artifact keeps its Location-only re-derivation.
        multi_response = None
        version_channels: List[dict] = []
        if self.template_sha256 == TEMPLATE_SHA256:
            if len(dumps) != 1:
                raise NucleiRunnerError(
                    f"ambiguous capture: {len(dumps)} response dumps for the single-request "
                    "pinned template"
                )
            raw_path, raw_bytes, parsed, whole_bytes = dumps[0]
            if match is not None:
                _bind_jsonl_match(
                    match, target_url=target_url, template_id=expected_template_id, parsed=parsed,
                )
            dsl_pass, word_pass, matcher_branch = _matcher_conditions(parsed)
            raw_match = dsl_pass and word_pass
            needs_body = False
            matcher_condition = "and"
            matcher_source = "pinned 24917 matcher (Location DSL + header word)"
        elif self._candidate_artifact().get("gate") != PINNED_STOCK_GATE:
            # A **draft** candidate keeps the single-response cross-check it was
            # gated for (one http block, one read-only request).
            artifact = self._candidate_artifact()
            if len(dumps) != 1:
                raise NucleiRunnerError(
                    f"ambiguous capture: {len(dumps)} response dumps for a single-request draft"
                )
            raw_path, raw_bytes, parsed, whole_bytes = dumps[0]
            if match is not None:
                _bind_jsonl_match(
                    match, target_url=target_url, template_id=expected_template_id, parsed=parsed,
                )
            try:
                native = evaluate_native_matchers(
                    artifact["matchers"], status=parsed["status"],
                    body=parsed["response_body"], headers=parsed["response_headers"],
                    condition=artifact["matchers_condition"], pinned_stock=False,
                )
            except MatcherError as exc:
                raise NucleiRunnerError(
                    f"the pinned candidate matcher cannot be evaluated: {exc}"
                ) from exc
            raw_match = native["matched"]
            matcher_branch = native["branch"]
            needs_body = bool(artifact["needs_body"])
            matcher_condition = native["condition"]
            matcher_source = (
                f"pinned candidate matcher ({self.template_sha256[:12]}…, "
                f"matchers-condition={native['condition']})"
            )
        else:
            artifact = self._candidate_artifact()
            # A template that sends the same (method, path) twice cannot be mapped to
            # its dumps; anything else is decided response-by-response (D-091 §3).
            self.assert_single_response_cross_check(artifact)
            binding = bind_requests_to_dumps(
                artifact, [(path, section, parsed) for path, section, parsed, _ in dumps],
            )
            responses = binding["responses"]
            try:
                evaluated = evaluate_pinned_stock_document(artifact, responses)
            except NucleiRunnerError:
                raise
            except Exception as exc:  # a matcher bug must never look like a match
                raise NucleiRunnerError(
                    f"the pinned candidate matcher cannot be evaluated: {type(exc).__name__}: {exc}"
                ) from exc
            raw_match = evaluated["matched"]
            matcher_branch = evaluated["branch"]
            needs_body = bool(artifact["needs_body"])
            matcher_condition = evaluated["condition"]
            matcher_source = (
                f"pinned candidate matcher ({self.template_sha256[:12]}…, "
                f"{len(evaluated['blocks'])} block(s) over {len(dumps)} response(s), "
                f"{evaluated['condition']})"
            )
            positions_by_request = binding.get("request_positions") or {}
            # the deciding response: the exchange the JSONL match's own request
            # identity names (method + path), else the last captured response of a
            # matching block, else the last captured response.  D-093 §D1: a match
            # is never paired with another request's dump.
            deciding_position = None
            if match is not None:
                matched_method, matched_path = _match_request_identity(match)
                for entry in binding["bound"]:
                    entry_path = str(entry.get("path") or "")
                    if entry_path.split("?", 1)[0] != matched_path.split("?", 1)[0]:
                        continue
                    entry_method = str(entry.get("dump_request") or "").split(" ", 1)[0].upper()
                    if matched_method and entry_method and matched_method != entry_method:
                        continue
                    deciding_position = positions_by_request.get(entry["request"])
                    break
            if deciding_position is None:
                matched_blocks = [index for index, ok in (evaluated["blocks"] or {}).items() if ok]
                order = (sorted(matched_blocks) if matched_blocks
                         else sorted((evaluated["blocks"] or {}).keys()))
                for block_index in reversed(order):
                    position = (evaluated.get("deciding_request_by_block") or {}).get(block_index)
                    if position and position <= len(responses) and responses[position - 1]:
                        deciding_position = positions_by_request.get(position)
                        if deciding_position is not None:
                            break
            if deciding_position is None:
                deciding_position = next(
                    (index for index, (_p, _s, parsed_v, _w) in enumerate(dumps)
                     if parsed_v is not None), None,
                )
            if deciding_position is None:  # pragma: no cover - defensive
                raise NucleiRunnerError("the deciding response dump could not be located")
            raw_path, raw_section, parsed, whole_bytes = dumps[deciding_position]
            if match is not None:
                _bind_jsonl_match(
                    match, target_url=target_url, template_id=expected_template_id, parsed=parsed,
                )
            # D-093 §D2: the template's version branch is a separate identity/B
            # channel, never the impact claim.
            version_channels = self._version_channels(
                artifact, evaluated, dumps, positions_by_request,
                target_url=target_url,
            )
            multi_response = {
                "binding": binding["bound"],
                "unobserved": binding["unobserved"],
                "blocks": evaluated["per_block"],
                "variables": dict(evaluated["variables"]),
                "unresolved_variables": list(evaluated["unresolved_variables"]),
                "deciding_raw_sha256": hashlib.sha256(raw_section).hexdigest(),
                "deciding_exchange": parsed.get("exchange"),
                "matched": (self._matched_exchange(match, binding, positions_by_request, dumps)
                            if match is not None else None),
                "dump_errors": list(self.last_dump_errors),
            }
        self.last_attempt["stage"] = "matcher"
        # D-093 §D5: the observation's artifact is the response of **its own** request.
        # A single-exchange dump is that file; a multi-exchange dump is cut at the
        # deciding exchange, so the excerpt, the artifact ref and the hash all point
        # at the same bytes (the whole dump stays in ``fixture_files``).
        dump_path = None
        dump_sha256 = None
        deciding_block = None
        deciding_exchange = parsed.get("exchange")
        artifact_section = None
        if multi_response is not None:
            deciding_entry = next(
                (entry for entry in multi_response["binding"]
                 if entry.get("position") == deciding_position),
                {},
            )
            deciding_block = deciding_entry.get("block")
            dump_path = Path(raw_path)
            dump_sha256 = hashlib.sha256(whole_bytes).hexdigest()
            raw_section = raw_section or whole_bytes
            slice_path, slice_sha = self.exchange_slice_artifact(
                dump_path, raw_section, block=deciding_block, exchange=deciding_exchange,
                target_url=target_url,
            )
            artifact_section = f"block {deciding_block} / exchange {deciding_exchange}"
            raw_path, raw_sha256 = slice_path, slice_sha
        else:
            raw_section = whole_bytes
            raw_sha256 = hashlib.sha256(whole_bytes).hexdigest()
        matcher_status = match is not None

        # Never resolved in favour of one channel: a JSONL/raw disagreement is
        # recorded and the verifier keeps the claim Unknown (addendum A3).  The gate
        # is not disabled to make a test pass.
        evidence_inconsistent = matcher_status != raw_match
        inconsistency_reason = None
        if evidence_inconsistent:
            inconsistency_reason = (
                f"nuclei.jsonl matcher_status={matcher_status} but the raw response "
                f"evaluates to {raw_match} ({matcher_branch}); the two evidence channels "
                "disagree, so no decisive claim may rest on this observation"
            )

        if multi_response is not None:
            # A multi-request template decides over several responses, and D-093 §D5
            # (native smoke 2026-11-16) fixes WHICH response is the observation's own
            # artifact: the **deciding exchange** the JSONL match names (block N /
            # exchange M).  Its raw slice is hashed and cited, and its response leads
            # the evidence view.  The other captured responses follow it, so a flow
            # contract that reads more than one body can still be re-derived and no
            # captured exchange is dropped.  Every part keeps its own status line +
            # headers, so nothing is merged into one anonymous blob.
            parts: List[str] = []
            truncated = False
            dropped = 0
            for position, (_p, _s, response, _w) in enumerate(dumps):
                if position == deciding_position or response is None:
                    continue
                text, cut, lost = _evidence_excerpt(response, needs_body=needs_body)
                parts.append(text)
                truncated = truncated or bool(cut)
                dropped += int(lost)
            deciding_text, cut, lost = _evidence_excerpt(parsed, needs_body=needs_body)
            truncated = truncated or bool(cut)
            dropped += int(lost)
            excerpt = "\n\n".join([deciding_text, *parts])
            # the offset points into the slice artifact, not into the whole dump
            offset = raw_section.find(parsed["status_line"].encode("utf-8"))
        else:
            excerpt, truncated, dropped = _evidence_excerpt(parsed, needs_body=needs_body)
            offset = whole_bytes.find(
                parsed["status_line"].encode("utf-8"),
                int(parsed.get("section_byte_start") or 0),
            )
        excerpt = redact_fixture_text(excerpt, secrets=self.auth_redaction_values)

        declared = parsed["declared_content_length"]
        received = parsed["received_bytes"]
        response_complete = _response_complete(parsed)
        excerpt_entry = self.manifest.record_excerpt(
            raw_path, excerpt, source=f"nuclei-live:{target_url}:excerpt",
            check_id=None, assertion_id=None, artifact_sha256=raw_sha256, raw_sha256=raw_sha256,
            excerpt_offset=offset if offset >= 0 else None,
            truncated=truncated,
            windows=[],
            coverage_incomplete=truncated,
            coverage_gaps=([f"body truncated at {MAX_EVIDENCE_BODY_BYTES} bytes "
                            f"({dropped} bytes dropped)"] if truncated else []),
        )

        fixture_files = [{"path": self._ref(raw_path), "sha256": raw_sha256,
                          "bytes": len(raw_section)}]
        if dump_path is not None and dump_path != raw_path:
            # D-093 §D5: every captured dump is kept beside the deciding slice
            fixture_files.append({
                "path": self._ref(dump_path), "sha256": dump_sha256,
                "bytes": len(whole_bytes),
            })
        jsonl_sha = self.manifest.sha256(jsonl_out, source=f"nuclei-live:{target_url}:jsonl")
        fixture_files.append({
            "path": self._ref(jsonl_out), "sha256": jsonl_sha,
            "bytes": jsonl_out.stat().st_size,
        })

        return {
            "template_id": expected_template_id,
            "template_sha256": self.template_sha256,
            "binary_sha256": self.binary_sha256,
            "runner": self.name,
            "is_live": True,
            #: GĐ4-B: the recorded argv is redacted (the credential value never
            #: enters a record); the executed argv was the unredacted copy.
            **self._recorded_argv(argv),
            "policy": policy,
            "returncode": returncode,
            "attempt": self._attempt,
            "attempt_id": out_dir.name,
            "output_dir": str(out_dir),
            "matcher_status": matcher_status,
            "matcher_branch": matcher_branch,
            "matcher_source": f"nuclei -jsonl + rr/http dump (cross-checked: {matcher_source})",
            "raw_match": bool(raw_match),
            "version_channels": list(version_channels),
            "dump_errors": list(self.last_dump_errors),
            "launch": dict(self.last_attempt),
            "matcher_artifact": {
                "template_path": str(self.template_path),
                "template_sha256": self.template_sha256,
                "template_id": expected_template_id,
                "raw_match": bool(raw_match),
                "condition": matcher_condition,
            },
            "evidence_view": {
                "requires_body": bool(needs_body),
                "parts": (["status", "header", "body"] if needs_body
                          else ["status", "header"]),
                "truncated": bool(truncated),
                "body_bytes": int(received),
                "dropped_bytes": int(dropped),
                "n_responses": (len([r for r in responses if r is not None])
                                if multi_response is not None else 1),
            },
            "multi_response": multi_response,

            "evidence_source": "nuclei-live",
            "evidence_inconsistent": evidence_inconsistent,
            "evidence_inconsistency_reason": inconsistency_reason,
            "request": redact_fixture_text(parsed["request_line"],
                                          secrets=self.auth_redaction_values),
            "response_status": parsed["status"],
            "response_reason": parsed["reason"],
            "response_headers": {name: redact_fixture_text(
                                     value, secrets=self.auth_redaction_values)
                                 for name, value in parsed["response_headers"]},
            "location": (redact_fixture_text(parsed["response_header_map"].get("location"),
                                             secrets=self.auth_redaction_values)
                         if parsed["response_header_map"].get("location") else None),
            "location_origin": (origin_of(parsed["response_header_map"].get("location"))
                                if parsed["response_header_map"].get("location") else None),
            "extracted_results": [redact_fixture_text(str(v), secrets=self.auth_redaction_values)
                                  for v in (match or {}).get("extracted-results") or []],
            "response_complete": response_complete,
            "declared_content_length": declared,
            "received_bytes": received,
            "excerpt": excerpt,
            "excerpt_sha256": excerpt_entry["excerpt_sha256"],
            "excerpt_offset": offset if offset >= 0 else None,
            "raw_ref": self._ref(raw_path),
            "raw_sha256": raw_sha256,
            "raw_bytes": len(raw_section),
            "raw_dump_ref": self._ref(dump_path) if dump_path is not None else self._ref(raw_path),
            "raw_dump_sha256": dump_sha256 or raw_sha256,
            "raw_dump_bytes": len(whole_bytes),
            "deciding_exchange": deciding_exchange,
            "deciding_block": deciding_block,
            "artifact_line": redact_fixture_text(parsed["request_line"]),
            "artifact_section": artifact_section,
            "fixture_files": fixture_files,
            "target_url_recorded": target_url,
        }

    def exchange_slice_artifact(self, dump_path: Path, section: bytes, *, block,
                                exchange, target_url: Optional[str] = None) -> tuple:
        """Write the deciding exchange as its own raw artifact (D-093 §D5).

        ``nuclei`` writes every exchange of a multi-request template into **one**
        ``rr/http/*.txt`` dump.  Citing that whole dump for an observation whose
        excerpt is one exchange's response made ``artifact_sha256`` the hash of the
        readme + sink pair while the JSONL match named only the sink (native smoke
        2026-11-16).  The slice is cut from the same captured bytes, so the whole
        dump stays byte-exact and untouched; this is a derived artifact of that
        dump, never a re-sent request.
        """
        directory = Path(dump_path).parent / "exchanges"
        directory.mkdir(parents=True, exist_ok=True)
        block_label = f"block{block}" if block is not None else "blockN"
        exchange_label = f"exchange{exchange}" if exchange is not None else "exchangeN"
        out = directory / f"{Path(dump_path).stem}__{block_label}_{exchange_label}.txt"
        out.write_bytes(section)
        data = self.manifest.read_bytes(
            out, source=f"nuclei-live:{target_url or ''}:exchange-slice",
        )
        return out, hashlib.sha256(data).hexdigest()

    def _matched_exchange(self, match: dict, binding: dict, positions_by_request: dict,
                          dumps: Sequence[tuple]) -> Optional[dict]:
        """The exchange a JSONL match names (method/path/hash/artifact ref)."""
        matched_method, matched_path = _match_request_identity(match)
        for entry in binding["bound"]:
            entry_path = str(entry.get("path") or "")
            if entry_path.split("?", 1)[0] != matched_path.split("?", 1)[0]:
                continue
            entry_method = str(entry.get("dump_request") or "").split(" ", 1)[0].upper()
            if matched_method and entry_method and matched_method != entry_method:
                continue
            position = positions_by_request.get(entry["request"])
            if position is None or position >= len(dumps):
                continue
            path, section, parsed, _whole = dumps[position]
            return {
                "request": entry["request"],
                "block": entry.get("block"),
                "method": entry_method or matched_method,
                "path": entry_path,
                "matched_path": matched_path,
                "exchange": parsed.get("exchange"),
                "dump": self._ref(path),
                "raw_sha256": hashlib.sha256(section).hexdigest(),
                "status": parsed["status"],
            }
        return None

    def _version_channels(self, artifact: dict, evaluated: dict, dumps: Sequence[tuple],
                          positions_by_request: dict, *, target_url: str) -> List[dict]:
        """Route a template's version extractor to the identity/B channel (D-093 §D2).

        Only a matched block whose named ``version`` extractor produced a token is
        routed.  The record keeps its own request/exchange/regex/raw reference and
        an explicit ``interpretation`` so the worker and verifier apply the
        version contract, not the template's impact matcher.
        """
        channels: List[dict] = []
        for spec in version_extractor_specs(artifact):
            block = int(spec["block"])
            block_matched = bool((evaluated.get("blocks") or {}).get(block))
            value = (evaluated.get("variables") or {}).get(spec["name"])
            if not value:
                channels.append({
                    "name": spec["name"], "block": block, "observed": False,
                    "reason": "the template's version extractor produced no token",
                })
                continue
            if not block_matched:
                channels.append({
                    "name": spec["name"], "block": block, "observed": False,
                    "value": value,
                    "reason": "the version block did not match; the token is not evidence",
                })
                continue
            request_index = spec.get("request")
            position = positions_by_request.get(request_index)
            if position is None or position >= len(dumps):
                channels.append({
                    "name": spec["name"], "block": block, "observed": False,
                    "value": value, "reason": "the version block has no captured response",
                })
                continue
            path, section, parsed, _whole = dumps[position]
            excerpt, cut, lost = _evidence_excerpt(parsed, needs_body=True)
            # The request line is part of what was observed: it names the product
            # path (e.g. `/wp-content/plugins/litespeed-cache/readme.txt`) and lets
            # the identity token be grounded in the accepted evidence rather than
            # invented (D-093 §D2 "product binding").
            request_line = str(parsed.get("request_line") or "").strip()
            if request_line:
                excerpt = request_line + "\n\n" + excerpt
            excerpt = redact_fixture_text(excerpt, secrets=self.auth_redaction_values)
            section_hash = hashlib.sha256(section).hexdigest()
            # D-093 §D5: the version record's excerpt is this block's own response,
            # so the artifact it cites is this exchange's slice of the dump (the same
            # captured bytes, never a re-sent request).  The offset is into that slice.
            slice_path, slice_sha = self.exchange_slice_artifact(
                path, section, block=block, exchange=parsed.get("exchange"),
                target_url=target_url,
            )
            status_bytes = parsed["status_line"].encode("utf-8")
            offset = section.find(status_bytes)
            entry = self.manifest.record_excerpt(
                slice_path, excerpt, source=f"nuclei-live:{target_url}:version-excerpt",
                check_id=None, assertion_id=None, artifact_sha256=slice_sha,
                raw_sha256=slice_sha,
                excerpt_offset=offset if offset >= 0 else None,
                truncated=bool(cut), windows=[], coverage_incomplete=bool(cut),
                coverage_gaps=([f"version excerpt truncated ({lost} bytes dropped)"] if cut else []),
            )
            channels.append({
                "name": spec["name"],
                "value": str(value),
                "block": block,
                "request": request_index,
                "exchange": parsed.get("exchange"),
                "observed": True,
                "method_path": "{} {}".format(*_dump_request_identity(parsed)),
                "dump": self._ref(path),
                "artifact_ref": self._ref(slice_path),
                "artifact_sha256": slice_sha,
                "artifact_line": request_line,
                "artifact_section": f"block {block} / exchange {parsed.get('exchange')}",
                "section_sha256": section_hash,
                "excerpt": excerpt,
                "excerpt_sha256": entry["excerpt_sha256"],
                "excerpt_offset": offset if offset >= 0 else None,
                "truncated": bool(cut),
                "response_complete": _response_complete(parsed),
                "declared_content_length": parsed.get("declared_content_length"),
                "received_bytes": parsed.get("received_bytes"),
                "status": parsed["status"],
                "interpretation": {
                    "assertion": "p_version_observed",
                    "true_when": {"pattern": spec["patterns"][0], "on": "excerpt"},
                    "false_when": None,
                    "ambiguity_when": None,
                    "otherwise": "Unknown",
                    "extract": {"patterns": list(spec["patterns"]), "group": spec["group"]},
                    "version_from": "extracted",
                    "body_required": True,
                    "branch": "version",
                    "contract_ref": (
                        "template version extractor "
                        f"{spec['name']!r} (regex {spec['patterns'][0]!r}) on block "
                        f"{block}; D-092 §1 / D-093 §D2: version -> B, never impact"
                    ),
                },
            })
        return channels

    def _ref(self, path: Path) -> str:
        path = Path(path)
        try:
            return str(path.resolve().relative_to(self.repo_root.resolve()))
        except ValueError:
            return str(path)
