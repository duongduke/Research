"""Offline template-draft branch: gate for a CVE with no pinned nuclei template.

Two producers exist since D-082:

* the **runtime** path (:mod:`runtime.template_research`): a model role authors a
  YAML template + evidence contract from stored public sources;
* the **fixture** path (``config/template-drafts/*.yaml``): hand-written artifacts
  loaded only when a run passes ``--draft-fixture-dir`` explicitly.

Both go through the same gate and nothing here can grant itself execution
authority:

* :func:`gate_draft` checks schema, CVE/product, the effective request
  (read-only / unauthenticated / no exploit payload), the matcher, and the
  ``match -> assertion`` mapping, then validates the matcher against a **positive
  fixture and a control fixture**.
* A draft that fails any check stays ``pending`` with its reasons; the
  coordinator keeps running the checks it is already allowed to run.
* The control fixture only validates the template.  It is never used as target
  verdict evidence (methodology §3).

The gate output contains no predicate value, no label, no B and no prediction:
the runtime claim still goes through the worker + verifier + frozen conclusion
rule.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml

from runtime.nuclei_matchers import (
    MatcherError,
    evaluate_match,
    evaluate_native_matchers,
    request_identity,
    validate_http_artifact,
)
from runtime.yaml_safe import load_yaml_bytes

__all__ = [
    "DRAFT_CHECK_PREFIX",
    "DEFAULT_DRAFTS_DIR",
    "DraftError",
    "load_draft",
    "find_draft",
    "parse_capture",
    "evaluate_match",
    "interpret_document",
    "gate_draft",
    "evaluate_draft_for_plan",
    "draft_check_id",
    "draft_contracts_for_plan",
    "with_draft_contracts",
    "find_control_set",
    "DEFAULT_CONTROLS_DIR",
    "CONTROL_SET_SCHEMA",
    "CLAIM_ORACLE_VERSION",
    "ORACLE_REQUIRED_CONTROLS",
    "CLAIM_KINDS",
    "control_set_sha256",
    "candidate_sha256",
]

HERE = Path(__file__).resolve().parents[1]
REPO = HERE.parents[1]
DEFAULT_DRAFTS_DIR = HERE / "config" / "template-drafts"
#: The trusted validator's OWN registry (D-097 §4).  Deliberately **not**
#: ``config/template-drafts``: that directory is the *static-draft lookup* path, and
#: sharing it would let a pre-built YAML bypass the model or a fixture stand in for
#: a validated candidate.
DEFAULT_CONTROLS_DIR = HERE / "config" / "validation-controls"
DRAFT_CHECK_PREFIX = "draft_"

#: D-097 §4: the typed control-set schema and the oracle protocol id.  Both are
#: hashed into the attestation, so "which oracle judged this candidate" is not
#: something a later reader has to infer from the code.
CONTROL_SET_SCHEMA = "fusion-v2/draft-control-set-1"
CLAIM_ORACLE_VERSION = "fusion-v2/claim-oracle-d097-1"

#: Claim kinds the oracle can judge (``rq_c1.assertion_kind`` vocabulary).
CLAIM_KINDS = ("identity", "version", "state", "impact")

#: The controls each claim kind requires (D-097 §3).  ``version`` is deliberately
#: **not** a fixed-build no-match pair: it needs the *same* extractor to return the
#: correct value on the affected **and** the fixed release.
ORACLE_REQUIRED_CONTROLS = {
    "identity": ("positive", "wrong_product"),
    "version": ("affected", "fixed"),
    "state": ("positive", "negative"),
    "impact": ("positive", "decoy"),
}

#: Roles each claim kind must see in the control set (the ``version`` pair is the
#: affected/fixed release pair, never "vulnerable vs patched fingerprint").
_CONTROL_ROLE_NOTE = {
    "identity": ("positive = the correct product; wrong_product = a different product "
                 "that answers the same request (a decoy, not the patched build)"),
    "version": ("affected + fixed = two releases of the SAME product; both must yield "
                "their own correct version (the range comparison happens later, not here)"),
    "state": ("positive/negative = the deployment condition present/absent, not "
              "fixed/vulnerable"),
    "impact": ("positive = a genuine in-scope effect witness (a real capture); "
               "decoy = a generic error/403/login/incomplete response"),
}


READ_ONLY_METHODS = ("GET", "HEAD")
#: matcher types the shared evaluator (runtime/nuclei_matchers.py) supports
ALLOWED_MATCHER_TYPES = ("status", "dsl", "word", "regex")
ALLOWED_ASSERTION_KINDS = ("identity", "version", "state", "impact")
FORBIDDEN_PATH_TOKENS = (
    "..", "://", "@", "cgi-bin", "{{cmd}}", "/etc/passwd", "updatexml",
    "union select", "sleep(", "<script", "<?php", "whoami", "fl_asst_image_proxy",
)
FORBIDDEN_QUERY_KEYS = {
    "url", "uri", "path", "file", "cmd", "exec", "include", "redirect", "target",
    "host", "next", "dest", "proxy", "fl_asst_image_proxy",
}
FORBIDDEN_HEADERS = {"authorization", "cookie", "proxy-authorization"}


class DraftError(ValueError):
    """The draft cannot be parsed or evaluated (never a research result)."""


def _repo_relative(path: Path) -> str:
    path = Path(path)
    try:
        return str(path.resolve().relative_to(REPO.resolve()))
    except ValueError:
        return str(path)


def _sha256_json(value) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                           default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _contract_view(document: dict) -> dict:
    """The candidate's semantic contract *without* validation material."""
    rq = dict((document or {}).get("rq_c1") or {})
    rq.pop("controls", None)
    rq.pop("fixtures", None)
    return rq


def candidate_sha256(document: dict) -> str:
    """Hash of the model's own candidate (semantic fields only, material stripped).

    D-097 §4: the candidate/contract/request are pinned **before** any control is
    read, so the attestation can never be re-pointed at a different candidate.
    """
    view = {
        "id": (document or {}).get("id"),
        "info": (document or {}).get("info"),
        "http": (document or {}).get("http"),
        "rq_c1": _contract_view(document),
    }
    return _sha256_json(view)


def control_set_sha256(controls: dict) -> str:
    """Hash of the control-set declaration (paths, hashes, expected values)."""
    return _sha256_json(controls or {})



# --------------------------------------------------------------------------- #
# loading / capture parsing
# --------------------------------------------------------------------------- #
def load_draft(path: Path) -> dict:
    """Read one draft YAML and pin its sha256 (key-preserving loader, D-086 §1)."""
    path = Path(path)
    if not path.exists():
        raise DraftError(f"draft not found: {path}")
    raw = path.read_bytes()
    try:
        # ``yaml.safe_load`` would turn the key ``on`` into boolean ``True`` and
        # the contract would be read with a missing ``on`` (D-086 §1/R1).
        document = load_yaml_bytes(raw) or {}
    except yaml.YAMLError as exc:
        raise DraftError(f"draft {path} is not valid YAML: {exc}") from exc
    if not isinstance(document, dict):
        raise DraftError(f"draft {path} must be a YAML object")
    return {
        "path": path,
        "rel": _repo_relative(path),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "document": document,
    }


_STATUS_RE = re.compile(r"^HTTP/(?P<ver>\d\.\d)\s+(?P<status>\d{3})(?:\s+(?P<reason>.*))?$")
_RESPONSE_MARKER = "--- response ---"


def parse_capture(text: str) -> dict:
    """Parse a saved raw HTTP capture (the ``live`` adapter dump layout).

    ``status_line`` / ordered ``headers`` / ``body``; raises :class:`DraftError`
    when the capture has no parsable response.
    """
    if not isinstance(text, str) or not text.strip():
        raise DraftError("fixture capture is empty")
    block = text
    if _RESPONSE_MARKER in text:
        block = text.split(_RESPONSE_MARKER, 1)[1]
    lines = block.splitlines()
    start = None
    for index, line in enumerate(lines):
        if _STATUS_RE.match(line.strip()):
            start = index
            break
    if start is None:
        raise DraftError("fixture capture has no HTTP status line")
    status_line = lines[start].strip()
    status = int(_STATUS_RE.match(status_line).group("status"))
    headers: Dict[str, str] = {}
    ordered: List[Tuple[str, str]] = []
    index = start + 1
    while index < len(lines) and lines[index].strip():
        name, sep, value = lines[index].partition(":")
        if sep:
            name = name.strip()
            ordered.append((name, value.strip()))
            headers.setdefault(name.lower(), value.strip())
        index += 1
    body = "\n".join(lines[index + 1:]) if index < len(lines) else ""
    return {"status": status, "status_line": status_line, "headers": headers,
            "header_lines": [f"{name}: {value}" for name, value in ordered], "body": body}


def excerpt_of(capture: dict) -> str:
    """The observation excerpt shape the live adapter produces (spec D-070 §2a)."""
    return "\n".join([capture["status_line"], *capture["header_lines"], "", capture["body"]])


# --------------------------------------------------------------------------- #
# matcher DSL subset — shared with the runner (runtime/nuclei_matchers.py)
# --------------------------------------------------------------------------- #
# The safe evaluator (status / len / contains / regex over status|body|headers,
# &&/||/!) lives in ``runtime.nuclei_matchers`` so the gate and the runner can
# never drift.  ``evaluate_match`` is re-exported here because the gate, the
# fixture registry and the D-075 tests already import it from this module.
# A matcher expression this subset does not understand raises ``MatcherError``;
# the gate records that as a failure instead of ignoring it.


# --------------------------------------------------------------------------- #
# draft interpretation (mirrors the runtime contract interpreter)
# --------------------------------------------------------------------------- #
def interpret_document(document: dict, capture: dict) -> dict:
    """Apply the draft's extract/true_when/ambiguity_when to one capture."""
    rq = document.get("rq_c1") or {}
    contract = rq.get("contract") or {}
    excerpt = excerpt_of(capture)
    extracted = None
    extract = rq.get("extract")
    if extract:
        try:
            found = re.search(str(extract), excerpt, re.MULTILINE)
        except re.error as exc:
            raise DraftError(f"invalid extract regex {extract!r}: {exc}") from exc
        if found:
            extracted = found.group(1) if found.groups() else found.group(0)

    true_spec = contract.get("true_when") or {}
    ambiguity_spec = contract.get("ambiguity_when") or {}
    value = "Unknown"
    if true_spec.get("pattern"):
        target = extracted if (extracted is not None and true_spec.get("on") == "extracted") else excerpt
        if target and re.search(true_spec["pattern"], target, re.MULTILINE):
            value = "True"
    if value != "True" and ambiguity_spec.get("pattern"):
        if re.search(ambiguity_spec["pattern"], excerpt, re.MULTILINE):
            value = "Unknown"
    return {"value": value, "extracted": extracted, "excerpt": excerpt}


# --------------------------------------------------------------------------- #
# gate
# --------------------------------------------------------------------------- #
def _check(name: str, ok: bool, reason: str) -> dict:
    return {"name": name, "ok": bool(ok), "reason": reason}


def _first_http(document: dict) -> dict:
    """The single HTTP block of a draft (D-082 F1: exactly one is authorised).

    The old version silently took ``http[0]``; a second block, a ``raw`` request or
    any un-gated option then reached the binary without ever being checked.  The
    gate refuses those drafts, so a caller that builds an executable contract from
    the document may assume a single validated block here.
    """
    http = document.get("http")
    if not isinstance(http, list) or not http or not isinstance(http[0], dict):
        raise DraftError("draft has no http request block")
    if len(http) != 1:
        raise DraftError(
            f"draft declares {len(http)} http blocks; only a single read-only request is "
            "authorised, so no effective request can be derived"
        )
    return http[0]


def _resolve_fixture(spec: dict, repo_root: Path) -> Path:
    path = Path(str(spec.get("path") or ""))
    return path if path.is_absolute() else Path(repo_root) / path


def _fixture_check(document: dict, name: str, expected: str, fixture: Optional[dict],
                   repo_root: Path) -> Tuple[dict, Optional[dict]]:
    """Validate the template against one stored capture (D-082 F1).

    Both channels are evaluated on the **same** response and both must agree:

    * the template's **native** matchers (``http[0].matchers`` under
      ``matchers-condition``), i.e. what nuclei will actually decide, evaluated by
      the shared evaluator (status/word/regex/dsl, AND/OR, negative, part);
    * ``rq_c1.match``, the expression the runtime contract uses for its claim.

    A positive fixture must be ``native-match AND claim=True``; a control fixture
    must be ``native-no-match AND claim != True``.  The old gate only evaluated
    ``rq_c1.match``, so a template whose native matcher was changed to e.g. status
    599 still passed while the binary would have matched nothing.
    """
    artifact = validate_http_artifact(document)
    if not artifact["ok"]:
        return _check(
            name, False,
            "the request artifact is not gated, so no fixture can be evaluated: "
            + "; ".join(artifact["problems"]),
        ), None
    if not isinstance(fixture, dict) or not fixture.get("path"):
        return _check(name, False, f"no {expected} fixture declared (offline gate needs one)"), None
    path = _resolve_fixture(fixture, repo_root)
    if not path.is_file():
        return _check(name, False, f"fixture not found: {_repo_relative(path)}"), None
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    declared = str(fixture.get("sha256") or "")
    if declared and declared != digest:
        return _check(
            name, False,
            f"fixture sha256 does not match the declared pin ({digest[:12]}… != {declared[:12]}…)",
        ), None
    try:
        capture = parse_capture(raw.decode("utf-8", errors="replace"))
        native = evaluate_native_matchers(
            artifact["matchers"], status=capture["status"], body=capture["body"],
            headers=capture["header_lines"], condition=artifact["matchers_condition"],
        )
        matched = evaluate_match(
            ((document.get("rq_c1") or {}).get("match")),
            status=capture["status"], body=capture["body"], headers=capture["headers"],
        )
        interpreted = interpret_document(document, capture)
    except (DraftError, MatcherError) as exc:
        return _check(name, False, f"fixture could not be evaluated: {exc}"), None
    detail = {
        "path": _repo_relative(path),
        "sha256": digest,
        "expect": fixture.get("expect") or expected,
        "native_matched": native["matched"],
        "native_branch": native["branch"],
        "native_condition": native["condition"],
        "matcher_matched": matched,
        "claim_value": interpreted["value"],
        "extracted": interpreted["extracted"],
    }
    if expected == "match":
        ok = bool(native["matched"]) and interpreted["value"] == "True" and matched
        reason = ("native matcher + claim regex both match the positive capture"
                  if ok else
                  "positive fixture did not match "
                  f"(native={native['matched']} [{native['branch']}], "
                  f"declared-match={matched}, claim={interpreted['value']})")
    else:
        ok = (not native["matched"]) and interpreted["value"] != "True"
        reason = ("control capture does not match the native matcher; the template does not mis-fire"
                  if ok else
                  "control fixture matched "
                  f"(native={native['matched']} [{native['branch']}], "
                  f"declared-match={matched}, claim={interpreted['value']})")
    return _check(name, ok, reason), detail


def _control_capture(control, name: str, repo_root: Path) -> Tuple[Optional[dict], Optional[str]]:
    """Load + verify one control capture (path + pinned sha256 + effective request)."""
    if not isinstance(control, dict):
        return None, f"control {name!r} is not declared"
    if not control.get("path"):
        return None, f"control {name!r} declares no capture path"
    if not str(control.get("sha256") or "").strip():
        return None, (
            f"control {name!r} declares no sha256 pin (an unpinned capture cannot be a control)"
        )
    if not str(control.get("kind") or "").strip():
        return None, (
            f"control {name!r} declares no kind (capture | synthetic); provenance is required"
        )
    path = _resolve_fixture({"path": control.get("path")}, repo_root)
    if not path.is_file():
        return None, f"control {name!r} capture not found: {_repo_relative(path)}"
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != str(control.get("sha256")).strip():
        return None, (
            f"control {name!r} capture sha256 does not match its pin "
            f"({digest[:12]}… != {str(control.get('sha256'))[:12]}…)"
        )
    try:
        capture = parse_capture(raw.decode("utf-8", errors="replace"))
    except DraftError as exc:
        return None, f"control {name!r} capture could not be parsed: {exc}"
    return {
        "capture": capture,
        "sha256": digest,
        "rel": _repo_relative(path),
        "kind": str(control.get("kind")),
        "expect_version": (str(control.get("expect_version"))
                           if control.get("expect_version") is not None else None),
        "request": control.get("request"),
        "provenance": dict(control.get("provenance") or {}),
        "completeness": dict(control.get("completeness") or {}),
        "independent_expected": control.get("independent_expected"),
        "declared": {key: control.get(key) for key in
                     ("path", "sha256", "kind", "expect_version", "request")},
    }, None


def _request_matches_effective(declared, effective: dict) -> Tuple[bool, str]:
    """Is the control's declared request the candidate's *effective* request?

    D-097 §4: "Controls must match the effective request (method/path/query/
    headers/body)".  A capture for a different request proves nothing about this
    candidate, so a mismatch is a rejection (not a warning).
    """
    if not isinstance(declared, dict):
        return False, "the control declares no request (an unbound capture cannot validate a candidate)"
    method = str(declared.get("method") or "").upper()
    if method != str(effective.get("method") or "").upper():
        return False, (f"control request method {method!r} != candidate "
                       f"{str(effective.get('method') or '').upper()!r}")
    path = str(declared.get("path") or "")
    if path != str(effective.get("path") or ""):
        return False, f"control request path {path!r} != candidate {str(effective.get('path'))!r}"
    query = declared.get("query")
    if query not in (None, ""):
        candidate_query = ""
        if "?" in str(effective.get("path") or ""):
            candidate_query = str(effective.get("path")).split("?", 1)[1]
        if str(query).lstrip("?") != candidate_query:
            return False, (f"control request query {query!r} != candidate {candidate_query!r}")
    elif "?" in str(effective.get("path") or ""):
        return False, ("the candidate sends a query string but the control declares none; the "
                       "control was captured for a different effective request")
    declared_headers = declared.get("headers") or []
    if isinstance(declared_headers, dict):
        declared_headers = [f"{key}: {value}" for key, value in declared_headers.items()]
    normalise = lambda items: sorted(  # noqa: E731 - tiny local normaliser
        str(item).strip().replace(": ", ":", 1).lower() for item in items
    )
    if normalise(declared_headers) != normalise(effective.get("headers") or []):
        return False, (f"control request headers {list(declared_headers)} != candidate "
                       f"{list(effective.get('headers') or [])}")
    declared_body = declared.get("body")
    if declared_body not in (None, "", b"") or effective.get("body") not in (None, "", b""):
        return False, "a control with a request body is outside the read-only gate"
    return True, "control request == candidate effective request"


def _evaluate_control(document: dict, artifact: dict, loaded: dict) -> dict:
    """Native matcher + claim contract + extraction on one control capture."""
    capture = loaded["capture"]
    native = evaluate_native_matchers(
        artifact["matchers"], status=capture["status"], body=capture["body"],
        headers=capture["header_lines"], condition=artifact["matchers_condition"],
    )
    matched = evaluate_match(
        ((document.get("rq_c1") or {}).get("match")),
        status=capture["status"], body=capture["body"], headers=capture["headers"],
    )
    interpreted = interpret_document(document, capture)
    return {
        "native_matched": bool(native["matched"]),
        "native_branch": native["branch"],
        "matcher_matched": bool(matched),
        "claim_value": interpreted["value"],
        "extracted": interpreted["extracted"],
        "excerpt": interpreted["excerpt"],
    }


def _product_tokens(document: dict, case_view: Optional[dict]) -> List[str]:
    raw = [str(item).strip().lower()
           for item in ((document.get("rq_c1") or {}).get("product_tokens") or [])
           if str(item).strip()]
    case_view = case_view if isinstance(case_view, dict) else {}
    raw += [str(item).strip().lower()
            for item in (case_view.get("identity_tokens") or []) if str(item).strip()]
    product_key = str(case_view.get("product_key") or "").strip().lower()
    if product_key:
        raw.append(product_key)
    tokens: List[str] = []
    for item in raw:
        # "wordpress:wordpress" / "drupal core" also contribute their own words, so a
        # response that prints only the product name still binds.
        for part in [item] + item.replace(":", " ").replace("/", " ").replace("_", " ").split():
            part = part.strip()
            if len(part) >= 3 and part not in tokens:
                tokens.append(part)
    return tokens


def _has_product_binding(text: str, tokens: List[str]) -> bool:
    low = str(text or "").lower()
    return bool(tokens) and any(token in low for token in tokens)


def _claim_oracle(document: dict, *, artifact: dict, controls: dict,
                  repo_root: Path, case_view: Optional[dict] = None) -> dict:
    """D-097 §3 claim-type-aware judgement of one candidate.

    Each claim type is validated the way *its* claim can be validated:

    * ``identity``   — recognises the correct product on the positive control and
      does **not** claim the wrong-product decoy (product presence never implies
      the CVE);
    * ``version``    — the same extractor returns the correct version on the
      **affected and the fixed** release (the range comparison is later); a
      version match is not impact;
    * ``state``      — the condition's positive *and* negative state;
    * ``impact``     — a genuine in-scope effect witness (a real capture) and not
      on a generic failure decoy.

    No check requires "the patched build must not match" universally: that rule
    is only meaningful for a fingerprint-style identity/impact claim, and it is
    replaced here by the per-claim requirement above.
    """
    rq = document.get("rq_c1") or {}
    kind = str(rq.get("assertion_kind") or "").strip()
    expected_kind = str((controls or {}).get("claim_kind") or "").strip()
    checks: List[dict] = []
    details: Dict[str, dict] = {}
    if kind not in CLAIM_KINDS:
        checks.append(_check("controls_claim_kind", False,
                             f"assertion_kind {kind!r} is not one of {list(CLAIM_KINDS)}"))
        return {"checks": checks, "details": details, "claim_kind": kind or None}
    if expected_kind and expected_kind != kind:
        checks.append(_check(
            "controls_claim_kind", False,
            f"the control set was collected for claim kind {expected_kind!r} but the candidate "
            f"claims {kind!r}; a control for another claim type proves nothing",
        ))
        return {"checks": checks, "details": details, "claim_kind": kind}
    checks.append(_check(
        "controls_claim_kind", True,
        f"claim kind {kind!r}: " + _CONTROL_ROLE_NOTE.get(kind, ""),
    ))
    declared = (controls or {}).get("controls") or {}
    required = ORACLE_REQUIRED_CONTROLS.get(kind, ())
    missing = [name for name in required if name not in declared]
    loaded: Dict[str, dict] = {}
    problems: List[str] = []
    for name in required:
        if name in missing:
            continue
        entry, problem = _control_capture(declared.get(name), name, repo_root)
        if problem:
            problems.append(problem)
            continue
        ok_request, request_reason = _request_matches_effective(entry["request"],
                                                                artifact["request"])
        if not ok_request:
            problems.append(f"control {name!r}: {request_reason}")
            continue
        if not entry["provenance"]:
            problems.append(
                f"control {name!r} carries no provenance block (where it was collected, when, "
                "and how its expected value was established independently)"
            )
            continue
        loaded[name] = entry
    if missing:
        checks.append(_check(
            "controls_available", False,
            f"controls_unavailable: the {kind!r} claim needs {list(required)}; missing "
            f"{missing}. No capture is fabricated and the gate is not lowered.",
        ))
        return {"checks": checks, "details": details, "claim_kind": kind,
                "controls_unavailable": True}
    if problems:
        checks.append(_check("controls_available", False, "; ".join(problems)))
        return {"checks": checks, "details": details, "claim_kind": kind}
    tokens = _product_tokens(document, case_view)

    def evaluate(name: str) -> dict:
        result = _evaluate_control(document, artifact, loaded[name])
        details[name] = {
            "capture_sha256": loaded[name]["sha256"],
            "kind": loaded[name]["kind"],
            "native_matched": result["native_matched"],
            "claim_value": result["claim_value"],
            # never the raw extracted token / body: only whether it equalled the
            # independently declared expectation (D-097 §4: no control bytes out)
            "expected_version_declared": loaded[name]["expect_version"] is not None,
        }
        details[name]["version_matches_declared"] = (
            result["extracted"] is not None
            and loaded[name]["expect_version"] is not None
            and str(result["extracted"]).strip() == str(loaded[name]["expect_version"]).strip()
        )
        details[name]["product_bound"] = _has_product_binding(result["excerpt"], tokens)
        return result

    if kind == "version":
        failures = []
        for name in ("affected", "fixed"):
            result = evaluate(name)
            if not result["native_matched"]:
                failures.append(f"{name}: the native matcher does not match this release "
                                f"(branch {result['native_branch']})")
            if result["claim_value"] != "True":
                failures.append(f"{name}: the evidence contract does not assert a version on "
                                f"this release (claim={result['claim_value']})")
            if loaded[name]["expect_version"] is None:
                failures.append(f"{name}: the control declares no independently expected version")
            elif not details[name]["version_matches_declared"]:
                failures.append(
                    f"{name}: the extractor did not return the version this control declares "
                    "as its independent expectation"
                )
            if not details[name]["product_bound"]:
                failures.append(
                    f"{name}: the response carries none of the candidate/case product tokens, so "
                    "the version is not bound to this product"
                )
        checks.append(_check(
            "claim_version_extraction", not failures,
            "; ".join(failures) or
            ("the extractor returned each release's own correct version on the affected and "
             "the fixed release (values are compared against the range later; the version "
             "match is not impact)"),
        ))
    elif kind == "identity":
        positive = evaluate("positive")
        wrong = evaluate("wrong_product")
        wrong_claim = (wrong["native_matched"] and wrong["claim_value"] == "True")
        ok = (positive["native_matched"] and positive["claim_value"] == "True"
              and details["positive"]["product_bound"] and not wrong_claim)
        reasons = []
        if not (positive["native_matched"] and positive["claim_value"] == "True"):
            reasons.append("the positive control (correct product) is not recognised")
        if not details["positive"]["product_bound"]:
            reasons.append("the positive control carries no product token, so identity is unproven")
        if wrong_claim:
            reasons.append(
                "the check also fires on the wrong-product decoy: product presence is not product "
                "identity, and product presence never implies the CVE"
            )
        checks.append(_check("claim_identity", ok, "; ".join(reasons) or
                             "correct product recognised; wrong-product decoy rejected"))
    elif kind == "state":
        positive = evaluate("positive")
        negative = evaluate("negative")
        ok = (positive["native_matched"] and positive["claim_value"] == "True"
              and not (negative["native_matched"] and negative["claim_value"] == "True"))
        reasons = []
        if not (positive["native_matched"] and positive["claim_value"] == "True"):
            reasons.append("the condition-positive control is not recognised")
        if negative["native_matched"] and negative["claim_value"] == "True":
            reasons.append("the check also claims the condition-positive state on the "
                           "condition-negative control")
        checks.append(_check("claim_condition_state", ok, "; ".join(reasons) or
                             "condition positive/negative states are distinguished"))
    else:  # impact / effect
        broken = []
        for name in ("positive", "decoy"):
            if loaded[name]["kind"] != "capture":
                broken.append(
                    f"{name}: control kind {loaded[name]['kind']!r} is not a real capture; a "
                    "synthetic response cannot witness an effect (D-096 §4)"
                )
        positive = evaluate("positive")
        decoy = evaluate("decoy")
        if not (positive["native_matched"] and positive["claim_value"] == "True"):
            broken.append("the genuine effect witness is not recognised")
        if decoy["native_matched"] and decoy["claim_value"] == "True":
            broken.append("the check also claims the effect on a generic failure/incomplete decoy")
        checks.append(_check("claim_effect_witness", not broken, "; ".join(broken) or
                             "genuine in-scope effect witness; failure decoy rejected"))
    return {"checks": checks, "details": details, "claim_kind": kind}


def _attestation(document: dict, *, artifact: dict, controls: Optional[dict],
                 oracle: Optional[dict], verdict_ok: bool, repo_root: Path) -> dict:
    """The hash-bound attestation the gate returns instead of control bytes.

    It binds candidate / template projection / contract / effective request /
    control-set / oracle-protocol hashes and nothing else: no capture body, no
    section of a control, no ground truth, no expected target value.
    """
    from runtime.template_research import nuclei_template_projection  # local: no import cycle

    controls = controls if isinstance(controls, dict) else {}
    loaded_kinds = sorted({
        str(item.get("kind"))
        for item in (controls.get("controls") or {}).values()
        if isinstance(item, dict) and item.get("kind")
    })
    trusted = bool(loaded_kinds) and all(kind == "capture" for kind in loaded_kinds)
    return {
        "schema": "fusion-v2/draft-validation-attestation-1",
        "protocol": CLAIM_ORACLE_VERSION,
        "claim_kind": (oracle or {}).get("claim_kind") or str(
            (document.get("rq_c1") or {}).get("assertion_kind") or ""),
        "controls_schema": controls.get("schema") or CONTROL_SET_SCHEMA,
        "candidate_sha256": candidate_sha256(document),
        "template_sha256": hashlib.sha256(
            nuclei_template_projection(document).encode("utf-8")).hexdigest(),
        "contract_sha256": _sha256_json(_contract_view(document)),
        "request_sha256": _sha256_json(artifact.get("request") or {}),
        "control_set_sha256": control_set_sha256(controls) if controls else None,
        "control_kinds": loaded_kinds,
        "trusted": trusted,
        "scope": "attested" if trusted else "regression-only",
        "verdict_ok": bool(verdict_ok),
        "emits_control_bytes": False,
        "emits_ground_truth": False,
        "note": (
            "binds the candidate/contract/request/control-set/protocol hashes; the control "
            "bytes, labels and expected values stay inside the validator"
        ),
    }


def gate_draft(draft: dict, *, cve_id: str, knowledge=None,
               case_view: Optional[dict] = None, repo_root: Path = REPO) -> dict:
    """Run every gate check; return ``{verdict, checks, reasons, attestation, ...}``.

    ``passed`` = every check ok.  Anything else is ``pending`` with the failed
    reasons recorded; the caller must not execute the draft.

    D-097: when the draft carries a typed ``rq_c1.controls`` block the
    claim-type oracle judges it (and the legacy positive/control fixture pair is
    not used); the legacy ``rq_c1.fixtures`` path is unchanged for the static
    fixture drafts.
    """
    document = draft.get("document") or {}
    rq = document.get("rq_c1") if isinstance(document.get("rq_c1"), dict) else {}
    checks: List[dict] = []

    # 1. schema ---------------------------------------------------------
    problems = []
    for key in ("id", "info", "http", "rq_c1"):
        if key not in document:
            problems.append(f"missing top-level key {key!r}")
    if not rq:
        problems.append("rq_c1 must be an object")
    for key in ("check_id", "cve_id", "access_model", "request_class", "assertion",
                "assertion_kind", "match"):
        if not rq.get(key):
            problems.append(f"rq_c1.{key} is required")
    if rq.get("check_id") and not re.match(r"^draft_[a-z0-9_]+$", str(rq["check_id"])):
        problems.append("rq_c1.check_id must look like draft_<lowercase>")
    checks.append(_check("yaml_schema", not problems, "; ".join(problems) or "schema ok"))

    http: dict = {}
    artifact = validate_http_artifact(document)
    try:
        http = _first_http(document)
    except DraftError as exc:
        checks.append(_check("request_read_only", False, str(exc)))

    # 1b. the request artifact that will be handed to the binary ----------
    # D-082 F1: exactly one HTTP block, exactly one request, no `raw`, and no
    # option this gate does not evaluate.  Anything outside that surface is
    # refused with its own reason instead of being silently dropped.
    checks.append(_check(
        "request_artifact", artifact["ok"],
        "; ".join(artifact["problems"]) or
        (f"one http block / one request: {artifact['request']['method']} "
         f"{artifact['request']['path']} with {len(artifact['matchers'])} native matcher(s) "
         f"under matchers-condition={artifact['matchers_condition']}"),
    ))

    # 2. CVE / product ---------------------------------------------------
    cve_problems = []
    info_cve = str(((document.get("info") or {}).get("classification") or {}).get("cve-id") or "")
    doc_cve = str(rq.get("cve_id") or "").strip().upper()
    if doc_cve != str(cve_id).strip().upper():
        cve_problems.append(f"draft CVE {doc_cve!r} != assessment CVE {cve_id!r}")
    if info_cve and info_cve.strip().upper() != doc_cve:
        cve_problems.append(f"info.classification.cve-id {info_cve!r} disagrees with rq_c1.cve_id")
    tokens = [str(item).strip().lower() for item in (rq.get("product_tokens") or []) if str(item).strip()]
    if not tokens:
        cve_problems.append("rq_c1.product_tokens is empty")
    if case_view:
        haystack = " ".join(
            [str(case_view.get("product_key") or "")]
            + [str(item) for item in (case_view.get("cpe_vendor_product") or [])]
            + [str(item) for item in (case_view.get("identity_tokens") or [])]
        ).lower()
        if not any(token in haystack for token in tokens):
            cve_problems.append(f"no product token {tokens} appears in the case product view")
    checks.append(_check("cve_product", not cve_problems,
                         "; ".join(cve_problems) or "CVE and product agree"))

    # 3. request scope ---------------------------------------------------
    # Evaluated on the validated effective request (the one the binary sends),
    # not on a loosely parsed block.
    request_problems = []
    if http:
        method = str(http.get("method") or "").upper()
        if method not in READ_ONLY_METHODS:
            request_problems.append(f"method {method!r} is not read-only {READ_ONLY_METHODS}")
        if http.get("body") not in (None, "", b""):
            request_problems.append("a request body is a state change / payload")
        paths = http.get("path")
        paths = [paths] if isinstance(paths, str) else list(paths or [])
        if not paths:
            request_problems.append("no request path")
        for path in paths:
            low = str(path).lower()
            hits = [token for token in FORBIDDEN_PATH_TOKENS if token in low]
            if hits:
                request_problems.append(f"path {path!r} carries forbidden token(s) {hits}")
            if "?" in low:
                query = low.split("?", 1)[1]
                for pair in query.split("&"):
                    key = pair.split("=", 1)[0]
                    if key in FORBIDDEN_QUERY_KEYS:
                        request_problems.append(f"path {path!r} uses a dynamic query key {key!r}")
        for header in http.get("headers") or []:
            name = str(header).split(":", 1)[0].strip().lower()
            if name in FORBIDDEN_HEADERS:
                request_problems.append(f"header {name!r} adds a credential/session")
    if str(rq.get("request_class") or "").lower() != "read_only":
        request_problems.append(
            f"rq_c1.request_class {rq.get('request_class')!r} is not 'read_only'"
        )
    checks.append(_check("request_read_only", not request_problems,
                         "; ".join(request_problems) or "GET/HEAD, no body, no credential, no sink"))

    # 4. auth scope (D-067 unauthenticated) ------------------------------
    access_model = str(rq.get("access_model") or "").strip().lower()
    auth_ok = access_model.startswith("unauth")
    checks.append(_check(
        "auth_scope", auth_ok,
        "unauthenticated (D-067 scope)" if auth_ok else
        f"access model {rq.get('access_model')!r} is outside the D-067 unauthenticated scope",
    ))

    # 5. matcher ---------------------------------------------------------
    # The native matchers were structurally validated above; here the declared
    # expressions are proved evaluable by the safe subset (an expression the gate
    # cannot evaluate is a failure, never an ignored matcher).
    matcher_problems = []
    if http:
        for matcher in artifact["matchers"]:
            kind = str((matcher or {}).get("type") or "")
            if kind == "dsl":
                for expression in (matcher or {}).get("dsl") or []:
                    try:
                        evaluate_match(expression, status=200, body="", headers={})
                    except MatcherError as exc:
                        matcher_problems.append(str(exc))
        try:
            evaluate_match(rq.get("match"), status=200, body="", headers={})
        except MatcherError as exc:
            matcher_problems.append(f"rq_c1.match: {exc}")
    checks.append(_check("matcher_read_only", not matcher_problems,
                         "; ".join(matcher_problems) or "status/dsl/word/regex over the response only"))

    # 6. match -> assertion mapping (claim-type aware, D-097 §3) -----------
    mapping_problems = []
    assertion = str(rq.get("assertion") or "")
    kind = str(rq.get("assertion_kind") or "")
    conditions = (getattr(knowledge, "conditions", None) or {}) if knowledge is not None else {}
    path_conditions = {
        condition
        for path in (getattr(knowledge, "paths", None) or [])
        for condition in (path.get("all_of") or [])
    } if knowledge is not None else set()
    if kind not in ALLOWED_ASSERTION_KINDS:
        mapping_problems.append(f"assertion_kind {kind!r} is not {ALLOWED_ASSERTION_KINDS}")
    if kind == "version":
        # D-097 §3: a canonical version observation is its own channel.  It maps to
        # the mapping's ``p_version_observed`` when that predicate exists, and to
        # the generated channel when it does not — the frozen mapping is never
        # mutated, and a version channel is never an impact-path predicate (so it
        # can never set P_i=True by itself).
        from runtime.observation_goal import (
            GENERATED_VERSION_CHANNEL as _GEN_VERSION,
            VERSION_CHANNEL as _VERSION,
        )
        if assertion not in (_VERSION, _GEN_VERSION):
            mapping_problems.append(
                f"a version claim may only use {_VERSION!r} or the generated channel "
                f"{_GEN_VERSION!r}, got {assertion!r}"
            )
        elif assertion == _VERSION and knowledge is not None and assertion not in conditions:
            mapping_problems.append(
                f"assertion {assertion!r} is not a condition of the current mapping"
            )
        elif assertion == _VERSION and knowledge is not None:
            if not (conditions.get(assertion) or {}).get("observable"):
                mapping_problems.append(
                    f"{assertion!r} is declared observable:false in the mapping; a generated "
                    "check may not silently make it observable"
                )
        elif assertion == _GEN_VERSION and knowledge is not None:
            if _VERSION in conditions:
                mapping_problems.append(
                    f"the mapping declares {_VERSION!r}; a generated version check must use it "
                    f"instead of the generated channel {_GEN_VERSION!r}"
                )
        if assertion and assertion in path_conditions:
            mapping_problems.append(
                f"the version channel {assertion!r} is an impact-path predicate; a version "
                "observation must not set P_i"
            )
    elif kind == "identity":
        from runtime.observation_goal import GENERATED_IDENTITY_CHANNEL as _GEN_IDENTITY
        if knowledge is not None:
            if assertion == _GEN_IDENTITY:
                if assertion in conditions:
                    mapping_problems.append(
                        f"{_GEN_IDENTITY!r} collides with a frozen-mapping condition id"
                    )
            elif assertion not in conditions:
                mapping_problems.append(
                    f"assertion {assertion!r} is not a condition of the current mapping"
                )
            elif not (conditions.get(assertion) or {}).get("observable"):
                mapping_problems.append(
                    f"{assertion!r} is declared observable:false in the mapping; a generated "
                    "check may not silently make it observable"
                )
        if assertion and assertion in path_conditions:
            mapping_problems.append(
                f"the identity channel {assertion!r} is an impact-path predicate; identity "
                "presence must not set P_i"
            )
    elif kind in ("state", "impact") and knowledge is not None:
        if assertion not in conditions:
            mapping_problems.append(f"assertion {assertion!r} is not a condition of the current mapping")
        elif assertion not in path_conditions:
            mapping_problems.append(
                f"assertion {assertion!r} is not on any current impact path (paths.all_of)"
            )
    checks.append(_check("assertion_mapping", not mapping_problems,
                         "; ".join(mapping_problems) or
                         f"match -> {assertion} ({kind}) is a current condition/channel"))

    # 7. validation material: the D-097 claim-type oracle, or the legacy pair --
    controls = rq.get("controls") if isinstance(rq.get("controls"), dict) else {}
    fixtures = rq.get("fixtures") if isinstance(rq.get("fixtures"), dict) else {}
    oracle = None
    positive_detail: Optional[dict] = None
    control_detail: Optional[dict] = None
    if controls:
        oracle = _claim_oracle(document, artifact=artifact, controls=controls,
                               repo_root=repo_root, case_view=case_view)
        checks.extend(oracle["checks"])
    else:
        positive_check, positive_detail = _fixture_check(
            document, "fixture_positive", "match", fixtures.get("positive"), repo_root)
        control_check, control_detail = _fixture_check(
            document, "fixture_control", "no_match", fixtures.get("control"), repo_root)
        checks.extend([positive_check, control_check])

    failed = [item for item in checks if not item["ok"]]
    verdict = "passed" if not failed else "pending"
    attested = None
    if artifact.get("ok"):
        attested = _attestation(document, artifact=artifact,
                                controls=controls or None, oracle=oracle,
                                verdict_ok=not failed, repo_root=repo_root)
    return {
        "verdict": verdict,
        "checks": checks,
        "reasons": [f"{item['name']}: {item['reason']}" for item in failed],
        "uses_target_evidence": False,
        "fixtures_are_template_validation_only": True,
        "claim_kind": (oracle or {}).get("claim_kind") or kind or None,
        "oracle": {
            "protocol": CLAIM_ORACLE_VERSION,
            "claim_kind": (oracle or {}).get("claim_kind"),
            "required_controls": list(ORACLE_REQUIRED_CONTROLS.get(
                (oracle or {}).get("claim_kind") or "", ())),
            "controls_unavailable": bool((oracle or {}).get("controls_unavailable")),
        },
        "attestation": attested,
        "attested": bool(attested and attested["trusted"] and attested["verdict_ok"]),
        "controls": (oracle or {}).get("details") or {},
        "fixtures": {
            "positive": positive_detail,
            "control": control_detail,
        },
    }



# --------------------------------------------------------------------------- #
# plan helpers
# --------------------------------------------------------------------------- #
def find_draft(cve_id: str, drafts_dir: Optional[Path] = None) -> Optional[Path]:
    """The draft YAML whose ``rq_c1.cve_id`` matches (filename order, stable)."""
    directory = Path(drafts_dir) if drafts_dir is not None else DEFAULT_DRAFTS_DIR
    if not directory.is_dir():
        return None
    for path in sorted(list(directory.glob("*.yaml")) + list(directory.glob("*.yml"))):
        draft = load_draft(path)
        rq = draft["document"].get("rq_c1") or {}
        if str(rq.get("cve_id") or "").strip().upper() == str(cve_id).strip().upper():
            return path
    return None


def find_control_set(cve_id: str, controls_dir: Optional[Path] = None,
                     *, repo_root: Path = REPO) -> dict:
    """The trusted validator's typed control set for one CVE (D-097 §4).

    This reads ``config/validation-controls/<CVE>.json`` (or the directory the run
    points ``--validation-controls-dir`` at) — **never** ``config/template-drafts``
    and never the static-draft lookup.  The two inputs are separate so a
    pre-built YAML cannot stand in for a fresh candidate and a validation pass
    cannot be produced by merely placing a draft on disk.

    Returns ``{"found", "path", "sha256", "control_set"}``; an absent or invalid
    file returns ``found=False`` (the gate then reports ``controls_unavailable``).
    """
    directory = Path(controls_dir) if controls_dir is not None else DEFAULT_CONTROLS_DIR
    path = directory / f"{str(cve_id).upper()}.json"
    if not path.is_file():
        return {"found": False, "path": None, "sha256": None, "control_set": None,
                "reason": (
                    "no validation control set for this CVE in the trusted registry "
                    f"({_repo_relative(directory)}); the generated check stays pending "
                    "instead of inventing a control"
                )}
    raw = path.read_bytes()
    try:
        document = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as exc:
        return {"found": False, "path": _repo_relative(path),
                "sha256": hashlib.sha256(raw).hexdigest(), "control_set": None,
                "reason": f"the validation control set is not valid JSON: {exc}"}
    if not isinstance(document, dict):
        return {"found": False, "path": _repo_relative(path),
                "sha256": hashlib.sha256(raw).hexdigest(), "control_set": None,
                "reason": "the validation control set must be a JSON mapping"}
    declared = str(document.get("cve_id") or "").upper()
    if declared and declared != str(cve_id).upper():
        return {"found": False, "path": _repo_relative(path),
                "sha256": hashlib.sha256(raw).hexdigest(), "control_set": None,
                "reason": f"the control set is for {declared!r}, not {str(cve_id).upper()!r}"}
    document.setdefault("schema", CONTROL_SET_SCHEMA)
    document.setdefault("cve_id", str(cve_id).upper())
    return {"found": True, "path": _repo_relative(path),
            "sha256": hashlib.sha256(raw).hexdigest(), "control_set": document,
            "reason": None}


def draft_check_id(draft: dict) -> str:
    rq = (draft.get("document") or {}).get("rq_c1") or {}
    check_id = str(rq.get("check_id") or "")
    if not check_id:
        raise DraftError("draft has no rq_c1.check_id")
    return check_id


def evaluate_draft_for_plan(path: Path, *, cve_id: str, knowledge=None,
                            case_view: Optional[dict] = None,
                            repo_root: Path = REPO) -> dict:
    """Load + gate one draft for the scheduler plan (never raises on a bad draft)."""
    try:
        draft = load_draft(path)
        gate = gate_draft(draft, cve_id=cve_id, knowledge=knowledge,
                          case_view=case_view, repo_root=repo_root)
        check_id = draft_check_id(draft)
        match = str((draft["document"].get("rq_c1") or {}).get("match") or "")
        assertion = str((draft["document"].get("rq_c1") or {}).get("assertion") or "")
        kind = str((draft["document"].get("rq_c1") or {}).get("assertion_kind") or "")
    except DraftError as exc:
        return {
            "found": True,
            "path": _repo_relative(path),
            "sha256": "",
            "check_id": None,
            "gate": {"verdict": "pending", "checks": [], "reasons": [f"draft_error: {exc}"],
                     "uses_target_evidence": False},
            "match_to_assertion": {},
        }
    return {
        "found": True,
        "path": _repo_relative(path),
        "sha256": draft["sha256"],
        "template_id": str(draft["document"].get("id") or ""),
        "check_id": check_id,
        "claim_kind": gate.get("claim_kind"),
        "attested": bool(gate.get("attested")),
        "attestation": gate.get("attestation"),
        "match_to_assertion": {"match": match, "assertion": assertion, "kind": kind},
        "gate": gate,
    }


def draft_contracts_for_plan(draft: dict, *, check_id: str,
                             gate: Optional[dict] = None) -> Tuple[Dict[str, dict], Dict[str, dict]]:
    """Executable contract + probe addition for one gated draft (in memory only).

    ``gate`` is the gate result that admitted this candidate (the coordinator
    passes it).  D-097 §4: only the **specific** generated check may be treated
    as verified, and only through its attestation — a gate that passed on
    synthetic/regression controls is *not* attested, and a draft without an
    attestation is not promoted either.
    """
    document = draft.get("document") or {}
    rq = document.get("rq_c1") or {}
    http = _first_http(document)
    headers = list(http.get("headers") or [])
    paths = http.get("path")
    path = (paths[0] if isinstance(paths, list) and paths else paths) or "/"
    path = str(path).replace("{{BaseURL}}", "")
    request = {"method": str(http.get("method") or "GET").upper(), "path": path or "/",
               "headers": headers, "body": None}
    assertion = str(rq.get("assertion"))
    gate = gate if isinstance(gate, dict) else {}
    attestation = gate.get("attestation") if isinstance(gate.get("attestation"), dict) else None
    attested = bool(gate.get("attested") and attestation)
    # The D-097 attestation governs a **generated** candidate (it carries a typed
    # control set).  A legacy static fixture draft (``rq_c1.fixtures``) keeps its
    # pre-D-097 status: its positive/control pair is evaluator-curated material and
    # D-097 §4 explicitly does not re-decide the static fixture path.
    generated = bool((rq.get("controls") or {})) if isinstance(rq.get("controls"), dict) else False
    if generated:
        validation_status = "verified" if attested else "pending"
    else:
        validation_status = "verified"
    contract = {
        "assertion": assertion,
        "redirect": "evidence",
        "extract": ({"patterns": [str(rq["extract"])], "group": 1} if rq.get("extract") else None),
        "true_when": copy.deepcopy((rq.get("contract") or {}).get("true_when")),
        "false_when": None,
        "ambiguity_when": copy.deepcopy((rq.get("contract") or {}).get("ambiguity_when")),
        "version_from": "extracted" if rq.get("assertion_kind") == "version" else None,
        "otherwise": "Unknown",
        # D-086 §3 / D-097 §3: the offline validation proves the check's *shape and
        # extraction* against controls; it does not bind the observed response to
        # the case's component.  Identity for a generated check must therefore come
        # from the accepted HTTP evidence (a product token in the response) — this
        # is what makes a version observation eligible for channel B, never the
        # probe record itself.
        "identity_binding": False,
        "identity_binding_source": "http_product_token",
        "claim_kind": gate.get("claim_kind") or rq.get("assertion_kind"),
        "validation": {
            "status": validation_status,
            "source": ("trusted-control-attestation" if attested else "no-attestation"),
            "attestation_sha256": (_sha256_json(attestation) if attestation else None),
            "protocol": (attestation or {}).get("protocol"),
            "scope": (attestation or {}).get("scope"),
        },
        "validation_status": validation_status,
        "contract_ref": (
            f"{draft.get('rel')} (sha256 {draft.get('sha256')}); validated by "
            f"{(attestation or {}).get('protocol') or 'no attestation'} "
            f"[{(attestation or {}).get('scope') or 'unvalidated'}]"
        ),
    }
    addition = {
        "request": request,
        "maps_to": assertion,
        "true_when": copy.deepcopy(contract["true_when"]),
        "false_when": None,
        "ambiguity_when": copy.deepcopy(contract["ambiguity_when"]),
        "otherwise": "Unknown",
        # the interpretation data a worker needs (no label, no reference value)
        "extract": copy.deepcopy(contract["extract"]),
        "version_from": contract["version_from"],
        "claim_kind": contract["claim_kind"],
        "validation_status": validation_status,
        # no component binding: see ``identity_binding`` above (D-086 §3)
        "identity_binding": False,
        "identity_binding_source": "http_product_token",
        "validation_note": (
            "generated check: schema + scope + matcher + assertion channel + claim-type "
            f"controls; attestation {contract['validation']['attestation_sha256'] or 'none'} "
            f"({contract['validation']['scope'] or 'unvalidated'})"
        ),
        "contract_ref": contract["contract_ref"],
        "tool": {
            "name": "nuclei-draft",
            "template_id": str(document.get("id") or check_id),
            "template_sha256": str(draft.get("sha256") or ""),
            "template_rel": str(draft.get("rel") or ""),
        },
    }
    cve_id = str(rq.get("cve_id"))
    return {check_id: contract}, {cve_id: {check_id: addition}}



def with_draft_contracts(base, *, contracts: Dict[str, dict], probe_additions: Dict[str, dict],
                         meta: Optional[dict] = None):
    """Return a new runtime contracts object with the draft check merged in.

    The frozen documents are not edited: this object exists for one assessment
    only.  A check id may not silently override an existing contract.
    """
    merged_checks = dict(base or {})
    merged_additions = copy.deepcopy(dict(getattr(base, "probe_additions", None) or {}))
    body_required = copy.deepcopy(dict(getattr(base, "body_required", None) or {}))
    for check_id, contract in (contracts or {}).items():
        if check_id in merged_checks:
            raise DraftError(f"draft check {check_id!r} collides with an existing contract check")
        merged_checks[check_id] = copy.deepcopy(contract)
        body_required[check_id] = True
    for cve_id, per_cve in (probe_additions or {}).items():
        target = merged_additions.setdefault(cve_id, {})
        for check_id, spec in per_cve.items():
            if check_id in target:
                raise DraftError(
                    f"draft addition {cve_id}.{check_id} collides with an existing probe addition"
                )
            target[check_id] = copy.deepcopy(spec)
    merged_meta = dict(getattr(base, "meta", None) or {})
    if meta:
        merged_meta.update(copy.deepcopy(meta))
    # D-089: the pinned observation POST bodies survive the draft merge unchanged.
    pin_layer = copy.deepcopy(dict(getattr(base, "post_pins", None) or {}))
    pin_meta = copy.deepcopy(dict(getattr(base, "post_pins_meta", None) or {}))
    # GĐ4/D-110: the authenticated-probe layer must survive the draft merge as well.
    # This was the THIRD instance of the same class of defect (the lab fixed
    # with_nuclei_contracts / with_demo_contracts in P4, 2026-11-25): rebuilding the
    # contract object dropped `auth`, so every later check of that assessment ran
    # unauthenticated.  A model-authored draft is merged on the D-106/v2-on path, so
    # without this the auth arm would silently fail open exactly there.
    auth_layer = copy.deepcopy(dict(getattr(base, "auth", None) or {}))
    auth_meta = copy.deepcopy(dict(getattr(base, "auth_meta", None) or {}))
    try:
        return type(base)(
            merged_checks, merged_meta,
            probe_additions=merged_additions,
            body_required=body_required,
            request_overrides=copy.deepcopy(dict(getattr(base, "request_overrides", None) or {})),
            post_pins=pin_layer,
            post_pins_meta=pin_meta,
            auth=auth_layer,
            auth_meta=auth_meta,
        )
    except TypeError:  # a plain-dict base (no attribute-carrying subclass)
        merged = dict(merged_checks)
        merged.probe_additions = merged_additions  # type: ignore[attr-defined]
        merged.body_required = body_required  # type: ignore[attr-defined]
        merged.post_pins = pin_layer  # type: ignore[attr-defined]
        merged.post_pins_meta = pin_meta  # type: ignore[attr-defined]
        merged.meta = merged_meta  # type: ignore[attr-defined]
        merged.auth = auth_layer  # type: ignore[attr-defined]
        merged.auth_meta = auth_meta  # type: ignore[attr-defined]
        return merged
