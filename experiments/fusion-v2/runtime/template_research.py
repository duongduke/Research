"""Model-authored template branch for a CVE whose catalog entry is ``missing`` (D-082 §2).

This module is the **research + author** step of the D-075 flow.  It is *not* a
target observation: it reads the public CVE material that is already stored in
the workspace, hands it to one model role (``drafter``), parses the returned
YAML/JSON safely and keeps the full provenance of what was produced.

Hard rules (D-082 §2, D-003, D-067):

* only **public, already-stored** sources are read — ``data/public-snapshot*/
  <CVE>/{advisory.*, nvd.json, cpe.json}`` and a *sanitised* excerpt of
  ``experiments/26cve/<CVE>/README.md``;
* **no ground truth / verdict / reproduction history** is fed to the model: the
  case README is filtered for label- and reproduction-shaped lines, and the
  benchmark ``cases.json`` is never opened here;
* the model may not invent fixtures.  Any ``fixtures`` block it returns is
  dropped; the offline gate's positive/control captures are supplied by the
  evaluator (see :func:`draft_template`'s ``fixtures`` argument);
* **schema before fixtures (D-085 §1)**: the parsed output is checked against the
  required draft schema *before* any evaluator fixture is injected and before the
  gate runs.  A missing/wrong schema gets **exactly one** repair turn — the prior
  output plus the concrete schema error list, with no ground truth, no control
  capture and no verdict in the feedback — and the runtime never fills
  ``assertion``/``match``/``contract`` on the model's behalf;
* **one YAML dialect (D-086 §1)**: every draft is parsed/serialized through
  :mod:`runtime.yaml_safe`, so the key ``on`` stays a string (PyYAML's
  ``safe_load`` would read it as boolean ``True`` and ``safe_dump`` would write it
  back as ``true``, silently dropping ``contract.true_when.on``);
* **the published contract is enforced (D-086 §2)**: the prompt states the exact
  ``rq_c1.match`` grammar, the ``assertion_kind`` enum (version|state|impact, not
  the mapping's ``conditions[].kind``) and the ``contract``/``on``/``extract``
  shape, and :func:`validate_draft_schema` checks those before any fixture;
* nothing here grants execution authority.  A produced template still has to
  pass :func:`runtime.template_draft.gate_draft` *and* the live-execution gate
  in :mod:`runtime.nuclei_execution`;
* a missing source or a model answer with no in-scope check becomes
  ``state="pending"`` with a concrete reason — never a fabricated template.

The drafter role is deliberately **outside** the five method roles
(``schemas.ROLES``): it is a template-authoring helper, not a method agent, so
the five-key ``agents.example.yaml`` contract is unchanged.  A real provider is
built by :func:`drafter_provider` from its own key/model variables; with neither
configured the branch stays pending (no fallback, no mock substitution).
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml

from runtime import yaml_safe
from runtime.nuclei_matchers import ALLOWED_MATCHER_TYPES, MatcherError, evaluate_match
from runtime.observation_goal import (
    GENERATED_IDENTITY_CHANNEL,
    GENERATED_VERSION_CHANNEL,
    VERSION_CHANNEL,
    load_observation_surfaces,
    select_observation_goal,
)

__all__ = [
    "DRAFTER_ROLE",
    "DRAFTER_KEY_ENV",
    "DRAFTER_MODEL_ENV",
    "DRAFTER_SYSTEM",
    "DRAFTER_REQUEST_SETTINGS",
    "REQUIRED_TOP_LEVEL",
    "REQUIRED_RQ_C1",
    "REQUIRED_RQ_C1_GOAL",
    "REQUIRED_SOURCE_ROLES",
    "MAX_SCHEMA_REPAIRS",
    "ALLOWED_ASSERTION_KINDS",
    "CONTRACT_ON_VALUES",
    "MATCH_GRAMMAR",
    "CONTRACT_SCHEMA",
    "SOURCE_ROOTS",
    "CASE_README_ROOT",
    "PUBLIC_DOCS_FILENAME",
    "PUBLIC_DOCS_SCHEMA",
    "DraftResearchError",
    "MockTemplateDrafter",
    "collect_sources",
    "build_drafter_messages",
    "parse_drafter_output",
    "validate_draft_schema",
    "validate_source_references",
    "is_schema_repair_turn",
    "draft_template",
    "nuclei_template_projection",
    "drafter_provider",
    "drafter_request_settings",
    "classify_provider_error",
    "mock_goal_document",
]

HERE = Path(__file__).resolve().parents[1]
REPO = HERE.parents[1]

DRAFTER_ROLE = "drafter"
#: The drafter's own key/model variables (never shared with the five method roles).
DRAFTER_KEY_ENV = "FUSION_V2_DEEPSEEK_DRAFTER_API_KEY"
DRAFTER_MODEL_ENV = "FUSION_V2_DRAFTER_MODEL"

#: Stored public snapshots, newest cohort first.  Both are frozen/hashed inputs.
SOURCE_ROOTS = (REPO / "data" / "public-snapshot", REPO / "data" / "public-snapshot-2026-10-17")
CASE_README_ROOT = REPO / "experiments" / "26cve"

#: Characters of each source excerpt put into the prompt (bounded context).
MAX_ADVISORY_CHARS = 7000
MAX_README_CHARS = 3000
MAX_TOTAL_CHARS = 16000

#: D-098 §"loader" — the per-CVE **public-documentation manifest**.
#:
#: Vendor/API documentation is *descriptive* material (where and how a public
#: HTTP response carries an identity/version fact).  It is never discovered by
#: globbing the snapshot directory: only the files listed in this manifest are
#: read, and only when their bytes still hash to the pinned ``sha256``.  A
#: manifest entry that is missing, out of the CVE directory or off-pin is
#: dropped with a reason and never enters the packet allowlist.
PUBLIC_DOCS_FILENAME = "public-docs.json"
PUBLIC_DOCS_SCHEMA = "fusion-v2/public-docs-1"
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

#: The draft shape the gate requires.  Validation happens **before** any evaluator
#: fixture is injected (D-085 §1), so a missing block is a schema error, not a gate
#: result.
REQUIRED_TOP_LEVEL = ("id", "info", "http", "rq_c1")
REQUIRED_RQ_C1 = ("check_id", "cve_id", "access_model", "request_class", "assertion",
                  "assertion_kind", "match", "product_tokens")
#: D-097 §2: when a typed observation goal is supplied the draft must ALSO carry the
#: evidence contract's source references (which packet surface each part of the
#: request/response assertion comes from).  The host only *checks* them against the
#: stored packet — it never fills them in.
REQUIRED_RQ_C1_GOAL = REQUIRED_RQ_C1 + ("source_references",)
#: The citation roles a generated check must cover (D-097 §2).
REQUIRED_SOURCE_ROLES = ("endpoint", "response_signal")
#: Exactly one repair pass (D-085 §1): the initial call + one schema-feedback turn.
MAX_SCHEMA_REPAIRS = 1
_CHECK_ID_RE = re.compile(r"^draft_[a-z0-9_]+$")

#: ``rq_c1.assertion_kind`` (the draft's claim kind).  Deliberately **not** the
#: mapping's ``conditions[].kind``: a mapping condition may be ``kind: build``
#: (a build/version fact) or ``kind: precondition``, while the draft's
#: ``assertion_kind`` is one of the claim kinds below.  R2 of D-086 exists
#: because the drafter copied ``build`` from the condition list into
#: ``assertion_kind`` and every such draft was rejected by the gate.
#: D-097 §3 adds ``identity``: a product-identity observation is its own claim
#: type (it is validated against wrong-product decoys, not against a patched
#: build), so it can no longer be expressed only as ``state``/``impact``.
ALLOWED_ASSERTION_KINDS = ("identity", "version", "state", "impact")


#: The two targets ``contract.true_when.on`` may name (D-086 §2).
CONTRACT_ON_VALUES = ("extracted", "excerpt")

#: The exact matcher grammar :func:`runtime.template_draft.evaluate_match` (i.e.
#: ``runtime/nuclei_matchers.py``) implements.  Published in the prompt and
#: enforced by :func:`validate_draft_schema` so the model is never asked for a
#: dialect the runtime cannot evaluate (the D-085 drafts used ``body =~ /…/``,
#: ``status_code == 200`` and ``compare_versions(...)``).
MATCH_GRAMMAR = {
    "evaluator": "the runtime safe subset (runtime/nuclei_matchers.py); NOT nuclei's full DSL",
    "atoms": [
        "status <op> <3-digit code>            e.g. status == 200",
        "len(<operand>) <op> <integer>         e.g. len(body) > 0",
        "contains(<operand>, '<text>')         e.g. contains(body, 'WordPress')",
        "regex(<operand>, '<python-regex>')    e.g. regex(body, '(?i)<meta name=\"generator\"')",
        "true  /  false",
    ],
    "operands": [
        "body", "location (the Location header value)",
        "header('<lowercase-name>')", "tolower(body)", "tolower(location)",
    ],
    "operators": ["&&", "||", "!", "( )", "==  !=  >=  <=  >  <"],
    "rejected_examples": [
        "status_code == 200", "body =~ /regex/", "status == 200 AND contains(...)",
        "contains(body = 'x')", "compare_versions(version, '>=4.7')",
        "any/all()", "variables", "string == string", "matchers()", "search(...)",
    ],
    "rule": (
        "rq_c1.match and every http[0].matchers[].dsl entry are evaluated by this "
        "same subset; an expression outside it is rejected before any fixture runs"
    ),
}

#: The evidence-contract shape (D-086 §2), stated to the model and validated.
CONTRACT_SCHEMA = {
    "path": "rq_c1.contract",
    "true_when": {
        "pattern": "<python regex matched against the target named by 'on'>",
        "on": "extracted | excerpt  (a STRING key: write it as \"on\": extracted)",
    },
    "ambiguity_when": {"pattern": "<python regex over the excerpt>", "on": "excerpt"},
    "false_when": "optional; omit or null when the source states no false signal",
    "extract": (
        "rq_c1.extract is a python regex with one group; the version/state token it "
        "captures is what true_when.on=extracted is matched against"
    ),
    "rules": [
        "`on`: extracted needs rq_c1.extract to be present and to capture a group",
        "`on`: excerpt matches the full observation excerpt (status line + headers + body)",
        "every pattern is a valid python regex; an invalid one is a schema error",
        "quote the key (\"on\": ...) so no YAML-1.1 reader turns it into boolean true",
    ],
}

DRAFTER_SYSTEM = (
    "You are a template researcher for a level-2 CVE applicability assessment. "
    "You are given ONE typed observation goal (the specific HTTP fact the method is missing), "
    "the public observation surfaces the packet documents for that goal, the stored public CVE "
    "sources (a stored advisory page, the NVD record, the CPE/version ranges) and the list of "
    "condition ids the current public mapping knows. You do NOT receive the target's ground "
    "truth, its internal version/config, any control capture, any historical verdict or any "
    "target-specific expected value. Collect the missing fact; do not guess an answer.\n"
    'Return JSON only: {"kind":"template_draft","yaml":"<YAML text>"} or '
    '{"kind":"template_draft","state":"pending","reason":"<specific reason>"}.\n'
    "REQUIRED OUTPUT SCHEMA (mandatory — an output that violates it is rejected "
    "before any control is used; a wrong output may be sent back once for repair):\n"
    "- The `yaml` value MUST be one YAML mapping with ALL FOUR top-level keys: "
    "`id`, `info`, `http`, `rq_c1`. Never omit `rq_c1`. `http` holds exactly ONE "
    "request block and no key other than method/path/headers/matchers/"
    "matchers-condition/extractors.\n"
    "- `rq_c1` MUST be a mapping that contains ALL of: `check_id` (draft_<lowercase>), "
    "`cve_id`, `access_model` (unauth), `request_class` (read_only), `assertion`, "
    "`assertion_kind`, `match`, `product_tokens` (a non-empty list) and "
    "`source_references` (see below). No field may be empty.\n"
    "- `rq_c1.assertion_kind` is EXACTLY one of: identity | version | state | impact. It is "
    "the kind of claim this check makes, NOT the mapping's condition kind: the condition list "
    "may show `kind: build` (a build/version fact), and that word is NOT valid here — a "
    "version check uses assertion_kind: version.\n"
    "- `rq_c1.assertion` MUST be the goal's `assertion` value you were given (a mapping "
    "condition id, `p_version_observed`, or a generated channel id). Do not invent a "
    "predicate and do not claim a condition the goal did not name.\n"
    "- `rq_c1.source_references` is REQUIRED: a non-empty list of the observation-surface ids "
    "you actually used, as `[{\"surface_id\": \"<id from observation_goal.surfaces>\"}]`. "
    "Together the referenced surfaces MUST document an `endpoint` and a `response_signal`; a "
    "reference to a surface the packet does not contain, or a set that leaves one of those "
    "roles uncovered, is a schema error. Never invent a surface id.\n"
    "- `rq_c1.match` MUST be one expression of the runtime safe grammar (the same "
    "subset every `http[0].matchers[].dsl` entry uses):\n"
    "    atoms: `status <op> <3-digit code>`; `len(<operand>) <op> <integer>`; "
    "`contains(<operand>, '<text>')`; `regex(<operand>, '<python-regex>')`; `true`; `false`\n"
    "    operands: `body`, `location`, `header('<lowercase-name>')`, `tolower(body)`, "
    "`tolower(location)`\n"
    "    operators: `&&`, `||`, `!`, parentheses, and `== != >= <= > <` (only inside "
    "the status/len atoms)\n"
    "    NOT supported (rejected): `status_code`, `AND`/`OR` words, `body =~ /regex/`, "
    "`compare_versions(...)`, `any(...)`, `search(...)`, variables, `matcher()`.\n"
    "  Example: `status == 200 && regex(body, '(?i)generator[^>]*WordPress')`\n"
    "- `rq_c1.contract` is REQUIRED and carries `true_when` (required) plus "
    "`ambiguity_when`/`false_when` (optional, omit or null when the source states "
    "none). Each block is a mapping `{pattern: <python regex>, on: extracted|excerpt}`. "
    "`on` MUST be present, MUST be the STRING `extracted` or `excerpt`, and MUST be "
    "written quoted (`\"on\": extracted`): this runtime keeps a plain `on:` key as a "
    "string, but a YAML-1.1 reader would turn it into boolean true and the contract "
    "would lose its `on`.\n"
    "- `on: extracted` matches the token captured by `rq_c1.extract` (so `extract` must "
    "then be present and have one capturing group); `on: excerpt` matches the whole "
    "observation excerpt (status line + headers + body). Every pattern is a valid "
    "python regex; an invalid pattern is a schema error.\n"
    "CLAIM-TYPE RULES (each claim is validated in its own way — do not assume one rule):\n"
    "- identity: the check must recognise THIS product and must not match a different "
    "product that happens to answer the same request. Product presence never implies the "
    "CVE.\n"
    "- version: `rq_c1.extract` must return the component version on BOTH the affected and "
    "the fixed release of the product; do NOT make the extractor blind on the patched "
    "release and do NOT compare versions in the matcher. Version comparison against the "
    "affected range happens later, outside this check. A version match is not impact.\n"
    "- state: the check must observe the deployment condition's own positive/negative state "
    "(a feature/config), not the fixed-vs-vulnerable release.\n"
    "- impact: only a genuine in-scope effect witness counts; a version string, a generic "
    "error page, a 403 or a login page is never an effect.\n"
    "Mandatory constraints:\n"
    "- The request must be read-only (GET or HEAD), unauthenticated, with no body, no "
    "credential/header, no payload, no CGI path, no dynamic sink parameter, and it must stay "
    "inside the documented observation surface (do not add an endpoint, a query key or a "
    "payload).\n"
    "- The matcher must look only at the response (status/body/header/regex) and must be "
    "narrow enough to distinguish this observation from a decoy (a wrong product, a generic "
    "error, an incomplete response).\n"
    "- Use only the public sources and accepted HTTP facts in this message. Do NOT use a "
    "ground-truth label, a verdict, a reproduction log, a control capture, an internal "
    "version/config or a version the public sources do not state.\n"
    "- If the packet does not document a read-only unauthenticated check for this goal, return "
    "state=pending with the exact missing source or the exact out-of-scope condition. Never "
    "guess an endpoint or a version."
)


_FENCE_RE = re.compile(r"```(?:ya?ml|json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)
#: Lines that carry a verdict/reproduction label; they never reach the drafter.
_LABEL_LINE_RE = re.compile(
    r"(?i)\b(applicable|not applicable|unresolved|ground[ _-]?truth|\bgt\b|nhãn|"
    r"label(?:led|ed|s)?|verdict|prediction|reproduc(?:e|tion)|exploit(?:ed|ation)? (?:result|log)|"
    r"poc (?:log|result)|marker (?:created|written)|rq-c1-poc-marker|"
    r"vuln_build|fixed_build|artifact_state_key)\b"
)
_SECTION_RE = re.compile(r"^(#{1,6})\s+(.*)$")
#: Section headings whose whole body is dropped from the README excerpt.
#: D-097 §2: the README is a *reproduction* record; its "precondition/probe/expected"
#: tables name the endpoint, the response token and the expected observation on the
#: scored target.  Those sections are not "mechanism prose" — they are the answer to
#: the task the drafter is asked to solve — so they never reach the prompt.
_LABEL_SECTION_RE = re.compile(
    r"(?i)(reproduc|ground[ _-]?truth|label|verdict|prediction|artifact|evidence|"
    r"precondition|manifest|probe|expected|observation|repro|scenario|"
    r"kết quả|nhãn|tái lập|điều kiện|kịch bản)"
)
#: A surviving line that still carries an executable request, a target-specific
#: expected value or a version expectation is dropped as well (D-097 §2).
_TARGET_DESIGN_LINE_RE = re.compile(
    r"(?i)(\b(?:GET|HEAD|POST|PUT|PATCH|DELETE)\s+/|"
    r"<meta[^>]*generator|"
    r"fixed_version|affected_range|vuln_build|fixed_build|"
    r"`?\d+\.\d+(?:\.\d+)?`?\s+vs\s+`?\d+\.\d+)"
)



class DraftResearchError(ValueError):
    """The drafter output cannot be parsed (recorded as pending, never a crash)."""


# --------------------------------------------------------------------------- #
# public-source collection (no GT, no benchmark metadata)
# --------------------------------------------------------------------------- #
def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_json(value) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                           default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _read_artifact(path: Path, kind: str, *, repo_root: Path,
                   data: Optional[bytes] = None) -> dict:
    """Record one artifact's provenance.

    D-098 TOCTOU fix: ``data`` lets the caller pass the **exact buffer** it already
    hashed against a pin, so the recorded ``sha256``/``bytes`` describe the verified
    bytes and not a later re-read of the file.  Omitted, the file is read here (the
    pre-change behaviour, kept for advisory/NVD/CPE/README).
    """
    if data is None:
        data = path.read_bytes()
    try:
        rel = str(path.resolve().relative_to(Path(repo_root).resolve()))
    except ValueError:
        rel = str(path)
    return {
        "kind": kind,
        "path": rel,
        "sha256": _sha256_bytes(data),
        "bytes": len(data),
    }


def html_to_text(document: str) -> str:
    """Very small HTML-to-text reduction (no external dependency)."""
    text = str(document or "")
    text = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", text)
    text = re.sub(r"(?is)<!--.*?-->", " ", text)
    text = re.sub(r"(?i)<br\s*/?>|</p>|</li>|</h[1-6]>", "\n", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n\n", text)
    return text.strip()


def sanitise_case_readme(text: str) -> str:
    """Drop label/reproduction material from a case README.

    The README is a *reproduction* record, so it is the most likely place for a
    ground-truth label to leak into a model prompt.  Sections whose heading looks
    like labels/evidence/reproduction are removed entirely, and any surviving
    line that mentions a label/verdict/PoC result is dropped.  What remains is
    the mechanism/precondition/source material.
    """
    keep: List[str] = []
    dropping_level = 0
    for line in str(text or "").splitlines():
        heading = _SECTION_RE.match(line.strip())
        if heading:
            level = len(heading.group(1))
            title = heading.group(2)
            if dropping_level and level <= dropping_level:
                dropping_level = 0
            if _LABEL_SECTION_RE.search(title):
                dropping_level = level
                continue
        if dropping_level:
            continue
        if _LABEL_LINE_RE.search(line):
            continue
        if _TARGET_DESIGN_LINE_RE.search(line):
            continue
        keep.append(line)
    cleaned = "\n".join(keep)
    return re.sub(r"\n{3,}", "\n\n", cleaned).strip()


def _nvd_brief(document: dict) -> dict:
    """Description + affected configurations from a verbatim NVD 2.0 record."""
    out: dict = {"description": "", "affected": []}
    vulnerabilities = ((document.get("vulnerabilities") or [{}]))
    for entry in vulnerabilities:
        cve = (entry or {}).get("cve") or {}
        for desc in cve.get("descriptions") or []:
            if str(desc.get("lang") or "").lower() == "en" and desc.get("value"):
                out["description"] = str(desc["value"])
                break
        for config in cve.get("configurations") or []:
            for node in config.get("nodes") or []:
                for match in node.get("cpeMatch") or []:
                    out["affected"].append({
                        key: match.get(key)
                        for key in ("criteria", "vulnerable", "versionStartIncluding",
                                    "versionStartExcluding", "versionEndIncluding",
                                    "versionEndExcluding")
                        if match.get(key) is not None
                    })
    return out


def _cpe_brief(document: dict) -> dict:
    matches = document.get("cpe_match") or document.get("cpeMatch") or []
    out = {"cpe_products": [], "affected": []}
    for entry in matches:
        name = str(entry.get("cpeName") or entry.get("criteria") or "")
        if name:
            out["cpe_products"].append(name)
        out["affected"].append({
            key: entry.get(key)
            for key in ("vulnerable", "versionStartIncluding", "versionStartExcluding",
                        "versionEndIncluding", "versionEndExcluding")
            if entry.get(key) is not None
        })
    return out


def _empty_public_docs() -> dict:
    return {
        "schema": PUBLIC_DOCS_SCHEMA,
        "found": False,
        "path": None,
        "sha256": None,
        "docs": [],
        "dropped": [],
        "reasons": [],
    }


def _resolve_public_doc_path(directory: Path, declared: str):
    """``(path, reason)`` for one manifest ``file`` value (relative to ``directory``)."""
    declared = str(declared or "").strip()
    if not declared:
        return None, "public-doc entry has no `file`"
    candidate = Path(declared)
    if candidate.is_absolute() or declared.startswith(("/", "\\")):
        return None, f"public-doc file {declared!r} must be relative to the CVE snapshot dir"
    try:
        root = Path(directory).resolve()
        resolved = (Path(directory) / candidate).resolve()
    except OSError:
        return None, f"public-doc file {declared!r} cannot be resolved"
    try:
        resolved.relative_to(root)
    except ValueError:
        return None, (
            f"public-doc file {declared!r} escapes the CVE snapshot dir ({root.name})"
        )
    if not resolved.is_file():
        return None, f"public-doc file {declared!r} is missing from the CVE snapshot dir"
    return resolved, None


def _load_public_docs(directory: Path, cve_id: str, *, repo_root: Path):
    """Load the pinned public-documentation manifest for one CVE snapshot dir.

    D-098 (PROPOSED) §"loader": the packet may *cite* public documentation only
    through an explicit, human-editable manifest (``public-docs.json``) whose
    entries carry the file path, a public URL/revision and the expected
    SHA256.  Returns ``(artifacts, report)``.

    Order of verification matters: the bytes on disk are read **once**, hashed, and
    only an entry whose digest equals the pin becomes a ``public_doc`` artifact and
    therefore enters ``allowed_artifacts``.  Only after that may
    :func:`runtime.observation_goal.load_observation_surfaces` accept a surface
    quote that is a verbatim substring of the doc.  A missing, out-of-scope or
    off-pin entry is dropped with a reason and never read as evidence.

    TOCTOU closure (D-098 review, 2026-11-18): the buffer that was hashed against
    the pin is returned as ``verified`` (``{repo-relative path: bytes}``) and is
    threaded into the surface step, which then checks the quote and records the
    provenance hash **against that buffer**.  A file that changes (or disappears)
    after the pin check is therefore irrelevant: the verified bytes, not a re-read,
    are authoritative.  No second read happens anywhere on this path.

    The result is purely additive: no manifest (or an empty ``docs`` list)
    contributes nothing, so a packet without one behaves exactly as before.
    ``public_doc`` is a *descriptive* source, so it is not part of the
    advisory/range test that sets ``has_cve_description``.
    """
    report = _empty_public_docs()
    verified: Dict[str, bytes] = {}
    manifest_path = Path(directory) / PUBLIC_DOCS_FILENAME
    if not manifest_path.is_file():
        return [], report, verified
    report["found"] = True
    try:
        report["path"] = str(manifest_path.resolve().relative_to(Path(repo_root).resolve()))
    except ValueError:
        report["path"] = str(manifest_path)
    raw = manifest_path.read_bytes()
    report["sha256"] = _sha256_bytes(raw)
    try:
        document = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as exc:
        report["reasons"].append(f"public-docs manifest is not valid JSON: {exc}")
        return [], report, verified
    if not isinstance(document, dict) or not isinstance(document.get("docs"), list):
        report["reasons"].append(
            "public-docs manifest must be a mapping with a `docs` list"
        )
        return [], report, verified
    declared_schema = str(document.get("schema") or "").strip()
    if declared_schema != PUBLIC_DOCS_SCHEMA:
        # An unknown revision of the manifest is not guessed at: no doc is read.
        report["reasons"].append(
            f"public-docs manifest schema {declared_schema!r} is not {PUBLIC_DOCS_SCHEMA!r}"
        )
        return [], report, verified
    declared_cve = str(document.get("cve_id") or cve_id).strip().upper()
    if declared_cve != str(cve_id).strip().upper():
        report["reasons"].append(
            f"public-docs manifest is for {declared_cve!r}, not {str(cve_id).upper()!r}"
        )
        return [], report, verified

    artifacts: List[dict] = []
    seen_files = set()
    for index, entry in enumerate(document.get("docs") or []):
        if not isinstance(entry, dict):
            report["dropped"].append({"index": index, "reason": "entry must be a mapping"})
            continue
        declared_file = str(entry.get("file") or "").strip()
        expected = str(entry.get("sha256") or "").strip().lower()
        if not _SHA256_HEX_RE.match(expected):
            report["dropped"].append({
                "file": declared_file,
                "reason": "public-doc entry needs a 64-hex `sha256` pin "
                          "(an unpinned document is never loaded)",
            })
            continue
        if not (str(entry.get("url") or "").strip() or str(entry.get("revision") or "").strip()):
            report["dropped"].append({
                "file": declared_file,
                "reason": "public-doc entry needs a public `url` or a `revision`",
            })
            continue
        path, reason = _resolve_public_doc_path(directory, declared_file)
        if path is None:
            report["dropped"].append({"file": declared_file, "reason": reason})
            continue
        try:
            relative = str(path.relative_to(Path(repo_root).resolve()))
        except ValueError:
            relative = str(path)
        if relative in seen_files:
            report["dropped"].append({
                "file": declared_file,
                "reason": f"duplicate public-doc entry for {relative!r} (first entry wins)",
            })
            continue
        data = path.read_bytes()
        actual = _sha256_bytes(data)
        if actual != expected:
            report["dropped"].append({
                "file": declared_file,
                "reason": (f"public-doc sha256 mismatch for {relative!r}: "
                           f"pinned {expected}, bytes hash to {actual}"),
                "pinned_sha256": expected,
                "actual_sha256": actual,
            })
            continue
        seen_files.add(relative)
        # D-098 TOCTOU fix: build the artifact record from the SAME buffer that was
        # just compared with the pin — never a second read of the path.
        artifact = _read_artifact(path, "public_doc", repo_root=repo_root, data=data)
        artifact.update({
            "url": str(entry.get("url") or ""),
            "revision": str(entry.get("revision") or ""),
            "pinned_sha256": expected,
            "manifest": report["path"],
            "product": str(entry.get("product") or ""),
            "release": str(entry.get("release") or ""),
        })
        artifacts.append(artifact)
        verified[relative] = data
        report["docs"].append({
            "file": relative,
            "url": artifact["url"],
            "revision": artifact["revision"],
            "sha256": actual,
            "bytes": artifact["bytes"],
            "product": artifact["product"],
            "release": artifact["release"],
        })
    return artifacts, report, verified


def collect_sources(
    cve_id: str,
    *,
    repo_root: Path = REPO,
    source_roots=None,
    case_readme_root: Optional[Path] = None,
    include_case_readme: bool = True,
    surfaces_root: Optional[Path] = None,
) -> dict:
    """Collect the stored public sources for one CVE (no labels, no benchmark data).

    Returns ``{"cve_id", "artifacts", "missing", "public_docs", "reasons",
    "sufficient", "brief", "has_cve_description", "has_supported_observation",
    "observation_surfaces"}``.

    D-097 §2 splits two things the old single ``sufficient`` flag conflated:

    * ``has_cve_description`` — a real advisory page + an NVD/CPE range + a
      product/version statement (the old ``sufficient``): enough to *describe*
      the CVE;
    * ``has_supported_observation`` — the packet also documents at least one
      verified **observation surface** for a typed goal (D-097 §2: "the packet
      needs the endpoint + a response signal + the allowed check").

    ``sufficient`` is now their conjunction: advisory + range alone is *not* an
    observation, and the caller must keep the branch ``pending`` with the reason
    instead of letting the model invent an endpoint or a version.

    D-098 (PROPOSED) adds one further stored source kind, ``public_doc``: vendor /
    API documentation listed explicitly in ``<CVE>/public-docs.json`` and pinned by
    SHA256.  It is **descriptive** (where/how a public response carries an
    identity or version fact), so it never counts towards ``has_cve_description``;
    an off-pin or unlisted file is dropped before it can enter
    ``allowed_artifacts`` and therefore before any surface may quote it.  The bytes
    the pin matched are handed to the surface step as a content buffer, so the
    quote check and the provenance hash describe the **verified** bytes even if the
    file changes after verification (D-098 review, 2026-11-18).
    """
    repo_root = Path(repo_root)
    roots = [Path(root) for root in (source_roots or SOURCE_ROOTS)]

    artifacts: List[dict] = []
    missing: List[str] = []
    reasons: List[str] = []
    brief: Dict[str, object] = {
        "cve_id": cve_id,
        "advisory_text": "",
        "advisory_fallback": False,
        "nvd_description": "",
        "affected": [],
        "cpe_products": [],
        "case_readme": "",
    }

    cohort = next((root for root in roots if (root / cve_id).is_dir()), None)
    public_docs = _empty_public_docs()
    #: D-098 TOCTOU fix — ``{repo-relative path: pin-verified bytes}``.  The surface
    #: step checks quotes and writes the provenance hash against these buffers, so
    #: it never re-reads a file that was pin-verified earlier in this call.
    verified_artifacts: Dict[str, bytes] = {}
    if cohort is None:
        missing.append(
            "no stored public snapshot directory for this CVE under "
            + ", ".join(str(root.relative_to(repo_root)) if repo_root in root.parents else str(root)
                        for root in roots)
        )
    else:
        directory = cohort / cve_id
        advisories = sorted(
            path for path in directory.glob("advisory.*")
            if not path.name.startswith("advisory-primary.error")
        )
        real = [path for path in advisories if not path.name.startswith("advisory-fallback")]
        fallback = [path for path in advisories if path.name.startswith("advisory-fallback")]
        for path in real:
            artifacts.append(_read_artifact(path, "advisory", repo_root=repo_root))
            brief["advisory_text"] = html_to_text(path.read_text(encoding="utf-8", errors="replace"))[
                :MAX_ADVISORY_CHARS
            ]
        for path in fallback:
            artifacts.append(_read_artifact(path, "advisory_fallback", repo_root=repo_root))
            if not real:
                brief["advisory_text"] = html_to_text(
                    path.read_text(encoding="utf-8", errors="replace")
                )[:MAX_ADVISORY_CHARS]
                brief["advisory_fallback"] = True
        error_paths = sorted(directory.glob("advisory-primary.error.*"))
        for path in error_paths:
            artifacts.append(_read_artifact(path, "advisory_error", repo_root=repo_root))
        if not real and not fallback:
            missing.append("no stored advisory page for this CVE")

        nvd_path = directory / "nvd.json"
        if nvd_path.exists():
            artifacts.append(_read_artifact(nvd_path, "nvd", repo_root=repo_root))
            try:
                nvd = _nvd_brief(json.loads(nvd_path.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                nvd = {"description": "", "affected": []}
            brief["nvd_description"] = str(nvd.get("description") or "")[:MAX_ADVISORY_CHARS]
            if nvd.get("affected"):
                brief["affected"] = list(nvd["affected"])[:40]
        else:
            missing.append("no stored NVD record for this CVE")

        cpe_path = directory / "cpe.json"
        if cpe_path.exists():
            artifacts.append(_read_artifact(cpe_path, "cpe", repo_root=repo_root))
            try:
                cpe = _cpe_brief(json.loads(cpe_path.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                cpe = {"cpe_products": [], "affected": []}
            brief["cpe_products"] = list(cpe.get("cpe_products") or [])
            if cpe.get("affected") and not brief["affected"]:
                brief["affected"] = list(cpe["affected"])[:40]
        else:
            missing.append("no stored CPE/version range for this CVE")

        # D-098: pinned public documentation (descriptive; never a range source).
        # The returned ``verified`` bytes are the ones the pin matched; they are the
        # only authoritative copy for the quote/provenance step below.
        doc_artifacts, public_docs, verified_artifacts = _load_public_docs(
            directory, cve_id, repo_root=repo_root)
        artifacts.extend(doc_artifacts)

    if include_case_readme:
        readme = Path(case_readme_root or CASE_README_ROOT) / cve_id / "README.md"
        if readme.exists():
            artifacts.append(_read_artifact(readme, "case_readme", repo_root=repo_root))
            raw = readme.read_text(encoding="utf-8", errors="replace")
            brief["case_readme"] = sanitise_case_readme(raw)[:MAX_README_CHARS]
        else:
            missing.append(
                "no case README (optional; only used for mechanism prose, labels removed)"
            )

    has_advisory = any(item["kind"] == "advisory" for item in artifacts)
    has_range = any(item["kind"] in ("nvd", "cpe") for item in artifacts)
    if not has_advisory:
        reasons.append(
            "no real advisory page is stored (only a fetch error/fallback would be present); "
            "a template cannot be justified from a changelog fallback alone"
        )
    if not has_range:
        reasons.append("no NVD/CPE source is stored, so the affected range is unknown")
    if not brief["cpe_products"] and not brief["affected"]:
        reasons.append("no product/version statement is available from the stored CPE/NVD data")

    brief["_prompt_chars"] = sum(len(str(brief.get(key) or "")) for key in
                                 ("advisory_text", "nvd_description", "case_readme"))
    if brief["_prompt_chars"] > MAX_TOTAL_CHARS:  # defensive bound, deterministic
        overflow = brief["_prompt_chars"] - MAX_TOTAL_CHARS
        if isinstance(brief["case_readme"], str) and brief["case_readme"]:
            brief["case_readme"] = brief["case_readme"][:max(0, len(brief["case_readme"]) - overflow)]

    # ---- D-097 §2: description is not observation ---------------------- #
    has_cve_description = bool(has_advisory and has_range and not reasons)
    surfaces = load_observation_surfaces(
        cve_id,
        repo_root=repo_root,
        source_roots=roots,
        surfaces_root=surfaces_root,
        allowed_artifacts=[item["path"] for item in artifacts],
        verified_artifacts=verified_artifacts,
    )
    observation_reasons = list(surfaces.get("reasons") or [])
    if not surfaces.get("surfaces"):
        observation_reasons.append(
            "advisory + range is not an observation: the packet needs a documented endpoint, "
            "a response signal and an allowed read-only check"
        )
    has_supported_observation = bool(surfaces.get("surfaces")) and has_cve_description
    all_reasons = list(reasons) + ([] if has_supported_observation else observation_reasons)
    return {
        "cve_id": cve_id,
        "artifacts": artifacts,
        "missing": missing,
        "public_docs": public_docs,
        "reasons": all_reasons if not (has_cve_description and has_supported_observation) else [],
        "description_reasons": reasons,
        "has_cve_description": has_cve_description,
        "has_supported_observation": has_supported_observation,
        "observation_surfaces": surfaces,
        "sufficient": bool(has_cve_description and has_supported_observation),
        "brief": brief,
    }


# --------------------------------------------------------------------------- #
# prompt
# --------------------------------------------------------------------------- #
def _allowed_assertions(knowledge) -> dict:
    """Condition ids + path membership from the frozen public mapping view."""
    conditions = {}
    for cond_id, spec in (getattr(knowledge, "conditions", None) or {}).items():
        conditions[cond_id] = {
            "kind": (spec or {}).get("kind"),
            "observable": (spec or {}).get("observable"),
            "description": (spec or {}).get("description"),
        }
    path_conditions = {}
    for path in getattr(knowledge, "paths", None) or []:
        for cond_id in path.get("all_of") or []:
            path_conditions.setdefault(cond_id, []).append(path.get("id"))
    return {"conditions": conditions, "path_conditions": path_conditions}


def _source_reference_schema() -> dict:
    return {
        "path": "rq_c1.source_references",
        "shape": [{"surface_id": "<id from observation_goal.surfaces>"}],
        "required_roles": list(REQUIRED_SOURCE_ROLES),
        "rule": (
            "the referenced surfaces must exist in this packet and together cover an "
            "endpoint and a response_signal; an unknown id or an uncovered role is a "
            "schema error (the host never fills a reference in)"
        ),
        "optional": {"artifact": "<packet-relative path>", "quote": "<verbatim substring>"},
    }


def _component_hint_from_brief(brief: dict) -> Optional[str]:
    cpes = [str(item) for item in ((brief or {}).get("cpe_products") or []) if str(item).strip()]
    if cpes:
        parts = cpes[0].split(":")
        if len(parts) > 4:
            return f"{parts[3]}:{parts[4]}"
    return None


def build_drafter_messages(cve_id: str, sources: dict, knowledge=None,
                           goal: Optional[dict] = None) -> List[dict]:
    """The exact messages handed to the drafter model (system + one JSON user turn).

    The payload publishes the three contracts the runtime actually enforces (D-086
    §2): the safe ``rq_c1.match`` grammar, the ``assertion_kind`` enum (kept
    distinct from the mapping's ``conditions[].kind``) and the
    ``contract.true_when``/``extract`` shape including the string-valued ``on``.

    D-097 §2 adds the typed ``observation_goal`` (what fact is missing, its
    channel, the documented surfaces, the allowed scope) and the
    ``source_references`` contract.  The payload carries only public sources,
    policy and the goal — never ground truth, an internal version/config, a
    control capture, a historical verdict or a target-specific expected value.
    """
    brief = dict(sources.get("brief") or {})
    brief.pop("_prompt_chars", None)
    if goal is None and knowledge is not None:
        # D-097 §2: a goal-directed prompt is the default for a mapped CVE; a caller
        # that already selected the goal (``draft_template``) passes it in.
        goal = select_observation_goal(
            knowledge,
            cve_id=cve_id,
            surfaces=sources.get("observation_surfaces") or {},
            component_hint=_component_hint_from_brief(brief),
        )
    assertions = _allowed_assertions(knowledge)
    payload = {
        "cve_id": cve_id,
        "observation_goal": goal if isinstance(goal, dict) else None,
        "sources": brief,
        "assertions": assertions,
        "required_top_level": list(REQUIRED_TOP_LEVEL),
        "required_rq_c1": list(REQUIRED_RQ_C1_GOAL if isinstance(goal, dict)
                               else REQUIRED_RQ_C1),
        "source_references_schema": _source_reference_schema(),
        "assertion_kind_enum": list(ALLOWED_ASSERTION_KINDS),
        "condition_kind_note": (
            "`assertions.conditions[].kind` is the mapping's condition kind "
            "(e.g. build / precondition / impact). It is NOT `rq_c1.assertion_kind`, "
            "which is one of " + " | ".join(ALLOWED_ASSERTION_KINDS) +
            ". A version observation uses assertion_kind: version."
        ),
        "claim_type_rules": {
            "identity": "recognise THIS product; never match a wrong product; presence != CVE",
            "version": ("extract the correct version on BOTH the affected and the fixed "
                        "release; do not compare versions here; a match is not impact"),
            "state": "observe the deployment condition's own positive/negative state",
            "impact": "only a genuine in-scope effect witness; never a generic error/login page",
        },
        "match_grammar": {
            **MATCH_GRAMMAR,
            "allowed_matcher_types": list(ALLOWED_MATCHER_TYPES),
        },
        "contract_schema": CONTRACT_SCHEMA,
        "output_schema": {
            "id": "<template id>",
            "info": {"name": "<short>", "severity": "info",
                     "classification": {"cve-id": cve_id}},
            "http": [{"method": "GET", "path": ["{{BaseURL}}/..."],
                      "matchers-condition": "and",
                      "matchers": [{"type": "status", "status": [200]},
                                   {"type": "dsl", "dsl": ["contains(body, '...')"]}]}],
            "rq_c1": {
                "check_id": "draft_<lowercase>",
                "cve_id": cve_id,
                "product": "<product>",
                "product_tokens": ["<token>"],
                "access_model": "unauth",
                "request_class": "read_only",
                "assertion": "<the goal's assertion id>",
                "assertion_kind": "identity|version|state|impact",
                "match": "<one expression of match_grammar over the response>",
                "extract": "<python regex with one group; required when on: extracted>",
                "source_references": [{"surface_id": "<id from observation_goal.surfaces>"}],
                "contract": {"true_when": {"pattern": "<python regex>",
                                           "on": "extracted|excerpt"},
                             "ambiguity_when": {"pattern": "<python regex>",
                                                "on": "excerpt"}},
            },
        },
        "policy": {
            "scope": "unauthenticated read-only HTTP observation (D-067)",
            "forbidden": ["request body", "POST/PUT/PATCH/DELETE", "credentials/cookies",
                          "CGI paths", "dynamic sink query keys", "payload/exploit markers",
                          "invented fixtures", "ground-truth labels or verdicts",
                          "control captures", "internal target version/config",
                          "target-specific expected values", "invented endpoints or surfaces"],
            "missing_schema_block": (
                "an output without the four top-level keys, without every required "
                "rq_c1 field, without the contract/true_when.on block, without a "
                "verifiable source_references set, or whose match is outside "
                "match_grammar is rejected; one schema-repair turn may be offered"
            ),
        },
    }
    return [
        {"role": "system", "content": DRAFTER_SYSTEM},
        {"role": "user", "content": json.dumps(payload, ensure_ascii=False, sort_keys=True)},
    ]


def _prompt_sha256(messages: List[dict]) -> str:
    canonical = json.dumps(list(messages), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# safe parsing of the model output
# --------------------------------------------------------------------------- #
def _extract_yaml_text(text: str) -> Optional[str]:
    if not isinstance(text, str):
        return None
    fenced = _FENCE_RE.search(text)
    if fenced:
        return fenced.group(1).strip()
    stripped = text.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        return None
    return stripped or None


def parse_drafter_output(raw: str) -> dict:
    """Parse a drafter answer into ``{state, document?, yaml_text?, reasons}``.

    Accepted shapes: a JSON envelope with ``yaml`` (preferred), a JSON envelope
    with ``state="pending"`` + ``reason``, a fenced/plain YAML document, or a
    bare JSON object that is the template itself.  Anything else is
    :class:`DraftResearchError` so the caller records a precise pending reason.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise DraftResearchError("drafter returned no content")
    text = raw.strip()
    envelope = None
    try:
        maybe = json.loads(text)
        if isinstance(maybe, dict):
            envelope = maybe
    except ValueError:
        envelope = None

    if envelope is not None:
        state = str(envelope.get("state") or envelope.get("status") or "").strip().lower()
        if state in ("pending", "insufficient_source", "no_suitable_check"):
            reason = str(envelope.get("reason") or envelope.get("detail") or "").strip()
            if not reason:
                raise DraftResearchError("drafter returned pending without a reason")
            return {"state": "pending", "reasons": [reason], "yaml_text": None, "document": None}
        yaml_text = envelope.get("yaml") or envelope.get("template")
        if isinstance(yaml_text, str) and yaml_text.strip():
            document = _load_yaml(yaml_text)
            return {"state": "drafted", "reasons": [], "yaml_text": yaml_text.strip(),
                    "document": document, "envelope": "json"}
        if all(key in envelope for key in ("id", "http")):
            yaml_text = yaml_safe.dump_yaml(envelope)
            return {"state": "drafted", "reasons": [], "yaml_text": yaml_text,
                    "document": envelope, "envelope": "json-document"}

    yaml_text = _extract_yaml_text(text)
    if yaml_text:
        document = _load_yaml(yaml_text)
        return {"state": "drafted", "reasons": [], "yaml_text": yaml_text,
                "document": document, "envelope": "yaml"}
    raise DraftResearchError("drafter output is neither a JSON envelope nor a YAML document")


def _load_yaml(text: str) -> dict:
    """Parse a draft YAML with the key-preserving loader (D-086 §1).

    ``yaml.safe_load`` maps the *key* ``on`` to ``True`` (YAML 1.1 boolean
    resolver), which silently drops ``contract.true_when.on``.  The shared
    :mod:`runtime.yaml_safe` loader is used here and by every other draft reader,
    so raw -> parse -> serialize -> reload -> gate stay consistent.  The model's
    semantic fields are never rewritten, only read correctly.
    """
    try:
        document = yaml_safe.load_yaml(str(text))
    except yaml.YAMLError as exc:
        raise DraftResearchError(f"drafter YAML is not parsable: {exc}") from exc
    if not isinstance(document, dict):
        raise DraftResearchError("drafter YAML is not a mapping")
    return document


# --------------------------------------------------------------------------- #
# schema validation (D-085 §1 / D-086 §2: before any fixture is injected)
# --------------------------------------------------------------------------- #
def _regex_problem(pattern, path: str) -> Optional[str]:
    """One error when ``pattern`` is missing or is not a valid python regex."""
    if not isinstance(pattern, str) or not pattern.strip():
        return f"{path} must be a non-empty python regex string"
    try:
        re.compile(pattern)
    except re.error as exc:
        return f"{path} is not a valid python regex: {exc}"
    return None


def _contract_block_problems(spec, path: str) -> List[str]:
    """Problems of one ``true_when``/``ambiguity_when``/``false_when`` block."""
    problems: List[str] = []
    if not isinstance(spec, dict) or not spec:
        return [f"{path} must be a mapping {{pattern, on}} (or null when not applicable)"]
    boolean_keys = [key for key in spec if isinstance(key, bool)]
    if boolean_keys:
        problems.append(
            f"{path} carries the boolean key {boolean_keys[0]!r}: an unquoted YAML "
            "`on:`/`off:` key is read as a boolean by a YAML-1.1 reader; write it as "
            f'"{path.rsplit(".", 1)[-1]}": extracted (a quoted string key)'
        )
    if "on" not in spec:
        problems.append(
            f"{path}.on is required and must be the string "
            f"{list(CONTRACT_ON_VALUES)} (write it quoted: \"on\": excerpt)"
        )
    else:
        on = spec.get("on")
        if not isinstance(on, str):
            problems.append(
                f"{path}.on must be the string {list(CONTRACT_ON_VALUES)}, got "
                f"{type(on).__name__} {on!r}"
            )
        elif on.strip() not in CONTRACT_ON_VALUES:
            problems.append(
                f"{path}.on must be one of {list(CONTRACT_ON_VALUES)}, got {on!r}"
            )
    pattern_problem = _regex_problem(spec.get("pattern"), f"{path}.pattern")
    if pattern_problem:
        problems.append(pattern_problem)
    return problems


def validate_source_references(references, *, surfaces: Optional[dict] = None,
                               required_roles=REQUIRED_SOURCE_ROLES,
                               repo_root: Path = REPO) -> List[str]:
    """Problems of ``rq_c1.source_references`` against the verified packet.

    The host only **checks**: every referenced ``surface_id`` must exist in the
    verified observation packet, and the referenced set must together cover the
    required roles (endpoint + response_signal).  An optional ``{artifact, quote}``
    is accepted only when the quote is a verbatim substring of that stored
    artifact.  Nothing is filled in on the model's behalf and no surface is
    invented (D-097 §2).
    """
    problems: List[str] = []
    surfaces = surfaces if isinstance(surfaces, dict) else {}
    available = {str(item.get("surface_id")): item
                 for item in (surfaces.get("surfaces") or [])}
    if not isinstance(references, list) or not references:
        return [
            "rq_c1.source_references is required: a non-empty list of the packet "
            "observation-surface ids this check relies on"
        ]
    roles = set()
    for index, entry in enumerate(references):
        if not isinstance(entry, dict):
            problems.append(f"rq_c1.source_references[{index}] must be a mapping")
            continue
        surface_id = str(entry.get("surface_id") or "").strip()
        if not surface_id:
            problems.append(f"rq_c1.source_references[{index}].surface_id is required")
            continue
        surface = available.get(surface_id)
        if surface is None:
            problems.append(
                f"rq_c1.source_references[{index}].surface_id {surface_id!r} is not a "
                "verified surface of this observation packet"
            )
            continue
        roles.update(surface.get("evidence_roles") or [])
        quote = entry.get("quote")
        artifact = entry.get("artifact")
        if quote:
            if not isinstance(artifact, str) or not artifact.strip():
                problems.append(
                    f"rq_c1.source_references[{index}].artifact is required when a quote is given"
                )
                continue
            path = Path(artifact)
            if not path.is_absolute():
                path = Path(repo_root) / path
            if not path.is_file():
                problems.append(
                    f"rq_c1.source_references[{index}].artifact {artifact!r} does not exist"
                )
                continue
            text = path.read_bytes().decode("utf-8", errors="replace")
            if str(quote) not in text:
                problems.append(
                    f"rq_c1.source_references[{index}].quote is not a verbatim substring of "
                    f"{artifact!r}"
                )
    missing = [role for role in required_roles if role not in roles]
    if missing:
        problems.append(
            f"rq_c1.source_references does not cover the required role(s) {missing}; "
            "the packet must document an endpoint and a response signal"
        )
    return problems


def validate_draft_schema(document, *, cve_id: Optional[str] = None,
                          goal: Optional[dict] = None,
                          surfaces: Optional[dict] = None,
                          repo_root: Path = REPO) -> List[str]:

    """Concrete schema problems of one draft document (shape only, no gate).

    This is deliberately **not** the gate: it runs on the model's own output
    *before* the evaluator injects its positive/control fixtures, so a missing
    block becomes a precise repair instruction instead of an opaque gate failure.

    D-086 §2 widened it from "the fields are present" to the parts the runtime
    actually depends on, each with an explicit field path:

    * the four top-level keys and the eight required ``rq_c1`` fields;
    * ``rq_c1.assertion_kind`` ∈ ``version|state|impact`` — with an explicit note
      that the mapping's ``conditions[].kind`` (e.g. ``build``) is a different
      vocabulary and is not valid here;
    * the ``rq_c1.contract`` block: ``true_when`` (required) and
      ``ambiguity_when``/``false_when`` (optional) each need a string-valued
      ``on`` (``extracted|excerpt``) and a valid python ``pattern``; ``extract``
      must be present when ``on`` is ``extracted``;
    * the ``rq_c1.match`` dialect and every ``http[0].matchers[].dsl`` expression
      must be inside the runtime's safe grammar, and matcher types must be the
      supported set.

    Policy, the ``match -> assertion`` mapping and the fixture agreement stay in
    :func:`runtime.template_draft.gate_draft`; nothing here fills a field in.
    """
    problems: List[str] = []
    if not isinstance(document, dict):
        return ["the template is not a YAML/JSON mapping"]

    if not str(document.get("id") or "").strip():
        problems.append("`id` is required (a non-empty template id)")
    if not isinstance(document.get("info"), dict):
        problems.append("`info` is required and must be a mapping")
    http = document.get("http")
    if not isinstance(http, list) or not http or not isinstance(http[0], dict):
        problems.append("`http` is required and must be a non-empty list with one request block")
    else:
        block = http[0]
        if not str(block.get("method") or "").strip():
            problems.append("http[0].method is required")
        if not block.get("path"):
            problems.append("http[0].path is required")
        if not isinstance(block.get("matchers"), list) or not block.get("matchers"):
            problems.append("http[0].matchers is required and must be a non-empty list")
        else:
            for index, matcher in enumerate(block.get("matchers") or []):
                if not isinstance(matcher, dict):
                    problems.append(f"http[0].matchers[{index}] must be a mapping")
                    continue
                matcher_type = str(matcher.get("type") or "").strip()
                if matcher_type not in ALLOWED_MATCHER_TYPES:
                    problems.append(
                        f"http[0].matchers[{index}].type {matcher_type!r} is not "
                        f"{list(ALLOWED_MATCHER_TYPES)}"
                    )
                elif matcher_type == "dsl":
                    for position, expression in enumerate(matcher.get("dsl") or []):
                        try:
                            evaluate_match(str(expression), status=200, body="", headers={})
                        except MatcherError as exc:
                            problems.append(
                                f"http[0].matchers[{index}].dsl[{position}] is outside the "
                                f"safe grammar: {exc}"
                            )

    if "rq_c1" not in document:
        problems.append(
            "the top-level `rq_c1` evidence-contract block is missing; the draft must carry "
            "`id`, `info`, `http` and `rq_c1`"
        )
        return problems
    rq = document.get("rq_c1")
    if not isinstance(rq, dict):
        problems.append("`rq_c1` must be a mapping with the evidence-contract fields")
        return problems
    for key in REQUIRED_RQ_C1:
        if key not in rq or rq.get(key) in (None, "", [], {}):
            problems.append(f"rq_c1.{key} is required (evidence contract)")
    check_id = str(rq.get("check_id") or "").strip()
    if check_id and not _CHECK_ID_RE.match(check_id):
        problems.append(f"rq_c1.check_id must look like draft_<lowercase>, got {check_id!r}")
    tokens = rq.get("product_tokens")
    if tokens not in (None, "", [], {}) and not isinstance(tokens, list):
        problems.append("rq_c1.product_tokens must be a list of product tokens")
    if cve_id is not None and str(rq.get("cve_id") or "").strip():
        if str(rq["cve_id"]).strip().upper() != str(cve_id).strip().upper():
            problems.append(
                f"rq_c1.cve_id {str(rq['cve_id'])!r} does not match the assessed CVE {cve_id!r}"
            )

    # assertion_kind: the draft vocabulary, never the mapping's condition kind
    kind = rq.get("assertion_kind")
    if kind not in (None, "", [], {}):
        if not isinstance(kind, str) or kind.strip() not in ALLOWED_ASSERTION_KINDS:
            problems.append(
                f"rq_c1.assertion_kind must be one of {list(ALLOWED_ASSERTION_KINDS)}, "
                f"got {kind!r} (a mapping `conditions[].kind` such as 'build' is not "
                "this enum; a version observation uses 'version')"
            )

    # rq_c1.match: the dialect the runtime can evaluate
    match_expression = rq.get("match")
    if isinstance(match_expression, str) and match_expression.strip():
        try:
            evaluate_match(match_expression, status=200, body="", headers={})
        except MatcherError as exc:
            problems.append(f"rq_c1.match is outside the safe grammar: {exc}")
    elif match_expression not in (None, "", [], {}):
        problems.append("rq_c1.match must be one expression string")

    # rq_c1.extract: a python regex string (a plain {patterns: [...]} mapping is refused)
    extract = rq.get("extract")
    if extract not in (None, "", {}, []):
        extract_problem = _regex_problem(extract, "rq_c1.extract")
        if extract_problem:
            problems.append(extract_problem)

    # rq_c1.contract: true_when (required) + optional ambiguity_when/false_when
    contract = rq.get("contract")
    if not isinstance(contract, dict) or not contract:
        problems.append(
            "rq_c1.contract is required: a mapping with `true_when` "
            "(`pattern` + the string `on` in " + str(list(CONTRACT_ON_VALUES)) + ")"
        )
    else:
        true_when = contract.get("true_when")
        if not isinstance(true_when, dict) or not true_when:
            problems.append(
                "rq_c1.contract.true_when is required and must be a mapping "
                "{pattern, on} with `on` = " + str(list(CONTRACT_ON_VALUES))
            )
        else:
            problems.extend(_contract_block_problems(true_when, "rq_c1.contract.true_when"))
        for name in ("ambiguity_when", "false_when"):
            spec = contract.get(name)
            if spec is None:
                continue
            problems.extend(_contract_block_problems(spec, f"rq_c1.contract.{name}"))
        on_value = true_when.get("on") if isinstance(true_when, dict) else None
        if isinstance(on_value, str) and on_value.strip() == "extracted":
            if not (isinstance(extract, str) and extract.strip()):
                problems.append(
                    "rq_c1.extract is required when rq_c1.contract.true_when.on is "
                    "'extracted' (the pattern is matched against the token it captures)"
                )

    # D-097 §2: the goal echo and the evidence contract's source references
    if isinstance(goal, dict) and goal.get("goal_kind"):
        expected_assertion = str(goal.get("assertion") or "")
        assertion = str(rq.get("assertion") or "")
        if expected_assertion and assertion and assertion != expected_assertion:
            problems.append(
                f"rq_c1.assertion {assertion!r} does not match the observation goal's "
                f"channel {expected_assertion!r}"
            )
        expected_kind = {"component_version": "version", "identity": "identity",
                         "condition": "state", "effect": "impact"}.get(
                             str(goal.get("goal_kind")))
        if expected_kind and kind not in (None, "", [], {}):
            if str(kind).strip() != expected_kind:
                problems.append(
                    f"rq_c1.assertion_kind {kind!r} does not match the observation goal "
                    f"{goal.get('goal_kind')!r} (expected {expected_kind!r})"
                )
        if "source_references" not in rq or rq.get("source_references") in (None, "", [], {}):
            problems.extend(validate_source_references(None, surfaces=surfaces,
                                                       repo_root=repo_root))
        else:
            problems.extend(validate_source_references(
                rq.get("source_references"), surfaces=surfaces, repo_root=repo_root))
    return problems



def _parse_and_validate(raw: str, *, cve_id: str, goal: Optional[dict] = None,
                        surfaces: Optional[dict] = None,
                        repo_root: Path = REPO) -> Tuple[Optional[dict], List[str], Optional[str]]:
    """Parse one drafter answer -> ``(parsed, schema_errors, output_error)``.

    A parse failure is reported as a schema-level problem so the same single
    repair turn is used for it (the model is told the concrete reason).
    """
    try:
        parsed = parse_drafter_output(raw)
    except DraftResearchError as exc:
        return None, [
            f"the output could not be parsed as the required JSON/YAML shape: {exc}"
        ], str(exc)
    if parsed["state"] == "pending":
        return parsed, [], None
    return parsed, validate_draft_schema(parsed.get("document") or {}, cve_id=cve_id,
                                         goal=goal, surfaces=surfaces,
                                         repo_root=repo_root), None


def _schema_repair_messages(messages: List[dict], previous_raw: str,
                            schema_errors: List[str],
                            goal: Optional[dict] = None) -> List[dict]:

    """The one repair turn: prior output + the concrete schema errors (D-085 §1).

    The feedback carries **no** ground truth, no control capture, no fixture path
    and no verdict — only the shape the prompt already required and the fields
    that were missing/wrong.  The runtime never fills those fields itself.
    """
    feedback = {
        "kind": "schema_repair",
        "instruction": (
            "Your previous answer violates the required output schema. Return the complete "
            "corrected answer in the same envelope (JSON only). Do not drop fields and do "
            "not let the runtime fill them in for you."
        ),
        "schema_errors": list(schema_errors),
        "required_top_level": list(REQUIRED_TOP_LEVEL),
        "required_rq_c1": list(REQUIRED_RQ_C1),
        # The general contract is restated (it is already in the prompt); it carries
        # no fixture, no capture, no label and no verdict.
        "assertion_kind_enum": list(ALLOWED_ASSERTION_KINDS),
        "match_grammar": dict(MATCH_GRAMMAR),
        "contract_schema": dict(CONTRACT_SCHEMA),
        "source_references_schema": _source_reference_schema(),
        "goal": ({"goal_kind": (goal or {}).get("goal_kind"),
                  "assertion": (goal or {}).get("assertion"),
                  "surfaces": [item.get("surface_id")
                               for item in (goal or {}).get("surfaces") or []]}
                 if isinstance(goal, dict) else None),
        "reminder": (
            "This is a shape correction only. No label, verdict, target response or "
            "validation capture is available to you; keep the check read-only and "
            "unauthenticated, keep every field you already got right, and reference only "
            "the observation surfaces this packet documents."
        ),
    }
    return [
        *messages,
        {"role": "assistant", "content": str(previous_raw)},
        {"role": "user", "content": json.dumps(feedback, ensure_ascii=False, sort_keys=True)},
    ]


def is_schema_repair_turn(messages) -> bool:
    """Is this provider call the schema-repair turn (rather than the initial one)?"""
    for message in messages or []:
        if message.get("role") != "user":
            continue
        content = str(message.get("content") or "")
        if '"schema_repair"' in content or "'kind': 'schema_repair'" in content:
            return True
    return False


def _attempt_count(provider) -> Optional[int]:
    """How many provider attempts exist so far (``None`` when not instrumented)."""
    attempts = getattr(provider, "attempts", None)
    return len(attempts) if isinstance(attempts, list) else None


#: D-097 §6 / D-100 — the drafter's own request budget, pinned in the campaign manifest.
#:
#: d095b evidence (``n63-final-d095b-2026-11-17/phase2-v2/v2-on/api-attempts.jsonl``):
#: every one of the 5 ``provider_error`` assessments was a **client read timeout at
#: exactly the configured 30 s** (``error_kind=transport_error``, ``duration_ms``
#: 30,198–30,340, ``content_length=0``), and the same timeout hit 12 further first
#: attempts that the one bounded transport retry then recovered.  The successful
#: drafter calls of that run took up to 25,485 ms, i.e. inside the same 30 s wall.
#: The retry policy itself ran correctly (attempt 1 ``retried=True``, attempt 2
#: terminal) and stays unchanged; only the wall-clock budget is raised, explicitly,
#: here and in the manifest — it is not a silent re-pin.
#:
#: D-100 also raises the drafter's output budget to 32768 tokens.  Generated
#: templates carry large contexts (advisory + README + surface quotes + the
#: schema), and deepseek-flash spends reasoning tokens from the same completion
#: budget, so an 8192 cap risks ``finish_reason=length`` / empty content and a lost
#: assessment.  The verifier stays at 8192 (its answers are small); this bump is
#: drafter-only.  The d096 manifest still carries the D-097 values; a new revision
#: must re-pin this dict (no manifest is built here).
DRAFTER_REQUEST_SETTINGS = {
    "timeout_seconds": 120,
    "max_tokens": 32768,
}


def drafter_request_settings(base: Optional[dict] = None) -> dict:
    """The drafter's effective request settings (role settings + pinned budgets)."""
    settings = dict(base or {})
    settings.update(DRAFTER_REQUEST_SETTINGS)
    return settings


def classify_provider_error(exc: BaseException) -> Tuple[str, str]:
    """``(kind, detail)`` of one drafter provider failure (D-097 §6).

    The kind separates the causes the d095b audit had to tell apart by hand:
    ``transport_timeout`` / ``transport_error`` / ``http_error`` / ``empty_content``
    / ``incomplete_length`` / ``invalid_model_output`` / ``provider_error``.
    Classification reads the exception type and its (already redacted) message;
    it never re-sends a request and never counts a retry as a schema repair.
    """
    name = type(exc).__name__
    message = str(exc)
    lowered = message.lower()
    if name == "DeepseekTransportError" or "transport error" in lowered:
        kind = "transport_timeout" if ("timeout" in lowered or "timed out" in lowered) \
            else "transport_error"
        return kind, message
    if name == "DeepseekHTTPError" or re.search(r"DeepSeek HTTP \d{3}", message):
        return "http_error", message
    if "finish_reason='length'" in message or "finish_reason=\"length\"" in message:
        return "incomplete_length", message
    if "empty content" in lowered:
        return "empty_content", message
    if name in ("DeepseekOutputError", "DeepseekResponseError") or "invalid json" in lowered \
            or "not an object" in lowered:
        return "invalid_model_output", message
    return "provider_error", message


def _transport_retries_since(provider, before: Optional[int]) -> int:

    """Provider-level transport retries observed in this call (D-085 §1 counting).

    The DeepSeek provider records every HTTP attempt; a retried transient failure
    is ``retried=True``.  A provider/tool double without ``attempts`` reports 0 —
    it never reports a number it cannot substantiate.
    """
    attempts = getattr(provider, "attempts", None)
    if not isinstance(attempts, list) or before is None:
        return 0
    return sum(1 for item in attempts[before:] if isinstance(item, dict) and item.get("retried"))


def nuclei_template_projection(document: dict) -> str:
    """Nuclei-only projection of a draft (drop the ``rq_c1`` contract block).

    The draft carries both the Nuclei template and the runtime evidence contract.
    Only the Nuclei fields are handed to the binary, so a projection is written
    and pinned separately instead of assuming the engine tolerates our extra key.
    """
    document = document or {}
    projection = {
        key: document[key] for key in ("id", "info", "http") if key in document
    }
    return yaml_safe.dump_yaml(projection)


# --------------------------------------------------------------------------- #
# the authoring step
# --------------------------------------------------------------------------- #
def _write(path: Path, text: str) -> dict:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = text.encode("utf-8")
    path.write_bytes(data)
    return {"path": str(path), "sha256": _sha256_bytes(data), "bytes": len(data)}


def draft_template(
    cve_id: str,
    *,
    provider,
    knowledge=None,
    case_view: Optional[dict] = None,
    repo_root: Path = REPO,
    source_roots=None,
    case_readme_root: Optional[Path] = None,
    surfaces_root: Optional[Path] = None,
    draft_dir: Optional[Path] = None,
    fixtures: Optional[dict] = None,
    controls: Optional[dict] = None,
    accepted_facts: Optional[List[dict]] = None,
    include_case_readme: bool = True,
    goal_channel: Optional[str] = None,
) -> dict:
    """Run the research+author step once; always returns a provenance record.

    D-097 §2: the call is **goal-directed**.  ``select_observation_goal`` derives
    one typed goal (identity / component_version / an approved condition / effect)
    from the frozen mapping and the verified observation packet, and only that
    goal + the packet + policy + already-accepted HTTP facts reach the model.

    Validation material comes in two shapes and is **evaluator-side** only:

    * ``controls`` — the D-097 typed control set (``{claim_kind, controls: {...}}``)
      consumed by the claim-type oracle in :mod:`runtime.template_draft`;
    * ``fixtures`` — the legacy D-082/D-085 ``{positive, control}`` shape, kept for
      the static-fixture gate (the generated path never needs it).

    A model-supplied block is discarded either way.  With no validation material
    the draft stays gate-pending on ``controls_unavailable`` (the correct outcome
    for a CVE whose controls have not been collected yet).

    Order (D-085 §1 + D-097): **collect sources -> goal -> model call -> parse ->
    schema validation (incl. source references) -> (one repair) -> validation
    material injection -> projection**.  A schema error is repaired at most once
    and never by the runtime itself; the returned ``provenance`` keeps every
    attempt (raw text, hash, prompt hash, parse/schema errors, provider-error
    kind) plus the two separate counters ``schema_repairs`` (0/1) and
    ``transport_retries`` (provider-level retries, not schema repairs).
    """
    sources = collect_sources(
        cve_id,
        repo_root=repo_root,
        source_roots=source_roots,
        case_readme_root=case_readme_root,
        include_case_readme=include_case_readme,
        surfaces_root=surfaces_root,
    )
    surfaces = sources.get("observation_surfaces") or {}
    brief = sources.get("brief") or {}
    component_hint = _component_hint_from_brief(brief)
    goal = select_observation_goal(
        knowledge,
        cve_id=cve_id,
        surfaces=surfaces,
        accepted_facts=accepted_facts,
        case_view=case_view,
        component_hint=component_hint,
        required_channel=goal_channel,
    )
    provenance = {
        "cve_id": cve_id,
        "role": DRAFTER_ROLE,
        "provider": getattr(provider, "name", type(provider).__name__) if provider else None,
        "model": getattr(provider, "model", None) if provider else None,
        "source_artifacts": sources["artifacts"],
        "source_missing": sources["missing"],
        "source_sufficient": sources["sufficient"],
        "has_cve_description": sources.get("has_cve_description"),
        "has_supported_observation": sources.get("has_supported_observation"),
        "observation_surfaces": {
            "path": surfaces.get("path"),
            "sha256": surfaces.get("sha256"),
            "n_surfaces": len(surfaces.get("surfaces") or []),
            "surface_ids": [item.get("surface_id") for item in surfaces.get("surfaces") or []],
            "dropped": surfaces.get("dropped") or [],
        },
        "observation_goal": goal,
        "goal_channel": goal_channel,
        "no_ground_truth_inputs": True,
        "case_view_used": bool(case_view),
        "target_contacted": False,
        # D-085 §1 provenance counters: kept for every outcome, including the
        # source-insufficient path where the model was never called.
        "schema_repairs": 0,
        "transport_retries": 0,
        "attempts": [],
    }
    if not sources["sufficient"]:
        reasons = list(sources["reasons"] or ["stored public sources are insufficient"])
        if isinstance(goal, dict) and goal.get("reason"):
            reasons.append(f"observation_goal: {goal['reason']}")
        return {
            "state": "pending",
            "reasons": reasons,
            "provenance": provenance,
            "sources": sources,
            "written": {},
            "document": None,
            "schema_repairs": 0,
            "transport_retries": 0,
            "attempts": [],
        }

    messages = build_drafter_messages(cve_id, sources, knowledge, goal=goal)
    provenance["prompt_sha256"] = _prompt_sha256(messages)
    provenance["prompt_chars"] = sum(len(item["content"]) for item in messages)

    # D-085 §1: the initial call + at most MAX_SCHEMA_REPAIRS schema-feedback turns.
    attempts: List[dict] = []
    attempts_before = _attempt_count(provider)
    call_messages = messages
    parsed = None
    schema_errors: List[str] = []
    pending_reasons: List[str] = []
    state = "pending"
    for turn in range(1, MAX_SCHEMA_REPAIRS + 2):
        kind = "initial" if turn == 1 else "schema_repair"
        record = {
            "attempt": turn,
            "kind": kind,
            "prompt_sha256": _prompt_sha256(call_messages),
            "prompt_chars": sum(len(item["content"]) for item in call_messages),
        }
        try:
            raw = provider.complete(call_messages, tools=None, json_mode=True)
        except Exception as exc:  # a provider failure is a pending reason, not a crash
            error_kind, error_detail = classify_provider_error(exc)
            record.update({"state": "error",
                           "provider_error": f"{type(exc).__name__}: {exc}",
                           "provider_error_kind": error_kind})
            attempts.append(record)
            provenance.update({
                "attempts": attempts,
                "schema_repairs": sum(1 for item in attempts if item["kind"] == "schema_repair"),
                "transport_retries": _transport_retries_since(provider, attempts_before),
                "provider_error": f"{type(exc).__name__}: {exc}",
                "provider_error_kind": error_kind,
            })
            return {
                "state": "pending",
                "reasons": [f"drafter provider error: {type(exc).__name__}: {exc}"],
                "provenance": provenance,
                "sources": sources,
                "goal": goal,
                "written": {},
                "document": None,
                "schema_repairs": provenance["schema_repairs"],
                "transport_retries": provenance["transport_retries"],
                "attempts": attempts,
            }
        record.update({
            "raw_sha256": _sha256_bytes(str(raw).encode("utf-8")),
            "raw_chars": len(str(raw)),
            "raw_text": str(raw),
        })
        parsed, schema_errors, output_error = _parse_and_validate(
            raw, cve_id=cve_id, goal=goal, surfaces=surfaces, repo_root=repo_root)

        record["parse_state"] = (
            "pending" if (parsed or {}).get("state") == "pending"
            else ("drafted" if parsed else "unparsable")
        )
        record["output_error"] = output_error
        record["schema_errors"] = list(schema_errors)
        attempts.append(record)
        if output_error is None and parsed is not None and parsed["state"] == "pending":
            # a valid pending answer from the model is kept as pending (no repair)
            record["state"] = "pending"
            state = "pending"
            pending_reasons = list(parsed["reasons"])
            break
        if not schema_errors:
            record["state"] = "drafted"
            state = "drafted"
            break
        record["state"] = "schema_error"
        if turn - 1 >= MAX_SCHEMA_REPAIRS:
            record["state"] = "schema_error_exhausted"
            state = "pending"
            pending_reasons = [
                f"draft_schema: still invalid after {MAX_SCHEMA_REPAIRS} schema repair pass(es)",
                *[f"draft_schema: {item}" for item in schema_errors],
            ]
            break
        call_messages = _schema_repair_messages(messages, raw, schema_errors, goal=goal)

    provenance["attempts"] = attempts
    provenance["schema_repairs"] = sum(1 for item in attempts if item["kind"] == "schema_repair")
    provenance["transport_retries"] = _transport_retries_since(provider, attempts_before)
    provenance["output_envelope"] = (parsed or {}).get("envelope")
    if state != "drafted":
        provenance["schema_errors"] = list(schema_errors)
        provenance["output_error"] = attempts[-1].get("output_error") if attempts else None
        return {
            "state": "pending",
            "reasons": pending_reasons or ["drafter output rejected"],
            "provenance": provenance,
            "sources": sources,
            "goal": goal,
            "written": {},
            "document": None,
            "schema_repairs": provenance["schema_repairs"],
            "transport_retries": provenance["transport_retries"],
            "attempts": attempts,
        }

    document = dict(parsed["document"] or {})
    rq = document.setdefault("rq_c1", {})
    if not isinstance(rq, dict):
        rq = {}
        document["rq_c1"] = rq
    # Evaluator-supplied validation material only; never trust model-provided paths.
    # D-097 §4: the *controls* are the trusted validator's own registry entries and
    # are pinned by hash by the claim-type oracle; the legacy `fixtures` block is
    # kept only for the static-fixture gate.
    rq.pop("fixtures", None)
    rq.pop("controls", None)
    if controls:
        rq["controls"] = json.loads(json.dumps(controls))
        provenance["validation_material"] = {
            "kind": "controls",
            "claim_kind": (controls or {}).get("claim_kind"),
            "control_set_sha256": _sha256_json(controls),
            "n_controls": len((controls or {}).get("controls") or {}),
        }
    elif fixtures:
        rq["fixtures"] = json.loads(json.dumps(fixtures))
        provenance["validation_material"] = {
            "kind": "fixtures",
            "control_set_sha256": _sha256_json(fixtures),
            "n_controls": len(fixtures or {}),
        }
    else:
        provenance["validation_material"] = {"kind": None}

    yaml_text = yaml_safe.dump_yaml(document)
    projection_text = nuclei_template_projection(document)
    written = {}
    if draft_dir is not None:
        draft_dir = Path(draft_dir)
        written["draft"] = _write(draft_dir / f"draft-{cve_id}.yaml", yaml_text)
        written["template"] = _write(draft_dir / f"template-{cve_id}.yaml", projection_text)

    http = (document.get("http") or [{}])[0] if isinstance(document.get("http"), list) else {}
    request = {
        "method": str((http or {}).get("method") or "").upper(),
        "path": (http or {}).get("path"),
        "headers": list((http or {}).get("headers") or []),
    }
    return {
        "state": "drafted",
        "reasons": [],
        "provenance": {
            **provenance,
            "yaml_sha256": _sha256_bytes(yaml_text.encode("utf-8")),
            "template_sha256": _sha256_bytes(projection_text.encode("utf-8")),
            "template_id": str(document.get("id") or ""),
            "request": request,
            "match": str(rq.get("match") or ""),
            "matcher": (http or {}).get("matchers"),
            "assertion": rq.get("assertion"),
            "assertion_kind": rq.get("assertion_kind"),
            "written": written,
        },
        "sources": sources,
        "goal": goal,
        "written": written,
        "document": document,
        "yaml_text": yaml_text,
        "template_text": projection_text,
        "request": request,
        "assertion": rq.get("assertion"),
        "assertion_kind": rq.get("assertion_kind"),
        "template_id": str(document.get("id") or ""),
        "schema_repairs": provenance["schema_repairs"],
        "transport_retries": provenance["transport_retries"],
        "attempts": attempts,
    }


# --------------------------------------------------------------------------- #
# offline test double + real provider resolution
# --------------------------------------------------------------------------- #
#: The mock's one authored template.  This is a **test double**, not a model.
#: Fixtures are injected by the evaluator, so none appear here.
_MOCK_DRAFT_YAML = """\
id: CVE-2017-1001000-version-draft
info:
  name: WordPress core version observation (mock drafter, read-only)
  author: fusion-v2 mock drafter (offline test double)
  severity: info
  classification:
    cve-id: CVE-2017-1001000
  metadata:
    product: WordPress core
    product_tokens:
      - wordpress
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    headers: []
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: dsl
        dsl:
          - "contains(body, 'content=\\"WordPress 4.7.1\\"')"
    extractors:
      - type: regex
        name: version
        regex:
          - 'content="WordPress ([0-9][0-9A-Za-z.\\-]*)"'
rq_c1:
  check_id: draft_2017_1001000_version
  cve_id: CVE-2017-1001000
  product: WordPress core
  product_tokens:
    - wordpress
  access_model: unauth
  request_class: read_only
  assertion: p_version_observed
  assertion_kind: version
  match: "status == 200 && contains(body, 'content=\\"WordPress 4.7.1\\"')"
  extract: 'content="WordPress (4\\.7\\.1)"'
  contract:
    true_when:
      pattern: '^4\\.7\\.1$'
      "on": extracted
    ambiguity_when:
      pattern: '(?m)(?:^HTTP/1\\.[01]\\s+(?:401|403|404|500)\\b)'
      "on": excerpt
"""


def mock_goal_document(goal: dict, cve_id: str) -> dict:
    """A goal-compliant draft document for the offline test double (D-097 §2).

    This is **not** a model: it is the deterministic stand-in that lets the
    mechanism (goal -> request/matcher/extractor/contract/source references ->
    claim-type oracle) be exercised without a network call.  It reads only the
    goal it is handed: the assertion/channel, the claim kind and the surface ids.
    """
    goal = goal if isinstance(goal, dict) else {}
    goal_kind = str(goal.get("goal_kind") or "component_version")
    assertion = str(goal.get("assertion") or "p_version_observed")
    surface_ids = [str(item.get("surface_id")) for item in goal.get("surfaces") or []
                   if item.get("surface_id")]
    product_tokens = ["wordpress"] if "wordpress" in str(
        goal.get("component") or "").lower() else [str(goal.get("component") or "product").lower()]
    token = product_tokens[0]
    request = {"method": "GET", "path": ["{{BaseURL}}/"], "headers": []}
    rq = {
        "check_id": "draft_2017_1001000_version",
        "cve_id": cve_id,
        "product": str(goal.get("component") or "product"),
        "product_tokens": product_tokens,
        "access_model": "unauth",
        "request_class": "read_only",
        "assertion": assertion,
    }
    if goal_kind == "component_version":
        rq.update({
            "assertion_kind": "version",
            "match": "status == 200 && regex(body, '(?i)generator')",
            "extract": 'content="WordPress ([0-9][0-9A-Za-z.\\-]*)"',
            "contract": {
                "true_when": {"pattern": r"^[0-9]+(\.[0-9]+)*$", "on": "extracted"},
                "ambiguity_when": {"pattern": r"(?m)^HTTP/1\.[01]\s+(?:401|403|404|500)\b",
                                   "on": "excerpt"},
            },
        })
        http = dict(request, **{
            "matchers-condition": "and",
            "matchers": [{"type": "status", "status": [200]},
                         {"type": "dsl",
                          "dsl": ["status == 200 && regex(body, '(?i)generator')"]}],
            "extractors": [{"type": "regex", "name": "version",
                            "regex": ['content="WordPress ([0-9][0-9A-Za-z.\\-]*)"']}],
        })
    elif goal_kind == "identity":
        rq.update({
            "assertion_kind": "identity",
            "match": f"status == 200 && regex(body, '(?i){token}')",
            "contract": {"true_when": {"pattern": f"(?i){token}", "on": "excerpt"},
                         "ambiguity_when": {"pattern": r"(?m)^HTTP/1\.[01]\s+(?:401|403|404|500)\b",
                                            "on": "excerpt"}},
        })
        http = dict(request, **{
            "matchers-condition": "and",
            "matchers": [{"type": "status", "status": [200]},
                         {"type": "dsl",
                          "dsl": [f"status == 200 && regex(body, '(?i){token}')"]}],
        })
    else:
        kind = "impact" if goal_kind == "effect" else "state"
        rq.update({
            "assertion_kind": kind,
            "match": f"status == 200 && regex(body, '(?i){token}')",
            "contract": {"true_when": {"pattern": f"(?i){token}", "on": "excerpt"},
                         "ambiguity_when": {"pattern": r"(?m)^HTTP/1\.[01]\s+(?:401|403|404|500)\b",
                                            "on": "excerpt"}},
        })
        http = dict(request, **{
            "matchers-condition": "and",
            "matchers": [{"type": "status", "status": [200]},
                         {"type": "dsl",
                          "dsl": [f"status == 200 && regex(body, '(?i){token}')"]}],
        })
    if surface_ids:
        rq["source_references"] = [{"surface_id": surface_id} for surface_id in surface_ids]
    suffix = {"component_version": "version", "identity": "identity",
              "condition": "state", "effect": "impact"}.get(goal_kind, goal_kind)
    return {
        "id": f"{cve_id}-{suffix}-draft",
        "info": {
            "name": f"{goal_kind} observation (mock drafter, read-only)",
            "author": "fusion-v2 mock drafter (offline test double)",
            "severity": "info",
            "classification": {"cve-id": cve_id},
            "metadata": {"product": str(goal.get("component") or ""),
                         "product_tokens": product_tokens},
        },
        "http": [http],
        "rq_c1": rq,
    }


class MockTemplateDrafter:
    """Deterministic offline stand-in for the drafter model (D-082 §2 tests).

    Not a model: it returns one canned YAML for ``CVE-2017-1001000`` and a
    reasoned ``pending`` for anything else.  It exists so the *mechanism* can be
    exercised offline; the run manifest records ``provider="mock"``.

    ``scripted`` adds a per-CVE sequence of raw answers (first call -> first item,
    second call -> second item, ... the last item repeats).  That is how the
    D-085 schema-repair turn is exercised offline without a real model: e.g.
    ``{CVE: [answer_without_rq_c1, complete_answer]}``.  ``calls`` keeps every
    invocation (messages included) so a test can inspect the repair feedback.
    """

    role = DRAFTER_ROLE
    name = "mock-drafter"
    model = "mock-drafter-v1"

    def __init__(self, drafts: Optional[Dict[str, str]] = None,
                 pending: Optional[Dict[str, str]] = None,
                 scripted: Optional[Dict[str, object]] = None):
        self.drafts = {str(k).upper(): v for k, v in (drafts or {"CVE-2017-1001000": _MOCK_DRAFT_YAML}).items()}
        self.pending = {str(k).upper(): v for k, v in (pending or {}).items()}
        self.scripted = {
            str(key).upper(): [str(item) for item in list(value or [])]
            for key, value in (scripted or {}).items()
        }
        self.calls: List[dict] = []

    @staticmethod
    def _context(messages) -> dict:
        """The drafter payload of a call (repair turns carry no ``cve_id``)."""
        parsed: List[dict] = []
        for message in messages or []:
            if message.get("role") != "user":
                continue
            try:
                value = json.loads(message.get("content") or "")
            except (TypeError, ValueError):
                continue
            if isinstance(value, dict):
                parsed.append(value)
        for value in parsed:
            if value.get("cve_id"):
                return value
        return parsed[-1] if parsed else {}

    def complete(self, messages, tools=None, json_mode=False) -> str:
        context = self._context(messages)
        cve_id = str(context.get("cve_id") or "").upper()
        repair = is_schema_repair_turn(messages)
        self.calls.append({
            "cve_id": cve_id,
            "kind": "schema_repair" if repair else "initial",
            "n_messages": len(list(messages or [])),
            "messages": list(messages or []),
        })
        queue = self.scripted.get(cve_id)
        if queue:
            index = sum(1 for call in self.calls if call["cve_id"] == cve_id) - 1
            return queue[min(index, len(queue) - 1)]
        if cve_id in self.pending:
            return json.dumps({
                "kind": "template_draft",
                "state": "pending",
                "reason": self.pending[cve_id],
            })
        goal = context.get("observation_goal") or {}
        if isinstance(goal, dict) and goal.get("goal_kind") and goal.get("surfaces"):
            # D-097 §2: answer the typed goal (request + matcher/extractor + contract
            # + source references) instead of a canned CVE template.
            document = mock_goal_document(goal, cve_id)
            return json.dumps({"kind": "template_draft",
                               "yaml": yaml_safe.dump_yaml(document)})
        yaml_text = self.drafts.get(cve_id)
        if yaml_text is None:
            return json.dumps({
                "kind": "template_draft",
                "state": "pending",
                "reason": (
                    "mock drafter: no authored template for this CVE (offline test double); "
                    "a real model run is required before this branch can schedule anything"
                ),
            })
        return json.dumps({"kind": "template_draft", "yaml": yaml_text})


def drafter_provider(*, environ=None, base_url: Optional[str] = None,
                     model: Optional[str] = None, transport=None,
                     request_settings: Optional[dict] = None) -> Tuple[Optional[object], Optional[str]]:
    """Build the real DeepSeek drafter, or return ``(None, precise_reason)``.

    No fallback: the drafter has its own key/model variables and a missing one
    leaves the branch ``pending`` (the caller records the reason).
    """
    import os

    from provider.deepseek import DeepseekProvider, ProviderError

    env = os.environ if environ is None else environ
    effective_model = model or env.get(DRAFTER_MODEL_ENV)
    if not (isinstance(effective_model, str) and effective_model.strip()):
        return None, f"{DRAFTER_MODEL_ENV} is not set (no hidden default model)"
    if not (env.get(DRAFTER_KEY_ENV) or "").strip():
        return None, f"{DRAFTER_KEY_ENV} is not set (no fallback key is used)"
    try:
        provider = DeepseekProvider(
            DRAFTER_ROLE,
            base_url=base_url or "https://api.deepseek.com",
            model=effective_model.strip(),
            environ=env,
            key_env=DRAFTER_KEY_ENV,
            model_env=DRAFTER_MODEL_ENV,
            request_settings=request_settings or {},
            transport=transport,
            # D-086 §2: keep a malformed (e.g. JSON+prose) answer so the one
            # schema-repair turn can see it instead of losing it at the provider.
            preserve_invalid_output=True,
        )
    except ProviderError as exc:
        return None, f"drafter provider could not be configured: {exc}"
    return provider, None
