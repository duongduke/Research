"""Live adapter (Arm U) — one transport request per check, evidence from this run.

The adapter is deliberately thin and interpretation-free (live spec §2.4):

1. resolve the opaque assessment id to the evaluator-side case;
2. resolve the **effective** request of the check (live contract v2 §12:
   ``request_overrides[check_id]`` merged onto the frozen mapping request, then
   ``probe_additions[cve_id][check_id].request``, then the mapping request from
   :meth:`adapters.knowledge.KnowledgeAdapter.probe_request`);
3. enforce it with :func:`runtime.policy.validate_check_request`;
4. perform the request (redirects handled **per hop**, validated *before* the
   hop is followed, max 3 hops);
5. store the verbatim exchange under ``raw_dir/<assessment_id>/<check>-<n>.txt``
   and register it in the run :class:`runtime.raw_manifest.RawManifest`
   (sha256 + bytes + timestamp, ``source="live"``);
6. build a bounded redacted excerpt and record it;
7. return records shaped exactly like :class:`adapters.evidence.EvidenceReplayAdapter`.

Hard properties:

* evidence belongs to **this run** — the raw file is written here, and there is
  no fallback to a historical artifact;
* every transport error / timeout / blocked redirect becomes ``unavailable``
  with **no predicate value** (a failed request is not evidence of absence);
* no ground truth, label, predicate value or B is written by the adapter.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlsplit

from adapters.knowledge import public_text
from adapters.post_pins import POST_PINS_PATH, load_post_pins, pins_for
from runtime.auth_admission import auth_probe_authorizes
from runtime.auth_secrets import (
    auth_provenance,
    describe_registry,
    load_auth_registry,
)
from runtime.policy import (
    origin_of,
    redact,
    validate_check_request,
    validate_redirect,
    wire_body,
)
from runtime.raw_manifest import RawManifest
from runtime.state_changing import (
    read_state_change_response,
    state_changing_probe_allowance,
    state_changing_probe_authorizes,
)

__all__ = [
    "LiveAdapter",
    "LiveContracts",
    "LIVE_CONTRACTS_PATH",
    "AUTH_PROBES_PATH",
    "AUTH_PROBES_SCHEMA",
    "load_live_contracts",
    "load_auth_probes",
    "EXCERPT_BUDGETS_PATH",
    "EXCERPT_BUDGETS_SCHEMA",
    "MAX_EXCERPT_CHARS_CEILING",
    "load_excerpt_budgets",
    "REDIRECT_STATUSES",
    "DEFAULT_MAX_HOPS",
    "DEFAULT_MAX_CHARS",
]
REPO = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parents[1]
#: Executable contracts for **live raw responses** (live spec §10 F1).  The
#: replay contract ``config/evidence-contracts.json`` (d4f691c4…) is untouched
#: and stays authoritative for offline-replay / evidence-replay / smoke.
LIVE_CONTRACTS_PATH = HERE / "config" / "evidence-contracts-live.json"

# -- GĐ4 / D-110 §3, D-111 §2: the authenticated-probe layer ----------------- #
#: ``{cve_id: {check_id: {role, note?}}}`` — **which** probe carries **which**
#: lab-provisioned credential.  It is a **separate layer**, exactly as the D-089
#: post pins are: the pinned live contract stays byte-identical (v7
#: ``82f7f7e7…``), so the campaign freeze manifest and every anchor test keep
#: their meaning, and the auth arm can be reviewed on its own.  The effective
#: request is still the contract's request (D-064/D-065 mechanism); this layer
#: only *adds* the credential header at dispatch time, after the request policy
#: has accepted the request and after the auth admission has accepted the role.
AUTH_PROBES_PATH = HERE / "config" / "auth-probes-d110.json"
AUTH_PROBES_SCHEMA = "fusion-v2/auth-probes-1"
#: A contract never carries a credential itself: an auth header hard-coded in a
#: mapping/contract entry is refused (it would put a secret on disk and in the
#: frozen mapping).
FORBIDDEN_AUTH_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie"})

REDIRECT_STATUSES = (301, 302, 303, 307, 308)
DEFAULT_MAX_HOPS = 3
DEFAULT_MAX_CHARS = 8000

# -- bounded per-probe excerpt budgets (2026-11-23) -------------------------- #
#: ``DEFAULT_MAX_CHARS`` stays the **global** view budget (D-070 §2a: the head is
#: cut there and extra bytes only come from contract-anchor windows below).  A
#: *prose-only* mapping probe declares no executable pattern, so
#: :func:`_anchor_patterns` cannot place a window on its decisive token: a token
#: that sits past the head is simply not in the view the worker/verifier reads
#: (CVE-2015-3440 ``probe_comment_form``: ``commentform`` at byte 78,574 of an
#: ~81 KB page vs an 8,000-char view).
#:
#: The fix is **not** a global raise.  This file declares a bounded override for
#: named ``(cve_id, check_id)`` pairs only; every other probe keeps
#: ``DEFAULT_MAX_CHARS`` and the anchor-window behaviour.  Each entry must carry a
#: rationale and stays below:data:`MAX_EXCERPT_CHARS_CEILING`, so the view remains
#: bounded and reviewable.  An override that is smaller than the default is a
#: configuration error (it could only remove evidence).
EXCERPT_BUDGETS_PATH = HERE / "config" / "excerpt-budgets.json"
EXCERPT_BUDGETS_SCHEMA = "fusion-v2/excerpt-budgets-1"
MAX_EXCERPT_CHARS_CEILING = 262144

# -- signal-preserving excerpt (Fix 1, D-070 §2a) --------------------------- #
#: Literal anchors shorter than this are not used to place a match window
#: (short runs match almost anywhere and would only add noise).
MIN_ANCHOR_CHARS = 4
#: Characters kept on each side of a contract anchor that lies beyond the head.
MATCH_WINDOW_RADIUS = 1200
#: Windows closer than this are merged into one contiguous slice.
MATCH_WINDOW_MERGE_GAP = 200
#: Upper bound on the number of extra windows appended after the head slice.
#: Eight windows is still bounded in **bytes** by :data:`MAX_WINDOW_BYTES`, so a
#: view with many contract anchors stays small; the count is a sanity bound, not
#: the size bound (Fix 2, D-070 §8: dropping the whole merged span because it was
#: too large turned omitted evidence into false absence).
MAX_MATCH_WINDOWS = 8
#: Upper bound on the extra bytes the windows may add to one excerpt.
MAX_WINDOW_BYTES = 12000
#: Smallest radius a signal window may be shrunk to before an anchor is declared
#: uncovered (the anchor token itself plus a little context must still fit).
MIN_WINDOW_RADIUS = 160
#: A contract-regex match longer than this is not used as a window anchor: the
#: verdict patterns are written to match across a whole document
#: (``(?s)HTTP/1\\.1 200\\b.*?token``), so their span says nothing about *where*
#: the decisive token is.  Such patterns fall back to the literal-run hints.
MAX_ANCHOR_SPAN = 2 * MATCH_WINDOW_RADIUS
#: Regex syntax characters: a literal anchor never spans one of these.
_REGEX_META = set("()[]{}|*+?^$.")


class LiveContracts(dict):
    """Checks map for live contracts, carrying its own provenance metadata.

    Behaves exactly like the ``checks`` mapping the rest of the runtime expects
    (``{check_id: contract}``), so it can be passed as ``evidence_contracts`` to
    the adapter/coordinator/verifier.  ``meta`` holds path/sha256/version;
    ``request_overrides`` and ``probe_additions`` are the v2 live-only layers
    (§12 D-064/D-065) that never amend the frozen mapping.  ``body_required`` is
    the v5 per-check completeness flag (Fix 1, D-070 §8): ``False`` only for
    checks whose decisive signal is the status line / a response header.
    ``post_pins`` is the D-089 layer (``{(cve, check): spec}``, see
    :mod:`adapters.post_pins`); it is a **separate** layer so the contract file's
    own ``request_overrides`` inventory stays exactly as written.
    """

    def __init__(self, checks: dict, meta: dict, request_overrides: Optional[dict] = None,
                 probe_additions: Optional[dict] = None,
                 body_required: Optional[dict] = None,
                 post_pins: Optional[dict] = None,
                 post_pins_meta: Optional[dict] = None,
                 auth: Optional[dict] = None,
                 auth_meta: Optional[dict] = None):
        super().__init__(checks)
        self.meta = dict(meta)
        #: ``{check_id: {headers|method|path|body, ...}}`` — merged onto the mapping request.
        self.request_overrides = copy.deepcopy(dict(request_overrides or {}))
        #: ``{cve_id: {check_id: {request, maps_to, extract/true_when/..., validation_status}}}``.
        self.probe_additions = copy.deepcopy(dict(probe_additions or {}))
        #: ``{check_id: bool}`` — does a determinate claim need the **body**?
        #: Defaults to True for every check that is not listed (conservative):
        #: a probe with no executable contract, or a body-token contract, cannot
        #: decide a claim from an incomplete response (Fix 1, D-070 §8).
        self.body_required = copy.deepcopy(dict(body_required or {}))
        #: ``{(cve_id, check_id): pin}`` — the D-089 pinned observation POST bodies.
        self.post_pins = copy.deepcopy(dict(post_pins or {}))
        self.post_pins_meta = copy.deepcopy(dict(post_pins_meta or {}))
        #: ``{(cve_id, check_id): {"role": role, "note": ...}}`` — the D-110 auth
        #: layer.  A **reference only**: the credential kind/ref/value live in the
        #: gitignored store (:mod:`runtime.auth_secrets`).
        self.auth = copy.deepcopy(dict(auth or {}))
        self.auth_meta = copy.deepcopy(dict(auth_meta or {}))

    def requires_body(self, check_id: str) -> bool:
        """True unless the contract declares the signal is header/status-only."""
        return bool(self.body_required.get(check_id, True))

    @property
    def sha256(self) -> str:
        return self.meta.get("sha256", "")

    def provenance(self) -> dict:
        return dict(self.meta)


def load_auth_probes(path: Optional[Path] = None) -> dict:
    """Load the GĐ4 auth layer (``config/auth-probes-d110.json``).

    Returns ``{"auth": {(cve_id, check_id): {"role", "note"}}, "meta": {...}}``.
    A missing file is not an error (no auth probe is declared; the unauth arm is
    untouched), so nothing can silently acquire a credential.

    The document is validated strictly because it is the only place that decides
    *which* request carries a credential:

    * schema pinned (a hand-edited file cannot be mistaken for the declared shape);
    * keys are exactly ``{role, note}`` — ``kind``/``ref_name``/a header value
      belong to the gitignored store, and declaring them here would duplicate the
      trust boundary;
    * the CVE must be in the D-110 allowance and the method implied by that entry
      is re-checked at admission (this loader only checks the reference shape).
    """
    path = Path(path or AUTH_PROBES_PATH)
    rel = str(path.relative_to(REPO)) if path.exists() and REPO in path.parents else str(path)
    empty = {"auth": {}, "meta": {"path": rel, "sha256": None, "loaded": False,
                                  "n_bindings": 0, "schema": AUTH_PROBES_SCHEMA,
                                  "bindings": []}}
    if not path.exists():
        return empty
    data = path.read_bytes()
    document = json.loads(data.decode("utf-8"))
    if not isinstance(document, dict):
        raise ValueError(f"auth probes document must be an object: {path}")
    unknown = sorted(set(document) - {"schema", "decision", "note", "auth"})
    if unknown:
        raise ValueError(f"auth probes document has unknown key(s) {unknown}: {path}")
    schema = str(document.get("schema") or "")
    if schema != AUTH_PROBES_SCHEMA:
        raise ValueError(f"auth probes schema {schema!r} != {AUTH_PROBES_SCHEMA!r}: {path}")
    per_cve = document.get("auth")
    if not isinstance(per_cve, dict):
        raise ValueError(f"auth probes 'auth' must be an object: {path}")
    bindings: Dict[tuple, dict] = {}
    for cve_id, per_probe in per_cve.items():
        cve = str(cve_id or "").strip().upper()
        if not cve.startswith("CVE-") or not isinstance(per_probe, dict):
            raise ValueError(f"auth probes needs CVE-* keys mapping to objects: {path}")
        for check_id, spec in per_probe.items():
            key = str(check_id or "").strip()
            if not key:
                raise ValueError(f"auth probes binding needs a check id: {path}")
            if not isinstance(spec, dict):
                raise ValueError(f"auth binding {cve}.{key} must be an object: {path}")
            bad = sorted(set(spec) - {"role", "note"})
            if bad:
                raise ValueError(
                    f"auth binding {cve}.{key} has unknown key(s) {bad} (only the role "
                    f"is declared here; kind/ref_name live in the gitignored store): {path}")
            role = str(spec.get("role") or "").strip()
            if not role:
                raise ValueError(f"auth binding {cve}.{key} needs a role: {path}")
            note = spec.get("note")
            if note is not None and not isinstance(note, str):
                raise ValueError(f"auth binding {cve}.{key} note must be a string: {path}")
            if (cve, key) in bindings:
                raise ValueError(f"duplicate auth binding {cve}.{key}: {path}")
            bindings[(cve, key)] = {"role": role, "note": note or ""}
    return {
        "auth": bindings,
        "meta": {
            "path": rel,
            "sha256": hashlib.sha256(data).hexdigest(),
            "loaded": True,
            "n_bindings": len(bindings),
            "schema": schema,
            "decision": document.get("decision"),
            "bindings": [
                {"cve_id": cve, "check_id": check, "role": spec["role"]}
                for (cve, check), spec in sorted(bindings.items())
            ],
        },
    }


def load_live_contracts(path: Path = LIVE_CONTRACTS_PATH, *,
                        post_pins_path: Optional[Path] = None,
                        post_pins: Optional[dict] = None,
                        apply_post_pins: bool = True,
                        auth_path: Optional[Path] = None,
                        apply_auth: bool = True) -> LiveContracts:
    """Load ``config/evidence-contracts-live.json`` and pin its sha256.

    ``apply_post_pins`` (default True) attaches the D-089 pin layer from
    ``config/post-pins-d089.json`` (:mod:`adapters.post_pins`) as
    ``LiveContracts.post_pins`` — a separate layer, so the contract file's own
    ``meta["n_request_overrides"]`` / ``request_overrides`` inventory is
    unchanged.  ``apply_post_pins=False`` reproduces the pre-D-089 behaviour
    exactly (used by tests that pin that behaviour).

    ``apply_auth`` (default True) attaches the GĐ4/D-110 authenticated-probe
    layer from ``config/auth-probes-d110.json`` as ``LiveContracts.auth`` — also
    a separate layer, for the same reason: the pinned live contract (v7
    ``82f7f7e7…``) is **not** amended and its sha256 does not move.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"live contracts not found: {path}")
    data = path.read_bytes()
    document = json.loads(data.decode("utf-8"))
    checks = document.get("checks")
    if not isinstance(checks, dict) or not checks:
        raise ValueError(f"live contracts file has no checks map: {path}")
    overrides = document.get("request_overrides") or {}
    additions = document.get("probe_additions") or {}
    body_required = document.get("body_required") or {}
    if not isinstance(overrides, dict) or not isinstance(additions, dict):
        raise ValueError(f"request_overrides / probe_additions must be objects: {path}")
    if not isinstance(body_required, dict):
        raise ValueError(f"body_required must be an object: {path}")
    for check_id, value in body_required.items():
        if check_id not in checks:
            raise ValueError(f"body_required names an unknown check {check_id!r}: {path}")
        if not isinstance(value, bool):
            raise ValueError(f"body_required[{check_id!r}] must be a boolean: {path}")
    for check_id, spec in overrides.items():
        if not isinstance(spec, dict):
            raise ValueError(f"request override for {check_id!r} must be an object: {path}")
    for cve_id, per_cve in additions.items():
        if not isinstance(per_cve, dict):
            raise ValueError(f"probe additions for {cve_id!r} must be an object: {path}")
        for check_id, spec in per_cve.items():
            if not isinstance(spec, dict) or not isinstance(spec.get("request"), dict):
                raise ValueError(
                    f"probe addition {cve_id}.{check_id} needs a request object: {path}"
                )
            if not spec.get("maps_to"):
                raise ValueError(f"probe addition {cve_id}.{check_id} needs maps_to: {path}")
    meta = {
        "path": str(path.relative_to(REPO)) if REPO in path.parents else str(path),
        "sha256": hashlib.sha256(data).hexdigest(),
        "version": document.get("version"),
        "n_checks": len(checks),
        "n_request_overrides": len(overrides),
        "n_probe_additions": sum(len(per_cve) for per_cve in additions.values()),
        "n_body_required_false": sum(1 for value in body_required.values() if value is False),
        "notes": list(document.get("notes") or []),
    }
    pin_layer = {}
    pin_meta = {}
    if apply_post_pins:
        loaded = post_pins if post_pins is not None else load_post_pins(
            post_pins_path or POST_PINS_PATH, request_overrides=overrides)
        pin_layer = loaded.get("pins") or {}
        pin_meta = {key: value for key, value in loaded.items() if key != "pins"}
        meta["post_pins"] = pin_meta
        meta["n_post_pins"] = len(pin_layer)
    auth_layer = {}
    auth_meta = {"loaded": False, "n_bindings": 0, "path": None, "sha256": None}
    if apply_auth:
        loaded_auth = load_auth_probes(auth_path)
        auth_layer = loaded_auth.get("auth") or {}
        auth_meta = dict(loaded_auth.get("meta") or {})
        meta["auth_probes"] = auth_meta
        meta["n_auth_probes"] = len(auth_layer)
    return LiveContracts(checks, meta, request_overrides=overrides,
                         probe_additions=additions, body_required=body_required,
                         post_pins=pin_layer, post_pins_meta=pin_meta,
                         auth=auth_layer, auth_meta=auth_meta)


def _rationale_text(value) -> str:
    """A rationale is a non-empty string or a list of non-empty lines."""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (list, tuple)):
        return " ".join(str(item).strip() for item in value if str(item or "").strip())
    return ""


def load_excerpt_budgets(path: Optional[Path] = None) -> dict:
    """Load the bounded per-``(CVE, check)`` excerpt budgets (optional file).

    Returns ``{"budgets": {(cve_id, check_id): max_chars}, "meta": {...}}``.  A
    missing file yields no overrides (the default view budget applies everywhere),
    so the loader can never silently widen a view.

    Every entry is validated: a named CVE/check, an integer budget that **widens**
    the default (``>= DEFAULT_MAX_CHARS``), a hard ceiling
    (:data:`MAX_EXCERPT_CHARS_CEILING`) and a non-empty rationale.  The document's
    ``schema`` is pinned so a hand-edited file cannot be mistaken for the declared
    shape, and an unknown key in an entry is rejected (no silent typo).
    """
    path = Path(path or EXCERPT_BUDGETS_PATH)
    rel = str(path.relative_to(REPO)) if path.exists() and REPO in path.parents else str(path)
    if not path.exists():
        return {"budgets": {}, "meta": {"path": rel, "sha256": None, "loaded": False,
                                        "n": 0, "schema": EXCERPT_BUDGETS_SCHEMA}}
    data = path.read_bytes()
    document = json.loads(data.decode("utf-8"))
    schema = str(document.get("schema") or "")
    if schema != EXCERPT_BUDGETS_SCHEMA:
        raise ValueError(f"excerpt budgets schema {schema!r} != {EXCERPT_BUDGETS_SCHEMA!r}: {path}")
    allowed = {"cve_id", "check_id", "max_chars", "rationale"}
    budgets: Dict[tuple, int] = {}
    for entry in document.get("budgets") or []:
        if not isinstance(entry, dict):
            raise ValueError(f"excerpt budget entries must be objects: {path}")
        unknown = sorted(set(entry) - allowed)
        if unknown:
            raise ValueError(f"unknown excerpt budget key(s) {unknown}: {path}")
        cve_id = str(entry.get("cve_id") or "").strip().upper()
        check_id = str(entry.get("check_id") or "").strip()
        if not cve_id or not check_id:
            raise ValueError(f"an excerpt budget needs cve_id and check_id: {path}")
        limit = entry.get("max_chars")
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise ValueError(f"excerpt budget max_chars must be an integer: {path}")
        if limit < DEFAULT_MAX_CHARS:
            raise ValueError(
                f"excerpt budget {cve_id}.{check_id} narrows the default view "
                f"({limit} < {DEFAULT_MAX_CHARS}); a budget may only widen it: {path}")
        if limit > MAX_EXCERPT_CHARS_CEILING:
            raise ValueError(
                f"excerpt budget {cve_id}.{check_id} exceeds the ceiling "
                f"{MAX_EXCERPT_CHARS_CEILING}: {path}")
        if not _rationale_text(entry.get("rationale")):
            raise ValueError(f"excerpt budget {cve_id}.{check_id} needs a rationale: {path}")
        key = (cve_id, check_id)
        if key in budgets:
            raise ValueError(f"duplicate excerpt budget {cve_id}.{check_id}: {path}")
        budgets[key] = int(limit)
    return {
        "budgets": budgets,
        "meta": {
            "path": rel,
            "sha256": hashlib.sha256(data).hexdigest(),
            "loaded": True,
            "n": len(budgets),
            "schema": schema,
            "entries": [
                {"cve_id": cve_id, "check_id": check_id, "max_chars": limit}
                for (cve_id, check_id), limit in sorted(budgets.items())
            ],
        },
    }



def _allowed_paths_from_knowledge(knowledge) -> List[str]:
    """Paths the case's own probes may touch (same rule as ``cli._allowed_paths``)."""
    paths = set()
    for contract in ((knowledge.interpretation_contracts or {}).get("probes") or {}).values():
        request = (contract or {}).get("request") or {}
        path = request.get("path")
        if not isinstance(path, str):
            continue
        try:
            paths.add(urlsplit(path).path or "/")
        except ValueError:
            paths.add("/")
    return sorted(paths) or ["/"]


def _headers_to_dict(headers) -> Dict[str, str]:
    """``["Name: value"]`` -> ``{name: value}`` (names kept as written)."""
    out: Dict[str, str] = {}
    if isinstance(headers, dict):
        return {str(k): str(v) for k, v in headers.items()}
    for item in headers or []:
        if not isinstance(item, str) or ":" not in item:
            continue
        name, value = item.split(":", 1)
        out[name.strip()] = value.strip()
    return out


def _header_name(entry) -> Optional[str]:
    """Header name of a ``"Name: value"`` entry, or ``None`` for a prose note."""
    if not isinstance(entry, str) or ":" not in entry:
        return None
    name = entry.split(":", 1)[0].strip()
    return name or None


def _merge_request(base: dict, override: dict) -> dict:
    """Merge a live contract ``request_overrides`` entry onto a mapping request.

    ``method`` / ``path`` / ``body`` replace the mapping values when present.
    ``headers`` are appended to the mapping headers, skipping a name the mapping
    already sets (the mapping stays the source for its own headers) and skipping
    prose notes (entries without ``':'``), which are never sent.
    """
    merged = copy.deepcopy(dict(base or {}))
    if not isinstance(override, dict):
        return merged
    for key in ("method", "path", "body"):
        if key in override:
            merged[key] = copy.deepcopy(override[key])
    extra = override.get("headers")
    if extra:
        headers = merged.get("headers")
        headers = copy.deepcopy(headers) if isinstance(headers, list) else []
        present = {name.lower() for name in (_header_name(item) for item in headers) if name}
        for item in extra if isinstance(extra, list) else [extra]:
            name = _header_name(item)
            if not name or name.lower() in present:
                continue
            headers.append(item)
            present.add(name.lower())
        merged["headers"] = headers
    return merged


def _pattern_literals(pattern: str) -> List[str]:
    """Literal runs (``>= MIN_ANCHOR_CHARS``) declared by a regex pattern.

    Used only to place a match window: the excerpt must keep the region the
    contract talks about.  Character classes, quantifiers, groups, anchors and
    class shorthands (``\\s``, ``\\d``, ...) break a run; an escaped metachar
    (``\\.``) contributes the literal character.
    """
    runs: List[str] = []
    current: List[str] = []
    index = 0
    length = len(pattern)

    def flush() -> None:
        literal = "".join(current)
        if len(literal) >= MIN_ANCHOR_CHARS:
            runs.append(literal)
        current.clear()

    while index < length:
        char = pattern[index]
        if char == "\\":
            nxt = pattern[index + 1] if index + 1 < length else ""
            if nxt and nxt.isalnum():  # \s \d \w \b \B \A \Z ...
                flush()
                index += 2
                continue
            if nxt:
                current.append(nxt)
                index += 2
                continue
            flush()
            index += 1
            continue
        if char == "[":
            flush()
            scan = index + 1
            if scan < length and pattern[scan] in "^]":
                scan += 1
            while scan < length:
                if pattern[scan] == "\\":
                    scan += 2
                    continue
                if pattern[scan] == "]":
                    scan += 1
                    break
                scan += 1
            index = scan
            continue
        if char in _REGEX_META:
            flush()
            index += 1
            continue
        current.append(char)
        index += 1
    flush()
    return runs


def _declared_patterns(contract: dict, *, excerpt_only: bool) -> List[str]:
    """Machine-readable regexes a check's contract declares.

    ``extract.patterns`` is always included.  ``excerpt_only`` keeps only the
    verdict patterns evaluated on the **excerpt** (``on`` != ``extracted``): a
    pattern evaluated on the extracted token (``^[0-9.]+$``) says nothing about
    *where* the token lives, so it cannot place a window.  Nothing outside the
    contract is consulted — no ground truth, label or reference verdict.
    """
    if not isinstance(contract, dict):
        return []
    patterns: List[str] = []
    extract = contract.get("extract") or {}
    if isinstance(extract, dict):
        patterns.extend(str(p) for p in (extract.get("patterns") or []) if p)
    for key in ("true_when", "false_when", "ambiguity_when"):
        spec = contract.get(key)
        if not isinstance(spec, dict) or not spec.get("pattern"):
            continue
        if excerpt_only and str(spec.get("on") or "excerpt") == "extracted":
            continue
        patterns.append(str(spec["pattern"]))
    return patterns


def _contract_patterns(contract: dict) -> List[str]:
    """Every machine-readable regex a check's contract declares.

    Prose-style checks declare no extractor and carry their decisive signal in
    ``true_when`` / ``false_when`` / ``ambiguity_when``; those patterns are
    contract-declared too.
    """
    return _declared_patterns(contract, excerpt_only=False)


def _byte_offset(text: str, index: int) -> int:
    """UTF-8 byte offset of a character index in ``text``."""
    return len(text[:index].encode("utf-8"))


def _anchor_patterns(contract: dict) -> List[str]:
    """Patterns that locate the decisive region of the **raw text**.

    ``extract.patterns`` plus the verdict patterns evaluated on the excerpt; see
    :func:`_declared_patterns`.  These are the only patterns a signal window may
    be placed on (Fix 1/Fix 3).
    """
    return _declared_patterns(contract, excerpt_only=True)


def _pattern_anchors(full: str, head_end: int, patterns: List[str]) -> List[tuple]:
    """Anchors ``(start, end, rank)`` that place the signal windows.

    ``rank 0`` is the **real match of the contract regex** on the raw text
    (``re.search(pattern, full)`` — Fix 3, D-070 §8: a literal that merely occurs
    earlier, e.g. ``content="other"`` before the WordPress generator meta, must
    not decide where the view looks).  ``rank 1`` is a literal run declared by the
    pattern, kept as a *search hint* for patterns whose own match is useless
    (zero-width lookaheads, document-wide ``(?s).*?`` verdict patterns).

    Anchors already visible inside the head add nothing.
    """
    anchors: List[tuple] = []
    seen = set()

    def add(start: int, end: int, rank: int) -> None:
        if end <= head_end:  # fully inside the head: already visible
            return
        key = (start, end, rank)
        if key in seen:
            return
        seen.add(key)
        anchors.append((start, end, rank))

    for pattern in patterns:
        try:
            match = re.search(pattern, full, re.MULTILINE)
        except re.error:  # pragma: no cover - contracts are compiled in tests
            match = None
        if match is not None and 0 < (match.end() - match.start()) <= MAX_ANCHOR_SPAN:
            add(match.start(), match.end(), 0)
        for literal in _pattern_literals(pattern):
            start = 0
            while True:
                found = full.find(literal, start)
                if found < 0:
                    break
                if found >= head_end:
                    add(found, found + len(literal), 1)
                    break
                start = found + 1
    return anchors


def _windows_for(full: str, head_end: int, anchors: List[tuple],
                 radius: int, merge_gap: int):
    """Head end + windows for one radius (anchors already priority-ordered)."""
    head = head_end
    windows: List[List[int]] = []
    for start, end, _rank in anchors:
        window_start = max(0, start - radius)
        window_end = min(len(full), end + radius)
        if window_start <= head:
            # a window touching the head is folded into the head slice so the kept
            # text stays contiguous (an inserted marker could split a token).
            head = max(head, window_end)
            continue
        for window in windows:
            if window_start <= window[1] + merge_gap and window_end >= window[0] - merge_gap:
                window[0] = min(window_start, window[0])
                window[1] = max(window_end, window[1])
                break
        else:
            windows.append([window_start, window_end])
    # a window that the head grew over is already visible: drop/re-clip it
    return head, [[max(start, head), end] for start, end in windows if end > head]


def _windows_bytes(full: str, windows) -> int:
    return sum(_byte_offset(full, end) - _byte_offset(full, start) for start, end in windows)


def _radius_ladder(radius: int) -> List[int]:
    """Descending radii tried when the default window does not fit the budget."""
    values = [radius]
    current = radius
    while current > MIN_WINDOW_RADIUS:
        current = max(MIN_WINDOW_RADIUS, current * 3 // 4)
        if current not in values:
            values.append(current)
    return values


def _signal_windows(full: str, head_end: int, patterns: List[str],
                    radius: int = MATCH_WINDOW_RADIUS,
                    merge_gap: int = MATCH_WINDOW_MERGE_GAP,
                    max_windows: int = MAX_MATCH_WINDOWS,
                    max_bytes: int = MAX_WINDOW_BYTES):
    """Extra slices to append when a contract anchor matched past the head.

    Returns ``(head_end, windows, gaps)``.  ``head_end`` may be extended when the
    first window touches the head (the two slices stay contiguous).  ``gaps`` are
    the ``(start, end)`` slices that could **not** be kept; a non-empty ``gaps``
    means the view is coverage-incomplete and absence inside it is not evidence
    (Fix 2, D-070 §8).

    Fix 2/Fix 3 behaviour:

    * the largest radius that keeps **every** anchor inside the byte budget is
      used, so an oversized merged span is split into smaller windows around each
      anchor instead of being dropped as a whole;
    * anchors are ordered ``(rank, position)`` — the contract's own regex match
      first, literal hints after it — so a tight budget keeps the real signal;
    * when even the smallest radius cannot hold every anchor, the windows that do
      fit are kept and the rest are reported in ``gaps``.
    """
    anchors = _pattern_anchors(full, head_end, patterns)
    if not anchors:
        return head_end, [], []

    ordered = sorted(anchors, key=lambda item: (item[2], item[0]))
    for candidate in _radius_ladder(radius):
        head, windows = _windows_for(full, head_end, ordered, candidate, merge_gap)
        if windows and len(windows) <= max_windows and _windows_bytes(full, windows) <= max_bytes:
            return head, [(start, end) for start, end in windows], []

    # nothing fits at any radius: keep what fits, report the rest as gaps
    head, windows = _windows_for(full, head_end, ordered, MIN_WINDOW_RADIUS, merge_gap)
    kept: List[tuple] = []
    gaps: List[tuple] = []
    used = 0
    for start, end in windows:
        size = _byte_offset(full, end) - _byte_offset(full, start)
        if len(kept) >= max_windows or used + size > max_bytes:
            gaps.append((start, end))
            continue
        kept.append((start, end))
        used += size
    return head, kept, gaps


class LiveAdapter:
    """Live HTTP acquisition for one run (loopback targets, read-only)."""

    acquisition_mode = "live"
    is_live = True
    tool_name = "live-http"
    tool_version = "live-http-1"

    def __init__(
        self,
        bridge,
        knowledge,
        transport,
        target_config: dict,
        raw_dir,
        raw_manifest: Optional[RawManifest] = None,
        evidence_contracts: Optional[dict] = None,
        repo_root: Path = REPO,
        max_hops: int = DEFAULT_MAX_HOPS,
        max_chars: int = DEFAULT_MAX_CHARS,
        timeout: float = 10.0,
        excerpt_budgets: Optional[dict] = None,
        excerpt_budgets_meta: Optional[dict] = None,
        auth_registry: Optional[dict] = None,
        auth_secret_directory=None,
        auth_resolver=None,
    ):
        self.bridge = bridge
        self.knowledge = knowledge
        self.transport = transport
        self.target_config = dict(target_config or {})
        self.repo_root = Path(repo_root)
        self.raw_dir = Path(raw_dir)
        self.manifest = raw_manifest or RawManifest("adhoc-live", repo_root=self.repo_root)
        contracts = evidence_contracts or {}
        # accept either the checks map or the whole evidence-contracts document
        self.contracts = contracts.get("checks") if isinstance(contracts.get("checks"), dict) else contracts
        # live contract v2 (§12): request_overrides / probe_additions are carried
        # by the live contract object itself; replay contracts have neither.
        overrides = getattr(contracts, "request_overrides", None)
        additions = getattr(contracts, "probe_additions", None)
        if overrides is None and isinstance(contracts, dict):
            overrides = contracts.get("request_overrides")
        if additions is None and isinstance(contracts, dict):
            additions = contracts.get("probe_additions")
        self.request_overrides = copy.deepcopy(dict(overrides or {}))
        self.probe_additions = copy.deepcopy(dict(additions or {}))
        #: D-089 pin layer: ``{(cve_id, check_id): pin}`` — the three observation
        #: POST bodies, applied **last** so the pinned wire body always wins.
        self.post_pins = copy.deepcopy(pins_for(contracts))
        self.post_pins_meta = copy.deepcopy(
            dict(getattr(contracts, "post_pins_meta", None) or {}))
        #: GĐ4/D-110 auth layer: ``{(cve_id, check_id): {"role", "note"}}`` — a
        #: **reference** only.  Empty unless the live contract object carries it,
        #: so a replay/demo adapter never attaches a credential.
        auth_layer = getattr(contracts, "auth", None)
        if auth_layer is None and isinstance(contracts, dict):
            auth_layer = contracts.get("auth")
        self.auth_roles = copy.deepcopy(dict(auth_layer or {}))
        self.auth_probes_meta = copy.deepcopy(
            dict(getattr(contracts, "auth_meta", None) or {}))
        #: The credential **registry** (references only) and the secret directory.
        #: ``auth_registry=None`` means "not loaded yet": the store is read lazily,
        #: and only when a probe actually declares a role, so the unauth arm has no
        #: dependency on it.  Tests inject a fake registry + a temporary directory.
        self.auth_registry = auth_registry
        self.auth_secret_directory = auth_secret_directory
        self.auth_resolver = auth_resolver
        #: Audit trail of every auth declaration that was evaluated (no values).
        self._auth_events: List[dict] = []
        #: Registry-load failures, kept separate so ``auth.probes`` only ever
        #: contains probe decisions with a cve/check (a report can iterate it).
        self._auth_store_errors: List[dict] = []
        #: ``{raw artifact path: n occurrences redacted}`` for the raw captures.
        self._raw_redactions: Dict[str, int] = {}
        self.max_hops = int(max_hops)
        self.max_chars = int(max_chars)
        #: Bounded per-probe view budgets (2026-11-23): ``{(cve_id, check_id): chars}``.
        #: Empty by default, so every probe keeps ``max_chars`` exactly as before.
        self.excerpt_budgets = {
            (str(cve), str(check)): int(limit)
            for (cve, check), limit in dict(excerpt_budgets or {}).items()
        }
        self.excerpt_budgets_meta = copy.deepcopy(dict(excerpt_budgets_meta or {}))
        self.timeout = float(timeout)
        self._index: Dict[tuple, int] = {}
        self._provenance: List[dict] = []
        self.blocked_hops: List[dict] = []
        self.redirect_evidence: List[dict] = []
        self.failures: List[dict] = []
        #: D-107: ``(assessment_id, check_id)`` of every state-changing probe that
        #: actually ran (bounded to one) and its restore obligation.
        self._state_changes_done: set = set()
        self._state_change_records: List[dict] = []

    # -- case view ------------------------------------------------------- #
    def has_case(self, assessment_id: str) -> bool:
        return self.bridge.real_case_id(assessment_id) is not None

    def case_for(self, assessment_id: str) -> dict:
        return self.bridge.case_view(assessment_id)

    # -- request construction ------------------------------------------- #
    def _addition_for(self, cve_id: str, check_id: str) -> Optional[dict]:
        """Live contract v2 probe addition for one (CVE, check), if any."""
        per_cve = (self.probe_additions or {}).get(cve_id) or {}
        spec = per_cve.get(check_id) if isinstance(per_cve, dict) else None
        return spec if isinstance(spec, dict) else None

    def request_source(self, cve_id: str, check_id: str) -> str:
        """Which layer supplied the effective request: pin / override / addition / mapping."""
        if self._pin_for(cve_id, check_id):
            return "post_pin"
        if isinstance((self.request_overrides or {}).get(check_id), dict):
            return "request_override"
        if self._addition_for(cve_id, check_id):
            return "probe_addition"
        return "mapping"

    def _pin_for(self, cve_id: str, check_id: str) -> Optional[dict]:
        """D-089 pin for one ``(CVE, check)``, if any."""
        spec = (self.post_pins or {}).get((cve_id, check_id))
        return spec if isinstance(spec, dict) else None

    # -- GĐ4 / D-110: authenticated-probe declarations -------------------- #
    def auth_declaration(self, cve_id: str, check_id: str) -> Optional[dict]:
        """The auth **reference** this probe declares, or ``None``.

        Two tolerated shapes, most specific first:

        1. ``probe_additions[cve][check].auth = {"role": …}`` — a probe the live
           contract itself adds;
        2. the separate auth layer ``auth-probes-d110.json``
           (``{(cve, check): {"role": …}}``), which is how a *mapping* probe gets a
           credential without the pinned contract or the frozen mapping moving.

        A declaration carries a **role only**; ``kind``/``ref_name`` come from the
        gitignored store, so the two cannot drift.
        """
        addition = self._addition_for(cve_id, check_id) or {}
        spec = addition.get("auth")
        if isinstance(spec, dict) and str(spec.get("role") or "").strip():
            return {"role": str(spec["role"]).strip(), "source": "probe_addition"}
        spec = (self.auth_roles or {}).get((str(cve_id), str(check_id)))
        if isinstance(spec, dict) and str(spec.get("role") or "").strip():
            return {"role": str(spec["role"]).strip(), "source": "auth_layer"}
        return None

    def auth_store(self) -> dict:
        """The registry (references only), loaded once; an empty one on failure."""
        if self.auth_registry is None:
            try:
                self.auth_registry = load_auth_registry()
            except (OSError, ValueError) as exc:
                self._auth_store_errors.append({
                    "stage": "store",
                    "reason": "auth_store_invalid",
                    "error": f"{type(exc).__name__}: {exc}",
                })
                self.auth_registry = {"roles": {}, "meta": {"loaded": False,
                                                            "n_roles": 0, "roles": {}}}
        return self.auth_registry

    def auth_provenance_block(self) -> dict:
        """The provenance ``auth`` block: references + audit, **never** a value."""
        store = describe_registry(self.auth_registry)
        return {
            "n_auth_probes": sum(1 for event in self._auth_events if event.get("admitted")),
            "n_auth_attempts": len(self._auth_events),
            "probes": [dict(event) for event in self._auth_events],
            "store_errors": [dict(event) for event in self._auth_store_errors],
            "declared_bindings": [
                {"cve_id": cve, "check_id": check, "role": spec.get("role")}
                for (cve, check), spec in sorted((self.auth_roles or {}).items())
            ],
            "store": store,
            "layer": dict(self.auth_probes_meta or {}),
            "credentials_recorded": False,
            "note": ("the credential value is read at admission time and is never written "
                     "to a record, an excerpt, a raw capture or this provenance block; the "
                     "raw request header is redacted before the artifact is hashed.  A "
                     "missing/empty layer means no probe declares a credential — P5 must pin "
                     "this layer in the freeze manifest so a mis-synced scanner fails the "
                     "staging gate instead of running an auth probe unauthenticated"),
        }

    def effective_request(self, cve_id: str, check_id: str) -> dict:
        """The request the live path sends and enforces (live spec §12 + D-089).

        Precedence — the frozen mapping (``5c611094…``, amended 2026-11-24) is never edited:

        1. ``request_overrides[check_id]`` merged onto the mapping request
           (e.g. the Joomla ``Accept`` header, D-064);
        2. ``probe_additions[cve_id][check_id].request`` for a probe that is
           not in the mapping (e.g. the RSSSL ``readme.txt`` probe, D-065);
        3. the mapping request itself (:meth:`KnowledgeAdapter.probe_request`);
        4. **last**, the D-089 pin for ``(cve_id, check_id)``: it replaces only
           the body (``{}`` for 10924, the benign 21661 body, no body for 6553),
           so v2 and the re-collected baselines send the same effective bytes.
           The loader guarantees a pin never changes method/path/headers and never
           collides with a ``request_overrides`` entry.
        """
        mapping_request = self.knowledge.probe_request(cve_id, check_id) or {}
        override = (self.request_overrides or {}).get(check_id)
        if isinstance(override, dict) and override:
            request = _merge_request(mapping_request, override)
        else:
            addition = self._addition_for(cve_id, check_id)
            added = (addition or {}).get("request")
            request = copy.deepcopy(added) if isinstance(added, dict) and added \
                else mapping_request
        pin = self._pin_for(cve_id, check_id)
        if pin:
            request = _merge_request(request, pin.get("request") or {})
        return request

    def allowed_paths_for(self, cve_id: str, knowledge=None) -> List[str]:
        """Allowed paths: mapping probes + live overrides + probe additions.

        A probe added by the live contract is not in the frozen mapping, so its
        path must be allow-listed explicitly; the check still passes the shared
        origin/path/traversal policy afterwards.  ``knowledge`` is the
        ``CVEKnowledge`` view (loaded here when omitted).

        D-106 adds the read-only condition-endpoint allowance for this CVE
        (:func:`runtime.policy.read_only_condition_paths`): the exact paths a
        scoped generated condition probe may GET, and only for the CVE that
        declares them.
        """
        if knowledge is None:
            knowledge = self.knowledge.get(cve_id)
        from runtime.policy import read_only_condition_paths

        paths = set(_allowed_paths_from_knowledge(knowledge))
        paths.update(read_only_condition_paths(cve_id))
        for spec in (self.request_overrides or {}).values():
            path = (spec or {}).get("path") if isinstance(spec, dict) else None
            if isinstance(path, str):
                paths.add(urlsplit(path).path or "/")
        per_cve = (self.probe_additions or {}).get(cve_id) or {}
        if isinstance(per_cve, dict):
            for spec in per_cve.values():
                request = (spec or {}).get("request") if isinstance(spec, dict) else None
                path = (request or {}).get("path") if isinstance(request, dict) else None
                if isinstance(path, str):
                    paths.add(urlsplit(path).path or "/")
        return sorted(paths) or ["/"]

    def _sent_request(self, contract_request: dict) -> dict:
        """The request the adapter is about to send (structure hook).

        It is the contract verbatim; this method exists so a test can simulate a
        divergent request (bug / tampered task) and check that the policy rejects
        it before a socket is opened.
        """
        return {
            "method": contract_request.get("method"),
            "path": contract_request.get("path"),
            "headers": contract_request.get("headers") or [],
            "body": contract_request.get("body"),
        }

    def _next_index(self, assessment_id: str, check_id: str) -> int:
        key = (assessment_id, check_id)
        index = self._index.get(key, 0)
        self._index[key] = index + 1
        return index

    def _raw_path(self, assessment_id: str, check_id: str, index: int) -> Path:
        return self.raw_dir / assessment_id / f"{check_id}-{index}.txt"

    # -- raw capture ------------------------------------------------------ #
    def _raw_text(self, method: str, url: str, headers: Dict[str, str],
                  body: Optional[bytes], response, redactions=None) -> str:
        """The verbatim exchange, with credential **values** redacted (D-110 §3).

        ``redactions`` is a list of secret strings that must not survive into the
        artifact (an attached ``Authorization``/``Cookie`` value and, for a basic
        credential, the token itself).  Every occurrence is replaced with
        ``<redacted>`` in both the request and the response section: a server that
        echoes a credential must not turn the evidence file into a secret store.
        The response's status line and structure are unchanged, so the capture is
        still the artefact the verifier/matcher reads.
        """
        lines = [f"{method} {url} HTTP/1.1"]
        lines.extend(f"{name}: {value}" for name, value in headers.items())
        lines.append("")
        if body:
            lines.append(body.decode("utf-8", errors="replace"))
        lines.append("--- response ---")
        lines.append(f"HTTP/1.1 {response.status} {response.reason}".rstrip())
        response_headers = getattr(response, "raw_headers", None) or response.headers
        lines.extend(f"{name}: {value}" for name, value in response_headers.items())
        lines.append("")
        lines.append(response.body.decode("utf-8", errors="replace"))
        text = "\n".join(lines)
        if redactions:
            text = redact(text, secrets=list(redactions))
        return text

    def _write_raw(self, assessment_id: str, check_id: str, index: int, method: str, url: str,
                   headers: Dict[str, str], body: Optional[bytes], response,
                   redactions=None) -> Path:
        path = self._raw_path(assessment_id, check_id, index)
        path.parent.mkdir(parents=True, exist_ok=True)
        text = self._raw_text(method, url, headers, body, response)
        # how often the value would have appeared in the verbatim capture (audit
        # only); the artifact itself is redacted before it is written and hashed
        raw_hits = sum(text.count(str(value)) for value in (redactions or []) if value)
        if redactions:
            # a named marker keeps the artifact readable ("a credential was here
            # and was removed") without keeping the value; the generic scrubber
            # then hides the header name itself (policy: never surface an
            # Authorization header, even in an evaluator-side file)
            for value in sorted((str(v) for v in redactions if v), key=len, reverse=True):
                text = text.replace(value, "<redacted:D110>")
            text = redact(text)
        path.write_bytes(text.encode("utf-8"))
        if raw_hits:
            self._raw_redactions[str(path)] = int(raw_hits)
        # Read back through the manifest so the file enters the run manifest with
        # its sha256/bytes/timestamp and source="live".
        self.manifest.read_bytes(path, source=f"live:{assessment_id}:{check_id}")
        return path

    # -- excerpt ---------------------------------------------------------- #
    def excerpt_max_chars(self, cve_id: str, check_id: str) -> int:
        """The view budget for one probe: its declared override, else ``max_chars``.

        Lookup is exact on ``(CVE, check)`` — a budget can never leak to another
        probe or another CVE of the same product.
        """
        override = (self.excerpt_budgets or {}).get((str(cve_id or ""), str(check_id or "")))
        return int(override or self.max_chars)

    def _excerpt(self, response, url: str, contract: Optional[dict] = None,
                 raw_base: Optional[int] = None,
                 max_chars: Optional[int] = None,
                 secrets: Optional[List[str]] = None):
        """Signal-preserving, traceable view of one response (Fix 1, D-070 §2a).

        Layout::

            HTTP/1.1 <status> <reason>        <- always kept verbatim
            <response headers>                <- always kept verbatim
                                                   (blank line)
            <body head, up to max_chars>
            ...[excerpt truncated]
            ...[excerpt window @raw+<offset>]
            <body slice around a contract-declared pattern match>

        The head window is cut at ``max_chars`` exactly as before; the extra
        windows only appear when a pattern the check's contract declares matches
        **past** the head, so a contract signal is never lost to truncation.  The
        returned ``meta`` carries the byte offsets back into the raw artifact.

        Fix 2/Fix 3 (D-070 §8): the windows are placed on the contract regex's
        **own match** first and on literal runs only as hints; an oversized span
        is split around its anchors instead of being dropped.  When the byte
        budget cannot hold every anchor, ``meta["coverage_incomplete"]`` is True
        and ``meta["coverage_gaps"]`` names the omitted slices — a missing token
        inside such a view is not evidence that the token is absent.

        ``raw_base`` is the byte offset of the response section inside the raw
        file; when omitted the offsets are response-relative.

        ``max_chars`` overrides the head budget for **this one view**; the caller
        passes :meth:`excerpt_max_chars` (the declared per-probe budget).  The
        anchor-window machinery is unchanged either way.

        ``secrets`` are extra values that must not appear in the view (the
        credential of an authenticated probe, D-110 §3): a server that echoes an
        ``Authorization``/``Cookie`` value into its body cannot leak it to a model.
        """
        base = int(raw_base or 0)
        limit = int(max_chars or self.max_chars)
        response_headers = getattr(response, "raw_headers", None) or response.headers
        status_line = f"HTTP/1.1 {response.status} {response.reason}".rstrip()
        header_lines = [f"{name}: {value}" for name, value in response_headers.items()]
        # status + headers + the blank line that separates them from the body
        header_block = "\n".join([status_line, *header_lines, "", ""])
        body_text = response.body.decode("utf-8", errors="replace")
        full = header_block + body_text

        head_end = min(len(full), max(len(header_block), limit))
        truncated = head_end < len(full)
        windows: List[tuple] = []
        gaps: List[tuple] = []
        if truncated:
            head_end, windows, gaps = _signal_windows(
                full, head_end, _anchor_patterns(contract or {})
            )
            truncated = head_end < len(full)
        coverage_incomplete = bool(gaps)

        parts = [full[:head_end]]
        if truncated:
            parts.append("...[excerpt truncated]")
        for start, end in windows:
            parts.append(f"...[excerpt window @raw+{base + _byte_offset(full, start)}]")
            parts.append(full[start:end])
        if coverage_incomplete:
            omitted = ", ".join(
                f"@raw+{base + _byte_offset(full, start)}" for start, _end in gaps
            )
            parts.append(
                "...[excerpt coverage incomplete: contract anchor(s) beyond the window "
                f"budget were omitted ({omitted})]"
            )
        if getattr(response, "complete", True) is False:
            declared = getattr(response, "declared_content_length", None)
            received = getattr(response, "received_bytes", None)
            parts.append(
                "...[response incomplete: "
                f"{received if received is not None else len(response.body)} of "
                f"{declared if declared is not None else 'unknown'} declared bytes received]"
            )
        text = "\n".join(parts).strip()

        meta = {
            "excerpt_offset": base,
            "excerpt_length": _byte_offset(full, head_end),
            "truncated": bool(truncated),
            "truncated_at": base + _byte_offset(full, head_end) if truncated else None,
            "max_chars": limit,
            "coverage_incomplete": coverage_incomplete,
            "coverage_gaps": [
                {
                    "raw_offset": base + _byte_offset(full, start),
                    "length": _byte_offset(full, end) - _byte_offset(full, start),
                }
                for start, end in gaps
            ],
            "windows": [
                {
                    "kind": "match",
                    "raw_offset": base + _byte_offset(full, start),
                    "length": _byte_offset(full, end) - _byte_offset(full, start),
                }
                for start, end in windows
            ],
        }
        # Redact secrets/canaries/Authorization material, then scrub lab state
        # names and raw experiment paths (best-effort de-identification).
        return public_text(redact(text, secrets=[url, *(secrets or [])])), meta

    # -- lookup ----------------------------------------------------------- #
    def lookup(self, assessment_id: str, check_id: str) -> dict:
        case_id = self.bridge.real_case_id(assessment_id)
        if case_id is None:
            return {"status": "unavailable", "records": [],
                    "reason": "assessment id not in the opaque map"}

        target = self.target_config.get(case_id)
        base_url = (target or {}).get("base_url") if isinstance(target, dict) else None
        if not isinstance(base_url, str) or not base_url.strip():
            return {"status": "unavailable", "records": [],
                    "reason": "no target configured for this case"}

        case = self.bridge.case_view(assessment_id)
        cve_id = case.get("cve_id")
        addition = self._addition_for(cve_id, check_id)
        contract_request = self.effective_request(cve_id, check_id)
        if not contract_request:
            return {"status": "no_match", "records": [],
                    "reason": "no probe contract for this check"}

        allowed_origins = [origin_of(base_url)]
        knowledge = self.knowledge.get(cve_id)
        allowed_paths = self.allowed_paths_for(cve_id, knowledge)
        request_to_send = self._sent_request(contract_request)

        method = str(contract_request.get("method") or "").upper()
        path = str(contract_request.get("path") or "/")
        headers = _headers_to_dict(contract_request.get("headers"))
        # Wire body: a trailing "# ..." in the frozen mapping is a prose note,
        # not part of the request (live spec §8; D-033 capture sent "-d \"{}\"").
        body = wire_body(contract_request.get("body"))
        url = base_url.rstrip("/") + path

        # ---- D-107: the bounded state-changing probe --------------------- #
        # A mapping probe that declares ``request.state_changing: true`` may only
        # run when the D-107 allowance admits **exactly** this request (method,
        # path, wire-body sha256, loopback origin) and it has not already run for
        # this assessment.  Everything else — a different body, another CVE, an
        # allowlisted ingress origin, a second attempt — is refused before a
        # socket is opened.  The probe is also *recorded* as state-changing so the
        # run never hides the restore obligation.
        state_change = state_changing_probe_allowance(cve_id, check_id)
        origin_detail: Dict[str, object] = {}
        # ---- GĐ4/D-110: the authenticated probe admission ----------------- #
        # Runs **before** anything is sent.  Three independent facts must hold:
        # the CVE is one of the four D-110 CVEs, the declared role resolves in the
        # gitignored store, and the method is the arm's method (read-only, or the
        # single state-changing 6340 impact with its exact allowance).  A failure
        # is `unavailable` — never a silent downgrade to an unauthenticated
        # request, which would turn a missing credential into a fake negative.
        auth_spec = self.auth_declaration(cve_id, check_id)
        auth_credential: Optional[dict] = None
        auth_meta: Dict[str, object] = {}
        auth_redactions: List[str] = []
        if auth_spec:
            declared_names = {
                name.lower()
                for name in _headers_to_dict(contract_request.get("headers"))
            }
            if declared_names & FORBIDDEN_AUTH_HEADERS:
                reason = ("auth_header_in_contract: the mapping/contract declares a "
                          "credential header itself; D-110 attaches it from the "
                          "gitignored store at dispatch time")
                self.failures.append({"assessment_id": assessment_id, "check_id": check_id,
                                      "stage": "policy", "reason": reason})
                return {"status": "unavailable", "records": [], "reason": reason}
            decision = auth_probe_authorizes(
                cve_id, check_id, role=auth_spec["role"], method=method, url=url,
                registry=self.auth_store(),
                secret_directory=self.auth_secret_directory,
                state_change=(state_change or None),
                # D-111 fail-closed (ruling 2026-11-25 #4): a probe that declares a
                # role must not run unauthenticated because its layer did not load
                layer_loaded=bool((self.auth_probes_meta or {}).get("loaded", False)),
                resolver=self.auth_resolver,
                detail=origin_detail,
            )
            event = {
                "cve_id": cve_id,
                "check_id": check_id,
                "role": auth_spec["role"],
                "source": auth_spec.get("source"),
                "method": method,
                "path": path,
                "arm": decision.get("arm"),
                "admitted": bool(decision.get("ok")),
                "reason": decision.get("reason"),
                "origin_admission": dict(origin_detail),
            }
            if decision.get("ok"):
                auth_credential = decision["credential"]
                auth_meta = {"auth": auth_provenance(auth_credential)}
                # every value this credential puts on the wire is redacted out of
                # the raw capture and the excerpt (2026-11-25: a role may carry a
                # second header, e.g. WordPress' X-WP-Nonce)
                # every concrete value this credential puts on the wire, plus the
                # decoded basic password (a Drupal error trace echoes `Php-Auth-Pw`
                # independently of the Authorization token — GĐ4 JSON:API preflight,
                # 2026-11-26).  `redaction_values` is provenance-free by construction.
                auth_redactions = [str(entry["value"])
                                   for entry in auth_credential.get("headers") or []]
                for value in [*(auth_credential.get("redaction_values") or []),
                              auth_credential.get("header_value"),
                              auth_credential.get("value")]:
                    if value and str(value) not in auth_redactions:
                        auth_redactions.append(str(value))
                event.update({
                    "kind": auth_credential.get("kind"),
                    "ref_name": auth_credential.get("ref_name"),
                    "header_names": [entry["name"]
                                     for entry in auth_credential.get("headers") or []],
                    "extra_headers": auth_provenance(auth_credential).get(
                        "extra_headers", []),
                })
            self._auth_events.append(event)
            if not decision.get("ok"):
                reason = f"auth_not_admitted: {decision.get('reason')}"
                self.failures.append({"assessment_id": assessment_id, "check_id": check_id,
                                      "stage": "policy", "reason": reason,
                                      "origin_admission": dict(origin_detail)})
                return {"status": "unavailable", "records": [], "reason": reason}
        declared_state_change = bool(
            (self.knowledge.probe_request(cve_id, check_id) or {}).get("state_changing"))
        if declared_state_change and not state_change:
            reason = ("state_change_not_allowed: the frozen mapping declares this probe "
                      "state-changing but no D-107 allowance pins its exact request")
            self.failures.append({"assessment_id": assessment_id, "check_id": check_id,
                                  "stage": "policy", "reason": reason})
            return {"status": "unavailable", "records": [], "reason": reason}
        if state_change:
            if (assessment_id, check_id) in self._state_changes_done:
                reason = (f"state_change_already_executed: {cve_id}/{check_id} is bounded to "
                          f"{state_change.get('max_requests', 1)} request(s) per assessment")
                self.failures.append({"assessment_id": assessment_id, "check_id": check_id,
                                      "stage": "policy", "reason": reason})
                return {"status": "unavailable", "records": [], "reason": reason}
            # the origin admission is auditable: the campaign hostname is admitted
            # only because it RESOLVES to loopback (the SSH tunnel), and the
            # resolved addresses are recorded with the decision.
            admitted, state_reason = state_changing_probe_authorizes(
                cve_id, check_id, method=method, path=path, body=body, url=url,
                detail=origin_detail,
                auth=auth_provenance(auth_credential) if auth_credential else None)
            if not admitted:
                reason = f"state_change_not_allowed: {state_reason}"
                self.failures.append({"assessment_id": assessment_id, "check_id": check_id,
                                      "stage": "policy", "reason": reason,
                                      "origin_admission": dict(origin_detail)})
                return {"status": "unavailable", "records": [], "reason": reason}
            # The bound is one **attempt**, not one success: a transport failure may
            # still have reached the target, so a retry would be a second comment.
            self._state_changes_done.add((assessment_id, check_id))

        ok, reason = validate_check_request(
            contract_request, base_url, allowed_origins, allowed_paths,
            request_to_send=request_to_send,
        )
        if not ok:
            self.failures.append({"assessment_id": assessment_id, "check_id": check_id,
                                  "stage": "policy", "reason": reason})
            return {"status": "unavailable", "records": [],
                    "reason": f"request contract rejected: {reason}"}

        # The credential header(s) are attached **after** the request policy
        # accepted the request (the policy forbids `authorization`/`cookie` in a
        # contract, which is how the unauth arm stays unauth).  The pairs were
        # built and validated by the resolver: a fixed name per kind, token names
        # for the extras, no CR/LF — so nothing unvalidated reaches the wire.
        if auth_credential:
            for pair in auth_credential.get("headers") or []:
                name = str(pair["name"])
                if name.lower() in {item.lower() for item in
                                    _headers_to_dict(contract_request.get("headers"))}:
                    # a contract that already names this header would be a second
                    # source for a credential: refuse instead of overwriting
                    reason = (f"auth_header_in_contract: the contract already declares "
                              f"{name!r}; D-110 attaches it from the store")
                    self.failures.append({"assessment_id": assessment_id,
                                          "check_id": check_id,
                                          "stage": "policy", "reason": reason})
                    return {"status": "unavailable", "records": [], "reason": reason}
                headers[name] = str(pair["value"])


        contract = self.contracts.get(check_id) or {}
        knowledge_probe = (
            ((knowledge.interpretation_contracts or {}).get("probes") or {}).get(check_id) or {}
        )
        if addition:
            # a probe that is not in the frozen mapping declares its condition
            # in the live contract (probe_additions[].maps_to)
            primary_condition = (
                addition.get("maps_to") or contract.get("assertion")
                or knowledge_probe.get("maps_to")
            )
        else:
            primary_condition = contract.get("assertion") or knowledge_probe.get("maps_to")
        validation_status = (
            knowledge_probe.get("validation_status")
            or (addition or {}).get("validation_status")
        )
        conditions: List[str] = [primary_condition] if primary_condition else []
        for extra in contract.get("also_assertions") or []:
            # live spec §10 F2: one response can decide several conditions
            # (e.g. route presence ⇒ 2FA on + skip_onboarding route exists).
            if isinstance(extra, str) and extra and extra not in conditions:
                conditions.append(extra)
        if not conditions:
            return {"status": "no_match", "records": [],
                    "reason": "no condition mapping for this check"}

        final = None
        redirect_evidence = None
        redirect_mode = str(contract.get("redirect") or "follow").strip().lower()
        hop_url = url
        for hop in range(self.max_hops + 1):
            index = self._next_index(assessment_id, check_id)
            try:
                response = self.transport.request(method, hop_url, headers, body, self.timeout)
            except Exception as exc:  # transport/timeout/protocol: never evidence
                failure = {
                    "assessment_id": assessment_id,
                    "check_id": check_id,
                    "stage": f"transport-hop-{hop}",
                    "reason": redact(f"transport error: {type(exc).__name__}: {exc}"),
                }
                self.failures.append(failure)
                return {"status": "unavailable", "records": [],
                        "reason": failure["reason"]}

            raw_path = self._write_raw(assessment_id, check_id, index, method, hop_url,
                                       headers, body, response,
                                       redactions=auth_redactions or None)
            location = response.headers.get("location")
            if response.status in REDIRECT_STATUSES and location:
                # Scope control always runs: it decides whether a hop *could* be
                # followed and records the target origin, but it never decides
                # whether the 3xx itself is evidence.
                step = validate_redirect(hop_url, location, allowed_origins, allowed_paths)
                if redirect_mode == "evidence":
                    # Fix 3 (D-070 §2c): the 3xx + Location **is** the evidence.
                    # Do not follow; record the final response as-is.  The target
                    # is only redacted/recorded, never contacted.
                    redirect_evidence = {
                        "redirect_followed": False,
                        "redirect_status": int(response.status),
                        "redirect_target": redact(location),
                        "redirect_target_origin": step.get("origin"),
                        "redirect_scope_ok": bool(step.get("ok")),
                        "redirect_scope_reason": None if step.get("ok") else str(step.get("reason") or "rejected"),
                        "raw_ref": str(raw_path),
                    }
                    self.redirect_evidence.append({
                        "assessment_id": assessment_id,
                        "check_id": check_id,
                        **redirect_evidence,
                    })
                    final = (response, raw_path, hop_url)
                    break
                if not step.get("ok"):
                    blocked_reason = (
                        "redirect_outside_origin" if step.get("reason") == "origin_not_allowed"
                        else str(step.get("reason") or "redirect_rejected")
                    )
                    self.blocked_hops.append({
                        "assessment_id": assessment_id,
                        "check_id": check_id,
                        "hop": hop,
                        "status": response.status,
                        "location": redact(location),
                        "target_origin": step.get("origin"),
                        "reason": blocked_reason,
                        "raw_ref": str(raw_path),
                    })
                    return {"status": "unavailable", "records": [],
                            "reason": blocked_reason}
                if hop == self.max_hops:
                    self.blocked_hops.append({
                        "assessment_id": assessment_id,
                        "check_id": check_id,
                        "hop": hop,
                        "status": response.status,
                        "location": redact(location),
                        "target_origin": step.get("origin"),
                        "reason": "too_many_hops",
                        "raw_ref": str(raw_path),
                    })
                    return {"status": "unavailable", "records": [],
                            "reason": "too_many_hops"}
                hop_url = step["next_url"]
                continue
            final = (response, raw_path, hop_url)
            break

        if final is None:  # pragma: no cover - the loop always breaks or returns
            return {"status": "unavailable", "records": [], "reason": "no_final_response"}

        response, raw_path, final_url = final
        artifact_sha = self.manifest.sha256(raw_path, source=f"live:{assessment_id}:{check_id}")
        raw_bytes = self.manifest.read_bytes(raw_path, source=f"live:{assessment_id}:{check_id}")
        marker = b"--- response ---\n"
        raw_base = raw_bytes.find(marker)
        raw_base = 0 if raw_base < 0 else raw_base + len(marker)
        excerpt, excerpt_meta = self._excerpt(response, final_url, contract=contract,
                                             raw_base=raw_base,
                                             max_chars=self.excerpt_max_chars(cve_id, check_id),
                                             secrets=auth_redactions or None)
        # One excerpt entry per request; every condition record shares it.
        excerpt_entry = self.manifest.record_excerpt(
            raw_path, excerpt, source=f"live:{assessment_id}:{check_id}",
            check_id=check_id, assertion_id=conditions[0], artifact_sha256=artifact_sha,
            raw_sha256=artifact_sha,
            excerpt_offset=excerpt_meta["excerpt_offset"],
            excerpt_length=excerpt_meta["excerpt_length"],
            truncated=excerpt_meta["truncated"],
            truncated_at=excerpt_meta["truncated_at"],
            windows=excerpt_meta["windows"],
            coverage_incomplete=excerpt_meta["coverage_incomplete"],
            coverage_gaps=excerpt_meta["coverage_gaps"],
        )
        response_complete = bool(getattr(response, "complete", True))
        # ---- D-107: the state change actually happened — record it -------- #
        # The *observation record* only carries the two process facts (it may be
        # shown to a model); the restore descriptor and the deterministic read stay
        # evaluator-side in the provenance, because they name the DB schema the
        # probe is meant to *test*.
        state_change_meta: Dict[str, object] = {}
        if state_change:
            restore = dict(state_change.get("restore") or {})
            location = (response.headers.get("location")
                        or (redirect_evidence or {}).get("redirect_target"))
            deterministic_read = read_state_change_response(
                response.status, response.body.decode("utf-8", errors="replace"), location)
            state_change_meta = {
                "state_changing": True,
                "restore_required": bool(restore.get("required")),
            }
            self._state_change_records.append({
                "assessment_id": assessment_id,
                "check_id": check_id,
                "cve_id": cve_id,
                "condition_id": conditions[0] if conditions else None,
                "method": method,
                "path": path,
                "wire_body_sha256": state_change.get("body_sha256"),
                "origin_admission": dict(origin_detail),
                # GĐ4-B: which role carried out the action (reference only) — the
                # restore operator must be able to see it; the value never is.
                **({"auth": auth_provenance(auth_credential)} if auth_credential else {}),
                "http_status": int(response.status),
                "raw_ref": str(raw_path),
                "artifact_sha256": artifact_sha,
                "state_changing": True,
                "restore_required": bool(restore.get("required")),
                "restore": restore,
                "deterministic_read": deterministic_read,
                "note": state_change.get("note"),
            })
        transport_meta = {
            "response_complete": response_complete,
            "declared_content_length": getattr(response, "declared_content_length", None),
            "received_bytes": getattr(response, "received_bytes", len(response.body)),
            "incomplete_reason": getattr(response, "incomplete_reason", None),
        }
        redirect_meta = redirect_evidence or {
            "redirect_followed": None,
            "redirect_status": None,
            "redirect_target": None,
            "redirect_target_origin": None,
            "redirect_scope_ok": None,
            "redirect_scope_reason": None,
        }
        records = []
        for condition_id in conditions:
            records.append({
                "condition_id": condition_id,
                "probe_id": check_id,
                "artifact_ref": str(raw_path),
                "artifact_sha256": artifact_sha,
                "excerpt": excerpt,
                "excerpt_sha256": excerpt_entry["excerpt_sha256"],
                "excerpt_offset": excerpt_meta["excerpt_offset"],
                "excerpt_length": excerpt_meta["excerpt_length"],
                "truncated": excerpt_meta["truncated"],
                "truncated_at": excerpt_meta["truncated_at"],
                "excerpt_max_chars": excerpt_meta.get("max_chars"),
                "excerpt_windows": excerpt_meta["windows"],
                "coverage_incomplete": excerpt_meta["coverage_incomplete"],
                "coverage_gaps": excerpt_meta["coverage_gaps"],
                "raw_sha256": artifact_sha,
                **transport_meta,
                **redirect_meta,
                "source": f"live-http:{response.status}",
                "evidence_mode": "live",
                "validation_status": validation_status,
                # D-107: empty for every normal probe, so the historical record
                # shape is unchanged.
                **state_change_meta,
                # GĐ4/D-110: `auth: {role, kind, ref_name}` only — the value never
                # enters a record, and an unauth probe keeps the historical shape.
                **auth_meta,
            })
            self._provenance.append({
                "assessment_id": assessment_id,
                "check_id": check_id,
                "assertion_id": condition_id,
                "method": method,
                "url": redact(final_url),
                "request_source": self.request_source(cve_id, check_id),
                "request_headers": sorted(headers),
                "request_body_bytes": len(body or b""),
                "status": response.status,
                "artifact": str(raw_path),
                "artifact_sha256": artifact_sha,
                "excerpt_sha256": excerpt_entry["excerpt_sha256"],
                "excerpt_offset": excerpt_meta["excerpt_offset"],
                "excerpt_length": excerpt_meta["excerpt_length"],
                "excerpt_max_chars": excerpt_meta.get("max_chars"),
                "truncated": excerpt_meta["truncated"],
                "excerpt_windows": excerpt_meta["windows"],
                "coverage_incomplete": excerpt_meta["coverage_incomplete"],
                "coverage_gaps": excerpt_meta["coverage_gaps"],
                **transport_meta,
                **redirect_meta,
            })
            if auth_credential:
                # evaluator-side: the reference + the fact the values were redacted
                # out of the artifact; no value, no digest of a value.
                self._provenance[-1].update({
                    **auth_meta,
                    "auth_header_names": [entry["name"]
                                          for entry in auth_credential.get("headers") or []],
                    "auth_value_recorded": False,
                    "auth_raw_occurrences_redacted": int(
                        self._raw_redactions.get(str(raw_path), 0)),
                })
            if state_change:
                # evaluator-side only (provenance.json), never in a model payload
                self._provenance[-1].update({
                    "state_changing": True,
                    "restore_required": bool((state_change.get("restore") or {}).get("required")),
                    "restore": dict(state_change.get("restore") or {}),
                    "deterministic_read": read_state_change_response(
                        response.status, response.body.decode("utf-8", errors="replace"),
                        response.headers.get("location")
                        or (redirect_evidence or {}).get("redirect_target")),
                })
        return {"status": "ok", "records": records,
                "reason": f"live HTTP response captured in this run ({len(records)} condition "
                          f"record(s), 1 request)"}

    # -- integrity -------------------------------------------------------- #
    def artifact_sha256(self, ref: str) -> Optional[str]:
        try:
            return self.manifest.sha256(ref, source="live-artifact")
        except OSError:
            return None

    def verify_artifact(self, ref: str, expected_sha256: str) -> bool:
        return self.manifest.verify(ref, expected_sha256, source="live-verifier")

    # -- provenance ------------------------------------------------------- #
    def request_count(self) -> int:
        """Requests **attempted** by the transport in this run.

        A transport that fails after being invoked (timeout / refused / unmapped
        fake response) is still counted; the failure itself is recorded in
        :attr:`failures` so the count never hides a failed attempt.
        """
        counter = getattr(self.transport, "request_count", None)
        if callable(counter):
            return int(counter())
        return len(getattr(self.transport, "requests", []) or [])

    def target_origins(self) -> List[str]:
        origins = set()
        for target in self.target_config.values():
            if not isinstance(target, dict):
                continue
            origin = origin_of(target.get("base_url") or "")
            if origin:
                origins.add(origin)
        return sorted(origins)

    def provenance(self) -> dict:
        transport = self.transport
        captured = len(self.manifest.to_dict().get("files") or [])
        return {
            "acquisition_mode": self.acquisition_mode,
            "is_live": self.is_live,
            "transport": {
                "name": getattr(transport, "name", type(transport).__name__),
                "class": type(transport).__name__,
                "transport_location": getattr(transport, "transport_location", None),
                "transport_host": getattr(transport, "transport_host", None),
                "redirect_following": False,
            },
            "target_config_origins": self.target_origins(),
            "n_targets": len(self.target_config),
            "n_requests": self.request_count(),
            "n_captures": captured,
            "n_blocked_hops": len(self.blocked_hops),
            "n_redirect_evidence": len(self.redirect_evidence),
            "redirect_evidence": list(self.redirect_evidence),
            "raw_dir": str(self.raw_dir),
            "max_hops": self.max_hops,
            "max_chars": self.max_chars,
            #: 2026-11-23: bounded per-probe view budgets (widening only), declared
            #: in ``config/excerpt-budgets.json`` and recorded here so a report shows
            #: exactly which probes did NOT use the 8,000-char default.
            "excerpt_budgets": {
                "default_max_chars": self.max_chars,
                "n_overrides": len(self.excerpt_budgets),
                "entries": [
                    {"cve_id": cve, "check_id": check, "max_chars": limit}
                    for (cve, check), limit in sorted(self.excerpt_budgets.items())
                ],
                "source": dict(self.excerpt_budgets_meta or {}),
                "note": ("per-(cve, check) bounded exception to the head budget; the global "
                         "default and the contract-anchor windows are unchanged"),
            },
            #: D-107: every state-changing probe that actually ran, with its restore
            #: obligation and the deterministic read of its own response.  A run with
            #: ``restore_required: true`` is NOT restored by the scanner — the lab
            #: step must delete the recorded marker and verify 0 rows (D-092 §7).
            "state_changes": {
                "n": len(self._state_change_records),
                "entries": [dict(entry) for entry in self._state_change_records],
                "restore_required": any(entry.get("restore_required")
                                        for entry in self._state_change_records),
                "restore": [dict(entry.get("restore") or {})
                            for entry in self._state_change_records
                            if entry.get("restore_required")],
                "note": ("state-changing probes are bounded to one request per assessment and "
                         "admitted only by the D-107 sha-scoped allowance; the posted comment "
                         "must be deleted (by its marker) and verified before the clone is "
                         "reused"),
            },
            "n_contracts": len(self.contracts),
            "contracts_sha256": getattr(self.contracts, "sha256", None),
            "n_request_overrides": len(self.request_overrides),
            "n_probe_additions": sum(len(v) for v in self.probe_additions.values()),
            #: GĐ4/D-110: the authenticated-probe arm.  References and audit only;
            #: ``credentials_recorded`` is false by construction (no value/digest).
            "auth": self.auth_provenance_block(),
            "n_post_pins": len(self.post_pins),
            "post_pins": {
                "probes": sorted(f"{cve}/{check}" for cve, check in self.post_pins),
                "path": (self.post_pins_meta or {}).get("path"),
                "sha256": (self.post_pins_meta or {}).get("sha256"),
                "decision": (self.post_pins_meta or {}).get("decision"),
            },
            "note": "raw responses were written by this run under raw_dir; no historical "
                    "artifact is reused and no predicate value is set by the adapter",
        }

    def excerpt_provenance(self) -> List[dict]:
        return list(self._provenance)
