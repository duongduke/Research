"""D-097 §2 — the typed **observation goal** and the pinned observation packet.

The D-096/D-097 diagnosis of the d095b generation branch is that the drafter was
asked for "a template for this CVE" and was handed advisory prose: it could
restate the CVE, but the packet rarely carried the material a *response
observation* needs (an endpoint, a response signal and an allowed check).  At the
same time many mappings have no ``p_version_observed`` condition, so a correct
version observation had nowhere to map to.

This module supplies the two missing, typed inputs and nothing else:

* :func:`select_observation_goal` — one typed goal (``identity`` |
  ``component_version`` | an already-approved ``condition`` | ``effect``) derived
  from the **frozen mapping** (which facts the method actually needs) and from
  what has *not* been accepted yet.  It never names the target's expected value:
  the goal says *what kind of information to collect*, not what the answer is.
* :func:`load_observation_surfaces` — the packet-side documentation of an
  observation surface (method + path + response signal), each backed by
  **verified verbatim quotes** from the already-stored public sources.  A
  surface whose quote is not a literal substring of the cited artifact is
  dropped with a reason; nothing is inferred from prose heuristics.

Hard rules (D-003, D-096 §3, D-097 §2):

* the goal/packet are built from public CVE/product sources only — never ground
  truth, the internal target version/config, control captures, historical
  verdicts or target-specific expected values;
* advisory + range is **not** an observation: ``has_supported_observation`` is a
  separate flag from ``has_cve_description``, and a packet without a verified
  surface leaves the branch ``pending`` with a concrete reason (no endpoint or
  version is invented);
* when the CVE's mapping has no ``p_version_observed``, a version goal routes to
  the **generated** channel :data:`GENERATED_VERSION_CHANNEL`, which is not a
  mapping predicate: the frozen mapping ``5c611094…`` is never edited and no
  ``P_i`` is produced from it.

Nothing here calls a model, opens a socket or writes a file.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional

__all__ = [
    "OBSERVATION_GOAL_SCHEMA",
    "OBSERVATION_SURFACES_SCHEMA",
    "SURFACES_FILENAME",
    "DEFAULT_SURFACES_ROOT",
    "GOAL_KINDS",
    "SURFACE_ROLES",
    "VERSION_CHANNEL",
    "GENERATED_VERSION_CHANNEL",
    "GENERATED_IDENTITY_CHANNEL",
    "MIN_QUOTE_CHARS",
    "identity_condition_re",
    "load_observation_surfaces",
    "select_observation_goal",
    "goal_surfaces",
    "goal_channel_is_mapping_predicate",
]

OBSERVATION_GOAL_SCHEMA = "fusion-v2/observation-goal-1"
OBSERVATION_SURFACES_SCHEMA = "fusion-v2/observation-surfaces-1"

#: Packet-side file name; looked up under ``config/observation-surfaces/`` and
#: (secondarily) inside the CVE's own stored-source directory.
SURFACES_FILENAME = "observation-surfaces.json"
HERE = Path(__file__).resolve().parents[1]
DEFAULT_SURFACES_ROOT = HERE / "config" / "observation-surfaces"

#: The four goal kinds D-096 §2 authorises.  ``effect`` needs a genuine in-scope
#: effect witness (a real capture), so offline it always ends
#: ``controls_unavailable`` rather than being downgraded to a matcher.
GOAL_KINDS = ("identity", "component_version", "condition", "effect")

#: Roles a surface must document (D-097 §2: "the packet needs the endpoint + a
#: response signal + the allowed check").
SURFACE_ROLES = ("endpoint", "response_signal", "check_scope")

#: The mapping condition a canonical version observation maps to when it exists.
VERSION_CHANNEL = "p_version_observed"
#: The generated-path channel used when the mapping has no ``p_version_observed``.
#: It is **not** a frozen-mapping predicate: no mapping byte is edited and no
#: ``P_i`` is derived from it (D-097 §3 guard).
GENERATED_VERSION_CHANNEL = "gen_version_observed"
GENERATED_IDENTITY_CHANNEL = "gen_identity_observed"

#: A quote shorter than this is not evidence of anything (defensive bound).
MIN_QUOTE_CHARS = 8

#: Product/identity-shaped mapping condition (same shape ``rules/conclusion.py``
#: uses for the version channel, widened to the identity vocabulary).
_IDENTITY_RE = re.compile(r"^p_(?:product|identity|component)")
_VERSION_RE = re.compile(r"^p_version_observed$")
_EFFECT_KINDS = ("impact", "effect")


def identity_condition_re() -> "re.Pattern[str]":
    """The product/identity condition-id shape (public helper for tests)."""
    return _IDENTITY_RE


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_json(value) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _rel(path: Path, repo_root: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(Path(repo_root).resolve()))
    except (ValueError, OSError):
        return str(path)


def _text_of_bytes(data: bytes) -> str:
    """Decode an already-read buffer (never re-opens the file)."""
    return data.decode("utf-8", errors="replace")


# --------------------------------------------------------------------------- #
# observation-surface packet
# --------------------------------------------------------------------------- #
def _surface_file_candidates(cve_id: str, *, source_roots, surfaces_root) -> List[Path]:
    candidates: List[Path] = []
    if surfaces_root is not None:
        candidates.append(Path(surfaces_root) / f"{cve_id}.json")
    else:
        candidates.append(Path(DEFAULT_SURFACES_ROOT) / f"{cve_id}.json")
    for root in source_roots or []:
        candidates.append(Path(root) / cve_id / SURFACES_FILENAME)
    return candidates


def _verify_evidence(entry, *, repo_root: Path, allowed_artifacts,
                     verified_artifacts=None) -> tuple:
    """``(ok, detail_or_reason)`` for one ``{role, artifact, quote}`` entry.

    ``verified_artifacts`` (D-098 review, 2026-11-18) maps a repo-relative artifact
    path to the **exact bytes a caller already verified against a pin**.  When the
    entry names such an artifact, the quote check and the recorded provenance hash
    use that buffer and the file is not read again: a file that changes (or
    disappears) after verification cannot swap the bytes under the quote.
    """
    if not isinstance(entry, dict):
        return False, "evidence entry must be a mapping {role, artifact, quote}"
    role = str(entry.get("role") or "").strip()
    if role not in SURFACE_ROLES:
        return False, f"evidence role {role!r} is not {list(SURFACE_ROLES)}"
    artifact = str(entry.get("artifact") or "").strip()
    quote = str(entry.get("quote") or "").strip()
    if not artifact:
        return False, f"evidence[{role}] has no artifact path"
    if len(quote) < MIN_QUOTE_CHARS:
        return False, f"evidence[{role}] quote is shorter than {MIN_QUOTE_CHARS} characters"
    path = Path(artifact)
    if not path.is_absolute():
        path = Path(repo_root) / path
    try:
        path = path.resolve()
    except OSError:
        return False, f"evidence[{role}] artifact {artifact!r} cannot be resolved"
    relative = _rel(path, repo_root)
    data = None
    if verified_artifacts:
        data = verified_artifacts.get(relative)
    if data is None:
        if not path.is_file():
            return False, f"evidence[{role}] artifact {artifact!r} does not exist"
    if allowed_artifacts:
        # The only material a surface may cite is this CVE's own stored packet; an
        # artifact outside it would smuggle extra (possibly labelled) material in.
        if relative not in allowed_artifacts:
            return False, (
                f"evidence[{role}] artifact {relative!r} is not part of this CVE's stored "
                "public-source packet (no extra material may be smuggled into the prompt)"
            )
    else:
        try:
            path.relative_to(Path(repo_root).resolve())
        except ValueError:
            return False, f"evidence[{role}] artifact {artifact!r} is outside the workspace"
    if data is None:
        try:
            data = path.read_bytes()
        except OSError:
            return False, f"evidence[{role}] artifact {artifact!r} cannot be read"
    text = _text_of_bytes(data)
    if quote not in text:
        return False, (
            f"evidence[{role}] quote is not a verbatim substring of {relative!r}"
        )
    return True, {
        "role": role,
        "artifact": relative,
        "artifact_sha256": _sha256_bytes(data),
        "quote": quote,
        "quote_sha256": hashlib.sha256(quote.encode("utf-8")).hexdigest(),
    }


def load_observation_surfaces(
    cve_id: str,
    *,
    repo_root: Path,
    source_roots=None,
    surfaces_root=None,
    allowed_artifacts: Optional[Iterable[str]] = None,
    verified_artifacts: Optional[dict] = None,
) -> dict:
    """Load + verify the pinned observation surfaces for one CVE.

    Returns ``{schema, cve_id, found, path, sha256, surfaces, dropped, reasons}``.
    A surface is kept only when every one of its evidence quotes is a verbatim
    substring of a stored artifact of this CVE's packet; the kept record carries
    the artifact hashes and the surface hash so the gate can pin it.  A surface's
    optional ``accept`` header (the media type its documented endpoint needs) is
    carried into the kept record when the surface declares one.

    ``verified_artifacts`` (D-098 review, 2026-11-18) is an optional
    ``{repo-relative path: bytes}`` map of **pin-verified** buffers.  An artifact
    listed there is quoted and hashed from that buffer and never re-read, so a doc
    that changes mid-processing cannot change what the surface verified.
    """
    allowed = {str(item) for item in (allowed_artifacts or []) if str(item).strip()}
    verified = {str(key): value for key, value in (verified_artifacts or {}).items()
                if isinstance(value, (bytes, bytearray))}
    reasons: List[str] = []
    dropped: List[dict] = []
    surfaces: List[dict] = []
    chosen = next((path for path in _surface_file_candidates(
        cve_id, source_roots=source_roots, surfaces_root=surfaces_root) if path.is_file()), None)
    if chosen is None:
        return {
            "schema": OBSERVATION_SURFACES_SCHEMA,
            "cve_id": cve_id,
            "found": False,
            "path": None,
            "sha256": None,
            "surfaces": [],
            "dropped": [],
            "reasons": [
                "no observation-surface file for this CVE (advisory + range is not an "
                "observation: the packet needs an endpoint, a response signal and an "
                "allowed check, each pinned to a stored source)"
            ],
        }
    raw = chosen.read_bytes()
    try:
        document = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as exc:
        return {
            "schema": OBSERVATION_SURFACES_SCHEMA,
            "cve_id": cve_id,
            "found": False,
            "path": _rel(chosen, repo_root),
            "sha256": _sha256_bytes(raw),
            "surfaces": [],
            "dropped": [],
            "reasons": [f"observation-surface file is not valid JSON: {exc}"],
        }
    if not isinstance(document, dict) or not isinstance(document.get("surfaces"), list):
        reasons.append("observation-surface file must be a mapping with a `surfaces` list")
        document = {"surfaces": []}
    declared_cve = str(document.get("cve_id") or cve_id).strip().upper()
    if declared_cve != str(cve_id).strip().upper():
        reasons.append(
            f"observation-surface file is for {declared_cve!r}, not {str(cve_id).upper()!r}"
        )
    for index, entry in enumerate(document.get("surfaces") or []):
        if not isinstance(entry, dict):
            dropped.append({"index": index, "reason": "surface must be a mapping"})
            continue
        surface_id = str(entry.get("surface_id") or "").strip()
        if not surface_id:
            dropped.append({"index": index, "reason": "surface_id is required"})
            continue
        goal_kinds = [str(item) for item in (entry.get("goal_kinds") or [])]
        if not goal_kinds or any(kind not in GOAL_KINDS for kind in goal_kinds):
            dropped.append({"surface_id": surface_id,
                            "reason": f"goal_kinds must be a non-empty subset of {list(GOAL_KINDS)}"})
            continue
        method = str(entry.get("method") or "").strip().upper()
        path = str(entry.get("path") or "").strip()
        response_signal = str(entry.get("response_signal") or "").strip()
        if method not in ("GET", "HEAD"):
            dropped.append({"surface_id": surface_id,
                            "reason": f"method {method!r} is outside the read-only scope (GET/HEAD)"})
            continue
        if not path.startswith("/"):
            dropped.append({"surface_id": surface_id,
                            "reason": f"path {path!r} must be an absolute request path"})
            continue
        if not response_signal:
            dropped.append({"surface_id": surface_id,
                            "reason": "response_signal is required (a token the response carries)"})
            continue
        condition_id = str(entry.get("condition_id") or "").strip()
        # A surface may declare the request header its endpoint needs (e.g. the
        # JSON:API content-negotiation ``Accept: application/vnd.api+json``).  It is
        # a per-surface declared value, never a global default: the lab measured that
        # the same GET answers 406 without the JSON:API media type, so dropping this
        # field would hand the drafter a request that cannot produce the documented
        # response signal.  It is a media type (not a credential) and must stay a
        # single header value.
        accept = str(entry.get("accept") or "").strip()
        if accept and (len(accept) > 255 or any(ch in accept for ch in "\r\n\x00")):
            dropped.append({"surface_id": surface_id,
                            "reason": ("accept must be a single header value (no CR/LF/NUL) "
                                       "shorter than 256 characters")})
            continue
        evidence = []
        surface_ok = True
        for item in entry.get("evidence") or []:
            ok, detail = _verify_evidence(item, repo_root=repo_root, allowed_artifacts=allowed,
                                          verified_artifacts=verified)
            if not ok:
                dropped.append({"surface_id": surface_id, "reason": detail})
                surface_ok = False
                break
            evidence.append(detail)
        if not surface_ok:
            continue
        roles = sorted({item["role"] for item in evidence})
        missing = [role for role in ("endpoint", "response_signal") if role not in roles]
        if missing:
            dropped.append({
                "surface_id": surface_id,
                "reason": (f"evidence does not document {missing}; a surface needs a quoted "
                           "endpoint reference and a quoted response signal"),
            })
            continue
        kept = {
            "surface_id": surface_id,
            "goal_kinds": goal_kinds,
            "method": method,
            "path": path,
            "response_signal": response_signal,
            "access_model": str(entry.get("access_model") or "unauth"),
            "request_class": str(entry.get("request_class") or "read_only"),
            "evidence": evidence,
            "evidence_roles": roles,
        }
        # D-106: a surface may name the mapping condition it observes.  The field is
        # optional (an older packet keeps its meaning), but when present it is the
        # only precise link between a documented surface and one condition, so the
        # condition-scoped goal selector and the approved-generation trigger use it.
        if condition_id:
            kept["condition_id"] = condition_id
        # The declared request header travels with the kept surface so the drafter's
        # ``observation_goal.surfaces[]`` carries the exact request the packet
        # documents.  Absent unless this surface declares it (no global default).
        if accept:
            kept["accept"] = accept
        kept["surface_sha256"] = _sha256_json(kept)
        surfaces.append(kept)
    if not surfaces and not reasons:
        reasons.append(
            "the observation-surface file declares no usable surface "
            f"({len(dropped)} dropped); the branch stays pending instead of inventing one"
        )
    return {
        "schema": OBSERVATION_SURFACES_SCHEMA,
        "cve_id": str(cve_id).upper(),
        "found": True,
        "path": _rel(chosen, repo_root),
        "sha256": _sha256_bytes(raw),
        "packet_kind": str(document.get("packet_kind") or "public-documentation"),
        "surfaces": surfaces,
        "dropped": dropped,
        "reasons": reasons,
    }


# --------------------------------------------------------------------------- #
# goal selection
# --------------------------------------------------------------------------- #
def _conditions(knowledge) -> Dict[str, dict]:
    conditions = getattr(knowledge, "conditions", None)
    return dict(conditions) if isinstance(conditions, dict) else {}


def _path_conditions(knowledge) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for path in getattr(knowledge, "paths", None) or []:
        for cond_id in (path or {}).get("all_of") or []:
            out.setdefault(str(cond_id), []).append(str((path or {}).get("id")))
    return out


def _observable(spec) -> bool:
    """``observable`` is True/False (or the legacy string ``"indirect"``)."""
    value = (spec or {}).get("observable")
    return value is True


def _component_label(knowledge, case_view, component_hint: Optional[str] = None) -> str:
    case_view = case_view if isinstance(case_view, dict) else {}
    for key in ("product_key", "product"):
        value = str(case_view.get(key) or "").strip()
        if value:
            return value
    if component_hint:
        return str(component_hint).strip()
    scope = getattr(knowledge, "product_scope", None) or {}
    cpes = [str(item) for item in scope.get("cpe_products") or [] if str(item).strip()]
    if cpes:
        parts = cpes[0].split(":")
        if len(parts) > 4:
            return f"{parts[3]}:{parts[4]}"
    return str(getattr(knowledge, "cve_id", "") or "")


def _goal_candidates(knowledge) -> List[dict]:
    """Ordered goal candidates derived from the frozen mapping (no values)."""
    conditions = _conditions(knowledge)
    path_conditions = _path_conditions(knowledge)
    candidates: List[dict] = []
    version_channel = None
    for cond_id, spec in conditions.items():
        if _VERSION_RE.match(cond_id):
            version_channel = cond_id
            break
    if version_channel is None:
        version_channel = GENERATED_VERSION_CHANNEL
    if version_channel == VERSION_CHANNEL and _observable(conditions.get(version_channel)):
        candidates.append({
            "goal_kind": "component_version",
            "channel": VERSION_CHANNEL,
            "channel_is_mapping_predicate": True,
            "assertion": VERSION_CHANNEL,
            "evidence_role": "the observed component version (range comparison happens later)",
        })
    elif version_channel == GENERATED_VERSION_CHANNEL:
        candidates.append({
            "goal_kind": "component_version",
            "channel": GENERATED_VERSION_CHANNEL,
            "channel_is_mapping_predicate": False,
            "assertion": GENERATED_VERSION_CHANNEL,
            "evidence_role": ("a canonical version observation for this component; the mapping "
                              "has no p_version_observed predicate, so this channel feeds no P_i "
                              "and cannot by itself make the case Applicable"),
        })
    for cond_id, spec in sorted(conditions.items()):
        if not _observable(spec):
            continue
        if _IDENTITY_RE.match(cond_id):
            candidates.append({
                "goal_kind": "identity",
                "channel": cond_id,
                "channel_is_mapping_predicate": True,
                "assertion": cond_id,
                "evidence_role": "the target answers as this product (wrong-product decoys must not match)",
            })
            break
    if not any(item["goal_kind"] == "identity" for item in candidates):
        candidates.append({
            "goal_kind": "identity",
            "channel": GENERATED_IDENTITY_CHANNEL,
            "channel_is_mapping_predicate": False,
            "assertion": GENERATED_IDENTITY_CHANNEL,
            "evidence_role": "the target answers as this product (wrong-product decoys must not match)",
        })
    for cond_id, spec in sorted(conditions.items()):
        if not _observable(spec) or cond_id not in path_conditions:
            continue
        if _IDENTITY_RE.match(cond_id) or _VERSION_RE.match(cond_id):
            continue
        candidates.append({
            "goal_kind": "condition",
            "channel": cond_id,
            "channel_is_mapping_predicate": True,
            "assertion": cond_id,
            "evidence_role": ("the deployment condition's positive/negative state (not the "
                              "fixed/vulnerable release)"),
        })
    for cond_id, spec in sorted(conditions.items()):
        if not _observable(spec):
            continue
        if str((spec or {}).get("kind") or "").strip().lower() not in _EFFECT_KINDS:
            continue
        candidates.append({
            "goal_kind": "effect",
            "channel": cond_id,
            "channel_is_mapping_predicate": True,
            "assertion": cond_id,
            "evidence_role": ("a genuine in-scope effect witness; version strings and generic "
                              "error/403/login pages never count"),
        })
    return candidates


def goal_surfaces(surfaces_document, goal_kind: str,
                  condition_id: Optional[str] = None) -> List[dict]:
    """Every verified surface whose ``goal_kinds`` includes ``goal_kind``.

    ``condition_id`` (D-106) narrows the list to the surfaces that name that
    condition.  A surface without a declared ``condition_id`` is kept only when no
    condition is requested: a generic surface must not be read as documenting a
    specific condition it never names.
    """
    out: List[dict] = []
    for surface in ((surfaces_document or {}).get("surfaces") or []):
        if goal_kind not in (surface.get("goal_kinds") or []):
            continue
        declared = str(surface.get("condition_id") or "").strip()
        if condition_id is not None and declared != str(condition_id):
            continue
        out.append(dict(surface))
    return out


def goal_channel_is_mapping_predicate(knowledge, channel: str) -> bool:
    """Is ``channel`` one of the frozen mapping's condition ids?"""
    return str(channel) in _conditions(knowledge)


def select_observation_goal(
    knowledge=None,
    *,
    cve_id: Optional[str] = None,
    surfaces: Optional[dict] = None,
    accepted_facts: Optional[List[dict]] = None,
    case_view: Optional[dict] = None,
    allowed_paths: Optional[List[str]] = None,
    component_hint: Optional[str] = None,
    required_channel: Optional[str] = None,
) -> dict:
    """One typed observation goal (or ``goal_kind=None`` with a reason).

    ``accepted_facts`` are the verifier-accepted HTTP facts of this attempt
    (``[{assertion, value, version?, check_id?}]``).  A goal whose fact is
    already accepted is marked ``duplicate`` — it stays draftable but it is not
    a new contribution (D-096 §4/§6), and the caller records that.

    ``required_channel`` (D-106) restricts the candidates to **one** mapping
    channel, so the approved-generation branch aims the drafter at the pending
    condition that opened it instead of at whichever goal happens to have a
    surface first.  A channel the mapping does not declare (or does not expose as
    an observable goal) yields ``goal_kind=None`` with a recorded reason.
    """
    resolved_cve = str(cve_id or getattr(knowledge, "cve_id", "") or "").upper()
    surfaces = surfaces if isinstance(surfaces, dict) else {}
    accepted = [item for item in (accepted_facts or []) if isinstance(item, dict)]
    required = str(required_channel or "").strip() or None
    base = {
        "schema": OBSERVATION_GOAL_SCHEMA,
        "cve_id": resolved_cve,
        "goal_kind": None,
        "channel": None,
        "assertion": None,
        "channel_is_mapping_predicate": False,
        "component": _component_label(knowledge, case_view, component_hint),
        "missing_fact": None,
        "evidence_role": None,
        "required_channel": required,
        "allowed_scope": {
            "access_model": "unauth",
            "request_class": "read_only",
            "methods": ["GET", "HEAD"],
            "origin_policy": "the assessment origin only (loopback lab in the campaign)",
            "allowed_paths": list(allowed_paths or [])[:200],
            "forbidden": [
                "request body", "POST/PUT/PATCH/DELETE", "credentials/cookies",
                "CGI paths", "dynamic sink query keys", "payload/exploit markers",
                "new endpoints outside the run's allowlist",
            ],
        },
        "required_output": [
            "request (method + path + headers)", "matcher", "extractor (when the claim "
            "extracts a value)", "evidence contract (true_when/false_when/ambiguity_when)",
            "source_references (surface ids from this packet)",
        ],
        "surfaces": [],
        "surface_file": {
            "path": surfaces.get("path"),
            "sha256": surfaces.get("sha256"),
            "packet_kind": surfaces.get("packet_kind"),
        },
        "accepted_facts_considered": [
            {key: item.get(key) for key in ("assertion", "value", "version", "check_id")
             if item.get(key) is not None}
            for item in accepted[:20]
        ],
        "duplicate": False,
        "reason": None,
        "no_ground_truth_inputs": True,
    }
    if not knowledge:
        base["reason"] = (
            "no frozen mapping for this CVE in this run, so no typed observation goal can be "
            "derived; the branch stays pending"
        )
        return base
    candidates = _goal_candidates(knowledge)
    if required is not None:
        # D-106: the caller already decided *which* condition is pending.  Aim the
        # goal at exactly that channel; never silently drift to another goal.
        candidates = [item for item in candidates if str(item.get("channel")) == required]
        if not candidates:
            base["reason"] = (
                f"the frozen mapping exposes no observable goal channel {required!r} "
                "(not a condition of this CVE, not observable, or not on an impact path); "
                "the branch stays pending"
            )
            return base
    if not candidates:
        base["reason"] = (
            "the frozen mapping declares no observable condition (identity/version/condition/"
            "effect), so no in-scope observation goal can be derived"
        )
        return base
    supported = None
    for candidate in candidates:
        available = goal_surfaces(
            surfaces, candidate["goal_kind"],
            condition_id=(candidate["channel"] if candidate["goal_kind"] == "condition" else None),
        )
        if available:
            supported = (candidate, available)
            break
    if supported is None:
        candidate = candidates[0]
        available = []
    else:
        candidate, available = supported
    base.update({
        "goal_kind": candidate["goal_kind"],
        "channel": candidate["channel"],
        "assertion": candidate["assertion"],
        "channel_is_mapping_predicate": bool(
            candidate["channel_is_mapping_predicate"]
            and goal_channel_is_mapping_predicate(knowledge, candidate["channel"])),
        "evidence_role": candidate["evidence_role"],
        "surfaces": available,
    })
    already = [
        item for item in accepted
        if str(item.get("assertion") or "") == str(candidate["assertion"])
        and str(item.get("value") or "") not in ("", "Unknown", "None")
    ]
    if already:
        base["duplicate"] = True
        base["missing_fact"] = (
            "an accepted HTTP fact for this assertion already exists in the evidence ledger; "
            "a new probe would duplicate accepted recon evidence"
        )
    else:
        base["missing_fact"] = (
            f"no accepted HTTP fact for {candidate['assertion']!r} yet: "
            f"{candidate['evidence_role']}"
        )
    if not available:
        base["reason"] = (
            f"no verified observation surface in the packet supports goal "
            f"{candidate['goal_kind']!r} ({candidate['assertion']}); the branch stays pending "
            "instead of inventing an endpoint"
        )
    return base
