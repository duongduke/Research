"""Conclusion: **reuse the frozen v1 verdict rule** (skeleton spec §6).

Phase 2 keeps the rule untouched:

* in ``offline-replay`` ``B`` is taken from ``methods.fusion`` tier 1–3 (the
  frozen v1 build rule);
* in ``evidence-replay`` ``B`` is derived from the **accepted version claim**
  via the same ``methods.fusion`` range machinery (advisory > patch > cpe);
* ``P_i`` / branch a / branch b / ``Unknown`` are produced by importing
  ``_conclude_level2`` from ``experiments/methods/methods.py``;
* G7 is re-checked here as a second gate: a True/False ``B`` or precondition is
  only usable when the ledger holds an *accepted* claim backed by a
  ``validation.status == "verified"`` probe;
* a conflicting assertion is fed in as ``Unknown`` and is reported explicitly in
  the result/Decision (never silently folded into "missing evidence").
"""

from __future__ import annotations

import copy
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from schemas import CVEKnowledge

_METHODS_DIR = Path(__file__).resolve().parents[2] / "methods"
if str(_METHODS_DIR) not in sys.path:
    sys.path.insert(0, str(_METHODS_DIR))

import methods as v1_methods  # noqa: E402  (frozen v1 implementation, imported read-only)

# Explicit reuse marker: the verdict rule itself is this imported function, not a
# local re-implementation.  Calls go through ``v1_methods._conclude_level2`` below
# so the module attribute stays monkeypatch-detectable in the cross-check test.
from methods import _conclude_level2 as _v1_conclude_level2  # noqa: E402,F401

__all__ = [
    "v1_methods",
    "IMPACT_CONFIRMED",
    "CONFIRMED_BASIS",
    "to_bool3",
    "predicates_from_ledger",
    "gate_b",
    "assertion_ids_for",
    "conclude",
    "conclude_from_ledger",
    "b_from_version_claim",
    "_version_condition_ids",
    "impact_confirmed_claim",
    "apply_impact_confirmed",
    "is_decisive",
    "unresolved_assertions",
    "decisive_evidence",
]

#: The D-072 path-(b) assertion (D-092 §2): the CVE-specific effect was observed.
#: It is **not** a baseline precondition: it lives outside ``paths.all_of`` and is
#: never routed through ``B ∧ P_i``.
IMPACT_CONFIRMED = "impact_confirmed"
#: The evidence basis recorded on a verdict that rests on an accepted
#: ``impact_confirmed`` claim ("confirmed by payload", D-072 tier 2 path b).
CONFIRMED_BASIS = "confirmed"


def to_bool3(value):
    """Normalise True/False/'True'/'False' -> True/False, everything else -> Unknown."""
    if value is True:
        return True
    if value is False:
        return False
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    return v1_methods.UNKNOWN


def assertion_ids_for(knowledge: CVEKnowledge) -> List[str]:
    """B plus every assertion the runtime should track (one per condition id).

    D-113: a condition annotated ``is_version_condition`` is tracked too — it is not
    an identity id (``p_core_version_lt_759`` carries no version string), but an
    accepted boolean claim on it is the affected-build verdict.
    """
    ids = ["B"]
    for cond_id, spec in (knowledge.conditions or {}).items():
        if (spec or {}).get("kind") == "build" and v1_methods.IDENTITY_CONDITION_RE.match(cond_id):
            ids.append(cond_id)
    for cond_id, spec in (knowledge.conditions or {}).items():
        if (spec or {}).get("is_version_condition") and cond_id not in ids:
            ids.append(cond_id)
    for path in knowledge.paths or []:
        for cond_id in path.get("all_of") or []:
            if cond_id not in ids:
                ids.append(cond_id)
    return ids


def predicates_from_ledger(ledger, knowledge: CVEKnowledge,
                           assessment_id: Optional[str] = None,
                           cve_id: Optional[str] = None,
                           scope_key: Optional[str] = None) -> Dict[str, dict]:
    """P_i inputs from accepted ledger claims only (conflicts -> Unknown)."""
    cve_id = cve_id or knowledge.cve_id
    state = ledger.assertion_state(assessment_id, cve_id, scope_key)
    preds: Dict[str, dict] = {}
    for cond_id, spec in (knowledge.conditions or {}).items():
        entry = state.get(cond_id)
        if entry and entry.get("conflict"):
            preds[cond_id] = {
                "value": "Unknown",
                "probe_id": None,
                "why": entry.get("reason") or "conflicting accepted claims on this assertion",
                "kind": (spec or {}).get("kind"),
                "conflict": True,
            }
            continue
        usable = bool(entry) and entry.get("acceptance") == "accepted" and entry.get("value") in ("True", "False")
        value = entry.get("value") if usable else "Unknown"
        why = (entry or {}).get("reason") or "no accepted claim for this condition"
        preds[cond_id] = {"value": value, "probe_id": None, "why": why, "kind": (spec or {}).get("kind")}
    return preds


def _accepted_true(state: dict, cond_id: str) -> bool:
    entry = state.get(cond_id) or {}
    return (entry.get("acceptance") == "accepted" and entry.get("value") == "True"
            and not entry.get("conflict"))


def gate_b(b_value, ledger, knowledge: CVEKnowledge,
           assessment_id: Optional[str] = None,
           cve_id: Optional[str] = None,
           scope_key: Optional[str] = None) -> Tuple[object, Optional[str]]:
    """G7 / acceptance gate for the derived ``B``."""
    b = to_bool3(b_value)
    if b is v1_methods.UNKNOWN:
        return b, None
    cve_id = cve_id or knowledge.cve_id
    state = ledger.assertion_state(assessment_id, cve_id, scope_key)
    identity_ok = any(
        _accepted_true(state, cond_id)
        for cond_id in (knowledge.conditions or {})
        if v1_methods.IDENTITY_CONDITION_RE.match(cond_id)
    )
    if identity_ok:
        return b, None
    if b is False:
        patch_ok = any(
            _accepted_true(state, cond_id)
            for cond_id, spec in (knowledge.conditions or {}).items()
            if (spec or {}).get("kind") == "build" and v1_methods.PATCH_CONDITION_RE.search(cond_id)
        )
        if patch_ok:
            return b, None
    return v1_methods.UNKNOWN, (
        f"G7/acceptance gate: B={b} but no accepted version/build claim supports it; "
        "B is downgraded to Unknown rather than reused from an unaccepted observation"
    )


def conclude(
    case: dict,
    ctx,
    preds: dict,
    B,
    product_identified: bool,
    b_reasons: List[str],
    evidence: Optional[dict] = None,
    prov: Optional[dict] = None,
    method: str = "fusion",
) -> dict:
    """Thin wrapper over the frozen v1 conclusion (no local branch logic)."""
    return v1_methods._conclude_level2(
        case, ctx, method, preds, to_bool3(B), product_identified, b_reasons,
        evidence if evidence is not None else {}, prov if prov is not None else {},
    )


def _mapping_with_live_probe(mapping: dict, cve_id: str, check_id: str, condition_id: str) -> dict:
    """Copy of the mapping with one live-contract probe registered for E5.

    Only the probe is added (id / maps_to / validation.status); every range,
    path and condition stays exactly as in the frozen mapping.  This is the
    in-memory registry passed to ``methods.fusion`` for one derivation — the
    mapping file itself is never modified.
    """
    merged = copy.deepcopy(mapping or {})
    block = merged.setdefault(cve_id, {})
    method = block.setdefault("method", {})
    probes = method.setdefault("probes", [])
    probes.append({
        "id": check_id,
        "maps_to": condition_id,
        "validation": {"status": "verified", "source": "live-contract"},
    })
    return merged


def _normalise_text(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip().lower()


def _text_contains(haystack: str, needle: str) -> bool:
    """Is ``needle`` present in ``haystack`` (whitespace/case-insensitive)?"""
    needle_text = _normalise_text(needle)
    return bool(needle_text) and needle_text in _normalise_text(haystack)


def _accepted_evidence_text(ledger, version_claim: dict, assessment_id: Optional[str]) -> Optional[str]:
    """The accepted HTTP evidence text behind one claim (never fabricated).

    The claim's ``evidence_refs`` name the observations it was accepted against;
    their redacted ``excerpt`` is the HTTP view the verifier accepted.  Nothing
    here reads a label, a reference value or the case metadata — a claim with no
    stored observation text returns ``None``.
    """
    refs = {ref for ref in (version_claim.get("evidence_refs") or []) if ref}
    if not refs:
        return None
    for record in ledger.records:
        if record.get("kind") != "observation":
            continue
        if assessment_id is not None and record.get("assessment_id") not in (None, assessment_id):
            continue
        payload = record.get("payload") or {}
        if payload.get("observation_id") not in refs:
            continue
        text = (payload.get("result") or {}).get("excerpt")
        if isinstance(text, str) and text.strip():
            return text
    return None


def _contract_probe_records(evidence_contracts, cve_id: str, probe_id: str) -> List[dict]:
    """Every contract record that describes ``probe_id`` (addition, then check).

    ``evidence_contracts`` comes in three shapes in this codebase: a
    ``NucleiContracts``/``LiveContracts`` object (a ``{check_id: contract}`` dict
    with extra attributes), a plain ``{"checks": ..., "probe_additions": ...}``
    document, or a bare ``{check_id: contract}`` map.  All three are read here;
    no record is invented for a probe they do not contain.
    """
    if evidence_contracts is None or not probe_id:
        return []
    records: List[dict] = []
    additions = getattr(evidence_contracts, "probe_additions", None)
    if additions is None and isinstance(evidence_contracts, dict):
        additions = evidence_contracts.get("probe_additions")
    addition = ((additions or {}).get(cve_id) or {}).get(probe_id)
    if isinstance(addition, dict):
        records.append(addition)
    checks = getattr(evidence_contracts, "checks", None)
    if checks is None and isinstance(evidence_contracts, dict):
        checks = evidence_contracts.get("checks")
        if not isinstance(checks, dict):
            checks = evidence_contracts   # a bare {check_id: contract} map
    record = (checks or {}).get(probe_id)
    if isinstance(record, dict):
        records.append(record)
    return records


def _probe_validation_status(record: Optional[dict]) -> Optional[str]:
    record = record or {}
    status = (record.get("validation") or {}).get("status")
    return status or record.get("validation_status")


def _pinned_probe_binding(ctx, cve_id: str, probe_id: Optional[str],
                          cond_id: Optional[str], evidence_contracts=None) -> Optional[dict]:
    """The verified probe record when it is a real binding for this version claim.

    A binding needs *provenance*, not just a claim:

    * a contract record marked ``identity_binding: false`` is a hard veto — every
      model-drafted check carries it (``runtime.template_draft.
      draft_contracts_for_plan``) because the offline draft gate only proves the
      matcher reproduces the stored fixtures, not that the response was observed
      from the case's component;
    * otherwise a contract record with ``validation_status: verified`` that maps to
      this identity condition (the curated live contract's probe additions) is a
      binding;
    * with no verified contract record, the frozen-mapping probe list is consulted
      (``ctx.probes(cve_id)``, ``validation.status == verified``).

    A model-drafted probe registered in memory, and any probe with no verified
    record, returns ``None`` ⇒ identity must then come from the accepted HTTP
    evidence itself (or stay ``Unknown``).
    """
    if not probe_id:
        return None
    records = _contract_probe_records(evidence_contracts, cve_id, probe_id)
    if any(record.get("identity_binding") is False for record in records):
        return None
    for record in records:
        if _probe_validation_status(record) != "verified":
            continue
        mapped = record.get("maps_to") or record.get("assertion")
        if cond_id and mapped and mapped != cond_id:
            continue
        return record
    for probe in ctx.probes(cve_id) or []:
        if probe.get("id") != probe_id:
            continue
        if cond_id and probe.get("maps_to") != cond_id:
            continue
        if _probe_validation_status(probe) == "verified":
            return probe
        return None
    return None


def _identity_grounds(*, ledger, version_claim: dict, probe_id: Optional[str],
                      cond_id: Optional[str], version: Optional[str], methods_case: dict,
                      ctx, cve_id: str, assessment_id: Optional[str],
                      evidence_contracts=None) -> Tuple[Optional[str], Optional[str]]:
    """Where the identity of an accepted version claim comes from (D-086 §3/R3).

    The old fallback concatenated the *expected* product tokens with the version
    whenever a claim lacked ``identity_text``, so a body of ``4.7.1`` or
    ``Drupal 4.7.1`` became ``wordpress 4.7.1`` and ``B`` was ``True``.  Identity
    must now be grounded:

    1. an ``identity_text`` the claim/worker already carries (accepted evidence);
    2. the accepted observation's HTTP text itself, when it carries one of the
       case's identity tokens (``e5`` re-checks the token — nothing is invented);
    3. otherwise the **verified binding of a pinned probe**: the probe is in the
       frozen mapping, maps to this identity condition and its validation status
       is ``verified``, so the response it observed is an observation *of this
       case's component* even when the body does not print the product name.  Its
       identity text is then the case's declared product label (the pre-existing
       pinned-probe path, kept intact);
    4. otherwise ``None`` → ``e5`` cannot identify the target → ``B`` is ``Unknown``.

    The caller never writes back into the claim or the observation.
    """
    explicit = (version_claim.get("details") or {}).get("identity_text")
    tokens = [str(item).strip().lower() for item in (methods_case.get("identity_tokens") or [])
              if str(item).strip()]
    evidence_text = _accepted_evidence_text(ledger, version_claim, assessment_id)
    if isinstance(explicit, str) and explicit.strip():
        # A worker-proposed identity only counts as evidence when it is *in* the
        # accepted response; otherwise it is ungrounded and the bases below decide.
        if evidence_text is None or _text_contains(evidence_text, explicit):
            return explicit, "claim identity_text (accepted HTTP evidence)"
    if evidence_text and tokens and any(token in evidence_text.lower() for token in tokens):
        return evidence_text, "accepted HTTP evidence (product token present)"

    binding = _pinned_probe_binding(ctx, cve_id, probe_id, cond_id,
                                    evidence_contracts=evidence_contracts)
    if binding is not None:
        basis = " ".join(tokens) if tokens else (methods_case.get("product_key") or "")
        text = f"{basis} {version}".strip()
        if text:
            return text, f"verified probe binding ({probe_id})"
        return None, f"verified probe binding ({probe_id}) has no product label"

    if evidence_text:
        # Honest: the evidence is what it is; e5's token check will not identify it.
        return evidence_text, "accepted HTTP evidence (no product token)"
    return None, "no accepted HTTP evidence text and no verified probe binding"


def _version_condition_ids(knowledge: CVEKnowledge) -> List[str]:
    """Conditions that declare ``is_version_condition`` (D-113), sorted."""
    return sorted(cond_id for cond_id, spec in (knowledge.conditions or {}).items()
                  if (spec or {}).get("is_version_condition"))


def _accepted_identity(state: dict, knowledge: CVEKnowledge) -> bool:
    """Is any identity condition (``p_version_observed`` / ``p_product_*``) True?"""
    return any(_accepted_true(state, cond_id)
               for cond_id in (knowledge.conditions or {})
               if v1_methods.IDENTITY_CONDITION_RE.match(cond_id))


def _b_from_boolean_version_condition(*, state, knowledge, cond_id: str) -> Optional[dict]:
    """``B`` from an accepted BOOLEAN claim on one annotated version condition (D-113).

    The mapping annotation decides the semantics, not the CVE id:

    * ``is_version_condition: true`` — an accepted True/False claim on this condition
      **is** the affected-build verdict;
    * ``version_condition_of: <identity condition>`` — the identity it is conjoined
      with, i.e. ``B = identity ∧ condition``.  When a condition names its identity,
      exactly that identity must be accepted True; without a declared one, any
      identity condition (``p_version_observed`` / ``p_product_*``) may satisfy it —
      the same rule :func:`gate_b` applies.

    Returns ``None`` when nothing is decided (the caller keeps the "no version claim"
    result), ``B=Unknown`` with a reason when the claim exists but the identity does
    not (fail closed), and ``B=True/False`` only when both are accepted.
    """
    spec = (knowledge.conditions or {}).get(cond_id) or {}
    entry = state.get(cond_id) or {}
    if entry.get("conflict"):
        return {
            "B": v1_methods.UNKNOWN,
            "identified": _accepted_identity(state, knowledge),
            "b_reasons": [f"conflict on {cond_id}: the version/B assertion is Unknown"],
            "identity_basis": "boolean version condition",
            "evidence": {"e5": {}, "tier1_identity": {
                "identified": _accepted_identity(state, knowledge),
                "status": "boolean-version-condition-conflict"},
                "tier2_boolean_version": {"condition": cond_id, "value": None}},
        }
    if not (entry.get("acceptance") == "accepted" and entry.get("value") in ("True", "False")):
        return None
    declared = str(spec.get("version_condition_of") or "")
    identity_ids = ([declared] if declared else
                    [c for c in (knowledge.conditions or {})
                     if v1_methods.IDENTITY_CONDITION_RE.match(c)])
    identity_ok = any(_accepted_true(state, cond) for cond in identity_ids)
    value = entry["value"] == "True"
    fragment = {
        "e5": {},
        "tier1_identity": {
            "identified": identity_ok,
            "version": None,
            "status": "boolean-version-condition",
            "identity_conditions": sorted(identity_ids),
        },
        "tier3_patch": {},
        "tier2_source_verdicts": {},
        "tier2_boolean_version": {
            "condition": cond_id,
            "value": value,
            "identity_condition": declared or None,
            "identity_accepted": identity_ok,
            "semantics": ("an accepted boolean claim on an annotated version condition IS "
                          "the affected-build verdict; identity is required"),
        },
    }
    if not identity_ok:
        return {
            "B": v1_methods.UNKNOWN,
            "identified": False,
            "b_reasons": [
                f"B={value} from {cond_id} is withheld: the identity condition "
                f"{declared or identity_ids} is not accepted True (G7), so the build "
                "conjunction is not established"],
            "identity_basis": "boolean version condition",
            "evidence": fragment,
        }
    return {
        "B": value,
        "identified": True,
        "b_reasons": [
            f"B={value} from the annotated boolean version condition {cond_id} "
            f"(accepted claim) ∧ identity {declared or 'any'} accepted True"],
        "identity_basis": "boolean version condition",
        "evidence": fragment,
    }


def b_from_version_claim(
    *,
    ledger,
    knowledge: CVEKnowledge,
    methods_case: dict,
    ctx,
    assessment_id: Optional[str] = None,
    cve_id: Optional[str] = None,
    scope_key: Optional[str] = None,
    evidence_contracts=None,
) -> dict:
    """Derive ``B`` from the accepted version claim through ``methods.fusion``.

    No reference observation is read: a synthetic E5 observation is built from the
    claim's ``details.version`` and fed to the frozen v1 tier-2 range matcher
    (folded advisory > patch > cpe).  A conflict on the version assertion yields
    ``B=Unknown``.

    ``evidence_contracts`` (optional) is the run's contract object; it is only read
    to tell a **verified probe binding** from a model-drafted check whose only
    provenance is the offline gate (D-086 §3).  ``identity_basis`` in the result
    says which ground the identity came from.
    """
    cve_id = cve_id or knowledge.cve_id
    state = ledger.assertion_state(assessment_id, cve_id, scope_key)
    cond_id = None
    version_claim = None
    for candidate in knowledge.conditions or {}:
        if not v1_methods.IDENTITY_CONDITION_RE.match(candidate):
            continue
        entry = state.get(candidate) or {}
        if entry.get("conflict"):
            return {
                "B": v1_methods.UNKNOWN,
                "identified": False,
                "b_reasons": [f"conflict on {candidate}: the version assertion is Unknown"],
                "evidence": {"e5": {}, "tier1_identity": {"identified": False}},
            }
        for claim in ledger.accepted_claims_for(cve_id, candidate, scope_key, assessment_id):
            details = claim.get("details") or {}
            version = claim.get("version") or details.get("version")
            if claim.get("value") == "True" and version:
                cond_id = candidate
                version_claim = claim
                version_claim["version"] = version
                break
        if version_claim is not None:
            break
    if version_claim is None:
        # D-113: a build fact that is a BOOLEAN condition (e.g. a changelog version
        # cutoff) rather than a version string.  The annotation decides it; nothing
        # here is CVE-specific.
        for cond_id in _version_condition_ids(knowledge):
            boolean = _b_from_boolean_version_condition(
                state=state, knowledge=knowledge, cond_id=cond_id)
            if boolean is not None:
                return boolean
        return {
            "B": v1_methods.UNKNOWN,
            "identified": False,
            "b_reasons": ["no accepted version claim with an observed version"],
            "evidence": {"e5": {}, "tier1_identity": {"identified": False}},
        }

    version = version_claim.get("version") or (version_claim.get("details") or {}).get("version")
    claim_details = version_claim.get("details") or {}
    probe_id = claim_details.get("check_id")
    if not probe_id:
        for probe in ctx.probes(cve_id):
            if probe.get("maps_to") == cond_id:
                probe_id = probe.get("id")
                break
    identity_text, identity_basis = _identity_grounds(
        ledger=ledger,
        version_claim=version_claim,
        probe_id=probe_id,
        cond_id=cond_id,
        version=version,
        methods_case=methods_case,
        ctx=ctx,
        cve_id=cve_id,
        assessment_id=assessment_id,
        evidence_contracts=evidence_contracts,
    )
    synthetic = {
        "probe_id": probe_id,
        "condition_id": cond_id,
        "kind": "build",
        "validation_status": "verified",
        "observed": True,
        "artifact_ref": (version_claim.get("evidence_refs") or [None])[0],
        "version": version,
        "version_status": "observed",
        "identity_text": identity_text,
        "predicate_value": True,
        "predicate_reason": version_claim.get("reason") or "accepted version claim",
    }
    # Live-contract probe addition (v2 §12 D-065): E5 only accepts a version
    # observation whose probe is registered in the mapping with
    # validation.status == 'verified'.  A probe added by the live contract is not
    # in the frozen mapping, so it is registered in the **in-memory** mapping copy
    # used for this derivation — and only when the accepted claim's own verifier
    # record proves the G7 gate passed.  The frozen mapping file and methods.py
    # are untouched; without that proof the probe is not registered and E5 keeps
    # returning no_capture (B stays Unknown).
    mapping_for_e5 = ctx.mapping
    if probe_id and probe_id not in {p.get("id") for p in ctx.probes(cve_id)}:
        g7 = (((version_claim.get("details") or {}).get("verification") or {}).get("checks") or {}).get("g7")
        if g7 == "verified":
            mapping_for_e5 = _mapping_with_live_probe(ctx.mapping, cve_id, probe_id, cond_id)
    case_id = methods_case["case_id"]
    evidence_ctx = v1_methods.Context(
        mapping_for_e5, ctx.snapshot, ctx.advisory_ranges,
        {case_id: {"observations": [synthetic], "unobserved": []}},
        {case_id: dict(methods_case)},
        ctx.patch_ranges,
        ctx.nuclei_scan,
        nuclei_scan_version=ctx.nuclei_scan_version,
    )
    v1 = v1_methods.fusion(methods_case, evidence_ctx)
    fragment = {
        "e5": v1["evidence"].get("e5") or {},
        "tier1_identity": v1["evidence"].get("tier1_identity") or {},
        "tier3_patch": v1["evidence"].get("tier3_patch") or {},
        "tier2_source_verdicts": v1["evidence"].get("tier2_source_verdicts") or {},
    }
    return {
        "B": v1["evidence"].get("B", v1_methods.UNKNOWN),
        "identified": bool((v1["evidence"].get("tier1_identity") or {}).get("identified")),
        "b_reasons": list(((v1["evidence"].get("tier2_range") or {}).get("reasons")) or []),
        "identity_basis": identity_basis,
        "evidence": fragment,
    }


def conclude_from_ledger(
    *,
    methods_case: dict,
    ctx,
    ledger,
    knowledge: CVEKnowledge,
    assessment_id: Optional[str] = None,
    cve_id: Optional[str] = None,
    scope_key: Optional[str] = None,
    method: str = "fusion",
    b_deriver=None,
    evidence_contracts=None,
) -> dict:
    """Run the build rule for ``B`` then the shared v1 conclusion with ledger P_i.

    ``b_deriver`` is ``None`` for offline-replay (frozen v1 tier-1..3 reads the
    case's accepted observations) and :func:`b_from_version_claim` for
    evidence-replay (the accepted version claim is the only version evidence).
    ``evidence_contracts`` is forwarded to the deriver so it can distinguish a
    verified probe binding from a model-drafted check (D-086 §3).

    **D-092 path (b)**: when the ledger holds an *accepted* ``impact_confirmed``
    claim for this CVE, :func:`apply_impact_confirmed` adds the confirmed basis to
    the verdict.  With no such claim the inferred result is returned untouched
    (byte-identical to the pre-D-092 behaviour).
    """
    cve_id = cve_id or knowledge.cve_id

    if b_deriver is None:
        v1 = v1_methods.fusion(methods_case, ctx)
        b_raw = v1["evidence"].get("B", v1_methods.UNKNOWN)
        identified = bool((v1["evidence"].get("tier1_identity") or {}).get("identified"))
        b_reasons = list(((v1["evidence"].get("tier2_range") or {}).get("reasons")) or [])
        fragment = {
            "e5": v1["evidence"].get("e5") or {},
            "tier1_identity": v1["evidence"].get("tier1_identity") or {},
            "tier3_patch": v1["evidence"].get("tier3_patch") or {},
            "tier2_source_verdicts": v1["evidence"].get("tier2_source_verdicts") or {},
        }
        provenance = dict(v1.get("provenance") or {})
        b_source = "methods.fusion tier 1-3 (reused; no new build rule)"
    else:
        derived = b_deriver(
            ledger=ledger, knowledge=knowledge, methods_case=methods_case, ctx=ctx,
            assessment_id=assessment_id, cve_id=cve_id, scope_key=scope_key,
            evidence_contracts=evidence_contracts,
        )
        b_raw = derived.get("B", v1_methods.UNKNOWN)
        identified = bool(derived.get("identified"))
        b_reasons = list(derived.get("b_reasons") or [])
        fragment = dict(derived.get("evidence") or {})
        provenance = {"cve": cve_id, "build_source": "accepted version claim -> methods.fusion range matcher"}
        b_source = "accepted version claim -> methods.fusion tier 1-3 (advisory > patch > cpe)"

    B, gate_note = gate_b(b_raw, ledger, knowledge, assessment_id, cve_id, scope_key)
    preds = predicates_from_ledger(ledger, knowledge, assessment_id, cve_id, scope_key)
    if gate_note:
        b_reasons.append(gate_note)
    conflicts = ledger.conflicts(assessment_id, cve_id, scope_key)
    evidence = {
        **fragment,
        "tier2_range": {"B_from_range": B, "reasons": b_reasons},
        "tier4_paths": [],
        "conflicts": conflicts,
        "fusion_v2": {
            "b_source": b_source,
            "predicates_source": "ledger accepted claims only (G7 re-checked)",
            "gate_note": gate_note,
            #: D-113: the annotated boolean version/B conditions of this CVE.  The
            #: planner treats them as decisive while B is still undeclared.
            "version_conditions": _version_condition_ids(knowledge),
        },
    }
    provenance["conclusion"] = {
        "rule": "methods._conclude_level2 (imported from experiments/methods/methods.py)",
        "g7_gate": "only validation.status == verified can yield True/False",
        "b_value_from_source": b_raw,
        "b_value_used": B,
        "gate_note": gate_note,
    }
    result = v1_methods._conclude_level2(
        methods_case, ctx, method, preds, B, identified, b_reasons, evidence, provenance,
    )
    result["conflicts"] = conflicts
    if conflicts:
        names = sorted({c["assertion_id"] for c in conflicts})
        result["reasons"].append(
            f"unresolved conflict(s) on {names}; the affected assertion(s) are Unknown "
            "(reported separately from missing evidence)"
        )
    # D-092 §3: the D-072 path-(b) basis.  With no accepted impact_confirmed claim
    # this returns the result above untouched, so the inferred path is unchanged.
    impact = impact_confirmed_claim(ledger, cve_id, assessment_id, scope_key)
    if impact.get("present"):
        result = apply_impact_confirmed(result, impact)
    return result



def impact_confirmed_claim(ledger, cve_id: str, assessment_id: Optional[str] = None,
                           scope_key: Optional[str] = None) -> dict:
    """The accepted ``impact_confirmed`` evidence for ``cve_id`` (D-092 §2/§3).

    Reads the ledger only: a claim counts when it is **accepted**, its value is
    ``True`` and its assertion is :data:`IMPACT_CONFIRMED` for this CVE/scope.  A
    conflicting impact assertion is reported (``conflict=True``) but never used as
    a confirmation, and a no-match/Unknown claim is never evidence of absence.

    Returns ``{"present", "confirmed", "conflict", "claims", "observations",
    "reason"}``.  Nothing is inferred: a CVE with no such claim gets
    ``confirmed=False`` and the caller leaves the inferred path alone.
    """
    cve = str(cve_id or "")
    state = ledger.assertion_state(assessment_id, cve, scope_key)
    entry = state.get(IMPACT_CONFIRMED) or {}
    claims = ledger.accepted_claims_for(cve, IMPACT_CONFIRMED, scope_key, assessment_id)
    confirmed_claims = [claim for claim in claims if claim.get("value") == "True"]
    conflict = bool(entry.get("conflict"))
    claim_ids = [claim.get("claim_id") for claim in confirmed_claims if claim.get("claim_id")]
    observations: List[str] = []
    for claim in confirmed_claims:
        for ref in claim.get("evidence_refs") or []:
            if ref and ref not in observations:
                observations.append(str(ref))
    present = bool(entry) or bool(claims)
    confirmed = bool(confirmed_claims) and not conflict
    return {
        "assertion": IMPACT_CONFIRMED,
        "present": present,
        "confirmed": confirmed,
        "conflict": conflict,
        "claims": claim_ids,
        "observations": observations,
        "value": entry.get("value"),
        "acceptance": entry.get("acceptance"),
        "reason": entry.get("reason"),
    }


def apply_impact_confirmed(result: dict, impact: dict) -> dict:
    """Add the D-072 path-(b) basis to an inferred result (D-092 §3).

    Rules (the inferred ``B ∧ P_i`` / NA-a / NA-b / Unknown result is **kept** as
    the fallback, never deleted):

    * accepted ``impact_confirmed`` and ``B`` not ``False`` → ``Applicable`` with
      ``evidence_basis = "confirmed"``.  A ``version = Unknown`` is irrelevant
      here: the observed effect already shows the vulnerability manifests (the
      version is moot, not Unknown-of-the-check).
    * accepted ``impact_confirmed`` and ``B is False`` → **contradiction**: the
      version channel says the build is outside the affected range while the
      impact channel observed the effect.  Neither side is dropped; the verdict
      becomes ``Unknown`` with an explicit ``evidence_contradiction`` record (the
      one-sided rule's "Unknown with a conflict note").
    * no accepted claim (or a conflicting one) → the result is returned unchanged,
      so the inferred path stays byte-identical.

    ``precondition`` values are never rewritten: the impact observation is not
    routed through ``B ∧ P_i`` and no ``P_i`` is auto-set to True.
    """
    if not isinstance(result, dict) or not (impact or {}).get("confirmed"):
        return result
    evidence = result.setdefault("evidence", {})
    inferred_prediction = result.get("prediction")
    inferred_reasons = list(result.get("reasons") or [])
    b_value = evidence.get("B")
    basis = {
        "assertion": IMPACT_CONFIRMED,
        "basis": CONFIRMED_BASIS,
        "claims": list(impact.get("claims") or []),
        "observations": list(impact.get("observations") or []),
        "reason": impact.get("reason"),
        "inferred_prediction": inferred_prediction,
        "B": b_value,
    }
    if b_value is False:
        contradiction = {
            "kind": "version_vs_impact",
            "version": {"B": False,
                        "reasons": list(evidence.get("b_reasons") or [])},
            "impact_confirmed": dict(basis),
            "resolution": (
                "Unknown: the version channel says the build is outside the affected range "
                "while the impact channel observed the CVE-specific effect. Neither side is "
                "dropped - both are recorded here and the verdict is an explicit conflict, not "
                "Applicable and not Not Applicable (D-092 §3)."
            ),
        }
        result["prediction"] = v1_methods.UNKNOWN
        result["evidence_contradiction"] = contradiction
        evidence[IMPACT_CONFIRMED] = {**basis, "contradiction": True}
        result["reasons"] = [
            "evidence contradiction (D-092 §3): an accepted impact_confirmed claim and "
            f"B=False disagree; verdict is Unknown, both sides recorded in "
            "evidence.evidence_contradiction",
        ] + [f"inferred path (kept, not applied): {reason}" for reason in inferred_reasons]
        return result

    result["prediction"] = v1_methods.APPLICABLE
    evidence[IMPACT_CONFIRMED] = basis
    evidence["evidence_basis"] = CONFIRMED_BASIS
    result["reasons"] = [
        "impact_confirmed (D-072 tier-2 path b / D-092): an accepted claim for "
        f"{IMPACT_CONFIRMED} observes the CVE-specific effect"
        + (" (version Unknown: the effect decides, the version is moot)"
           if b_value is not True else f" (B={b_value} agrees)"),
    ] + [f"inferred path (superseded by the confirmed basis, kept for the record): {reason}"
         for reason in inferred_reasons]
    return result


def _branch_assertions(result: dict) -> List[str]:
    """Assertions that actually decided the branch (for conflict scoping)."""
    prediction = result.get("prediction")
    evidence = result.get("evidence") or {}
    out: List[str] = []
    if evidence.get("evidence_basis") == CONFIRMED_BASIS:
        # D-092: the confirmed path decides on the impact claim, not on B ∧ P_i
        return [IMPACT_CONFIRMED]
    if prediction == "Not Applicable":
        reasons = " ".join(result.get("reasons") or [])
        if "branch a" in reasons:
            out.append("B")
        else:
            for path in (result.get("evidence", {}).get("P_i") or []):
                out.extend(cond["condition"] for cond in path.get("conditions") or [] if cond.get("value") == "False")
    elif prediction == "Applicable":
        for path in (result.get("evidence", {}).get("P_i") or []):
            if path.get("P_i") == "True":
                out.extend(cond["condition"] for cond in path.get("conditions") or [])
    return out


def is_decisive(result: dict, conflicts: Optional[List[dict]] = None) -> bool:
    """Enough basis for a verdict and no unresolved conflict on the deciding branch."""
    if result.get("prediction") == v1_methods.UNKNOWN:
        return False
    if not conflicts:
        return True
    deciding = set(_branch_assertions(result)) | {"B"}
    return not any(conflict.get("assertion_id") in deciding for conflict in conflicts)


def unresolved_assertions(ledger, knowledge: CVEKnowledge, result: dict,
                          assessment_id: Optional[str] = None,
                          cve_id: Optional[str] = None,
                          scope_key: Optional[str] = None) -> List[dict]:
    """What prevented a verdict; conflicts are labelled as conflicts."""
    if result.get("prediction") != v1_methods.UNKNOWN:
        return []
    cve_id = cve_id or knowledge.cve_id
    state = ledger.assertion_state(assessment_id, cve_id, scope_key)
    out = []
    b_value = result.get("evidence", {}).get("B")
    for assertion_id in assertion_ids_for(knowledge):
        if assertion_id == "B":
            if b_value in (True, False):
                continue
            gate = (result.get("evidence", {}).get("fusion_v2") or {}).get("gate_note")
            out.append({
                "assertion_id": "B",
                "value": "Unknown",
                "acceptance": "pending",
                "reason": gate or "build affectedness not determined",
            })
            continue
        entry = state.get(assertion_id) or {"value": "Unknown", "acceptance": "pending", "reason": None}
        if entry.get("conflict"):
            out.append({
                "assertion_id": assertion_id,
                "value": "Unknown",
                "acceptance": entry.get("acceptance", "accepted"),
                "conflict": True,
                "reason": entry.get("reason") or "conflicting accepted claims",
            })
        elif entry.get("value") == "Unknown" or entry.get("acceptance") != "accepted":
            out.append({
                "assertion_id": assertion_id,
                "value": entry.get("value", "Unknown"),
                "acceptance": entry.get("acceptance", "pending"),
                "reason": entry.get("reason"),
            })
    for path in (result.get("evidence", {}).get("P_i") or []):
        if path.get("P_i") == "Unknown":
            out.append({
                "assertion_id": path.get("path_id"),
                "value": "Unknown",
                "acceptance": "pending",
                "reason": f"path {path.get('path_id')} has undecided conditions: "
                          + ", ".join(cond["condition"] for cond in path.get("conditions") or []
                                     if cond.get("value") == "Unknown"),
            })
    return out


def _flatten(values: List) -> List:
    out = []
    for value in values:
        if isinstance(value, (list, tuple)):
            out.extend(v for v in value if v)
        elif value:
            out.append(value)
    return out


def decisive_evidence(ledger, knowledge: CVEKnowledge, result: dict,
                      assessment_id: Optional[str] = None,
                      cve_id: Optional[str] = None,
                      scope_key: Optional[str] = None) -> List[dict]:
    """Accepted claims that support the verdict (audit trail, no ground truth)."""
    cve_id = cve_id or knowledge.cve_id
    state = ledger.assertion_state(assessment_id, cve_id, scope_key)
    used = ["B"] + _branch_assertions(result)
    out = []
    for assertion_id in dict.fromkeys(used):
        entry = state.get(assertion_id)
        if not entry or entry.get("acceptance") != "accepted" or entry.get("conflict"):
            continue
        evidence = entry.get("evidence") or []
        out.append({
            "assertion_id": assertion_id,
            "value": entry.get("value"),
            "claims": [e.get("claim_id") for e in evidence if isinstance(e, dict) and e.get("claim_id")],
            "observations": [e.get("observation_id") for e in evidence if isinstance(e, dict) and e.get("observation_id")],
            "artifact_sha256": _flatten([e.get("artifact_sha256") for e in evidence
                                         if isinstance(e, dict) and e.get("artifact_sha256")]),
            "reason": entry.get("reason"),
        })
    if not any(item["assertion_id"] == "B" for item in out) and result.get("evidence", {}).get("B") in (True, False):
        support = []
        for cond_id, spec in (knowledge.conditions or {}).items():
            is_identity = bool(v1_methods.IDENTITY_CONDITION_RE.match(cond_id))
            is_patch = (spec or {}).get("kind") == "build" and bool(
                v1_methods.PATCH_CONDITION_RE.search(cond_id)
            )
            entry = state.get(cond_id) or {}
            if (is_identity or is_patch) and entry.get("acceptance") == "accepted" \
                    and entry.get("value") == "True" and not entry.get("conflict"):
                support.append({
                    "assertion_id": cond_id,
                    "supports": "B",
                    "value": entry.get("value"),
                    "claims": [e.get("claim_id") for e in entry.get("evidence") or []
                               if isinstance(e, dict) and e.get("claim_id")],
                    "observations": [e.get("observation_id") for e in entry.get("evidence") or []
                                     if isinstance(e, dict) and e.get("observation_id")],
                    "artifact_sha256": _flatten([e.get("artifact_sha256") for e in entry.get("evidence") or []
                                                 if isinstance(e, dict) and e.get("artifact_sha256")]),
                    "reason": entry.get("reason"),
                })
        out.extend(support)
    return out
