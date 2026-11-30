"""Claim acceptance — thin wrapper over :mod:`rules.verifier`.

The semantic checks live in ``rules/verifier.py`` (evidence/hash/scope/G7/
dependency/conflict).  This module keeps the stable API used by the coordinator
and the phase-1 tests and returns a **new** Claim with the verifier's decision.
"""

from __future__ import annotations

from typing import Callable, Dict, List, Optional

from schemas import Claim, CVEKnowledge, canonical_json

from . import verifier

__all__ = ["accept", "scope_for", "scope_key_for", "REQUIRED_SCOPE_KEYS"]

REQUIRED_SCOPE_KEYS = verifier.REQUIRED_SCOPE_KEYS


def scope_for(request, cve_id: str, target_state: Optional[dict] = None) -> dict:
    """Build the claim scope for an assessment."""
    scope = {
        "assessment_id": request.assessment_id,
        "target_id": request.target_id,
        "cve_id": cve_id,
        "access_model": request.access_model,
        "actor_scope": request.actor_scope,
    }
    if target_state:
        scope["target_state"] = dict(target_state)
    return scope


def scope_key_for(scope: dict) -> str:
    """Stable assertion-namespace key for a scope."""
    return canonical_json(scope or {})


def _with(claim: Claim, *, value: Optional[str] = None, acceptance: str, reason: str,
          details: Optional[dict] = None, version: Optional[str] = None,
          version_info: Optional[dict] = None) -> Claim:
    return Claim(
        claim_id=claim.claim_id,
        run_id=claim.run_id,
        assessment_id=claim.assessment_id,
        assertion_id=claim.assertion_id,
        value=value if value is not None else claim.value,
        evidence_refs=list(claim.evidence_refs),
        source_group=claim.source_group,
        scope=dict(claim.scope),
        acceptance=acceptance,
        reason=reason,
        details=dict(details if details is not None else claim.details),
        version=version if version is not None else claim.version,
        version_info=dict(version_info if version_info is not None else claim.version_info),
        supersedes=claim.supersedes,
        timestamp=claim.timestamp,
    )


def accept(
    claim: Claim,
    *,
    knowledge: CVEKnowledge,
    request,
    observations: Dict[str, object],
    artifact_verifier: Optional[Callable[[str, str], bool]] = None,
    raw_manifest=None,
    source_dependency_groups: Optional[Dict[str, str]] = None,
    existing_claims: Optional[List[dict]] = None,
    evidence_contracts: Optional[Dict[str, dict]] = None,
) -> Claim:
    """Return a copy of ``claim`` with the software-decided acceptance state."""
    result = verifier.verify(
        claim,
        knowledge=knowledge,
        request=request,
        observations=observations,
        artifact_verifier=artifact_verifier,
        raw_manifest=raw_manifest,
        source_dependency_groups=source_dependency_groups,
        existing_claims=existing_claims,
        evidence_contracts=evidence_contracts,
    )
    details = dict(claim.details or {})
    details["verification"] = result.to_dict()
    if result.dependency_group:
        details["dependency_group"] = result.dependency_group
    version = claim.version
    version_info = dict(claim.version_info or {})
    if result.extracted_version_info:
        version_info = dict(result.extracted_version_info)
        version = version_info.get("version")
        details["version"] = version
        details["version_info"] = version_info
        details["version_raw"] = version_info.get("raw")
        details["version_product"] = version_info.get("product")
    elif result.extracted_version:
        version = result.extracted_version
        details["version"] = result.extracted_version
    return _with(
        claim,
        value=result.value,
        acceptance=result.acceptance,
        reason=result.reason,
        details=details,
        version=version,
        version_info=version_info,
    )
