"""Claim verifier (phase 2 spec §1.3).

The verifier is a software component, not a canned LLM answer.  It checks four
things and returns ``accepted / partial / rejected / pending`` plus a reason:

(a) evidence: every evidence ref resolves to an observation in this run, and the
    observation's artifact sha256 matches ``runs/<id>/raw-manifest.json`` (when a
    manifest is supplied; otherwise the caller's ``artifact_verifier`` is used);
(b) scope: assessment / target / CVE / access model / actor scope match;
(c) G7: a True/False value requires the probe's mapping ``validation.status`` to
    be ``verified``; otherwise the value degrades to Unknown (`pending`);
(d) source dependency: claims from the same readme/range/response group are not
    independent; this is recorded and never increases confidence.

Two evidence-integrity gates were added by D-070 §8 (review 2026-11-03):

(e) completeness (Fix 1): a determinate value from an observation with
    ``response_complete=false`` is only accepted when the check declares its
    decisive signal is header/status-only (live contract ``body_required``);
(f) view coverage (Fix 2): when the excerpt is truncated or coverage-incomplete,
    a False/absence conclusion is downgraded to Unknown — a token missing from a
    cut view is not evidence that the token is absent.  A positive match stays
    valid evidence.

(g) nuclei evidence integrity (addendum A3, 2026-11-06): a decisive value from a
    nuclei observation whose ``matcher_status`` is false, or whose raw response
    and JSONL record disagree (``evidence_inconsistent``), is downgraded to
    Unknown — a no-match or an inconsistent capture is never True/False.

(h) complete-empty gate (offline trial, 2026-11-10, NOT loaded by the runtime): a
    check may declare ``empty_body_required`` when its True value *is* the
    "executed and printed nothing" signature (CVE-2023-6553
    ``probe_direct_file_reachable``).  The excerpt cannot decide that signature —
    ``LiveAdapter._excerpt`` ends with ``.strip()``, so a chunked whitespace-only
    body is indistinguishable from a genuinely empty one — so the gate reads the
    **transport metadata**: status 200, ``response_complete is True`` (missing is
    not enough), ``received_bytes == 0`` with no non-zero declared
    ``Content-Length``, and no recorded redirect to another endpoint.  A check
    that does not declare the flag is unaffected; a missing metadata fact keeps
    the claim Unknown (the contract is one-sided, never False).  Runtime
    integration of the declaring overlay is a separate decision (D-081) and is
    not implemented here.

It also reports a conflict when the claim disagrees with an already accepted
decisive claim on the same assertion + scope; the ledger applies the final
conflict rule.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from schemas import CVEKnowledge

from .versioning import (
    expected_product_families,
    normalize_version_token,
    product_compatible,
    version_in_text,
)

__all__ = ["Verification", "verify", "REQUIRED_SCOPE_KEYS"]

REQUIRED_SCOPE_KEYS = ("assessment_id", "target_id", "cve_id", "access_model", "actor_scope")

#: The D-072 path-(b) assertion a nuclei **impact** check declares (D-092 §1/§2).
#: Kept here as a literal so this module does not import the catalog.
IMPACT_CONFIRMED = "impact_confirmed"


def _impact_check_ids(evidence_contracts, cve_id: Optional[str] = None) -> set:
    """Check ids whose contract declares ``assertion: impact_confirmed``.

    Only a check registered by the loaded overlay can back an impact claim; with
    no such check the assertion stays invalid (the pre-D-092 rejection).  When
    ``cve_id`` is given, the check's ``tool.template_id`` pin must be that CVE, so
    a template pinned for another CVE can never decide this CVE's impact
    (D-092 §2: the claim is bound to the assessed CVE/component).
    """
    out = set()
    items = []
    if hasattr(evidence_contracts, "items"):
        items = list(evidence_contracts.items())
    for check_id, spec in items:
        if not isinstance(spec, dict):
            continue
        if str(spec.get("assertion") or "") != IMPACT_CONFIRMED:
            continue
        if cve_id is not None:
            tool = spec.get("tool") or {}
            pinned = tool.get("template_id")
            if pinned and str(pinned).upper() != str(cve_id).upper():
                continue
        out.add(str(check_id))
    return out


@dataclass
class Verification:
    acceptance: str
    value: str
    reason: str
    checks: Dict[str, object] = field(default_factory=dict)
    independent: bool = True
    dependency_group: Optional[str] = None
    conflict: bool = False
    conflicting_claims: List[dict] = field(default_factory=list)
    extracted_version: Optional[str] = None
    extracted_version_info: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "acceptance": self.acceptance,
            "value": self.value,
            "reason": self.reason,
            "checks": self.checks,
            "independent": self.independent,
            "dependency_group": self.dependency_group,
            "conflict": self.conflict,
            "conflicting_claims": self.conflicting_claims,
            "extracted_version": self.extracted_version,
            "extracted_version_info": self.extracted_version_info,
        }


def _result(claim, acceptance, value, reason, checks=None, independent=True,
            dependency_group=None, conflict=False, conflicting_claims=None,
            extracted_version=None, extracted_version_info=None) -> Verification:
    return Verification(
        acceptance=acceptance,
        value=value,
        reason=reason,
        checks=checks or {},
        independent=independent,
        dependency_group=dependency_group,
        conflict=conflict,
        conflicting_claims=list(conflicting_claims or []),
        extracted_version=extracted_version,
        extracted_version_info=dict(extracted_version_info or {}),
    )


def _observation_interpretation(observation) -> dict:
    """The branch contract an observation was acquired under (D-093 §D2).

    A template may carry more than one evidence branch; its **version** extractor
    (block 1 of CVE-2024-28000) is identity/B evidence while the privesc blocks
    are ``impact_confirmed``.  The adapter attaches the version branch's contract
    to that one record, and both the worker and this verifier must apply that
    contract instead of the check's default (impact) one.  Records without the
    field return ``{}``, so every pre-D-093 observation is verified exactly as
    before.
    """
    result = getattr(observation, "result", None) or {}
    interpretation = result.get("interpretation")
    return dict(interpretation) if isinstance(interpretation, dict) else {}


def _observation_contract(observation, evidence_contracts) -> dict:
    """The flat interpretation contract for one observation (branch-aware)."""
    base = (evidence_contracts or {}).get(observation.check_id) or {}
    interpretation = _observation_interpretation(observation)
    if not interpretation:
        return base
    merged = dict(base)
    for key in ("true_when", "false_when", "ambiguity_when", "otherwise", "extract",
                "version_from", "body_required", "empty_body_required", "expected_path",
                "endpoint_path", "contract_ref"):
        if key in interpretation:
            merged[key] = interpretation[key]
    return merged


def _probe_view(knowledge: CVEKnowledge, evidence_contracts) -> Dict[str, dict]:
    """Mapping probes + live-contract probe additions (v2 §12 D-065).

    The G7 gate needs a ``validation_status`` for every probe.  A live-contract
    probe addition (e.g. ``observe_plugin_readme_version`` for CVE-2024-10924) is
    not in the frozen mapping, so it is merged in from the live contract data;
    replay contract objects carry no ``probe_additions`` and the view is then
    exactly the mapping view.
    """
    probes = dict((knowledge.interpretation_contracts or {}).get("probes") or {})
    additions = getattr(evidence_contracts, "probe_additions", None)
    if not isinstance(additions, dict):
        return probes
    per_cve = additions.get(knowledge.cve_id) or {}
    if not isinstance(per_cve, dict):
        return probes
    for check_id, spec in per_cve.items():
        if check_id in probes or not isinstance(spec, dict):
            continue
        probes[check_id] = {
            "check_id": check_id,
            "maps_to": spec.get("maps_to"),
            "request": spec.get("request") or {},
            "interpret": {
                "true_when": spec.get("true_when"),
                "false_when": spec.get("false_when"),
                "ambiguity_when": spec.get("ambiguity_when"),
                "otherwise": spec.get("otherwise") or "Unknown",
            },
            "validation_status": spec.get("validation_status"),
            "added_by": "live-contract",
        }
    return probes


def _body_required(evidence_contracts, check_id: str) -> bool:
    """Does a determinate claim from ``check_id`` need the response **body**?

    Fix 1 (D-070 §8).  The live contract carries a top-level
    ``body_required: {check_id: bool}`` map (v5); a contract may also declare the
    flag inline.  Anything not declared — including a probe with **no**
    executable contract, e.g. ``probe_direct_file_reachable`` — is body-dependent
    (conservative default), so an incomplete response cannot decide it.
    """
    lookup = getattr(evidence_contracts, "body_required", None)
    if isinstance(lookup, dict) and check_id in lookup:
        return bool(lookup[check_id])
    if isinstance(evidence_contracts, dict):
        contract = evidence_contracts.get(check_id)
        if isinstance(contract, dict) and "body_required" in contract:
            return bool(contract["body_required"])
    return True


def _view_is_incomplete(observation) -> bool:
    """True when the evidence view omitted bytes the contract may care about."""
    result = observation.result or {}
    return bool(result.get("truncated")) or bool(result.get("coverage_incomplete"))


def _empty_body_required(evidence_contracts, check_id: str) -> bool:
    """Does ``check_id`` need the complete-empty signature for a True value?

    Offline trial gate (2026-11-10).  Declared **per check**, mirroring
    ``_body_required``: a top-level ``empty_body_required: {check_id: bool}`` map
    (like ``body_required`` in the live contract) or an inline
    ``empty_body_required`` field on the check's contract.  Undeclared checks —
    including every check of the frozen live contract v5 — are unaffected, so
    enabling the gate is an explicit, reviewable act.
    """
    lookup = getattr(evidence_contracts, "empty_body_required", None)
    if isinstance(lookup, dict) and check_id in lookup:
        return bool(lookup[check_id])
    if isinstance(evidence_contracts, dict):
        per_check = evidence_contracts.get("empty_body_required")
        if isinstance(per_check, dict) and check_id in per_check:
            return bool(per_check[check_id])
        contract = evidence_contracts.get(check_id)
        if isinstance(contract, dict) and "empty_body_required" in contract:
            return bool(contract["empty_body_required"])
    return False


def _observed_status(result: dict) -> Optional[int]:
    """HTTP status recorded in the observation metadata, or ``None``.

    Accepted sources, in order (all are transport/adapter metadata, never a
    body-content guess): an explicit ``status``; a nuclei ``response_status``;
    the adapter's ``source`` tag (``live-http:<code>``); the nuclei provenance
    block.  The status **line** of the excerpt is deliberately not parsed here —
    the gate is metadata-only.  A record that carries no status at all cannot
    decide the gate (Unknown).
    """
    for key in ("status", "response_status"):
        value = result.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    nuclei = result.get("nuclei")
    if isinstance(nuclei, dict):
        value = nuclei.get("response_status")
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    source = result.get("source")
    if isinstance(source, str):
        found = re.search(r"(?:live-http|http)[:_]\s*(\d{3})\b", source)
        if found:
            return int(found.group(1))
    return None


def _path_only(value) -> str:
    """Path part of a URL/path string, without query/fragment or trailing slash."""
    text = str(value or "").strip()
    for separator in ("?", "#"):
        text = text.split(separator, 1)[0]
    return text.rstrip("/") or "/"


def _same_path(candidate, expected: str) -> bool:
    """Does ``candidate`` address the same path as ``expected``?

    Suffix comparison on the path: an absolute URL, an origin-relative URL and a
    bare path all match the contract's expected path.  A *different* path (the
    redirect/front-page case) does not.
    """
    cand, exp = _path_only(candidate), _path_only(expected)
    return cand == exp or cand.endswith(exp)


def _empty_body_signature(observation, contract: dict) -> dict:
    """Evaluate the complete-empty signature of one observation (metadata only).

    Returns a traceable record for ``checks['empty_body']``.  ``ok`` is True only
    when **all** of these hold:

    * status 200 (recorded in the metadata);
    * ``response_complete is True`` — ``None``/missing is not acceptance evidence;
    * ``received_bytes == 0`` and no non-zero declared ``Content-Length`` (this is
      the "body is 0 bytes **before** excerpt stripping" condition: a chunked
      whitespace-only body has ``received_bytes > 0`` and is rejected here);
    * no recorded redirect to a different endpoint.  Endpoint identity is checked
      from the fields the observation actually carries (``request_path`` /
      ``request_url`` / ``url`` / ``redirect_followed`` / ``redirect_target``);
      when it carries none, that is recorded as a limitation, not as a pass.
    """
    result = observation.result or {}
    expected_path = contract.get("expected_path") or contract.get("endpoint_path")
    status = _observed_status(result)
    complete = result.get("response_complete")
    received = result.get("received_bytes")
    declared = result.get("declared_content_length")
    failures: List[str] = []

    if status is None:
        failures.append("HTTP status is not recorded in the observation metadata")
    elif status != 200:
        failures.append(f"HTTP status is {status}, not 200")

    if complete is not True:
        failures.append(
            f"response_complete={complete!r}: a complete-empty body needs the "
            "whole response (missing metadata is not acceptance evidence)"
        )

    if received is None:
        failures.append(
            "received_bytes is not recorded: body emptiness cannot be established "
            "from the excerpt (strip() hides a whitespace-only body)"
        )
    elif isinstance(received, bool) or not isinstance(received, int):
        failures.append(f"received_bytes={received!r} is not an integer byte count")
    elif received != 0:
        failures.append(
            f"received_bytes={received}: the body is not 0 bytes "
            "(a chunked whitespace-only body is not an empty body)"
        )

    if declared is not None:
        try:
            declared_value = int(declared)
        except (TypeError, ValueError):
            declared_value = None
        if declared_value is None or declared_value != 0:
            failures.append(
                f"declared Content-Length={declared!r} contradicts an empty body"
            )

    endpoint = {
        "expected_path": expected_path,
        "checked": False,
        "source": "not_recorded",
        "request_path": None,
        "redirect_followed": result.get("redirect_followed"),
        "redirect_target": result.get("redirect_target"),
        "limit": None,
    }
    request_path = (
        result.get("request_path") or result.get("request_url") or result.get("url")
    )
    if request_path:
        endpoint["checked"] = True
        endpoint["source"] = "request_path"
        endpoint["request_path"] = request_path
        if expected_path and not _same_path(request_path, expected_path):
            failures.append(
                f"request path {request_path!r} is not the expected endpoint "
                f"{expected_path!r}"
            )
    redirect_target = result.get("redirect_target")
    if redirect_target:
        endpoint["checked"] = True
        if endpoint["source"] == "not_recorded":
            endpoint["source"] = "redirect_target"
        if expected_path and not _same_path(redirect_target, expected_path):
            failures.append(
                f"redirect target {redirect_target!r} is not the expected endpoint "
                f"{expected_path!r} (the response came from another endpoint)"
            )
    if result.get("redirect_followed") is True:
        endpoint["checked"] = True
        if endpoint["source"] == "not_recorded":
            endpoint["source"] = "redirect_followed"
        if not redirect_target:
            failures.append(
                "redirect_followed=True but no redirect_target is recorded "
                "(the final endpoint cannot be established)"
            )
    if not endpoint["checked"]:
        endpoint["limit"] = (
            "the observation carries no request path and no redirect field: the "
            "endpoint is pinned by the probe contract only and cannot be "
            "re-verified from this record"
        )

    return {
        "check_id": observation.check_id,
        "ok": not failures,
        "status": status,
        "response_complete": complete,
        "received_bytes": received,
        "declared_content_length": declared,
        "endpoint": endpoint,
        "failures": failures,
    }


def _dependency_group(claim, group_map: Dict[str, str]) -> Optional[str]:
    check_id = (claim.details or {}).get("check_id")
    if check_id and check_id in group_map:
        return group_map[check_id]
    return None


def _is_independent(claim, existing_claims, group: Optional[str]) -> bool:
    if not group:
        return True
    for other in existing_claims or []:
        if other.get("claim_id") == claim.claim_id:
            continue
        other_details = other.get("details") or {}
        other_group = other_details.get("dependency_group") or (
            (other_details.get("verification") or {}).get("dependency_group")
        )
        other_check = other_details.get("check_id")
        if other_group == group:
            return False
        if other_check and other_check == (claim.details or {}).get("check_id") and group:
            return False
    return True


def _shared_artifact_hashes(claim, observations, existing_claims) -> List[str]:
    """Artifact sha256 values this claim shares with an already recorded claim.

    Same-response evidence is one piece of evidence, not two (D-073 spec §7.9 /
    the 23752 duplicate-control): two checks that cite the *same* raw response
    must not count as independent observations.  Recorded only — it never changes
    the value or the acceptance (there is no confidence score to inflate).
    """
    current = set()
    for ref in claim.evidence_refs or []:
        observation = observations.get(ref)
        if observation is not None:
            current.update(observation.artifact_hashes or [])
    if not current:
        return []
    shared = set()
    for other in existing_claims or []:
        if other.get("claim_id") == claim.claim_id:
            continue
        for ref in other.get("evidence_refs") or []:
            observation = observations.get(ref)
            if observation is None:
                continue
            shared.update(current & set(observation.artifact_hashes or []))
    return sorted(shared)


def _conflict(claim, existing_claims) -> List[dict]:
    if claim.value not in ("True", "False"):
        return []
    out = []
    for other in existing_claims or []:
        if other.get("claim_id") == claim.claim_id:
            continue
        if other.get("value") in ("True", "False") and other.get("value") != claim.value:
            out.append({
                "claim_id": other.get("claim_id"),
                "value": other.get("value"),
                "reason": other.get("reason"),
            })
    return out


def verify(
    claim,
    *,
    knowledge: CVEKnowledge,
    request,
    observations: Dict[str, object],
    artifact_verifier: Optional[Callable[[str, str], bool]] = None,
    raw_manifest=None,
    source_dependency_groups: Optional[Dict[str, str]] = None,
    existing_claims: Optional[List[dict]] = None,
    evidence_contracts: Optional[Dict[str, dict]] = None,
) -> Verification:
    checks: Dict[str, object] = {}
    schema_errors = claim.validate()
    if schema_errors:
        return _result(claim, "rejected", claim.value, "schema: " + "; ".join(schema_errors), checks)

    valid_assertions = set(knowledge.conditions or {}) | {"B"}
    # D-092 §2: impact_confirmed is a nuclei-evidence assertion, not a baseline
    # precondition.  It is only valid when the loaded contracts actually register an
    # impact check (the catalog/overlay pair), so a stray assertion id is still
    # rejected exactly as before.
    impact_checks = _impact_check_ids(evidence_contracts, cve_id=knowledge.cve_id)
    if impact_checks:
        valid_assertions.add(IMPACT_CONFIRMED)
    if claim.assertion_id not in valid_assertions:
        return _result(
            claim, "rejected", claim.value,
            f"assertion {claim.assertion_id!r} is not part of the CVE knowledge (B or a mapped condition)",
            checks,
        )

    resolved = []
    for ref in claim.evidence_refs:
        observation = observations.get(ref)
        if observation is None:
            return _result(
                claim, "rejected", claim.value,
                f"evidence ref {ref!r} does not resolve to an observation in this run (fabricated reference)",
                checks,
            )
        resolved.append(observation)
    checks["evidence_refs"] = "ok"

    if claim.assertion_id == IMPACT_CONFIRMED:
        unbound = [observation.check_id for observation in resolved
                   if observation.check_id not in impact_checks]
        if not resolved or unbound:
            return _result(
                claim, "rejected", claim.value,
                f"impact_confirmed is bound to a registered impact check, not to {unbound or 'nothing'}; "
                "a config/reachability template can never be read as impact (D-092 §1/§5)",
                checks,
            )
        checks["impact_binding"] = sorted({observation.check_id for observation in resolved})

    required = {
        "assessment_id": request.assessment_id,
        "target_id": request.target_id,
        "cve_id": knowledge.cve_id,
        "access_model": request.access_model,
        "actor_scope": request.actor_scope,
    }
    missing = [key for key in REQUIRED_SCOPE_KEYS if key not in claim.scope]
    if missing:
        return _result(
            claim, "partial", "Unknown",
            f"scope incomplete (missing {missing}); a partial claim never yields True/False",
            checks,
        )
    mismatched = {key: claim.scope.get(key) for key, expected in required.items()
                  if claim.scope.get(key) != expected}
    if mismatched:
        return _result(
            claim, "rejected", claim.value,
            f"scope mismatch {mismatched}; evidence from another assessment/scope cannot be merged",
            checks,
        )
    checks["scope"] = "ok"

    for observation in resolved:
        obs_errors = observation.validate()
        if obs_errors:
            return _result(claim, "rejected", claim.value,
                           "observation invalid: " + "; ".join(obs_errors), checks)
        if observation.assessment_id != claim.assessment_id:
            return _result(claim, "rejected", claim.value,
                           "evidence observation belongs to another assessment", checks)
        if observation.run_id != claim.run_id:
            return _result(claim, "rejected", claim.value,
                           "evidence observation belongs to another run", checks)
        if observation.cve_id != knowledge.cve_id:
            return _result(claim, "rejected", claim.value,
                           "evidence observation belongs to another CVE", checks)
        if observation.actor_scope != request.actor_scope:
            return _result(claim, "rejected", claim.value,
                           "evidence observation was taken under a different actor scope", checks)
        if claim.scope.get("component") and observation.component \
                and claim.scope["component"] != observation.component:
            return _result(claim, "rejected", claim.value,
                           "evidence observation belongs to another component", checks)
        claimed_state = claim.scope.get("target_state")
        observed_state = (observation.scope or {}).get("target_state")
        if isinstance(claimed_state, dict) and isinstance(observed_state, dict) \
                and claimed_state != observed_state:
            return _result(claim, "rejected", claim.value,
                           "evidence observation belongs to another target state", checks)
        condition = (observation.result or {}).get("condition_id")
        if condition and condition != claim.assertion_id:
            return _result(
                claim, "rejected", claim.value,
                f"observation is about {condition!r}, not {claim.assertion_id!r}", checks,
            )

    # -- source dependency (does not change acceptance, only confidence) -- #
    group = _dependency_group(claim, source_dependency_groups or {})
    shared_artifacts = _shared_artifact_hashes(claim, observations, existing_claims or [])
    independent = _is_independent(claim, existing_claims or [], group) and not shared_artifacts
    checks["dependency"] = {"group": group, "independent": independent}
    if shared_artifacts:
        # D-073 spec §7.9: two checks over one raw response are one observation.
        checks["duplicate_evidence"] = {
            "shared_artifact_sha256": shared_artifacts,
            "counted_once": True,
            "note": "same raw response already cited by another claim; not an independent observation",
        }

    # -- conflict report (the ledger applies the final rule) ------------- #
    conflicts = _conflict(claim, existing_claims or [])
    if conflicts:
        checks["conflict"] = {"conflict": True, "with": conflicts}
    else:
        checks["conflict"] = {"conflict": False}

    # Version-disagreement: two accepted version observations on the same
    # (component, scope) with different tokens are a conflict even though both
    # predicate values are True ("version observed").
    version_disagreement = _version_disagreement(claim, existing_claims or [])
    if version_disagreement:
        checks["version_disagreement"] = version_disagreement
        checks["conflict"] = {"conflict": True, "with": version_disagreement["with"],
                              "reason": "version token disagreement"}
        conflicts = version_disagreement["with"]

    if claim.value == "Unknown":
        for observation in resolved:
            if not observation.artifact_refs or not observation.artifact_hashes:
                return _result(
                    claim, "partial", "Unknown",
                    "abstention without a verifiable artifact hash (no-match / tool error); "
                    "the assertion stays Unknown",
                    checks, independent, group, bool(conflicts), conflicts,
                )
            if not _hashes_ok(observation, artifact_verifier, raw_manifest):
                return _result(
                    claim, "partial", "Unknown",
                    "artifact hash missing or not verifiable against the raw manifest",
                    checks, independent, group, bool(conflicts), conflicts,
                )
        return _result(
            claim, "accepted", "Unknown",
            (claim.reason + " | " if claim.reason else "")
            + "accepted abstention: no decisive evidence for this assertion",
            checks, independent, group, bool(conflicts), conflicts,
        )

    # -- decisive value: execution, hashes, G7, derivation ---------------- #
    failed = [obs.observation_id for obs in resolved if obs.execution_status != "ok"]
    if failed:
        return _result(
            claim, "rejected", "Unknown",
            f"decisive value claimed from a failed/no-match observation {failed}; "
            "a tool error or empty match is not evidence of absence",
            checks, independent, group, bool(conflicts), conflicts,
        )

    for observation in resolved:
        if not observation.artifact_refs or not observation.artifact_hashes:
            return _result(claim, "rejected", claim.value,
                           "decisive claim without an artifact hash", checks)
        if len(observation.artifact_refs) != len(observation.artifact_hashes):
            return _result(claim, "rejected", claim.value,
                           "artifact ref/hash count mismatch", checks)
        if not _hashes_ok(observation, artifact_verifier, raw_manifest):
            return _result(claim, "rejected", claim.value,
                           "artifact hash/sha256 does not match the raw manifest (or is unverifiable)",
                           checks)
    checks["hash"] = "ok"

    # -- nuclei evidence-integrity gate (addendum A3) --------------------- #
    # A decisive True/False may not rest on an observation whose two evidence
    # channels disagree, nor on a no-match observation: absence of a matcher hit
    # is not evidence that a precondition is absent.  Those stay Unknown.
    nuclei_flags = []
    for observation in resolved:
        result = observation.result or {}
        nuclei = result.get("nuclei") or {}
        inconsistent = result.get("evidence_inconsistent")
        if inconsistent is None:
            inconsistent = nuclei.get("evidence_inconsistent")
        matcher_status = nuclei.get("matcher_status")
        if inconsistent is True or matcher_status is False:
            nuclei_flags.append({
                "check_id": observation.check_id,
                "matcher_status": matcher_status,
                "evidence_inconsistent": bool(inconsistent),
                "reason": (result.get("evidence_inconsistency_reason")
                           or nuclei.get("evidence_inconsistency_reason")),
            })
    if nuclei_flags:
        return _result(
            claim, "partial", "Unknown",
            "nuclei evidence cannot support a decisive value "
            f"({nuclei_flags}): a no-match, or a raw/JSONL disagreement, keeps the "
            "assertion Unknown (never True/False)",
            {**checks, "nuclei_evidence": nuclei_flags},
            independent, group, bool(conflicts), conflicts,
        )

    probes = _probe_view(knowledge, evidence_contracts)
    statuses = []
    for observation in resolved:
        contract = probes.get(observation.check_id)
        interpretation = _observation_interpretation(observation)
        if contract is None and not interpretation:
            return _result(claim, "rejected", claim.value,
                           f"no interpretation contract for check {observation.check_id!r}", checks)
        statuses.append(
            interpretation.get("validation_status")
            or (contract or {}).get("validation_status")
        )
    if any(status != "verified" for status in statuses):
        return _result(
            claim, "pending", "Unknown",
            f"G7 gate: probe validation.status={statuses} is not 'verified'; "
            "True/False is not available until a control capture exists",
            {**checks, "g7": "not-verified"}, independent, group, bool(conflicts), conflicts,
        )
    checks["g7"] = "verified"

    # -- response completeness gate (Fix 1, D-070 §8) -------------------- #
    # A determinate claim may only rest on a short/incomplete response when the
    # check declares its decisive signal is header/status-only.  Otherwise the
    # bytes that would decide it may simply not have arrived (a 0-byte body from
    # an IncompleteRead is NOT a complete empty body).  Header/status-only checks
    # keep their value: the status line and headers are always fully received.
    completeness = []
    for observation in resolved:
        if (observation.result or {}).get("response_complete") is not False:
            continue
        requires_body = _body_required(evidence_contracts, observation.check_id)
        completeness.append({
            "check_id": observation.check_id,
            "response_complete": False,
            "body_required": requires_body,
        })
        if requires_body:
            return _result(
                claim, "partial", "Unknown",
                f"response incomplete for body-dependent check {observation.check_id!r} "
                f"(received {observation.result.get('received_bytes')!r} of "
                f"{observation.result.get('declared_content_length')!r} declared bytes); "
                "a determinate value needs the complete response, so the assertion "
                "stays Unknown",
                {**checks, "completeness": completeness},
                independent, group, bool(conflicts), conflicts,
            )
    if completeness:
        checks["completeness"] = completeness

    # -- complete-empty gate (offline trial, 2026-11-10) ------------------ #
    # A True value for a check that declares ``empty_body_required`` must be the
    # "the file ran and printed nothing" signature, and that signature lives in
    # the transport metadata, not in the excerpt: the adapter has already applied
    # ``.strip()``, so a chunked whitespace-only body is byte-identical to an
    # empty one after excerpting.  The gate therefore refuses True unless status,
    # completeness, byte count and (when recorded) the endpoint all agree.  A
    # missing fact keeps the assertion Unknown; the contract is one-sided, so no
    # gate outcome can produce False.
    for observation in resolved:
        if claim.value != "True":
            continue
        if not _empty_body_required(evidence_contracts, observation.check_id):
            continue
        contract = (evidence_contracts or {}).get(observation.check_id) or {}
        signature = _empty_body_signature(observation, contract)
        checks.setdefault("empty_body", []).append(signature)
        if not signature["ok"]:
            return _result(
                claim, "partial", "Unknown",
                f"complete-empty signature not established for "
                f"{observation.check_id!r}: {signature['failures']}; a True value "
                "for this check needs HTTP 200 + a completely read 0-byte body "
                "(metadata-checked, one-sided: never False)",
                checks, independent, group, bool(conflicts), conflicts,
            )

    for observation in resolved:
        predicate = (observation.result or {}).get("predicate_value")
        excerpt_sha = (observation.result or {}).get("excerpt_sha256")
        if predicate is not None:
            expected = True if claim.value == "True" else False
            if bool(predicate) != expected:
                return _result(
                    claim, "rejected", claim.value,
                    f"claim value {claim.value} contradicts the replayed predicate {predicate!r}",
                    checks, independent, group, bool(conflicts), conflicts,
                )
        elif excerpt_sha:
            # evidence-replay: the worker derived the value from a redacted excerpt;
            # the claim must cite the same excerpt hash (no reference predicate exists).
            claimed_sha = (claim.details or {}).get("excerpt_sha256")
            if claimed_sha != excerpt_sha:
                return _result(
                    claim, "rejected", claim.value,
                    "claim is not bound to the excerpt it cites (excerpt_sha256 mismatch)",
                    checks,
                )
        else:
            return _result(
                claim, "rejected", claim.value,
                "observation carries neither a predicate value nor an excerpt derivation", checks,
            )

    # Evidence view + executable contract consistency (phase 3 §4).  The view is
    # built for every claim; the contract check runs when the observation carries
    # a redacted excerpt and the check has an executable contract.
    views = []
    for observation in resolved:
        view = {
            "artifact_ref": (observation.artifact_refs or [None])[0],
            "artifact_sha256": (observation.artifact_hashes or [None])[0],
            "excerpt": (observation.result or {}).get("excerpt"),
            "check_id": observation.check_id,
            "contract": None,
        }
        contract = _observation_contract(observation, evidence_contracts)
        if contract:
            view["contract"] = {
                "true_when": (contract.get("true_when") or {}).get("pattern"),
                "false_when": (contract.get("false_when") or {}).get("pattern"),
                "ambiguity_when": (contract.get("ambiguity_when") or {}).get("pattern"),
                "contract_ref": contract.get("contract_ref"),
            }
        views.append(view)
    checks["evidence_view"] = views
    extracted_version = None
    extracted_version_info = None

    for observation, view in zip(resolved, views):
        contract = _observation_contract(observation, evidence_contracts)
        excerpt = view.get("excerpt")
        if not contract or not excerpt:
            continue
        verdict = _contract_verdict(excerpt, contract)
        checks.setdefault("contract", []).append({"check_id": observation.check_id, **verdict})
        expected = claim.value
        # Fix 2 (D-070 §8): a truncated / coverage-incomplete view cannot support a
        # conclusion drawn from **absence** — the omitted bytes may hold the very
        # token the contract looks for.  A positive match stays valid evidence.
        view_incomplete = _view_is_incomplete(observation) and _body_required(
            evidence_contracts, observation.check_id
        )
        if view_incomplete:
            checks.setdefault("view_coverage", []).append({
                "check_id": observation.check_id,
                "truncated": bool((observation.result or {}).get("truncated")),
                "coverage_incomplete": bool(
                    (observation.result or {}).get("coverage_incomplete")
                ),
                "absence_usable": False,
            })
        if claim.assertion_id == "p_version_observed" and expected == "True":
            extracted_info = normalize_version_token(verdict.get("extracted"))
            extracted = extracted_info.get("version")
            claimed_source = (
                claim.version_info or claim.version
                or (claim.details or {}).get("version_info")
                or (claim.details or {}).get("version")
            )
            claimed_info = normalize_version_token(claimed_source)
            claimed = claimed_info.get("version")
            if not extracted:
                return _result(
                    claim, "partial", "Unknown",
                    "version assertion True but the excerpt/contract produced no version token",
                    checks, independent, group, bool(conflicts), conflicts,
                )
            if claimed and not (claimed == extracted or version_in_text(claimed, excerpt)):
                return _result(
                    claim, "rejected", "Unknown",
                    f"claim version {claimed!r} does not match the excerpt token "
                    f"{extracted!r} (not present in the excerpt)",
                    checks, independent, group, bool(conflicts), conflicts,
                )
            if not product_compatible(expected_product_families(knowledge),
                                      claimed_info.get("product")):
                return _result(
                    claim, "rejected", "Unknown",
                    f"claim product {claimed_info.get('product')!r} is incompatible with "
                    "the CVE product scope",
                    checks, independent, group, bool(conflicts), conflicts,
                )
            extracted_version = extracted
            extracted_version_info = extracted_info
        if expected == "True" and verdict["false_match"] and not verdict["true_match"]:
            if view_incomplete:
                return _result(
                    claim, "partial", "Unknown",
                    "claim says True and the view matches false_when, but the view is "
                    "truncated/incomplete: absence in it is not evidence, so the "
                    "assertion stays Unknown",
                    checks, independent, group, bool(conflicts), conflicts,
                )
            return _result(
                claim, "rejected", "Unknown",
                "contract contradiction: claim says True but the excerpt matches false_when",
                checks, independent, group, bool(conflicts), conflicts,
            )
        if expected == "False" and verdict["true_match"] and not verdict["false_match"]:
            return _result(
                claim, "rejected", "Unknown",
                "contract contradiction: claim says False but the excerpt matches true_when",
                checks, independent, group, bool(conflicts), conflicts,
            )
        if expected == "True" and not verdict["true_match"]:
            return _result(
                claim, "partial", "Unknown",
                "excerpt + contract do not support True (no true_when match)",
                checks, independent, group, bool(conflicts), conflicts,
            )
        if expected == "False" and view_incomplete:
            # includes the case where false_when matched: its decisive part is an
            # absence, and the view omitted bytes.
            return _result(
                claim, "partial", "Unknown",
                "claim says False from a truncated/incomplete view: absence in the "
                "view is not evidence of absence, so the assertion stays Unknown",
                checks, independent, group, bool(conflicts), conflicts,
            )
        if expected == "False" and not verdict["false_match"]:
            return _result(
                claim, "partial", "Unknown",
                "excerpt + contract do not support False (no false_when match)",
                checks, independent, group, bool(conflicts), conflicts,
            )

    return _result(
        claim, "accepted", claim.value,
        (claim.reason + " | " if claim.reason else "")
        + "accepted: schema + evidence refs + hash + scope + G7 + contract",
        checks, independent, group, bool(conflicts), conflicts,
        extracted_version, extracted_version_info,
    )


def _version_disagreement(claim, existing_claims) -> Optional[dict]:
    details = claim.details or {}
    if claim.assertion_id != "p_version_observed" or claim.value != "True":
        return None
    token = claim.version or details.get("version")
    if not token:
        return None
    differing = []
    for other in existing_claims:
        other_details = other.get("details") or {}
        other_token = other.get("version") or other_details.get("version")
        if other.get("claim_id") == claim.claim_id:
            continue
        if other_token and other_token != token:
            differing.append({
                "claim_id": other.get("claim_id"),
                "version": other_token,
                "reason": other.get("reason"),
            })
    if not differing:
        return None
    return {
        "assertion_id": claim.assertion_id,
        "version": token,
        "with": [{**item, "version": item["version"]} for item in differing] + [
            {"claim_id": claim.claim_id, "version": token, "reason": claim.reason}
        ],
        "reason": f"different version tokens on the same component/scope: "
                  f"{sorted({item['version'] for item in differing} | {token})}",
    }


def _contract_verdict(excerpt: str, contract: dict) -> dict:
    extracted = None
    extract = contract.get("extract") or {}
    if extract:
        for pattern in extract.get("patterns") or []:
            found = re.search(pattern, excerpt, re.MULTILINE)
            if found:
                try:
                    extracted = found.group(int(extract.get("group") or 1))
                except IndexError:
                    extracted = found.group(0)
                break
    true_spec = contract.get("true_when") or {}
    false_spec = contract.get("false_when") or {}
    ambiguity_spec = contract.get("ambiguity_when") or {}
    target = extracted if (extracted is not None and true_spec.get("on") == "extracted") else excerpt

    def match(spec):
        pattern = spec.get("pattern")
        return bool(pattern and re.search(pattern, target or "", re.MULTILINE))

    normalized = normalize_version_token(extracted)
    return {
        "extracted": extracted,
        "extracted_version": normalized.get("version"),
        "extracted_version_info": normalized,
        "true_match": match(true_spec),
        "false_match": match(false_spec),
        "ambiguity_match": match(ambiguity_spec),
    }


def _hashes_ok(observation, artifact_verifier, raw_manifest) -> bool:
    for ref, digest in zip(observation.artifact_refs, observation.artifact_hashes):
        if raw_manifest is not None:
            if not raw_manifest.verify(ref, digest, source="verifier"):
                return False
        elif artifact_verifier is None:
            return False
        elif not artifact_verifier(ref, digest):
            return False
    return True
