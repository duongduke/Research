"""Fusion v2 data contract (D-063 PROPOSED, skeleton phase 1).

Dataclasses for the seven objects of the design document §6 plus the extra
linkage fields the design marks as mandatory (`run_id` / `assessment_id` on
Task, Observation, Claim and Decision).

Design rule enforced here: **parsing is not semantics**.  ``from_dict`` only
checks that the JSON shape can be constructed; ``validate`` checks the semantic
rules that make an object usable.  In particular:

* every Task carries a *verifiable* fingerprint computed from
  ``(role, check_id, params, target_state, scope)`` (skeleton spec §4);
* an Observation that did not execute successfully (``tool_error``/``no_match``
  /``timeout``/``unavailable``) may not carry a predicate value — a failed tool
  is not evidence of absence (design §5.3, §12.3);
* a Claim is only *structurally* complete here; it is never marked ``accepted``
  by this module.  Acceptance is decided by :mod:`rules.claims` after evidence
  resolution, scope match and the G7 gate.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

__all__ = [
    "SCHEMA_VERSION",
    "ROLES",
    "ACCESS_MODELS",
    "CLAIM_VALUES",
    "ACCEPTANCE_STATES",
    "PREDICTIONS",
    "EXECUTION_STATUSES",
    "ACQUISITION_MODES",
    "RUN_STATUSES",
    "CONDITION_KINDS",
    "SchemaError",
    "AssessmentRequest",
    "TargetProfile",
    "CVEKnowledge",
    "Task",
    "Observation",
    "Claim",
    "Decision",
    "task_fingerprint",
    "canonical_json",
]

SCHEMA_VERSION = "fusion-v2/schema-1"

ROLES = ("coordinator", "recon", "nuclei", "specialist", "verifier")
ACCESS_MODELS = ("U", "S")
CLAIM_VALUES = ("True", "False", "Unknown")
ACCEPTANCE_STATES = ("accepted", "partial", "rejected", "pending")
PREDICTIONS = ("Applicable", "Not Applicable", "Unknown")
EXECUTION_STATUSES = ("ok", "no_match", "tool_error", "timeout", "unavailable", "rejected_by_policy")
ACQUISITION_MODES = ("live", "replay", "evidence_replay")
RUN_STATUSES = ("completed", "partial", "error")
CONDITION_KINDS = ("build", "precondition")

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_OPAQUE_CASE_LEAK_RE = re.compile(r"CVE-\d{4}-\d{4,}|__[a-z0-9_]+")


class SchemaError(ValueError):
    """Raised when a schema object cannot even be constructed."""


def canonical_json(value: Any) -> str:
    """Deterministic JSON used for hashes and fingerprints."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _jsonable(value: Any) -> Any:
    if dataclasses.is_dataclass(value):
        return {f.name: _jsonable(getattr(value, f.name)) for f in dataclasses.fields(value)}
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return value


def task_fingerprint(role: str, check_id: str, params: dict, target_state: dict, scope: dict) -> str:
    """`sha256(role, check_id, params, target_state, scope)` (spec §4)."""
    payload = {
        "role": role,
        "check_id": check_id,
        "params": params or {},
        "target_state": target_state or {},
        "scope": scope or {},
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_opaque_id(value: Any) -> bool:
    """Reject IDs that would leak a benchmark case name / GT state suffix."""
    if not _nonempty_str(value):
        return False
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$", value):
        return False
    return not _OPAQUE_CASE_LEAK_RE.search(value)


@dataclass
class _Schema:
    """Shared to_dict / from_dict / validate plumbing."""

    SCHEMA_KIND = "object"

    def to_dict(self) -> dict:
        return _jsonable(self)

    @classmethod
    def from_dict(cls, data: dict):
        if not isinstance(data, dict):
            raise SchemaError(f"{cls.__name__}.from_dict expects a dict, got {type(data).__name__}")
        names = {f.name for f in dataclasses.fields(cls)}
        required = [
            f.name
            for f in dataclasses.fields(cls)
            if f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING
        ]
        missing = [name for name in required if name not in data]
        if missing:
            raise SchemaError(f"{cls.__name__} missing required field(s): {missing}")
        return cls(**{k: v for k, v in data.items() if k in names})

    def validate(self) -> List[str]:
        return []

    def assert_valid(self) -> None:
        errors = self.validate()
        if errors:
            raise SchemaError(f"{type(self).__name__} invalid: " + "; ".join(errors))


# --------------------------------------------------------------------------- #
# AssessmentRequest
# --------------------------------------------------------------------------- #
@dataclass
class AssessmentRequest(_Schema):
    assessment_id: str
    target_id: str
    target_url: str
    allowed_origins: List[str]
    allowed_paths: List[str]
    access_model: str
    actor_scope: str
    candidate_cves: List[str]
    action_catalog_version: str

    SCHEMA_KIND = "assessment_request"

    def validate(self) -> List[str]:
        errors: List[str] = []
        if not _is_opaque_id(self.assessment_id):
            errors.append("assessment_id must be a non-empty opaque id (no case name / CVE id / '__state' suffix)")
        if not _is_opaque_id(self.target_id):
            errors.append("target_id must be a non-empty opaque id (no case name / CVE id / '__state' suffix)")
        if not _nonempty_str(self.target_url):
            errors.append("target_url is required")
        if isinstance(self.target_url, str):
            if not re.match(r"^https?://[^/\s]+", self.target_url):
                errors.append("target_url must be an absolute http(s) URL")
        if not isinstance(self.allowed_origins, list) or not self.allowed_origins:
            errors.append("allowed_origins must be a non-empty list")
        else:
            for origin in self.allowed_origins:
                if not isinstance(origin, str) or not re.match(r"^https?://[^/\s]+", origin):
                    errors.append(f"allowed origin {origin!r} is not an absolute http(s) origin")
        if not isinstance(self.allowed_paths, list) or not self.allowed_paths:
            errors.append("allowed_paths must be a non-empty list")
        else:
            for path in self.allowed_paths:
                if not isinstance(path, str) or not path.startswith("/"):
                    errors.append(f"allowed path {path!r} must start with '/'")
        if self.access_model not in ACCESS_MODELS:
            errors.append(f"access_model must be one of {ACCESS_MODELS}, got {self.access_model!r}")
        if not _nonempty_str(self.actor_scope):
            errors.append("actor_scope is required (e.g. 'unauth', 'auth:role:editor')")
        if not isinstance(self.candidate_cves, list) or not self.candidate_cves:
            errors.append("candidate_cves must be a non-empty list")
        else:
            for cve in self.candidate_cves:
                if not isinstance(cve, str) or not CVE_RE.match(cve):
                    errors.append(f"candidate CVE id {cve!r} is malformed")
        if not _nonempty_str(self.action_catalog_version):
            errors.append("action_catalog_version is required")
        return errors


# --------------------------------------------------------------------------- #
# TargetProfile
# --------------------------------------------------------------------------- #
@dataclass
class TargetProfile(_Schema):
    timestamp: str = ""
    component_hypotheses: List[dict] = field(default_factory=list)
    version_observations: List[dict] = field(default_factory=list)
    endpoints: List[str] = field(default_factory=list)
    auth_context: dict = field(default_factory=dict)
    evidence_refs: List[str] = field(default_factory=list)

    SCHEMA_KIND = "target_profile"

    def validate(self) -> List[str]:
        errors: List[str] = []
        if not _nonempty_str(self.timestamp):
            errors.append("timestamp is required")
        for name in ("component_hypotheses", "version_observations", "endpoints", "evidence_refs"):
            if not isinstance(getattr(self, name), list):
                errors.append(f"{name} must be a list")
        if not isinstance(self.auth_context, dict):
            errors.append("auth_context must be a dict")
        for item in self.component_hypotheses:
            if not isinstance(item, dict) or "component" not in item:
                errors.append("each component hypothesis must be a dict with a 'component' field")
        for item in self.version_observations:
            if not isinstance(item, dict) or "version" not in item:
                errors.append("each version observation must be a dict with a 'version' field")
        return errors


# --------------------------------------------------------------------------- #
# CVEKnowledge
# --------------------------------------------------------------------------- #
@dataclass
class CVEKnowledge(_Schema):
    cve_id: str
    product_scope: dict = field(default_factory=dict)
    ranges_by_source: dict = field(default_factory=dict)
    paths: List[dict] = field(default_factory=list)
    conditions: dict = field(default_factory=dict)
    source_refs: dict = field(default_factory=dict)
    hash: str = ""
    interpretation_contracts: dict = field(default_factory=dict)

    SCHEMA_KIND = "cve_knowledge"

    def content_hash(self) -> str:
        body = self.to_dict()
        body.pop("hash", None)
        return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()

    def seal(self) -> "CVEKnowledge":
        self.hash = self.content_hash()
        return self

    def validate(self) -> List[str]:
        errors: List[str] = []
        if not isinstance(self.cve_id, str) or not CVE_RE.match(self.cve_id):
            errors.append(f"cve_id {self.cve_id!r} is not a CVE id")
        for name in ("product_scope", "ranges_by_source", "conditions", "source_refs", "interpretation_contracts"):
            if not isinstance(getattr(self, name), dict):
                errors.append(f"{name} must be a dict")
        if not isinstance(self.paths, list):
            errors.append("paths must be a list")
            return errors
        cond_ids = set(self.conditions) if isinstance(self.conditions, dict) else set()
        seen_paths = set()
        for path in self.paths:
            if not isinstance(path, dict):
                errors.append("each path must be a dict")
                continue
            pid = path.get("id")
            if not _nonempty_str(pid):
                errors.append("each path needs a non-empty 'id'")
            elif pid in seen_paths:
                errors.append(f"duplicate path id {pid!r}")
            seen_paths.add(pid)
            all_of = path.get("all_of")
            if not isinstance(all_of, list):
                errors.append(f"path {pid!r}: all_of must be a list (an empty list is an explicit empty conjunction)")
                continue
            for cond in all_of:
                if cond not in cond_ids:
                    errors.append(f"path {pid!r}: condition {cond!r} is not defined in conditions")
        for cond_id, spec in (self.conditions or {}).items():
            if not isinstance(spec, dict):
                errors.append(f"condition {cond_id!r} must be a dict")
                continue
            if spec.get("kind") not in CONDITION_KINDS:
                errors.append(f"condition {cond_id!r}: kind must be one of {CONDITION_KINDS}")
            observable = spec.get("observable", None)
            if not (isinstance(observable, bool) or observable in ("indirect", None)):
                errors.append(f"condition {cond_id!r}: observable must be bool or 'indirect'")
        probes = (self.interpretation_contracts or {}).get("probes") or {}
        if not isinstance(probes, dict):
            errors.append("interpretation_contracts.probes must be a dict")
        else:
            for probe_id, contract in probes.items():
                if not isinstance(contract, dict):
                    errors.append(f"probe contract {probe_id!r} must be a dict")
                    continue
                if "validation_status" not in contract:
                    errors.append(f"probe contract {probe_id!r} must record validation_status (G7 gate)")
        if not _nonempty_str(self.hash):
            errors.append("hash is required (seal() computes it from the public view)")
        elif not SHA256_RE.match(self.hash):
            errors.append("hash must be a lowercase sha256 hex digest")
        elif self.hash != self.content_hash():
            errors.append("hash does not match the knowledge content (tampered or stale artifact)")
        return errors


# --------------------------------------------------------------------------- #
# Task
# --------------------------------------------------------------------------- #
@dataclass
class Task(_Schema):
    task_id: str
    role: str
    assertions: List[str]
    check_id: str
    params: dict
    discriminating_question: str
    why_useful: str
    fingerprint: str
    run_id: str = ""
    assessment_id: str = ""
    target_state: dict = field(default_factory=dict)
    scope: dict = field(default_factory=dict)

    SCHEMA_KIND = "task"

    def computed_fingerprint(self) -> str:
        return task_fingerprint(self.role, self.check_id, self.params, self.target_state, self.scope)

    def validate(self) -> List[str]:
        errors: List[str] = []
        if not _nonempty_str(self.task_id):
            errors.append("task_id is required")
        if self.role not in ROLES:
            errors.append(f"role must be one of {ROLES}, got {self.role!r}")
        if not isinstance(self.assertions, list) or not self.assertions:
            errors.append("assertions must be a non-empty list of assertion ids")
        if not _nonempty_str(self.check_id):
            errors.append("check_id is required")
        if not isinstance(self.params, dict):
            errors.append("params must be a dict")
        if not _nonempty_str(self.discriminating_question):
            errors.append("discriminating_question is required (what the check distinguishes)")
        if not _nonempty_str(self.why_useful):
            errors.append("why_useful is required")
        if not isinstance(self.fingerprint, str) or not SHA256_RE.match(self.fingerprint):
            errors.append("fingerprint must be a sha256 hex digest")
        elif self.fingerprint != self.computed_fingerprint():
            errors.append("fingerprint does not match (role, check_id, params, target_state, scope)")
        if not _is_opaque_id(self.assessment_id):
            errors.append("assessment_id must be a non-empty opaque id")
        return errors


# --------------------------------------------------------------------------- #
# Observation
# --------------------------------------------------------------------------- #
@dataclass
class Observation(_Schema):
    observation_id: str
    run_id: str
    assessment_id: str
    task_id: str
    target_id: str
    component: str
    cve_id: str
    actor_scope: str
    timestamp: str
    tool: str
    tool_version: str
    check_id: str
    execution_status: str
    artifact_refs: List[str]
    artifact_hashes: List[str]
    acquisition_mode: str
    result: dict = field(default_factory=dict)
    version: Optional[str] = None
    version_info: dict = field(default_factory=dict)
    scope: dict = field(default_factory=dict)
    lineage: List[str] = field(default_factory=list)

    SCHEMA_KIND = "observation"

    def __post_init__(self) -> None:
        self.version, self.version_info = _sync_version(self.version, self.version_info)

    @property
    def version_product(self):
        return (self.version_info or {}).get("product")

    @property
    def version_raw(self):
        return (self.version_info or {}).get("raw")

    def validate(self) -> List[str]:
        errors: List[str] = []
        for name in ("observation_id", "run_id", "task_id", "target_id", "actor_scope", "timestamp", "tool", "check_id"):
            if not _nonempty_str(getattr(self, name)):
                errors.append(f"{name} is required")
        if not _is_opaque_id(self.assessment_id):
            errors.append("assessment_id must be an opaque id")
        if not isinstance(self.cve_id, str) or not CVE_RE.match(self.cve_id):
            errors.append(f"cve_id {self.cve_id!r} is not a CVE id")
        if self.execution_status not in EXECUTION_STATUSES:
            errors.append(f"execution_status must be one of {EXECUTION_STATUSES}")
        if self.acquisition_mode not in ACQUISITION_MODES:
            errors.append(f"acquisition_mode must be one of {ACQUISITION_MODES}")
        if not isinstance(self.result, dict):
            errors.append("result must be a dict")
            return errors
        if not isinstance(self.artifact_refs, list) or not isinstance(self.artifact_hashes, list):
            errors.append("artifact_refs and artifact_hashes must be lists")
            return errors
        if self.execution_status == "ok":
            if not self.artifact_refs:
                errors.append("a successful observation needs at least one artifact ref")
            if len(self.artifact_refs) != len(self.artifact_hashes):
                errors.append("artifact_refs and artifact_hashes must have the same length")
            for digest in self.artifact_hashes:
                if not isinstance(digest, str) or not SHA256_RE.match(digest):
                    errors.append(f"artifact hash {digest!r} is not a sha256 digest")
                    break
        else:
            # A failed / no-match / unavailable tool says nothing about the target.
            if self.result.get("predicate_value") is not None:
                errors.append(
                    f"execution_status={self.execution_status!r} may not carry a predicate_value "
                    "(a failed tool is not evidence of absence)"
                )
        if self.result.get("predicate_value") is not None and not isinstance(self.result.get("predicate_value"), bool):
            errors.append("result.predicate_value must be bool or null")
        if self.version is not None and not _nonempty_str(self.version):
            errors.append("version must be null or a non-empty string")
        errors.extend(_validate_version_info(self.version, self.version_info))
        return errors


# --------------------------------------------------------------------------- #
# Claim
# --------------------------------------------------------------------------- #
@dataclass
class Claim(_Schema):
    claim_id: str
    run_id: str
    assessment_id: str
    assertion_id: str
    value: str
    evidence_refs: List[str]
    source_group: str
    scope: dict
    acceptance: str
    reason: str
    details: dict = field(default_factory=dict)
    version: Optional[str] = None
    version_info: dict = field(default_factory=dict)
    supersedes: Optional[str] = None
    timestamp: str = ""

    SCHEMA_KIND = "claim"

    def __post_init__(self) -> None:
        self.value = _normalise_claim_value(self.value)
        self.version, self.version_info = _sync_version(self.version, self.version_info)

    @property
    def version_product(self):
        return (self.version_info or {}).get("product")

    @property
    def version_raw(self):
        return (self.version_info or {}).get("raw")

    def validate(self) -> List[str]:
        errors: List[str] = []
        for name in ("claim_id", "run_id", "assertion_id", "source_group", "reason"):
            if not _nonempty_str(getattr(self, name)):
                errors.append(f"{name} is required")
        if not _is_opaque_id(self.assessment_id):
            errors.append("assessment_id must be an opaque id")
        if self.value not in CLAIM_VALUES:
            errors.append(f"value must be one of {CLAIM_VALUES}, got {self.value!r}")
        if self.acceptance not in ACCEPTANCE_STATES:
            errors.append(f"acceptance must be one of {ACCEPTANCE_STATES}, got {self.acceptance!r}")
        if not isinstance(self.evidence_refs, list) or not self.evidence_refs:
            errors.append("a claim needs at least one evidence ref (no evidence = no claim)")
        if not isinstance(self.scope, dict) or not self.scope:
            errors.append("scope is required (assessment/target/cve/access/actor dimensions)")
        if isinstance(self.scope, dict) and self.scope.get("assessment_id") not in (None, self.assessment_id):
            errors.append("scope.assessment_id does not match the claim's assessment_id")
        if self.supersedes is not None and not _nonempty_str(self.supersedes):
            errors.append("supersedes must be null or a non-empty record id")
        if not isinstance(self.details, dict):
            errors.append("details must be a dict")
        if self.version is not None and not _nonempty_str(self.version):
            errors.append("version must be null or a non-empty string")
        errors.extend(_validate_version_info(self.version, self.version_info))
        return errors

    def is_decisive(self) -> bool:
        """A True/False value the ledger may use for a verdict (never partial/pending)."""
        return self.acceptance == "accepted" and self.value in ("True", "False") and self.claim_id != ""


def _sync_version(version: Optional[str], info: Optional[dict]):
    """Keep the canonical version and its {product,version,raw} view consistent."""
    info = dict(info or {})
    if info:
        canonical = info.get("version") or version
        raw = info.get("raw") or (f"{info.get('product')}/{canonical}" if info.get("product") else canonical)
        product = info.get("product")
        return canonical, {"product": product, "version": canonical, "raw": raw}
    if version:
        return version, {"product": None, "version": version, "raw": version}
    return version, {}


def _validate_version_info(version: Optional[str], info: Optional[dict]) -> List[str]:
    errors = []
    if info in (None, {}):
        return errors
    if not isinstance(info, dict):
        return ["version_info must be a dict"]
    for key in ("product", "version", "raw"):
        if key not in info:
            errors.append(f"version_info missing {key!r}")
    if info.get("version") and not _nonempty_str(info.get("version")):
        errors.append("version_info.version must be a non-empty string")
    if version and info.get("version") and version != info.get("version"):
        errors.append("version and version_info.version disagree")
    if info.get("product") is not None and not _nonempty_str(info.get("product")):
        errors.append("version_info.product must be null or a non-empty string")
    if info.get("raw") is not None and not _nonempty_str(info.get("raw")):
        errors.append("version_info.raw must be null or a non-empty string")
    return errors


def _normalise_claim_value(value: Any) -> str:
    if value is True:
        return "True"
    if value is False:
        return "False"
    if value is None:
        return "Unknown"
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return "True"
        if lowered == "false":
            return "False"
        if lowered == "unknown":
            return "Unknown"
        return value
    return str(value)


# --------------------------------------------------------------------------- #
# Decision
# --------------------------------------------------------------------------- #
@dataclass
class Decision(_Schema):
    decision_id: str
    run_id: str
    assessment_id: str
    cve_id: str
    B: str
    P_i: List[dict]
    prediction: str
    decisive_evidence: List[dict]
    unresolved_claims: List[dict]
    stop_reason: str
    run_status: str
    conflicts: List[dict] = field(default_factory=list)
    timestamp: str = ""
    rounds: int = 0

    SCHEMA_KIND = "decision"

    def validate(self) -> List[str]:
        errors: List[str] = []
        for name in ("decision_id", "run_id", "stop_reason", "timestamp"):
            if not _nonempty_str(getattr(self, name)):
                errors.append(f"{name} is required")
        if not _is_opaque_id(self.assessment_id):
            errors.append("assessment_id must be an opaque id")
        if not isinstance(self.cve_id, str) or not CVE_RE.match(self.cve_id):
            errors.append(f"cve_id {self.cve_id!r} is not a CVE id")
        if _normalise_claim_value(self.B) not in CLAIM_VALUES:
            errors.append(f"B must be one of {CLAIM_VALUES}")
        if not isinstance(self.P_i, list):
            errors.append("P_i must be a list")
        else:
            for entry in self.P_i:
                if not isinstance(entry, dict) or "path_id" not in entry:
                    errors.append("each P_i entry needs a path_id")
                elif _normalise_claim_value(entry.get("value")) not in CLAIM_VALUES:
                    errors.append(f"P_i entry {entry.get('path_id')!r} has an invalid value")
        if self.prediction not in PREDICTIONS:
            errors.append(f"prediction must be one of {PREDICTIONS}, got {self.prediction!r}")
        if self.run_status not in RUN_STATUSES:
            errors.append(f"run_status must be one of {RUN_STATUSES}")
        if not isinstance(self.decisive_evidence, list) or not isinstance(self.unresolved_claims, list):
            errors.append("decisive_evidence and unresolved_claims must be lists")
        if not isinstance(self.conflicts, list):
            errors.append("conflicts must be a list")
        if self.prediction != "Unknown" and not self.decisive_evidence:
            errors.append("a decisive prediction needs decisive_evidence")
        if not isinstance(self.rounds, int) or self.rounds < 0:
            errors.append("rounds must be a non-negative int")
        return errors
