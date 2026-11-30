"""Opaque-ID bridge (evaluator side) — skeleton spec §5 / design §8.1.

The runtime never sees ``case_id``, state suffixes or ground-truth labels.  It
receives an opaque ``assessment_id`` / ``target_id``; this module owns the
mapping back to the real benchmark case and is only used by the evaluator-side
adapter code (never by a provider message or a Decision).

**No ground-truth join happens here yet.** :meth:`OpaqueBridge.join_ground_truth`
raises ``NotImplementedError`` — prediction/scoring is a later phase and must
join labels *after* the decision has been stored (design §11).
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from schemas import AssessmentRequest, TargetProfile

__all__ = ["OpaqueBridge", "DEFAULT_SALT", "DEFAULT_CATALOG_VERSION"]

REPO = Path(__file__).resolve().parents[3]
DEFAULT_SALT = "fusion-v2-offline-2026-10-31"
DEFAULT_CATALOG_VERSION = "fusion-v2-action-catalog-2026-10-31"
#: Neutral gateway used only for scope checks in replay.  No request is made; the
#: limitation (a real port can be linked to a known state) is recorded in the run
#: manifest instead of pretending the ID change removes it.
NEUTRAL_TARGET_URL = "http://127.0.0.1:8080"

GT_KEYS = ("ground_truth_label", "label", "label_branch", "label_source")
CASE_VIEW_KEYS = ("case_id", "cve_id", "product_key", "cpe_vendor_product", "identity_tokens",
                  "identity_family", "access_model")


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class OpaqueBridge:
    """Deterministic opaque ids + internal reverse map (evaluator side)."""

    def __init__(self, cases: List[dict], salt: str = DEFAULT_SALT):
        self.salt = salt
        self._records: Dict[str, dict] = {}
        self._assessment_to_case: Dict[str, str] = {}
        self._target_to_case: Dict[str, str] = {}
        self._synthetic: set = set()
        for case in cases:
            case_id = case["case_id"]
            assessment_id = "asm-" + _digest(f"{salt}|assessment|{case_id}")[:24]
            target_id = "tgt-" + _digest(f"{salt}|target|{case_id}|{case.get('artifact_state_key', '')}")[:24]
            if assessment_id in self._assessment_to_case:
                raise ValueError(f"opaque assessment id collision for {case_id}")
            self._assessment_to_case[assessment_id] = case_id
            self._target_to_case[target_id] = case_id
            self._records[case_id] = {k: case[k] for k in CASE_VIEW_KEYS if k in case}
        self._case_ids = sorted(self._records)

    # -- ids ------------------------------------------------------------- #
    def assessment_id(self, case_id: str) -> str:
        for assessment_id, mapped in self._assessment_to_case.items():
            if mapped == case_id:
                return assessment_id
        raise KeyError(f"unknown case id {case_id!r}")

    def register_synthetic_case(self, case: dict) -> str:
        """Register a label-free (URL+CVE) case view in memory and return its id.

        D-082 §5: the public input is URL+CVE, so an assessment without an
        explicit evaluator case must not borrow a benchmark case's deployment
        metadata.  The record is built from public CVE knowledge only and lives
        in this process; nothing is written to disk and no label is involved.
        """
        if not isinstance(case, dict) or not case.get("case_id"):
            raise ValueError("a synthetic case needs a case_id")
        case_id = str(case["case_id"])
        if case_id in self._records:
            return case_id
        view = {k: case[k] for k in CASE_VIEW_KEYS if k in case}
        view.setdefault("access_model", "unauth")
        assessment_id = "asm-" + _digest(f"{self.salt}|assessment|{case_id}")[:24]
        target_id = "tgt-" + _digest(f"{self.salt}|target|{case_id}||synthetic")[:24]
        if assessment_id in self._assessment_to_case:
            raise ValueError(f"opaque assessment id collision for synthetic case {case_id}")
        self._assessment_to_case[assessment_id] = case_id
        self._target_to_case[target_id] = case_id
        self._records[case_id] = view
        self._synthetic.add(case_id)
        self._case_ids = sorted(self._records)
        return case_id

    def is_synthetic(self, case_id: str) -> bool:
        return str(case_id) in self._synthetic

    def target_id(self, case_id: str) -> str:
        for target_id, mapped in self._target_to_case.items():
            if mapped == case_id:
                return target_id
        raise KeyError(f"unknown case id {case_id!r}")

    def real_case_id(self, assessment_id: str) -> Optional[str]:
        return self._assessment_to_case.get(assessment_id)

    def case_view(self, assessment_id: str) -> dict:
        """Internal label-free case view (contains the real case_id on purpose)."""
        case_id = self.real_case_id(assessment_id)
        if case_id is None:
            raise KeyError(f"unknown assessment id {assessment_id!r}")
        return dict(self._records[case_id])

    # -- objects --------------------------------------------------------- #
    def assessment_request(
        self,
        assessment_id: str,
        allowed_paths: List[str],
        catalog_version: str = DEFAULT_CATALOG_VERSION,
        access_model: str = "U",
        target_url: str = NEUTRAL_TARGET_URL,
    ) -> AssessmentRequest:
        case_id = self.real_case_id(assessment_id)
        if case_id is None:
            raise KeyError(f"unknown assessment id {assessment_id!r}")
        case = self._records[case_id]
        request = AssessmentRequest(
            assessment_id=assessment_id,
            target_id=self.target_id(case_id),
            target_url=target_url,
            allowed_origins=[_origin(target_url)],
            allowed_paths=list(allowed_paths) or ["/"],
            access_model=access_model,
            actor_scope=_actor_scope(case),
            candidate_cves=[case["cve_id"]],
            action_catalog_version=catalog_version,
        )
        request.assert_valid()
        return request

    def target_profile(self, assessment_id: str) -> TargetProfile:
        case = self.case_view(assessment_id)
        profile = TargetProfile(
            timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            component_hypotheses=[{
                "component": case.get("product_key"),
                "identity_tokens": list(case.get("identity_tokens") or []),
                "identity_family": case.get("identity_family"),
                "source": "replay case metadata (label-free)",
            }],
            version_observations=[],
            endpoints=[],
            auth_context={"access_model": case.get("access_model")},
            evidence_refs=[],
        )
        profile.assert_valid()
        return profile

    # -- evaluator-only -------------------------------------------------- #
    def evaluator_map(self) -> Dict[str, str]:
        """assessment_id -> real case_id (never written to a run directory)."""
        return dict(self._assessment_to_case)

    def join_ground_truth(self, decisions, cases):
        raise NotImplementedError(
            "GT join is a later phase: store the decision first, then join labels on the "
            "evaluator side (design §11). No join happens in the offline skeleton."
        )

    def manifest(self) -> dict:
        return {
            "salt": self.salt,
            "n_cases": len(self._case_ids),
            "n_synthetic": len(self._synthetic),
            "opaque_id_scheme": "asm-<sha256(salt|assessment|case_id)[:24]> / tgt-<sha256(...)[:24]>",
            "ground_truth_joined": False,
        }


def _actor_scope(case: dict) -> str:
    """Declared access model, reduced to an opaque scope label (no lab prose)."""
    value = str(case.get("access_model") or "unauth").strip().lower()
    if value.startswith("unauth"):
        return "unauth"
    if value.startswith("auth"):
        return "auth:case-declared"
    return "declared"


def _origin(url: str) -> str:
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    if not parts.scheme or not parts.hostname:
        raise ValueError(f"invalid target URL {url!r}")
    if parts.port:
        return f"{parts.scheme}://{parts.hostname}:{parts.port}"
    return f"{parts.scheme}://{parts.hostname}"
