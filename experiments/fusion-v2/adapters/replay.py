"""Replay adapter: frozen HTTP observations as evidence (skeleton spec §8).

``experiments/methods/data/observations.json`` is the frozen replay corpus built
by the v1 pipeline.  This adapter **reads** it, resolves an opaque assessment id
to the internal (label-free) case view, and returns the recorded observation /
no-match record.  Every observation it produces is tagged
``acquisition_mode="replay"`` — replay is *not* live collection.

The adapter does **not** interpret a signal.  It returns the recorded predicate
value and the mapping's interpretation contract is checked downstream
(:mod:`rules.claims`), so no rule such as "matched -> B and P" is written here.

The ``cases.json`` integrity check accepts the two reviewed frozen states
(:data:`ACCEPTED_CASES_SHA256`): the full GT file (workspace/evaluator) and the
label-free projection the scanner carries for GT isolation (D-090 §1).  A third
hash is still a hard failure.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Dict, List, Optional

from runtime.raw_manifest import RawManifest

__all__ = [
    "OBSERVATIONS_PATH",
    "OBSERVATIONS_SHA256",
    "CASES_PATH",
    "CASES_SHA256",
    "CASES_SHA256_FULL",
    "CASES_SHA256_LABEL_FREE",
    "ACCEPTED_CASES_SHA256",
    "ReplayHashMismatch",
    "ReplayAdapter",
]

REPO = Path(__file__).resolve().parents[3]
OBSERVATIONS_PATH = REPO / "experiments" / "methods" / "data" / "observations.json"
#: Frozen replay evidence (sha256 of the delivered file).  A mismatch is a hard
#: failure: the runtime must replay the reviewed corpus, not a silently edited one.
OBSERVATIONS_SHA256 = "f5946923dc1a2c0444e47fed006ede1594961f7497d04abe5187770b01b424d7"
CASES_PATH = REPO / "experiments" / "methods" / "data" / "cases.json"
#: Evaluator-side full GT ``cases.json`` (labels + build + config_state).  This is the
#: workspace/evaluator copy; it is never a scanner input (D-087 §6).
CASES_SHA256 = "504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f"
CASES_SHA256_FULL = CASES_SHA256
#: Scanner-side **label-free** projection of the same file (D-087 §6 hardening, built
#: by ``arm-u/benchmark-n63/build_cases_label_free.py``): the 7 product-scope fields
#: (case_id/cve_id/product/product_key/cpe_vendor_product/identity_tokens/
#: identity_family) + the cohort marker only.
CASES_SHA256_LABEL_FREE = "d6fc1e13f2d7f3045f2704bbf1978c91a033b9836c0bdd84c5890a6ce536a908"
#: Both frozen states are legitimate for the assessment path (D-090 §1).  Why:
#: the assessment reads the case only through :data:`CASE_VIEW_KEYS` — the six
#: product-scope fields that are byte-identical in both files.  The full file's extra
#: GT label / label_branch / label_source / build / config_state / notes fields are
#: evaluator-side metadata that the assessment never reads (labels are joined after the
#: predictions are written), so a scanner that carries the label-free projection is a
#: *stronger* execution of the GT isolation, not a tampering event.  Any hash outside
#: this set is rejected: it is a third, unreviewed ``cases.json`` state.
ACCEPTED_CASES_SHA256 = frozenset({CASES_SHA256_FULL, CASES_SHA256_LABEL_FREE})

LABEL_KEYS = ("ground_truth_label", "label", "label_branch", "label_source")

#: The only case fields the runtime may hold internally (no GT, no config detail).
CASE_VIEW_KEYS = (
    "case_id",  # internal only; never put in a provider message or a Decision
    "cve_id",
    "product_key",
    "cpe_vendor_product",
    "identity_tokens",
    "identity_family",
)


class ReplayHashMismatch(RuntimeError):
    """The replay corpus does not match its recorded sha256."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _accepted_hashes(expected) -> Optional[frozenset]:
    """Normalise ``expected_cases_sha256`` to a set of accepted hashes.

    ``None`` / an empty value disables the check (the old truthiness semantics); a
    single hex string stays a one-element set, so an explicit caller pin still works.
    """
    if not expected:
        return None
    if isinstance(expected, str):
        return frozenset({expected})
    return frozenset(str(item) for item in expected)


class ReplayAdapter:
    """Read-only replay of the frozen observation corpus."""

    acquisition_mode = "replay"
    is_live = False

    def __init__(
        self,
        bridge,
        observations_path: Path = OBSERVATIONS_PATH,
        expected_sha256: Optional[str] = OBSERVATIONS_SHA256,
        cases_path: Path = CASES_PATH,
        expected_cases_sha256: Optional[object] = ACCEPTED_CASES_SHA256,
        repo_root: Path = REPO,
        raw_manifest: Optional[RawManifest] = None,
    ):
        self.bridge = bridge
        self.repo_root = Path(repo_root)
        self.manifest = raw_manifest or RawManifest("adhoc-replay", repo_root=self.repo_root)
        observations_path = Path(observations_path)
        if not observations_path.exists():
            raise ReplayHashMismatch(f"replay corpus not found: {observations_path}")
        actual = _sha256_file(observations_path)
        if expected_sha256 and actual != expected_sha256:
            raise ReplayHashMismatch(
                f"observations sha256 mismatch: expected {expected_sha256}, actual {actual} "
                f"({observations_path}) — the frozen replay corpus must not be edited"
            )
        self.observations_path = observations_path
        self.observations_sha256 = actual
        document = json.loads(observations_path.read_text(encoding="utf-8"))
        if "cases" not in document or not isinstance(document["cases"], dict):
            raise ReplayHashMismatch(f"replay corpus has no 'cases' map: {observations_path}")
        self._observations: Dict[str, dict] = document["cases"]
        self.counts = document.get("counts") or {}

        cases_path = Path(cases_path)
        if not cases_path.exists():
            raise ReplayHashMismatch(f"case metadata not found: {cases_path}")
        self.cases_sha256 = _sha256_file(cases_path)
        accepted = _accepted_hashes(expected_cases_sha256)
        if accepted and self.cases_sha256 not in accepted:
            raise ReplayHashMismatch(
                f"cases.json sha256 mismatch: expected one of {sorted(accepted)} "
                f"(full GT or label-free frozen state, D-090), actual {self.cases_sha256} "
                "— an unreviewed cases.json, the evaluator-side case metadata must stay frozen"
            )
        case_document = json.loads(cases_path.read_text(encoding="utf-8"))
        self._cases: Dict[str, dict] = {}
        for case in case_document.get("cases") or []:
            view = {k: case[k] for k in CASE_VIEW_KEYS if k in case}
            leaked = [key for key in LABEL_KEYS if key in view]
            if leaked:
                raise ReplayHashMismatch(
                    f"label-free case view for {case.get('case_id')!r} still carries {leaked}"
                )
            self._cases[case["case_id"]] = view
        self._artifact_hash_cache: Dict[str, Optional[str]] = {}

    # -- provenance ------------------------------------------------------ #
    def provenance(self) -> dict:
        return {
            "source": "experiments/methods/data/observations.json",
            "sha256": self.observations_sha256,
            "acquisition_mode": self.acquisition_mode,
            "replay": True,
            "note": "frozen v1 observations replayed as evidence; not a live collection run",
            "case_metadata_sha256": self.cases_sha256,
            "counts": self.counts,
        }

    # -- case view ------------------------------------------------------- #
    def case_for(self, assessment_id: str) -> dict:
        case_id = self.bridge.real_case_id(assessment_id)
        if case_id is None or case_id not in self._cases:
            raise KeyError(f"no replay case for assessment {assessment_id!r}")
        return dict(self._cases[case_id])

    def has_case(self, assessment_id: str) -> bool:
        case_id = self.bridge.real_case_id(assessment_id)
        return case_id is not None and case_id in self._cases

    # -- observation lookup --------------------------------------------- #
    def lookup(self, assessment_id: str, check_id: str) -> dict:
        """Return the replay record(s) of ``check_id`` for this assessment.

        ``status`` is one of ``ok`` / ``no_match`` / ``unavailable``.  A member
        of the replay corpus with no accepted capture for this check is a
        **no-match**, not a negative result: no predicate value is produced.
        """
        case_id = self.bridge.real_case_id(assessment_id)
        if case_id is None:
            return {"status": "unavailable", "records": [], "reason": "assessment id not in the opaque map"}
        case_rec = self._observations.get(case_id)
        if case_rec is None:
            return {"status": "unavailable", "records": [], "reason": "no replay record for this case"}
        records = [obs for obs in case_rec.get("observations") or [] if obs.get("probe_id") == check_id]
        if records:
            return {"status": "ok", "records": records, "reason": "frozen observation replayed"}
        unobserved = [u for u in case_rec.get("unobserved") or [] if u.get("probe_id") == check_id]
        if unobserved:
            return {
                "status": "no_match",
                "records": [],
                "reason": unobserved[0].get("reason") or "no accepted capture for this check",
                "validation_status": unobserved[0].get("validation_status"),
            }
        return {
            "status": "no_match",
            "records": [],
            "reason": "check not present in the replay corpus for this case (no negative result implied)",
        }

    # -- artifact integrity --------------------------------------------- #
    def artifact_sha256(self, ref: str) -> Optional[str]:
        if ref in self._artifact_hash_cache:
            return self._artifact_hash_cache[ref]
        try:
            digest = self.manifest.sha256(ref, source=f"replay:{self.observations_sha256[:8]}")
        except OSError:
            digest = None
        self._artifact_hash_cache[ref] = digest
        return digest

    def verify_artifact(self, ref: str, expected_sha256: str) -> bool:
        """Recompute and compare an artifact hash (read-only)."""
        actual = self.artifact_sha256(ref)
        return bool(actual) and actual == expected_sha256
