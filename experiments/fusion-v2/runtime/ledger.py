"""Append-only evidence ledger with lineage, conflicts and task fingerprints.

Phase 2 adds the conflict-finalization semantics of the integration spec §1.1:

* an assertion is keyed by ``(cve_id, condition_id, scope_key)`` — the scope key
  is the canonical JSON of the claim scope (target/component/state/actor), so
  evidence from a *different* scope is stored separately, not treated as a
  conflict;
* when a new **accepted** claim asserts a different True/False value than an
  existing accepted claim on the same assertion + scope, the assertion becomes
  ``value=Unknown`` with ``conflict=true`` and **both** claims are kept in
  ``conflicts[]`` (no raw record is overwritten);
* an assertion with ``conflict=true`` is fed to the conclusion as ``Unknown``,
  but a conflict on a non-decisive assertion does not block finalization.

The ledger remains append-only: a new assertion state is a new record with
``supersedes`` and a reason.
"""

from __future__ import annotations

import copy
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from schemas import canonical_json

__all__ = ["Ledger", "LEDGER_VERSION", "now_utc", "assertion_key"]

LEDGER_VERSION = "fusion-v2/ledger-2"


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def assertion_key(cve_id: Optional[str], assertion_id: str, scope_key: Optional[str] = None) -> tuple:
    return (cve_id, assertion_id, scope_key)


class Ledger:
    """In-memory append-only ledger with a JSONL dump."""

    def __init__(self, run_id: str, assessment_id: Optional[str] = None):
        if not run_id:
            raise ValueError("run_id is required")
        self.run_id = run_id
        self.assessment_id = assessment_id
        self._records: List[dict] = []
        self._fingerprints: Dict[tuple, dict] = {}
        self._seq = 0
        #: D-093 §A: the parallel scheduler routes two branch results into one
        #: ledger at the same time.  Every append is an atomic record; the
        #: compound read-modify-append operations (claim application, fingerprint
        #: bookkeeping) take the lock so out-of-order arrivals cannot interleave a
        #: seq number with a half-visible assertion state.  ``RLock`` because an
        #: operation may call a public method that takes the lock again.
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ #
    # append
    # ------------------------------------------------------------------ #
    def _append(
        self,
        kind: str,
        payload: dict,
        parents: Optional[Iterable[str]] = None,
        assessment_id: Optional[str] = None,
    ) -> dict:
        with self._lock:
            self._seq += 1
            record = {
                "seq": self._seq,
                "record_id": f"rec-{self._seq:06d}",
                "kind": kind,
                "run_id": self.run_id,
                "assessment_id": assessment_id or self.assessment_id,
                "recorded_at": now_utc(),
                "parents": list(parents or []),
                "payload": copy.deepcopy(payload),
            }
            self._records.append(record)
            return copy.deepcopy(record)

    def append_event(self, kind: str, payload: dict, parents: Optional[Iterable[str]] = None,
                     assessment_id: Optional[str] = None) -> dict:
        if kind in ("assertion", "claim"):
            raise ValueError(f"use the dedicated method for kind={kind!r}")
        return self._append(kind, payload, parents, assessment_id)

    # -- assertions ---------------------------------------------------- #
    def init_assertions(self, assertion_ids: Iterable[str],
                        reason: str = "initial state (no evidence yet)",
                        assessment_id: Optional[str] = None,
                        cve_id: Optional[str] = None,
                        scope_key: Optional[str] = None) -> List[dict]:
        """Create one assertion per condition id (deduplicated across paths)."""
        out = []
        seen = set()
        for assertion_id in assertion_ids:
            if assertion_id in seen:
                continue  # shared condition across multiple paths -> one assertion
            seen.add(assertion_id)
            out.append(self._append_assertion(
                assertion_id=assertion_id,
                cve_id=cve_id,
                scope_key=scope_key,
                value="Unknown",
                acceptance="pending",
                evidence=[],
                reason=reason,
                supersedes=None,
                assessment_id=assessment_id,
            ))
        return out

    def _append_assertion(self, *, assertion_id: str, cve_id: Optional[str], scope_key: Optional[str],
                          value: str, acceptance: str, evidence: List[dict], reason: str,
                          supersedes: Optional[str], conflict: bool = False,
                          conflicts: Optional[List[dict]] = None,
                          claim_record_id: Optional[str] = None,
                          assessment_id: Optional[str] = None) -> dict:
        return self._append(
            "assertion",
            {
                "assertion_id": assertion_id,
                "condition_id": assertion_id,  # explicit phase-2 alias
                "cve_id": cve_id,
                "scope_key": scope_key,
                "value": value,
                "acceptance": acceptance,
                "evidence": copy.deepcopy(evidence),
                "conflict": bool(conflict),
                "conflicts": copy.deepcopy(conflicts or []),
                "supersedes": supersedes,
                "reason": reason,
            },
            parents=[claim_record_id] if claim_record_id else None,
            assessment_id=assessment_id,
        )

    def update_assertion(self, assertion_id: str, value: str, evidence: List[dict],
                         acceptance: str, reason: str, claim_record_id: Optional[str] = None,
                         assessment_id: Optional[str] = None,
                         cve_id: Optional[str] = None,
                         scope_key: Optional[str] = None,
                         conflict: bool = False,
                         conflicts: Optional[List[dict]] = None) -> dict:
        """Append a new assertion state (never edits the previous record)."""
        with self._lock:
            previous = self._last_assertion_record(assertion_id, assessment_id, cve_id, scope_key)
            return self._append_assertion(
                assertion_id=assertion_id, cve_id=cve_id, scope_key=scope_key,
                value=value, acceptance=acceptance, evidence=evidence, reason=reason,
                supersedes=previous["record_id"] if previous else None,
                conflict=conflict, conflicts=conflicts,
                claim_record_id=claim_record_id, assessment_id=assessment_id,
            )

    def apply_claim(self, claim, *, cve_id: str, scope_key: str, evidence: List[dict],
                    assessment_id: Optional[str] = None,
                    claim_record_id: Optional[str] = None) -> dict:
        """Apply an accepted/partial/pending/rejected claim to its assertion.

        Implements the phase-2 conflict rule: a *different decisive* accepted
        value on the same assertion + scope turns the assertion into Unknown and
        keeps both sides in ``conflicts[]``.  Non-decisive claims never overwrite
        an existing decisive value.
        """
        wanted_assessment = assessment_id or claim.assessment_id
        with self._lock:
            return self._apply_claim_locked(
                claim, wanted_assessment=wanted_assessment, cve_id=cve_id,
                scope_key=scope_key, evidence=evidence, claim_record_id=claim_record_id,
            )

    def _apply_claim_locked(self, claim, *, wanted_assessment, cve_id, scope_key, evidence,
                            claim_record_id) -> dict:
        previous = self._last_assertion_record(claim.assertion_id, wanted_assessment, cve_id, scope_key)
        previous_payload = (previous or {}).get("payload") or {}
        existing_value = previous_payload.get("value", "Unknown")
        existing_acceptance = previous_payload.get("acceptance", "pending")
        existing_conflicts = list(previous_payload.get("conflicts") or [])
        existing_conflict = bool(previous_payload.get("conflict"))

        accepted = self.accepted_claims_for(cve_id, claim.assertion_id, scope_key, wanted_assessment)
        decisive_values = {c["value"] for c in accepted if c["value"] in ("True", "False")}
        existing_versions = {
            (c.get("version") or (c.get("details") or {}).get("version")) for c in accepted
            if (c.get("version") or (c.get("details") or {}).get("version"))
        }
        new_version = claim.version or (claim.details or {}).get("version")
        conflict = existing_conflict
        conflicts = existing_conflicts

        if claim.acceptance == "accepted" and claim.value in ("True", "False"):
            combined_values = decisive_values | {claim.value}
            version_disagreement = (
                claim.assertion_id == "p_version_observed"
                and bool(new_version)
                and bool(existing_versions)
                and (existing_versions | {new_version}) != {new_version}
            )
            if len(combined_values) > 1 or version_disagreement:
                conflict = True
            if conflict:
                value = "Unknown"
                conflicts = _conflict_entries(accepted)
            else:
                value = claim.value
        elif claim.acceptance == "accepted":
            value = existing_value if existing_value in ("True", "False") else "Unknown"
        else:
            value = existing_value if existing_value in ("True", "False") else "Unknown"

        acceptance = claim.acceptance
        if conflict:
            acceptance = "accepted" if claim.acceptance == "accepted" else existing_acceptance
        elif claim.acceptance != "accepted" and existing_acceptance == "accepted":
            acceptance = "accepted"

        reason = claim.reason
        if conflict:
            reason = (f"conflict on {claim.assertion_id}: accepted claims disagree "
                      f"{sorted(decisive_values | {claim.value})}; assertion set to Unknown")

        return self._append_assertion(
            assertion_id=claim.assertion_id, cve_id=cve_id, scope_key=scope_key,
            value=value, acceptance=acceptance, evidence=evidence, reason=reason,
            supersedes=previous["record_id"] if previous else None,
            conflict=conflict, conflicts=conflicts,
            claim_record_id=claim_record_id, assessment_id=wanted_assessment,
        )

    def _last_assertion_record(self, assertion_id: str, assessment_id: Optional[str] = None,
                               cve_id: Optional[str] = None,
                               scope_key: Optional[str] = None) -> Optional[dict]:
        wanted = assessment_id or self.assessment_id
        for record in reversed(self._records):
            if record["kind"] != "assertion":
                continue
            if wanted is not None and record.get("assessment_id") != wanted:
                continue
            payload = record["payload"]
            if payload.get("assertion_id") != assertion_id:
                continue
            if cve_id is not None and payload.get("cve_id") != cve_id:
                continue
            if scope_key is not None and payload.get("scope_key") != scope_key:
                continue
            return record
        return None

    def assertion_state(self, assessment_id: Optional[str] = None,
                        cve_id: Optional[str] = None,
                        scope_key: Optional[str] = None) -> Dict[str, dict]:
        """Current value per condition, derived from the latest assertion record.

        With ``cve_id``/``scope_key`` supplied the projection is scoped to that
        assertion namespace; with neither, only unscoped records (legacy/tests)
        are returned.
        """
        wanted = assessment_id or self.assessment_id
        with self._lock:
            state: Dict[str, dict] = {}
            for record in self._records:
                if record["kind"] != "assertion":
                    continue
                if wanted is not None and record.get("assessment_id") != wanted:
                    continue
                payload = record["payload"]
                if cve_id is None:
                    if payload.get("cve_id") is not None:
                        continue
                elif payload.get("cve_id") != cve_id:
                    continue
                if scope_key is None:
                    if payload.get("scope_key") is not None:
                        continue
                elif payload.get("scope_key") != scope_key:
                    continue
                state[payload["assertion_id"]] = {
                    "assertion_id": payload["assertion_id"],
                    "cve_id": payload.get("cve_id"),
                    "scope_key": payload.get("scope_key"),
                    "value": payload.get("value", "Unknown"),
                    "acceptance": payload.get("acceptance", "pending"),
                    "evidence": copy.deepcopy(payload.get("evidence") or []),
                    "reason": payload.get("reason"),
                    "conflict": bool(payload.get("conflict")),
                    "conflicts": copy.deepcopy(payload.get("conflicts") or []),
                    "record_id": record["record_id"],
                    "supersedes": payload.get("supersedes"),
                }
            return state

    # -- tasks / observations / claims ---------------------------------- #
    def record_task(self, task, assessment_id: Optional[str] = None) -> dict:
        return self._append("task", task.to_dict(), assessment_id=assessment_id or getattr(task, "assessment_id", None))

    def record_observation(self, observation, assessment_id: Optional[str] = None) -> dict:
        parents = [self._record_id_for_task(observation.task_id)] if observation.task_id else []
        return self._append(
            "observation",
            observation.to_dict(),
            parents=[p for p in parents if p],
            assessment_id=assessment_id or observation.assessment_id,
        )

    def record_claim(self, claim, verification: Optional[dict] = None,
                     assessment_id: Optional[str] = None,
                     task_fingerprint: Optional[str] = None,
                     cve_id: Optional[str] = None,
                     scope_key: Optional[str] = None) -> dict:
        payload = claim.to_dict()
        if verification is not None:
            payload["verification_proposal"] = copy.deepcopy(verification)
        if task_fingerprint:
            payload["task_fingerprint"] = task_fingerprint
        payload["cve_id"] = cve_id or (claim.scope or {}).get("cve_id")
        payload["scope_key"] = scope_key or (
            canonical_json(claim.scope) if isinstance(claim.scope, dict) else None
        )
        parents = []
        for ref in claim.evidence_refs:
            record_id = self._record_id_for_observation(ref)
            if record_id:
                parents.append(record_id)
        return self._append(
            "claim",
            payload,
            parents=parents,
            assessment_id=assessment_id or claim.assessment_id,
        )

    def record_decision(self, decision, evidence_record_ids: Optional[Iterable[str]] = None) -> dict:
        return self._append(
            "decision",
            decision.to_dict(),
            parents=list(evidence_record_ids or []),
            assessment_id=decision.assessment_id,
        )

    def _record_id_for_task(self, task_id: str) -> Optional[str]:
        for record in reversed(self._records):
            if record["kind"] == "task" and record["payload"].get("task_id") == task_id:
                return record["record_id"]
        return None

    def _record_id_for_observation(self, observation_id: str) -> Optional[str]:
        for record in reversed(self._records):
            if record["kind"] == "observation" and record["payload"].get("observation_id") == observation_id:
                return record["record_id"]
        return None

    # -- fingerprints / anti-loop --------------------------------------- #
    def mark_fingerprint(self, fingerprint: str, task_id: str, assessment_id: Optional[str] = None) -> dict:
        with self._lock:
            key = (assessment_id or self.assessment_id, fingerprint)
            if key in self._fingerprints:
                entry = self._fingerprints[key]
            else:
                entry = {
                    "task_id": task_id,
                    "fingerprint": fingerprint,
                    "accepted_claims_at_run": self.accepted_claim_count(assessment_id),
                    "first_seq": self._seq + 1,
                }
                self._fingerprints[key] = entry
            self._append(
                "fingerprint",
                {**entry, "task_id": task_id, "note": "task fingerprint recorded at dispatch"},
                assessment_id=assessment_id,
            )
            return copy.deepcopy(entry)

    def fingerprint_seen(self, fingerprint: str, assessment_id: Optional[str] = None) -> bool:
        return (assessment_id or self.assessment_id, fingerprint) in self._fingerprints

    def accepted_claim_count(self, assessment_id: Optional[str] = None) -> int:
        wanted = assessment_id or self.assessment_id
        count = 0
        for record in self._records:
            if record["kind"] != "claim":
                continue
            if wanted is not None and record.get("assessment_id") != wanted:
                continue
            if record["payload"].get("acceptance") == "accepted":
                count += 1
        return count

    def _accepted_claims_since_from_other(self, entry: dict, fingerprint: str,
                                          assessment_id: Optional[str] = None) -> bool:
        wanted = assessment_id or self.assessment_id
        for record in self._records:
            if record["seq"] <= entry.get("first_seq", 0):
                continue
            if record["kind"] != "claim":
                continue
            if wanted is not None and record.get("assessment_id") != wanted:
                continue
            payload = record["payload"]
            if payload.get("acceptance") != "accepted":
                continue
            if payload.get("task_fingerprint") == fingerprint:
                continue
            return True
        return False

    def should_reject_repeat(self, fingerprint: str, assessment_id: Optional[str] = None) -> dict:
        with self._lock:
            key = (assessment_id or self.assessment_id, fingerprint)
            entry = self._fingerprints.get(key)
            if entry is None:
                return {"reject": False, "reason": "fingerprint not seen"}
            current = self.accepted_claim_count(assessment_id)
            if self._accepted_claims_since_from_other(entry, fingerprint, assessment_id):
                return {
                    "reject": False,
                    "reason": "new accepted claim(s) since the previous run; a targeted recheck is allowed",
                    "accepted_claims_at_run": entry["accepted_claims_at_run"],
                    "accepted_claims_now": current,
                }
            return {
                "reject": True,
                "reason": "fingerprint already ran and no accepted claim was produced since; no-progress",
                "task_id": entry["task_id"],
                "accepted_claims_at_run": entry["accepted_claims_at_run"],
                "accepted_claims_now": current,
            }

    # -- conflicts ------------------------------------------------------ #
    def _claim_records_for(self, cve_id: str, assertion_id: str, scope_key: str,
                           assessment_id: Optional[str] = None) -> List[dict]:
        wanted = assessment_id or self.assessment_id
        out = []
        for record in self._records:
            if record["kind"] != "claim":
                continue
            if wanted is not None and record.get("assessment_id") != wanted:
                continue
            payload = record["payload"]
            if payload.get("cve_id") != cve_id:
                continue
            if payload.get("assertion_id") != assertion_id:
                continue
            if payload.get("scope_key") != scope_key:
                continue
            out.append(payload)
        return out

    def accepted_claims_for(self, cve_id: str, assertion_id: str, scope_key: str,
                            assessment_id: Optional[str] = None) -> List[dict]:
        with self._lock:
            return [
                {"claim_id": c["claim_id"], "value": c.get("value"), "reason": c.get("reason"),
                 "evidence_refs": c.get("evidence_refs"),
                 "version": c.get("version") or (c.get("details") or {}).get("version"),
                 "version_info": copy.deepcopy(c.get("version_info") or (c.get("details") or {}).get("version_info") or {}),
                 "details": copy.deepcopy(c.get("details") or {})}
                for c in self._claim_records_for(cve_id, assertion_id, scope_key, assessment_id)
                if c.get("acceptance") == "accepted"
            ]

    def accepted_claim_values(self, assertion_id: str, assessment_id: Optional[str] = None,
                              cve_id: Optional[str] = None, scope_key: Optional[str] = None) -> List[str]:
        wanted = assessment_id or self.assessment_id
        values = []
        for record in self._records:
            if record["kind"] != "claim":
                continue
            if wanted is not None and record.get("assessment_id") != wanted:
                continue
            payload = record["payload"]
            if payload.get("assertion_id") != assertion_id:
                continue
            if cve_id is not None and payload.get("cve_id") != cve_id:
                continue
            if scope_key is not None and payload.get("scope_key") != scope_key:
                continue
            if payload.get("acceptance") == "accepted":
                values.append(payload.get("value"))
        return values

    def conflicts(self, assessment_id: Optional[str] = None, cve_id: Optional[str] = None,
                  scope_key: Optional[str] = None) -> List[dict]:
        """Assertions with an unresolved conflict (from the latest assertion state)."""
        with self._lock:
            state = self.assertion_state(assessment_id, cve_id, scope_key)
            out = []
            for assertion_id, entry in state.items():
                if not entry.get("conflict"):
                    continue
                out.append({
                    "cve_id": entry.get("cve_id"),
                    "assertion_id": assertion_id,
                    "scope_key": entry.get("scope_key"),
                    "values": sorted({c.get("value") for c in entry.get("conflicts") or []}),
                    "conflicts": copy.deepcopy(entry.get("conflicts") or []),
                    "reason": entry.get("reason"),
                })
            return out

    # -- read / dump ---------------------------------------------------- #
    @property
    def records(self) -> List[dict]:
        with self._lock:
            return copy.deepcopy(self._records)

    def _summary_assertions(self) -> dict:
        groups = sorted({
            (r.get("assessment_id"), (r["payload"].get("cve_id")), (r["payload"].get("scope_key")))
            for r in self._records if r["kind"] == "assertion"
        }, key=lambda item: tuple("" if v is None else str(v) for v in item))
        out = {}
        for assessment_id, cve_id, scope_key in groups:
            label = f"{cve_id or ''}|{(scope_key or '')[:12]}"
            out.setdefault(assessment_id, {})[label] = self.assertion_state(
                assessment_id, cve_id, scope_key
            )
        return out

    def to_dict(self) -> dict:
        with self._lock:
            return {
                "version": LEDGER_VERSION,
                "run_id": self.run_id,
                "assessment_id": self.assessment_id,
                "n_records": len(self._records),
                "records": copy.deepcopy(self._records),
                "fingerprints": [
                    {"assessment_id": key[0], **copy.deepcopy(value)}
                    for key, value in self._fingerprints.items()
                ],
            }

    def write(self, out_dir) -> dict:
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        with self._lock:
            records = copy.deepcopy(self._records)
            fingerprints = [
                {"assessment_id": key[0], **copy.deepcopy(value)}
                for key, value in self._fingerprints.items()
            ]
            summary_assertions = self._summary_assertions()
        jsonl = out_dir / "ledger.jsonl"
        with jsonl.open("w", encoding="utf-8") as handle:
            for record in records:
                handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        summary_path = out_dir / "ledger-summary.json"
        summary_path.write_text(
            json.dumps(
                {
                    "version": LEDGER_VERSION,
                    "run_id": self.run_id,
                    "n_records": len(records),
                    "fingerprints": fingerprints,
                    "assertions": summary_assertions,
                },
                indent=1,
                ensure_ascii=False,
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        return {"ledger": str(jsonl), "summary": str(summary_path)}


def _conflict_entries(accepted: List[dict]) -> List[dict]:
    entries = []
    for claim in accepted:
        if claim.get("value") not in ("True", "False"):
            continue
        details = claim.get("details") or {}
        entries.append({
            "claim_id": claim.get("claim_id"),
            "value": claim.get("value"),
            "version": claim.get("version") or details.get("version"),
            "reason": claim.get("reason"),
            "evidence_refs": list(claim.get("evidence_refs") or []),
        })
    return entries
