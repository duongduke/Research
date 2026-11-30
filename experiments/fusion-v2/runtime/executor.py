"""Task executor: policy check -> adapter -> Observation (spec §7.5).

Two modes exist:

* ``offline`` — the adapter is a replay adapter (``replay`` / ``evidence_replay``);
* ``live`` — the adapter performs one enforced live request per check
  (``acquisition_mode='live'``).

The mode/adapter pairing is checked structurally, so a live adapter can never be
used by the offline mode and vice versa.  A tool error / missing artifact becomes
an ``execution_status`` that carries **no predicate value** (design §5.3 / §12.3).

Two additive changes carry the nuclei provenance (D-073, spec §3/§6): a record may
bring a ``nuclei`` provenance block (copied verbatim — only the nuclei adapter
sets one, so replay/live observations are unchanged), and an outcome that is
``no_match``/``unavailable`` keeps the raw artifact ref/hash it carries (a scanner
that ran and did not match is still an observation with evidence).
"""

from __future__ import annotations

import hashlib
from typing import List

from schemas import Observation, Task
from runtime.policy import redact, validate_request

__all__ = ["Executor", "ExecutorError"]


class ExecutorError(RuntimeError):
    """Infrastructure error while executing a task (never a target result)."""


#: Record keys copied verbatim into ``Observation.result`` when present.  Only the
#: nuclei / wpscan adapters set them, so the replay/live result dicts stay
#: byte-identical.
EXTRA_RESULT_KEYS = ("nuclei", "wpscan")


def _observation_id(run_id: str, assessment_id: str, task_id: str, check_id: str, condition_id: str) -> str:
    payload = f"{run_id}|{assessment_id}|{task_id}|{check_id}|{condition_id}"
    return "obs-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:20]


class Executor:
    """Executor for replay (offline) and live tasks."""

    MODES = ("offline", "live")

    def __init__(self, request, adapter, run_id: str, mode: str = "offline"):
        self.request = request
        self.adapter = adapter
        self.run_id = run_id
        self.mode = mode
        if mode not in self.MODES:
            raise ExecutorError(f"unknown executor mode {mode!r}; expected one of {self.MODES}")
        acquisition = getattr(adapter, "acquisition_mode", None)
        if mode == "offline":
            if acquisition not in ("replay", "evidence_replay"):
                raise ExecutorError(
                    "offline executor requires an adapter with acquisition_mode='replay' "
                    "or 'evidence_replay'"
                )
        else:
            if acquisition != "live":
                raise ExecutorError(
                    "live executor requires an adapter with acquisition_mode='live'"
                )

    # ------------------------------------------------------------------ #
    def _url(self, task: Task) -> str:
        path = (task.params or {}).get("path") or "/"
        base = self.request.target_url.rstrip("/")
        if not path.startswith("/"):
            path = "/" + path
        return base + path

    def _base_kwargs(self, task: Task, component: str) -> dict:
        tool, tool_version = self._tool(task)
        return {
            "run_id": self.run_id,
            "assessment_id": self.request.assessment_id,
            "task_id": task.task_id,
            "target_id": self.request.target_id,
            "component": component,
            "cve_id": (task.scope or {}).get("cve_id") or (task.params or {}).get("cve_id") or "",
            "actor_scope": self.request.actor_scope,
            "tool": tool,
            "tool_version": tool_version,
            "check_id": task.check_id,
            "acquisition_mode": getattr(self.adapter, "acquisition_mode", "replay"),
            "scope": dict(task.scope or {}),
            "lineage": [],
        }

    def _tool(self, task: Task):
        """Tool label/version of *this check* (an adapter may mix instruments)."""
        resolver = getattr(self.adapter, "tool_for", None)
        if callable(resolver):
            name, version = resolver(task.check_id)
            return str(name or "replay"), str(version or "")[:12]
        return (
            getattr(self.adapter, "tool_name", "replay"),
            str(
                getattr(self.adapter, "tool_version", None)
                or getattr(self.adapter, "observations_sha256", "")
            )[:12],
        )

    def _traversal_allowance(self, task: Task) -> dict:
        """The sha-scoped traversal allowance for this task's check (D-093 §D5).

        Only an adapter that pins a template per check can authorise a traversal-
        shaped request path; every other adapter returns ``{}`` and the ordinary
        ``path_traversal`` refusal applies.
        """
        resolver = getattr(self.adapter, "traversal_allowance_for", None)
        if not callable(resolver):
            return {}
        try:
            allowance = resolver(task.check_id)
        except Exception:  # a resolver bug must never widen the scope
            return {}
        return dict(allowance) if isinstance(allowance, dict) else {}

    def _artifact_pair(self, ref) -> tuple:
        """``([ref], [sha256])`` for a referenced raw artifact (``([], [])`` if missing)."""
        if not ref:
            return [], []
        digest = self.adapter.artifact_sha256(ref)
        if not digest:
            return [], []
        return [ref], [digest]

    def run(self, task: Task) -> List[Observation]:
        from runtime.ledger import now_utc

        task.assert_valid()
        url = self._url(task)
        ok, reason = validate_request(
            url, self.request.allowed_origins, self.request.allowed_paths,
            traversal_allowance=self._traversal_allowance(task).get("paths") or (),
        )
        component = task.scope.get("component") or ""
        base = self._base_kwargs(task, component)
        base["timestamp"] = now_utc()

        if not ok:
            obs = Observation(
                observation_id=_observation_id(self.run_id, self.request.assessment_id, task.task_id,
                                               task.check_id, "policy"),
                execution_status="rejected_by_policy",
                artifact_refs=[],
                artifact_hashes=[],
                result={"reason": f"scope policy rejected {url!r}: {reason}", "predicate_value": None},
                **base,
            )
            obs.assert_valid()
            return [obs]

        try:
            outcome = self.adapter.lookup(self.request.assessment_id, task.check_id)
        except Exception as exc:  # infrastructure error, never a negative result
            obs = Observation(
                observation_id=_observation_id(self.run_id, self.request.assessment_id, task.task_id,
                                               task.check_id, "tool_error"),
                execution_status="tool_error",
                artifact_refs=[],
                artifact_hashes=[],
                result={"reason": redact(f"adapter error: {type(exc).__name__}: {exc}"), "predicate_value": None},
                **base,
            )
            obs.assert_valid()
            return [obs]

        if outcome.get("status") in ("unavailable", "no_match"):
            status = "unavailable" if outcome.get("status") == "unavailable" else "no_match"
            # Spec §6: a scanner that ran and did not match carries evidence (the
            # recorded raw response).  Keep the ref/hash the outcome supplies
            # instead of dropping it — a replay outcome supplies none, so the
            # frozen replay behaviour is unchanged.
            refs, hashes = self._artifact_pair(outcome.get("artifact_ref"))
            result = {"reason": outcome.get("reason") or status, "predicate_value": None}
            for key in EXTRA_RESULT_KEYS:
                if key in outcome:
                    result[key] = outcome[key]
            obs = Observation(
                observation_id=_observation_id(self.run_id, self.request.assessment_id, task.task_id,
                                               task.check_id, status),
                execution_status=status,
                artifact_refs=refs,
                artifact_hashes=hashes,
                result=result,
                **base,
            )
            obs.assert_valid()
            return [obs]

        observations: List[Observation] = []
        for record in outcome.get("records") or []:
            artifact_ref = record.get("artifact_ref")
            hashes = []
            refs = []
            status = "ok"
            reason = None
            if artifact_ref:
                digest = self.adapter.artifact_sha256(artifact_ref)
                if digest:
                    refs = [artifact_ref]
                    hashes = [digest]
                else:
                    status = "unavailable"
                    reason = f"artifact referenced by the frozen observation is missing: {artifact_ref}"
            result = {
                "condition_id": record.get("condition_id"),
                "probe_id": record.get("probe_id"),
                "observed": record.get("observed"),
                "predicate_value": record.get("predicate_value") if status == "ok" else None,
                "predicate_reason": record.get("predicate_reason") if status == "ok" else reason,
                "version": record.get("version"),
                "version_status": record.get("version_status"),
                "identity_text": record.get("identity_text"),
                "value_kind": record.get("value_kind"),
                "artifact_line": record.get("artifact_line"),
                "artifact_section": record.get("artifact_section"),
                "extraction_rule": record.get("extraction_rule"),
                "excerpt": record.get("excerpt"),
                "excerpt_sha256": record.get("excerpt_sha256"),
                "excerpt_offset": record.get("excerpt_offset"),
                "excerpt_length": record.get("excerpt_length"),
                "truncated": record.get("truncated"),
                "truncated_at": record.get("truncated_at"),
                "excerpt_windows": record.get("excerpt_windows"),
                "coverage_incomplete": record.get("coverage_incomplete"),
                "coverage_gaps": record.get("coverage_gaps"),
                "raw_sha256": record.get("raw_sha256"),
                "response_complete": record.get("response_complete"),
                "declared_content_length": record.get("declared_content_length"),
                "received_bytes": record.get("received_bytes"),
                "incomplete_reason": record.get("incomplete_reason"),
                "redirect_followed": record.get("redirect_followed"),
                "redirect_status": record.get("redirect_status"),
                "redirect_target": record.get("redirect_target"),
                "redirect_target_origin": record.get("redirect_target_origin"),
                "artifact_sha256": record.get("artifact_sha256"),
                "source": record.get("source"),
                "replay_validation_status": record.get("validation_status"),
                "evidence_mode": record.get("evidence_mode"),
            }
            if isinstance(record.get("interpretation"), dict):
                #: D-093 §D2: an observation may name the branch contract it was
                #: acquired under (e.g. a template's version extractor).  Only the
                #: nuclei adapter sets it; every other record stays byte-identical.
                result["interpretation"] = dict(record["interpretation"])
            for key in EXTRA_RESULT_KEYS:
                # Only the nuclei adapter sets this block; replay/live records do
                # not carry it, so their result dict is unchanged (D-073 spec §3).
                if key in record:
                    result[key] = record[key]
            obs = Observation(
                observation_id=_observation_id(self.run_id, self.request.assessment_id, task.task_id,
                                               task.check_id, str(record.get("condition_id"))),
                execution_status=status,
                artifact_refs=refs,
                artifact_hashes=hashes,
                result=result,
                version=record.get("version"),
                **base,
            )
            obs.assert_valid()
            observations.append(obs)
        if not observations:
            obs = Observation(
                observation_id=_observation_id(self.run_id, self.request.assessment_id, task.task_id,
                                               task.check_id, "empty"),
                execution_status="no_match",
                artifact_refs=[],
                artifact_hashes=[],
                result={"reason": "adapter returned no record", "predicate_value": None},
                **base,
            )
            obs.assert_valid()
            observations.append(obs)
        return observations
