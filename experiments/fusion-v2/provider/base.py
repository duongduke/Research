"""Provider interface + deterministic mock provider (skeleton spec §3).

``Provider.complete`` returns text that *may* be JSON.  The runtime never trusts
it: every response is parsed and validated against :mod:`schemas`, and claims are
accepted only by :mod:`rules.claims`.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional, Protocol, Sequence, runtime_checkable

__all__ = ["Provider", "MockProvider", "ProviderError", "messages_digest"]


@runtime_checkable
class Provider(Protocol):
    """Minimal text-completion interface (no tools are executed here)."""

    role: str

    def complete(
        self,
        messages: Sequence[Dict[str, str]],
        tools: Optional[List[dict]] = None,
        json_mode: bool = False,
    ) -> str:  # pragma: no cover - protocol
        ...


class ProviderError(RuntimeError):
    """Base class for provider configuration / call errors."""


def messages_digest(messages: Sequence[Dict[str, str]]) -> str:
    payload = json.dumps(list(messages), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _last_user_context(messages: Sequence[Dict[str, str]]) -> dict:
    """Best-effort extraction of the JSON context object from the last user message."""
    for message in reversed(list(messages)):
        if message.get("role") != "user":
            continue
        content = message.get("content") or ""
        try:
            parsed = json.loads(content)
            if isinstance(parsed, dict):
                return parsed
        except (TypeError, ValueError):
            continue
    return {}


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


class MockProvider:
    """Deterministic, key-free, network-free stand-in for a role LLM.

    The canned output is derived only from the *context it is given* (opaque
    assessment id, candidate tasks, observation record, interpretation contract).
    It exists to exercise the runtime pipeline; it is **not** an evaluation
    result and carries no benchmark answer.  The content is intentionally simple
    so that every semantic check (schema, evidence, scope, G7) still happens in
    software.
    """

    name = "mock"
    model = "mock-deterministic-v1"

    def __init__(self, role: str):
        self.role = role

    # -- helpers ---------------------------------------------------------- #
    def _coordinator(self, ctx: dict) -> dict:
        candidates = ctx.get("candidate_tasks") or []
        if not candidates:
            return {"kind": "plan", "stop": True, "stop_reason": "no-candidate-task"}
        chosen = candidates[0]
        return {
            "kind": "plan",
            "stop": False,
            "task_id": chosen.get("task_id"),
            "discriminating_question": chosen.get("discriminating_question"),
            "why_useful": chosen.get("why_useful"),
        }

    def _worker(self, ctx: dict) -> dict:
        observation = ctx.get("observation") or {}
        assertion_id = ctx.get("assertion_id")
        execution_status = observation.get("execution_status")
        result = observation.get("result") or {}
        predicate = result.get("predicate_value")
        if execution_status == "ok" and isinstance(predicate, bool):
            value = "True" if predicate else "False"
            reason = result.get("predicate_reason") or "predicate value replayed from the frozen observation"
        else:
            value = "Unknown"
            reason = (
                f"abstention: execution_status={execution_status!r} carries no predicate value "
                "(no-match / tool error is not a negative result)"
            )
        observation_id = observation.get("observation_id")
        return {
            "kind": "claim",
            "assertion_id": assertion_id,
            "value": value,
            "evidence_refs": [observation_id] if observation_id else [],
            "source_group": f"replay:{observation.get('check_id') or observation.get('tool') or 'unknown'}",
            "reason": reason,
        }

    def _verifier(self, ctx: dict) -> dict:
        proposal = ctx.get("claim") or {}
        refs = proposal.get("evidence_refs") or []
        return {
            "kind": "verification",
            "claim_id": proposal.get("claim_id"),
            "cross_check": "evidence_refs_present" if refs else "no_evidence_refs",
            "note": "verifier proposal only; rules/claims.accept is authoritative",
        }

    # -- Provider interface ------------------------------------------------ #
    def complete(
        self,
        messages: Sequence[Dict[str, str]],
        tools: Optional[List[dict]] = None,
        json_mode: bool = False,
    ) -> str:
        ctx = _last_user_context(messages)
        if self.role == "coordinator":
            return _json(self._coordinator(ctx))
        if self.role == "verifier":
            return _json(self._verifier(ctx))
        # recon / nuclei / specialist all act as evidence workers
        return _json(self._worker(ctx))
