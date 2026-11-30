"""Deterministic contract interpreter — the phase-2 stand-in for the worker LLM.

It receives exactly what a real model would receive in ``evidence-replay``:
``{assertion_id, check_id, observation_id, excerpt, contract text, scope}``.
It applies the executable contract data from ``config/evidence-contracts.json``
(regexes derived from the mapping's ``true_when``/``false_when``) to the redacted
excerpt and proposes a Claim.

It never reads ``observations.json``, a reference predicate value, a ground-truth
label, B or a prediction.
"""

from __future__ import annotations

import json
import re
from typing import Dict, List, Optional, Sequence

from rules.versioning import normalize_version_token

from .base import MockProvider

__all__ = ["MockContractInterpreter"]


def _last_context(messages: Sequence[Dict[str, str]]) -> dict:
    for message in reversed(list(messages)):
        if message.get("role") == "user":
            try:
                value = json.loads(message.get("content") or "")
                return value if isinstance(value, dict) else {}
            except (TypeError, ValueError):
                return {}
    return {}


def _line_for(text: str, match) -> str:
    if not text:
        return ""
    start = max(0, text.rfind("\n", 0, match.start()) + 1)
    end = text.find("\n", match.end())
    end = len(text) if end < 0 else end
    return text[start:end].strip()


def _search(patterns, text: str):
    for pattern in patterns or []:
        found = re.search(pattern, text, re.MULTILINE)
        if found:
            return found, pattern
    return None, None


def _normalise_spec(value) -> dict:
    """Accept both contract shapes: ``{"pattern": ...}`` and a bare pattern string."""
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        return {"pattern": value}
    return {}


class MockContractInterpreter(MockProvider):
    """Apply one executable interpretation contract to one excerpt."""

    name = "mock-contract-interpreter"
    model = "mock-contract-interpreter-v1"

    def __init__(self, role: str, contracts: Dict[str, dict]):
        super().__init__(role)
        self.contracts = contracts or {}

    def complete(self, messages, tools=None, json_mode=False) -> str:
        context = _last_context(messages)
        check_id = context.get("check_id")
        assertion_id = context.get("assertion_id")
        observation_id = context.get("observation_id")
        excerpt = context.get("excerpt") or ""
        contract = self.contracts.get(check_id)
        payload_contract = context.get("contract")
        # D-093 §D2: an observation may carry the contract of the branch it was
        # acquired under (a template's version extractor).  When that payload
        # contract names the requested assertion, it is the contract a real model
        # would read; the check's default (e.g. impact) contract must not override it.
        if isinstance(payload_contract, dict) and payload_contract.get("assertion") == assertion_id \
                and (payload_contract.get("true_when") or payload_contract.get("false_when")
                     or payload_contract.get("ambiguity_when")):
            contract = {
                "true_when": _normalise_spec(payload_contract.get("true_when")),
                "false_when": _normalise_spec(payload_contract.get("false_when")),
                "ambiguity_when": _normalise_spec(payload_contract.get("ambiguity_when")),
                "otherwise": payload_contract.get("otherwise") or "Unknown",
                "extract": payload_contract.get("extract") or {},
                "version_from": payload_contract.get("version_from"),
                "contract_ref": payload_contract.get("contract_ref"),
            }
        if not contract:
            # Evidence-replay carries the interpretation contract in the payload; a
            # worker that has no local copy for a check created mid-run (a model
            # draft) must use the payload contract, exactly as a real model would.
            payload_contract = context.get("contract")
            if isinstance(payload_contract, dict) and (
                payload_contract.get("true_when") or payload_contract.get("false_when")
                or payload_contract.get("ambiguity_when")
            ):
                contract = {
                    "true_when": _normalise_spec(payload_contract.get("true_when")),
                    "false_when": _normalise_spec(payload_contract.get("false_when")),
                    "ambiguity_when": _normalise_spec(payload_contract.get("ambiguity_when")),
                    "otherwise": payload_contract.get("otherwise") or "Unknown",
                    "extract": payload_contract.get("extract") or {},
                    "version_from": payload_contract.get("version_from"),
                }
        if not contract:
            return json.dumps({
                "kind": "claim",
                "assertion_id": assertion_id,
                "value": "Unknown",
                "evidence_refs": [observation_id] if observation_id else [],
                "source_group": f"evidence:{check_id}",
                "reason": f"no executable contract for check {check_id!r}",
                "details": {"check_id": check_id},
            })

        extracted = None
        matched_pattern = None
        extract = contract.get("extract") or {}
        if extract:
            found, matched_pattern = _search(extract.get("patterns") or [], excerpt)
            if found:
                group = int(extract.get("group") or 1)
                try:
                    extracted = found.group(group)
                except IndexError:
                    extracted = found.group(0)

        value = "Unknown"
        reason = "no true_when/false_when pattern matched the excerpt"
        line = ""
        true_spec = contract.get("true_when") or {}
        false_spec = contract.get("false_when") or {}
        ambiguity_spec = contract.get("ambiguity_when") or {}

        target = extracted if (extracted is not None and true_spec.get("on") == "extracted") else excerpt
        found_true, _ = _search([true_spec["pattern"]] if true_spec.get("pattern") else [], target or "")
        found_false, _ = _search([false_spec["pattern"]] if false_spec.get("pattern") else [], target or "")
        found_amb, _ = _search([ambiguity_spec["pattern"]] if ambiguity_spec.get("pattern") else [], excerpt)

        if found_true:
            value = "True"
            line = _line_for(target or "", found_true) or (extracted or "")
            reason = f"contract true_when matched: {line}"
        elif found_false:
            value = "False"
            line = _line_for(target or "", found_false) or (extracted or "")
            reason = f"contract false_when matched: {line}"
        elif found_amb:
            value = "Unknown"
            line = _line_for(excerpt, found_amb)
            reason = f"contract ambiguity_when matched: {line}"

        details = {
            "check_id": check_id,
            "contract_ref": contract.get("contract_ref"),
            "matched_line": line,
        }
        version = None
        version_info = None
        if contract.get("version_from") == "extracted" and extracted:
            version_info = normalize_version_token(extracted)
            version = version_info["version"]
            details["version"] = version
            details["version_info"] = version_info
            details["version_raw"] = version_info["raw"]
            details["version_product"] = version_info["product"]
        if matched_pattern:
            details["extract_pattern"] = matched_pattern

        return json.dumps({
            "kind": "claim",
            "assertion_id": assertion_id,
            "value": value,
            "version": version,
            "version_info": version_info,
            "evidence_refs": [observation_id] if observation_id else [],
            "source_group": f"evidence:{check_id}",
            "reason": reason,
            "details": details,
        }, sort_keys=True)
