"""Native-execution admission for one template candidate (D-082 F3).

The old flow only had a boolean: ``live_scope_approved`` was hard-wired ``False``
in the CLI and a gate-passed draft could only ever run on a fixture transport.  A
boolean is not an admission decision, so this module builds one explicitly from
**four bound facts** and produces a *native action* only when all four agree:

1. **scope profile** — the run's actual rights: live HTTP transport, loopback
   origin, unauthenticated read-only methods (GET/HEAD), the frozen request
   allowlist, and the caller's approved lab scope (D-049/D-074).  The profile is
   hashed so a later record can name exactly which rights were in force.
2. **candidate gate** — the offline draft gate must have passed (schema, CVE,
   single read-only request, native matcher, fixtures, mapping assertion).
3. **pinned artifact** — the YAML that ``-t`` would name is read from disk, its
   sha256 is compared with the pin, and it must be the *same* single request as the
   gated draft (D-082 F1: verify the artifact, not the declared request).
4. **request allowlist** — the candidate's effective path must already be in the
   run's allowlist.  A draft may never widen the frozen request scope.

States:

* ``admitted`` — all four hold; ``native_action`` names the YAML, hash, template id,
  assertion and the argv policy the runner would enforce.  Nothing is executed here.
* ``refused``  — the run has a scope profile but the candidate is not eligible
  (gate failed, hash mismatch, artifact ≠ draft, path outside the allowlist).  No
  action is created; the caller records the blockers and stays pending.
* ``pending``  — the run has no native scope at all (fixture transport, no approved
  lab scope, non-loopback origin, no allowlist).  This is the *only* case where
  ``live_scope_approved`` alone decides, and it can only make the answer worse.

The offline gate never grants rights: ``gate_draft``/``gate_execution`` can pass and
still produce ``pending`` here.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from runtime.nuclei_matchers import (
    MatcherError,
    PINNED_ALLOWED_METHODS,
    READ_ONLY_METHODS,
    load_pinned_artifact,
    sha256_bytes,
)
from runtime.policy import is_allowed_native_origin, native_origin_reason, origin_of

__all__ = [
    "SCOPE_PROFILE_VERSION",
    "LIVE_SCOPE_BLOCKER",
    "STATE_ADMITTED",
    "STATE_REFUSED",
    "STATE_PENDING",
    "native_scope_profile",
    "admit_draft_candidate",
    "native_action_summary",
]

SCOPE_PROFILE_VERSION = "rq-c1/native-scope-1"
STATE_ADMITTED = "admitted"
STATE_REFUSED = "refused"
STATE_PENDING = "pending"

LIVE_SCOPE_BLOCKER = (
    "no approved native lab scope for this run: a live nuclei binary run needs "
    "D-049/D-074 scope (loopback origin + explicit --allow-native-tools) and an "
    "explicit invocation; this assessment does not grant it"
)


def _canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _normalise_path(value) -> Optional[str]:
    text = str(value or "").replace("{{BaseURL}}", "").strip()
    if not text:
        return "/"
    if not text.startswith("/"):
        return None
    return text.split("?", 1)[0] or "/"


def native_scope_profile(
    *,
    transport: str,
    target_url: Optional[str],
    allowed_paths: Sequence[str],
    access_model: Optional[str] = None,
    actor_scope: Optional[str] = None,
    methods: Optional[Sequence[str]] = None,
    live_scope_approved: bool = False,
    contract_sha256: Optional[str] = None,
    decision_ref: Optional[str] = None,
    pinned_stock: bool = False,
) -> dict:
    """Describe (and hash) the rights this run actually holds.

    ``methods`` defaults to the read-only set :data:`READ_ONLY_METHODS` for the
    **draft** path (unchanged).  A **hash-pinned stock** template (D-091 §3) may
    need the methods its own YAML declares (``POST``/``PUT``), so
    ``pinned_stock=True`` widens the default to :data:`PINNED_ALLOWED_METHODS` for
    *this profile only*; an explicitly supplied ``methods`` argument is still
    validated against the same set, and a method outside it is a blocker.
    """
    mode = str(transport or "").strip().lower()
    origin = origin_of(str(target_url or "")) if target_url else None
    allowed_methods = PINNED_ALLOWED_METHODS if pinned_stock else READ_ONLY_METHODS
    # one shared rule with the shim, the execution gate and the runner argv policy:
    # loopback, or an origin explicitly in the gated ingress allowlist (D-076).
    origin_allowed = bool(target_url) and is_allowed_native_origin(str(target_url or ""))
    paths = sorted({path for path in (_normalise_path(item) for item in allowed_paths or []) if path})
    missing_paths = [str(item) for item in allowed_paths or [] if _normalise_path(item) is None]
    method_list = [str(item).strip().upper()
                   for item in (methods if methods is not None else allowed_methods)]
    blockers: List[str] = []
    if mode != "http":
        blockers.append(
            f"transport {mode!r} does not reach a real target; a native action needs the live "
            "http transport"
        )
    if not live_scope_approved:
        blockers.append(LIVE_SCOPE_BLOCKER)
    if not origin_allowed:
        blockers.append(
            f"target origin {origin or target_url!r} is neither loopback nor in the gated "
            f"ingress allowlist ({native_origin_reason(str(target_url or ''))})"
        )
    if not origin:
        blockers.append("the target does not resolve to an http(s) origin")
    if missing_paths:
        blockers.append(f"allowed path(s) {missing_paths} are not origin-rooted")
    if not paths:
        blockers.append("the run has no request allowlist, so no candidate path can be authorised")
    if not method_list or any(item not in allowed_methods for item in method_list):
        blockers.append(
            f"profile methods {method_list} are outside the authorised set {allowed_methods}"
            + (" (hash-pinned stock template)" if pinned_stock else " (draft: read-only)")
        )

    payload = {
        "profile_version": SCOPE_PROFILE_VERSION,
        "transport": mode,
        "origin": origin,
        "loopback": native_origin_reason(str(target_url or "")) == "loopback",
        "origin_allowed": origin_allowed,
        "allowed_paths": paths,
        "methods": method_list,
        "access_model": str(access_model or ""),
        "actor_scope": str(actor_scope or ""),
        "live_scope_approved": bool(live_scope_approved),
        "contract_sha256": str(contract_sha256 or ""),
        "decision_ref": str(decision_ref or ""),
        "complete": not blockers,
        "blockers": blockers,
    }
    if pinned_stock:
        # only present when it applies, so a draft profile keeps its exact payload
        # (and therefore its sha256) unchanged
        payload["pinned_stock"] = True
    payload["sha256"] = sha256_bytes(_canonical(payload).encode("utf-8"))
    return payload


def _check(name: str, ok: bool, reason: str) -> dict:
    return {"name": name, "ok": bool(ok), "reason": reason}


def _draft_document(draft: dict) -> Optional[dict]:
    path = (draft or {}).get("path")
    if not path:
        return None
    candidate = Path(str(path))
    if not candidate.is_file():
        return None
    from runtime.template_draft import load_draft

    try:
        return load_draft(candidate)["document"]
    except Exception:  # an unreadable draft is a failed check, not a crash
        return None


def admit_draft_candidate(
    *,
    profile: dict,
    draft: dict,
    gate: dict,
    template_path,
    template_sha256: Optional[str],
    template_id: Optional[str],
    cve_id: str,
    repo_root: Path = Path("."),
) -> dict:
    """Decide whether one gated draft candidate may become a native action.

    Returns ``{"state", "checks", "blockers", "profile", "admission_id",
    "native_action", "executed": False}``.  ``native_action`` is ``None`` unless the
    state is ``admitted``; a descriptor is never an execution.
    """
    profile = dict(profile or {})
    checks: List[dict] = []
    checks.append(_check(
        "scope_profile", bool(profile.get("complete")),
        "native scope profile complete "
        f"({profile.get('sha256', '')[:12]}…, origin={profile.get('origin')}, "
        f"paths={profile.get('allowed_paths')})"
        if profile.get("complete") else
        "; ".join(profile.get("blockers") or ["no native scope profile"]),
    ))

    verdict = str((gate or {}).get("verdict") or "pending")
    checks.append(_check(
        "draft_gate", verdict == "passed",
        "draft gate passed" if verdict == "passed" else
        "draft gate did not pass: " + "; ".join((gate or {}).get("reasons") or ["no reason recorded"]),
    ))

    # D-097 §4: a generated candidate may only be treated as verified through its
    # own attestation.  A gate that passed on synthetic/regression controls (or a
    # gate with no attestation at all) does not grant a native action, and the
    # admission never promotes a mapping G7 ``pending`` status wholesale.
    document = _draft_document(draft)
    generated = bool(((document or {}).get("rq_c1") or {}).get("controls"))
    attestation = (gate or {}).get("attestation") if isinstance(gate, dict) else None
    if generated:
        attested = bool((gate or {}).get("attested"))
        binder = (attestation or {}).get("candidate_sha256")
        checks.append(_check(
            "validation_attestation", attested,
            f"generated check attested by {(attestation or {}).get('protocol')} "
            f"(candidate {str(binder or '')[:12]}…, claim {(attestation or {}).get('claim_kind')})"
            if attested else
            "validation_attestation: generated check has no trusted attestation ("
            + (f"scope={(attestation or {}).get('scope')!r}, control kinds="
               f"{(attestation or {}).get('control_kinds')}" if attestation
               else "the gate produced no attestation")
            + "); controls must be collected from an approved non-scored instance",
        ))
    if attestation:
        from runtime.template_draft import candidate_sha256  # local: no import cycle
        pinned_candidate = str(attestation.get("candidate_sha256") or "")
        recomputed = candidate_sha256(document or {})
        checks.append(_check(
            "attestation_binding", bool(pinned_candidate) and pinned_candidate == recomputed,
            f"the attested candidate hash {pinned_candidate[:12]}… is this candidate"
            if pinned_candidate and pinned_candidate == recomputed else
            "the attestation is not bound to this candidate's semantics "
            f"(attested {pinned_candidate[:12]}…, recomputed {recomputed[:12]}…)",
        ))

    artifact: Dict = {}
    try:
        artifact = load_pinned_artifact(template_path, expected_sha256=str(template_sha256 or ""))
        checks.append(_check(
            "pinned_artifact", True,
            f"pinned YAML {artifact['sha256'][:12]}… is a single read-only request "
            f"{artifact['request']['method']} {artifact['request']['path']}",
        ))
    except MatcherError as exc:
        checks.append(_check("pinned_artifact", False, str(exc)))

    if artifact and document is not None:
        draft_http = document.get("http")
        same_request = bool(
            isinstance(draft_http, list) and draft_http
            and draft_http[0] == artifact["document"].get("http", [])[0]
        )
        checks.append(_check(
            "artifact_matches_draft", same_request,
            "the pinned YAML's HTTP block is the gated draft's HTTP block"
            if same_request else
            "the pinned YAML's HTTP block differs from the gated draft (the binary would run "
            "a request this gate never checked)",
        ))
    elif artifact:
        checks.append(_check(
            "artifact_matches_draft", False,
            "the gated draft document is not readable, so the pinned artifact cannot be compared",
        ))

    if artifact:
        candidate_path = _normalise_path(artifact["request"]["path"])
        allowed = list(profile.get("allowed_paths") or [])
        checks.append(_check(
            "request_allowlist", bool(candidate_path and candidate_path in allowed),
            f"candidate path {candidate_path!r} is already in the run's allowlist"
            if candidate_path and candidate_path in allowed else
            f"candidate path {candidate_path!r} is not in the run's request allowlist {allowed}; "
            "executing it would widen the frozen request scope",
        ))
        method = str(artifact["request"]["method"]).upper()
        checks.append(_check(
            "read_only_method", method in READ_ONLY_METHODS,
            f"method {method} is read-only {READ_ONLY_METHODS}"
            if method in READ_ONLY_METHODS else
            f"method {method!r} is outside the read-only native profile",
        ))
        checks.append(_check(
            "template_identity", str(artifact.get("template_id")) == str(template_id),
            f"template id {artifact.get('template_id')!r} matches the candidate"
            if str(artifact.get("template_id")) == str(template_id) else
            f"pinned template id {artifact.get('template_id')!r} != candidate {template_id!r}",
        ))

    blockers = [f"{item['name']}: {item['reason']}" for item in checks if not item["ok"]]
    if not profile.get("complete"):
        state = STATE_PENDING
    elif blockers:
        state = STATE_REFUSED
    else:
        state = STATE_ADMITTED

    native_action = None
    admission_id = None
    if state == STATE_ADMITTED:
        from runtime.nuclei_runner import build_argv, check_argv_policy

        argv = build_argv(
            binary=Path("/nonexistent/nuclei-admission-preview"),
            target_url=str(profile.get("origin")),
            template_path=Path(artifact["path"]),
            jsonl_out=Path("/nonexistent/admission-preview/nuclei.jsonl"),
            rr_dir=Path("/nonexistent/admission-preview/rr"),
        )
        try:
            policy = check_argv_policy(
                argv,
                template_sha256=artifact["sha256"],
                allowed_origin=str(profile.get("origin")),
            )
            policy_error = None
        except Exception as exc:  # a policy failure must not look like an admission
            policy = None
            policy_error = f"{type(exc).__name__}: {exc}"
        if policy_error:
            checks.append(_check("argv_policy", False, policy_error))
            state = STATE_REFUSED
            blockers = [f"{item['name']}: {item['reason']}" for item in checks if not item["ok"]]
        else:
            checks.append(_check(
                "argv_policy", True,
                "loopback target, explicit -t (pinned hash), no redirect-follow, no proxy/config",
            ))
            admission_id = hashlib.sha256(
                _canonical({
                    "profile": profile.get("sha256"),
                    "template_sha256": artifact["sha256"],
                    "template_id": str(template_id),
                    "cve_id": str(cve_id),
                    "assertion": str((draft or {}).get("match_to_assertion", {}).get("assertion")),
                }).encode("utf-8")
            ).hexdigest()
            native_action = {
                "kind": "nuclei-native",
                "admission_id": admission_id,
                "cve_id": str(cve_id),
                "check_id": (draft or {}).get("check_id"),
                "template_id": str(template_id),
                "template_path": artifact["path"],
                "template_sha256": artifact["sha256"],
                "request": artifact["request"],
                "matchers_condition": artifact["matchers_condition"],
                "needs_body": bool(artifact["needs_body"]),
                "assertion": (draft or {}).get("match_to_assertion", {}).get("assertion"),
                "assertion_kind": (draft or {}).get("match_to_assertion", {}).get("kind"),
                "runner": "subprocess-nuclei",
                "argv_preview": argv,
                "argv_policy": policy,
                "scope_profile_sha256": profile.get("sha256"),
                "attestation_sha256": (
                    hashlib.sha256(
                        _canonical((gate or {}).get("attestation") or {}).encode("utf-8")
                    ).hexdigest() if (gate or {}).get("attestation") else None),
                "validation_scope": ((gate or {}).get("attestation") or {}).get("scope"),
                "evidence_types": ["template", "binary"],
                "executed": False,
            }

    return {
        "state": state,
        "checks": checks,
        "blockers": blockers,
        "profile": profile,
        "admission_id": admission_id,
        "native_action": native_action,
        # D-097 §4: the candidate binding is recorded even when the run has no
        # native scope (the descriptor then stays `pending`).  A later reader must be
        # able to see WHICH draft/template/attestation was refused or admitted.
        "candidate": {
            "cve_id": str(cve_id),
            "check_id": (draft or {}).get("check_id"),
            "template_id": str(template_id) if template_id else None,
            "template_sha256": (artifact.get("sha256") if artifact else None)
                               or (str(template_sha256) if template_sha256 else None),
            "draft_sha256": (draft or {}).get("sha256"),
            "attestation_sha256": (
                hashlib.sha256(_canonical((gate or {}).get("attestation") or {}).encode("utf-8")
                               ).hexdigest() if (gate or {}).get("attestation") else None),
            "validation_scope": ((gate or {}).get("attestation") or {}).get("scope"),
            "claim_kind": (draft or {}).get("match_to_assertion", {}).get("kind"),
        },
        "executed": False,
        "note": (
            "admission is a descriptor, not a run: nothing is executed here. `admitted` means "
            "the candidate YAML/hash/assertion and the run's native scope agree; the caller "
            "still has to hand that exact YAML to the pinned binary."
        ),
    }


def native_action_summary(admission: Optional[dict]) -> dict:
    """A trace-safe summary (no argv paths that do not exist, no secret material)."""
    admission = admission or {}
    action = admission.get("native_action") or {}
    candidate = admission.get("candidate") or {}

    def pick(key):
        value = action.get(key)
        return value if value is not None else candidate.get(key)

    return {
        "state": admission.get("state"),
        "admission_id": admission.get("admission_id"),
        "executed": bool(admission.get("executed", False)),
        "profile_sha256": (admission.get("profile") or {}).get("sha256"),
        "profile_complete": bool((admission.get("profile") or {}).get("complete")),
        "template_id": pick("template_id"),
        "template_sha256": pick("template_sha256"),
        "template_path": pick("template_path"),
        "runner": action.get("runner"),
        "evidence_types": action.get("evidence_types") or [],
        "assertion": action.get("assertion"),
        "request": action.get("request"),
        "claim_kind": action.get("assertion_kind") or candidate.get("claim_kind"),
        # D-097 §4: the trace names the attestation hash, never control bytes.
        "attestation_sha256": pick("attestation_sha256"),
        "validation_scope": pick("validation_scope"),
        "check_id": candidate.get("check_id"),
        "blockers": list(admission.get("blockers") or []),
        "checks": list(admission.get("checks") or []),
    }
