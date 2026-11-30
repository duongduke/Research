"""Live-execution gate for a template candidate (D-082 §3).

Two different decisions live here, and they must not be confused:

* **fixture execution** — may a gate-passed draft be replayed against stored
  captures inside this assessment?  (contracted by ``template_draft.gate_draft``
  plus the transport rule in ``nuclei_catalog``);
* **live execution** — may this candidate be handed to the pinned ``nuclei``
  binary against a real target?  (:func:`gate_execution`, this module).

The gate is **offline**: it validates the template, the effective request, the
origin, the authentication scope, the matcher, the ``match -> assertion``
mapping, the positive/control captures and the argv policy.  It can approve a
candidate as *eligible*, but it can never grant execution authority by itself:
``live_scope_approved`` is a caller-supplied decision (D-049/D-074 lab scope),
and until it is True ``live_authorized`` stays False with an explicit blocker.

Anything outside the agreed scope — a state-changing request, a credential, a
payload/CGI/RCE probe, or a template whose assertion is not a current mapping
condition (i.e. it would require editing the mapping) — is recorded as
``pending`` with the exact point that exceeds the scope.

**Two gate paths, kept apart (D-091 §3 / D-092).**  The ``kind`` argument selects
which one runs, and neither one accepts the other's artifact shape:

* ``kind="draft"`` — a **model-generated** candidate.  It goes through the draft
  gate (``runtime.nuclei_matchers.validate_http_artifact``: exactly one ``http``
  block, exactly one read-only ``GET``/``HEAD`` request, no ``raw``/``flow``) *and*
  the pinned-draft comparison (:func:`_pinned_artifact_check`).
* ``kind="approved"`` (any non-draft kind) — a **hash-pinned upstream** template
  from the D-049/D-050 authorization.  It goes through the pinned-stock gate
  (:func:`_pinned_stock_artifact_check` →
  ``runtime.nuclei_matchers.load_pinned_stock_artifact``), which accepts multiple
  blocks / multiple requests / ``flow`` / ``POST``-``PUT`` and still refuses
  ``unsafe``, ``payloads``, redirect options, every CGI/``/bin/sh`` request and
  (D-103) every request header carrying a ``php://`` wrapper — except the one
  sha-scoped CVE-2023-6553 impact artifact whose chain runs a single ``id``.

Both paths then apply the same argv policy, the same shared native-origin rule
(:func:`runtime.policy.is_allowed_native_origin`: loopback **or** the gated
``*.lab.test:18080`` ingress allowlist) and the same caller-supplied live scope.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional

__all__ = [
    "EVIDENCE_TEMPLATE",
    "EVIDENCE_DERIVED_PROBE",
    "EVIDENCE_FIXTURE",
    "EVIDENCE_BINARY",
    "EVIDENCE_TYPES",
    "LIVE_SCOPE_BLOCKER",
    "gate_execution",
    "evidence_type_for_runner",
]

#: The four evidence kinds the D-082 trace keeps apart.
EVIDENCE_TEMPLATE = "template"            #: model-authored template artefact
EVIDENCE_DERIVED_PROBE = "derived-probe"  #: HTTP probe derived from the template
EVIDENCE_FIXTURE = "fixture"              #: stored capture replay
EVIDENCE_BINARY = "binary"                #: the real nuclei binary
EVIDENCE_TYPES = (EVIDENCE_TEMPLATE, EVIDENCE_DERIVED_PROBE, EVIDENCE_FIXTURE, EVIDENCE_BINARY)

LIVE_SCOPE_BLOCKER = (
    "offline gate only: a live nuclei binary run needs an approved lab-scope decision "
    "(D-049/D-074) and an explicit invocation; this assessment does not grant it"
)

#: Gate checks whose failure means the candidate is outside the agreed scope.
OUT_OF_SCOPE_CHECKS = ("request_read_only", "auth_scope", "assertion_mapping",
                       "request_allowlist")


def _check(name: str, ok: bool, reason: str) -> dict:
    return {"name": name, "ok": bool(ok), "reason": reason}


def evidence_type_for_runner(runner: Optional[str], *, check_id: str = "") -> str:
    """Map an execution surface to its evidence kind (last, most specific wins).

    ``draft_*`` checks always carry a model-authored template (``template``),
    and the same run may also add ``derived-probe`` (executed over HTTP).  The
    caller keeps the full ordered list; this returns the primary kind.
    """
    runner = str(runner or "")
    if runner == "subprocess-nuclei":
        return EVIDENCE_BINARY
    if runner == "http-adapter" or str(check_id).startswith("draft_"):
        return EVIDENCE_DERIVED_PROBE
    if runner == "fixture-nuclei":
        return EVIDENCE_FIXTURE
    return EVIDENCE_FIXTURE if runner else ""


def _argv_check(*, template_path: Optional[Path], template_sha256: Optional[str],
                template_id: Optional[str], target_url: Optional[str],
                repo_root: Path) -> dict:
    """Validate the exact argv policy the live runner would enforce (no execution)."""
    from runtime.nuclei_runner import (
        NucleiPolicyError,
        build_argv,
        check_argv_policy,
    )

    if not template_path:
        return _check(
            "request_policy", False,
            "no nuclei template artefact was produced for this candidate, so no argv can be built",
        )
    path = Path(template_path)
    if not path.is_absolute():
        path = Path(repo_root) / path
    if not path.is_file():
        return _check("request_policy", False, f"template file not found: {path}")
    if not target_url:
        return _check("request_policy", False, "no target origin was supplied for the argv policy")
    try:
        # Reuse the real runner's argv builder so the gate and the runner cannot
        # drift; nothing is executed (build_argv is pure).
        argv = build_argv(
            binary=Path("/nonexistent/nuclei-not-executed"),
            target_url=target_url,
            template_path=path,
            jsonl_out=Path("/nonexistent/nuclei.jsonl"),
            rr_dir=Path("/nonexistent/rr"),
        )
        policy = check_argv_policy(
            argv,
            template_sha256=template_sha256 or "",
            verify_template=bool(template_sha256),
            allowed_origin=target_url,
        )
    except NucleiPolicyError as exc:
        return _check("request_policy", False, f"argv policy rejects this candidate: {exc}")
    except Exception as exc:  # never let a gate bug look like approval
        return _check("request_policy", False,
                      f"argv policy could not be evaluated: {type(exc).__name__}: {exc}")
    return _check(
        "request_policy", True,
        "loopback target, explicit -t template, no redirect-follow, no proxy/config: "
        f"origin={policy['target_origin']}, template={Path(policy['templates'][0]['path']).name}",
    )


def _draft_checks(draft_result: dict, *, cve_id: str, knowledge, case_view,
                  repo_root: Path) -> List[dict]:
    """Schema/scope/matcher/mapping/fixture checks for a model-authored draft."""
    from runtime.template_draft import evaluate_draft_for_plan

    draft_result = draft_result or {}
    gate = draft_result.get("gate") or {}
    if gate.get("checks"):
        return list(gate["checks"])
    path = draft_result.get("path")
    if not path:
        written = (draft_result.get("written") or {}).get("draft") or {}
        path = written.get("path")
    if path:
        candidate = Path(str(path))
        if not candidate.is_absolute():
            candidate = Path(repo_root) / candidate
        if candidate.is_file():
            evaluated = evaluate_draft_for_plan(
                candidate,
                cve_id=str(cve_id or draft_result.get("cve_id") or ""),
                knowledge=knowledge,
                case_view=case_view,
                repo_root=repo_root,
            )
            gate = evaluated.get("gate") or {}
            if gate.get("checks"):
                return list(gate["checks"])
            return [_check("yaml_schema", False,
                           "; ".join(gate.get("reasons") or ["draft gate produced no checks"]))]
        return [_check("yaml_schema", False, f"draft artefact not found: {candidate}")]
    return [_check("yaml_schema", False, "no draft document was produced")]


def _pinned_artifact_check(*, draft_result: dict, template_path: Optional[Path],
                           template_sha256: Optional[str], template_id: Optional[str],
                           repo_root: Path) -> dict:
    """Verify the YAML that ``-t`` would name, not the declared request (F1).

    D-082 F1: the gate used to check the draft's in-memory ``http[0]`` while the
    binary received a separately written projection.  Here the pinned file is read,
    its sha256 compared with the pin, its shape re-validated (one HTTP block, one
    read-only request, no un-gated option) and its HTTP block compared with the gated
    draft document.  A draft that passes while the pinned artifact says something
    else therefore cannot reach the runner.
    """
    from runtime.nuclei_matchers import MatcherError, load_pinned_artifact

    try:
        artifact = load_pinned_artifact(template_path, expected_sha256=str(template_sha256 or ""))
    except MatcherError as exc:
        return _check("pinned_template", False, str(exc))

    if template_id and str(artifact.get("template_id")) != str(template_id):
        return _check(
            "pinned_template", False,
            f"pinned template id {artifact.get('template_id')!r} != candidate id {template_id!r}",
        )

    draft_path = (draft_result or {}).get("path")
    if not draft_path:
        # ``draft_template``'s own result nests the artifact under ``written``.
        draft_path = (((draft_result or {}).get("written") or {}).get("draft") or {}).get("path")
    if not draft_path:
        return _check(
            "pinned_template", False,
            "the gated draft artifact is not named, so the pinned YAML cannot be compared with it",
        )
    candidate = Path(str(draft_path))
    if not candidate.is_absolute():
        candidate = Path(repo_root) / candidate
    if not candidate.is_file():
        return _check("pinned_template", False, f"gated draft artifact not found: {candidate}")
    try:
        from runtime.template_draft import load_draft

        document = load_draft(candidate)["document"]
    except Exception as exc:  # unreadable draft = failed check, never an approval
        return _check("pinned_template", False, f"gated draft artifact is not readable: {exc}")
    draft_http = document.get("http")
    same = bool(
        isinstance(draft_http, list) and draft_http
        and draft_http[0] == artifact["document"].get("http", [])[0]
    )
    if not same:
        return _check(
            "pinned_template", False,
            "the pinned YAML's HTTP block differs from the gated draft (the binary would run a "
            "request this gate never checked)",
        )
    return _check(
        "pinned_template", True,
        f"pinned YAML {artifact['sha256'][:12]}… is the gated draft's single request "
        f"{artifact['request']['method']} {artifact['request']['path']} "
        f"({len(artifact['matchers'])} matcher(s), matchers-condition="
        f"{artifact['matchers_condition']})",
    )


def _pinned_stock_artifact_check(*, template_path: Optional[Path],
                                 template_sha256: Optional[str], cve_id: str,
                                 template_id: Optional[str],
                                 repo_root: Path) -> dict:
    """Gate the YAML a **hash-pinned upstream** template hands to ``-t`` (D-091 §3).

    This is the pinned-stock path, and it deliberately does **not** reuse the draft
    gate (:func:`runtime.nuclei_matchers.validate_http_artifact`): the authorized
    stock templates are multi-block / multi-request / ``flow`` / ``POST`` documents
    and the draft gate refuses them by design.  What it does check:

    * the file's sha256 equals the per-CVE pin (:func:`load_pinned_stock_artifact`);
    * the document's ``id`` is the CVE it is pinned for (a stock template cannot be
      re-used across CVEs) and carries no ``rq_c1`` (never a model draft);
    * no ``unsafe``/``payloads``/``redirects``/``host-redirects``/``max-redirects``/
      ``attack``/``fuzzing`` option, no ``/cgi-bin/`` or ``/bin/sh`` request, no
      credential header, a method in the pinned set;
    * every request is enumerated and recorded so nothing runs un-gated.
    """
    from runtime.nuclei_matchers import PinnedStockGateError, load_pinned_stock_artifact

    path = Path(template_path) if template_path else None
    if path is not None and not path.is_absolute():
        path = Path(repo_root) / path
    if path is None or not path.is_file():
        return _check("pinned_stock_template", False,
                      f"pinned stock template not found: {path}")
    try:
        artifact = load_pinned_stock_artifact(
            path, expected_sha256=str(template_sha256 or ""), cve_id=cve_id,
        )
    except PinnedStockGateError as exc:
        return _check("pinned_stock_template", False, str(exc))
    except Exception as exc:  # never let a gate bug look like approval
        return _check("pinned_stock_template", False,
                      f"pinned stock template could not be gated: {type(exc).__name__}: {exc}")
    if template_id and str(artifact.get("template_id")) != str(template_id):
        return _check(
            "pinned_stock_template", False,
            f"pinned template id {artifact.get('template_id')!r} != candidate id {template_id!r}",
        )
    requests = artifact.get("requests") or []
    request_list = ", ".join(
        "{} {}".format(item["method"], item["path"]) for item in requests
    )
    traversal_reads = artifact.get("traversal_reads") or []
    traversal_note = (
        f", traversal read authorised by the sha-scoped allowance {traversal_reads}"
        if traversal_reads else ", no CGI/shell request"
    )
    filter_chain = artifact.get("filter_chain") or None
    filter_chain_note = (
        ", filter-chain code execution authorised by the sha-scoped allowance "
        f"({filter_chain.get('command')}, state_changing={filter_chain.get('state_changing')})"
        if filter_chain else ", no php:// wrapper request"
    )
    flow_text = (
        ", flow " + str(artifact["flow"]["flow"]) if artifact.get("flow") else ""
    )
    return _check(
        "pinned_stock_template", True,
        (f"pinned stock template {artifact['sha256'][:12]}… ({artifact['template_id']}): "
         f"{artifact['n_blocks']} block(s), {artifact['n_requests']} request(s) "
         f"[{request_list}]" + flow_text
         + ", no unsafe/payloads/redirects option" + traversal_note + filter_chain_note),
    )


def gate_execution(
    *,
    kind: str,
    cve_id: str,
    transport: str,
    target_url: Optional[str] = None,
    draft_result: Optional[dict] = None,
    template_path: Optional[Path] = None,
    template_sha256: Optional[str] = None,
    template_id: Optional[str] = None,
    knowledge=None,
    case_view: Optional[dict] = None,
    repo_root: Path = Path("."),
    live_scope_approved: bool = False,
    approved_template_path: Optional[Path] = None,
    approved_template_sha256: Optional[str] = None,
    request_path: Optional[str] = None,
    allowed_paths: Optional[List[str]] = None,
) -> dict:
    """Decide whether a candidate is *eligible* for the native nuclei runner.

    Returns ``{"verdict", "checks", "blockers", "out_of_scope", "live_authorized",
    "template_origin", "evidence_types", "template"}``.  ``verdict="approved"``
    means the template passed every offline check; it does **not** mean the binary
    may run (that needs ``live_scope_approved`` and an actual invocation).

    ``kind="draft"`` applies the **draft** gate; any other kind applies the
    **pinned-stock** gate (D-091 §3).  The two are separate on purpose: the
    pinned-stock path is only reachable by a caller that already holds the
    per-CVE template pin (``approved_template_sha256``), and it never relaxes the
    draft surface.
    """
    checks: List[dict] = []
    out_of_scope: List[str] = []
    if kind == "draft":
        checks.extend(_draft_checks(draft_result or {}, cve_id=cve_id, knowledge=knowledge,
                                    case_view=case_view, repo_root=repo_root))
        checks.append(_pinned_artifact_check(
            draft_result=draft_result or {},
            template_path=template_path,
            template_sha256=template_sha256,
            template_id=template_id,
            repo_root=repo_root,
        ))
        template_origin = "model"
    else:
        template_origin = "pinned"
        path = Path(approved_template_path) if approved_template_path else None
        if not path or not path.is_file():
            checks.append(_check("template_pin", False, "approved template file is missing"))
        else:
            import hashlib

            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            expected = approved_template_sha256 or ""
            checks.append(_check(
                "template_pin", bool(expected) and actual == expected,
                (f"pinned template sha256 matches ({actual[:12]}…)" if expected and actual == expected
                 else f"template sha256 {actual[:12]}… does not match the pin {expected[:12] or '<none>'}…"),
            ))
        template_path = path or template_path
        template_sha256 = approved_template_sha256 or template_sha256
        # D-091 §3: the pinned-stock gate — NOT the draft gate — validates a
        # hash-pinned upstream template (multi-block / raw / flow / POST).  It also
        # re-checks that the artifact belongs to this CVE and records every request.
        checks.append(_pinned_stock_artifact_check(
            template_path=template_path,
            template_sha256=template_sha256,
            cve_id=cve_id,
            template_id=template_id,
            repo_root=repo_root,
        ))

    checks.append(_argv_check(
        template_path=template_path,
        template_sha256=template_sha256,
        template_id=template_id,
        target_url=target_url,
        repo_root=repo_root,
    ))

    if kind == "draft" and request_path is not None and allowed_paths is not None:
        raw_path = str(request_path).replace("{{BaseURL}}", "") or "/"
        candidate_path = raw_path.split("?", 1)[0] or "/"
        allowed = {str(item).split("?", 1)[0] or "/" for item in (allowed_paths or [])}
        if not allowed:
            checks.append(_check(
                "request_allowlist", False,
                "the run has no request allowlist, so a new draft path cannot be authorised",
            ))
        else:
            checks.append(_check(
                "request_allowlist", candidate_path in allowed,
                (f"draft path {candidate_path!r} is already in the run's request allowlist"
                 if candidate_path in allowed else
                 f"draft path {candidate_path!r} is not in the run's request allowlist "
                 f"{sorted(allowed)}; executing it would widen the frozen request scope"),
            ))

    if str(transport or "").strip().lower() != "http":
        checks.append(_check(
            "target_origin", True,
            f"transport={transport!r}: no live target is contacted by this run",
        ))
    else:
        from runtime.policy import is_allowed_native_origin, native_origin_reason, origin_of

        allowed = is_allowed_native_origin(str(target_url or ""))
        reason = native_origin_reason(str(target_url or ""))
        target_label = origin_of(str(target_url or "")) or str(target_url or "<none>")
        checks.append(_check(
            "target_origin", allowed,
            (f"{reason} native origin {origin_of(target_url)}" if allowed else
             f"target {target_label} is not a loopback lab origin and is not in the gated "
             "ingress allowlist; a native scan is not authorised here"),
        ))

    checks.append(_check(
        "live_scope", bool(live_scope_approved),
        ("live scope explicitly approved by the caller" if live_scope_approved else LIVE_SCOPE_BLOCKER),
    ))

    for item in checks:
        if item["ok"]:
            continue
        if item["name"] in OUT_OF_SCOPE_CHECKS:
            out_of_scope.append(f"{item['name']}: {item['reason']}")
        elif item["name"] in ("yaml_schema", "cve_product", "matcher_read_only"):
            out_of_scope.append(f"{item['name']}: {item['reason']}")

    blockers = [f"{item['name']}: {item['reason']}" for item in checks if not item["ok"]]
    verdict = "approved" if not blockers else "pending"
    live_authorized = bool(verdict == "approved" and live_scope_approved
                           and str(transport or "").strip().lower() == "http")
    evidence: List[str] = []
    if template_origin == "model":
        evidence.append(EVIDENCE_TEMPLATE)
        evidence.append(EVIDENCE_DERIVED_PROBE)
    evidence.append(EVIDENCE_FIXTURE if str(transport or "").lower() != "http" else EVIDENCE_BINARY)
    return {
        "kind": kind,
        "cve_id": cve_id,
        "verdict": verdict,
        "checks": checks,
        "blockers": blockers,
        "out_of_scope": out_of_scope,
        "live_authorized": live_authorized,
        "live_scope_approved": bool(live_scope_approved),
        "template_origin": template_origin,
        "evidence_types": evidence,
        "template": {
            "path": str(template_path) if template_path else None,
            "sha256": template_sha256,
            "id": template_id,
        },
        "note": (
            "gate offline: `approved` = eligible template; a live binary run still needs an "
            "explicitly approved lab scope and an invocation. Nothing in this record is evidence "
            "about the target."
        ),
    }
