"""GĐ4-B / D-110 §3, D-111 §4 — runtime credential injection for a nuclei template.

The 6340 impact runs through the **nuclei** path, not the live HTTP adapter: the
catalog schedules a derived, sha-pinned template and ``SubprocessNucleiRunner``
executes it.  The credential therefore has to be attached **at dispatch time**,
and it must never be written into the template file (a template is a committed,
hash-pinned artifact; a secret inside it would be a secret in the repository).

The only mechanism the runner already permits is nuclei's own ``-H/--header``
flag: the runner's argv policy **refuses** ``-config``/``-proxy`` outright
("the runner must not take an egress/proxy configuration"), so a config file is
not a legal route.  ``-H`` is therefore built here, from the same gitignored
store the live adapter uses:

* one entry per ``(cve_id, template_sha256)`` — the D-103/D-109 sha-scoped pattern.
  Editing the template changes its sha and the injection stops applying, so the
  authorization is bound to the exact artifact that was reviewed;
* the entry names a **role** and the exact header names it may inject; a header
  name outside that set is refused, so an artifact cannot ask for an arbitrary
  header;
* the value is read from the store at dispatch time and appears **only** in the
  argv handed to the subprocess.  The argv recorded in the finding / provenance
  is redacted first (:func:`redact_argv`), because that record is model-visible;
* if the entry is allowlisted but the credential cannot be resolved (store
  unset, role missing, file missing), the dispatch **fails closed** — the impact
  is never executed unauthenticated, which would turn a missing credential into a
  no-match.

The allowance is data only; it is not a permission to execute anything by itself
(the catalog sha pin + the pinned-stock gate still decide that).
"""

from __future__ import annotations

from typing import Iterable, List, Optional, Sequence, Tuple

from runtime.auth_secrets import auth_provenance, resolve_credential

__all__ = [
    "AUTH_TEMPLATE_HEADER_ALLOWANCE",
    "AUTH_ARGV_HEADER_ALLOWED",
    "auth_template_allowance",
    "resolve_template_auth",
    "header_argv",
    "redact_argv",
    "REDACTION_MARKER",
]

#: The marker a redacted credential value becomes in a recorded argv.
REDACTION_MARKER = "<redacted:D110>"

#: **The GĐ4-B runtime-header allowance** (D-111 §4, lab preflight 2026-11-25).
#:
#: Keyed by CVE and then by the **exact template sha256** the catalog pins.  Only
#: this one artifact may receive a credential header at dispatch time; no other
#: template, and no other payload, inherits it.  ``headers`` is the complete set
#: of names the injection may add (one, today).
AUTH_TEMPLATE_HEADER_ALLOWANCE: dict = {
    "CVE-2019-6340": {
        # the corrected derived artifact (`/node?_format=hal_json`, matcher
        # `uid=` on 500, sha 520cca13…): the D-109 shape (8533a2d9…) never ran, so
        # its sha is deliberately NOT listed — an old artifact gets no credential.
        "520cca139e491aa6b388252c6071df17538255ae2f513d75850be25e9d8b5105": {
            "role": "drupal_admin_basic",
            "headers": ("Authorization",),
            "note": (
                "GĐ4-B: the one already-authorized system(\"id\") impact payload.  The "
                "request needs HTTP basic admin (D-015 access model), so the credential "
                "is attached with -H at dispatch time; the template file carries no "
                "Authorization header.  Loopback only, one request, no shell."
            ),
        },
        # D-114: the SAME authorised impact through the JSON:API delivery path
        # (`/jsonapi/node/article`, matcher `uid=` on 500, sha 7d758af7…).  A
        # separate, exact sha entry — the HAL artifact's allowance never widens to
        # another file, and this one never widens to the HAL artifact.
        "7d758af727e3491d7a094dc8aac0b1ccc0551cd469e6611584e794dc4e08207a": {
            "role": "drupal_admin_basic",
            "headers": ("Authorization",),
            "note": (
                "D-114: the JSON:API delivery path of the same already-authorized "
                "system(\"id\") impact.  The content-creation route needs an "
                "authenticated creator (D-015), so the credential is attached with -H "
                "at dispatch time; the template file carries no Authorization header. "
                "Loopback only, one request, no shell.  The JSON:API 500 body echoes "
                "the request, so the runtime scrubs the resolved credential values "
                "from the excerpt/JSONL/rr dumps before reading or hashing them."
            ),
        },
    },
}

#: Every header name the injection registry may ever add.  The argv policy checks
#: this set, so a template can never smuggle an arbitrary `-H`.
AUTH_ARGV_HEADER_ALLOWED = frozenset({"Authorization", "Proxy-Authorization"})


def auth_template_allowance(cve_id: str, template_sha256: str) -> dict:
    """The allowance entry for one ``(cve, template sha)`` pair, or ``{}``."""
    per_cve = AUTH_TEMPLATE_HEADER_ALLOWANCE.get(str(cve_id or "").strip().upper()) or {}
    entry = per_cve.get(str(template_sha256 or "").strip().lower()) or {}
    return dict(entry) if entry else {}


def resolve_template_auth(
    cve_id: str,
    template_sha256: str,
    *,
    registry: Optional[dict] = None,
    secret_directory=None,
) -> dict:
    """Decide whether this artifact gets a credential, and build its argv headers.

    Returns::

        {"ok": True, "injected": False, "headers": [], "provenance": {...}}

    for an artifact that is **not** allowlisted (the normal case: nothing changes),
    or::

        {"ok": True, "injected": True, "headers": [{"name", "value"}],
         "provenance": {"cve_id", "template_sha256", "role", "kind", "ref_name",
                        "header_names", "values_recorded": False}}

    for an allowlisted artifact whose credential resolved.  An allowlisted
    artifact whose credential cannot be resolved returns
    ``{"ok": False, "reason": "auth_not_available:<reason>", ...}`` — the caller
    must refuse to dispatch.
    """
    cve = str(cve_id or "").strip().upper()
    sha = str(template_sha256 or "").strip().lower()
    entry = auth_template_allowance(cve, sha)
    base = {
        "ok": True,
        "injected": False,
        "cve_id": cve,
        "template_sha256": sha,
        "headers": [],
        "provenance": {"cve_id": cve, "template_sha256": sha, "injected": False,
                       "values_recorded": False},
    }
    if not entry:
        return base
    role = str(entry.get("role") or "")
    allowed = {str(name) for name in (entry.get("headers") or ())}
    if not role or not allowed:
        return {**base, "ok": False, "reason": "auth_not_available:allowance_invalid",
                "provenance": {**base["provenance"], "injected": True,
                               "reason": "allowance_invalid"}}
    credential = resolve_credential(role, registry=registry, directory=secret_directory)
    if not credential.get("ok"):
        return {**base, "ok": False,
                "reason": f"auth_not_available:{credential.get('reason')}",
                "provenance": {**base["provenance"], "injected": True, "role": role,
                               "reason": credential.get("reason")}}
    headers = []
    for pair in credential.get("headers") or []:
        name = str(pair.get("name") or "")
        if name not in allowed:
            return {**base, "ok": False,
                    "reason": "auth_not_available:header_not_allowed",
                    "provenance": {**base["provenance"], "injected": True, "role": role,
                                   "reason": "header_not_allowed"}}
        headers.append({"name": name, "value": str(pair.get("value") or "")})
    provenance = {
        "cve_id": cve,
        "template_sha256": sha,
        "injected": True,
        "role": role,
        "header_names": [item["name"] for item in headers],
        "values_recorded": False,
        **auth_provenance(credential),
    }
    return {"ok": True, "injected": bool(headers), "cve_id": cve,
            "template_sha256": sha, "headers": headers, "provenance": provenance,
            #: the concrete values the caller must scrub from every artifact it
            #: writes (a PHP/Drupal error trace can echo the basic password
            #: independently of the Authorization token).  Never recorded.
            "redaction_values": list(credential.get("redaction_values") or [])}


def header_argv(headers: Iterable[dict]) -> List[str]:
    """``["-H", "Name: value", ...]`` for the resolved credential headers."""
    argv: List[str] = []
    for entry in headers or []:
        name = str(entry.get("name") or "")
        value = str(entry.get("value") or "")
        if not name or not value:
            raise ValueError("a credential header needs a name and a value")
        if "\r" in value or "\n" in value:
            raise ValueError(f"credential header {name!r} value has a control character")
        argv.extend(["-H", f"{name}: {value}"])
    return argv


def secret_values(headers: Iterable[dict]) -> List[str]:
    """The values an argv redaction must remove (never logged, never recorded)."""
    return [str(entry.get("value") or "") for entry in headers or [] if entry.get("value")]


def redact_argv(argv: Sequence[str], *, values: Optional[Iterable[str]] = None) -> Tuple[List[str], int]:
    """A copy of ``argv`` with every credential value replaced.

    The name is kept (``Authorization: <redacted:D110>``) so the recorded argv is
    still auditable — what header was sent, never what it contained.  Returns
    ``(argv, n_replacements)``.
    """
    secrets = sorted((str(v) for v in (values or []) if v), key=len, reverse=True)
    out: List[str] = []
    hits = 0
    for item in argv or []:
        text = str(item)
        for value in secrets:
            if value in text:
                text = text.replace(value, REDACTION_MARKER)
                hits += 1
        out.append(text)
    return out, hits
