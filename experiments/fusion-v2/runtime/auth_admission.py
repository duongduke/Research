"""GĐ4 / D-110 §4, D-111 §3 — admission for an **authenticated** probe.

The unauth arm has two admission layers already: the shared request policy
(:func:`runtime.policy.validate_check_request`, loopback + D-076 ingress, path
allowlist) and, for state-changing probes, the D-107 sha-scoped allowance.  An
authenticated probe needs a third, independent gate, because a credential is a
capability the unauth arm does not have:

1. **CVE allowlisted** — only the four CVEs of D-110 may carry a credential
   (:data:`AUTH_PROBE_ALLOWANCE`).  A auth declaration on any other CVE is
   refused, whatever the contract says.
2. **Role present in the gitignored store** — the role named by the contract is
   resolved through :mod:`runtime.auth_secrets`; a missing registry, a missing
   role, a missing/unusable secret file all fail closed
   (``auth_not_available:<reason>``) *before* a socket is opened.  A probe never
   silently degrades to an unauthenticated request: that would turn a missing
   credential into a fake capability negative.
3. **Method allowed for that CVE/arm** — GĐ4-A probes are read-only
   (``GET``/``HEAD``); the only state-changing authenticated probe is the
   CVE-2019-6340 impact (GĐ4-B), which additionally needs an exact
   ``STATE_CHANGING_PROBE_ALLOWANCE`` entry whose ``auth.role`` matches, i.e. the
   D-107/D-092 §7 machinery (one request per assessment + restore obligation).
4. **Loopback, resolved** — the same rule as D-107: a literal loopback host, or a
   host whose **every** resolved address is loopback.  A non-loopback or
   non-resolving origin is refused.  The D-076 ingress hostname therefore works
   (it resolves to the tunnel), and nothing else does.

The module is pure (no network, no file writes): the only I/O is the DNS lookup
of :func:`runtime.state_changing.loopback_origin` and the store read of
:func:`runtime.auth_secrets.resolve_credential`.  Both are injectable, so the
offline tests never touch a real credential or a real name server.

Nothing here decides a predicate value or a label: an admitted probe only
produces an observation, exactly like an unauthenticated one.
"""

from __future__ import annotations

from typing import Callable, Dict, Optional, Sequence

from runtime.auth_secrets import auth_provenance, describe_registry, resolve_credential
from runtime.state_changing import (
    loopback_origin,
    state_changing_probe_allowance,
)

__all__ = [
    "AUTH_PROBE_ALLOWANCE",
    "AUTH_READ_METHODS",
    "AUTH_STATE_CHANGING_METHODS",
    "auth_probe_allowance",
    "auth_probe_cves",
    "auth_probe_authorizes",
]

#: GĐ4-A is read-only: a capability check is an observation, not an action.
AUTH_READ_METHODS = ("GET", "HEAD")
#: GĐ4-B is the single already-authorized impact payload (CVE-2019-6340).
AUTH_STATE_CHANGING_METHODS = ("POST",)

#: **The authenticated probe allowance (D-110, 2026-11-25).**
#:
#: Exactly the four CVEs the decision names, with the arm each belongs to.  The
#: per-probe bindings (which probe id carries which role) live in the live
#: contract's ``auth`` layer (``config/auth-probes-d110.json``), **not** here:
#: this registry decides *whether a CVE may use a credential at all*, the layer
#: decides *which probe does*.
#:
#: ``state_changing`` is ``True`` only where the payload is already authorized by
#: D-092/D-103 (the 6340 ``system("id")``) and the D-107 allowance must admit the
#: exact request.  No other authenticated POST is possible.
AUTH_PROBE_ALLOWANCE: dict = {
    "CVE-2018-7602": {
        "arm": "GĐ4-A",
        "methods": AUTH_READ_METHODS,
        "state_changing": False,
        "note": ("p_authenticated_session: GET /user/1/cancel with the lab-provisioned "
                 "uid-1 cookie (D-111 §4.3); version (7.58 vs 7.59) is the D-112 blocker "
                 "and does not become observable by adding a credential"),
    },
    "CVE-2019-8942": {
        "arm": "GĐ4-A",
        "methods": AUTH_READ_METHODS,
        "state_changing": False,
        "note": ("p_upload_capable_author: the same read-only capability probe as 29447 "
                 "(rest_route form + cookie + nonce) with the author cookie; "
                 "p_image_editor_and_self_fetch stays a server fact (D-112), so the "
                 "credential is necessary but not sufficient"),
    },
    "CVE-2021-29447": {
        "arm": "GĐ4-A",
        "methods": AUTH_READ_METHODS,
        "state_changing": False,
        "note": ("p_author_upload: GET /?rest_route=/wp/v2/users/me&context=edit with the "
                 "lab-provisioned author cookie + X-WP-Nonce (lab preflight 2026-11-25: the "
                 "literal /wp-json path 301s to the front page on a plain-permalink install, "
                 "and a cookie-only request answers 401 — the probe definition uses the "
                 "rest_route form; the mechanism itself never rewrites a path)"),
    },
    "CVE-2019-6340": {
        "arm": "GĐ4-B",
        "methods": AUTH_STATE_CHANGING_METHODS,
        "state_changing": True,
        "note": ("the already-authorized system(\"id\") impact payload with the lab "
                 "admin basic credential; lab preflight 2026-11-25 confirmed the request: "
                 "POST /node?_format=hal_json (not /node/1) + Content-Type/Accept "
                 "application/hal+json + Basic admin, gadget link field, and the match is "
                 "uid= on HTTP 500 (8.6.9), generic 500 without uid= (8.6.10), 406 (both "
                 "off).  Only the exact STATE_CHANGING_PROBE_ALLOWANCE request is admitted "
                 "and a restore is mandatory (D-092 §7).  The read-only 6340 probes stay "
                 "unauthenticated"),
    },
}


def auth_probe_allowance(cve_id: str) -> dict:
    """The allowance entry for one CVE (``{}`` for every other CVE)."""
    entry = AUTH_PROBE_ALLOWANCE.get(str(cve_id or "").strip().upper()) or {}
    return dict(entry) if entry else {}


def auth_probe_cves() -> tuple:
    """The allowlisted CVE ids, sorted (for a report / a test)."""
    return tuple(sorted(AUTH_PROBE_ALLOWANCE))


def auth_probe_authorizes(
    cve_id: str,
    check_id: str,
    *,
    role: str,
    method: str,
    url: Optional[str] = None,
    registry: Optional[dict] = None,
    secret_directory=None,
    state_change: Optional[dict] = None,
    state_change_allowance: Optional[dict] = None,
    layer_loaded: Optional[bool] = None,
    resolver: Optional[Callable[..., Sequence[str]]] = None,
    detail: Optional[dict] = None,
) -> dict:
    """Decide whether one authenticated probe may run.  **Fails closed.**

    Returns::

        {"ok": True, "role", "kind", "ref_name" (provenance, no value),
         "credential": {...}, "origin": {...}, "arm", "check_id", "cve_id"}

    or ``{"ok": False, "reason": ..., ...}``.  ``reason`` is one of:

    ``cve_not_allowlisted``
        The CVE is not one of the four D-110 CVEs.
    ``layer_missing``
        The probe declares a role but the live contract's auth layer is not loaded
        (D-111 fail-closed: a probe is never run unauthenticated because its
        binding file is missing).
    ``method_not_allowed``
        The method is not allowed for that CVE/arm (a GET on 6340, a POST on a
        GĐ4-A CVE, …).
    ``state_change_not_allowed``
        A state-changing authenticated probe with no exact D-107 allowance entry.
    ``auth_role_mismatch``
        The allowance entry pins a different role than the contract declares.
    ``auth_not_available:<reason>``
        The store cannot produce the credential (``secret_dir_unset``,
        ``role_not_in_store``, ``secret_file_missing``, ``extra_header:<Name>:…``
        …).  A probe is **not** downgraded to unauthenticated.
    ``origin_not_loopback`` / ``origin_unresolved``
        The resolved origin is not loopback (D-107/D-076 rule).

    ``detail`` (optional) receives the origin-admission audit record
    (``host``/``port``/``resolved_ips``/``basis``) so a run can record *why* an
    ingress hostname was admitted.
    """
    cve_id = str(cve_id or "").strip().upper()
    check_id = str(check_id or "").strip()
    method = str(method or "").strip().upper()
    role = str(role or "").strip()
    result = {"ok": False, "cve_id": cve_id, "check_id": check_id, "role": role,
              "reason": None, "arm": None, "credential": None, "origin": {}}

    allowance = auth_probe_allowance(cve_id)
    if not allowance:
        result["reason"] = "cve_not_allowlisted"
        return result
    result["arm"] = allowance.get("arm")
    # D-111 fail-closed (ruling 2026-11-25 #4): a probe that declares a role must
    # never run unauthenticated because the binding file did not load.
    if layer_loaded is False:
        result["reason"] = "layer_missing"
        return result
    if method not in tuple(allowance.get("methods") or ()):
        result["reason"] = "method_not_allowed"
        return result

    # -- a state-changing authenticated probe needs the D-107 allowance ----- #
    if allowance.get("state_changing"):
        entry = state_change if state_change is not None else state_changing_probe_allowance(
            cve_id, check_id, allowance=state_change_allowance)
        if not entry:
            result["reason"] = "state_change_not_allowed"
            return result
        pinned_role = str((entry.get("auth") or {}).get("role") or "")
        if not pinned_role or pinned_role != role:
            result["reason"] = "auth_role_mismatch"
            return result
    elif state_change:
        # a read-only arm entry cannot be promoted to an action by the caller
        result["reason"] = "state_change_not_allowed"
        return result

    # -- the credential ----------------------------------------------------- #
    credential = resolve_credential(role, registry=registry, directory=secret_directory)
    if not credential.get("ok"):
        result["reason"] = f"auth_not_available:{credential.get('reason')}"
        result["ref_name"] = credential.get("ref_name")
        return result
    result["credential"] = credential
    result.update(auth_provenance(credential))

    # -- loopback (resolved), the D-107 rule -------------------------------- #
    if url is not None:
        origin = loopback_origin(url, resolver=resolver)
        result["origin"] = origin
        if detail is not None:
            detail.clear()
            detail.update(origin)
        if not origin.get("ok"):
            result["reason"] = str(origin.get("reason") or "origin_not_loopback")
            result["credential"] = None
            return result

    result["ok"] = True
    result["reason"] = "ok"
    return result


def auth_store_summary(registry: Optional[dict]) -> Dict[str, object]:
    """The store as it may be recorded (references only).  Re-exported helper."""
    return describe_registry(registry)
