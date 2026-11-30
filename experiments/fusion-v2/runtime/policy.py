"""Scope policy and secret redaction — pure functions (skeleton spec §5).

Nothing here performs I/O or network access.  The same functions are intended
for the live phase, so the semantics are implemented for real:

* the **origin** and the **normalised path** are checked *before* a request is
  made;
* a redirect is checked hop by hop: the ``Location`` target is validated before
  it is followed, so an allowed final URL does not excuse a disallowed hop;
* ``redact`` removes ``Authorization``/``Bearer``/``*API_KEY*``/secret values
  from any text (provider messages, logs, errors).
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
from typing import Iterable, List, Optional, Tuple
from urllib.parse import unquote, urljoin, urlsplit

__all__ = [
    "redact",
    "redact_obj",
    "looks_like_secret",
    "origin_of",
    "validate_request",
    "validate_check_request",
    "wire_body",
    "validate_redirect",
    "validate_redirect_chain",
    "normalise_path",
    "ingress_origin_allowlist",
    "is_allowed_native_origin",
    "native_origin_reason",
    "ALLOWED_CHECK_METHODS",
    "FORBIDDEN_CHECK_HEADERS",
    "INGRESS_ORIGIN_ENV",
    "INGRESS_PORT_RANGE",
    "TEMPLATE_TRAVERSAL_ALLOWANCE",
    "traversal_allowance_for_template",
    "traversal_allowance_hit",
    "TEMPLATE_FILTER_CHAIN_ALLOWANCE",
    "filter_chain_allowance_for_template",
    "filter_chain_allowance_hit",
    "READ_ONLY_CONDITION_ALLOWANCE",
    "read_only_condition_allowance",
    "read_only_condition_paths",
    "read_only_condition_authorizes",
]

_DEFAULT_PORTS = {"http": 80, "https": 443}

#: **The narrow, sha-scoped traversal allowance (D-093 §D5, native smoke 2026-11-16).**
#:
#: A path that decodes to ``..`` is refused by :func:`normalise_path` for every
#: caller, which is the correct default: a scanner must not walk out of the origin
#: it was pointed at.  CVE-2021-41773 is the measured exception — the whole
#: vulnerability *is* the Apache 2.4.49 alias-traversal, and the authorized
#: artifact reads ``/etc/passwd`` through it (a read-only LFI, no ``/bin/sh``, no
#: CGI execution).  The allowance is keyed by the **template sha256** and lists the
#: exact raw request paths, so:
#:
#: * editing the template changes its sha and the allowance stops applying;
#: * a different path (another depth, another encoding, another target file) is
#:   still refused, even for the same template;
#: * the request policy and the argv-level gate read the same registry, so the
#:   catalog, the gate and the runner cannot disagree about this one request.
TEMPLATE_TRAVERSAL_ALLOWANCE: dict = {
    # CVE-2021-41773 derived LFI-only artifact (D-091/D-092/D-093).
    "9c85e38af6e811bf64f4be930804820ee0890d64538845089babd7b94a6943bc": {
        "template_id": "CVE-2021-41773",
        "template_origin": "derived",
        "paths": ("/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd",),
        "note": (
            "the exact V12 GET (depth 4) that reads /etc/passwd through the Apache "
            "2.4.49 alias-traversal: a read-only file read, no /bin/sh, no CGI "
            "execution; measured 200 + root: direct, 400 through the ingress "
            "(correctly-attributed ingress limit)"
        ),
    },
}


def traversal_allowance_for_template(template_sha256: str) -> dict:
    """``{"paths": (...), "note": ...}`` for one hash-pinned template, or ``{}``."""
    key = str(template_sha256 or "").strip().lower()
    entry = TEMPLATE_TRAVERSAL_ALLOWANCE.get(key) or {}
    return dict(entry) if entry else {}


def traversal_allowance_hit(path: str, allowance: Iterable[str]) -> Optional[str]:
    """The allowance entry that authorises this **raw** path, or ``None``.

    The comparison is exact on the raw, still-percent-encoded path: an allowance
    entry authorises one literal request, never a whole family of traversals.
    """
    if not isinstance(path, str) or not path:
        return None
    for entry in allowance or []:
        if isinstance(entry, str) and entry and entry == path:
            return entry
    return None


#: **The narrow, sha-scoped code-execution allowance (D-103, 2026-11-20).**
#:
#: A request header carrying a ``php://`` stream wrapper is a code-execution
#: primitive (a ``php://filter`` chain turns an ``include``/``require`` into
#: attacker-chosen PHP), so the pinned-stock gate refuses that shape for every
#: template by default — the same way :func:`normalise_path` refuses any traversal
#: by default.  CVE-2023-6553 is the one authorized exception: its Content-Dir
#: header is the vulnerable sink, and the derived impact artifact uses a filter
#: chain to execute **exactly one** hard-coded, read-only ``id`` (D-103).
#:
#: The entry is keyed by the **template sha256** and names the whole request, so:
#:
#: * editing the template changes its sha and the allowance stops applying;
#: * any other header value (another payload, another command, ``whoami``, a
#:   webshell, another path or method) hashes differently and stays refused;
#: * the same artifact gated for another CVE is refused by the template-id binding
#:   in :func:`runtime.nuclei_matchers.validate_pinned_stock_artifact`;
#: * the entry records ``state_changing: false`` because ``resource=php://temp``
#:   is a memory-backed stream: no payload file is written into the target.
#:   A variant that writes a file must set this flag and go through the D-092 §7
#:   restore (snapshot -> cleanup -> verify).
TEMPLATE_FILTER_CHAIN_ALLOWANCE: dict = {
    # CVE-2023-6553 derived IMPACT artifact (D-103): one `id`, nothing else.
    "c702fc6b780b9122157209dd86ae94efc2e74c8208222c01eaea783517a0b083": {
        "template_id": "CVE-2023-6553",
        "template_origin": "derived",
        "method": "POST",
        "path": "/wp-content/plugins/backup-backup/includes/backup-heart.php",
        "header": "content-dir",
        # sha256 of the whole header value (the php://filter chain), so the
        # authorised request is one literal value and never a family of chains.
        "header_value_sha256": "d4c483060fcebffcf8fcf111f5015af46fcd845748a173cff8ac096eb10925ce",
        "header_value_bytes": 7725,
        "header_value_prefix": "php://filter/convert.iconv.",
        "header_value_suffix": "/resource=php://temp",
        "command": "id",
        "state_changing": False,
        "note": (
            "D-103: the single authorized RCE measurement. The filter chain prepends "
            "`<?php ob_end_flush();system(\"id\");die?>` to the included stream, i.e. exactly "
            "one read-only `id` (uid/gid). ob_end_flush() ends the endpoint's output buffer "
            "and die terminates before its ob_end_clean() runs, so the id line is not "
            "discarded (the earlier print-only revision measured a 0-byte body on the lab). "
            "No /bin/sh script, no sh -c, no CGI, no webshell, no variable command, no "
            "payload file (resource=php://temp is a memory-backed stream). Loopback-only, "
            "one request, sha-scoped to this artifact. Header value budget: 7 725 of "
            "Apache's 8 190-byte LimitRequestFieldSize default."
        ),
    },
}


def filter_chain_allowance_for_template(template_sha256: str) -> dict:
    """``{...}`` for one hash-pinned template's code-execution allowance, or ``{}``."""
    key = str(template_sha256 or "").strip().lower()
    entry = TEMPLATE_FILTER_CHAIN_ALLOWANCE.get(key) or {}
    return dict(entry) if entry else {}


def filter_chain_allowance_hit(allowance: Optional[dict], *, method: str, path: str,
                               header: str, value: str) -> bool:
    """Does this allowance authorise **exactly** this request?

    All five facts must agree: method, raw path, header name, the sha256 of the
    whole header value and (therefore) the value's prefix/suffix.  Nothing is
    matched by substring, so a different chain cannot ride on the same allowance.
    """
    if not isinstance(allowance, dict) or not allowance:
        return False
    if str(method or "").strip().upper() != str(allowance.get("method") or "").upper():
        return False
    if str(path or "") != str(allowance.get("path") or ""):
        return False
    if str(header or "").strip().lower() != str(allowance.get("header") or "").lower():
        return False
    text = str(value or "")
    prefix = str(allowance.get("header_value_prefix") or "")
    suffix = str(allowance.get("header_value_suffix") or "")
    if prefix and not text.startswith(prefix):
        return False
    if suffix and not text.endswith(suffix):
        return False
    if len(text.encode("utf-8")) != int(allowance.get("header_value_bytes") or -1):
        return False
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return digest == str(allowance.get("header_value_sha256") or "")


#: **The read-only condition-endpoint allowance (D-106, 2026-11-22).**
#:
#: D-106 opens the generation branch for an ``approved`` CVE whose conclusion is
#: blocked by a pending condition that no *deciding* check covers.  The branch may
#: name an observation endpoint the case's frozen mapping does not already carry
#: (e.g. the Drupal 8 ``/jsonapi`` entry point).  Without an allowance such a
#: request is refused as ``path_not_allowed``; with one it is admitted **only** as
#: the exact shape recorded here:
#:
#: * ``GET``/``HEAD`` only — never a body, never a mutating method;
#: * loopback origin only (the live transport already enforces the origin; the
#:   entry records the requirement so a non-loopback deployment cannot inherit it);
#: * no credentials, no cookies, no authentication (Arm U is unauthenticated);
#: * ``state_changing: False`` and an exact path list — no wildcard, no prefix
#:   family, no query-key that would reach a dynamic sink.
#:
#: The registry is keyed by CVE **and** condition: the same path is refused for
#: every other CVE, so a generated probe cannot borrow another case's allowance.
READ_ONLY_CONDITION_ALLOWANCE: dict = {
    # CVE-2019-6340 (Drupal 8 REST / JSON:API deserialization) — D-106.
    "CVE-2019-6340": {
        "p_rest_module_on": {
            "cve_id": "CVE-2019-6340",
            "condition": "p_rest_module_on",
            "methods": ("GET", "HEAD"),
            "paths": ("/node/1",),
            "access_model": "unauth",
            "loopback_only": True,
            "state_changing": False,
            "note": (
                "Drupal 8.6 exposes a REST resource at the entity route with a request "
                "format selector (the mapping probe's GET /node/1?_format=hal_json); the "
                "path is the frozen mapping's own, so this entry only makes the read-only "
                "shape explicit for a generated condition probe. NOTE (D-106 assumption, "
                "lab-verified later): Drupal 8 has NO stock '/rest/' prefix route — that "
                "convention is Drupal 9.2+/REST-UI; naming '/rest/' on 8.6 would be wrong."
            ),
        },
        "p_jsonapi_route_on": {
            "cve_id": "CVE-2019-6340",
            "condition": "p_jsonapi_route_on",
            "methods": ("GET", "HEAD"),
            "paths": ("/jsonapi", "/jsonapi/node/article"),
            "access_model": "unauth",
            "loopback_only": True,
            "state_changing": False,
            "note": (
                "JSON:API entry point + one collection route (contrib drupal/jsonapi "
                "8.x-1.24 on 8.6, D-014). Both are read-only GETs: the entry point lists "
                "resource links, the collection route reads nodes. No query parameters, no "
                "fields filter, no POST — the CVE's sink (POST/PATCH with a crafted body) is "
                "explicitly NOT part of this allowance."
            ),
        },
    },
}


def read_only_condition_allowance(cve_id: str, condition: Optional[str] = None) -> dict:
    """The allowance entry for ``(cve_id, condition)``, or ``{}``.

    With no ``condition`` the whole per-CVE mapping is returned (read-only copy);
    a different CVE, or a condition the CVE does not declare, returns ``{}``.
    """
    per_cve = READ_ONLY_CONDITION_ALLOWANCE.get(str(cve_id or "").strip().upper()) or {}
    if condition is None:
        return {key: dict(value) for key, value in per_cve.items()}
    entry = per_cve.get(str(condition or "").strip()) or {}
    return dict(entry) if entry else {}


def read_only_condition_paths(cve_id: str) -> Tuple[str, ...]:
    """Every exact request path D-106 admits for this CVE (for the path allowlist)."""
    paths: List[str] = []
    for entry in read_only_condition_allowance(cve_id).values():
        for path in entry.get("paths") or ():
            if isinstance(path, str) and path.startswith("/") and path not in paths:
                paths.append(path)
    return tuple(paths)


def read_only_condition_authorizes(cve_id: str, *, method: str, path: str,
                                   condition: Optional[str] = None) -> bool:
    """Is this exact read-only request admitted by the D-106 allowance?

    Every fact must agree: CVE (and condition when given), the method is
    GET/HEAD, the entry declares ``loopback_only``/``state_changing: False``, and
    the path is one of the entry's exact paths (query string excluded, as in
    :func:`validate_request`).
    """
    per_cve = read_only_condition_allowance(cve_id)
    if not per_cve:
        return False
    if condition is not None:
        per_cve = {str(condition): per_cve.get(str(condition))} if per_cve.get(str(condition)) else {}
    verb = str(method or "").strip().upper()
    raw_path = str(path or "")
    if "?" in raw_path:
        raw_path = raw_path.split("?", 1)[0]
    for entry in per_cve.values():
        if not entry:
            continue
        if entry.get("loopback_only") is not True or entry.get("state_changing") is not False:
            continue
        if verb not in tuple(entry.get("methods") or ()):
            continue
        if raw_path in tuple(entry.get("paths") or ()):
            return True
    return False


_REDACTION_PATTERNS: Tuple[Tuple[re.Pattern, str], ...] = (
    # Authorization header (any scheme)
    (re.compile(r"(?i)\b(authorization\s*:\s*)([^\r\n,;]+)"), r"\1<redacted>"),
    # Bearer / Basic token material
    (re.compile(r"(?i)\b(bearer|basic|token)\s+([A-Za-z0-9._~+/=-]{8,})"), r"\1 <redacted>"),
    (re.compile(r"(?i)\b(x-api-key\s*:\s*)([^\s,;]+)"), r"\1<redacted>"),
    # *_API_KEY = / : value   (covers FUSION_V2_DEEPSEEK_<ROLE>_API_KEY and friends)
    (
        re.compile(
            r"(?i)\b([A-Z0-9_]*(?:API[_-]?KEY|APIKEY|SECRET|PASSWORD|PASSWD)[A-Z0-9_]*\s*[=:]\s*)"
            r"(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"
        ),
        r"\1<redacted>",
    ),
    # JSON / YAML / env style secret assignment (quoted keys and values)
    (
        re.compile(
            r"(?i)([\"']?(?:api[_-]?key|apikey|secret|password|passwd|token|authorization|credential[s]?)"
            r"[\"']?\s*[:=]\s*)(\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^\s,;&}]+)"
        ),
        r"\1<redacted>",
    ),
    # generic key/token assignment in logs/error bodies (e.g. "key=...").
    (
        re.compile(
            r"(?i)\b(?:api[_-]?key|apikey|key|token|secret|password|passwd|credential[s]?)\s*[=:]\s*"
            r"(\"[^\"]*\"|'[^']*'|[^\s,;&}]+)"
        ),
        "<redacted>",
    ),
    # secrets in a query string
    (
        re.compile(r"(?i)([?&](?:api[_-]?key|apikey|access_token|token|secret)=)[^&\s#]+"),
        r"\1<redacted>",
    ),
    # common key shapes
    (re.compile(r"\bsk-[A-Za-z0-9._\-]{8,}\b"), "<redacted>"),
    (re.compile(r"\bsk-or-v1-[A-Za-z0-9._\-]{8,}\b"), "<redacted>"),
    # project canaries / markers / lab identifiers (e.g. RQ-C1-CANARY-23752-DBPASS-427)
    (re.compile(r"\bRQ-C1-[A-Z0-9-]*(?:CANARY|MARKER)[A-Z0-9-]*"), "<redacted>"),
    (re.compile(r"\bRQ-C1(?:\s+[A-Za-z0-9._:-]+)*"), "<redacted>"),
    # PHP/Drupal request echoes: a JSON:API exception (`meta.exception`) prints the
    # whole request, including `Authorization: Basic …` (caught above) and the
    # PHP-AUTH headers, which carry the *plaintext* password (GĐ4 JSON:API
    # preflight, 2026-11-26: 11 echoes of `Php-Auth-Pw:` in one 31.9 KB body).
    # Three shapes are covered: a header line, a JSON/array key, an env assignment.
    #: a real *header line* only (``^`` + MULTILINE): inside a one-line JSON body the
    #: same text is a JSON value and is handled by the next pattern, so this rule can
    #: never swallow the rest of a trace (which may hold the decisive ``uid=``).
    (re.compile(r"(?im)^(\s*(?:php-auth-(?:pw|user|digest)|x-php-auth-[a-z-]+)\s*:\s*)([^\r\n]+)"),
     r"\1<redacted>"),
    (re.compile(r"(?i)([\"']?(?:php[_-]?auth[_-]?(?:pw|user|digest))[\"']?\s*[:=]\s*)"
                r"(\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^\s,;&}]+)"),
     r"\1<redacted>"),
    # never forward an Authorization header (even in an allow-list) to a model
    (re.compile(r"(?i)\bauthorization\b"), "<redacted>"),
)

_SECRET_HINT_RE = re.compile(r"(?i)(api[_-]?key|apikey|secret|password|passwd|token|authorization)")


def redact(text: str, secrets: Optional[Iterable[str]] = None) -> str:
    """Return ``text`` with credentials/secrets removed.

    ``secrets`` optionally supplies concrete values (e.g. resolved keys) that
    must never appear; they are replaced first, longest first, so a short key
    cannot partially mask a longer one.
    """
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    if secrets:
        for value in sorted((s for s in secrets if isinstance(s, str) and s), key=len, reverse=True):
            text = text.replace(value, "<redacted>")
    for pattern, replacement in _REDACTION_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


_SECRET_FIELD_RE = re.compile(
    r"(?i)^(?:authorization|api[_-]?key|apikey|key|token|secret|password|passwd|credential[s]?|access_token)$"
)


def redact_obj(value, secrets: Optional[Iterable[str]] = None, drop_secret_fields: bool = False):
    """Recursively redact strings inside dict/list structures.

    ``drop_secret_fields=True`` removes whole fields whose name is a secret
    (object layer for model messages); ``False`` keeps the key with a redacted
    value (log/audit layer).
    """
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if drop_secret_fields and isinstance(key, str) and _SECRET_FIELD_RE.match(key):
                continue
            out[redact_obj(key, secrets)] = redact_obj(item, secrets, drop_secret_fields)
        return out
    if isinstance(value, (list, tuple)):
        return [redact_obj(v, secrets, drop_secret_fields) for v in value]
    if isinstance(value, str):
        return redact(value, secrets)
    return value


def looks_like_secret(value) -> bool:
    """Heuristic used by ``validate-config`` to reject a secret pasted into YAML."""
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped:
        return False
    if re.match(r"^sk-[A-Za-z0-9._\-]{8,}$", stripped):
        return True
    if re.match(r"^[A-Fa-f0-9]{32,}$", stripped):
        return True
    if re.match(r"^[A-Za-z0-9_\-]{40,}$", stripped) and any(c.isdigit() for c in stripped):
        return True
    return False


def origin_of(url: str) -> Optional[str]:
    """Normalised ``scheme://host[:port]`` (default ports omitted), or ``None``."""
    try:
        parts = urlsplit(str(url))
    except ValueError:
        return None
    scheme = (parts.scheme or "").lower()
    if scheme not in _DEFAULT_PORTS:
        return None
    host = (parts.hostname or "").lower()
    if not host:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port is None or port == _DEFAULT_PORTS[scheme]:
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def _decode_path(path: str) -> str:
    # Decode repeatedly: %252e%252e must not slip past a single unquote().
    for _ in range(3):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    return path


def normalise_path(path: str) -> Optional[str]:
    """Return a safe absolute path, or ``None`` when it attempts traversal."""
    if not isinstance(path, str) or not path:
        return None
    path = _decode_path(path).replace("\\", "/")
    if "\x00" in path:
        return None
    segments = [seg for seg in path.split("/")]
    if any(seg == ".." for seg in segments):
        return None
    if not path.startswith("/"):
        path = "/" + path
    normalised = posixpath.normpath(path)
    if normalised.startswith("//"):
        normalised = "/" + normalised.lstrip("/")
    return normalised


def _path_allowed(path: str, allowed_paths: Iterable[str]) -> bool:
    normalised = normalise_path(path)
    if normalised is None:
        return False
    for pattern in allowed_paths or []:
        if not isinstance(pattern, str) or not pattern.startswith("/"):
            continue
        candidate = normalise_path(pattern)
        if candidate is None:
            continue
        if pattern.endswith("*"):
            prefix = candidate.rstrip("*")
            if normalised == prefix.rstrip("/") or normalised.startswith(prefix):
                return True
        elif normalised == candidate:
            return True
    return False


def validate_request(
    url: str,
    allowed_origins: Iterable[str],
    allowed_paths: Iterable[str],
    traversal_allowance: Iterable[str] = (),
) -> Tuple[bool, str]:
    """Check origin **and** path before a request is made.

    Returns ``(True, "ok")`` or ``(False, reason)`` where ``reason`` is one of
    ``invalid_url``, ``scheme_not_allowed``, ``origin_not_allowed``,
    ``path_traversal``, ``path_not_allowed``.

    ``traversal_allowance`` is the sha-scoped registry entry for the template that
    would send this request (D-093 §D5, see :data:`TEMPLATE_TRAVERSAL_ALLOWANCE`).
    A traversal-shaped path is still refused unless the **raw** path is one of the
    listed entries *and* the run's own allowlist already names it; every other
    traversal keeps the ``path_traversal`` verdict.
    """
    if not isinstance(url, str) or not url.strip():
        return False, "invalid_url"
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return False, "invalid_url"
    if (parts.scheme or "").lower() not in _DEFAULT_PORTS:
        return False, "scheme_not_allowed"
    if not parts.hostname:
        return False, "invalid_url"
    if parts.username is not None or parts.password is not None:
        # credentials in a URL are never part of the observation contract
        return False, "invalid_url"

    origin = origin_of(url)
    allowed = {origin_of(o) for o in (allowed_origins or [])}
    if origin is None or origin not in allowed:
        return False, "origin_not_allowed"

    raw_path = parts.path or "/"
    if normalise_path(raw_path) is None:
        hit = traversal_allowance_hit(raw_path, traversal_allowance)
        if hit is None:
            return False, "path_traversal"
        # the allowance authorises the exact raw path; the run must still name it
        if not any(isinstance(item, str) and item == raw_path for item in (allowed_paths or [])):
            return False, "path_not_allowed"
        return True, "ok"
    if not _path_allowed(raw_path, allowed_paths):
        return False, "path_not_allowed"
    return True, "ok"


#: The only methods the live path may send (live spec §2.2).
ALLOWED_CHECK_METHODS = ("HEAD", "GET", "POST")
#: Never sent, never accepted from a check contract (Arm U is unauthenticated).
FORBIDDEN_CHECK_HEADERS = ("authorization", "proxy-authorization", "cookie")
#: Live requests must stay on the local host (live spec §10 F4).
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")

#: Evaluator-side env var carrying the Arm U ingress origin allowlist (D-076).
#: Accepted forms: a JSON list (``["http://case-x.lab.test:18080"]``) or a CSV
#: string (``http://case-x.lab.test:18080,case-y.lab.test:18080``).
INGRESS_ORIGIN_ENV = "FUSION_V2_INGRESS_ORIGINS"
#: The only scanner-side ingress port approved for Arm U (D-076, resolved point 1).
INGRESS_PORT_RANGE = (18080, 18080)
#: A non-loopback allowlisted host must stay inside the lab DNS suffix; this is
#: what keeps the allowlist a narrow opening rather than a general egress rule.
INGRESS_HOST_SUFFIX = ".lab.test"


def ingress_origin_allowlist(environ=None) -> frozenset:
    """Return the configured ingress origins; empty when unset.

    Empty means **loopback only** — the default behaviour is unchanged.  The
    parser is fail-closed: an entry that is malformed, whose host is not inside
    :data:`INGRESS_HOST_SUFFIX`, or whose port is outside
    :data:`INGRESS_PORT_RANGE` is dropped rather than opened.  The environment
    is read on every call (no import-time capture), so a run that does not set
    the variable behaves exactly as before.
    """
    env = os.environ if environ is None else environ
    raw = (env.get(INGRESS_ORIGIN_ENV) or "").strip()
    if not raw:
        return frozenset()
    if raw.startswith("["):
        try:
            values = json.loads(raw)
        except (TypeError, ValueError):
            return frozenset()
        if not isinstance(values, list):
            return frozenset()
        candidates = [value for value in values if isinstance(value, str)]
    else:
        candidates = raw.split(",")

    allowed = set()
    for entry in candidates:
        text = entry.strip()
        if not text:
            continue
        if "://" not in text:
            text = "http://" + text
        origin = origin_of(text)
        if origin is None:
            continue
        parts = urlsplit(origin)
        host = (parts.hostname or "").lower()
        if parts.scheme != "http":
            # Arm U keeps the ingress plain HTTP (spec §2); no other scheme opens.
            continue
        if not host.endswith(INGRESS_HOST_SUFFIX):
            continue
        port = parts.port  # origin_of() has already rejected invalid ports
        if port is None or not (INGRESS_PORT_RANGE[0] <= port <= INGRESS_PORT_RANGE[1]):
            continue
        allowed.add(origin)
    return frozenset(allowed)


def _ingress_origin_allowed(url: str) -> bool:
    """True only for an origin explicitly listed in the ingress allowlist."""
    origin = origin_of(url)
    return origin is not None and origin in ingress_origin_allowlist()


def is_allowed_native_origin(url: str) -> bool:
    """Is ``url`` an origin a native scan may address?

    The **one** rule shared by the shim (``validate_check_request``), the
    execution gate (``gate_execution``), the admission profile
    (``native_scope_profile``) and the runner argv policy
    (``_parse_loopback_target``): the host is loopback (D-067 / live spec §10 F4)
    **or** the origin is explicitly listed in the gated Arm U ingress allowlist
    (D-076, ``*.lab.test`` on port 18080).  With no allowlist configured the
    answer is exactly the old loopback check.

    Nothing else opens: a hostname that is neither loopback nor allowlisted is
    still refused, and the allowlist parser stays fail-closed.
    """
    host = (urlsplit(str(url or "")).hostname or "").lower()
    if host in LOOPBACK_HOSTS:
        return True
    return _ingress_origin_allowed(str(url or ""))


def native_origin_reason(url: str) -> str:
    """A trace-safe explanation of :func:`is_allowed_native_origin`.

    ``loopback`` / ``ingress-allowlisted`` / ``not-a-lab-origin``.  Callers put
    it next to the boolean so a record names *why* an origin was accepted.
    """
    host = (urlsplit(str(url or "")).hostname or "").lower()
    if host in LOOPBACK_HOSTS:
        return "loopback"
    if _ingress_origin_allowed(str(url or "")):
        return "ingress-allowlisted"
    return "not-a-lab-origin"


def _header_pairs(headers) -> Optional[List[Tuple[str, str]]]:
    """Normalise ``["Name: value"]`` / ``{name: value}`` to lowercase pairs.

    Entries of a list without ``':'`` are descriptive notes in the frozen
    mapping (e.g. ``"no Referer"``), not headers: they are not sent and are not
    compared.  Returns ``None`` when the container type is unsupported.
    """
    if headers is None:
        return []
    pairs: List[Tuple[str, str]] = []
    if isinstance(headers, dict):
        for name, value in headers.items():
            if not isinstance(name, str) or not name.strip():
                return None
            pairs.append((name.strip().lower(), str(value).strip()))
        return pairs
    if isinstance(headers, (list, tuple)):
        for item in headers:
            if not isinstance(item, str) or ":" not in item:
                continue
            name, value = item.split(":", 1)
            name = name.strip()
            if not name:
                continue
            pairs.append((name.lower(), value.strip()))
        return pairs
    return None


def wire_body(value) -> Optional[bytes]:
    """Wire form of a frozen check body (live spec §8, researcher addendum).

    The mapping sometimes embeds a **prose note** in the ``body`` field, e.g.
    ``"{}  # KHÔNG gửi nonce/user_id — chỉ dò sự tồn tại route"``.  A trailing
    ``# ...`` is a mapping note, not part of the request: everything from the
    first ``#`` is stripped and the remainder trimmed before encoding.  The wire
    body of that contract is therefore ``b"{}"`` — matching the frozen D-033/D-034
    capture (``-d "{}"`` → HTTP 400 ``rest_missing_callback_param``).  The mapping
    itself is not amended (mapping hash ``5c611094…``, D-105/D-107 + 2026-11-24).

    ``None`` -> ``b""``; ``bytes`` pass through; an unsupported type -> ``None``
    (which the caller reports as ``body_not_allowed``).
    """
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.split("#", 1)[0].strip().encode("utf-8")
    return None


def _split_path_query(path: str) -> Optional[Tuple[str, str]]:
    try:
        parts = urlsplit(path)
    except ValueError:
        return None
    if not parts.scheme and not parts.netloc:
        # a path-only request target, e.g. "/?rest_route=/"
        return parts.path or "/", parts.query
    # an absolute URL is not a check request target
    return None


def validate_check_request(
    contract_request: dict,
    base_url: str,
    allowed_origins: Iterable[str],
    allowed_paths: Iterable[str],
    request_to_send: Optional[dict] = None,
) -> Tuple[bool, str]:
    """Enforce one check's frozen request contract before anything is sent.

    ``contract_request`` is the **raw** mapping probe request (method / path /
    headers / body).  ``request_to_send`` is what the adapter is about to send;
    it defaults to the contract itself.  When supplied, method, path + query,
    body and headers must match the contract exactly (headers are a subset).
    Both bodies are compared in **wire form** (:func:`wire_body`): a trailing
    ``# ...`` prose note in the mapping is stripped before sending/comparing, so
    ``"{}  # note"`` and ``"{}"`` are the same request body.

    Returns ``(True, "ok")`` or ``(False, reason)`` with ``reason`` one of
    ``method_not_allowed``, ``body_not_allowed``, ``header_not_allowed``,
    ``query_mismatch``, ``path_mismatch``, ``origin_not_loopback`` (live spec
    §10 F4: the target host must be ``127.0.0.1`` / ``localhost`` / ``::1`` —
    unless the origin is explicitly listed in the gated Arm U ingress allowlist,
    see :func:`ingress_origin_allowlist` / D-076) or an existing
    ``validate_request`` reason (``invalid_url``, ``scheme_not_allowed``,
    ``origin_not_allowed``, ``path_traversal``, ``path_not_allowed``).
    """
    if not isinstance(contract_request, dict):
        return False, "path_mismatch"

    # 1. method ---------------------------------------------------------- #
    contract_method = contract_request.get("method")
    if not isinstance(contract_method, str):
        return False, "method_not_allowed"
    contract_method = contract_method.upper()
    if contract_method not in ALLOWED_CHECK_METHODS:
        return False, "method_not_allowed"

    # 4. path + query (contract side) ------------------------------------ #
    contract_path = contract_request.get("path")
    if not isinstance(contract_path, str) or not contract_path.startswith("/"):
        return False, "path_mismatch"
    contract_split = _split_path_query(contract_path)
    if contract_split is None:
        return False, "path_mismatch"

    # 3. contract headers ------------------------------------------------ #
    contract_headers = _header_pairs(contract_request.get("headers"))
    if contract_headers is None:
        return False, "header_not_allowed"
    if any(name in FORBIDDEN_CHECK_HEADERS for name, _ in contract_headers):
        return False, "header_not_allowed"

    # 2. contract body --------------------------------------------------- #
    contract_body = wire_body(contract_request.get("body"))
    if contract_body is None:
        return False, "body_not_allowed"
    if contract_method in ("HEAD", "GET") and contract_body:
        return False, "body_not_allowed"

    # ---- the request that would be sent -------------------------------- #
    sent = contract_request if request_to_send is None else request_to_send
    if not isinstance(sent, dict):
        return False, "method_not_allowed"

    sent_method = sent.get("method")
    if not isinstance(sent_method, str) or sent_method.upper() != contract_method:
        return False, "method_not_allowed"

    sent_path = sent.get("path")
    if not isinstance(sent_path, str):
        return False, "path_mismatch"
    sent_split = _split_path_query(sent_path)
    if sent_split is None:
        return False, "path_mismatch"
    if sent_split[0] != contract_split[0]:
        return False, "path_mismatch"
    if sent_split[1] != contract_split[1]:
        return False, "query_mismatch"

    sent_headers = _header_pairs(sent.get("headers"))
    if sent_headers is None:
        return False, "header_not_allowed"
    if any(name in FORBIDDEN_CHECK_HEADERS for name, _ in sent_headers):
        return False, "header_not_allowed"
    contract_set = set(contract_headers)
    if any(pair not in contract_set for pair in sent_headers):
        return False, "header_not_allowed"

    sent_body = wire_body(sent.get("body"))
    if sent_body is None:
        return False, "body_not_allowed"
    if contract_method in ("HEAD", "GET") and sent_body:
        return False, "body_not_allowed"
    if contract_method == "POST" and sent_body != contract_body:
        return False, "body_not_allowed"

    # 5. URL assembly + the existing origin/path/traversal policy -------- #
    if not isinstance(base_url, str) or not base_url.strip():
        return False, "invalid_url"
    url = base_url.rstrip("/") + contract_path
    # 5b. loopback-only (live spec §10 F4): the live path never leaves the host.
    #     The single gated exception is an origin explicitly named in the Arm U
    #     ingress allowlist (D-076). With no allowlist configured this is the
    #     original check, unchanged. One shared rule:
    #     :func:`is_allowed_native_origin`.
    if not is_allowed_native_origin(url):
        return False, "origin_not_loopback"
    return validate_request(url, allowed_origins, allowed_paths)


def validate_redirect(
    current_url: str,
    location: str,
    allowed_origins: Iterable[str],
    allowed_paths: Iterable[str],
) -> dict:
    """Validate one redirect hop *before* following it.

    Returns ``{ok, reason, next_url, origin, path}``.  ``next_url`` is the
    resolved absolute URL; it is only safe to follow when ``ok`` is true.

    Two rules apply after the origin/path check (live spec §10 F4):

    * the target query string must be **preserved** across the hop
      (``query_changed`` otherwise) — a redirect must not rewrite e.g.
      ``?rest_route=/`` into ``?rest_route=/wp/v2/users`` on the same path;
    * ``reason`` is one of the shared policy reasons plus ``path_not_allowed``,
      ``origin_not_allowed``, ``query_changed``.
    """
    if not isinstance(location, str) or not location.strip():
        return {"ok": False, "reason": "invalid_location", "next_url": None}
    next_url = urljoin(current_url, location.strip())
    ok, reason = validate_request(next_url, allowed_origins, allowed_paths)
    parts = urlsplit(next_url)
    current_query = urlsplit(current_url).query
    result = {
        "ok": ok,
        "reason": reason,
        "next_url": next_url,
        "origin": origin_of(next_url),
        "path": parts.path or "/",
    }
    if ok and parts.query != current_query:
        result.update({
            "ok": False,
            "reason": "query_changed",
            "current_query": current_query,
            "next_query": parts.query,
        })
    return result


def validate_redirect_chain(
    start_url: str,
    locations: Iterable[str],
    allowed_origins: Iterable[str],
    allowed_paths: Iterable[str],
    max_hops: int = 3,
) -> dict:
    """Follow a redirect chain hop by hop, validating every destination first.

    The important property is that a chain is *not* validated by its final URL:
    a hop that leaves the allowed origin/path stops the traversal even if a
    later hop would have come back inside the allowlist.  Query strings must be
    preserved across every hop (live spec §10 F4).
    """
    locations = list(locations)
    if len(locations) > max_hops:
        return {"ok": False, "reason": "too_many_hops", "blocked_at_hop": max_hops + 1, "hops": 0}
    current = start_url
    for hop, location in enumerate(locations, start=1):
        step = validate_redirect(current, location, allowed_origins, allowed_paths)
        if not step["ok"]:
            return {
                "ok": False,
                "reason": step["reason"],
                "blocked_at_hop": hop,
                "blocked_url": step.get("next_url"),
                "hops": hop,
            }
        current = step["next_url"]
    return {"ok": True, "reason": "ok", "final_url": current, "hops": len(locations)}
