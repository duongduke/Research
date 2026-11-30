"""GĐ4 / D-110 §3, D-111 §1 — credential **references**, never credential values.

The authenticated observation arm (GĐ4) attaches a **lab-provisioned** credential
to a probe.  The scanner never logs in, never creates an account and never
escalates a role (D-110 §Allowed 2); it only *attaches* a header that the lab
prepared, resolved **by name** through a gitignored store.

Two files, two jobs
-------------------

``config/auth-secrets.json`` (gitignored, :data:`AUTH_SECRETS_PATH`)
    The **registry**: ``role -> {kind, ref_name, extra_headers?, note?}``.
    ``role`` is an opaque, lower-case identifier (e.g. ``wp_author``); ``kind``
    is ``basic`` (Drupal HTTP basic) or ``cookie`` (WordPress session cookie);
    ``ref_name`` is a **file name** inside the secret directory.  The registry
    holds no secret material at all, so it can be reviewed line by line.

    ``extra_headers`` (2026-11-25, lab preflight finding) is how one role carries
    **more than one header**.  WordPress' REST ``users/me`` endpoint answers
    ``401`` to a cookie-only request: it also needs the session's
    ``X-WP-Nonce``.  Each entry is ``{name, ref_name, note?}`` and names its own
    secret file, so the nonce is a reference too::

        "wp_author": {
          "kind": "cookie", "ref_name": "wp_author_session.txt",
          "extra_headers": [{"name": "X-WP-Nonce",
                             "ref_name": "wp_author_nonce.txt"}]
        }

    A header name is validated: it can never be a hop-by-hop / framing / routing
    header (``Host``, ``Content-Length``, ``Transfer-Encoding``, ``Connection`` …),
    nor a credential-bearing one (``Authorization``, ``Cookie``,
    ``Proxy-Authorization``, ``X-Forwarded-*``): those already have a ``kind``,
    and a second path into them would duplicate the trust boundary.

``<secret_dir>/<ref_name>`` (:data:`DEFAULT_AUTH_SECRET_DIR` by default)
    The **values**: one file per credential reference, beside the existing
    ``ssh_vm.txt`` convention (a plain text file that is gitignored).  The file
    contains the **wire value** that goes into the header:

    * ``kind: basic``  → the base64 ``user:password`` token (i.e. exactly what
      follows ``Basic ``).  A raw ``user:password`` string is **rejected**, so a
      malformed store is caught before it is sent rather than producing a
      confusing 401 that looks like a capability negative.
    * ``kind: cookie`` → the cookie header value (``name=value; name2=value2``).

The value is read **at admission time** and exists only in the process that
sends the request.  Everything that leaves this module or is recorded
(:func:`auth_provenance`, :func:`describe_registry`) carries
``{role, kind, ref_name}`` and nothing else: no value, no hash of the value, no
token prefix (a hash of a low-entropy ``user:password`` token is guessable, so it
is not recorded either).  ``adapters/live.py`` additionally redacts the value out
of the raw capture it writes.

Why the split is load-bearing
-----------------------------
* the **registry** may live in the workspace and be reviewed/committed *if* a
  project ever chooses to (the shipped example is ``auth-secrets.example.json``);
  the **values** never do — the default directory is gitignored;
* an offline test needs **no real secret**: it writes a temporary registry and a
  temporary secret file (or injects a resolved credential) and nothing else
  changes;
* a missing store is not an error at import time — the unauthenticated arm keeps
  working and only an **auth probe** fails closed (``auth_not_available:*``).

Environment overrides (both optional, resolved per call so tests never need the
process environment):

``FUSION_V2_AUTH_SECRETS``
    Path of the registry JSON (default :data:`AUTH_SECRETS_PATH` — the registry is
    a *reference* document, so a repo-local default is acceptable).
``FUSION_V2_AUTH_SECRET_DIR``
    Directory of the secret **values**.  **Required** (ruling 2026-11-25): there
    is no workspace fallback, so a credential value can never be silently read
    from (or written into) the repository tree.  Unset ⇒ every auth probe fails
    closed with ``secret_dir_unset``.  The ``secrets/`` entries in the two
    ``.gitignore`` files stay as a **second line of defence** (a value accidentally
    placed under the repo is still not committable), not as a location.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Dict, Optional

__all__ = [
    "AUTH_SECRETS_SCHEMA",
    "AUTH_SECRETS_ENV",
    "AUTH_SECRET_DIR_ENV",
    "AUTH_SECRETS_PATH",
    "KIND_HEADERS",
    "KINDS",
    "RESERVED_EXTRA_HEADERS",
    "load_auth_registry",
    "resolve_credential",
    "auth_header_pair",
    "auth_header_pairs",
    "auth_provenance",
    "describe_registry",
    "_redaction_values",
    "registry_path",
    "secret_dir",
]

HERE = Path(__file__).resolve().parents[1]
REPO = HERE.parents[1]

AUTH_SECRETS_SCHEMA = "fusion-v2/auth-secrets-1"
AUTH_SECRETS_ENV = "FUSION_V2_AUTH_SECRETS"
AUTH_SECRET_DIR_ENV = "FUSION_V2_AUTH_SECRET_DIR"

#: The gitignored registry (references only) — a **reference** document, so a
#: repo-local default is acceptable.
AUTH_SECRETS_PATH = HERE / "config" / "auth-secrets.json"

#: ``kind -> header name``.  A kind maps to exactly one header; a store cannot
#: choose an arbitrary header name (no ``X-`` smuggling).
KIND_HEADERS = {"basic": "Authorization", "cookie": "Cookie"}
KINDS = tuple(KIND_HEADERS)

#: Header names an ``extra_headers`` entry may **not** use.  Two reasons, both
#: structural: request framing/routing (`Host`, `Content-Length`, …) and
#: credential-bearing headers, which have their own ``kind`` (a second path into
#: them would duplicate the trust boundary and bypass the primary validation).
RESERVED_EXTRA_HEADERS = frozenset({
    "host", "content-length", "transfer-encoding", "connection", "upgrade",
    "te", "trailer", "proxy-connection", "keep-alive",
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "forwarded",
    "content-type", "accept",
})

#: An HTTP header name for an extra header: token characters only.
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")

#: Opaque role id: lower-case, no whitespace, bounded (it reaches provenance).
_ROLE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
#: A file **name**, never a path: no separator, no ``..``, bounded.
_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
#: ``;``-separated ``name=value`` pairs (the Cookie wire form).
_COOKIE_PAIR_RE = re.compile(r"^[A-Za-z0-9_.\-]+=[^\s;]*$")
#: Anything that cannot appear inside a header value (CR/LF is header injection).
_FORBIDDEN_VALUE_CHARS = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
MAX_SECRET_BYTES = 8192


def registry_path(path: Optional[Path] = None) -> Path:
    """The registry path: explicit argument > env override > default."""
    if path is not None:
        return Path(path)
    env = os.environ.get(AUTH_SECRETS_ENV)
    return Path(env) if env else AUTH_SECRETS_PATH


def secret_dir(path: Optional[Path] = None) -> Optional[Path]:
    """The secret **values** directory: explicit argument > env override > **None**.

    There is deliberately no default (ruling 2026-11-25): the values must live
    outside the repository, so an unset ``FUSION_V2_AUTH_SECRET_DIR`` is a
    configuration error that every auth probe reports as
    ``secret_dir_unset`` — never a quiet read from a workspace directory.
    """
    if path is not None:
        return Path(path)
    env = os.environ.get(AUTH_SECRET_DIR_ENV)
    return Path(env).expanduser() if env and env.strip() else None


def _relative(path: Path) -> str:
    try:
        return str(path.relative_to(REPO))
    except ValueError:
        return str(path)


def _role_spec(role: str, spec) -> dict:
    """Validate one ``role -> {kind, ref_name, extra_headers?, note?}`` entry."""
    if not isinstance(spec, dict):
        raise ValueError(f"auth role {role!r} must be an object")
    unknown = sorted(set(spec) - {"kind", "ref_name", "extra_headers", "note"})
    if unknown:
        raise ValueError(f"auth role {role!r} has unknown key(s) {unknown}")
    kind = str(spec.get("kind") or "").strip().lower()
    if kind not in KINDS:
        raise ValueError(
            f"auth role {role!r} kind {spec.get('kind')!r} is not one of {list(KINDS)}")
    ref_name = str(spec.get("ref_name") or "").strip()
    if not _REF_RE.match(ref_name) or ref_name in (".", ".."):
        raise ValueError(
            f"auth role {role!r} ref_name {ref_name!r} must be a plain file name "
            f"(letters, digits, '.', '_', '-'; no path separator)")
    extra = spec.get("extra_headers")
    extras: list = []
    if extra is not None:
        if not isinstance(extra, list):
            raise ValueError(f"auth role {role!r} extra_headers must be a list")
        seen = {KIND_HEADERS[kind].lower()}
        for item in extra:
            if not isinstance(item, dict):
                raise ValueError(f"auth role {role!r} extra_headers entries must be objects")
            bad = sorted(set(item) - {"name", "ref_name", "note"})
            if bad:
                raise ValueError(
                    f"auth role {role!r} extra header has unknown key(s) {bad}")
            name = str(item.get("name") or "").strip()
            if not _HEADER_NAME_RE.match(name):
                raise ValueError(
                    f"auth role {role!r} extra header name {name!r} is not an HTTP token")
            if name.lower() in RESERVED_EXTRA_HEADERS:
                raise ValueError(
                    f"auth role {role!r} extra header {name!r} is reserved "
                    f"(framing/routing or credential-bearing; use kind for a credential)")
            if name.lower() in seen:
                raise ValueError(f"auth role {role!r} declares header {name!r} twice")
            seen.add(name.lower())
            extra_ref = str(item.get("ref_name") or "").strip()
            if not _REF_RE.match(extra_ref) or extra_ref in (".", ".."):
                raise ValueError(
                    f"auth role {role!r} extra header {name!r} needs a plain ref_name file")
            note = item.get("note")
            if note is not None and not isinstance(note, str):
                raise ValueError(
                    f"auth role {role!r} extra header {name!r} note must be a string")
            extras.append({"name": name, "ref_name": extra_ref, "note": note or ""})
    note = spec.get("note")
    if note is not None and not isinstance(note, str):
        raise ValueError(f"auth role {role!r} note must be a string")
    return {"kind": kind, "ref_name": ref_name, "extra_headers": extras,
            "note": note or ""}


def _public_spec(spec: dict) -> dict:
    """The recordable form of one role spec: references only, no values."""
    out = {"kind": spec["kind"], "ref_name": spec["ref_name"]}
    if spec.get("extra_headers"):
        out["extra_headers"] = [{"name": entry["name"], "ref_name": entry["ref_name"]}
                                for entry in spec["extra_headers"]]
    return out


def load_auth_registry(path: Optional[Path] = None) -> dict:
    """Load the credential **registry** (references only).

    Returns ``{"roles": {role: {kind, ref_name, note}}, "meta": {...}}``.  A
    missing file is **not** an error: ``roles`` is empty and ``meta.loaded`` is
    ``False``, so the unauthenticated arm is unaffected and an auth probe fails
    closed at admission (:func:`resolve_credential` → ``role_not_in_store``).

    The returned ``meta`` never contains a secret: it is the path, the sha256 of
    the *registry* file, the role count and the ``role -> {kind, ref_name}``
    summary — exactly what a report may print.
    """
    path = registry_path(path)
    if not path.exists():
        return {"roles": {}, "meta": {"path": _relative(path), "sha256": None,
                                      "loaded": False, "n_roles": 0,
                                      "schema": None, "roles": {}}}
    data = path.read_bytes()
    document = json.loads(data.decode("utf-8"))
    if not isinstance(document, dict):
        raise ValueError(f"auth registry must be a JSON object: {path}")
    unknown = sorted(set(document) - {"schema", "decision", "note", "roles"})
    if unknown:
        raise ValueError(f"auth registry has unknown key(s) {unknown}: {path}")
    schema = str(document.get("schema") or "")
    if schema != AUTH_SECRETS_SCHEMA:
        raise ValueError(f"auth registry schema {schema!r} != {AUTH_SECRETS_SCHEMA!r}: {path}")
    roles_raw = document.get("roles")
    if not isinstance(roles_raw, dict):
        raise ValueError(f"auth registry 'roles' must be an object: {path}")
    roles: Dict[str, dict] = {}
    for role, spec in roles_raw.items():
        role_id = str(role or "").strip()
        if not _ROLE_RE.match(role_id):
            raise ValueError(
                f"auth role id {role!r} must be an opaque lower-case identifier "
                f"([a-z0-9_.-], <=64 chars): {path}")
        if role_id in roles:
            raise ValueError(f"duplicate auth role {role_id!r}: {path}")
        roles[role_id] = _role_spec(role_id, spec)
    return {
        "roles": roles,
        "meta": {
            "path": _relative(path),
            "sha256": hashlib.sha256(data).hexdigest(),
            "loaded": True,
            "n_roles": len(roles),
            "schema": schema,
            "roles": {role: _public_spec(spec) for role, spec in sorted(roles.items())},
        },
    }


def describe_registry(registry: Optional[dict]) -> dict:
    """The registry as it may be **recorded**: references only, no values."""
    if not registry:
        return {"loaded": False, "n_roles": 0, "roles": {}, "path": None, "sha256": None}
    return dict(registry.get("meta") or {"loaded": False})


def _read_secret_file(path: Path) -> dict:
    """Read one secret file: the wire value, or a reason it cannot be used."""
    if not path.exists() or not path.is_file():
        return {"ok": False, "reason": "secret_file_missing"}
    try:
        raw = path.read_bytes()
    except OSError:
        return {"ok": False, "reason": "secret_unreadable"}
    if len(raw) > MAX_SECRET_BYTES:
        return {"ok": False, "reason": "secret_too_long"}
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return {"ok": False, "reason": "secret_not_utf8"}
    # a text file ends with at most one line terminator; an inner newline is an
    # attempt to inject a second header line and is refused
    text = text.rstrip("\r\n")
    if not text.strip():
        return {"ok": False, "reason": "secret_empty"}
    if _FORBIDDEN_VALUE_CHARS.search(text) or "\r" in text or "\n" in text:
        return {"ok": False, "reason": "secret_multiline"}
    if text != text.strip():
        return {"ok": False, "reason": "secret_whitespace"}
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:  # pragma: no cover - the file was readable a moment ago
        mode = None
    return {"ok": True, "value": text, "mode": mode, "bytes": len(raw)}


def _basic_ok(token: str) -> bool:
    """``basic`` stores the base64 ``user:password`` token, not ``user:password``."""
    try:
        decoded = base64.b64decode(token.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError):
        return False
    if b":" not in decoded:
        return False
    user, _, password = decoded.partition(b":")
    return bool(user) and bool(password)


def _cookie_ok(value: str) -> bool:
    parts = [part.strip() for part in value.split(";")]
    if not parts:
        return False
    return all(_COOKIE_PAIR_RE.match(part) for part in parts if part)


def auth_header_pair(credential: dict) -> tuple:
    """``(header_name, header_value)`` for one resolved credential.

    The pair is derived from ``kind`` (:data:`KIND_HEADERS`) and re-validated
    here, so a caller cannot ask for another header name or a malformed value.
    """
    kind = str(credential.get("kind") or "")
    header_name = KIND_HEADERS.get(kind)
    if not header_name:
        raise ValueError(f"unknown credential kind {kind!r}")
    value = str(credential.get("value") or "")
    if not value:
        raise ValueError("credential has no value")
    if _FORBIDDEN_VALUE_CHARS.search(value) or "\r" in value or "\n" in value:
        raise ValueError("credential value contains a control character")
    if kind == "basic":
        if not _basic_ok(value):
            raise ValueError(
                "basic credential is not a base64 'user:password' token "
                "(store the value that follows 'Basic ', not 'user:password')")
        return header_name, f"Basic {value}"
    if kind == "cookie":
        if not _cookie_ok(value):
            raise ValueError("cookie credential is not a '; '-separated name=value list")
        return header_name, value
    raise ValueError(f"unknown credential kind {kind!r}")  # pragma: no cover


def auth_header_pairs(credential: dict) -> list:
    """Every ``(header_name, header_value)`` pair of one resolved credential.

    The primary pair comes from ``kind`` (:data:`KIND_HEADERS`) and the extras
    from the role's ``extra_headers``; each pair is re-validated here, so a
    caller cannot ask for another header name, and no value may contain a
    control character.
    """
    primary = auth_header_pair(credential)
    pairs = [primary]
    for entry in credential.get("headers") or []:
        if not isinstance(entry, dict):
            raise ValueError("credential headers must be objects")
        name = str(entry.get("name") or "")
        value = str(entry.get("value") or "")
        if name.lower() == primary[0].lower():
            # the primary header is validated by auth_header_pair (its name is
            # fixed by the kind, even though it is a reserved/credential header)
            continue
        if not _HEADER_NAME_RE.match(name):
            raise ValueError(f"credential header name {name!r} is not an HTTP token")
        if name.lower() in RESERVED_EXTRA_HEADERS:
            raise ValueError(f"credential header {name!r} is reserved")
        if not value:
            raise ValueError(f"credential header {name!r} has no value")
        if _FORBIDDEN_VALUE_CHARS.search(value) or "\r" in value or "\n" in value:
            raise ValueError(f"credential header {name!r} value has a control character")
        pairs.append((name, value))
    return pairs


def resolve_credential(role: str, *, registry: Optional[dict] = None,
                       directory: Optional[Path] = None) -> dict:
    """Resolve one role to its header pair(s), reading the values at admission time.

    Returns either::

        {"ok": True, "role", "kind", "ref_name",
         "header_name", "header_value",            # the primary header
         "headers": [{"name", "value"}, ...],      # primary first, then extras
         "extra_headers": [{"name", "ref_name"}],  # provenance (no values)
         "mode", "bytes"}

    or ``{"ok": False, "role", "reason"}`` where ``reason`` is one of
    ``role_missing``, ``role_not_in_store``, ``secret_dir_unset``,
    ``secret_file_missing``, ``secret_unreadable``, ``secret_too_long``,
    ``secret_not_utf8``, ``secret_empty``, ``secret_multiline``,
    ``secret_whitespace``, ``secret_invalid``, or
    ``extra_header:<Name>:<the same reasons>`` for a secondary header.  A failure
    carries **no** value (there is nothing to leak) and is fail-closed: the caller
    must not send the request at all.
    """
    role_id = str(role or "").strip()
    if not role_id:
        return {"ok": False, "role": role_id, "reason": "role_missing"}
    registry = registry if registry is not None else load_auth_registry()
    spec = (registry.get("roles") or {}).get(role_id)
    if not isinstance(spec, dict):
        return {"ok": False, "role": role_id, "reason": "role_not_in_store"}
    ref_name = str(spec.get("ref_name") or "")
    if not _REF_RE.match(ref_name):
        return {"ok": False, "role": role_id, "reason": "secret_invalid"}
    directory = secret_dir(directory)
    if directory is None:
        # no workspace fallback: the value must come from outside the repository
        return {"ok": False, "role": role_id, "reason": "secret_dir_unset",
                "ref_name": ref_name}
    read = _read_secret_file(directory / ref_name)
    if not read.get("ok"):
        return {"ok": False, "role": role_id, "reason": str(read.get("reason")),
                "ref_name": ref_name}
    credential = {
        "ok": True,
        "role": role_id,
        "kind": str(spec.get("kind") or ""),
        "ref_name": ref_name,
        "value": read["value"],
        "mode": read.get("mode"),
        "bytes": read.get("bytes"),
        "headers": [],
        "extra_headers": [],
    }
    try:
        header_name, header_value = auth_header_pair(credential)
    except ValueError:
        return {"ok": False, "role": role_id, "reason": "secret_invalid",
                "ref_name": ref_name}
    credential["header_name"] = header_name
    credential["header_value"] = header_value
    credential["headers"] = [{"name": header_name, "value": header_value}]
    for extra in spec.get("extra_headers") or []:
        name = str(extra.get("name") or "")
        extra_ref = str(extra.get("ref_name") or "")
        if not _HEADER_NAME_RE.match(name):
            return {"ok": False, "role": role_id, "reason": "secret_invalid",
                    "ref_name": ref_name}
        if name.lower() in RESERVED_EXTRA_HEADERS or name.lower() == header_name.lower():
            return {"ok": False, "role": role_id, "reason": "secret_invalid",
                    "ref_name": ref_name}
        extra_read = _read_secret_file(directory / extra_ref)
        if not extra_read.get("ok"):
            return {"ok": False, "role": role_id,
                    "reason": f"extra_header:{name}:{extra_read.get('reason')}",
                    "ref_name": extra_ref}
        credential["headers"].append({"name": name, "value": extra_read["value"]})
        credential["extra_headers"].append({"name": name, "ref_name": extra_ref})
    try:
        auth_header_pairs(credential)
    except ValueError:
        return {"ok": False, "role": role_id, "reason": "secret_invalid",
                "ref_name": ref_name}
    #: Every concrete value that must be erased from anything written down.  For a
    #: basic credential that includes the *plaintext* password: a PHP/Drupal error
    #: trace echoes `Php-Auth-Pw` separately from the base64 token, so the token
    #: alone is not enough (GĐ4 JSON:API preflight, 2026-11-26).  Never recorded —
    #: `auth_provenance` only reads role/kind/ref_name.
    credential["redaction_values"] = _redaction_values(credential)
    return credential


def _redaction_values(credential: dict) -> list:
    """The values to scrub: token/header values, plus a basic password if decodable."""
    values = []
    for item in (credential.get("value"), credential.get("header_value")):
        if isinstance(item, str) and item and item not in values:
            values.append(item)
    for entry in credential.get("headers") or []:
        value = entry.get("value") if isinstance(entry, dict) else None
        if isinstance(value, str) and value and value not in values:
            values.append(value)
    if str(credential.get("kind") or "") == "basic":
        try:
            import base64 as _b64
            decoded = _b64.b64decode(str(credential.get("value") or "").encode("ascii"),
                                     validate=True).decode("utf-8", errors="ignore")
        except Exception:
            decoded = ""
        _user, _, password = decoded.partition(":")
        if password and password not in values:
            values.append(password)
    return values


def auth_provenance(credential_or_spec: Optional[dict]) -> dict:
    """The **only** credential facts allowed in a record / provenance block.

    ``{"role", "kind", "ref_name"}``, plus ``extra_headers: [{name, ref_name}]``
    when the role carries more than one header — never a ``value``, never a
    ``header_value``, never a digest of any value.  Accepts a resolved credential
    or a registry spec.
    """
    if not isinstance(credential_or_spec, dict):
        return {}
    out = {}
    for key in ("role", "kind", "ref_name"):
        value = credential_or_spec.get(key)
        if value:
            out[key] = str(value)
    extras = credential_or_spec.get("extra_headers")
    if isinstance(extras, list) and extras:
        out["extra_headers"] = [
            {"name": str(entry.get("name") or ""),
             "ref_name": str(entry.get("ref_name") or "")}
            for entry in extras
            if isinstance(entry, dict) and entry.get("name")
        ]
    return out
