"""D-107 — the one bounded, state-changing observation probe (CVE-2015-3440).

Why this module exists
----------------------
`p_content_column_is_text_64k` (the `wp_comments.comment_content` column is MySQL
``TEXT``, i.e. 65 535 bytes, not a 255-byte ``VARCHAR``) is a *deployment schema*
precondition of CVE-2015-3440.  It cannot be read over HTTP directly, so the
mapping declared it ``observable: false`` and the condition stayed ``Unknown``
even after D-105 promoted the comment-form probe (targeted measure 2026-11-23 §5.1).

D-107 (ACCEPTED 2026-11-23) authorises **one** bounded, state-changing probe:

* ``POST /wp-comments-post.php`` with a distinctive payload **longer than 255
  chars** and the standard unauthenticated comment fields;
* the payload is stored **in full** (not truncated at 255) ⇒ the column is not a
  255-byte ``VARCHAR`` ⇒ consistent with ``TEXT``;
* loopback only, **one** request per assessment, and a **restore is required**
  (the posted comment is deleted by its marker and the clone is verified clean
  before it is reused — D-092 §7: snapshot → probe → cleanup → verify).

What the HTTP response can and cannot show
------------------------------------------
With WordPress' default comment moderation a first-time commenter's comment is
**pending**, so the post page does *not* render it for an unauthenticated
observer: the scanner cannot read the stored bytes back.  The honest HTTP
evidence is therefore the **insert outcome**:

* ``302``/``301``/``303``/``307``/``308`` with a ``Location`` that names the new
  comment (``#comment-<id>``) ⇒ the row was inserted **without a data-too-long
  error**.  On a strict-mode MySQL/MariaDB (the cohort's MariaDB 10.11) an insert
  of the full payload into a 255-byte column fails; accepting it therefore rules
  the 255-byte ``VARCHAR`` out.  This is an *acceptance* inference, not a read.
* ``5xx`` whose body names ``Data too long for column`` ⇒ the column refused the
  payload (the only **specific** negative signal).
* every other ``5xx``/``4xx``/``200`` (comments closed, duplicate, flood, DB
  error with a generic ``wp_die`` message, a theme that renders its own notice)
  is **ambiguous** — never "stored in full", never "truncated".

The definitive "stored in full" read is the evaluator-side DB check
(:func:`stored_in_full`): the stored length equals the payload length **and** the
payload's tail marker survived.  That check is part of the same restore step and
is what the D-105-style promotion decision must cite; the HTTP signal alone is
necessary but not sufficient (a *non-strict* ``VARCHAR(255)`` would silently
truncate and still answer 302 — recorded as a limitation, see the note).

The registry is **sha-scoped**: the exact wire body is hashed here, the probe is
declared ``state_changing: true`` in the frozen mapping, and a request that does
not match this entry byte-for-byte is refused before a socket is opened
(``adapters/live.py``).  Editing the mapping payload changes the hash and the
allowance stops applying.  No other CVE, method, path or body is admitted.

Origin admission: the campaign reaches every case through the ingress hostname
(``case-<token>.lab.test:18080``), which resolves to ``127.0.0.1`` behind the SSH
tunnel.  Comparing the *hostname string* to ``127.0.0.1`` therefore refused the one
host the probe is meant to run on (targeted measure 2026-11-23 §7.1).  The check now
**resolves** the host and admits it only when **every** resolved address is loopback
(``127.0.0.0/8`` / ``::1``, including IPv4-mapped ``::ffff:127.0.0.1``), recording
the resolved addresses in the audit record.  A literal loopback host needs no
resolution; a non-resolving host or a host with any non-loopback address is still
refused (fail closed).  The resolver is a module-level seam (:data:`RESOLVER`) so
tests never touch real DNS; it must be a pure, side-effect-free lookup.

Everything else here is a pure function: no network access, no DB access, and the
only environment read is the resolver above.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
from typing import Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from runtime.policy import wire_body

__all__ = [
    "CVE_ID",
    "CHECK_ID",
    "CONDITION_ID",
    "PAYLOAD_MARKER",
    "PAYLOAD_TAIL",
    "PAYLOAD",
    "PAYLOAD_LENGTH",
    "REQUEST_PATH",
    "REQUEST_METHOD",
    "CONTENT_TYPE",
    "BODY",
    "WIRE_BODY_SHA256",
    "TABLE_NAME",
    "STATE_CHANGING_PROBE_ALLOWANCE",
    "state_changing_probe_allowance",
    "state_changing_probes",
    "is_state_changing_probe",
    "state_changing_probe_authorizes",
    "loopback_origin",
    "RESOLVER",
    "restore_descriptor",
    "read_state_change_response",
    "stored_in_full",
    "delete_sql",
    "verify_sql",
    "read_sql",
    "mariadb_argv",
]

CVE_ID = "CVE-2015-3440"
CHECK_ID = "probe_comment_content_full"
CONDITION_ID = "p_content_column_is_text_64k"

REQUEST_METHOD = "POST"
REQUEST_PATH = "/wp-comments-post.php"
CONTENT_TYPE = "application/x-www-form-urlencoded"

#: The distinctive payload: a greppable prefix (the restore deletes by it), 290
#: filler bytes and a **tail marker** that proves nothing was cut at the end.
#: Only ``[A-Za-z0-9]`` is used, so the urlencoded wire body needs no escaping and
#: the mapping note rule (:func:`runtime.policy.wire_body`, which strips a trailing
#: ``# …`` prose note) cannot change the bytes.
PAYLOAD_MARKER = "D107COLUMNPROBE"
PAYLOAD_TAIL = "TAILEND"
PAYLOAD = PAYLOAD_MARKER + ("A" * 290) + PAYLOAD_TAIL
PAYLOAD_LENGTH = len(PAYLOAD)              # 312 > 255

#: The one request body.  Standard unauthenticated comment fields; post id 1 is
#: the post the D-105 comment-form control was measured on (``GET /?p=1``).
BODY = (
    f"comment={PAYLOAD}"
    "&author=D107Probe"
    "&email=d107%40example.invalid"
    "&url="
    "&comment_post_ID=1"
    "&comment_parent=0"
)
WIRE_BODY_SHA256 = hashlib.sha256(wire_body(BODY)).hexdigest()

#: Table the probe writes to (the restore deletes from it).  ``wp_`` is the
#: cohort's table prefix (``ARMU_TABLE_PREFIX``); the helper takes it as a
#: parameter so a different clone prefix cannot silently miss the cleanup.
TABLE_NAME = "wp_comments"

#: The marker the restore deletes by and the DB verify counts.
_MARKER_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
_PREFIX_RE = re.compile(r"^[A-Za-z0-9_]{0,32}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_CONTAINER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def _restore_entry(table_prefix: str = "wp_") -> dict:
    if not _PREFIX_RE.match(table_prefix):
        raise ValueError(f"unsafe table prefix {table_prefix!r}")
    table = f"{table_prefix}comments"
    return {
        "required": True,
        "kind": "lab-db-delete",
        "marker": PAYLOAD_MARKER,
        "tail": PAYLOAD_TAIL,
        "payload_length": PAYLOAD_LENGTH,
        "table": table,
        "delete_sql": (
            f"DELETE FROM {table} WHERE comment_content LIKE '{PAYLOAD_MARKER}%'"
        ),
        "verify_sql": (
            f"SELECT COUNT(*) FROM {table} "
            f"WHERE comment_content LIKE '{PAYLOAD_MARKER}%'"
        ),
        "read_sql": (
            f"SELECT comment_ID, LENGTH(comment_content), "
            f"RIGHT(comment_content, {len(PAYLOAD_TAIL)}), comment_approved "
            f"FROM {table} WHERE comment_content LIKE '{PAYLOAD_MARKER}%'"
        ),
        "expected_after": 0,
        "note": (
            "D-107 / D-092 §7: delete exactly the comment this probe posted (marker "
            f"{PAYLOAD_MARKER!r}) and verify 0 rows remain before the clone is reused. "
            "Run it between profiles: a surviving comment makes the next POST a "
            "duplicate/flood 500 (a false negative), and leaving it would change the "
            "case's state."
        ),
    }


#: **The D-107 state-changing probe allowance (2026-11-23).**
#:
#: One entry, one CVE, one probe.  Every fact must agree before the request is
#: sent: method, exact path, the sha256 of the wire body, a loopback target, and
#: ``state_changing: true`` with a restore descriptor.  The mapping's own
#: ``request.state_changing: true`` must be present too (the two sides cannot
#: disagree silently).
STATE_CHANGING_PROBE_ALLOWANCE: dict = {
    CVE_ID: {
        CHECK_ID: {
            "cve_id": CVE_ID,
            "check_id": CHECK_ID,
            "condition": CONDITION_ID,
            "methods": (REQUEST_METHOD,),
            "path": REQUEST_PATH,
            "body_sha256": WIRE_BODY_SHA256,
            "body_bytes": len(wire_body(BODY)),
            "payload_length": PAYLOAD_LENGTH,
            "access_model": "unauth",
            "loopback_only": True,
            "state_changing": True,
            "max_requests": 1,
            "restore": _restore_entry("wp_"),
            "note": (
                "D-107: ONE unauthenticated comment carrying a "
                f"{PAYLOAD_LENGTH}-char benign marker payload (>255) is posted so the "
                "column accepts or refuses it in full. 302 + Location #comment-<id> = "
                "inserted (not a 255-byte VARCHAR in strict mode); 5xx naming "
                "'Data too long for column' = refused.  No HTML, no script, no "
                "injection, no auth, no other CVE.  The posted comment MUST be deleted "
                "and verified before the clone is reused."
            ),
        },
    },
}


def state_changing_probes(cve_id: str, *, allowance: Optional[dict] = None) -> Dict[str, dict]:
    """Every state-changing probe declared for one CVE (empty for other CVEs).

    ``allowance`` overrides :data:`STATE_CHANGING_PROBE_ALLOWANCE` (a test seam:
    the real registry never grows an entry that a lab request has not pinned).
    Every entry's optional ``auth`` block is validated on read: a state-changing
    probe may only carry a credential naming a **role** (GĐ4-B / CVE-2019-6340,
    D-110/D-111), never an inline header/value.
    """
    registry = STATE_CHANGING_PROBE_ALLOWANCE if allowance is None else allowance
    per_cve = (registry.get(str(cve_id or "").strip().upper()) or {})
    out = {}
    for key, value in per_cve.items():
        entry = dict(value)
        auth = entry.get("auth")
        if auth is not None:
            if not isinstance(auth, dict) or not str(auth.get("role") or "").strip():
                raise ValueError(
                    f"{cve_id}.{key}: an allowance 'auth' block must name a role")
            unknown = sorted(set(auth) - {"role", "kind", "note"})
            if unknown:
                raise ValueError(
                    f"{cve_id}.{key}: unknown allowance auth key(s) {unknown}")
            entry["auth"] = dict(auth)
        out[key] = entry
    return out


def state_changing_probe_allowance(cve_id: str, check_id: Optional[str] = None, *,
                                   allowance: Optional[dict] = None) -> dict:
    """The allowance entry for ``(cve_id, check_id)``, or ``{}``.

    With no ``check_id`` the whole per-CVE map is returned (read-only copy).  A
    different CVE, or a check the CVE does not declare, returns ``{}`` — the
    admission is exact on both keys.  ``allowance`` is the test/injection seam.
    """
    per_cve = state_changing_probes(cve_id, allowance=allowance)
    if check_id is None:
        return per_cve
    entry = per_cve.get(str(check_id or "").strip()) or {}
    return dict(entry) if entry else {}


def is_state_changing_probe(cve_id: str, check_id: str, *,
                            allowance: Optional[dict] = None) -> bool:
    return bool(state_changing_probe_allowance(cve_id, check_id, allowance=allowance))


def _system_resolve(host: str, port: Optional[int] = None) -> List[str]:
    """Every IP ``host`` resolves to (``getaddrinfo``); raises on failure.

    The default :data:`RESOLVER`.  ``SOCK_STREAM`` matches the transport the probe
    will use.  IPv6 scope suffixes (``fe80::1%eth0``) are stripped before the
    address is parsed; duplicates are removed and the result is sorted so the
    audit record is deterministic.
    """
    infos = socket.getaddrinfo(str(host), port or 80, type=socket.SOCK_STREAM)
    addresses: List[str] = []
    for info in infos:
        sockaddr = info[4] if len(info) > 4 else None
        address = str(sockaddr[0]) if sockaddr else ""
        if not address:
            continue
        address = address.split("%", 1)[0]          # drop an IPv6 zone id
        if address not in addresses:
            addresses.append(address)
    return sorted(addresses)


#: The DNS seam.  Tests replace it with a deterministic mapping (no real DNS); the
#: production value is :func:`_system_resolve`.  A resolver must return every
#: address the host resolves to and raise ``OSError``/``socket.gaierror`` when the
#: name does not resolve — a partial or best-effort answer is not acceptable for a
#: loopback admission decision.
RESOLVER: Callable[..., Sequence[str]] = _system_resolve


def _is_loopback_address(address: str) -> bool:
    """``127.0.0.0/8``, ``::1`` and IPv4-mapped loopback (``::ffff:127.0.0.1``)."""
    try:
        parsed = ipaddress.ip_address(str(address).split("%", 1)[0])
    except ValueError:
        return False
    if parsed.is_loopback:
        return True
    mapped = getattr(parsed, "ipv4_mapped", None)
    return bool(mapped is not None and mapped.is_loopback)


def loopback_origin(url: str, *, resolver: Optional[Callable[..., Sequence[str]]] = None) -> dict:
    """Is this URL's **resolved** origin loopback?  Returns an audit record.

    ``{"ok": bool, "reason": "ok" | "invalid_url" | "origin_unresolved" |
    "origin_not_loopback", "host", "port", "resolved_ips", "basis"}`` where
    ``basis`` is ``literal`` (the hostname is itself a loopback literal),
    ``resolved-loopback`` (every resolved address is loopback) or ``None``.

    Strictness: a host with **any** non-loopback address is refused, not just a host
    with no loopback address — a mixed answer is exactly the shape a rebinding
    attempt takes, and the admission must not be decided by "one of the answers".
    """
    try:
        parts = urlsplit(str(url or ""))
        host = (parts.hostname or "").lower()
    except ValueError:
        host = ""
    port = None
    try:
        port = parts.port
    except (ValueError, UnboundLocalError):
        port = None
    result = {"ok": False, "reason": "invalid_url", "host": host, "port": port,
              "resolved_ips": [], "basis": None}
    if not host:
        return result
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        # an IP literal needs no lookup: it either is loopback or it is not
        address = str(literal)
        if _is_loopback_address(address):
            return {**result, "ok": True, "reason": "ok", "resolved_ips": [address],
                    "basis": "literal"}
        return {**result, "resolved_ips": [address], "reason": "origin_not_loopback",
                "basis": "literal"}
    lookup = resolver or RESOLVER
    try:
        addresses = [str(item) for item in (lookup(host, port) or []) if str(item or "").strip()]
    except (OSError, socket.gaierror, UnicodeError, ValueError):
        return {**result, "reason": "origin_unresolved"}
    if not addresses:
        return {**result, "reason": "origin_unresolved"}
    unique = sorted({item.split("%", 1)[0] for item in addresses})
    if not all(_is_loopback_address(item) for item in unique):
        return {**result, "resolved_ips": unique, "reason": "origin_not_loopback"}
    return {**result, "ok": True, "reason": "ok", "resolved_ips": unique,
            "basis": "resolved-loopback"}


def state_changing_probe_authorizes(cve_id: str, check_id: str, *, method: str,
                                    path: str, body, url: Optional[str] = None,
                                    table_prefix: str = "wp_",
                                    detail: Optional[dict] = None,
                                    resolver: Optional[Callable[..., Sequence[str]]] = None,
                                    auth: Optional[dict] = None,
                                    allowance: Optional[dict] = None,
                                    ) -> Tuple[bool, str]:
    """Does the state-changing allowance admit **exactly** this request?

    Returns ``(True, "ok")`` or ``(False, reason)`` with ``reason`` one of
    ``no_allowance``, ``not_state_changing``, ``method_not_allowed``,
    ``path_not_allowed``, ``body_not_allowed``, ``origin_not_loopback``,
    ``origin_unresolved``, ``auth_required``, ``auth_role_mismatch``,
    ``auth_kind_mismatch``, ``auth_not_allowed``.  Nothing is matched by prefix:
    the wire body is compared by sha256, so a different payload (another marker,
    another length, an HTML payload) is refused.

    ``detail`` (optional) is filled with the origin-admission audit record from
    :func:`loopback_origin` — the host, the port, the resolved addresses and the
    basis (``literal`` / ``resolved-loopback``) — so a run can record *why* the
    campaign hostname was admitted.  ``resolver`` overrides :data:`RESOLVER`
    (tests use it; no real DNS).

    ``auth`` (GĐ4-B, D-110/D-111) is the **provenance** of the credential the
    caller is about to attach (``{role, kind, ref_name}`` — never a value).  The
    two sides must agree exactly:

    * an entry that pins ``auth.role`` requires that role (and its ``kind`` when
      it declares one) — a different or missing credential is refused, so the
      authorized impact payload can never run unauthenticated;
    * an entry with **no** ``auth`` block refuses a credential
      (``auth_not_allowed``) — a credential cannot be smuggled into the D-107
      comment probe or any other read-only allowance.
    """
    entry = state_changing_probe_allowance(cve_id, check_id, allowance=allowance)
    if not entry:
        return False, "no_allowance"
    if entry.get("state_changing") is not True or entry.get("loopback_only") is not True:
        return False, "not_state_changing"
    if str(method or "").strip().upper() not in tuple(entry.get("methods") or ()):
        return False, "method_not_allowed"
    if str(path or "") != str(entry.get("path") or ""):
        return False, "path_not_allowed"
    wire = wire_body(body)
    if wire is None:
        return False, "body_not_allowed"
    if hashlib.sha256(wire).hexdigest() != str(entry.get("body_sha256") or ""):
        return False, "body_not_allowed"
    declared_auth = entry.get("auth") or {}
    if declared_auth:
        if not isinstance(auth, dict) or not str(auth.get("role") or "").strip():
            return False, "auth_required"
        if str(auth.get("role")) != str(declared_auth.get("role")):
            return False, "auth_role_mismatch"
        if declared_auth.get("kind") and str(auth.get("kind") or "") != str(declared_auth["kind"]):
            return False, "auth_kind_mismatch"
    elif auth is not None:
        return False, "auth_not_allowed"
    if url is not None:
        origin = loopback_origin(url, resolver=resolver)
        if detail is not None:
            detail.clear()
            detail.update(origin)
        if not origin["ok"]:
            # D-107 says loopback only, and it means the *resolved* origin: the
            # Arm-U ingress hostname is admitted when it resolves to loopback (the
            # SSH tunnel) and refused otherwise.  The D-076 allowlist alone is NOT
            # enough for a state-changing request.
            return False, str(origin["reason"])
    return True, "ok"


def restore_descriptor(cve_id: str = CVE_ID, check_id: str = CHECK_ID,
                       table_prefix: str = "wp_") -> dict:
    """The restore obligation for one state-changing probe (``{}`` when none)."""
    entry = state_changing_probe_allowance(cve_id, check_id)
    restore = entry.get("restore") if isinstance(entry, dict) else None
    if not isinstance(restore, dict) or not restore:
        return {}
    if str(restore.get("table") or "") != f"{table_prefix}comments":
        restore = _restore_entry(table_prefix)
    return dict(restore)


# --------------------------------------------------------------------------- #
# the HTTP read (acceptance) and the DB read (stored in full)
# --------------------------------------------------------------------------- #
_COMMENT_ID_RE = re.compile(r"#comment-(\d+)")
_TOO_LONG_RE = re.compile(r"(?i)data too long for column")
_LOCATION_RE = re.compile(r"(?im)^Location:\s*(\S+)\s*$")


def read_state_change_response(status, body: str = "", location: Optional[str] = None,
                               *, payload_length: int = PAYLOAD_LENGTH) -> dict:
    """What the comment POST's own response proves (never more than it proves).

    ``value`` is ``True`` (the payload was accepted and the new comment named),
    ``False`` (the column explicitly refused the payload) or ``None`` (ambiguous).
    The returned ``reason`` is written for the report, not for a model.
    """
    text = str(body or "")
    target = str(location or "")
    if not target:
        found = _LOCATION_RE.search(text)
        target = found.group(1) if found else ""
    try:
        code = int(status)
    except (TypeError, ValueError):
        code = 0
    if 300 <= code < 400:
        match = _COMMENT_ID_RE.search(target)
        if match:
            return {
                "value": True,
                "comment_id": int(match.group(1)),
                "reason": (
                    f"HTTP {code} redirects to the new comment (#comment-{match.group(1)}): "
                    f"a {payload_length}-char payload was inserted without a data-too-long "
                    "error (not a 255-byte VARCHAR under a strict-mode DB)"
                ),
                "basis": "acceptance",
            }
        return {
            "value": None,
            "comment_id": None,
            "reason": (f"HTTP {code} without a comment id in Location: the insert outcome is "
                       "not identified"),
            "basis": "acceptance",
        }
    if code >= 500 and _TOO_LONG_RE.search(text):
        return {
            "value": False,
            "comment_id": None,
            "reason": ("HTTP 5xx naming 'Data too long for column': the column refused the "
                       f"{payload_length}-char payload"),
            "basis": "explicit-refusal",
        }
    return {
        "value": None,
        "comment_id": None,
        "reason": (
            f"HTTP {code}: not a specific signal (comments closed / duplicate / flood / "
            "generic wp_die / rendered notice all look like this); value stays Unknown"
        ),
        "basis": "ambiguous",
    }


def stored_in_full(stored_length, stored_tail: Optional[str], *,
                   payload: str = PAYLOAD) -> dict:
    """The evaluator-side "stored in full" verdict for the posted comment's row.

    ``value`` is ``True`` only when the stored length equals the payload length
    **and** the payload's tail marker survived.  A 255-byte cut, any shorter
    truncation, or a missing tail is ``False``; no row at all is ``None`` (the
    probe posted nothing, so nothing can be concluded about the column).
    """
    if stored_length is None:
        return {"value": None, "reason": "no stored comment with the probe marker",
                "stored_length": None, "payload_length": len(payload)}
    try:
        length = int(stored_length)
    except (TypeError, ValueError):
        return {"value": None, "reason": f"stored length is not an integer: {stored_length!r}",
                "stored_length": stored_length, "payload_length": len(payload)}
    tail = str(stored_tail or "")
    if length < len(payload):
        cut = " (a 255-byte cut)" if length == 255 else ""
        return {
            "value": False,
            "reason": (f"stored length {length} < payload length {len(payload)}{cut}: the "
                       "column truncated the payload"),
            "stored_length": length,
            "payload_length": len(payload),
        }
    if length > len(payload):
        return {
            "value": False,
            "reason": (f"stored length {length} > payload length {len(payload)}: not this "
                       "probe's payload (anomaly, do not use as evidence)"),
            "stored_length": length,
            "payload_length": len(payload),
        }
    if not tail:
        return {
            "value": None,
            "reason": ("the tail marker was not read; a length match alone is not accepted as "
                       "'stored in full'"),
            "stored_length": length,
            "payload_length": len(payload),
        }
    if tail != payload[-len(tail):]:
        return {
            "value": False,
            "reason": f"stored tail {tail!r} does not match the payload tail",
            "stored_length": length,
            "payload_length": len(payload),
        }
    return {
        "value": True,
        "reason": (f"stored length {length} = payload length and the tail marker survived: "
                   "the column stored the >255-char payload in full (TEXT-consistent)"),
        "stored_length": length,
        "payload_length": len(payload),
    }


# --------------------------------------------------------------------------- #
# restore commands (evaluator-side; never sent to a model)
# --------------------------------------------------------------------------- #
def _table(restore: dict) -> str:
    table = str(restore.get("table") or TABLE_NAME)
    if not re.match(r"^[A-Za-z0-9_]{1,64}$", table):
        raise ValueError(f"unsafe table name {table!r}")
    marker = str(restore.get("marker") or PAYLOAD_MARKER)
    if not _MARKER_RE.match(marker):
        raise ValueError(f"unsafe marker {marker!r}")
    return table


def delete_sql(restore: Optional[dict] = None) -> str:
    """The exact DELETE for the probe's comment (by its marker)."""
    restore = dict(restore or restore_descriptor())
    table = _table(restore)
    marker = str(restore.get("marker") or PAYLOAD_MARKER)
    return f"DELETE FROM {table} WHERE comment_content LIKE '{marker}%'"


def verify_sql(restore: Optional[dict] = None) -> str:
    """The count that must be ``0`` after the delete."""
    restore = dict(restore or restore_descriptor())
    table = _table(restore)
    marker = str(restore.get("marker") or PAYLOAD_MARKER)
    return f"SELECT COUNT(*) FROM {table} WHERE comment_content LIKE '{marker}%'"


def read_sql(restore: Optional[dict] = None) -> str:
    """The read that proves "stored in full" before the delete (capture step)."""
    restore = dict(restore or restore_descriptor())
    table = _table(restore)
    marker = str(restore.get("marker") or PAYLOAD_MARKER)
    tail = str(restore.get("tail") or PAYLOAD_TAIL)
    return (f"SELECT comment_ID, LENGTH(comment_content), RIGHT(comment_content, {len(tail)}), "
            f"comment_approved FROM {table} WHERE comment_content LIKE '{marker}%'")


def mariadb_argv(*, container: str, user: str, sql: str, password_env: str,
                 docker: str = "docker") -> list:
    """``docker exec`` argv for one SQL statement, password **never** in argv.

    ``docker exec -e <NAME>`` forwards the host variable into the container, so
    the password is read from the container's environment by ``mariadb`` (the
    ``MYSQL_PWD`` convention the Arm-S ground-truth collection used) and never
    appears on a command line.  No shell is involved, so the SQL needs no quoting
    beyond being one argv element.
    """
    if not _CONTAINER_RE.match(str(container or "")):
        raise ValueError(f"unsafe container name {container!r}")
    if not _NAME_RE.match(str(user or "")):
        raise ValueError(f"unsafe db user {user!r}")
    if not _NAME_RE.match(str(password_env or "")):
        raise ValueError(f"unsafe password env name {password_env!r}")
    if not isinstance(sql, str) or not sql.strip():
        raise ValueError("sql must be a non-empty string")
    return [str(docker), "exec", "-e", str(password_env), str(container),
            "mariadb", f"-u{user}", "-N", "-e", sql]
