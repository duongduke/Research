"""Shared, offline evaluation of what a nuclei template will actually run (D-082 F1/F2).

**Two gate paths live here and must stay separate** (D-091 §3, D-092):

* :func:`validate_http_artifact` — the **draft** gate (``DRAFT_GATE``).  A
  model-authored template may only carry exactly one ``http`` block with exactly
  one read-only ``GET``/``HEAD`` request, no ``raw``/``flow``/``payloads``/redirect
  options.  Model-generated drafts are *not* relaxed by D-091; anything outside
  that surface is refused.
* :func:`validate_pinned_stock_artifact` — the **pinned-stock** gate
  (``PINNED_STOCK_GATE``).  It exists for the hash-pinned upstream nuclei
  templates the D-049/D-050 authorization names (the 12 exploit templates + 23752
  …), which really are multi-block / multi-request / ``flow`` / ``POST`` documents.
  It accepts those structures **only** when the artifact is hash-pinned to a known
  stock template for that CVE (:func:`load_pinned_stock_artifact`), and it still
  refuses ``unsafe``, ``attack``, ``fuzzing``, ``payloads``, ``redirects``,
  ``host-redirects``, ``max-redirects`` and every ``/cgi-bin/`` or ``/bin/sh``
  request.  Every request it would send is recorded (method/path/headers/body
  digest) so nothing runs un-gated.
  **D-103** adds one more default refusal to this gate: a request header whose
  value carries a ``php://`` stream wrapper is code execution and is refused,
  except for the single sha256 in
  :data:`runtime.policy.TEMPLATE_FILTER_CHAIN_ALLOWANCE` (the CVE-2023-6553 impact
  artifact, whose chain runs exactly one hard-coded ``id``).

Two other consumers use this module and must agree, so the logic lives in one
place:

* :mod:`runtime.template_draft` — the draft **gate**: it validates the request
  artifact and evaluates the *native* ``http[0].matchers`` on the
  positive/control fixtures next to ``rq_c1.match``;
* :mod:`runtime.nuclei_runner` — the **runner**: after a scan it re-evaluates the
  same native matchers on the raw response so the JSONL record can be
  cross-checked, and it asks :func:`template_needs_body` which parts the evidence
  view must keep.

Nothing here opens a socket, executes a binary or assigns a predicate value.  A
template option this module does not understand is **reported as unsupported**;
it is never silently dropped (that is exactly the F1 defect: a second HTTP block /
``raw`` request / an un-evaluated matcher used to reach the binary un-checked).

Supported matcher surface (a deliberate subset, mirroring the D-082 draft policy):

* ``type: status`` with a non-empty ``status`` list;
* ``type: word`` / ``type: regex`` over ``part`` in ``body`` (default), ``header``,
  ``all`` (plus the multi-response ``body_N`` / ``header_N`` / ``all_N`` /
  ``location_N`` parts when a response list is supplied), with ``words`` /
  ``regex`` lists and ``condition: and|or``;
* ``type: dsl`` with a ``dsl`` list of expressions from the safe evaluator below;
* ``negative: true`` inverts one matcher, ``case-insensitive: true`` lowers both
  sides for word/regex;
* the block-level ``matchers-condition: and|or`` (required when more than one
  matcher is declared, because nuclei's implicit default would otherwise decide
  the effective matcher without this gate ever seeing it).

DSL surface (the safe evaluator, no ``eval()``): ``status`` / ``status_code``,
``body``, ``header``, ``all``, ``location``, ``content_type``, ``header("name")``,
``len(x)``, ``contains(x, 'y')``, ``contains_all(x, 'a', 'b', …)``,
``regex(x, 'p')`` / ``regex('p', x)``, ``compare_versions(x, '<= 6.3.0.1')`` and
the multi-response index forms ``body_N`` / ``header_N`` / ``status_code_N`` /
``location_N`` (N = the 1-based request index).  Bare identifiers (``version``)
resolve from the template/extracted variable map **only when one is supplied**;
otherwise — and for every unknown operand/function — :class:`MatcherError` is
raised, so an expression this module cannot evaluate can never be treated as a
match.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import unquote

import yaml

from runtime import yaml_safe
#: D-093 §D5: the sha-scoped traversal registry is defined next to the path policy
#: (one registry, so the catalog, the argv gate and the per-request policy can never
#: disagree about which traversal this one hash-pinned artifact may send).
from runtime.policy import TEMPLATE_FILTER_CHAIN_ALLOWANCE, TEMPLATE_TRAVERSAL_ALLOWANCE


__all__ = [
    "MatcherError",
    "PinnedStockGateError",
    "READ_ONLY_METHODS",
    "PINNED_ALLOWED_METHODS",
    "DRAFT_GATE",
    "PINNED_STOCK_GATE",
    "ALLOWED_MATCHER_TYPES",
    "ALLOWED_MATCHER_PARTS",
    "HTTP_BLOCK_KEYS",
    "MATCHER_KEYS_BY_TYPE",
    "EXTRACTOR_TYPES",
    "evaluate_expression",
    "evaluate_match",
    "evaluate_native_matchers",
    "validate_http_artifact",
    "validate_pinned_stock_artifact",
    "request_identity",
    "template_needs_body",
    "load_pinned_artifact",
    "load_pinned_stock_artifact",
    "sha256_bytes",
]

#: A draft may only send a read-only, side-effect-free request (D-067 scope).
READ_ONLY_METHODS = ("GET", "HEAD")
#: A **hash-pinned stock** template (the D-049/D-050 authorized set) may send the
#: methods its YAML actually declares.  ``PUT`` is required by CVE-2024-28000
#: (``PUT /wp-json/wp/v2/users/<id>``); ``DELETE``/``PATCH``/``OPTIONS``/``TRACE``
#: are still refused.  This list applies **only** to the pinned-stock gate.
PINNED_ALLOWED_METHODS = ("GET", "HEAD", "POST", "PUT")

#: The two gates are named so a trace/record cannot confuse them.
DRAFT_GATE = "draft-single-readonly"          #: :func:`validate_http_artifact`
PINNED_STOCK_GATE = "pinned-stock-multirequest"  #: :func:`validate_pinned_stock_artifact`

ALLOWED_MATCHER_TYPES = ("status", "dsl", "word", "regex")
ALLOWED_MATCHER_PARTS = ("body", "header", "all")

#: Keys this gate understands on the single HTTP block.  Anything else is refused:
#: an option that reaches the binary without being gated is exactly the F1 defect.
HTTP_BLOCK_KEYS = (
    "method", "path", "headers", "matchers", "matchers-condition", "extractors",
)
#: Top-level keys a draft may carry.  ``nuclei_template_projection`` only projects
#: ``id``/``info``/``http``, so any other template-level key (``flow``, ``variables``,
#: ``stop-at-first-match``, ``signature``…) would be silently dropped before the
#: binary sees it — the gate refuses it instead of pretending it was honoured.
ALLOWED_DOCUMENT_KEYS = ("id", "info", "http", "rq_c1")
#: Options that are refused with their own reason (they change the request or its
#: execution semantics in a way this gate does not verify).
UNSUPPORTED_HTTP_KEYS = (
    "raw", "payloads", "attack", "fuzzing", "redirects", "host-redirects",
    "max-redirects", "stop-at-first-match", "cookie-reuse", "unsafe",
    "req-condition", "race", "race_count", "pipeline", "threads", "max-size",
    "skip-variables-check", "iterate-all", "global-matchers", "signature",
)
MATCHER_KEYS_BY_TYPE = {
    "status": ("type", "status", "condition", "negative"),
    "dsl": ("type", "dsl", "condition", "negative"),
    "word": ("type", "words", "part", "condition", "negative", "case-insensitive"),
    "regex": ("type", "regex", "part", "condition", "negative", "case-insensitive"),
}
#: Extractor types this gate can justify: they only read a response, and the ones
#: used by the drafts (regex / kval) are checked for a non-empty body below.
EXTRACTOR_TYPES = ("regex", "kval", "json")
EXTRACTOR_KEYS = ("type", "name", "regex", "kval", "json", "group", "part", "internal")

#: Header names that change the destination or add a credential/session.
FORBIDDEN_HEADERS = frozenset({
    "authorization", "cookie", "proxy-authorization", "host", "x-forwarded-host",
    "x-forwarded-for", "x-real-ip", "forwarded",
})

# --------------------------------------------------------------------------- #
# pinned-stock gate constants (D-091 §3) — a *different* surface from the draft
# --------------------------------------------------------------------------- #
#: Top-level keys a hash-pinned upstream template may carry.  Anything else is
#: refused: an option that reaches the binary without being gated is the F1 defect.
PINNED_STOCK_DOCUMENT_KEYS = ("id", "info", "http", "flow", "variables")
#: Keys a pinned-stock ``http`` block may carry.  ``raw`` (multi-request text) is
#: allowed here and refused by the draft gate; ``stop-at-first-match`` only shortens
#: the request list, so it is recorded rather than refused.
PINNED_STOCK_BLOCK_KEYS = (
    "method", "path", "raw", "headers", "body", "matchers", "matchers-condition",
    "extractors", "stop-at-first-match",
)
#: Options the pinned-stock gate still refuses outright.  ``redirects`` /
#: ``host-redirects`` / ``max-redirects`` change the destination (the 3xx itself is
#: the evidence, D-070 v4); ``payloads``/``attack``/``fuzzing`` turn one block into a
#: request set the gate does not enumerate; ``unsafe`` asks the engine to ignore its
#: own request limits; ``cookie-reuse``/``req-condition`` change response binding.
PINNED_STOCK_REFUSED_KEYS = (
    "unsafe", "attack", "fuzzing", "payloads", "redirects", "host-redirects",
    "max-redirects", "cookie-reuse", "req-condition", "race", "race_count",
    "pipeline", "threads", "max-size", "skip-variables-check", "iterate-all",
    "global-matchers", "signature",
)
#: Matcher ``part`` values nuclei also accepts and that read a response field the
#: gate already models (the ``Content-Type`` header / the status code).  The draft
#: gate keeps refusing them (its :data:`ALLOWED_MATCHER_PARTS` is unchanged).
PINNED_STOCK_EXTRA_MATCHER_PARTS = ("content_type", "content-type", "status_code", "status")
#: Matcher keys the pinned-stock gate accepts on top of :data:`MATCHER_KEYS_BY_TYPE`:
#: ``name``/``internal`` are nuclei metadata (they neither change the request nor the
#: boolean the matcher produces).
PINNED_STOCK_MATCHER_EXTRA_KEYS = ("name", "internal")
#: Extractor types a stock template may use.  ``dsl`` extractors only format output
#: (``"WP_USERNAME: "+ username``); the read-only types are the draft set.
PINNED_STOCK_EXTRACTOR_TYPES = ("regex", "kval", "json", "dsl")
PINNED_STOCK_EXTRACTOR_KEYS = (
    "type", "name", "regex", "kval", "json", "group", "part", "internal", "dsl",
)
#: A credential header is refused even on a pinned-stock template: it would make the
#: run authenticated, which D-067 excludes.  A template-set ``Cookie`` (28000's
#: ``litespeed_role=1``) is allowed but recorded, so the trace names it.
PINNED_STOCK_FORBIDDEN_HEADERS = frozenset({"authorization", "proxy-authorization"})
#: Session headers a pinned template may set itself (recorded, never treated as a
#: stored credential).
PINNED_STOCK_SESSION_HEADERS = frozenset({"cookie"})
#: Path fragments that mean CGI / a shell invocation.  The LFI-read branch of
#: CVE-2021-41773 used to be ``GET /icons/…/etc/passwd`` (measured 403 direct on the
#: lab state, D-093 §D5); the authorized read is the exact V12 GET
#: ``GET /cgi-bin/.%2e/…/etc/passwd``, which touches this token as a *file read*.
#: It is allowed only for that one artifact sha + that one raw path
#: (:data:`runtime.policy.TEMPLATE_TRAVERSAL_ALLOWANCE`); the stock template's
#: ``/cgi-bin/…/bin/sh`` branch and every other CGI request stay refused.
CGI_PATH_TOKENS = ("/cgi-bin/",)
SHELL_PATH_TOKENS = ("/bin/sh", "/bin/bash")
#: **D-103**: a request header whose value carries a PHP stream wrapper is a
#: code-execution primitive (``php://filter`` turns an ``include`` into chosen PHP;
#: ``data://``/``phar://``/``expect://`` are the same class of wrapper).  The
#: pinned-stock gate refuses that shape for every artifact; only the exact sha256 in
#: :data:`runtime.policy.TEMPLATE_FILTER_CHAIN_ALLOWANCE` — with the exact method,
#: path, header name and whole header value — is admitted.  No pinned template in
#: the reviewed set carries any of these tokens (checked on the 19 stock files).
CODE_EXEC_HEADER_TOKENS = ("php://", "data://", "phar://", "expect://")

#: Upper bound on the recorded body preview so a trace stays small.
BODY_PREVIEW_BYTES = 160

#: **The narrow D-049 password-reset allowance (D-092 §7).**  Exactly one
#: hash-pinned template may declare ``payloads``: CVE-2023-32243, whose
#: ``payloads: {password: ["{{randstr}}"]}`` *is* the password-reset primitive (a
#: single random-string field, no dictionary, no variable-length request set).
#: The allowance is keyed by the artifact sha256, so any edit of the template
#: changes the sha and the allowance stops applying.  Every other template's
#: ``payloads`` stays refused; nothing here executes anything.
PINNED_STOCK_ALLOWED_PAYLOADS = {
    "aea91a9a6484bd2d378365ec2444db7dcd20f3bb59a5fb033573193589fa0cc6": {
        "fields": {"password": ("{{randstr}}",)},
        "note": "CVE-2023-32243 password-reset primitive (D-049/D-092 §7)",
    },
}
#: The redirect flags that one template's flow needs.  They are **recorded**, not
#: followed by us; the binary's own scan flags stay redirect-free (D-070 v4) and
#: the 3xx response of a hop is still the observation.
PINNED_STOCK_ALLOWED_REDIRECT_FLAGS = {
    "aea91a9a6484bd2d378365ec2444db7dcd20f3bb59a5fb033573193589fa0cc6": {
        "host-redirects": True,
        "max-redirects": (1, 5),
        "note": "CVE-2023-32243 6-request reset flow (D-092 §7)",
    },
}



class MatcherError(ValueError):
    """A template/matcher cannot be evaluated (never a research result)."""


class PinnedStockGateError(MatcherError):
    """A pinned-stock artifact is not eligible for the native runner."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------- #
# safe expression evaluator (the ``rq_c1.match`` / dsl subset; no eval())
# --------------------------------------------------------------------------- #
def _split_top(expression: str, operator: str) -> Optional[List[str]]:
    parts: List[str] = []
    depth = 0
    quote = None
    index = 0
    start = 0
    while index < len(expression):
        char = expression[index]
        if quote is not None:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = None
        elif char in ("'", '"'):
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif depth == 0 and expression.startswith(operator, index):
            parts.append(expression[start:index])
            index += len(operator)
            start = index
            continue
        index += 1
    if not parts:
        return None
    parts.append(expression[start:])
    return parts


def _strip_parens(atom: str) -> str:
    atom = atom.strip()
    while atom.startswith("(") and atom.endswith(")"):
        depth = 0
        balanced = True
        for index, char in enumerate(atom):
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0 and index != len(atom) - 1:
                    balanced = False
                    break
        if not balanced:
            break
        atom = atom[1:-1].strip()
    return atom


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        inner = value[1:-1]
        if value[0] == '"':
            inner = inner.replace('\\"', '"').replace("\\\\", "\\")
        return inner
    return value


_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_INDEXED_OPERAND_RE = re.compile(r"^(body|header|status_code|location|all)_(\d+)$", re.IGNORECASE)
_FUNCTION_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\((.*)\)$", re.DOTALL)
_VERSION_OPS = frozenset({"==", "!=", ">=", "<=", ">", "<"})


def _header_block(headers) -> str:
    return "\n".join(f"{name}: {value}" for name, value in _header_pairs(headers))


def _header_map(headers) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for name, value in _header_pairs(headers):
        out.setdefault(name.lower(), value)
    return out


def _indexed_response(name: str, responses: Optional[Sequence[dict]],
                     *, pinned_stock: bool = False):
    """Resolve ``body_N`` / ``header_N`` / ``status_code_N`` / ``location_N``.

    ``N`` is the **1-based** request index of the template's response list.  An
    index that was not observed yet resolves to an empty value (no match) rather
    than raising: in a ``flow`` template the Nth response may simply not exist.
    The indexed operands belong to the pinned-stock DSL: the draft gate never
    supplies ``pinned_stock=True``, so its expression surface is unchanged.
    """
    match = _INDEXED_OPERAND_RE.match(name.strip())
    if not match:
        return None
    if not pinned_stock:
        raise MatcherError(
            f"operand {name!r} is a pinned-stock multi-response operand; the draft DSL "
            "subset does not evaluate it"
        )
    if responses is None:
        raise MatcherError(
            f"operand {name!r} needs the multi-response list; this evaluation only has "
            "one response (pass responses=[...] to enable body_N/header_N indexing)"
        )
    kind = match.group(1).lower()
    index = int(match.group(2))
    if index < 1:
        raise MatcherError(f"operand {name!r}: the request index is 1-based")
    if index > len(responses):
        return ""
    response = responses[index - 1] or {}
    if kind == "body":
        return str(response.get("body") or "")
    if kind == "header":
        return _header_block(response.get("headers"))
    if kind == "all":
        return _header_block(response.get("headers")) + "\n\n" + str(response.get("body") or "")
    if kind == "location":
        return _header_map(response.get("headers")).get("location") or ""
    status = response.get("status")
    return "" if status in (None, "") else str(status)


def _lhs_value(name: str, *, status: int, body: str, headers: Dict[str, str],
               responses: Optional[Sequence[dict]] = None,
               variables: Optional[Dict[str, object]] = None,
               pinned_stock: bool = False) -> str:
    """Resolve one DSL operand to text.

    Unknown operands raise :class:`MatcherError` (fail closed).  A bare identifier
    is a template/extracted variable and is only accepted when the caller supplied
    a variable map; an unresolved variable is the empty string (no match).

    ``pinned_stock=True`` enables the operands the pinned-stock templates use and
    the draft subset did not have: the bare ``header``/``all``/``status_code``/
    ``content_type`` aliases, ``to_lower`` and the ``body_N``-style index forms.
    With the default (draft) context they raise exactly as before.
    """
    name = name.strip()
    lowered = name.lower()

    function = _FUNCTION_RE.match(name)
    if function and function.group(1).lower() in ("to_lower", "tolower"):
        tool = function.group(1).lower()
        if tool == "to_lower" and not pinned_stock:
            raise MatcherError(
                "unsupported matcher operand 'to_lower(…)': the draft subset only has tolower()"
            )
        inner = function.group(2)
        return _lhs_value(inner, status=status, body=body, headers=headers,
                          responses=responses, variables=variables,
                          pinned_stock=pinned_stock).lower()

    indexed = _indexed_response(name, responses, pinned_stock=pinned_stock)
    if indexed is not None:
        return indexed

    if lowered == "body":
        return body
    if lowered == "location":
        return headers.get("location") or ""
    if lowered.startswith("header(") and lowered.endswith(")"):
        return headers.get(_unquote(name[name.index("(") + 1:-1]).lower(), "")
    if pinned_stock:
        if lowered == "header":
            return _header_block(headers)
        if lowered == "all":
            return _header_block(headers) + "\n\n" + body
        if lowered in ("status", "status_code"):
            return str(status)
        if lowered in ("content_type", "content-type"):
            return headers.get("content-type") or ""
    if _IDENT_RE.match(name):
        if variables is None:
            raise MatcherError(
                f"unsupported matcher operand {name!r} (no template/extracted variables in "
                "this evaluation)"
            )
        if name not in variables:
            # Fail closed on a typo: the caller passes the template's complete variable
            # name set (declared ``variables:`` + every extractor ``name``), with "" for
            # a value not yet observed.  An identifier outside that set is not a variable
            # and is refused instead of silently comparing against "".
            raise MatcherError(
                f"unsupported matcher operand {name!r} (not a declared or extracted template "
                f"variable; known: {sorted(variables)})"
            )
        return str(variables.get(name) or "")
    raise MatcherError(f"unsupported matcher operand {name!r}")


_COMPARE = {
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    ">=": lambda a, b: a >= b,
    "<=": lambda a, b: a <= b,
    ">": lambda a, b: a > b,
    "<": lambda a, b: a < b,
}


def _version_key(text: str):
    """A comparable version tuple, or ``None`` when ``text`` is not numeric-dotted.

    Safe subset: every dot-separated segment must start with digits; a trailing
    suffix (``1.9.1-beta``) is ignored.  ``None`` means "cannot compare", which a
    caller treats as *no match* for a resolved value and as a gate failure for a
    literal written in the template.
    """
    key = []
    for segment in str(text).strip().split("."):
        match = re.match(r"^(\d+)", segment.strip())
        if not match:
            return None
        key.append(int(match.group(1)))
    return tuple(key)


def _compare_versions(left: str, op: str, right: str) -> bool:
    if op not in _VERSION_OPS:
        raise MatcherError(f"compare_versions() operator {op!r} is not {sorted(_VERSION_OPS)}")
    left_key = _version_key(left)
    if left_key is None:
        return False  # an unresolved/unparsable observed version never matches
    right_key = _version_key(right)
    if right_key is None:
        raise MatcherError(f"compare_versions() compares against an invalid version {right!r}")
    width = max(len(left_key), len(right_key))
    left_key = left_key + (0,) * (width - len(left_key))
    right_key = right_key + (0,) * (width - len(right_key))
    return bool(_COMPARE[op](left_key, right_key))


def _eval_atom(atom: str, *, status: int, body: str, headers: Dict[str, str],
               responses: Optional[Sequence[dict]] = None,
               variables: Optional[Dict[str, object]] = None,
               pinned_stock: bool = False) -> bool:
    context = {"status": status, "body": body, "headers": headers,
               "responses": responses, "variables": variables,
               "pinned_stock": pinned_stock}
    atom = _strip_parens(atom)
    if not atom:
        raise MatcherError("empty matcher expression")

    nested = _split_top(atom, "||")
    if nested:
        return any(_eval_atom(part, **context) for part in nested)
    nested = _split_top(atom, "&&")
    if nested:
        return all(_eval_atom(part, **context) for part in nested)
    if atom.startswith("!"):
        return not _eval_atom(atom[1:], **context)
    if atom.lower() == "true":
        return True
    if atom.lower() == "false":
        return False

    # status of the deciding response (the draft subset) ------------------ #
    match = re.match(r"^status\s*(==|!=|>=|<=|>|<)\s*(\d{3})$", atom)
    if match:
        return _COMPARE[match.group(1)](status, int(match.group(2)))

    # pinned-stock aliases: status_code and status_code_N ---------------- #
    match = re.match(r"^(status_code)\s*(==|!=|>=|<=|>|<)\s*(\d{3})$", atom, re.IGNORECASE)
    if match:
        if not pinned_stock:
            raise MatcherError(
                f"unsupported matcher expression {atom!r}: the draft subset only has status"
            )
        return _COMPARE[match.group(2)](status, int(match.group(3)))

    match = re.match(r"^status_code_(\d+)\s*(==|!=|>=|<=|>|<)\s*(\d{3})$", atom)
    if match:
        observed = _indexed_response(f"status_code_{match.group(1)}", responses,
                                     pinned_stock=pinned_stock)
        if observed in (None, ""):
            return False
        return _COMPARE[match.group(2)](int(observed), int(match.group(3)))

    # len(<operand>) ---------------------------------------------------- #
    match = re.match(r"^len\((.+)\)\s*(==|!=|>=|<=|>|<)\s*(\d+)$", atom, re.DOTALL)
    if match:
        value = _lhs_value(match.group(1), **context)
        return _COMPARE[match.group(2)](len(value), int(match.group(3)))

    function = _FUNCTION_RE.match(atom)
    if function:
        return _eval_function(function.group(1).lower(), function.group(2), atom, **context)

    raise MatcherError(f"unsupported matcher expression {atom!r}")


def _eval_function(name: str, arguments: str, atom: str, *, status: int, body: str,
                   headers: Dict[str, str], responses: Optional[Sequence[dict]] = None,
                   variables: Optional[Dict[str, object]] = None,
                   pinned_stock: bool = False) -> bool:
    context = {"status": status, "body": body, "headers": headers,
               "responses": responses, "variables": variables,
               "pinned_stock": pinned_stock}
    split = _split_top(arguments, ",")
    split = [item for item in (split or [])]

    if name == "contains":
        if len(split) != 2:
            raise MatcherError(f"contains() needs exactly two arguments: {atom!r}")
        return _unquote(split[1]) in _lhs_value(split[0], **context)

    if name == "contains_all":
        if not pinned_stock:
            raise MatcherError(
                f"contains_all() is a pinned-stock evaluator function; the draft subset does "
                f"not evaluate it ({atom!r})"
            )
        if len(split) < 3:
            raise MatcherError(
                f"contains_all() needs an operand and at least two needles: {atom!r}"
            )
        text = _lhs_value(split[0], **context)
        return all(_unquote(item) in text for item in split[1:])

    if name == "regex":
        if len(split) != 2:
            raise MatcherError(f"regex() needs exactly two arguments: {atom!r}")
        # nuclei's signature is regex(pattern, input); the historical gate form
        # regex(input, pattern) is kept working.  A quoted first argument is
        # always the pattern (an operand is never quoted), so the two orders can
        # never be confused.
        if _unquote(split[0]) != split[0].strip():
            if not pinned_stock:
                raise MatcherError(
                    f"regex(pattern, input) is the pinned-stock argument order; the draft "
                    f"subset only evaluates regex(input, pattern) ({atom!r})"
                )
            pattern, text = _unquote(split[0]), _lhs_value(split[1], **context)
        else:
            text, pattern = _lhs_value(split[0], **context), _unquote(split[1])
        try:
            return re.search(pattern, text, re.MULTILINE) is not None
        except re.error as exc:
            raise MatcherError(f"invalid regex {pattern!r}: {exc}") from exc

    if name == "compare_versions":
        if not pinned_stock:
            raise MatcherError(
                f"compare_versions() is a pinned-stock evaluator function; the draft subset "
                f"does not evaluate it ({atom!r})"
            )
        if len(split) == 2:
            operand, spec = split
            match = re.match(
                r"^\s*(<=|>=|==|!=|<|>)\s*([A-Za-z0-9][A-Za-z0-9.+_-]*)\s*$",
                _unquote(spec),
            )
            if not match:
                raise MatcherError(
                    f"compare_versions() second argument must be '<op> <version>': {atom!r}"
                )
            op, version = match.group(1), match.group(2)
        elif len(split) == 3:
            operand = split[0]
            op = _unquote(split[1]).strip()
            version = _unquote(split[2]).strip()
        else:
            raise MatcherError(
                f"compare_versions() needs two or three arguments: {atom!r}"
            )
        observed = _lhs_value(operand, **context)
        return _compare_versions(observed, op, version)

    raise MatcherError(f"unsupported matcher function {name!r} in {atom!r}")


def evaluate_expression(expression: str, *, status: int, body: str,
                        headers: Optional[Dict[str, str]] = None,
                        responses: Optional[Sequence[dict]] = None,
                        variables: Optional[Dict[str, object]] = None,
                        pinned_stock: bool = False) -> bool:
    """Evaluate one nuclei-dsl-style expression against one response.

    ``responses`` (optional) is the ordered per-request response list of a
    multi-request template (``[{"status","body","headers"}, …]``); it enables the
    ``body_N`` / ``header_N`` / ``status_code_N`` operands.  ``variables``
    (optional) enables bare identifiers such as ``version`` extracted by an earlier
    request; without it such an operand raises :class:`MatcherError`.

    ``pinned_stock=True`` selects the **pinned-stock** DSL surface (the indexed
    operands, ``contains_all``, ``compare_versions``, ``to_lower``, the
    ``header``/``all``/``status_code``/``content_type`` aliases and nuclei's
    ``regex(pattern, input)`` order).  The default is the draft subset, so a
    model-authored template cannot reach the wider surface.
    """
    if not isinstance(expression, str) or not expression.strip():
        raise MatcherError("empty match expression")
    return bool(_eval_atom(expression, status=int(status), body=body or "",
                           headers=dict(headers or {}), responses=responses,
                           variables=variables, pinned_stock=pinned_stock))


def evaluate_match(expression: str, *, status: int, body: str,
                   headers: Optional[Dict[str, str]] = None,
                   responses: Optional[Sequence[dict]] = None,
                   variables: Optional[Dict[str, object]] = None,
                   pinned_stock: bool = False) -> bool:
    """Backwards-compatible alias of :func:`evaluate_expression`."""
    return evaluate_expression(expression, status=status, body=body, headers=headers,
                               responses=responses, variables=variables,
                               pinned_stock=pinned_stock)


# --------------------------------------------------------------------------- #
# response view + native (template) matcher evaluation
# --------------------------------------------------------------------------- #
def _header_pairs(headers) -> List[Tuple[str, str]]:
    if not headers:
        return []
    if isinstance(headers, dict):
        return [(str(name), str(value)) for name, value in headers.items()]
    pairs: List[Tuple[str, str]] = []
    for item in headers:
        if isinstance(item, (tuple, list)) and len(item) == 2:
            pairs.append((str(item[0]), str(item[1])))
        elif isinstance(item, str) and ":" in item:
            name, value = item.split(":", 1)
            pairs.append((name.strip(), value.strip()))
    return pairs


def _response_view(*, status: int, body: str, headers,
                   responses: Optional[Sequence[dict]] = None,
                   variables: Optional[Dict[str, object]] = None,
                   pinned_stock: bool = False) -> dict:
    pairs = _header_pairs(headers)
    header_block = "\n".join(f"{name}: {value}" for name, value in pairs)
    header_map: Dict[str, str] = {}
    for name, value in pairs:
        header_map.setdefault(name.lower(), value)
    return {
        "status": int(status),
        "body": body or "",
        "header_block": header_block,
        "header_map": header_map,
        "all": header_block + "\n\n" + (body or ""),
        "responses": responses,
        "variables": variables,
        "pinned_stock": bool(pinned_stock),
    }


def _part_text(view: dict, part: str) -> str:
    if part == "body":
        return view["body"]
    if part == "header":
        return view["header_block"]
    if part == "all":
        return view["all"]
    if part in ("content_type", "content-type") and view.get("pinned_stock"):
        return view["header_map"].get("content-type") or ""
    if part in ("status_code", "status") and view.get("pinned_stock"):
        return str(view["status"])
    if view.get("pinned_stock"):
        indexed = _indexed_response(part, view.get("responses"), pinned_stock=True)
        if indexed is not None:
            return indexed
    raise MatcherError(
        f"unsupported matcher part {part!r} (allowed: {ALLOWED_MATCHER_PARTS} or, on the "
        "pinned-stock path, body_N/header_N/all_N/location_N)"
    )


def _evaluate_one(matcher: dict, view: dict) -> bool:
    kind = str(matcher.get("type") or "")
    if kind not in ALLOWED_MATCHER_TYPES:
        raise MatcherError(f"matcher type {kind!r} is not supported")
    condition = str(matcher.get("condition") or "or").strip().lower()
    if condition not in ("and", "or"):
        raise MatcherError(f"matcher condition {condition!r} is not and/or")
    combine = all if condition == "and" else any

    if kind == "status":
        values = matcher.get("status")
        if isinstance(values, (int, str)):
            values = [values]
        statuses: List[int] = []
        for item in values or []:
            try:
                statuses.append(int(item))
            except (TypeError, ValueError) as exc:
                raise MatcherError(f"status matcher has a non-numeric entry {item!r}") from exc
        if not statuses:
            raise MatcherError("status matcher has no status list")
        result = view["status"] in statuses
    elif kind == "dsl":
        expressions = matcher.get("dsl")
        expressions = [expressions] if isinstance(expressions, str) else list(expressions or [])
        if not expressions:
            raise MatcherError("dsl matcher has no expression")
        result = combine(
            evaluate_expression(expression, status=view["status"], body=view["body"],
                                headers=view["header_map"],
                                responses=view.get("responses"),
                                variables=view.get("variables"),
                                pinned_stock=bool(view.get("pinned_stock")))
            for expression in expressions
        )
    else:  # word / regex
        part = str(matcher.get("part") or "body").strip().lower()
        text = _part_text(view, part)
        values = matcher.get("words" if kind == "word" else "regex")
        values = [values] if isinstance(values, str) else list(values or [])
        if not values:
            raise MatcherError(f"{kind} matcher has no {'words' if kind == 'word' else 'regex'} list")
        if matcher.get("case-insensitive"):
            text = text.lower()
            values = [str(item).lower() for item in values]
        if kind == "word":
            result = combine(str(item) in text for item in values)
        else:
            def _search(item) -> bool:
                try:
                    return re.search(str(item), text, re.MULTILINE) is not None
                except re.error as exc:
                    raise MatcherError(f"invalid regex {item!r}: {exc}") from exc

            result = combine(_search(item) for item in values)

    if matcher.get("negative"):
        result = not result
    return bool(result)


def _matcher_labels(matchers: Sequence[dict]) -> List[str]:
    """One label per matcher: the type, numbered only when the type repeats."""
    counts: Dict[str, int] = {}
    for matcher in matchers:
        kind = str((matcher or {}).get("type") or "?")
        counts[kind] = counts.get(kind, 0) + 1
    seen: Dict[str, int] = {}
    labels: List[str] = []
    for matcher in matchers:
        kind = str((matcher or {}).get("type") or "?")
        if counts[kind] > 1:
            seen[kind] = seen.get(kind, 0) + 1
            labels.append(f"{kind}#{seen[kind] - 1}")
        else:
            labels.append(kind)
    return labels


def evaluate_native_matchers(matchers: Sequence[dict], *, status: int, body: str,
                             headers=None, condition: str = "or",
                             responses: Optional[Sequence[dict]] = None,
                             variables: Optional[Dict[str, object]] = None,
                             pinned_stock: bool = False) -> dict:
    """Evaluate a template's native matcher list exactly as the engine would.

    Returns ``{"matched", "branch", "condition", "per_matcher"}`` where ``branch``
    is a stable ``type:pass``/``type:fail`` list in template order (this is the
    string the D-075 24917 trace already recorded: ``dsl:pass,word:fail``).

    ``responses``/``variables`` are optional and only needed by a template whose
    matchers address ``body_N``/``header_N``/``status_code_N`` or an extracted
    variable (``compare_versions(version, …)``).  Without them those operands raise
    :class:`MatcherError`, so a multi-response matcher is never silently decided on
    the wrong response.
    """
    matchers = list(matchers or [])
    if not matchers:
        raise MatcherError("template declares no matchers, so nothing can be decided")
    combine = str(condition or "or").strip().lower()
    if combine not in ("and", "or"):
        raise MatcherError(f"matchers-condition {combine!r} is not and/or")
    view = _response_view(status=status, body=body, headers=headers,
                          responses=responses, variables=variables,
                          pinned_stock=pinned_stock)
    labels = _matcher_labels(matchers)
    results = []
    for matcher in matchers:
        results.append(_evaluate_one(matcher or {}, view))
    matched = all(results) if combine == "and" else any(results)
    branch = ",".join(
        f"{label}:{'pass' if ok else 'fail'}" for label, ok in zip(labels, results)
    )
    return {
        "matched": bool(matched),
        "branch": branch,
        "condition": combine,
        "per_matcher": [
            {"label": label, "type": str((matcher or {}).get("type") or ""), "matched": ok}
            for label, matcher, ok in zip(labels, matchers, results)
        ],
    }


# --------------------------------------------------------------------------- #
# request artifact validation (one block, one read-only request)
# --------------------------------------------------------------------------- #
def _normalise_paths(value) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value]
    return []


def _normalise_headers(value) -> List[Tuple[str, str]]:
    return _header_pairs(value)


def request_identity(block: dict) -> dict:
    """The effective request of one HTTP block (what the binary would send)."""
    paths = _normalise_paths((block or {}).get("path"))
    path = paths[0].replace("{{BaseURL}}", "") if paths else ""
    return {
        "method": str((block or {}).get("method") or "").upper(),
        "path": path or "/",
        "headers": [f"{name}: {value}" for name, value in _normalise_headers((block or {}).get("headers"))],
        "body": (block or {}).get("body"),
    }


def _validate_block(block, problems: List[str]) -> None:
    if not isinstance(block, dict):
        problems.append("http[0] must be a mapping")
        return
    for key in sorted(str(item) for item in block):
        if key in UNSUPPORTED_HTTP_KEYS:
            problems.append(
                f"http[0].{key} is refused: this gate only verifies a single explicit "
                "method/path request, so an option that changes the request or its "
                "execution would reach the binary un-checked"
            )
        elif key not in HTTP_BLOCK_KEYS:
            problems.append(
                f"http[0].{key} is not gated by this gate; refusing instead of silently "
                "dropping an option the gate does not understand"
            )

    method = str(block.get("method") or "").strip().upper()
    if method not in READ_ONLY_METHODS:
        problems.append(f"method {method!r} is not read-only {READ_ONLY_METHODS}")

    paths = _normalise_paths(block.get("path"))
    if not paths:
        problems.append("no request path")
    elif len(paths) != 1:
        problems.append(
            f"{len(paths)} request paths declared; exactly one is authorised "
            "(N paths would send N requests the gate and the run allowlist never see)"
        )

    headers = _normalise_headers(block.get("headers"))
    for name, _value in headers:
        if name.strip().lower() in FORBIDDEN_HEADERS:
            problems.append(f"header {name.strip()!r} adds a credential or changes the destination")

    matchers = block.get("matchers")
    if not isinstance(matchers, list) or not matchers:
        problems.append("no matchers")
        matchers = []
    condition = block.get("matchers-condition")
    if condition is None and len(matchers) > 1:
        problems.append(
            "http[0].matchers-condition is missing with more than one matcher: the "
            "implicit default would decide the effective matcher without this gate"
        )
    elif condition is not None and str(condition).strip().lower() not in ("and", "or"):
        problems.append(f"matchers-condition {condition!r} is not and/or")

    for index, matcher in enumerate(matchers):
        if not isinstance(matcher, dict):
            problems.append(f"matchers[{index}] must be a mapping")
            continue
        kind = str(matcher.get("type") or "")
        if kind not in ALLOWED_MATCHER_TYPES:
            problems.append(f"matchers[{index}].type {kind!r} is not read-only/allowed")
            continue
        allowed = MATCHER_KEYS_BY_TYPE[kind]
        for key in sorted(str(item) for item in matcher):
            if key not in allowed:
                problems.append(
                    f"matchers[{index}].{key} is not gated for a {kind!r} matcher; "
                    "refusing instead of silently ignoring it"
                )
        if "part" in matcher and str(matcher.get("part") or "").strip().lower() not in ALLOWED_MATCHER_PARTS:
            problems.append(
                f"matchers[{index}].part {matcher.get('part')!r} is not supported "
                f"{ALLOWED_MATCHER_PARTS}"
            )
        try:
            _evaluate_one(matcher, _response_view(status=200, body="", headers={}))
        except MatcherError as exc:
            # An expression that cannot be evaluated at all is a gate failure; a
            # matcher that simply returns False on the synthetic response is fine.
            problems.append(f"matchers[{index}]: {exc}")

    extractors = block.get("extractors")
    if extractors is None:
        extractors = []
    if not isinstance(extractors, list):
        problems.append("http[0].extractors must be a list")
        extractors = []
    for index, extractor in enumerate(extractors):
        if not isinstance(extractor, dict):
            problems.append(f"extractors[{index}] must be a mapping")
            continue
        kind = str(extractor.get("type") or "")
        if kind not in EXTRACTOR_TYPES:
            problems.append(f"extractors[{index}].type {kind!r} is not a read-only extractor")
            continue
        for key in sorted(str(item) for item in extractor):
            if key not in EXTRACTOR_KEYS:
                problems.append(f"extractors[{index}].{key} is not gated")
        payload = extractor.get("regex" if kind == "regex" else kind)
        if payload in (None, "", [], {}):
            problems.append(f"extractors[{index}] ({kind}) has no pattern/value")
        if kind == "regex":
            for pattern in (payload if isinstance(payload, list) else [payload]):
                try:
                    re.compile(str(pattern))
                except re.error as exc:
                    problems.append(f"extractors[{index}] has an invalid regex: {exc}")


def validate_http_artifact(document: dict) -> dict:
    """Validate the request artifact: exactly one HTTP block, one request.

    Returns ``{"ok", "problems", "n_blocks", "request", "matchers",
    "matchers_condition", "extractors", "needs_body"}``.  Never raises: the gate
    records the reasons and stays ``pending``.
    """
    document = document if isinstance(document, dict) else {}
    problems: List[str] = []
    for key in sorted(str(item) for item in document):
        if key not in ALLOWED_DOCUMENT_KEYS:
            problems.append(
                f"top-level key {key!r} is not projected to the nuclei template, so the gate "
                "cannot honour it; refusing instead of silently dropping it"
            )
    http = document.get("http")
    blocks = http if isinstance(http, list) else []
    if not blocks:
        problems.append("draft has no http request block")
    elif len(blocks) != 1:
        problems.append(
            f"draft declares {len(blocks)} http blocks; this gate authorises exactly one "
            "read-only request, so any extra block would be handed to the binary un-checked"
        )
    block = blocks[0] if blocks and isinstance(blocks[0], dict) else {}
    if blocks:
        _validate_block(blocks[0], problems)
    condition = str(block.get("matchers-condition") or "or").strip().lower()
    matchers = block.get("matchers") if isinstance(block.get("matchers"), list) else []
    needs_body = False
    try:
        needs_body = template_needs_body(matchers, condition=condition)
    except MatcherError:
        needs_body = True
    return {
        "ok": not problems,
        "problems": problems,
        "n_blocks": len(blocks),
        "request": request_identity(block),
        "matchers": matchers,
        "matchers_condition": condition,
        "extractors": block.get("extractors") or [],
        "needs_body": needs_body,
    }


# --------------------------------------------------------------------------- #
# pinned-stock gate (D-091 §3): the hash-pinned upstream templates
#
# This is a *separate* gate from :func:`validate_http_artifact`.  Model-generated
# drafts keep the single-read-only-request gate exactly as before; the pinned
# stock templates the D-049/D-050 authorization names are multi-block /
# multi-request / ``flow`` / ``POST`` documents and are gated here instead.  The
# two functions never call each other, and neither one accepts the other's
# artifact shape.
# --------------------------------------------------------------------------- #
def _decode_tokens(text) -> str:
    """Lowercase text with percent-encoding decoded (up to 3 layers)."""
    out = str(text or "")
    for _ in range(3):
        decoded = unquote(out)
        if decoded == out:
            break
        out = decoded
    return out.lower()


def _parse_raw_request(text, *, where: str) -> dict:
    """Parse one ``raw`` entry (a full ``METHOD PATH HTTP/1.1`` request) fail-closed."""
    if not isinstance(text, str) or not text.strip():
        raise MatcherError(f"{where}: a raw entry is not a request string")
    normalised = str(text).replace("\r\n", "\n")
    head, _separator, body = normalised.partition("\n\n")
    lines = head.split("\n")
    request_line = lines[0].strip()
    parts = request_line.split(" ")
    if len(parts) != 3:
        raise MatcherError(
            f"{where}: request line {request_line!r} is not 'METHOD PATH HTTP/x.y'"
        )
    method, path, version = parts
    if version.upper() not in ("HTTP/1.0", "HTTP/1.1"):
        raise MatcherError(f"{where}: HTTP version {version!r} is not HTTP/1.0/1.1")
    headers: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if not line.strip():
            continue
        if ":" not in line:
            raise MatcherError(f"{where}: header line {line!r} has no ':'")
        name, value = line.split(":", 1)
        if not name.strip():
            raise MatcherError(f"{where}: header line {line!r} has no name")
        headers.append((name.strip(), value.strip()))
    return {
        "method": method.strip().upper(),
        "path": path.strip(),
        "http_version": version.upper(),
        "headers": headers,
        "body": body or "",
    }


def _body_record(body: str) -> dict:
    text = str(body or "")
    preview = " ".join(text.split())
    if len(preview) > BODY_PREVIEW_BYTES:
        preview = preview[:BODY_PREVIEW_BYTES] + "…"
    return {
        "body_bytes": len(text.encode("utf-8")),
        "body_sha256": sha256_bytes(text.encode("utf-8")),
        "body_preview": preview,
        "has_body": bool(text.strip()),
    }


def _origin_relative(path) -> str:
    """Strip the nuclei ``{{BaseURL}}`` prefix so a record names a request path."""
    text = str(path or "").replace("{{BaseURL}}", "").strip()
    return text or "/"


def _code_exec_header(headers: Sequence[Tuple[str, str]]) -> Optional[Tuple[str, str, str]]:
    """The first header whose value carries a PHP stream wrapper, or ``None``.

    D-103: such a header is a code-execution primitive and is refused unless the
    artifact's sha-scoped allowance authorises the whole request.
    """
    for name, value in headers or ():
        lowered = str(value or "").lower()
        for token in CODE_EXEC_HEADER_TOKENS:
            if token in lowered:
                return str(name).strip().lower(), str(value), token
    return None


def _gate_one_request(*, method: str, path: str, headers: Sequence[Tuple[str, str]],
                      body: str, http_version: str, block_index: int, request_index: int,
                      problems: List[str],
                      traversal_reads: Sequence[str] = (),
                      filter_chain_allowance: Optional[dict] = None) -> dict:
    """Gate **one** request of a pinned-stock template and record it verbatim.

    ``traversal_reads`` is the sha-scoped allowance of :data:`TEMPLATE_TRAVERSAL_ALLOWANCE`
    for *this* artifact (D-093 §D5): an exact ``GET``/``HEAD`` path that lists it is a
    read-only LFI measurement, not a CGI/shell request.  Anything else under
    ``/cgi-bin/``, and every ``/bin/sh`` / ``/bin/bash`` request, stays refused.

    ``filter_chain_allowance`` is the sha-scoped allowance of
    :data:`runtime.policy.TEMPLATE_FILTER_CHAIN_ALLOWANCE` (D-103).  A header value
    carrying a ``php://`` stream wrapper is refused unless that allowance matches
    this exact request (method + path + header name + whole header value).
    """
    label = f"http[{block_index}].request[{request_index}]"
    allowed_reads = {
        _decode_tokens(entry) for entry in (traversal_reads or []) if isinstance(entry, str)
    }
    blocked: Optional[str] = None
    code_exec_header = _code_exec_header(headers)
    code_exec_allowed = False

    if method not in PINNED_ALLOWED_METHODS:
        blocked = (
            f"method {method!r} is not one of {PINNED_ALLOWED_METHODS} "
            "(only the pinned-stock methods are allowed; DELETE/PATCH/… stay refused)"
        )
    elif not path:
        blocked = "no request path"
    elif any(char in path for char in (" ", "\r", "\n", "\t")):
        blocked = f"path {path!r} carries whitespace/control characters"
    elif not (path.startswith("/") or "{{" in path):
        blocked = f"path {path!r} is neither origin-rooted nor a template variable"

    if blocked is None:
        decoded_path = _decode_tokens(path)
        cgi = next((token for token in CGI_PATH_TOKENS if token in decoded_path), None)
        if cgi and not (decoded_path in allowed_reads and method in ("GET", "HEAD")):
            blocked = (
                f"CGI request ({cgi!r} in {path!r}): CGI is never enabled, so this request "
                "is refused (the LFI-read branch of CVE-2021-41773 does not use /cgi-bin/)"
            )
        else:
            decoded_body = _decode_tokens(body)
            shell = next(
                (token for token in SHELL_PATH_TOKENS
                 if token in decoded_path or token in decoded_body),
                None,
            )
            if shell:
                blocked = (
                    f"shell invocation ({shell!r} in the request): command execution is "
                    "outside the pinned-stock gate"
                )

    if blocked is None and method in ("GET", "HEAD") and str(body or "").strip():
        blocked = f"{method} with a request body is not gated"

    # D-103: a php:// stream wrapper in a header is code execution.  It is admitted
    # only for the one sha-scoped artifact, and only when the whole request matches
    # the allowance entry (a different chain, command, path or method is refused).
    if blocked is None and code_exec_header is not None:
        from runtime.policy import filter_chain_allowance_hit

        header_name, header_value, header_token = code_exec_header
        code_exec_allowed = filter_chain_allowance_hit(
            filter_chain_allowance, method=method, path=path,
            header=header_name, value=header_value,
        )
        if not code_exec_allowed:
            blocked = (
                f"request header {header_name!r} carries a {header_token!r} stream "
                "wrapper: that turns an include into code execution and is refused "
                "unless the artifact's sha256 is in the sha-scoped filter-chain allowance "
                "and this exact request (method, path, header, whole value) matches it "
                "(D-103 admits one artifact only)"
            )

    credential = sorted({
        name.strip().lower() for name, _value in headers
        if name.strip().lower() in PINNED_STOCK_FORBIDDEN_HEADERS
    })
    if blocked is None and credential:
        blocked = (
            f"header(s) {credential} add a credential/session; the run is unauthenticated "
            "(D-067)"
        )
    # A template-set Cookie (28000's ``litespeed_role=1``) is not a stored
    # credential and is allowed, but it is named in the record so the trace never
    # hides that the request carried session state.
    session = sorted({
        name.strip().lower() for name, _value in headers
        if name.strip().lower() in PINNED_STOCK_SESSION_HEADERS
    })

    record = {
        "block": block_index,
        "request": request_index,
        "method": method,
        "path": path,
        "http_version": http_version,
        "headers": [f"{name}: {value}" for name, value in headers],
        "credential_headers": credential,
        "session_headers": session,
        # D-093 §D5: this request's path is authorised by the sha-scoped traversal
        # allowance, recorded so the trace shows why a traversal-shaped read is legal.
        "traversal_allowance": bool(
            allowed_reads and _decode_tokens(path) in allowed_reads
        ),
        # D-103: the request carries a php:// wrapper in a header (code execution)
        # and whether the sha-scoped allowance admitted exactly this request.
        "code_exec_header": (code_exec_header[0] if code_exec_header else None),
        "filter_chain_allowance": bool(code_exec_allowed),
        "allowed": blocked is None,
        "blocked_reason": blocked,
    }
    record.update(_body_record(body))
    if blocked:
        problems.append(f"{label}: {blocked}")
    return record


def _validate_pinned_matchers(block: dict, label: str, problems: List[str],
                              *, variables: Optional[Dict[str, object]] = None) -> List[dict]:
    matchers = block.get("matchers")
    if matchers is None:
        matchers = []
    if not isinstance(matchers, list):
        problems.append(f"{label}.matchers must be a list")
        return []
    condition = block.get("matchers-condition")
    if condition is None and len(matchers) > 1:
        problems.append(
            f"{label}.matchers-condition is missing with more than one matcher: the implicit "
            "default would decide the effective matcher without this gate"
        )
    elif condition is not None and str(condition).strip().lower() not in ("and", "or"):
        problems.append(f"{label}.matchers-condition {condition!r} is not and/or")
    for index, matcher in enumerate(matchers):
        where = f"{label}.matchers[{index}]"
        if not isinstance(matcher, dict):
            problems.append(f"{where} must be a mapping")
            continue
        kind = str(matcher.get("type") or "")
        if kind not in ALLOWED_MATCHER_TYPES:
            problems.append(f"{where}.type {kind!r} is not supported {ALLOWED_MATCHER_TYPES}")
            continue
        allowed = MATCHER_KEYS_BY_TYPE[kind] + PINNED_STOCK_MATCHER_EXTRA_KEYS
        for key in sorted(str(item) for item in matcher):
            if key not in allowed:
                problems.append(f"{where}.{key} is not gated for a {kind!r} matcher")
        part = matcher.get("part")
        if part is not None:
            lowered = str(part).strip().lower()
            if (lowered not in ALLOWED_MATCHER_PARTS
                    and lowered not in PINNED_STOCK_EXTRA_MATCHER_PARTS
                    and not _INDEXED_OPERAND_RE.match(lowered)):
                problems.append(f"{where}.part {part!r} is not a supported response part")
        if matcher.get("condition") is not None and str(
                matcher.get("condition")).strip().lower() not in ("and", "or"):
            problems.append(f"{where}.condition {matcher.get('condition')!r} is not and/or")
        try:
            _evaluate_one(matcher, _response_view(status=200, body="", headers={},
                                                 responses=[],
                                                 variables=dict(variables or {}),
                                                 pinned_stock=True))
        except MatcherError as exc:
            # An expression this evaluator cannot parse is a gate failure; a matcher
            # that is simply False on the synthetic response is fine.  ``responses=[]``
            # and ``variables={}`` let a multi-response/variable operand parse without
            # pretending any response was observed.
            problems.append(f"{where}: {exc}")
    return list(matchers)


def _validate_pinned_extractors(block: dict, label: str, problems: List[str]) -> List[dict]:
    extractors = block.get("extractors")
    if extractors is None:
        return []
    if not isinstance(extractors, list):
        problems.append(f"{label}.extractors must be a list")
        return []
    for index, extractor in enumerate(extractors):
        where = f"{label}.extractors[{index}]"
        if not isinstance(extractor, dict):
            problems.append(f"{where} must be a mapping")
            continue
        kind = str(extractor.get("type") or "")
        if kind not in PINNED_STOCK_EXTRACTOR_TYPES:
            problems.append(
                f"{where}.type {kind!r} is not one of {PINNED_STOCK_EXTRACTOR_TYPES}"
            )
            continue
        for key in sorted(str(item) for item in extractor):
            if key not in PINNED_STOCK_EXTRACTOR_KEYS:
                problems.append(f"{where}.{key} is not gated")
        payload = extractor.get(kind)
        if kind == "dsl":
            continue  # output formatting only
        if payload in (None, "", [], {}):
            problems.append(f"{where} ({kind}) has no pattern/value")
        if kind == "regex":
            for pattern in (payload if isinstance(payload, list) else [payload]):
                try:
                    re.compile(str(pattern))
                except re.error as exc:
                    problems.append(f"{where} has an invalid regex: {exc}")
    return list(extractors)


def _parse_pinned_flow(flow, n_blocks: int) -> dict:
    """Parse a nuclei ``flow`` built from ``http(N)``, ``&&``, ``||`` and ``( )``.

    Anything else — ``js``, ``code``, ``template(…)``, ``for-each``, a bare
    identifier — is refused: the gate can only account for requests it can
    enumerate, and a flow form it cannot read would schedule an unknown request.
    """
    text = str(flow or "")
    if not text.strip():
        raise MatcherError("flow is empty")
    tokens: List[Tuple[str, Optional[int]]] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char.isspace():
            index += 1
            continue
        match = re.match(r"http\(\s*(\d+)\s*\)", text[index:])
        if match:
            tokens.append(("http", int(match.group(1))))
            index += match.end()
            continue
        if text.startswith("&&", index):
            tokens.append(("&&", None))
            index += 2
            continue
        if text.startswith("||", index):
            tokens.append(("||", None))
            index += 2
            continue
        if char == "(":
            tokens.append(("(", None))
            index += 1
            continue
        if char == ")":
            tokens.append((")", None))
            index += 1
            continue
        raise MatcherError(
            f"flow {text!r}: {text[index:index + 16]!r} is not supported (only http(N), "
            "&&, || and parentheses are gated)"
        )
    position = [0]
    referenced: List[int] = []

    def peek():
        return tokens[position[0]] if position[0] < len(tokens) else (None, None)

    def take(kind: str):
        token = peek()
        if token[0] != kind:
            raise MatcherError(f"flow {text!r}: expected {kind!r}, found {token[0]!r}")
        position[0] += 1
        return token

    def factor():
        token = peek()
        if token[0] == "http":
            take("http")
            block_number = int(token[1])
            if not 1 <= block_number <= n_blocks:
                raise MatcherError(
                    f"flow {text!r}: http({block_number}) is outside the "
                    f"{n_blocks} declared http block(s)"
                )
            if block_number in referenced:
                raise MatcherError(
                    f"flow {text!r}: http({block_number}) is referenced more than once"
                )
            referenced.append(block_number)
        elif token[0] == "(":
            take("(")
            expression()
            take(")")
        else:
            raise MatcherError(f"flow {text!r}: unsupported term {token[0]!r}")

    def term():
        factor()
        while peek()[0] == "&&":
            take("&&")
            factor()

    def expression():
        term()
        while peek()[0] == "||":
            take("||")
            term()

    expression()
    if position[0] != len(tokens):
        raise MatcherError(f"flow {text!r}: trailing tokens after a complete expression")
    return {
        "flow": text.strip(),
        "blocks": referenced,
        "operators": sorted({token[0] for token in tokens if token[0] in ("&&", "||")}),
        "unreferenced_blocks": [n for n in range(1, n_blocks + 1) if n not in referenced],
    }


def _payload_allowance_problems(payloads, allowance: dict, label: str,
                                problems: List[str]) -> Optional[dict]:
    """Check the single allowed ``payloads`` field (D-092 §7 password-reset).

    Returns the recorded payload spec when the allowance covers it, else
    ``None`` after appending a refusal reason.  Only a dict of named fields, each
    a list holding exactly the allowed literal(s), is accepted: a payload
    dictionary or a variable-length set would turn one gated block into a request
    set this gate never enumerated.
    """
    if not allowance:
        problems.append(
            f"{label}.payloads is refused by the pinned-stock gate: only the single "
            "password-reset template sha256 named in PINNED_STOCK_ALLOWED_PAYLOADS may "
            "declare one {{randstr}} field (D-049/D-092 §7)"
        )
        return None
    if not isinstance(payloads, dict) or not payloads:
        problems.append(f"{label}.payloads must be a non-empty mapping of named fields")
        return None
    fields = dict(allowance.get("fields") or {})
    if set(str(key) for key in payloads) != set(fields):
        problems.append(
            f"{label}.payloads declares {sorted(str(k) for k in payloads)}; the allowance "
            f"covers exactly {sorted(fields)}"
        )
        return None
    recorded = {}
    for name, allowed_values in fields.items():
        values = payloads.get(name)
        if not isinstance(values, (list, tuple)) or len(values) != 1:
            problems.append(
                f"{label}.payloads.{name} must be a one-element list (the allowed literal is "
                f"{list(allowed_values)})"
            )
            return None
        if str(values[0]) not in tuple(str(item) for item in allowed_values):
            problems.append(
                f"{label}.payloads.{name} value {values[0]!r} is not the allowed literal "
                f"{list(allowed_values)}"
            )
            return None
        recorded[str(name)] = [str(values[0])]
    return recorded


def validate_pinned_stock_artifact(document: dict, *, cve_id: Optional[str] = None,
                                   artifact_sha256: Optional[str] = None) -> dict:
    """Validate a **hash-pinned upstream** nuclei template (D-091 §3).

    Accepts what the stock templates really are — several ``http`` blocks, several
    ``raw``/``path`` requests per block, ``flow: http(1) && http(2)`` and ``POST``/
    ``PUT`` — and refuses what stays outside the authorization:

    * any document carrying ``rq_c1`` (that is a model draft: the draft gate
      :func:`validate_http_artifact` is the only gate that may validate it);
    * ``unsafe``, ``attack``, ``fuzzing``, ``payloads``, ``redirects``,
      ``host-redirects``, ``max-redirects`` (and the other engine options in
      :data:`PINNED_STOCK_REFUSED_KEYS`);
    * any ``/cgi-bin/`` request or any request whose path/body invokes
      ``/bin/sh``/``/bin/bash`` (CGI is never enabled) — **except** the exact
      read-only LFI GET of the one artifact whose sha256 is in
      :data:`runtime.policy.TEMPLATE_TRAVERSAL_ALLOWANCE` (D-093 §D5);
    * a request header whose value carries a ``php://`` stream wrapper (a
      code-execution primitive) — **except** the exact request of the one artifact
      whose sha256 is in :data:`runtime.policy.TEMPLATE_FILTER_CHAIN_ALLOWANCE`
      (D-103: the CVE-2023-6553 impact artifact, one hard-coded ``id``);
    * a method outside :data:`PINNED_ALLOWED_METHODS`, a credential header, a GET
      with a body, an origin-relative path, an unevaluable matcher, a flow form the
      gate cannot enumerate, a template id that is not the pinned CVE.

    **One narrow exception** (D-049/D-092 §7): when ``artifact_sha256`` is the
    password-reset template's pin, ``payloads`` is allowed with exactly one
    ``password: ["{{randstr}}"]`` field and the flow's ``host-redirects`` /
    ``max-redirects`` flags are allowed.  They are *recorded* in the artifact
    (``payloads`` / ``redirect_flags``), never executed here; every other
    template's ``payloads``/redirect flags stay refused, and a call without the
    sha cannot use the exception at all.

    Every request is recorded in ``requests`` (method, path, headers, body length +
    sha256 + short preview, allow/blocked verdict) so a caller can see exactly what
    the binary would send.  Never raises for a bad document: the reasons are
    returned in ``problems`` with ``ok=False``.

    The hash pin itself is checked by :func:`load_pinned_stock_artifact`; "unknown
    stock template" therefore cannot pass this gate on shape alone.
    """
    document = document if isinstance(document, dict) else {}
    sha = str(artifact_sha256 or "").strip().lower()
    payload_allowance = PINNED_STOCK_ALLOWED_PAYLOADS.get(sha) or {}
    redirect_allowance = PINNED_STOCK_ALLOWED_REDIRECT_FLAGS.get(sha) or {}
    traversal_allowance = TEMPLATE_TRAVERSAL_ALLOWANCE.get(sha) or {}
    traversal_reads = tuple(traversal_allowance.get("paths") or ())
    # D-103: the sha-scoped code-execution allowance (one filter-chain artifact).
    filter_chain_allowance = TEMPLATE_FILTER_CHAIN_ALLOWANCE.get(sha) or {}

    problems: List[str] = []
    requests: List[dict] = []
    blocks_out: List[dict] = []
    payloads_out: List[dict] = []
    redirect_flags_out: List[dict] = []


    if "rq_c1" in document:
        problems.append(
            "the document carries rq_c1, so it is a model-authored draft: the pinned-stock "
            "gate only accepts a hash-pinned upstream template (a draft must pass the draft "
            "gate validate_http_artifact instead)"
        )
    for key in sorted(str(item) for item in document):
        if key == "rq_c1":
            continue
        if key not in PINNED_STOCK_DOCUMENT_KEYS:
            problems.append(
                f"top-level key {key!r} is not gated by the pinned-stock gate; refusing "
                "instead of silently dropping it"
            )

    template_id = str(document.get("id") or "").strip()
    if not template_id:
        problems.append("no template id")
    if cve_id:
        expected = str(cve_id).strip().upper()
        if template_id.upper() != expected:
            problems.append(
                f"template id {template_id!r} does not match the CVE it is pinned for "
                f"({expected!r}); a pinned artifact must belong to the CVE it is used for"
            )

    info = document.get("info")
    if not isinstance(info, dict):
        problems.append("info must be a mapping")
    else:
        info_cve = str(((info.get("classification") or {}).get("cve-id") or "")).strip()
        if info_cve and template_id and info_cve.upper() != template_id.upper():
            problems.append(
                f"info.classification.cve-id {info_cve!r} disagrees with the template id "
                f"{template_id!r}"
            )

    # D-103: the allowance is keyed by the artifact sha, and the artifact itself must
    # still be the CVE the allowance was granted for (defense in depth: a rewritten
    # YAML also changes the sha, so both bindings have to agree).  When they do not,
    # the allowance is not in force for this document, so the request itself is
    # refused by the stream-wrapper rule below.
    if filter_chain_allowance:
        allowed_id = str(filter_chain_allowance.get("template_id") or "").strip()
        if allowed_id and template_id.upper() != allowed_id.upper():
            problems.append(
                f"the filter-chain allowance for sha {sha[:12]}… names {allowed_id!r}, but "
                f"this artifact's id is {template_id!r}"
            )
            filter_chain_allowance = {}

    variables = document.get("variables")
    if variables is None:
        variables = {}
    if not isinstance(variables, dict):
        problems.append("variables must be a mapping")
        variables = {}
    else:
        for name, value in variables.items():
            if not _IDENT_RE.match(str(name)):
                problems.append(f"variables key {name!r} is not an identifier")
            if isinstance(value, (dict, list, tuple)):
                problems.append(f"variables.{name} must be a scalar, not {type(value).__name__}")

    http = document.get("http")
    blocks = http if isinstance(http, list) else []
    if not blocks:
        problems.append("pinned template has no http request block")

    # The complete variable name set the matchers may reference: the template's own
    # ``variables:`` plus every extractor ``name`` (an earlier request supplies the
    # value).  A name outside this set is a typo and is refused, not compared to "".
    variable_names = {str(key) for key in variables}
    for block in blocks:
        if not isinstance(block, dict):
            continue
        for extractor in block.get("extractors") or []:
            if isinstance(extractor, dict) and extractor.get("name"):
                variable_names.add(str(extractor["name"]))
    matcher_variables = {name: "" for name in sorted(variable_names)}

    total_matchers = 0
    for block_index, block in enumerate(blocks, 1):
        label = f"http[{block_index}]"
        if not isinstance(block, dict):
            problems.append(f"{label} must be a mapping")
            continue
        recorded_payloads = None
        recorded_redirects = None
        for key in sorted(str(item) for item in block):
            if key == "payloads":
                # D-092 §7: only the hash-pinned password-reset template may declare one.
                recorded_payloads = _payload_allowance_problems(
                    block.get("payloads"), payload_allowance, label, problems,
                )
                if recorded_payloads:
                    payloads_out.append({"block": block_index, **recorded_payloads})
            elif key in ("host-redirects", "max-redirects"):
                if not redirect_allowance:
                    problems.append(
                        f"{label}.{key} is refused by the pinned-stock gate: it changes the "
                        "request, the destination or the execution in a way this gate does not "
                        "verify (only the pinned password-reset template's flow may declare "
                        "host-redirects/max-redirects, D-092 §7)"
                    )
                    continue
                value = block.get(key)
                if key == "host-redirects" and value is not True:
                    problems.append(f"{label}.host-redirects must be the boolean true")
                    continue
                if key == "max-redirects":
                    allowed_range = tuple(redirect_allowance.get(key) or ())
                    if not isinstance(value, int) or isinstance(value, bool) \
                            or not allowed_range or not (allowed_range[0] <= value <= allowed_range[1]):
                        problems.append(
                            f"{label}.max-redirects {value!r} is outside the allowance "
                            f"{list(allowed_range)}"
                        )
                        continue
                recorded_redirects = dict(recorded_redirects or {})
                recorded_redirects[key] = value
            elif key in PINNED_STOCK_REFUSED_KEYS:
                problems.append(
                    f"{label}.{key} is refused by the pinned-stock gate: it changes the "
                    "request, the destination or the execution in a way this gate does not verify"
                )
            elif key not in PINNED_STOCK_BLOCK_KEYS:
                problems.append(f"{label}.{key} is not gated by the pinned-stock gate")
        if recorded_redirects:
            redirect_flags_out.append({"block": block_index, **recorded_redirects})
        if recorded_payloads:
            # a payload field name is a template variable the request body uses
            for name in recorded_payloads:
                variable_names.add(str(name))

        raw = block.get("raw")
        has_raw = raw is not None
        if has_raw:
            conflicting = [
                key for key in ("method", "path", "headers", "body")
                if block.get(key) is not None
            ]
            if conflicting:
                problems.append(
                    f"{label} declares both raw and {conflicting}; one request form per block "
                    "is authorised so the effective request is unambiguous"
                )
        headers_value = block.get("headers")
        if headers_value is not None and not isinstance(headers_value, (dict, list, tuple)):
            problems.append(f"{label}.headers must be a mapping or a list of 'Name: value'")
            headers_value = None
        body_value = block.get("body")
        if body_value is not None and not isinstance(body_value, str):
            problems.append(f"{label}.body must be a string")
            body_value = None
        stop_first = block.get("stop-at-first-match")
        if stop_first is not None and not isinstance(stop_first, bool):
            problems.append(f"{label}.stop-at-first-match must be a boolean")

        first_request = len(requests) + 1
        if has_raw:
            entries = raw if isinstance(raw, list) else []
            if not entries:
                problems.append(f"{label}.raw must be a non-empty list of request strings")
            for request_index, entry in enumerate(entries, 1):
                try:
                    parsed = _parse_raw_request(entry, where=f"{label}.raw[{request_index}]")
                except MatcherError as exc:
                    problems.append(str(exc))
                    continue
                requests.append(_gate_one_request(
                    method=parsed["method"], path=parsed["path"],
                    headers=parsed["headers"], body=parsed["body"],
                    http_version=parsed["http_version"],
                    block_index=block_index, request_index=request_index, problems=problems,
                    traversal_reads=traversal_reads,
                    filter_chain_allowance=filter_chain_allowance,
                ))
            kind = "raw"
            method_summary = sorted({record["method"] for record in requests[first_request - 1:]})
        else:
            method = str(block.get("method") or "GET").strip().upper()
            paths = _normalise_paths(block.get("path"))
            if not paths:
                problems.append(f"{label} has no request path")
            headers = _normalise_headers(headers_value)
            body_text = "" if body_value is None else str(body_value)
            for request_index, path in enumerate(paths, 1):
                requests.append(_gate_one_request(
                    method=method, path=_origin_relative(path), headers=headers,
                    body=body_text, http_version="HTTP/1.1",
                    block_index=block_index, request_index=request_index, problems=problems,
                    traversal_reads=traversal_reads,
                    filter_chain_allowance=filter_chain_allowance,
                ))
            kind = "path"
            method_summary = [method]

        matchers = _validate_pinned_matchers(block, label, problems,
                                             variables=matcher_variables)
        total_matchers += len(matchers)
        extractors = _validate_pinned_extractors(block, label, problems)
        blocks_out.append({
            "index": block_index,
            "kind": kind,
            "methods": method_summary,
            "n_requests": len(requests) - (first_request - 1),
            "n_matchers": len(matchers),
            "n_extractors": len(extractors),
            "matchers_condition": str(block.get("matchers-condition") or "or").strip().lower(),
            "stop_at_first_match": bool(stop_first),
            "payloads": (dict(recorded_payloads) if recorded_payloads else None),
            "redirect_flags": (dict(recorded_redirects) if recorded_redirects else None),
        })

    if blocks and total_matchers == 0:
        problems.append(
            "no http block declares a matcher, so no response could ever decide anything"
        )

    flow_info = None
    flow = document.get("flow")
    if flow is not None:
        try:
            flow_info = _parse_pinned_flow(flow, len(blocks))
        except MatcherError as exc:
            problems.append(str(exc))

    first_block = blocks[0] if blocks and isinstance(blocks[0], dict) else {}
    matchers0 = first_block.get("matchers") if isinstance(first_block.get("matchers"), list) else []
    condition0 = str(first_block.get("matchers-condition") or "or").strip().lower()
    # Any block may decide (a flow evaluates several), so keep the body when any
    # block's matchers read it; an unreadable block keeps it too (conservative).
    needs_body = not blocks
    for block in blocks:
        if not isinstance(block, dict):
            needs_body = True
            continue
        block_condition = str(block.get("matchers-condition") or "or").strip().lower()
        try:
            needs_body = needs_body or template_needs_body(
                block.get("matchers") or [], condition=block_condition)
        except MatcherError:
            needs_body = True
    blocked = [record for record in requests if not record["allowed"]]
    return {
        "gate": PINNED_STOCK_GATE,
        "ok": not problems,
        "problems": problems,
        "template_id": template_id,
        "cve_id": str(cve_id or template_id),
        "n_blocks": len(blocks),
        "n_requests": len(requests),
        "requests": requests,
        "blocked_requests": blocked,
        "blocks": blocks_out,
        "flow": flow_info,
        "variables": {str(key): str(value) for key, value in variables.items()},
        "variable_names": sorted(variable_names),
        "artifact_sha256": sha or None,
        "payloads": payloads_out,
        "redirect_flags": redirect_flags_out,
        # D-093 §D5: the exact traversal read(s) the sha-scoped allowance authorises
        # for this artifact (empty for every other template).
        "traversal_reads": list(traversal_reads),
        # D-103: the recorded code-execution allowance (empty for every other
        # artifact).  ``state_changing`` says whether a restore is required.
        "filter_chain": (
            {
                "template_id": filter_chain_allowance.get("template_id"),
                "method": filter_chain_allowance.get("method"),
                "path": filter_chain_allowance.get("path"),
                "header": filter_chain_allowance.get("header"),
                "header_value_sha256": filter_chain_allowance.get("header_value_sha256"),
                "command": filter_chain_allowance.get("command"),
                "state_changing": bool(filter_chain_allowance.get("state_changing")),
            }
            if filter_chain_allowance else None
        ),
        "state_changing": bool((filter_chain_allowance or {}).get("state_changing")),
        "matchers": matchers0,
        "matchers_condition": condition0,
        "extractors": first_block.get("extractors") or [],
        "needs_body": bool(needs_body),
    }


#: Operands that read the response body (used to decide the evidence view).
#: ``body``, ``body_1`` … ``body_N`` (multi-request templates) and ``all`` all
#: need the body; keep it conservative — a body read that is missed would strip
#: the token the matcher decided on.
_BODY_OPERAND_RE = re.compile(r"\b(?:body(?:_\d+)?|all(?:_\d+)?)\b", re.IGNORECASE)

def template_needs_body(matchers: Sequence[dict], *, condition: str = "or") -> bool:
    """Does deciding this matcher list require the response **body**?

    ``part: header`` word/regex matchers and ``status`` matchers do not.  A word or
    regex matcher defaults to the body in nuclei, and a dsl expression that names
    ``body`` needs it, so both keep the body in the evidence view (F2).
    """
    del condition  # every matcher is evaluated, so any body reader needs the body
    for matcher in matchers or []:
        if not isinstance(matcher, dict):
            return True
        kind = str(matcher.get("type") or "")
        if kind == "status":
            continue
        if kind == "dsl":
            expressions = matcher.get("dsl")
            expressions = [expressions] if isinstance(expressions, str) else list(expressions or [])
            if any(_BODY_OPERAND_RE.search(str(item)) for item in expressions):
                return True
            continue
        if kind in ("word", "regex"):
            part = str(matcher.get("part") or "body").strip().lower()
            if part in ("body", "all") or part.startswith("body_") or part.startswith("all_"):
                return True
            continue
        return True
    return False


# --------------------------------------------------------------------------- #
# pinned artifact loading (the file the binary is actually given)
# --------------------------------------------------------------------------- #
def _read_pinned_document(template_path, expected_sha256) -> Tuple[Path, bytes, str, dict]:
    """Read ``-t``'s file once and verify its sha256 pin (shared by both gates)."""
    if template_path in (None, ""):
        raise MatcherError("no pinned template artifact was produced, so the YAML handed to "
                           "the binary cannot be verified")
    path = Path(template_path)
    if not path.is_file():
        raise MatcherError(f"pinned template artifact not found: {path}")
    raw = path.read_bytes()
    digest = sha256_bytes(raw)
    expected = str(expected_sha256 or "")
    if not expected:
        raise MatcherError("the pinned template artifact has no declared sha256")
    if digest != expected:
        raise MatcherError(
            f"pinned template sha256 {digest[:12]}… does not match the declared pin "
            f"{expected[:12]}…"
        )
    try:
        document = yaml_safe.load_yaml(raw.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise MatcherError(f"pinned template is not parsable YAML: {exc}") from exc
    if not isinstance(document, dict):
        raise MatcherError("pinned template is not a YAML mapping")
    return path, raw, digest, document


def load_pinned_stock_artifact(template_path, *, expected_sha256: str,
                               cve_id: Optional[str] = None) -> dict:
    """Read a **hash-pinned upstream** template and gate it as pinned stock.

    This is the only loader the pinned-stock path may use (D-091 §3): the sha256
    must equal the per-CVE pin and the document must pass
    :func:`validate_pinned_stock_artifact` (including "the template id is the CVE
    it is pinned for").  A model draft is refused explicitly — it has ``rq_c1`` and
    belongs to :func:`load_pinned_artifact` / the draft gate.

    Raises :class:`PinnedStockGateError` (a :class:`MatcherError`) with every
    problem when the artifact is not eligible; nothing is executed or contacted.
    """
    path, _raw, digest, document = _read_pinned_document(template_path, expected_sha256)
    # the sha is passed in so the D-092 §7 allowance is scoped to *this* artifact
    artifact = validate_pinned_stock_artifact(document, cve_id=cve_id,
                                              artifact_sha256=digest)
    if not artifact["ok"]:
        raise PinnedStockGateError(
            f"the pinned stock template {Path(path).name} is not eligible for the native "
            "runner: " + "; ".join(artifact["problems"])
        )
    artifact.update({
        "path": str(path),
        "sha256": digest,
        "document": document,
        "template_id": str(document.get("id") or ""),
        "request": {
            "method": (artifact["requests"][0]["method"] if artifact["requests"] else ""),
            "path": (artifact["requests"][0]["path"] if artifact["requests"] else ""),
            "headers": (artifact["requests"][0]["headers"] if artifact["requests"] else []),
        },
    })
    return artifact


def load_pinned_artifact(template_path, *, expected_sha256: str,
                         mode: str = DRAFT_GATE, cve_id: Optional[str] = None) -> dict:
    """Read the YAML that will be passed as ``-t``; verify its hash and shape.

    The gate/runner must not validate an in-memory draft and then hand the binary a
    different file (D-082 F1).  A missing file, a hash mismatch, unparsable YAML,
    more than one HTTP block or an unsupported option raises :class:`MatcherError`.

    ``mode`` selects **which** gate validates the document and defaults to the
    draft gate, so every existing caller keeps the single-read-only-request
    behaviour.  ``mode=PINNED_STOCK_GATE`` (or ``"pinned_stock"``) routes to
    :func:`load_pinned_stock_artifact`; a draft (``rq_c1``) is refused there and a
    stock template is refused by the default mode.
    """
    normalised = str(mode or DRAFT_GATE).strip().lower()
    if normalised in (PINNED_STOCK_GATE, "pinned_stock", "pinned-stock"):
        return load_pinned_stock_artifact(template_path, expected_sha256=expected_sha256,
                                          cve_id=cve_id)
    path, _raw, digest, document = _read_pinned_document(template_path, expected_sha256)
    artifact = validate_http_artifact(document)
    if not artifact["ok"]:
        raise MatcherError(
            "the pinned template is not a single gated read-only request: "
            + "; ".join(artifact["problems"])
        )
    artifact.update({
        "path": str(path),
        "sha256": digest,
        "document": document,
        "template_id": str(document.get("id") or ""),
    })
    return artifact
