"""DeepSeek provider — real Chat Completions call with enforced endpoint.

Phase 3 implements the HTTP call (OpenAI-compatible Chat Completions) while
keeping the phase-1/2 safety rules:

* one key variable per role: ``FUSION_V2_DEEPSEEK_<ROLE>_API_KEY``; no fallback
  to another role, ``DEEPSEEK_API_KEY``, OpenAI or Codex/OpenCode credentials;
* model per role: environment ``FUSION_V2_<ROLE>_MODEL`` first, then the config
  ``model:`` value; **no hidden default** (deepseek mode errors if both missing);
* endpoint must be ``https://api.deepseek.com`` or its ``/v1`` alias.  Any other
  host (including ``api.openai.com``) or plain HTTP is rejected **before** a
  request is built;
* the key goes only into the ``Authorization: Bearer`` header, never the body or
  a log; HTTP/transport/response errors are redacted before raising;
* a transport can be injected for offline tests (no real network).

Robustness of the model output (live spec §11): the returned text is always one
JSON object.  The content is fence-stripped once, parsed, checked to be a dict,
structurally redacted and re-serialised; invalid JSON / non-object JSON is
retried once and then raises :class:`DeepseekOutputError` (HTTP 200), which is
kept distinct from HTTP and transport failures.  Each attempt records the full
redacted content plus ``parse_before`` / ``parse_after`` diagnostics — never the
API key and never long reasoning prose.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import time
from datetime import datetime, timezone
import urllib.error
import urllib.request
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from runtime.env import autoload as _autoload_dotenv
from runtime.policy import redact, redact_obj

from .base import ProviderError

__all__ = [
    "KEY_ENV_BY_ROLE",
    "MODEL_ENV_BY_ROLE",
    "FORBIDDEN_FALLBACK_ENV",
    "DEFAULT_BASE_URL",
    "ProviderNotConfigured",
    "ProviderConfigError",
    "ProviderCallDisabled",
    "DeepseekHTTPError",
    "DeepseekTransportError",
    "DeepseekResponseError",
    "DeepseekOutputError",
    "DeepseekProvider",
    "resolve_model",
    "resolve_role_providers",
    "validate_deepseek_endpoint",
    "strip_one_outer_fence",
    "DEEPSEEK_HOST",
]

KEY_ENV_BY_ROLE: Dict[str, str] = {
    "coordinator": "FUSION_V2_DEEPSEEK_COORDINATOR_API_KEY",
    "recon": "FUSION_V2_DEEPSEEK_RECON_API_KEY",
    "nuclei": "FUSION_V2_DEEPSEEK_NUCLEI_API_KEY",
    "specialist": "FUSION_V2_DEEPSEEK_SPECIALIST_API_KEY",
    "verifier": "FUSION_V2_DEEPSEEK_VERIFIER_API_KEY",
}

MODEL_ENV_BY_ROLE: Dict[str, str] = {
    "coordinator": "FUSION_V2_COORDINATOR_MODEL",
    "recon": "FUSION_V2_RECON_MODEL",
    "nuclei": "FUSION_V2_NUCLEI_MODEL",
    "specialist": "FUSION_V2_SPECIALIST_MODEL",
    "verifier": "FUSION_V2_VERIFIER_MODEL",
}

#: Documented for the audit/test only — never read by this module.
FORBIDDEN_FALLBACK_ENV = (
    "DEEPSEEK_API_KEY",
    "OPENAI_API_KEY",
    "OPENAI_APIKEY",
    "ANTHROPIC_API_KEY",
    "CODEX_API_KEY",
    "OPENCODE_API_KEY",
)

DEFAULT_BASE_URL = "https://api.deepseek.com"
DEEPSEEK_HOST = "api.deepseek.com"
DEFAULT_TIMEOUT = 30.0

# Load a local fusion-v2/.env (or cwd/.env) once, without overriding real env.
_autoload_dotenv()


class ProviderNotConfigured(ProviderError):
    """The role's own key environment variable is missing or empty."""


class ProviderConfigError(ProviderError):
    """Invalid role/endpoint/model configuration."""


class ProviderCallDisabled(ProviderError):
    """Kept for compatibility; phase 3 performs the call unless a test transport is used."""


class DeepseekHTTPError(ProviderError):
    def __init__(self, status: int, body: str, secrets=None):
        self.status = status
        self.body = redact(body, secrets=secrets)[:2000]
        super().__init__(f"DeepSeek HTTP {status}: {self.body}")


class DeepseekTransportError(ProviderError):
    """Network/timeout failure (message already redacted)."""


class DeepseekResponseError(ProviderError):
    """Malformed/empty DeepSeek response."""


class DeepseekOutputError(DeepseekResponseError):
    """HTTP 200 but the model's ``content`` is not the required JSON object.

    Kept distinct from :class:`DeepseekHTTPError` / :class:`DeepseekTransportError`
    so a report can separate *model output invalid* from *HTTP/transport failure*.
    This is never replaced by a mock answer.
    """

    error_kind = "invalid_model_output"
    http_status = 200


#: ``reason`` / ``note`` / ``cross_check`` are prose fields: the diagnostic copy
#: keeps only a bounded prefix (live spec §11 R1 — no long reasoning stored).
_DIAGNOSTIC_TEXT_FIELDS = ("reason", "note", "cross_check")
_DIAGNOSTIC_FIELD_LIMIT = 200
_DIAGNOSTIC_TRUNCATION_SUFFIX = "…[truncated]"

#: Exactly one optional outer ``` / ```json fence (live spec §11 R3).
_OUTER_FENCE_RE = re.compile(
    r"^```[ \t]*(?:json)?[ \t]*\r?\n?(.*?)\r?\n?[ \t]*```$",
    re.DOTALL | re.IGNORECASE,
)


def strip_one_outer_fence(content: str) -> str:
    """Remove **exactly one** outer Markdown code fence, or return the text.

    `` ```json\\n{...}\\n``` `` -> ``{...}``.  The removal is not repeated: a
    nested fence is left in place and therefore fails ``json.loads`` (live spec
    §11 R3: no loop, no nested-fence handling).  Text that is not a single
    fully-fenced block is returned unchanged (only outer whitespace is trimmed).
    """
    if not isinstance(content, str):
        return content
    text = content.strip()
    match = _OUTER_FENCE_RE.match(text)
    if not match:
        return text
    return match.group(1).strip()


def _json_parse_probe(text: str, secrets=None) -> dict:
    """``{status: ok}`` or ``{status: error, error, pos, lineno, colno}``."""
    try:
        json.loads(text)
    except (TypeError, ValueError) as exc:
        probe = {"status": "error", "error": redact(str(exc), secrets=secrets)}
        for attr in ("pos", "lineno", "colno"):
            value = getattr(exc, attr, None)
            if isinstance(value, int):
                probe[attr] = value
        return probe
    return {"status": "ok"}


def _truncate_json_text_fields(text: str, fields, limit: int) -> str:
    """Bound the value of ``"reason"``/``"note"``/``"cross_check"`` string fields.

    Works on *any* text (the model content may be invalid JSON, which is exactly
    the case we must diagnose): it scans one JSON string literal per field and
    never assumes the surrounding document parses.
    """
    if not isinstance(text, str) or not text:
        return text
    out: List[str] = []
    index = 0
    total = len(text)
    tokens = {name: f'"{name}"' for name in fields}
    while index < total:
        found, key = -1, None
        for name, token in tokens.items():
            position = text.find(token, index)
            if position != -1 and (found == -1 or position < found):
                found, key = position, name
        if found == -1:
            out.append(text[index:])
            break
        out.append(text[index:found])
        cursor = found + len(tokens[key])
        while cursor < total and text[cursor] in " \t\r\n":
            cursor += 1
        if cursor >= total or text[cursor] != ":":
            out.append(text[found:cursor])
            index = cursor
            continue
        cursor += 1
        while cursor < total and text[cursor] in " \t\r\n":
            cursor += 1
        if cursor >= total or text[cursor] != '"':
            out.append(text[found:cursor])
            index = cursor
            continue
        end = cursor + 1
        while end < total:
            char = text[end]
            if char == "\\":
                end += 2
                continue
            if char == '"':
                break
            end += 1
        if end >= total:  # unterminated literal: keep the rest verbatim
            out.append(text[found:])
            break
        literal = text[cursor:end + 1]
        try:
            decoded = json.loads(literal)
        except ValueError:
            decoded = literal[1:-1]
        if isinstance(decoded, str) and len(decoded) > limit:
            literal = json.dumps(decoded[:limit] + _DIAGNOSTIC_TRUNCATION_SUFFIX,
                                 ensure_ascii=False)
        out.append(text[found:cursor] + literal)
        index = end + 1
    return "".join(out)


def _diagnostic_content(content, secrets=None) -> Optional[str]:
    """Full content with secrets/canaries redacted and long prose fields bounded."""
    if not isinstance(content, str):
        return None
    return _truncate_json_text_fields(
        redact(content, secrets=secrets), _DIAGNOSTIC_TEXT_FIELDS, _DIAGNOSTIC_FIELD_LIMIT
    )


def _sha256_text(text) -> Optional[str]:
    if not isinstance(text, str):
        return None
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def validate_deepseek_endpoint(base_url: str) -> dict:
    """Validate and normalise a DeepSeek base URL.

    Allowed: ``https://api.deepseek.com`` and ``https://api.deepseek.com/v1``
    (the OpenAI-compatible alias).  Everything else is rejected before any
    request object is built.
    """
    if not isinstance(base_url, str) or not base_url.strip():
        raise ProviderConfigError("DeepSeek base_url is required")
    try:
        parts = urlsplit(base_url.strip())
    except ValueError as exc:
        raise ProviderConfigError("DeepSeek base_url is not a valid URL") from exc
    if parts.scheme.lower() != "https":
        raise ProviderConfigError("DeepSeek base_url must use https")
    if (parts.hostname or "").lower() != DEEPSEEK_HOST:
        raise ProviderConfigError(
            f"DeepSeek base_url host must be {DEEPSEEK_HOST!r}; got {parts.hostname!r} — "
            "routing to api.openai.com or any other provider is forbidden"
        )
    if parts.username is not None or parts.password is not None:
        raise ProviderConfigError("DeepSeek base_url must not contain credentials")
    if parts.port not in (None, 443):
        raise ProviderConfigError("DeepSeek base_url must use the default https port")
    path = parts.path or "/"
    if path not in ("/", "/v1", "/v1/"):
        raise ProviderConfigError("DeepSeek base_url path must be '/' or the '/v1' alias")
    if parts.query or parts.fragment:
        raise ProviderConfigError("DeepSeek base_url must not contain a query or fragment")
    base = f"https://{DEEPSEEK_HOST}" + ("/v1" if path.rstrip("/") == "/v1" else "")
    return {"base_url": base, "endpoint": base + "/chat/completions", "host": DEEPSEEK_HOST}


def resolve_model(role: str, explicit_model: Optional[str] = None,
                  environ: Optional[Mapping[str, str]] = None,
                  model_env: Optional[str] = None) -> str:
    """Model resolution: env > explicit config model > error.

    No hidden default and no fallback to another role's model variable.
    """
    env = os.environ if environ is None else environ
    env_name = model_env or MODEL_ENV_BY_ROLE.get(role)
    if not env_name:
        raise ProviderConfigError(f"no model variable is defined for role {role!r}")
    env_value = env.get(env_name)
    if isinstance(env_value, str) and env_value.strip():
        return env_value.strip()
    if isinstance(explicit_model, str) and explicit_model.strip():
        return explicit_model.strip()
    raise ProviderConfigError(
        f"no model configured for role {role!r}: set {env_name} or agents.{role}.model "
        "(no hidden default)"
    )


# --------------------------------------------------------------------------- #
# HTTP transport
# --------------------------------------------------------------------------- #
def _urllib_transport(url: str, headers: Dict[str, str], body: bytes, timeout: float) -> Tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return int(response.status), response.read()
    except urllib.error.HTTPError as exc:  # keep the status/body for redacted reporting
        return int(exc.code), exc.read()
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
        raise DeepseekTransportError(redact(f"DeepSeek transport error: {type(exc).__name__}: {exc}")) from exc


#: Transient network/timeout failures that get exactly one bounded retry
#: (live-spec follow-up: "retry transport error once").  The production
#: ``_urllib_transport`` already folds URLError/TimeoutError/socket.timeout/OSError
#: into ``DeepseekTransportError``; tests may raise these raw.  Config/auth
#: failures (ProviderConfigError / ProviderNotConfigured) and HTTP status
#: errors stay terminal and are NOT in this set.
_RETRYABLE_TRANSPORT_EXC = (
    DeepseekTransportError,
    urllib.error.URLError,
    TimeoutError,
    socket.timeout,
    ConnectionError,
)


class DeepseekProvider:
    """Role-scoped DeepSeek Chat Completions client."""

    name = "deepseek"

    def __init__(
        self,
        role: str,
        base_url: str = DEFAULT_BASE_URL,
        model: Optional[str] = None,
        environ: Optional[Mapping[str, str]] = None,
        model_env: Optional[str] = None,
        request_settings: Optional[Mapping[str, object]] = None,
        transport: Optional[Callable[[str, Dict[str, str], bytes, float], Tuple[int, bytes]]] = None,
        timeout: float = DEFAULT_TIMEOUT,
        key_env: Optional[str] = None,
        preserve_invalid_output: bool = False,
    ):
        # ``key_env`` lets a role that is deliberately outside the five method
        # roles (the D-082 template ``drafter``) reuse this client with its own
        # key/model variables, without adding it to the five-key agent contract.
        #
        # ``preserve_invalid_output`` (D-086 §2, drafter only): an HTTP-200 answer
        # whose ``content`` is not the required JSON object is *returned* (raw,
        # redacted) instead of being retried and raised as ``DeepseekOutputError``.
        # The drafting caller then sees the malformed text in its single schema
        # repair turn.  It is never trimmed into a "valid" answer — the JSON+prose
        # case stays malformed and is repaired by the model, not by the runtime.
        if role not in KEY_ENV_BY_ROLE and not key_env:
            raise ProviderConfigError(f"unknown role {role!r}; expected one of {sorted(KEY_ENV_BY_ROLE)}")
        env = os.environ if environ is None else environ
        env_name = key_env or KEY_ENV_BY_ROLE[role]
        value = env.get(env_name)
        if not isinstance(value, str) or not value.strip():
            raise ProviderNotConfigured(
                f"{env_name} is not set for role {role!r}. "
                "Only the role's own key variable is read; no fallback to another role, "
                "DEEPSEEK_API_KEY, an OpenAI key or Codex/OpenCode credentials is performed."
            )
        endpoint = validate_deepseek_endpoint(base_url)
        resolved_model = resolve_model(role, explicit_model=model, environ=env, model_env=model_env)
        self.role = role
        self.base_url = endpoint["base_url"]
        self.endpoint = endpoint["endpoint"]
        self.model = resolved_model
        self.model_env = model_env or MODEL_ENV_BY_ROLE.get(role, "")
        self.model_configured = True
        self.key_env = env_name
        self.request_settings = dict(request_settings or {})
        self.timeout = float(self.request_settings.get("timeout_seconds", timeout))
        self.transport = transport or _urllib_transport
        self._key = value.strip()
        #: D-086 §2: keep a malformed (non-JSON) model answer for the repair turn.
        self.preserve_invalid_output = bool(preserve_invalid_output)
        #: Every HTTP attempt (success or failure), inspectable in api-attempts.jsonl.
        self.attempts: List[dict] = []

    # -- safety ------------------------------------------------------------ #
    def __repr__(self) -> str:  # never include the key value
        return (
            f"DeepseekProvider(role={self.role!r}, base_url={self.base_url!r}, "
            f"model={self.model!r}, key_env={self.key_env!r})"
        )

    __str__ = __repr__

    @property
    def key_present(self) -> bool:
        return bool(self._key)

    # -- request building / response parsing ------------------------------ #
    def _payload(self, messages, tools, json_mode: bool) -> dict:
        payload = {
            "model": self.model,
            # Defence in depth: the runtime already redacts, but the provider
            # never serialises a secret-named field or a secret value.
            "messages": redact_obj(list(messages), secrets=[self._key], drop_secret_fields=True),
            "stream": False,
        }
        for key in ("temperature", "max_tokens", "top_p"):
            if key in self.request_settings:
                payload[key] = self.request_settings[key]
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        if tools:
            payload["tools"] = list(tools)
            payload.setdefault("tool_choice", "auto")
        return payload

    def _attempt_snippet(self, text: str) -> str:
        return redact(str(text or "")[:600], secrets=[self._key])

    def _record_attempt(self, *, attempt: int, started: float, status, text: str,
                        finish_reason=None, content=None, tool_calls=None, error=None,
                        usage=None, incomplete: bool = False, error_kind=None,
                        parse_before=None, parse_after=None,
                        retried: bool = False) -> dict:
        clean_usage = None
        if isinstance(usage, dict):
            clean_usage = {
                key: usage.get(key) for key in ("prompt_tokens", "completion_tokens", "total_tokens")
                if key in usage
            }
        record = {
            "role": self.role,
            "model": self.model,
            "endpoint": self.endpoint,
            "attempt": attempt,
            "started_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "duration_ms": round((time.monotonic() - started) * 1000, 1),
            "request_settings": dict(self.request_settings),
            "http_status": status,
            "finish_reason": finish_reason,
            "content_length": len(content) if isinstance(content, str) else 0,
            # Full-content diagnostics (live spec §11 R1): hash of the whole
            # content, plus the whole content redacted (secrets/canaries) with
            # long prose fields bounded.  The key itself is never stored.
            "content_sha256": _sha256_text(content),
            "content_redacted": _diagnostic_content(content, secrets=[self._key]),
            "parse_before": parse_before,
            "parse_after": parse_after,
            "error_kind": error_kind,
            "has_tool_calls": bool(tool_calls),
            "incomplete": bool(incomplete),
            # True only when this attempt was a transient transport failure that
            # was retried (recovered vs. final attempt is visible in the bundle).
            "retried": bool(retried),
            "usage": clean_usage,
            "response_snippet": self._attempt_snippet(text),
            "error": redact(str(error), secrets=[self._key]) if error else None,
        }
        self.attempts.append(record)
        return record

    def complete(
        self,
        messages: Sequence[Dict[str, str]],
        tools: Optional[List[dict]] = None,
        json_mode: bool = False,
    ) -> str:
        payload = self._payload(messages, tools, json_mode)
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            # The key is only in this header.  It is never put into the body,
            # an exception message or a log line.
            "Authorization": f"Bearer {self._key}",
        }
        # One bounded retry (live spec §11 R4): finish_reason == "length", empty
        # content, or a model ``content`` that is not the required JSON object.
        # A transient network/timeout failure (``_RETRYABLE_TRANSPORT_EXC``) also
        # gets exactly one retry; HTTP status errors, config/auth failures and
        # unexpected exceptions stay terminal.  A retry repeats the *provider*
        # call with the same messages only — the target request is never resent.
        max_attempts = 2
        last_parse_error = None
        for attempt in range(1, max_attempts + 1):
            started = time.monotonic()
            try:
                status, raw = self.transport(self.endpoint, headers, body, self.timeout)
            except _RETRYABLE_TRANSPORT_EXC as exc:
                # Transient network/timeout: normalise to DeepseekTransportError,
                # record the attempt, and retry once (bounded by max_attempts).
                if isinstance(exc, DeepseekTransportError):
                    to_raise = exc
                    error = str(exc)
                else:
                    error = redact(
                        f"DeepSeek transport error for role {self.role!r}: "
                        f"{type(exc).__name__}: {exc}", secrets=[self._key]
                    )
                    to_raise = DeepseekTransportError(error)
                retried = attempt < max_attempts
                self._record_attempt(attempt=attempt, started=started, status=None,
                                     text="", error=error, error_kind="transport_error",
                                     retried=retried)
                if retried:
                    continue
                raise to_raise
            except ProviderError as exc:
                # Config/auth failures are not transient: terminal, no retry.
                self._record_attempt(attempt=attempt, started=started, status=None,
                                     text="", error=str(exc), error_kind="transport_error")
                raise
            except Exception as exc:  # unexpected bug — terminal, never retried broadly
                error = redact(
                    f"DeepSeek transport error for role {self.role!r}: "
                    f"{type(exc).__name__}: {exc}", secrets=[self._key]
                )
                self._record_attempt(attempt=attempt, started=started, status=None,
                                     text="", error=error, error_kind="transport_error")
                raise DeepseekTransportError(error) from exc

            text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
            if status < 200 or status >= 300:
                error = f"DeepSeek HTTP {status}"
                self._record_attempt(attempt=attempt, started=started, status=status,
                                     text=text, error=error, error_kind="http_error")
                raise DeepseekHTTPError(status, text, secrets=[self._key])

            try:
                envelope = json.loads(text)
            except (TypeError, ValueError) as exc:
                error = redact(
                    f"DeepSeek returned non-JSON for role {self.role!r}: {text[:500]}",
                    secrets=[self._key],
                )
                self._record_attempt(attempt=attempt, started=started, status=status,
                                     text=text, error=error,
                                     error_kind="response_envelope_invalid")
                raise DeepseekResponseError(error) from exc
            try:
                choice = envelope["choices"][0]
                message = choice["message"]
            except (KeyError, IndexError, TypeError) as exc:
                error = redact(
                    f"DeepSeek response has no choices[0].message for role {self.role!r}",
                    secrets=[self._key],
                )
                self._record_attempt(attempt=attempt, started=started, status=status,
                                     text=text, error=error,
                                     error_kind="response_envelope_invalid")
                raise DeepseekResponseError(error) from exc

            finish_reason = choice.get("finish_reason")
            content = message.get("content")
            tool_calls = message.get("tool_calls")
            usage = envelope.get("usage") if isinstance(envelope.get("usage"), dict) else None
            if finish_reason == "length":
                # A length-truncated body may still contain non-empty, parseable
                # JSON; it is incomplete by construction and must not be accepted.
                error = "incomplete response: finish_reason='length' (content truncated)"
                self._record_attempt(attempt=attempt, started=started, status=status,
                                     text=text, finish_reason=finish_reason,
                                     content=content, tool_calls=tool_calls,
                                     error=error, usage=usage, incomplete=True,
                                     error_kind="incomplete_length")
                if attempt < max_attempts:
                    continue
                raise DeepseekResponseError(
                    f"DeepSeek returned an incomplete response for role {self.role!r} "
                    f"after {attempt} attempt(s): finish_reason='length'"
                )
            if isinstance(content, str) and content.strip():
                # R2: fence -> parse -> schema -> structural redaction -> serialise.
                stripped = strip_one_outer_fence(content)
                parse_before = _json_parse_probe(stripped, secrets=[self._key])
                if parse_before["status"] == "error":
                    last_parse_error = parse_before.get("error")
                    error = (f"invalid model JSON for role {self.role!r}: "
                             f"{last_parse_error}")
                    self._record_attempt(attempt=attempt, started=started, status=status,
                                         text=text, finish_reason=finish_reason,
                                         content=content, tool_calls=tool_calls,
                                         error=error, usage=usage,
                                         error_kind="invalid_model_json",
                                         parse_before=parse_before)
                    if self.preserve_invalid_output:
                        # D-086 §2: hand the malformed answer back to the caller so
                        # its single schema-repair turn can see what the model wrote.
                        # No retry (the answer is not transient), no JSON extraction
                        # from the prose, and the content is kept verbatim (redacted).
                        self.attempts[-1]["preserved_invalid_output"] = True
                        return redact(content, secrets=[self._key])
                    if attempt < max_attempts:
                        continue
                    raise DeepseekOutputError(
                        f"DeepSeek returned invalid JSON content for role {self.role!r} "
                        f"after {attempt} attempt(s) (HTTP {status}): {last_parse_error}"
                    )
                parsed_content = json.loads(stripped)
                if not isinstance(parsed_content, dict):
                    error = (f"model output JSON is not an object for role {self.role!r} "
                             f"(got {type(parsed_content).__name__})")
                    self._record_attempt(attempt=attempt, started=started, status=status,
                                         text=text, finish_reason=finish_reason,
                                         content=content, tool_calls=tool_calls,
                                         error=error, usage=usage,
                                         error_kind="model_output_not_object",
                                         parse_before=parse_before)
                    if self.preserve_invalid_output:
                        self.attempts[-1]["preserved_invalid_output"] = True
                        return redact(content, secrets=[self._key])
                    if attempt < max_attempts:
                        continue
                    raise DeepseekOutputError(
                        f"DeepSeek returned non-object JSON content for role {self.role!r} "
                        f"after {attempt} attempt(s) (HTTP {status}): "
                        f"got {type(parsed_content).__name__}"
                    )
                serialized = json.dumps(
                    redact_obj(parsed_content, secrets=[self._key], drop_secret_fields=True),
                    ensure_ascii=False,
                    # Compact separators keep the previous wire shape; the object
                    # itself is a single json.dumps of the redacted structure (R2.4).
                    separators=(",", ":"),
                )
                parse_after = _json_parse_probe(serialized, secrets=[self._key])
                if parse_after["status"] == "error":
                    error = (f"serialised redacted output is not JSON for role {self.role!r}: "
                             f"{parse_after.get('error')}")
                    self._record_attempt(attempt=attempt, started=started, status=status,
                                         text=text, finish_reason=finish_reason,
                                         content=content, tool_calls=tool_calls,
                                         error=error, usage=usage,
                                         error_kind="serialisation_invalid",
                                         parse_before=parse_before,
                                         parse_after=parse_after)
                    if attempt < max_attempts:
                        continue
                    raise DeepseekOutputError(
                        f"DeepSeek output could not be serialised for role {self.role!r} "
                        f"after {attempt} attempt(s): {parse_after.get('error')}"
                    )
                self._record_attempt(attempt=attempt, started=started, status=status,
                                     text=text, finish_reason=finish_reason,
                                     content=content, tool_calls=tool_calls, usage=usage,
                                     parse_before=parse_before, parse_after=parse_after)
                return serialized
            if tool_calls:
                self._record_attempt(attempt=attempt, started=started, status=status,
                                     text=text, finish_reason=finish_reason,
                                     content="", tool_calls=tool_calls, usage=usage)
                return json.dumps(redact_obj({"tool_calls": tool_calls}, secrets=[self._key]),
                                  ensure_ascii=False)

            # Diagnosed empty-content response: content empty AND no tool calls.
            error = f"empty content for role {self.role!r} (finish_reason={finish_reason!r})"
            self._record_attempt(attempt=attempt, started=started, status=status,
                                 text=text, finish_reason=finish_reason,
                                 content=content, tool_calls=tool_calls, error=error,
                                 usage=usage, incomplete=True,
                                 error_kind="empty_content")
            if attempt < max_attempts:
                continue
            raise DeepseekResponseError(
                f"DeepSeek returned empty content for role {self.role!r} after {attempt} attempt(s) "
                f"(no tool calls)"
            )
        raise DeepseekResponseError(
            f"DeepSeek returned empty content for role {self.role!r} (no tool calls)"
        )


def resolve_role_providers(
    roles: Sequence[str] = tuple(KEY_ENV_BY_ROLE),
    environ: Optional[Mapping[str, str]] = None,
    base_url: str = DEFAULT_BASE_URL,
    models: Optional[Mapping[str, str]] = None,
    model_envs: Optional[Mapping[str, str]] = None,
    request_settings: Optional[Mapping[str, object]] = None,
    role_request_settings: Optional[Mapping[str, Mapping[str, object]]] = None,
    transport=None,
    timeout: float = DEFAULT_TIMEOUT,
) -> Dict[str, DeepseekProvider]:
    """Build one DeepSeek provider per role (keys distinct, models may be shared)."""
    env = os.environ if environ is None else environ
    providers: Dict[str, DeepseekProvider] = {}
    seen_keys: Dict[str, str] = {}
    for role in roles:
        env_name = KEY_ENV_BY_ROLE.get(role)
        if env_name is None:
            raise ProviderConfigError(f"unknown role {role!r}")
        value = env.get(env_name)
        if not isinstance(value, str) or not value.strip():
            raise ProviderNotConfigured(
                f"{env_name} is not set for role {role!r}; no fallback key is used"
            )
        value = value.strip()
        if value in seen_keys:
            raise ProviderConfigError(
                f"roles {seen_keys[value]!r} and {role!r} share the same DeepSeek key value; "
                "each method-runtime role must use its own key"
            )
        seen_keys[value] = role
        model_env = (model_envs or MODEL_ENV_BY_ROLE).get(role, MODEL_ENV_BY_ROLE[role])
        explicit_model = (models or {}).get(role)
        effective_settings = (role_request_settings or {}).get(role, request_settings)
        providers[role] = DeepseekProvider(
            role,
            base_url=base_url,
            model=explicit_model,
            environ=env,
            model_env=model_env,
            request_settings=effective_settings,
            transport=transport,
            timeout=timeout,
        )
    return providers
