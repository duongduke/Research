"""post_pins.py — D-089 §1/§2: the three pinned observation POST wire bodies.

Why this module exists
---------------------
D-089 (ACCEPTED 2026-11-12) allows exactly three frozen **verified observation
POST probes** in the N=63 campaign and requires that Fusion v2 and the
re-collected baselines send the **same effective wire request**.  The frozen
mapping's ``request.body`` is not always the wire body:

* ``CVE-2024-10924`` ``probe_two_fa_route`` — the body embeds a prose note
  (``"{}  # KHÔNG gửi nonce/user_id …"``); :func:`runtime.policy.wire_body`
  already strips it, so v2 sends ``{}`` (verified, no change needed);
* ``CVE-2022-21661`` ``probe_fixture_route`` — the mapping carries a
  **placeholder** body (``action=ecsload&ecs_ajax_settings={…}&query={…}``)
  which the target answers with ``400 + "0"`` (the mapping's own
  ``ambiguity_when``).  v2 used to send it verbatim (``runs/w44/raw/…``);
* ``CVE-2023-6553`` ``probe_direct_file_reachable`` — no body at all, exactly the
  18 benign ``Content-*`` headers.

This module loads the standalone, hash-pinned pin document
(``config/post-pins-d089.json``) and attaches it to the live contracts as a
**separate layer** — ``LiveContracts.post_pins`` / ``LiveAdapter.post_pins``.
The live contract (v7 ``82f7f7e7…``, 2026-11-24) and the frozen mapping
(``5c611094…``, amended 2026-11-24) are never edited, and the pins do **not** enter
``request_overrides`` (that layer's inventory stays exactly the contract file's).

Pinning rules (all enforced when the document is loaded)
--------------------------------------------------------
1. the pin file's sha256 must equal :data:`POST_PINS_SHA256` (a tampered or
   stale pin file is refused, not silently accepted);
2. each ``(cve, check)`` must exist in the frozen mapping with a method/path/
   header contract whose canonical hash equals the recorded
   ``mapping_request_sha256``;
3. a pin may override **only** ``body`` — it can never move a probe to another
   endpoint or add a header;
4. ``wire_body_sha256`` must equal the sha256 of
   :func:`runtime.policy.wire_body` applied to the pinned body, so the effective
   bytes are pinned, not just the JSON string;
5. a pinned check may not also carry a ``request_overrides`` entry (an override
   with a different body would be a silent conflict).

The pins do **not** relax the completeness gate: a determinate claim from an
incomplete response is still refused by the verifier (D-070 §8 / ``body_required``)
and, on the baseline side, by ``projection.response_framing`` (D-089 §3).

The producer side of the same rule is the baseline recipe
(``arm-u/benchmark-n63/baseline-recollect/recipe.py::REQUEST_PINS``); the two
must agree byte-for-byte, which ``tests/test_phase28_d089_post_scope.py`` checks.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Dict, Optional, Tuple

from adapters.knowledge import KnowledgeAdapter
from runtime.policy import wire_body

__all__ = [
    "POST_PINS_PATH",
    "POST_PINS_SHA256",
    "POST_PIN_PROBES",
    "PostPinsError",
    "canonical_request_json",
    "mapping_request_sha256",
    "wire_body_sha256",
    "load_post_pins",
    "pins_for",
    "post_pins_meta",
]

REPO = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parents[1]
POST_PINS_PATH = HERE / "config" / "post-pins-d089.json"

#: sha256 of ``config/post-pins-d089.json`` (the provenance anchor, like the
#: live contract and mapping pins recorded next to their own files).
POST_PINS_SHA256 = "fb99396d1f9955fa2cca729189cfb06077076b22605272c776651f9e79c0a5b6"

#: The only ``(CVE, check)`` pairs a pin may name (D-089 §1 allowlist).
POST_PIN_PROBES = frozenset({
    ("CVE-2022-21661", "probe_fixture_route"),
    ("CVE-2023-6553", "probe_direct_file_reachable"),
    ("CVE-2024-10924", "probe_two_fa_route"),
})

#: The only mapping-request field a pin may override.
_ALLOWED_PIN_FIELDS = ("body",)


class PostPinsError(ValueError):
    """The pin document cannot be trusted (hash, shape or mapping mismatch)."""


def canonical_request_json(request: dict) -> str:
    """Canonical serialisation used for the ``mapping_request_sha256`` anchor."""
    return json.dumps(request, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def mapping_request_sha256(request: dict) -> str:
    return hashlib.sha256(canonical_request_json(request).encode("utf-8")).hexdigest()


def wire_body_sha256(body) -> str:
    """sha256 of the bytes actually sent (``None`` -> empty body)."""
    wire = wire_body(body)
    if wire is None:
        raise PostPinsError("pin body is not a string/bytes/None value (unsupported wire body)")
    return hashlib.sha256(wire).hexdigest()


def _check_document_shape(document: dict, path: Path) -> Dict[Tuple[str, str], dict]:
    if not isinstance(document, dict):
        raise PostPinsError(f"post pins document must be an object: {path}")
    if document.get("version") != "fusion-v2/post-pins/1":
        raise PostPinsError(f"unsupported post pins version {document.get('version')!r}: {path}")
    pins = document.get("pins")
    if not isinstance(pins, dict) or not pins:
        raise PostPinsError(f"post pins document has no pins map: {path}")
    pairs: Dict[Tuple[str, str], dict] = {}
    for cve_id, per_cve in pins.items():
        if not isinstance(per_cve, dict) or not per_cve:
            raise PostPinsError(f"pins for {cve_id!r} must be a non-empty object: {path}")
        for check_id, spec in per_cve.items():
            key = (cve_id, check_id)
            if key not in POST_PIN_PROBES:
                raise PostPinsError(
                    f"pin {cve_id}/{check_id} is outside the D-089 allowlist "
                    f"{sorted(POST_PIN_PROBES)}: {path}"
                )
            if not isinstance(spec, dict):
                raise PostPinsError(f"pin {cve_id}/{check_id} must be an object: {path}")
            request = spec.get("request")
            if not isinstance(request, dict) or list(request) != ["body"]:
                raise PostPinsError(
                    f"pin {cve_id}/{check_id} may override only 'body' "
                    f"(method/path/headers stay the frozen mapping's): {path}"
                )
            for field in ("mapping_request_sha256", "wire_body_sha256", "body_source", "body_note"):
                if not isinstance(spec.get(field), str):
                    raise PostPinsError(f"pin {cve_id}/{check_id} needs a string {field!r}: {path}")
            pairs[key] = spec
    missing = POST_PIN_PROBES - set(pairs)
    if missing:
        raise PostPinsError(f"post pins document is incomplete, missing {sorted(missing)}: {path}")
    return pairs


def load_post_pins(path: Path = POST_PINS_PATH,
                   expected_sha256: Optional[str] = POST_PINS_SHA256,
                   *, knowledge: Optional[KnowledgeAdapter] = None,
                   request_overrides: Optional[dict] = None) -> dict:
    """Load, verify and return the pin document (fail closed on any mismatch).

    Returns ``{"path", "sha256", "expected_sha256", "version", "decision",
    "probes": ["CVE/check", …], "pins": {(cve, check): {request, body_source,
    body_note, wire_body_sha256, mapping_request_sha256}}}``.
    """
    path = Path(path)
    if not path.is_file():
        raise PostPinsError(f"post pins document not found: {path}")
    data = path.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    if expected_sha256 and sha256 != expected_sha256:
        raise PostPinsError(
            f"{path}: sha256 {sha256} does not match the pin {expected_sha256} "
            "(a stale or edited pin file cannot be used)"
        )
    document = json.loads(data.decode("utf-8"))
    pairs = _check_document_shape(document, path)

    adapter = knowledge or KnowledgeAdapter()
    for (cve_id, check_id), spec in pairs.items():
        mapping_request = adapter.probe_request(cve_id, check_id) or {}
        if not mapping_request:
            raise PostPinsError(f"{cve_id}/{check_id}: not a probe of the frozen mapping")
        actual = mapping_request_sha256(mapping_request)
        if actual != spec["mapping_request_sha256"]:
            raise PostPinsError(
                f"{cve_id}/{check_id}: frozen mapping request hashes to {actual}, "
                f"pin expects {spec['mapping_request_sha256']}"
            )
        pinned = copy.deepcopy(mapping_request)
        for field in _ALLOWED_PIN_FIELDS:
            if field in spec["request"]:
                pinned[field] = spec["request"][field]
        for field in ("method", "path", "headers"):
            if pinned.get(field) != mapping_request.get(field):
                raise PostPinsError(
                    f"{cve_id}/{check_id}: a pin may not change {field!r}"
                )
        actual_wire = wire_body_sha256(spec["request"]["body"])
        if actual_wire != spec["wire_body_sha256"]:
            raise PostPinsError(
                f"{cve_id}/{check_id}: pinned wire body hashes to {actual_wire}, "
                f"document declares {spec['wire_body_sha256']}"
            )
        if request_overrides and isinstance(request_overrides.get(check_id), dict):
            raise PostPinsError(
                f"{cve_id}/{check_id}: the live contract also has a request_overrides entry; "
                "two layers must not decide the same request (silent conflict)"
            )

    return {
        "path": str(path.relative_to(REPO)) if REPO in path.parents else str(path),
        "sha256": sha256,
        "expected_sha256": expected_sha256,
        "version": document.get("version"),
        "decision": document.get("decision"),
        "probes": sorted(f"{cve}/{check}" for cve, check in pairs),
        "pins": pairs,
    }


def pins_for(contracts) -> Dict[Tuple[str, str], dict]:
    """The ``{(cve, check): spec}`` pin layer carried by a contracts object."""
    pins = getattr(contracts, "post_pins", None)
    if pins is None and isinstance(contracts, dict):
        pins = contracts.get("post_pins")
    return dict(pins or {})


def post_pins_meta(contracts) -> dict:
    """Provenance block of the pin layer (path / sha256 / probes / decision)."""
    meta = getattr(contracts, "post_pins_meta", None)
    if meta is None and isinstance(contracts, dict):
        meta = contracts.get("post_pins_meta")
    return dict(meta or {})
