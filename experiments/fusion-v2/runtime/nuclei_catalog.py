"""Nuclei template catalog: one reviewed status per cohort CVE (D-075 §1/§2).

The catalog is *data*: it says, for a CVE, whether a pinned read-only template is

* ``approved``     — wired as an executable contract (``contract_check_id``);
* ``out_of_scope`` — a template exists but policy blocks it (``reason``);
* ``missing``      — no template in the reviewed set (draft branch may apply).

Since **D-091/D-092** an ``approved`` entry carries its **own** pins instead of
the one hard-coded 24917 artifact: ``template_id``, ``template_origin``
(``stock`` upstream file, or ``derived`` — an artifact we wrote, which must name
``derived_of``), ``template_rel`` (upstream path, ``null`` for a derived file),
``template_path`` (repo-relative file the binary is given), ``template_sha256``,
``assertion`` (``impact_confirmed`` or an existing condition id) and
``contract_check_id`` (``nuclei_<year>_<id>``).  :func:`load_catalog` validates
the fields and :meth:`NucleiCatalog.pin` re-hashes the on-disk file; a missing
pin or a sha256 mismatch makes the entry **unusable** (the plan fails closed
instead of handing the binary a template nobody pinned).

Nothing here decides evidence: no predicate value, no label, no B and no
prediction appears in the document or in the returned entry.  The coordinator
uses :func:`build_nuclei_plan` to turn one entry into scheduler trace records;
candidate construction itself stays on the existing
``coordinator._probe_additions`` path (spec §2: "KHÔNG đổi logic candidate").

**Draft execution was fixture-only in D-075** (follow-up): a gate-passed draft was
validated against two stored captures, so it could only be merged into the
executable contracts of a *fixture* transport (``--transport fake``).

Since **D-082 F3** that is no longer an unconditional rule: a draft may also become
an executable check on a live transport when ``runtime.nuclei_admission`` admits it
(scope profile + passed gate + pinned YAML/hash + request allowlist).  Without an
admission the draft is still looked up and gated in the trace but stays ``pending``,
so no request can be sent from it.  ``FIXTURE_TRANSPORTS`` / ``LIVE_TRANSPORTS``
below describe the old transport gate, which remains the rule for the fixture route.

Since **D-082 §2** the runtime never auto-loads ``config/template-drafts/``: a
``missing`` entry only carries ``draft_research.required = True`` and the
coordinator's model research+author branch produces the candidate.  A
``drafts_dir`` argument is explicit fixture/offline material.

Since **D-087 §2** the plan also carries the explicit generation switch:
``generation_enabled=False`` turns the ``missing`` entry into
``draft_research.required = False`` with ``state = "skipped"`` and
``draft_execution.state = "not-scheduled"``.  That is a real planner branch
before any drafter provider exists — never a missing-key simulation.

The catalog document is **frozen** by D-087 §6 (``frozen=true``,
``frozen_at=2026-11-12``) for the N=63 campaign; ``provenance()["frozen"]`` mirrors
that marker and the campaign freeze manifest pins this file's sha256.  Freezing
changed no entry: the reviewed status/assertion/contract_check_id/reason stay as
they were at the D-075 milestone.

The **D-091/D-092 correction (2026-11-15)** moves the 15 runnable templates from
``out_of_scope`` to ``approved`` (32243 through the gate's narrow password-reset
allowance, 41773 through a derived LFI-only artifact); 7602 (authenticated,
D-067) and 42013 (pending-equivalence) stay out of scope.  The freeze marker is
kept and ``amended_at``/``amended_by`` record the correction; D-091 §7 requires
the campaign freeze manifest to be rebuilt for this catalog.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Dict, Optional

from runtime.generation_funnel import GENERATION_DISABLED_REASON

__all__ = [
    "CATALOG_VERSION_HINT",
    "DEFAULT_CATALOG_PATH",
    "FIXTURE_TRANSPORTS",
    "LIVE_TRANSPORTS",
    "DRAFT_LIVE_TRANSPORT_REASON",
    "IMPACT_CONFIRMED",
    "TEMPLATE_ORIGIN_STOCK",
    "TEMPLATE_ORIGIN_DERIVED",
    "TEMPLATE_ORIGINS",
    "CatalogError",
    "NucleiCatalog",
    "load_catalog",
    "lookup",
    "classify",
    "is_nuclei_check",
    "nuclei_check_candidates",
    "draft_transport_allows_execution",
    "artifact_for_check",
    "build_nuclei_plan",
]

CATALOG_VERSION_HINT = "fusion-v2/nuclei-template-catalog-2"
HERE = Path(__file__).resolve().parents[1]
REPO = HERE.parents[1]
DEFAULT_CATALOG_PATH = HERE / "config" / "nuclei-template-catalog.json"

STATUS_APPROVED = "approved"
STATUS_OUT_OF_SCOPE = "out_of_scope"
STATUS_MISSING = "missing"
STATUSES = (STATUS_APPROVED, STATUS_OUT_OF_SCOPE, STATUS_MISSING)
UNKNOWN_STATUS = "unknown"

#: How an approved artifact came to exist (D-091 §2): the hash-pinned upstream
#: file, or an artifact this project wrote (which must declare ``derived_of``).
TEMPLATE_ORIGIN_STOCK = "stock"
TEMPLATE_ORIGIN_DERIVED = "derived"
TEMPLATE_ORIGINS = (TEMPLATE_ORIGIN_STOCK, TEMPLATE_ORIGIN_DERIVED)

#: The D-072 path-(b) assertion: the CVE-specific effect was observed.
IMPACT_CONFIRMED = "impact_confirmed"

#: Transports on which a gate-passed draft may become an executable check **without**
#: being admitted for the native runner: the draft gate validates the template
#: against two stored captures, so that authority is offline/fixture-only.  A live
#: transport needs :mod:`runtime.nuclei_admission` to admit the candidate.
FIXTURE_TRANSPORTS = ("fake",)
#: Transports that reach a real target.  A draft is executable there only when the
#: admission decision returns "admitted" (D-082 F3).
LIVE_TRANSPORTS = ("http",)
DRAFT_LIVE_TRANSPORT_REASON = (
    "draft is not admitted for the native runner and this transport is not a fixture"
)

#: A draft check id must never be mistaken for a pinned nuclei check routed to
#: the binary runner; both are "template checks" for trace purposes.
DRAFT_CHECK_PREFIX = "draft_"
NUCLEI_CHECK_PREFIX = "nuclei_"

_REQUIRED_ENTRY_FIELDS = ("status", "template_id", "assertion", "contract_check_id", "reason")
#: Fields an ``approved`` entry must carry since D-091/D-092: its own pins.
_REQUIRED_APPROVED_FIELDS = ("template_id", "template_origin", "template_path",
                             "template_sha256", "assertion", "contract_check_id")
#: D-114: an ``alternates`` item is a second artifact for the same CVE and carries
#: exactly the same pin fields as an approved entry (minus ``status``/``cve_id``,
#: which belong to the catalog entry itself).
_REQUIRED_ALTERNATE_FIELDS = _REQUIRED_APPROVED_FIELDS
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")



class CatalogError(ValueError):
    """The catalog document is malformed (never a research result)."""


def _repo_relative(path: Path) -> str:
    path = Path(path)
    try:
        return str(path.resolve().relative_to(REPO.resolve()))
    except ValueError:
        return str(path)


class NucleiCatalog:
    """Validated ``{cve_id: entry}`` map with its own provenance."""

    def __init__(self, entries: Dict[str, dict], *, path: Path, sha256: str, version: str = "",
                 frozen: bool = False, frozen_at: str = "", amended_at: str = "",
                 amended_by: str = "", repo_root: Path = REPO, verify_pins: bool = True):
        self.entries = {str(cve_id): dict(entry) for cve_id, entry in entries.items()}
        self.path = Path(path)
        self.sha256 = str(sha256 or "")
        self.version = str(version or "")
        #: ``frozen`` mirrors the document's own marker (D-087 §6); absent means
        #: not frozen, which is the pre-campaign D-075 state.
        self.frozen = bool(frozen)
        self.frozen_at = str(frozen_at or "")
        #: D-091/D-092 correction marker (the freeze marker above stays as it was).
        self.amended_at = str(amended_at or "")
        self.amended_by = str(amended_by or "")
        self.repo_root = Path(repo_root)
        self.verify_pins = bool(verify_pins)
        #: ``{cve_id: pin}`` for every approved entry — computed once at load.
        self.pin_checks = {
            cve_id: self._check_pin(cve_id)
            for cve_id, entry in self.entries.items()
            if str(entry.get("status")) == STATUS_APPROVED
        }
        #: D-114: ``{(cve_id, alternate_index): pin}`` for every extra artifact.
        #: A second delivery path is pinned exactly like the entry's own artifact,
        #: so an unpinned/edited alternate can never be executed just because the
        #: entry it belongs to verifies.
        self.alternate_pins = {
            (cve_id, index): self._pin_verdict(cve_id, alternate, alternate=index)
            for cve_id, entry in self.entries.items()
            if str(entry.get("status")) == STATUS_APPROVED
            for index, alternate in enumerate(entry.get("alternates") or [], 1)
        }

    # -- lookup --------------------------------------------------------- #
    def lookup(self, cve_id: str) -> Optional[dict]:
        entry = self.entries.get(str(cve_id))
        return dict(entry) if entry is not None else None

    def classify(self, cve_id: str) -> str:
        entry = self.entries.get(str(cve_id))
        return str(entry.get("status")) if entry else UNKNOWN_STATUS

    # -- per-entry pins (D-091/D-092) ----------------------------------- #
    def _entry_path(self, entry: dict) -> Optional[Path]:
        relative = (entry or {}).get("template_path")
        if not relative:
            return None
        path = Path(str(relative))
        return path if path.is_absolute() else self.repo_root / path

    def template_path(self, cve_id: str) -> Optional[Path]:
        """The absolute file the binary would be given for an approved entry."""
        return self._entry_path(self.entries.get(str(cve_id)) or {})

    def _pin_verdict(self, cve_id: str, entry: dict, *, alternate: Optional[int] = None) -> dict:
        """Re-hash one artifact (the entry's own, or one of its alternates)."""
        declared = str((entry or {}).get("template_sha256") or "")
        path = self._entry_path(entry)
        label = ("approved entry" if alternate is None
                 else f"alternate #{alternate} of the approved entry")
        base = {
            "cve_id": cve_id,
            "check_id": entry.get("contract_check_id"),
            "alternate": alternate,
            "template_id": entry.get("template_id"),
            "template_origin": entry.get("template_origin"),
            "derived_of": entry.get("derived_of"),
            "path": (str(path) if path is not None else None),
            "declared_sha256": declared,
            "sha256": None,
            "ok": False,
            "reason": None,
        }
        if path is None:
            base["reason"] = f"the {label} names no template_path, so no file can be pinned"
            return base
        if not _SHA256_RE.match(declared):
            base["reason"] = (
                f"the {label} declares no valid sha256 pin (got {declared!r}); "
                "an unpinned artifact is never executed"
            )
            return base
        if not path.is_file():
            base["reason"] = f"pinned template artifact not found: {path}"
            return base
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        base["sha256"] = actual
        if not self.verify_pins:
            base["ok"] = True
            base["reason"] = "pin not re-hashed (verify_pins=False)"
            return base
        if actual != declared:
            base["reason"] = (
                f"pinned template sha256 {actual[:12]}… does not match the catalog pin "
                f"{declared[:12]}…"
            )
            return base
        base["ok"] = True
        base["reason"] = f"sha256 {actual[:12]}… matches the catalog pin"
        return base

    def _check_pin(self, cve_id: str) -> dict:
        """Re-hash one approved entry's artifact against its declared sha256."""
        return self._pin_verdict(cve_id, self.entries.get(cve_id) or {})

    def alternates(self, cve_id: str) -> list:
        """The extra artifacts declared for one approved entry (D-114)."""
        entry = self.entries.get(str(cve_id)) or {}
        return [dict(item) for item in entry.get("alternates") or []]

    def artifacts(self, cve_id: str) -> list:
        """Every pinned artifact of one approved entry (own + alternates)."""
        entry = self.entries.get(str(cve_id)) or {}
        if str(entry.get("status")) != STATUS_APPROVED:
            return []
        out = []
        for check_id in nuclei_check_candidates(entry):
            artifact = self.check_artifact(cve_id, check_id)
            if artifact:
                out.append(artifact)
        return out

    def check_artifact(self, cve_id: str, check_id: str) -> Optional[dict]:
        """The pinned artifact that backs one ``nuclei_*`` check id (D-114).

        A CVE normally has exactly one artifact (the entry's own).  D-114 added a
        second **delivery path** for CVE-2019-6340 (JSON:API), so the check id — not
        the CVE alone — identifies the file the runner must be bound to.  Returns
        ``None`` when the entry is not approved or the check id is unknown; an
        artifact whose pin does not verify is returned with ``pin_ok=False`` (the
        caller fails closed instead of executing an unpinned file).
        """
        entry = self.entries.get(str(cve_id)) or {}
        if str(entry.get("status")) != STATUS_APPROVED:
            return None
        target = str(check_id or "")
        if str(entry.get("contract_check_id") or "") == target:
            pin = self._pin_verdict(cve_id, entry)
            return self._artifact_descriptor(entry, pin)
        for index, alternate in enumerate(entry.get("alternates") or [], 1):
            if str(alternate.get("contract_check_id") or "") == target:
                pin = self._pin_verdict(cve_id, alternate, alternate=index)
                return self._artifact_descriptor(alternate, pin)
        return None

    @staticmethod
    def _artifact_descriptor(entry: dict, pin: dict) -> dict:
        return {
            "cve_id": pin.get("cve_id"),
            "check_id": entry.get("contract_check_id"),
            "template_id": entry.get("template_id"),
            "template_origin": entry.get("template_origin"),
            "template_rel": entry.get("template_rel"),
            "template_path": pin.get("path"),
            "template_sha256": entry.get("template_sha256"),
            "assertion": entry.get("assertion"),
            "derived_of": entry.get("derived_of"),
            "alternate": pin.get("alternate"),
            "pin_ok": bool(pin.get("ok")),
            "pin_reason": pin.get("reason"),
        }

    def pin(self, cve_id: str) -> dict:
        """The pin verdict for one CVE (a non-approved CVE reports ``applicable=False``)."""
        entry = self.entries.get(str(cve_id))
        if entry is None:
            return {"cve_id": str(cve_id), "applicable": False, "ok": False,
                    "reason": "CVE is not listed in the catalog"}
        if str(entry.get("status")) != STATUS_APPROVED:
            return {"cve_id": str(cve_id), "applicable": False, "ok": True,
                    "reason": f"status {entry.get('status')!r} has no executable pin"}
        check = dict(self.pin_checks.get(str(cve_id)) or self._check_pin(str(cve_id)))
        check["applicable"] = True
        return check

    def counts(self) -> dict:
        out = {status: 0 for status in STATUSES}
        for entry in self.entries.values():
            out[str(entry.get("status"))] = out.get(str(entry.get("status")), 0) + 1
        return out

    def provenance(self) -> dict:
        pins = list(self.pin_checks.values())
        alternates = list(self.alternate_pins.values())
        return {
            "path": _repo_relative(self.path),
            "sha256": self.sha256,
            "version": self.version,
            "n_entries": len(self.entries),
            "counts": self.counts(),
            "frozen": self.frozen,
            "frozen_at": self.frozen_at,
            "amended_at": self.amended_at,
            "amended_by": self.amended_by,
            "pins": {
                "n_approved": len(pins),
                "n_verified": sum(1 for item in pins if item.get("ok")),
                "failed": sorted(item["cve_id"] for item in pins if not item.get("ok")),
                "n_alternates": len(alternates),
                "alternates_verified": sum(1 for item in alternates if item.get("ok")),
                "alternate_failed": sorted(
                    f"{item['cve_id']}#{item['alternate']}"
                    for item in alternates if not item.get("ok")
                ),
            },
        }


def _validate_pin_fields(label: str, entry: dict, *,
                         required_fields=_REQUIRED_APPROVED_FIELDS) -> None:
    """Validate the pin fields one executable artifact must declare."""
    missing = [field for field in required_fields if not entry.get(field)]
    if missing:
        raise CatalogError(f"{label} needs its own pins {missing}")
    if not str(entry["contract_check_id"]).startswith(NUCLEI_CHECK_PREFIX):
        raise CatalogError(
            f"{label} contract_check_id must start with {NUCLEI_CHECK_PREFIX!r}"
        )
    origin = str(entry["template_origin"])
    if origin not in TEMPLATE_ORIGINS:
        raise CatalogError(f"{label} template_origin {origin!r} is not {TEMPLATE_ORIGINS}")
    if not _SHA256_RE.match(str(entry["template_sha256"])):
        raise CatalogError(f"{label} template_sha256 is not a sha256 hex digest")
    if str(entry["template_path"]).startswith("/"):
        raise CatalogError(f"{label} template_path must be repo-relative")
    if origin == TEMPLATE_ORIGIN_DERIVED:
        derived_of = str(entry.get("derived_of") or "").strip()
        if not derived_of:
            raise CatalogError(
                f"derived artifact {label} must declare derived_of (the stock artifact "
                "it was derived from)"
            )
        if str(entry["template_id"]).upper() != derived_of.upper():
            raise CatalogError(
                f"derived artifact {label} keeps the stock template id "
                f"({derived_of!r}), not {entry['template_id']!r}: the pinned-stock gate "
                "binds a template to the CVE it is used for"
            )


def _validate_alternates(cve_id: str, entry: dict) -> None:
    """Validate an approved entry's extra artifacts (D-114).

    Each alternate is pinned exactly like the entry itself and must back a
    **distinct** ``nuclei_*`` check id: the check id is what the adapter uses to
    choose the file, so two artifacts claiming the same check would make dispatch
    ambiguous.
    """
    alternates = entry.get("alternates")
    if alternates is None:
        return
    if not isinstance(alternates, list) or not alternates:
        raise CatalogError(
            f"approved entry {cve_id!r} has an alternates key that is not a non-empty list"
        )
    seen = set()
    primary = str(entry.get("contract_check_id") or "")
    for index, alternate in enumerate(alternates, 1):
        label = f"alternate #{index} of {cve_id!r}"
        if not isinstance(alternate, dict):
            raise CatalogError(f"{label} must be an object")
        _validate_pin_fields(label, alternate, required_fields=_REQUIRED_ALTERNATE_FIELDS)
        check_id = str(alternate["contract_check_id"])
        if check_id == primary or check_id in seen:
            raise CatalogError(
                f"{label} repeats check id {check_id!r}; every artifact for one CVE must "
                "back a distinct nuclei check"
            )
        seen.add(check_id)


def _validate_entry(cve_id: str, entry) -> dict:
    if not isinstance(entry, dict):
        raise CatalogError(f"catalog entry {cve_id!r} must be an object")
    missing = [field for field in _REQUIRED_ENTRY_FIELDS if field not in entry]
    if missing:
        raise CatalogError(f"catalog entry {cve_id!r} is missing {missing}")
    status = str(entry.get("status") or "")
    if status not in STATUSES:
        raise CatalogError(f"catalog entry {cve_id!r} has unknown status {status!r}")
    if status == STATUS_APPROVED:
        _validate_pin_fields(f"approved entry {cve_id!r}", entry)
        _validate_alternates(cve_id, entry)
    elif entry.get("alternates"):
        # An alternate is a second *executable* artifact; an entry that is not
        # approved has no execution right to lend it.
        raise CatalogError(
            f"catalog entry {cve_id!r} declares alternates but its status is {status!r}; "
            "only an approved entry may carry further pinned artifacts"
        )
    if status == STATUS_OUT_OF_SCOPE and not str(entry.get("reason") or "").strip():
        raise CatalogError(f"out_of_scope entry {cve_id!r} needs a reason")
    if status == STATUS_MISSING and entry.get("template_id") is not None:
        raise CatalogError(f"missing entry {cve_id!r} must have template_id=null")
    return dict(entry)


def load_catalog(path: Optional[Path] = None, *, repo_root: Optional[Path] = None,
                 verify_pins: bool = True) -> NucleiCatalog:
    """Read + validate the catalog document (no caching: cheap and explicit).

    Validation covers the schema **and** the per-entry pins (D-091/D-092): an
    ``approved`` entry without ``template_path``/``template_sha256`` is a
    :class:`CatalogError`, and the on-disk sha256 is re-hashed here (a mismatch is
    reported by :meth:`NucleiCatalog.pin` and makes the plan fail closed).
    """
    path = Path(path) if path is not None else DEFAULT_CATALOG_PATH
    if not path.exists():
        raise CatalogError(f"nuclei template catalog not found: {path}")
    raw = path.read_bytes()
    try:
        document = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise CatalogError(f"nuclei template catalog is not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise CatalogError("nuclei template catalog must be a JSON object")
    entries = document.get("entries")
    if not isinstance(entries, dict) or not entries:
        raise CatalogError("nuclei template catalog has no entries map")
    validated = {}
    seen_checks: Dict[str, str] = {}
    for cve_id, entry in entries.items():
        validated[str(cve_id)] = _validate_entry(str(cve_id), entry)
        if str(validated[str(cve_id)].get("status")) != STATUS_APPROVED:
            continue
        check_ids = [validated[str(cve_id)].get("contract_check_id")]
        check_ids += [item.get("contract_check_id")
                      for item in validated[str(cve_id)].get("alternates") or []]
        for check_id in check_ids:
            if not check_id:
                continue
            owner = seen_checks.get(str(check_id))
            if owner is not None:
                raise CatalogError(
                    f"check id {check_id!r} is claimed by both {owner!r} and {cve_id!r}; "
                    "a check id must identify exactly one pinned artifact"
                )
            seen_checks[str(check_id)] = str(cve_id)
    return NucleiCatalog(
        validated, path=path, sha256=hashlib.sha256(raw).hexdigest(),
        version=str(document.get("version") or ""),
        frozen=bool(document.get("frozen", False)),
        frozen_at=str(document.get("frozen_at") or ""),
        amended_at=str(document.get("amended_at") or ""),
        amended_by=str(document.get("amended_by") or ""),
        repo_root=Path(repo_root) if repo_root is not None else REPO,
        verify_pins=verify_pins,
    )



def lookup(cve_id: str, catalog: Optional[NucleiCatalog] = None) -> Optional[dict]:
    """The catalog entry for ``cve_id`` (``None`` when the CVE is not listed)."""
    catalog = catalog if catalog is not None else load_catalog()
    return catalog.lookup(cve_id)


def classify(cve_id: str, catalog: Optional[NucleiCatalog] = None) -> str:
    """``approved`` / ``out_of_scope`` / ``missing`` / ``unknown``."""
    catalog = catalog if catalog is not None else load_catalog()
    return catalog.classify(cve_id)


def artifact_for_check(cve_id: str, check_id: str,
                       catalog: Optional[NucleiCatalog] = None) -> Optional[dict]:
    """The pinned artifact backing one ``nuclei_*`` check id (D-114).

    The runner is bound per **check**, not per CVE: CVE-2019-6340 has two reviewed
    delivery paths (the HAL vector and the JSON:API vector), so the check id is
    what selects the file.  ``pin_ok`` tells the caller whether the on-disk bytes
    still match the catalog pin (the caller must refuse to execute otherwise).
    """
    catalog = catalog if catalog is not None else load_catalog()
    return catalog.check_artifact(cve_id, check_id)


# --------------------------------------------------------------------------- #
# trace-side helpers
# --------------------------------------------------------------------------- #
def is_nuclei_check(check_id: str) -> bool:
    """Is this check a template check (pinned nuclei route or a gated draft)?"""
    return str(check_id or "").startswith((NUCLEI_CHECK_PREFIX, DRAFT_CHECK_PREFIX))


def nuclei_check_candidates(entry: Optional[dict]) -> list:
    """Check ids a catalog entry may schedule (never a task by itself).

    D-114: an approved entry may back more than one artifact (one check each), so
    every check id is listed — the entry's own first, then its alternates.
    """
    if not entry:
        return []
    out = []
    check_id = entry.get("contract_check_id")
    if check_id:
        out.append(str(check_id))
    for alternate in entry.get("alternates") or []:
        if isinstance(alternate, dict) and alternate.get("contract_check_id"):
            out.append(str(alternate["contract_check_id"]))
    return out


def draft_transport_allows_execution(transport: Optional[str]) -> bool:
    """May a gate-passed draft execute on this transport?

    Only a **fixture** transport does.  ``http`` (a real target) never does, and
    an unrecognised transport is treated as not-a-fixture (fail closed): the
    draft then stays ``pending`` with a recorded reason instead of becoming a
    live probe.
    """
    mode = str(transport or "").strip().lower()
    if mode in LIVE_TRANSPORTS:
        return False
    return mode in FIXTURE_TRANSPORTS


def _has_probe_addition(evidence_contracts, cve_id: str, check_id: str) -> bool:
    additions = getattr(evidence_contracts, "probe_additions", None)
    if not isinstance(additions, dict):
        return False
    per_cve = additions.get(cve_id) or {}
    return isinstance(per_cve, dict) and isinstance(per_cve.get(check_id), dict)


def build_nuclei_plan(
    *,
    cve_id: str,
    knowledge=None,
    case_view: Optional[dict] = None,
    evidence_contracts=None,
    enabled: bool = False,
    catalog: Optional[NucleiCatalog] = None,
    drafts_dir: Optional[Path] = None,
    repo_root: Path = REPO,
    transport: str = "fake",
    target_url: Optional[str] = None,
    live_scope_approved: bool = False,
    generation_enabled: bool = True,
) -> dict:
    """Turn one catalog entry into the scheduler's plan + trace payloads.

    ``enabled`` is the tool flag (``FUSION_V2_ENABLE_NUCLEI`` resolved by the
    caller).  A draft is still *gated* when the flag is off — the gate verdict is
    recorded — but no contract is produced, so nothing can execute.

    ``transport`` is the run's transport mode (``fake`` / ``http``).  A
    gate-passed draft is only executable on a fixture transport; on ``http`` it
    keeps its lookup + gate verdict in the trace but stays ``pending`` and no
    ``contracts``/``probe_additions`` are produced (so no request can be sent
    from it).  An approved pinned template is not affected: it is wired for both
    transports (fixture runner offline / subprocess runner live).

    ``drafts_dir`` is **explicit fixture material** (offline tests / the
    ``--draft-fixture-dir`` seam).  When it is not supplied the runtime never
    looks at ``config/template-drafts/``: a ``missing`` entry gets
    ``draft_research.required = True`` and the coordinator's model
    research+author branch is the only way a candidate can appear (D-082 §2).

    ``target_url`` + ``live_scope_approved`` feed :func:`runtime.nuclei_execution.
    gate_execution`, which reports whether the candidate is *eligible* for the
    native binary.  The plan never grants live authority on its own.

    ``generation_enabled`` is the explicit ``assess --generation`` switch
    (D-087 §2).  When it is ``False`` a ``missing`` entry is **not** marked as
    requiring model research: the plan records the branch as ``skipped`` /
    ``not-scheduled`` before any drafter provider is built.  It defaults to
    ``True`` so every existing caller keeps the D-082 §2 behaviour.

    The plan never mutates a frozen document: ``contracts``/``probe_additions``
    are in-memory additions for this assessment only.
    """
    from runtime.nuclei_execution import gate_execution
    from runtime.nuclei_runner import BINARY_SHA256
    from runtime.template_draft import (
        draft_check_id,
        draft_contracts_for_plan,
        evaluate_draft_for_plan,
        find_draft,
        load_draft,
    )

    catalog = catalog if catalog is not None else load_catalog()
    # ``None`` (an explicitly unusable transport) fails closed; the default
    # parameter keeps the historical offline behaviour for callers that do not
    # know about transports (tests/replay helpers).
    transport_mode = str(transport).strip().lower() if transport is not None else "unknown"
    draft_executable_transport = draft_transport_allows_execution(transport_mode)
    entry = catalog.lookup(cve_id)
    plan = {
        "cve_id": cve_id,
        "catalog": catalog.provenance(),
        "lookup": entry,
        "status": UNKNOWN_STATUS,
        "scheduled": False,
        "scheduled_check": None,
        "reason": None,
        "contracts": {},
        "probe_additions": {},
        "draft": None,
        "draft_execution": None,
        "draft_executable_on_transport": bool(draft_executable_transport),
        "draft_research": None,
        "execution": None,
        "admission": None,
        "template": None,
        "pinned_stock": None,
        "alternates": [],
        "template_origin": None,
        "out_of_scope": None,
        "missing": None,
        "transport": transport_mode,
    }
    if entry is None:
        plan["reason"] = "CVE is not listed in the nuclei template catalog"
        return plan

    status = str(entry.get("status"))
    plan["status"] = status

    if status == STATUS_OUT_OF_SCOPE:
        plan["out_of_scope"] = {
            "template_id": entry.get("template_id"),
            "reason": entry.get("reason"),
            "note": "policy-blocked template: no candidate is created and no draft re-opens it",
        }
        plan["reason"] = entry.get("reason")
        return plan

    if status == STATUS_APPROVED:
        check_id = str(entry.get("contract_check_id") or "")
        # D-091/D-092: the pins are the ENTRY's own, and they are re-verified here.
        pin = catalog.pin(cve_id)
        plan["pinned_stock"] = pin
        if not pin.get("ok"):
            plan["reason"] = f"catalog pin unusable: {pin.get('reason')}"
            return plan
        # D-114: further delivery paths for the same CVE keep their own pins.  A
        # drifted alternate disables only its own check (the adapter refuses to
        # bind it); the entry's primary artifact is unaffected.
        plan["alternates"] = []
        for index, alternate in enumerate(entry.get("alternates") or [], 1):
            verdict = dict(catalog.alternate_pins.get((cve_id, index))
                           or catalog._pin_verdict(cve_id, alternate, alternate=index))
            plan["alternates"].append({
                "check_id": alternate.get("contract_check_id"),
                "template_id": alternate.get("template_id"),
                "template_path": verdict.get("path"),
                "template_sha256": alternate.get("template_sha256"),
                "assertion": alternate.get("assertion"),
                "derived_of": alternate.get("derived_of"),
                "pin_ok": bool(verdict.get("ok")),
                "pin_reason": verdict.get("reason"),
            })
        template_path = catalog.template_path(cve_id)
        template_sha256 = str(entry.get("template_sha256") or "")
        template_id = str(entry.get("template_id") or "")
        plan["template"] = {
            "id": template_id,
            "origin": entry.get("template_origin"),
            "derived_of": entry.get("derived_of"),
            "path": str(template_path) if template_path is not None else None,
            "sha256": template_sha256,
            "rel": entry.get("template_rel"),
            "assertion": entry.get("assertion"),
            "check_id": check_id,
        }
        present = _has_probe_addition(evidence_contracts, cve_id, check_id)
        if not enabled:
            plan["reason"] = "tool flag off: the approved template is not scheduled"
        elif not present:
            plan["reason"] = (
                f"approved entry names {check_id!r} but the loaded contract overlay has no "
                "probe addition for it"
            )
        else:
            plan["scheduled"] = True
            plan["scheduled_check"] = check_id
            plan["reason"] = "approved pinned template; existing _probe_additions path supplies the candidate"
        plan["template_origin"] = "pinned"
        plan["execution"] = gate_execution(
            kind="approved",
            cve_id=cve_id,
            transport=transport_mode,
            target_url=target_url,
            approved_template_path=template_path,
            approved_template_sha256=template_sha256,
            template_id=template_id,
            template_path=template_path,
            template_sha256=template_sha256,
            knowledge=knowledge,
            case_view=case_view,
            repo_root=repo_root,
            live_scope_approved=live_scope_approved,
        )
        plan["execution"]["binary_pin"] = BINARY_SHA256
        plan["execution"]["template_rel"] = entry.get("template_rel")
        return plan

    # status == missing
    plan["missing"] = {
        "reason": entry.get("reason"),
        "note": "no pinned template: the research+author branch (model) applies",
    }
    plan["reason"] = entry.get("reason")
    if generation_enabled:
        plan["draft_research"] = {
            "required": True,
            "branch": "model-research",
            "role": "drafter",
            "target_contacted": False,
            "note": (
                "the coordinator asks the drafter model to research the stored public sources and "
                "author a template + evidence contract; config/template-drafts is fixture material only"
            ),
        }
    else:
        # D-087 §2: an explicit, planned skip.  This is a branch in the planner —
        # not a provider/key failure: nothing below constructs or consults a drafter.
        plan["generation"] = {"enabled": False, "reason": GENERATION_DISABLED_REASON}
        plan["draft_research"] = {
            "required": False,
            "branch": "model-research",
            "role": "drafter",
            "target_contacted": False,
            "state": "skipped",
            "reason": GENERATION_DISABLED_REASON,
            "note": (
                "generation is disabled by the explicit run flag; the model research+author "
                "branch is not scheduled and no drafter provider is built or consulted"
            ),
        }
        plan["draft_execution"] = {
            "state": "not-scheduled",
            "reason": GENERATION_DISABLED_REASON,
        }
    # Only *explicitly supplied* fixture drafts are considered here (D-082 §2).
    path = find_draft(cve_id, drafts_dir) if drafts_dir is not None else None
    if path is None:
        if not generation_enabled:
            plan["draft"] = {
                "found": False,
                "required": False,
                "branch": "model-research",
                "reason": GENERATION_DISABLED_REASON,
                "gate": {"verdict": "not-scheduled", "checks": [], "reasons": [
                    GENERATION_DISABLED_REASON
                ]},
            }
            plan["reason"] = GENERATION_DISABLED_REASON
            return plan
        plan["draft"] = {
            "found": False,
            "required": True,
            "branch": "model-research",
            "reason": (
                "no explicit fixture draft was supplied; the model research+author branch is "
                "required before any candidate can exist"
            ),
            "gate": {"verdict": "pending", "checks": [], "reasons": [
                "no draft artifact supplied (the runtime does not read config/template-drafts)"
            ]},
        }
        plan["draft_execution"] = {
            "state": "pending",
            "reason": "no draft artifact yet; the research+author branch has not produced one",
        }
        return plan

    draft = evaluate_draft_for_plan(
        path, cve_id=cve_id, knowledge=knowledge, case_view=case_view, repo_root=repo_root,
    )
    plan["draft"] = draft
    plan["template_origin"] = "model"  # a draft is an authored template, not the pinned one
    verdict = (draft.get("gate") or {}).get("verdict")
    fixture_document = (load_draft(path).get("document") or {}) if path is not None else {}
    http_blocks = fixture_document.get("http") or [{}]
    request_paths = (http_blocks[0] or {}).get("path") if isinstance(http_blocks, list) else None
    request_path = (request_paths[0] if isinstance(request_paths, list) and request_paths
                    else request_paths)
    mapping_paths = set()
    if knowledge is not None:
        for probe in ((getattr(knowledge, "interpretation_contracts", None) or {}).get("probes")
                      or {}).values():
            probe_path = ((probe or {}).get("request") or {}).get("path")
            if isinstance(probe_path, str):
                mapping_paths.add(probe_path.split("?", 1)[0] or "/")
    plan["execution"] = gate_execution(
        kind="draft",
        cve_id=cve_id,
        transport=transport_mode,
        target_url=target_url,
        draft_result={**(draft or {}), "cve_id": cve_id, "path": draft.get("path")},
        template_path=None,  # a fixture draft has no nuclei projection
        template_sha256=draft.get("sha256"),
        template_id=draft.get("template_id"),
        knowledge=knowledge,
        case_view=case_view,
        repo_root=repo_root,
        live_scope_approved=live_scope_approved,
        request_path=request_path,
        allowed_paths=sorted(mapping_paths),
    )
    # D-082 F3: on a live transport the plan also records the *admission* decision
    # (profile + gate + pinned artifact + allowlist).  A fixture draft has no nuclei
    # projection, so it can never be admitted here - it stays on the fixture route.
    admission = None
    if transport_mode == "http":
        from runtime.nuclei_admission import admit_draft_candidate, native_scope_profile

        admission = admit_draft_candidate(
            profile=native_scope_profile(
                transport=transport_mode,
                target_url=target_url,
                allowed_paths=sorted(mapping_paths),
                live_scope_approved=live_scope_approved,
            ),
            draft={**(draft or {}), "path": draft.get("path")},
            gate=draft.get("gate") or {},
            template_path=None,
            template_sha256=draft.get("sha256"),
            template_id=draft.get("template_id"),
            cve_id=cve_id,
            repo_root=repo_root,
        )
        plan["admission"] = admission
    if verdict != "passed":
        plan["draft_execution"] = {
            "state": "pending",
            "reason": "draft did not pass the gate; kept pending with recorded reasons",
        }
        plan["reason"] = "draft did not pass the gate; kept pending with recorded reasons"
        return plan
    if not enabled:
        plan["draft_execution"] = {
            "state": "pending",
            "reason": "draft passed the gate but the tool flag is off; not scheduled",
        }
        plan["reason"] = "draft passed the gate but the tool flag is off; not scheduled"
        return plan
    native_route = bool(admission and admission.get("state") == "admitted")
    if not draft_executable_transport and not native_route:
        # The gate verdict stays in the trace (the template was validated
        # offline), but the draft may not become an executable check here.
        plan["draft_execution"] = {
            "state": "pending",
            "reason": (DRAFT_LIVE_TRANSPORT_REASON if not admission else
                       "no native admission: " + "; ".join(admission.get("blockers") or [])),
            "transport": transport_mode,
            "executable_transports": list(FIXTURE_TRANSPORTS),
            "admission_state": (admission or {}).get("state"),
            "admission_blockers": list((admission or {}).get("blockers") or []),
        }
        plan["reason"] = plan["draft_execution"]["reason"]
        return plan

    loaded = load_draft(path)
    check_id = draft_check_id(loaded)
    contracts, additions = draft_contracts_for_plan(loaded, check_id=check_id)
    plan["contracts"] = contracts
    plan["probe_additions"] = additions
    plan["scheduled"] = True
    plan["scheduled_check"] = check_id
    plan["draft_execution"] = {
        "state": "scheduled",
        "reason": ("draft passed the gate and was admitted for the native runner"
                   if native_route else
                   "draft passed the gate; executable for this assessment only"),
        "transport": transport_mode,
        "route": "native" if native_route else "fixture",
        "executable_transports": [] if native_route else list(FIXTURE_TRANSPORTS),
        "admission_state": (admission or {}).get("state"),
    }
    plan["reason"] = plan["draft_execution"]["reason"]
    return plan
