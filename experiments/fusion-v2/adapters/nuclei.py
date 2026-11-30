"""Offline nuclei adapter (D-073 PROPOSED, spec §3/§4.2/§5).

``NucleiReplayAdapter`` **wraps** :class:`adapters.replay.ReplayAdapter` and does
not modify it: ``nuclei_*`` checks are routed to a
:class:`runtime.nuclei_runner.NucleiRunner` (the saved V12 fixture by default),
every other check is delegated unchanged.  ``acquisition_mode`` stays ``"replay"``:
no request is made, the evidence is a saved raw response.

Hard properties (spec §4.2/§5/§6):

* the adapter **never** assigns a predicate value — it records the redacted
  excerpt, the provenance (template id/sha256, matcher branch, binary pin) and
  the raw ref/hash; the contract + worker + verifier decide the claim;
* a **no-match is an observation**: the fixed case still returns ``status="ok"``
  with the saved 302 ``?404`` response, so the claim becomes Unknown, never False;
* the secret login slug is redacted (``[REDACTED]``) while the matcher-decisive
  marker is preserved; ``redirect_followed`` is ``False`` and the redirect target
  is never contacted;
* the overlay contract lives in ``config/evidence-contracts-nuclei.json`` and is
  loaded **only** when ``FUSION_V2_ENABLE_NUCLEI`` is on: the live contract (v7
  ``82f7f7e7…``, 2026-11-24) and the replay contract (``d4f691c4…``) are not amended.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Dict, List, Optional

from adapters.replay import ReplayAdapter
from runtime.nuclei_catalog import artifact_for_check, load_catalog
from runtime.nuclei_runner import (
    BINARY_SHA256,
    FixtureNucleiRunner,
    NUCLEI_CHECK_PREFIX,
    NUCLEI_VERSION,
    NucleiRunnerError,
    TEMPLATE_ID,
    TEMPLATE_SHA256,
    TEMPLATES_COMMIT,
    nuclei_enabled,
)
from runtime.raw_manifest import RawManifest

__all__ = [
    "NUCLEI_CONTRACTS_PATH",
    "NucleiContracts",
    "nuclei_contracts",
    "load_nuclei_contracts",
    "with_nuclei_contracts",
    "NucleiReplayAdapter",
    "NUCLEI_CHECK_PREFIX",
]

REPO = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parents[1]
NUCLEI_CONTRACTS_PATH = HERE / "config" / "evidence-contracts-nuclei.json"

#: interpret fields that must not drift between ``checks`` and ``probe_additions``
_INTERPRET_KEYS = ("extract", "true_when", "false_when", "ambiguity_when", "version_from")


def _mapping_probe_paths(knowledge) -> List[str]:
    """Allowed paths declared by the frozen mapping's probe requests.

    Kept local (the live adapter has the same helper) so this module does not
    depend on the live transport module.
    """
    if knowledge is None:
        return []
    probes = ((getattr(knowledge, "interpretation_contracts", None) or {}).get("probes") or {})
    paths = set()
    for contract in probes.values():
        request = (contract or {}).get("request") or {}
        path = request.get("path")
        if isinstance(path, str):
            paths.add(path.split("?", 1)[0] or "/")
    return sorted(paths)


def _check_tool_pins(label: str, tool: dict) -> None:
    """A pinned tool block may not disagree with ``experiments/methods/nuclei/pins.txt``."""
    if not isinstance(tool, dict):
        raise ValueError(f"{label}: tool must be an object")
    if tool.get("template_id") == TEMPLATE_ID:
        if tool.get("template_sha256") != TEMPLATE_SHA256:
            raise ValueError(
                f"{label}: template_sha256 does not match the pin {TEMPLATE_SHA256[:12]}…"
            )
        if tool.get("binary_sha256") not in (None, BINARY_SHA256):
            raise ValueError(f"{label}: binary sha256 does not match the pin {BINARY_SHA256[:12]}…")
    if tool.get("template_sha256") == TEMPLATE_SHA256 and tool.get("template_id") not in (None, TEMPLATE_ID):
        raise ValueError(f"{label}: template sha256 belongs to a different template id")


class NucleiContracts(dict):
    """Checks map of a nuclei contract overlay, with its own provenance.

    Behaves like the ``checks`` mapping the runtime expects
    (``{check_id: contract}``), and carries the live-contract layers the
    coordinator/verifier read by attribute (``probe_additions`` /
    ``body_required`` / ``request_overrides``).
    """

    def __init__(self, checks: dict, meta: dict, *, probe_additions: Optional[dict] = None,
                 body_required: Optional[dict] = None, request_overrides: Optional[dict] = None,
                 post_pins: Optional[dict] = None, post_pins_meta: Optional[dict] = None,
                 auth: Optional[dict] = None, auth_meta: Optional[dict] = None):
        super().__init__(checks)
        self.meta = dict(meta)
        self.probe_additions = copy.deepcopy(dict(probe_additions or {}))
        self.body_required = copy.deepcopy(dict(body_required or {}))
        self.request_overrides = copy.deepcopy(dict(request_overrides or {}))
        #: D-089 pin layer, carried through the overlay merge unchanged.
        self.post_pins = copy.deepcopy(dict(post_pins or {}))
        self.post_pins_meta = copy.deepcopy(dict(post_pins_meta or {}))
        #: GĐ4/D-110 auth layer, carried through the overlay merge unchanged.
        #: Without this the tools-on path (v2-on) replaced the LiveContracts
        #: object with a NucleiContracts one and the auth layer disappeared, so
        #: an auth probe silently ran unauthenticated (measured in GĐ4 P4,
        #: 2026-11-25: 401 rest_not_logged_in with no Cookie/nonce on the wire).
        self.auth = copy.deepcopy(dict(auth or {}))
        self.auth_meta = copy.deepcopy(dict(auth_meta or {}))

    def requires_body(self, check_id: str) -> bool:
        return bool(self.body_required.get(check_id, True))

    @property
    def sha256(self) -> str:
        return self.meta.get("sha256", "")

    def provenance(self) -> dict:
        return dict(self.meta)


def nuclei_contracts(document: dict, *, path: Optional[Path] = None,
                     sha256: Optional[str] = None) -> NucleiContracts:
    """Validate a nuclei contract document and wrap it (no I/O).

    The overlay is deliberately small, so the shapes it must satisfy are checked
    here rather than being trusted: every check is a ``nuclei_*`` check with a
    pinned ``tool`` block, every probe addition names that check and cannot drift
    from its interpretation, and ``body_required`` only names existing checks.
    """
    if not isinstance(document, dict):
        raise ValueError("nuclei contract document must be an object")
    checks = document.get("checks")
    if not isinstance(checks, dict) or not checks:
        raise ValueError("nuclei contract has no checks map")
    additions = document.get("probe_additions") or {}
    body_required = document.get("body_required") or {}
    overrides = document.get("request_overrides") or {}
    if not isinstance(additions, dict) or not isinstance(body_required, dict) \
            or not isinstance(overrides, dict):
        raise ValueError("probe_additions / body_required / request_overrides must be objects")

    for check_id, spec in checks.items():
        if not isinstance(check_id, str) or not check_id.startswith(NUCLEI_CHECK_PREFIX):
            raise ValueError(f"nuclei check id {check_id!r} must start with {NUCLEI_CHECK_PREFIX!r}")
        if not isinstance(spec, dict):
            raise ValueError(f"nuclei check {check_id!r} must be an object")
        tool = spec.get("tool") or {}
        if tool:
            _check_tool_pins(check_id, tool)
        if spec.get("redirect") != "evidence":
            raise ValueError(f"nuclei check {check_id!r} must declare redirect='evidence'")

    for cve_id, per_cve in additions.items():
        if not isinstance(per_cve, dict):
            raise ValueError(f"probe additions for {cve_id!r} must be an object")
        for check_id, spec in per_cve.items():
            if check_id not in checks:
                raise ValueError(f"probe addition {cve_id}.{check_id} has no matching check")
            if not isinstance(spec, dict) or not isinstance(spec.get("request"), dict):
                raise ValueError(f"probe addition {cve_id}.{check_id} needs a request object")
            if not spec.get("maps_to"):
                raise ValueError(f"probe addition {cve_id}.{check_id} needs maps_to")
            if spec.get("validation_status") not in ("verified", "pending", "needs_control"):
                raise ValueError(f"probe addition {cve_id}.{check_id} needs a G7 validation_status")
            check = checks[check_id]
            for key in _INTERPRET_KEYS:
                if (spec.get(key) or None) != (check.get(key) or None):
                    raise ValueError(
                        f"probe addition {cve_id}.{check_id}.{key} drifted from the executable check"
                    )
            tool = spec.get("tool") or check.get("tool") or {}
            if not tool.get("template_id"):
                raise ValueError(f"probe addition {cve_id}.{check_id} needs a tool.template_id pin")
            _check_tool_pins(f"{cve_id}.{check_id}", tool)

    for check_id, value in body_required.items():
        if check_id not in checks:
            raise ValueError(f"body_required names an unknown nuclei check {check_id!r}")
        if not isinstance(value, bool):
            raise ValueError(f"body_required[{check_id!r}] must be a boolean")

    meta = {
        "path": (str(path) if path is not None else "config/evidence-contracts-nuclei.json"),
        "sha256": sha256 or "",
        "version": document.get("version"),
        "n_checks": len(checks),
        "n_probe_additions": sum(len(per_cve) for per_cve in additions.values()),
        "n_body_required_false": sum(1 for value in body_required.values() if value is False),
        "notes": list(document.get("notes") or []),
        "pins": {
            "template_id": TEMPLATE_ID,
            "template_sha256": TEMPLATE_SHA256,
            "binary_sha256": BINARY_SHA256,
            "nuclei_version": NUCLEI_VERSION,
            "templates_commit": TEMPLATES_COMMIT,
        },
    }
    return NucleiContracts(checks, meta, probe_additions=additions,
                           body_required=body_required, request_overrides=overrides)


def load_nuclei_contracts(path: Path = NUCLEI_CONTRACTS_PATH) -> NucleiContracts:
    """Load the nuclei contract overlay and pin its sha256."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"nuclei contracts not found: {path}")
    data = path.read_bytes()
    document = json.loads(data.decode("utf-8"))
    try:
        relative = str(path.resolve().relative_to(REPO))
    except ValueError:
        relative = str(path)
    return nuclei_contracts(document, path=Path(relative), sha256=hashlib.sha256(data).hexdigest())


def with_nuclei_contracts(base, overlay: Optional[NucleiContracts] = None,
                          *, enabled: Optional[bool] = None):
    """Merge the nuclei overlay onto ``base`` **only when the flag is on**.

    With the flag off (the default) the base object is returned untouched — the
    same object, not a copy — so the offline behaviour is the fix-v1 behaviour
    (spec §2).  A check id may not be silently overridden: a collision between
    the frozen contracts and the overlay is an error.
    """
    if enabled is None:
        enabled = nuclei_enabled()
    if not enabled:
        return base
    overlay = overlay if overlay is not None else load_nuclei_contracts()

    merged_checks: Dict[str, dict] = dict(base or {})
    for check_id, spec in overlay.items():
        if check_id in merged_checks:
            raise ValueError(
                f"nuclei overlay check {check_id!r} collides with a frozen contract check"
            )
        merged_checks[check_id] = copy.deepcopy(spec)

    base_additions = getattr(base, "probe_additions", None) or {}
    additions = copy.deepcopy(dict(base_additions))
    for cve_id, per_cve in overlay.probe_additions.items():
        target = additions.setdefault(cve_id, {})
        for check_id, spec in per_cve.items():
            if check_id in target:
                raise ValueError(
                    f"nuclei overlay addition {cve_id}.{check_id} collides with a frozen probe addition"
                )
            target[check_id] = copy.deepcopy(spec)

    body_required = copy.deepcopy(dict(getattr(base, "body_required", None) or {}))
    for check_id, value in overlay.body_required.items():
        body_required[check_id] = value

    base_meta = getattr(base, "meta", None) or {}
    meta = dict(base_meta)
    meta["nuclei_overlay"] = overlay.provenance()
    return NucleiContracts(
        merged_checks, meta,
        probe_additions=additions,
        body_required=body_required,
        request_overrides=copy.deepcopy(dict(getattr(base, "request_overrides", None) or {})),
        # D-089: the pinned observation POST bodies survive the overlay merge
        # unchanged (they are not nuclei checks, so there is nothing to collide).
        post_pins=copy.deepcopy(dict(getattr(base, "post_pins", None) or {})),
        post_pins_meta=copy.deepcopy(dict(getattr(base, "post_pins_meta", None) or {})),
        # GĐ4/D-110: the authenticated-probe layer must survive the merge; the
        # merge used to drop it, so a v2-on auth probe ran unauthenticated.
        auth=copy.deepcopy(dict(getattr(base, "auth", None) or {})),
        auth_meta=copy.deepcopy(dict(getattr(base, "auth_meta", None) or {})),
    )


class NucleiReplayAdapter:
    """``ReplayAdapter`` + a flag-gated ``nuclei_*`` route to a runner (offline)."""

    acquisition_mode = "replay"
    is_live = False
    #: tool label for the delegated (non-nuclei) checks
    tool_name = "replay"
    #: tool label for the nuclei checks
    nuclei_tool_name = "nuclei"

    def __init__(
        self,
        inner: ReplayAdapter,
        *,
        bridge=None,
        runner=None,
        contracts=None,
        manifest: Optional[RawManifest] = None,
        repo_root: Path = REPO,
        knowledge=None,
        target_url: Optional[str] = None,
        catalog=None,
    ):
        self.inner = inner
        self.bridge = bridge or getattr(inner, "bridge", None)
        if self.bridge is None:
            raise ValueError("NucleiReplayAdapter needs a bridge")
        self.repo_root = Path(repo_root)
        self.manifest = manifest or getattr(inner, "manifest", None) \
            or RawManifest("adhoc-nuclei-replay", repo_root=self.repo_root)
        self.contracts = contracts if contracts is not None else {}
        self.knowledge = knowledge
        #: D-114: the frozen catalog, used to resolve a check id to its pinned
        #: artifact.  ``None`` means "load the default catalog on first use", so a
        #: caller that does not know about alternates keeps working unchanged.
        self.catalog = catalog
        #: ``{check_id: binding}`` — which file this adapter bound the runner to.
        self._artifact_bindings: List[dict] = []
        #: live runner target (ignored by the fixture runner); ``None`` keeps the
        #: offline behaviour of phase 15 byte-identical.
        self.target_url = target_url
        self.runner = runner if runner is not None else FixtureNucleiRunner(
            self.bridge, repo_root=self.repo_root, manifest=self.manifest,
        )
        self._nuclei_records: List[dict] = []
        self._failures: List[dict] = []
        #: D-082 F3: draft check ids admitted for the native runner.  A draft that
        #: was not admitted keeps the read-only HTTP (recon) route.
        self.native_checks: List[str] = []

    def admit_native_checks(self, check_ids) -> List[str]:
        """Route these check ids through the nuclei runner (admission already done)."""
        for check_id in check_ids or []:
            text = str(check_id or "")
            if text and text not in self.native_checks:
                self.native_checks.append(text)
        return list(self.native_checks)

    def _is_native_check(self, check_id: str) -> bool:
        return str(check_id or "") in self.native_checks

    # -- provenance ------------------------------------------------------- #
    @property
    def observations_sha256(self) -> str:
        return getattr(self.inner, "observations_sha256", "")

    def tool_for(self, check_id: str):
        """Per-check tool label/version (nuclei checks are not replay checks)."""
        if str(check_id).startswith(NUCLEI_CHECK_PREFIX) or self._is_native_check(check_id):
            return self.nuclei_tool_name, NUCLEI_VERSION
        name = getattr(self.inner, "tool_name", "replay")
        version = getattr(self.inner, "tool_version", None) or getattr(self.inner, "observations_sha256", "")
        return name, str(version)[:12]

    def provenance(self) -> dict:
        overlay = getattr(self.contracts, "meta", {}).get("nuclei_overlay") or {}
        out = {
            "acquisition_mode": self.acquisition_mode,
            "replay": True,
            "instrument": "nuclei",
            "runner": getattr(self.runner, "name", self.runner.__class__.__name__),
            "runner_is_live": bool(getattr(self.runner, "is_live", False)),
            "note": "nuclei evidence replayed from the saved V12 raw response; no binary run, "
                    "no target contacted, redirect never followed",
            "contracts": overlay,
            "inner": getattr(self.inner, "observations_sha256", ""),
            #: D-114: which pinned artifact each executed check was bound to (the
            #: CVE alone no longer identifies the file).
            "artifact_bindings": self.artifact_bindings(),
        }
        out.update(self.inner_state_changes())
        return out

    def inner_state_changes(self) -> dict:
        """The wrapped adapter's ``state_changes`` block (D-107), carried verbatim.

        D-108 PROPOSED (2026-11-24, measured on the round-2 3440 run): the state-changing
        probe is executed by the **inner** ``LiveAdapter`` — the nuclei/WPScan
        routing wrapper only delegates the lookup — so before this merge the
        report of a live run said ``state_changes: {n: 0, "no state-changing probe
        ran"}`` even though the POST had run and an ``origin_admission`` record
        was written.  A restore obligation must never be lost in a wrapper: the
        block (entries, ``origin_admission``/``resolved_ips``, restore descriptor)
        is copied unchanged and tagged with its source.  The *model-visible*
        observation record is untouched — it still carries only
        ``state_changing``/``restore_required``.
        """
        provider = getattr(self.inner, "provenance", None)
        if not callable(provider):
            return {}
        try:
            inner_provenance = provider() or {}
        except Exception as exc:  # provenance is diagnostic; never hide the verdict
            return {"inner_provenance_error": f"{type(exc).__name__}: {exc}"}
        block = inner_provenance.get("state_changes") if isinstance(inner_provenance, dict) else None
        if not isinstance(block, dict):
            return {}
        return {"state_changes": block, "state_changes_source": "inner-adapter"}

    # -- case view (delegated: the coordinator asks the adapter) ---------- #
    def case_for(self, assessment_id: str) -> dict:
        return self.inner.case_for(assessment_id)

    def has_case(self, assessment_id: str) -> bool:
        return self.inner.has_case(assessment_id)

    def allowed_paths_for(self, cve_id: str, knowledge=None) -> List[str]:
        """Mapping probe paths + the nuclei probe-addition request paths.

        A probe added by the overlay is not in the frozen mapping, so its path
        must be allow-listed explicitly (same rule as
        ``adapters.live.LiveAdapter.allowed_paths_for``); the shared origin/path
        policy still runs afterwards.
        """
        paths = set(_mapping_probe_paths(knowledge if knowledge is not None else self.knowledge))
        additions = getattr(self.contracts, "probe_additions", None) or {}
        per_cve = additions.get(cve_id) or {}
        if isinstance(per_cve, dict):
            for spec in per_cve.values():
                request = (spec or {}).get("request") if isinstance(spec, dict) else None
                path = (request or {}).get("path") if isinstance(request, dict) else None
                if isinstance(path, str):
                    paths.add(path.split("?", 1)[0] or "/")
        return sorted(paths) or ["/"]

    def traversal_allowance_for(self, check_id: str) -> dict:
        """The sha-scoped traversal allowance for one check (D-093 §D5).

        The executor asks the adapter before the per-request policy runs.  Only a
        check whose **pinned template sha256** is in
        :data:`runtime.policy.TEMPLATE_TRAVERSAL_ALLOWANCE` gets an allowance; the
        entry names the exact raw path(s) that template may send.  Any other check
        gets ``{}`` and the ordinary ``path_traversal`` refusal.
        """
        from runtime.policy import traversal_allowance_for_template

        check = (self.contracts or {}).get(check_id) or {}
        tool = check.get("tool") if isinstance(check, dict) else None
        sha = str((tool or {}).get("template_sha256") or "")
        return traversal_allowance_for_template(sha)

    # -- artifact integrity ---------------------------------------------- #
    def artifact_sha256(self, ref: str) -> Optional[str]:
        try:
            return self.manifest.sha256(ref, source="nuclei-replay")
        except OSError:
            return self.inner.artifact_sha256(ref)

    def verify_artifact(self, ref: str, expected_sha256: str) -> bool:
        if self.manifest.verify(ref, expected_sha256, source="nuclei-verifier"):
            return True
        return self.inner.verify_artifact(ref, expected_sha256)

    # -- lookup ----------------------------------------------------------- #
    def lookup(self, assessment_id: str, check_id: str) -> dict:
        if not (str(check_id).startswith(NUCLEI_CHECK_PREFIX) or self._is_native_check(check_id)):
            return self.inner.lookup(assessment_id, check_id)
        return self._lookup_nuclei(assessment_id, check_id)

    # -- nuclei ----------------------------------------------------------- #
    def _contracts_for(self, assessment_id: str, check_id: str):
        case = self.inner.case_for(assessment_id)
        cve_id = case.get("cve_id")
        check = (self.contracts or {}).get(check_id) or {}
        additions = getattr(self.contracts, "probe_additions", None) or {}
        addition = ((additions.get(cve_id) or {}).get(check_id)) or {}
        return case, cve_id, check, addition

    # -- D-114: per-check artifact binding ------------------------------- #
    def _bind_check_artifact(self, cve_id: str, check_id: str, tool: dict) -> dict:
        """Bind the runner to the artifact **this check** pins (D-114).

        One CVE can have more than one reviewed artifact (CVE-2019-6340: HAL and
        JSON:API).  The contract's ``tool.template_sha256`` is the identity, and the
        catalog resolves it to the file through the entry's ``alternates`` list.  A
        runner that cannot be re-bound (the offline fixture runner serves one saved
        scan and takes its pins from the case metadata) is left alone; the live
        runner is bound before every run, so the file the binary receives is always
        the one the executed check pins.

        Fail closed: a check whose artifact is missing, unpinned, or drifted raises
        :class:`NucleiRunnerError` — never a silent fall-back to another file.
        """
        declared = str((tool or {}).get("template_sha256") or "")
        if not declared:
            return {}
        runner = self.runner
        binder = getattr(runner, "bind_candidate", None)
        if not callable(binder):
            return {}
        current = str(getattr(runner, "template_sha256", "") or "")
        if current == declared:
            return {"bound_to": "already", "check_id": check_id,
                    "template_sha256": declared}
        catalog = self.catalog if self.catalog is not None else load_catalog()
        # The caller/plan already binds the entry's OWN artifact.  Only intervene
        # when the declared artifact is an alternate of this CVE, or when the
        # runner currently holds *another* artifact of the same CVE (a previous
        # check of this assessment re-bound it and this check must move it back).
        # A runner deliberately bound to a different file (e.g. a test exercising
        # the stock artifact directly) is left alone, as before D-114.
        known = {str(item.get("template_sha256") or "")
                 for item in catalog.artifacts(cve_id)}
        if current and current not in known:
            return {}
        artifact = artifact_for_check(cve_id, check_id, catalog=catalog)
        if not artifact:
            raise NucleiRunnerError(
                f"check {check_id!r} of {cve_id} pins template {declared[:12]}… but the "
                "catalog has no artifact for that check; refusing to run another file"
            )
        if str(artifact.get("template_sha256") or "") != declared:
            raise NucleiRunnerError(
                f"check {check_id!r} of {cve_id} pins template {declared[:12]}… but the "
                f"catalog resolves it to {str(artifact.get('template_sha256'))[:12]}…"
            )
        if not artifact.get("pin_ok"):
            raise NucleiRunnerError(
                f"the artifact for check {check_id!r} of {cve_id} does not verify its "
                f"pin: {artifact.get('pin_reason')}"
            )
        binding = binder(
            template_path=artifact["template_path"],
            template_sha256=declared,
            template_id=str((tool or {}).get("template_id") or artifact["template_id"]),
            pinned_stock=True,
        )
        recorded = {
            "bound_to": "candidate",
            "check_id": check_id,
            "template_path": artifact["template_path"],
            "template_sha256": declared,
            "template_id": binding.get("template_id"),
            "alternate": artifact.get("alternate"),
            "admission_id": None,
        }
        self._artifact_bindings.append(recorded)
        return recorded

    def artifact_bindings(self) -> List[dict]:
        """Which artifact each executed check was bound to (D-114 provenance)."""
        return list(self._artifact_bindings)

    def _lookup_nuclei(self, assessment_id: str, check_id: str) -> dict:
        try:
            case, cve_id, check, addition = self._contracts_for(assessment_id, check_id)
        except KeyError as exc:
            return {"status": "unavailable", "records": [], "reason": f"unknown assessment: {exc}"}
        if not check:
            return {
                "status": "unavailable",
                "records": [],
                "reason": f"no executable nuclei contract registered for check {check_id!r}",
            }
        condition_id = addition.get("maps_to") or check.get("assertion")
        if not condition_id:
            return {
                "status": "unavailable",
                "records": [],
                "reason": f"nuclei check {check_id!r} declares no assertion",
            }
        tool = addition.get("tool") or check.get("tool") or {}
        template_id = tool.get("template_id") or TEMPLATE_ID
        # GĐ4-B (D-111 §4): attach the lab credential to the sha-pinned artifact
        # that is allowlisted for it.  ``bind_auth`` is a no-op for every other
        # template and raises when an allowlisted artifact's credential cannot be
        # resolved — the impact is never executed unauthenticated.
        auth_binding = {"injected": False, "values_recorded": False}
        try:
            # D-114: a CVE may pin more than one artifact; the check id (through
            # the catalog's alternates) selects the file the runner is bound to.
            self._bind_check_artifact(cve_id, check_id, tool)
            if hasattr(self.runner, "bind_auth"):
                auth_binding = self.runner.bind_auth(
                    cve_id, template_sha256=tool.get("template_sha256"))
            finding = self.runner.run(
                target_url=self.target_url, template_id=template_id, assessment_id=assessment_id,
            )
        except Exception as exc:  # infrastructure error, never a negative result
            self._failures.append({
                "assessment_id": assessment_id, "check_id": check_id,
                "error": f"{type(exc).__name__}: {exc}",
                #: D-093 §D1: a subprocess that launched is a tool call even when a
                #: later stage (exit/parse/matcher) failed.
                "launched": bool(getattr(exc, "launched", False)),
                "returncode": getattr(exc, "returncode", None),
                "stage": getattr(exc, "stage", None),
                "dump_errors": list(getattr(exc, "dump_errors", []) or []),
            })
            raise

        status = finding.get("response_status")
        is_redirect = isinstance(status, int) and status in (301, 302, 303, 307, 308)
        location = finding.get("location")
        validation_status = addition.get("validation_status")
        provenance = {
            "tool": "nuclei",
            "runner": finding.get("runner"),
            "is_live": bool(finding.get("is_live")),
            "template_id": finding.get("template_id"),
            "template_sha256": finding.get("template_sha256"),
            "template_rel": finding.get("template_rel"),
            "templates_commit": finding.get("templates_commit"),
            "binary_sha256": finding.get("binary_sha256"),
            "nuclei_version": tool.get("nuclei_version") or NUCLEI_VERSION,
            "argv": finding.get("argv"),
            #: GĐ4-B: which credential was injected at dispatch time (reference
            #: only; the recorded argv is redacted by the runner).
            "auth": dict(finding.get("auth") or auth_binding or {}),
            "matcher_status": bool(finding.get("matcher_status")),
            "matcher_branch": finding.get("matcher_branch"),
            "matcher_source": finding.get("matcher_source"),
            #: addendum A3: a raw/JSONL disagreement is recorded, not resolved;
            #: the verifier refuses any decisive claim that cites it.
            "evidence_inconsistent": bool(finding.get("evidence_inconsistent")),
            "evidence_inconsistency_reason": finding.get("evidence_inconsistency_reason"),
            "response_complete": finding.get("response_complete"),
            "attempt": finding.get("attempt"),
            "attempt_id": finding.get("attempt_id"),
            "request": finding.get("request"),
            "response_status": status,
            "response_reason": finding.get("response_reason"),
            "location": location,
            "extracted_results": list(finding.get("extracted_results") or []),
            "fixture_files": list(finding.get("fixture_files") or []),
            "case_source": finding.get("case_source"),
            "target_url_recorded": finding.get("target_url_recorded"),
            "contract_ref": check.get("contract_ref") or addition.get("contract_ref"),
            #: D-093 §D1: the launch/exit/parse/match stages stay separate facts.
            "launch": dict(finding.get("launch") or {}),
            "dump_errors": list(finding.get("dump_errors") or []),
            "multi_response": finding.get("multi_response"),
            #: D-093 §D5: the deciding exchange (block/exchange) plus the complete
            #: dump it was cut from, so the slice is never mistaken for the capture.
            "deciding_exchange": finding.get("deciding_exchange"),
            "deciding_block": finding.get("deciding_block"),
            "raw_dump_ref": finding.get("raw_dump_ref"),
            "raw_dump_sha256": finding.get("raw_dump_sha256"),
            "artifact_section": finding.get("artifact_section"),
        }
        record = {
            "condition_id": condition_id,
            "probe_id": check_id,
            "observed": bool(finding.get("matcher_status")),
            # The adapter never decides the predicate: the contract + worker do.
            "predicate_value": None,
            "predicate_reason": (
                "nuclei matcher matched the pinned template conditions "
                f"({finding.get('matcher_branch')})"
                if finding.get("matcher_status")
                else "nuclei scan recorded no match for the pinned template "
                     f"({finding.get('matcher_branch')}); absence in the recorded response is not "
                     "evidence that the precondition is absent"
            ),
            "excerpt": finding.get("excerpt"),
            "excerpt_sha256": finding.get("excerpt_sha256"),
            "excerpt_offset": finding.get("excerpt_offset"),
            "truncated": False,
            "coverage_incomplete": False,
            "coverage_gaps": [],
            "response_complete": finding.get("response_complete"),
            "declared_content_length": finding.get("declared_content_length"),
            "received_bytes": finding.get("received_bytes"),
            "redirect_followed": False if is_redirect else None,
            "redirect_status": status if is_redirect else None,
            "redirect_target": location if is_redirect else None,
            "redirect_target_origin": finding.get("location_origin") if is_redirect else None,
            "raw_sha256": finding.get("raw_sha256"),
            # D-093 §D5: ``raw_ref``/``raw_sha256`` are the DECIDING exchange's own
            # slice; the complete dump is cited separately and kept in the fixtures.
            "artifact_ref": finding.get("raw_ref"),
            "artifact_sha256": finding.get("raw_sha256"),
            "artifact_line": finding.get("artifact_line"),
            "artifact_section": finding.get("artifact_section"),
            "source": finding.get("evidence_source")
                      or ("nuclei-fixture" if not finding.get("is_live") else "nuclei-live"),
            "evidence_mode": ("nuclei_live" if finding.get("is_live") else "nuclei_fixture"),
            "validation_status": validation_status,
            #: provenance block: copied by the executor only when present (spec §3/§7)
            "nuclei": provenance,
        }
        # D-093 §D4b (native smoke 2026-11-16): a template whose only matched block is
        # its VERSION block produced no impact evidence.  That block is already routed
        # to the version/identity record below, so an ``impact_confirmed`` (or other
        # impact-shaped) observation must not be created from the readme.
        records = [] if self._version_only_match(finding) else [record]
        # D-093 §D2: a template's version branch is its own identity/B evidence
        # record, bound to the same raw artifact but never read as impact.
        for channel in finding.get("version_channels") or []:
            if not channel.get("observed"):
                continue
            interpretation = dict(channel.get("interpretation") or {})
            interpretation.setdefault("validation_status", validation_status)
            interpretation.setdefault(
                "contract_ref", check.get("contract_ref") or addition.get("contract_ref"),
            )
            records.append({
                **record,
                "condition_id": interpretation.get("assertion") or "p_version_observed",
                "probe_id": check_id,
                "observed": True,
                "predicate_reason": (
                    "template version extractor "
                    f"{channel.get('name')!r} read {channel.get('value')!r} from "
                    f"{channel.get('method_path')} (block {channel.get('block')}); the "
                    "version channel feeds B/identity, not impact_confirmed (D-093 §D2)"
                ),
                "value_kind": "version",
                "version": channel.get("value"),
                "version_status": "observed",
                "extraction_rule": (interpretation.get("extract") or {}).get("patterns"),
                "excerpt": channel.get("excerpt"),
                "excerpt_sha256": channel.get("excerpt_sha256"),
                "excerpt_offset": channel.get("excerpt_offset"),
                # D-093 §D5: this record's excerpt is the VERSION block's response, so
                # its artifact is that block's slice too (not the impact exchange).
                "artifact_ref": channel.get("artifact_ref") or record["artifact_ref"],
                "artifact_sha256": channel.get("artifact_sha256") or record["artifact_sha256"],
                "raw_sha256": channel.get("artifact_sha256") or record["raw_sha256"],
                "artifact_line": channel.get("artifact_line"),
                "artifact_section": channel.get("artifact_section"),
                "truncated": bool(channel.get("truncated")),
                "coverage_incomplete": bool(channel.get("truncated")),
                "coverage_gaps": [],
                "response_complete": channel.get("response_complete"),
                "declared_content_length": channel.get("declared_content_length"),
                "received_bytes": channel.get("received_bytes"),
                # a redirect is never followed; the version block's own status is
                # the observed exchange, so the redirect fields do not apply
                "redirect_followed": False,
                "redirect_status": None,
                "redirect_target": None,
                "redirect_target_origin": None,
                "nuclei": {
                    **provenance,
                    "matcher_status": True,
                    "response_status": channel.get("status"),
                    "version_channel": {key: channel.get(key) for key in (
                        "name", "value", "block", "request", "exchange", "method_path",
                        "dump", "section_sha256", "status",
                    )},
                },
                "interpretation": interpretation,
            })
        self._nuclei_records.append({
            "assessment_id": assessment_id,
            "case_id": case.get("case_id"),
            "check_id": check_id,
            "raw_ref": record["artifact_ref"],
            "raw_sha256": record["raw_sha256"],
            "matcher_status": record["observed"],
            "evidence_inconsistent": bool(finding.get("evidence_inconsistent")),
            "n_records": len(records),
        })
        return {
            "status": "ok",
            "records": records,
            "reason": ("nuclei match recorded in the saved scan" if record["observed"]
                       else "nuclei scan produced no match; the recorded response is kept as evidence"),
        }

    # -- provenance of what this adapter handed out ----------------------- #
    @staticmethod
    def _version_only_match(finding: dict) -> bool:
        """Did every matched block of this template belong to a VERSION extractor?

        D-093 §D4b (native smoke 2026-11-16): CVE-2024-28000's flow is
        ``http(1) || (http(2) && http(3))``; when only block 1 (the readme version)
        matches, blocks 2 and 3 never run, so nothing impact-shaped was observed.
        The version block is already routed to its own ``p_version_observed``
        record, and creating an ``impact_confirmed`` observation from it makes a
        version read look like impact evidence.  A no-match (no matched block) and
        a template with no version extractor are unchanged.
        """
        multi = finding.get("multi_response") or {}
        matched_blocks = {
            item.get("block") for item in (multi.get("blocks") or [])
            if item.get("matched")
        }
        if not matched_blocks:
            return False
        version_blocks = {
            channel.get("block")
            for channel in (finding.get("version_channels") or [])
            if channel.get("observed") and channel.get("block") is not None
        }
        return bool(version_blocks) and matched_blocks <= version_blocks

    def nuclei_records(self) -> List[dict]:
        return list(self._nuclei_records)

    def failures(self) -> List[dict]:
        return list(self._failures)

    def launch_info(self, check_id: str) -> dict:
        """Launch/exit/parse facts of the last failed attempt for ``check_id``.

        D-093 §D1: ``nuclei_called`` counts a process that **launched**, even if a
        later parse/matcher stage failed; the coordinator reads this instead of
        inferring "not called" from an error status.
        """
        for failure in reversed(self._failures):
            if str(failure.get("check_id")) == str(check_id):
                return dict(failure)
        return {}


def adapter_with_nuclei(inner: ReplayAdapter, *, contracts, bridge=None, runner=None,
                        manifest: Optional[RawManifest] = None,
                        enabled: Optional[bool] = None):
    """Wrap ``inner`` only when the flag is on; otherwise return it unchanged."""
    if enabled is None:
        enabled = nuclei_enabled()
    if not enabled:
        return inner
    return NucleiReplayAdapter(
        inner, bridge=bridge, runner=runner, contracts=contracts, manifest=manifest,
    )
