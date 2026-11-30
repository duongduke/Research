"""Demo tool adapter for CVE-2021-24917 (demo spec §1/§3, 2026-11-06).

Routes by check prefix, nothing else:

* ``wpscan_*`` -> :class:`runtime.wpscan_runner.WpscanRunner` (this module);
* ``nuclei_*``  -> the phase-15 :class:`adapters.nuclei.NucleiReplayAdapter`
  route (fixture V12 pair offline, ``SubprocessNucleiRunner`` live);
* everything else -> the wrapped replay/live adapter, unchanged.

Hard properties:

* the adapter **never** assigns a predicate value: it records the redacted
  excerpt, the tool provenance (WPScan version / argv / whether the document is a
  simulated fixture, nuclei template pin) and the raw ref/hash.  The contract +
  worker + verifier decide the claim;
* WPScan evidence comes **only** from a WPScan output document.  No internal
  probe is relabelled as WPScan evidence (demo spec §0);
* the demo overlay (``config/evidence-contracts-demo.json``) is a separate
  document and is merged only when the demo flag is on.  The frozen replay
  contract (``d4f691c4…``), the live contract (v7 ``82f7f7e7…``, 2026-11-24) and the
  nuclei overlay are not amended.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Dict, List, Optional

from adapters.nuclei import (
    NucleiContracts,
    NucleiReplayAdapter,
)
from runtime.nuclei_runner import (
    BINARY_SHA256,
    NUCLEI_VERSION,
    TEMPLATE_ID,
    TEMPLATE_SHA256,
)
from runtime.raw_manifest import RawManifest
from runtime.wpscan_runner import (
    PLUGIN_SLUG,
    WPSCAN_CHECK_PREFIX,
    WPSCAN_VERSION_PIN,
    demo_enabled,
)

__all__ = [
    "DEMO_CONTRACTS_PATH",
    "DEMO_CHECK_PREFIXES",
    "demo_contracts",
    "load_demo_contracts",
    "with_demo_contracts",
    "WpscanRoutingAdapter",
]

REPO = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parents[1]
DEMO_CONTRACTS_PATH = HERE / "config" / "evidence-contracts-demo.json"

#: prefixes this demo adapter routes to an external tool
DEMO_CHECK_PREFIXES = (WPSCAN_CHECK_PREFIX, "nuclei_")

#: interpret fields that must not drift between ``checks`` and ``probe_additions``
_INTERPRET_KEYS = ("extract", "true_when", "false_when", "ambiguity_when", "version_from")


def _check_tool(label: str, tool: dict) -> None:
    if not isinstance(tool, dict):
        raise ValueError(f"{label}: tool must be an object")
    if tool.get("name") != "wpscan":
        raise ValueError(f"{label}: tool.name must be 'wpscan'")
    version = tool.get("wpscan_version")
    if not isinstance(version, str) or not version:
        raise ValueError(f"{label}: tool.wpscan_version is required")


def demo_contracts(document: dict, *, path: Optional[Path] = None,
                   sha256: Optional[str] = None) -> NucleiContracts:
    """Validate the demo overlay and wrap it (no I/O).

    The overlay is deliberately small, so its shape is checked here rather than
    trusted: every check is a ``wpscan_*`` check with a pinned tool block, and
    every probe addition names that check, declares ``maps_to`` + a G7
    ``validation_status`` and cannot drift from the check's interpretation.
    """
    if not isinstance(document, dict):
        raise ValueError("demo contract document must be an object")
    checks = document.get("checks")
    if not isinstance(checks, dict) or not checks:
        raise ValueError("demo contract has no checks map")
    additions = document.get("probe_additions") or {}
    body_required = document.get("body_required") or {}
    if not isinstance(additions, dict) or not isinstance(body_required, dict):
        raise ValueError("probe_additions / body_required must be objects")

    for check_id, spec in checks.items():
        if not isinstance(check_id, str) or not check_id.startswith(WPSCAN_CHECK_PREFIX):
            raise ValueError(f"demo check id {check_id!r} must start with {WPSCAN_CHECK_PREFIX!r}")
        if not isinstance(spec, dict):
            raise ValueError(f"demo check {check_id!r} must be an object")
        _check_tool(check_id, spec.get("tool") or {})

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
            _check_tool(f"{cve_id}.{check_id}", spec.get("tool") or check.get("tool") or {})

    for check_id, value in body_required.items():
        if check_id not in checks:
            raise ValueError(f"body_required names an unknown demo check {check_id!r}")
        if not isinstance(value, bool):
            raise ValueError(f"body_required[{check_id!r}] must be a boolean")

    meta = {
        "path": str(path) if path is not None else "config/evidence-contracts-demo.json",
        "sha256": sha256 or "",
        "version": document.get("version"),
        "n_checks": len(checks),
        "n_probe_additions": sum(len(per_cve) for per_cve in additions.values()),
        "n_body_required_false": sum(1 for value in body_required.values() if value is False),
        "notes": list(document.get("notes") or []),
        "pins": {"wpscan_version": WPSCAN_VERSION_PIN, "plugin_slug": PLUGIN_SLUG},
    }
    return NucleiContracts(checks, meta, probe_additions=additions, body_required=body_required)


def load_demo_contracts(path: Path = DEMO_CONTRACTS_PATH) -> NucleiContracts:
    """Load the demo overlay and pin its sha256."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"demo contracts not found: {path}")
    data = path.read_bytes()
    document = json.loads(data.decode("utf-8"))
    try:
        relative = str(path.resolve().relative_to(REPO))
    except ValueError:
        relative = str(path)
    return demo_contracts(document, path=Path(relative), sha256=hashlib.sha256(data).hexdigest())


def with_demo_contracts(base, overlay: Optional[NucleiContracts] = None,
                        *, enabled: Optional[bool] = None):
    """Merge the demo overlay onto ``base`` **only when the demo flag is on**.

    With the flag off (the default) the base object is returned untouched — the
    same object, not a copy — so the frozen behaviour is unchanged.  A check id
    may not be silently overridden: a collision is an error.
    """
    if enabled is None:
        enabled = demo_enabled()
    if not enabled:
        return base
    overlay = overlay if overlay is not None else load_demo_contracts()

    merged_checks: Dict[str, dict] = dict(base or {})
    for check_id, spec in overlay.items():
        if check_id in merged_checks:
            raise ValueError(f"demo overlay check {check_id!r} collides with an existing contract check")
        merged_checks[check_id] = copy.deepcopy(spec)

    base_additions = getattr(base, "probe_additions", None) or {}
    additions = copy.deepcopy(dict(base_additions))
    for cve_id, per_cve in overlay.probe_additions.items():
        target = additions.setdefault(cve_id, {})
        for check_id, spec in per_cve.items():
            if check_id in target:
                raise ValueError(
                    f"demo overlay addition {cve_id}.{check_id} collides with an existing probe addition"
                )
            target[check_id] = copy.deepcopy(spec)

    body_required = copy.deepcopy(dict(getattr(base, "body_required", None) or {}))
    for check_id, value in overlay.body_required.items():
        body_required[check_id] = value

    meta = dict(getattr(base, "meta", None) or {})
    meta["demo_overlay"] = overlay.provenance()
    return NucleiContracts(
        merged_checks, meta,
        probe_additions=additions,
        body_required=body_required,
        request_overrides=copy.deepcopy(dict(getattr(base, "request_overrides", None) or {})),
        post_pins=copy.deepcopy(dict(getattr(base, "post_pins", None) or {})),
        post_pins_meta=copy.deepcopy(dict(getattr(base, "post_pins_meta", None) or {})),
        # GĐ4/D-110: keep the authenticated-probe layer across this merge too
        # (same defect as with_nuclei_contracts, measured in GĐ4 P4).
        auth=copy.deepcopy(dict(getattr(base, "auth", None) or {})),
        auth_meta=copy.deepcopy(dict(getattr(base, "auth_meta", None) or {})),
    )


class WpscanRoutingAdapter(NucleiReplayAdapter):
    """``NucleiReplayAdapter`` + a flag-gated ``wpscan_*`` route to a WPScan runner."""

    wpscan_tool_name = "wpscan"

    def __init__(
        self,
        inner,
        *,
        wpscan_runner=None,
        bridge=None,
        runner=None,
        contracts=None,
        manifest: Optional[RawManifest] = None,
        repo_root: Path = REPO,
        knowledge=None,
        target_url: Optional[str] = None,
        demo_meta: Optional[dict] = None,
    ):
        super().__init__(
            inner, bridge=bridge, runner=runner, contracts=contracts, manifest=manifest,
            repo_root=repo_root, knowledge=knowledge, target_url=target_url,
        )
        if wpscan_runner is None:
            raise ValueError("WpscanRoutingAdapter needs a wpscan_runner")
        self.wpscan_runner = wpscan_runner
        self.demo_meta = dict(demo_meta or {})
        self._wpscan_records: List[dict] = []
        #: the routing wrapper must present the *wrapped* adapter's acquisition
        #: mode: a live inner adapter makes this a live adapter (the Executor
        #: pairs mode<->adapter structurally), while the phase-15 class default
        #: ("replay") is kept for the offline demo.
        self.acquisition_mode = getattr(inner, "acquisition_mode", "replay")
        self.is_live = bool(getattr(inner, "is_live", False))

    # -- provenance -------------------------------------------------------- #
    def tool_for(self, check_id: str):
        if str(check_id).startswith(WPSCAN_CHECK_PREFIX):
            return self.wpscan_tool_name, getattr(self.wpscan_runner, "version", WPSCAN_VERSION_PIN)
        return super().tool_for(check_id)

    def provenance(self) -> dict:
        out = super().provenance()
        overlay = getattr(self.contracts, "meta", {}).get("demo_overlay") or self.demo_meta
        nuclei_live = bool(getattr(self.runner, "is_live", False))
        wpscan_live = bool(getattr(self.wpscan_runner, "is_live", False))
        out.update({
            "instrument": "wpscan + nuclei tools",
            "replay": not (nuclei_live or wpscan_live),
            "runner_is_live": nuclei_live,
            "note": (
                "nuclei evidence replayed from the saved V12 raw response; no binary run, "
                "no target contacted, redirect never followed"
                if not nuclei_live else
                "live nuclei run on the configured loopback origin; redirect never followed"
            ),
            "nuclei": {
                "runner": getattr(self.runner, "name", type(self.runner).__name__),
                "runner_is_live": nuclei_live,
                "version": getattr(self.runner, "version", NUCLEI_VERSION),
                "template_id": TEMPLATE_ID,
                "template_sha256": TEMPLATE_SHA256,
                "binary_sha256": BINARY_SHA256,
                "note": ("saved V12 scan (real capture), no target contacted"
                         if not nuclei_live else "live run, loopback only, pinned template"),
            },
            "wpscan": {
                "runner": getattr(self.wpscan_runner, "name", type(self.wpscan_runner).__name__),
                "runner_is_live": wpscan_live,
                "version": getattr(self.wpscan_runner, "version", WPSCAN_VERSION_PIN),
                "fixture": not wpscan_live,
                "note": ("WPScan document replayed from a SIMULATED fixture "
                         "(no captured WPScan output exists yet)"
                         if not wpscan_live
                         else "live WPScan run, loopback only, passive detection"),
            },
            "demo_contracts": overlay,
        })
        return out

    # -- allowed paths ----------------------------------------------------- #
    def allowed_paths_for(self, cve_id: str, knowledge=None) -> List[str]:
        """Base paths + any ``wpscan_*`` probe-addition request path."""
        paths = set(super().allowed_paths_for(cve_id, knowledge))
        # A live inner adapter also allow-lists its request overrides / probe
        # additions (e.g. a readme probe that is not in the frozen mapping).
        inner_allowed = getattr(self.inner, "allowed_paths_for", None)
        if callable(inner_allowed):
            paths.update(inner_allowed(cve_id, knowledge))
        additions = getattr(self.contracts, "probe_additions", None) or {}
        per_cve = additions.get(cve_id) or {}
        if isinstance(per_cve, dict):
            for check_id, spec in per_cve.items():
                if not str(check_id).startswith(WPSCAN_CHECK_PREFIX):
                    continue
                request = (spec or {}).get("request") if isinstance(spec, dict) else None
                path = (request or {}).get("path") if isinstance(request, dict) else None
                if isinstance(path, str):
                    paths.add(path.split("?", 1)[0] or "/")
        return sorted(paths) or ["/"]

    # -- lookup ------------------------------------------------------------ #
    def lookup(self, assessment_id: str, check_id: str) -> dict:
        if not str(check_id).startswith(WPSCAN_CHECK_PREFIX):
            return super().lookup(assessment_id, check_id)
        return self._lookup_wpscan(assessment_id, check_id)

    def _lookup_wpscan(self, assessment_id: str, check_id: str) -> dict:
        try:
            case, cve_id, check, addition = self._contracts_for(assessment_id, check_id)
        except KeyError as exc:
            return {"status": "unavailable", "records": [], "reason": f"unknown assessment: {exc}"}
        if not check:
            return {
                "status": "unavailable",
                "records": [],
                "reason": f"no executable WPScan contract registered for check {check_id!r}",
            }
        condition_id = addition.get("maps_to") or check.get("assertion")
        if not condition_id:
            return {
                "status": "unavailable",
                "records": [],
                "reason": f"WPScan check {check_id!r} declares no assertion",
            }
        tool = addition.get("tool") or check.get("tool") or {}
        plugin_slug = tool.get("plugin_slug") or PLUGIN_SLUG

        try:
            finding = self.wpscan_runner.run(
                target_url=self.target_url, plugin_slug=plugin_slug, assessment_id=assessment_id,
            )
        except Exception as exc:  # infrastructure error, never a negative result
            self._failures.append({
                "assessment_id": assessment_id, "check_id": check_id,
                "error": f"{type(exc).__name__}: {exc}",
            })
            raise

        version = finding.get("plugin_version")
        present = bool(finding.get("plugin_present"))
        if present and version:
            predicate_reason = (
                f"WPScan reported plugin {plugin_slug} version {version}"
                f"{' (found by ' + str(finding.get('plugin_version_found_by')) + ')' if finding.get('plugin_version_found_by') else ''}"
                "; the contract decides the predicate value"
            )
        elif present:
            predicate_reason = (
                f"WPScan detected plugin {plugin_slug} but reported no version; "
                "missing version is not evidence of a patched build (Unknown)"
            )
        else:
            predicate_reason = (
                f"WPScan did not report plugin {plugin_slug} in passive detection; "
                "absence in passive output is not evidence that the plugin is absent (Unknown)"
            )
        record = {
            "condition_id": condition_id,
            "probe_id": check_id,
            "observed": bool(present and version),
            "predicate_value": None,
            "predicate_reason": predicate_reason,
            "excerpt": finding.get("excerpt"),
            "excerpt_sha256": finding.get("excerpt_sha256"),
            "excerpt_offset": finding.get("excerpt_offset"),
            "truncated": False,
            "coverage_incomplete": False,
            "coverage_gaps": [],
            "response_complete": finding.get("response_complete"),
            "declared_content_length": finding.get("declared_content_length"),
            "received_bytes": finding.get("received_bytes"),
            "redirect_followed": None,
            "redirect_status": None,
            "redirect_target": None,
            "redirect_target_origin": None,
            "raw_sha256": finding.get("raw_sha256"),
            "artifact_ref": finding.get("raw_ref"),
            "artifact_sha256": finding.get("raw_sha256"),
            "source": "wpscan-fixture" if not finding.get("is_live") else "wpscan-live",
            "evidence_mode": "wpscan_fixture" if not finding.get("is_live") else "wpscan_live",
            "validation_status": addition.get("validation_status"),
            "wpscan": {
                "tool": "wpscan",
                "runner": finding.get("runner"),
                "is_live": bool(finding.get("is_live")),
                "fixture": bool(finding.get("fixture")),
                "fixture_label": finding.get("fixture_label"),
                "wpscan_version": finding.get("wpscan_version"),
                "argv": finding.get("argv"),
                "policy": finding.get("policy"),
                "returncode": finding.get("returncode"),
                "attempt": finding.get("attempt"),
                "attempt_id": finding.get("attempt_id"),
                "evidence_format": finding.get("evidence_format"),
                "case_source": finding.get("case_source"),
                "target_url_recorded": finding.get("target_url_recorded"),
                "wordpress_version": finding.get("wordpress_version"),
                "plugin_slug": finding.get("plugin_slug"),
                "plugin_present": present,
                "plugin_version": version,
                "plugin_version_found_by": finding.get("plugin_version_found_by"),
                "plugin_confidence": finding.get("plugin_confidence"),
                "n_plugins": finding.get("n_plugins"),
                "completeness_basis": finding.get("completeness_basis"),
                "contract_ref": check.get("contract_ref") or addition.get("contract_ref"),
                "validation_basis": addition.get("validation_basis"),
            },
        }
        self._wpscan_records.append({
            "assessment_id": assessment_id,
            "case_id": case.get("case_id"),
            "check_id": check_id,
            "raw_ref": record["artifact_ref"],
            "raw_sha256": record["raw_sha256"],
            "plugin_present": present,
            "plugin_version": version,
            "fixture": bool(finding.get("fixture")),
        })
        return {
            "status": "ok",
            "records": [record],
            "reason": ("WPScan output parsed; the version evidence is handed to the "
                       "contract/worker/verifier" if record["observed"]
                       else "WPScan output carries no plugin version; the observation is kept"),
        }

    # -- provenance of what this adapter handed out ----------------------- #
    def wpscan_records(self) -> List[dict]:
        return list(self._wpscan_records)
