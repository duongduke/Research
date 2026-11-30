"""Evidence-replay adapter (phase 2 spec §2).

For an opaque assessment + check id this adapter:

1. locates the frozen raw artifact by the evaluator-side
   ``config/evidence-sources.json`` index (no predicate/label/reference values);
2. reads it **through** :class:`runtime.raw_manifest.RawManifest` (hash once,
   cache, record);
3. extracts a bounded excerpt, drops comment/GT lines and redacts secrets,
   canaries and Authorization material;
4. returns the redacted excerpt + provenance to the executor.

The worker model sees only ``{excerpt, contract}``; it never receives the
reference ``predicate_value`` from ``observations.json``.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Dict, List, Optional

from adapters.knowledge import public_text
from runtime.nuclei_runner import nuclei_enabled
from runtime.policy import redact
from runtime.raw_manifest import RawManifest
from runtime.wpscan_runner import demo_enabled

__all__ = [
    "EvidenceReplayAdapter",
    "EVIDENCE_SOURCES",
    "EVIDENCE_CONTRACTS",
    "SOURCE_DEPENDENCIES",
    "NUCLEI_DEPENDENCY_KEYS",
    "DEMO_DEPENDENCY_KEYS",
    "gate_check_groups",
]

#: Dependency groups contributed by the nuclei integration (D-073).  They are
#: loaded only when ``FUSION_V2_ENABLE_NUCLEI`` is on, so the flag-OFF
#: ledger/provenance is byte-identical to fix-v1 (addendum A4).
NUCLEI_DEPENDENCY_KEYS = ("nuclei_24917", "probe_secret_login_redirect")

#: Dependency groups contributed by the demo tool integration (demo spec §4).
#: ``wpscan_24917_version`` reads the plugin readme Stable tag, exactly like the
#: frozen ``observe_plugin_readme_version`` probe, so the two are one source
#: (``same-readme:plugin_readme``).  Gated by ``FUSION_V2_ENABLE_DEMO`` so the
#: flag-OFF dependency annotation stays identical to fix-v1.
DEMO_DEPENDENCY_KEYS = ("wpscan_24917_version",)


def gate_check_groups(groups, *, enabled: Optional[bool] = None,
                      demo: Optional[bool] = None) -> Dict[str, str]:
    """Return the check-group map with the tool-integration entries gated.

    With a flag off (the default) its keys are dropped: they did not exist in
    fix-v1, and the verifier's dependency annotation must stay identical to that
    version.
    """
    out = dict(groups or {})
    if enabled is None:
        enabled = nuclei_enabled()
    if not enabled:
        for key in NUCLEI_DEPENDENCY_KEYS:
            out.pop(key, None)
    if demo is None:
        demo = demo_enabled()
    if not demo:
        for key in DEMO_DEPENDENCY_KEYS:
            out.pop(key, None)
    return out

HERE = Path(__file__).resolve().parents[1]
REPO = HERE.parents[1]
EVIDENCE_SOURCES = HERE / "config" / "evidence-sources.json"
EVIDENCE_CONTRACTS = HERE / "config" / "evidence-contracts.json"
SOURCE_DEPENDENCIES = HERE / "config" / "source-dependencies.json"


def _load(path: Path) -> dict:
    if not path.exists():
        raise FileNotFoundError(f"evidence data not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class EvidenceReplayAdapter:
    """Frozen raw-excerpt adapter for the evidence-replay mode."""

    acquisition_mode = "evidence_replay"
    is_live = False
    tool_name = "evidence-replay"

    def __init__(
        self,
        bridge,
        raw_manifest: Optional[RawManifest] = None,
        sources_path: Path = EVIDENCE_SOURCES,
        contracts_path: Path = EVIDENCE_CONTRACTS,
        dependencies_path: Path = SOURCE_DEPENDENCIES,
        repo_root: Path = REPO,
        enabled: Optional[bool] = None,
    ):
        self.bridge = bridge
        self.repo_root = Path(repo_root)
        self.manifest = raw_manifest or RawManifest("adhoc-evidence", repo_root=self.repo_root)
        self.sources_doc = _load(Path(sources_path))
        self.contracts_doc = _load(Path(contracts_path))
        self.dependencies_doc = _load(Path(dependencies_path))
        self.sources = self.sources_doc.get("cases") or {}
        self.contracts = self.contracts_doc.get("checks") or {}
        #: nuclei-integration groups are feature-flagged (addendum A4); flag OFF
        #: must reproduce the fix-v1 verifier annotation exactly.
        self.source_dependency_groups = gate_check_groups(
            self.dependencies_doc.get("check_groups") or {}, enabled=enabled,
        )
        self.data_hashes = {
            "sources": _sha256_file(Path(sources_path)),
            "contracts": _sha256_file(Path(contracts_path)),
            "dependencies": _sha256_file(Path(dependencies_path)),
        }
        self.tool_version = hashlib.sha256(
            "|".join(self.data_hashes.values()).encode("utf-8")
        ).hexdigest()[:12]
        self._provenance: List[dict] = []

    # -- case view -------------------------------------------------------- #
    def has_case(self, assessment_id: str) -> bool:
        return self.bridge.real_case_id(assessment_id) is not None

    def case_for(self, assessment_id: str) -> dict:
        return self.bridge.case_view(assessment_id)

    # -- excerpt extraction ---------------------------------------------- #
    @staticmethod
    def _section(lines: List[str], start: Optional[str], end: Optional[str]) -> List[str]:
        if start:
            for index, line in enumerate(lines):
                if line.strip().startswith(start):
                    lines = lines[index:]
                    break
            else:
                return []
        if end:
            for index, line in enumerate(lines):
                if line.strip().startswith(end):
                    lines = lines[:index]
                    break
        return lines

    @staticmethod
    def _filter_lines(lines: List[str], drop_comments: bool, drop_prefixes: List[str]) -> List[str]:
        out = []
        for line in lines:
            stripped = line.lstrip()
            if drop_comments and stripped.startswith("#"):
                continue
            if any(stripped.startswith(prefix) for prefix in drop_prefixes or []):
                continue
            out.append(line)
        return out

    def _excerpt(self, raw_text: str, spec: dict) -> str:
        lines = raw_text.splitlines()
        lines = self._section(lines, spec.get("section_start"), spec.get("section_end"))
        lines = self._filter_lines(lines, bool(spec.get("drop_comment_lines")),
                                   list(spec.get("drop_prefixes") or []))
        include = list(spec.get("include_lines_containing") or [])
        if include:
            lines = [line for line in lines if any(token in line for token in include)]
        lines = list(dict.fromkeys(lines))
        text = "\n".join(lines).strip()
        max_chars = int(spec.get("max_chars") or 8000)
        if len(text) > max_chars:
            text = text[:max_chars].rstrip() + "\n...[excerpt truncated]"
        # Redact secrets/canaries/Authorization first, then scrub lab state names
        # and raw experiment paths.  This is best-effort de-identification.
        return public_text(redact(text))

    # -- lookup ----------------------------------------------------------- #
    def lookup(self, assessment_id: str, check_id: str) -> dict:
        case_id = self.bridge.real_case_id(assessment_id)
        if case_id is None:
            return {"status": "unavailable", "records": [], "reason": "assessment id not in the opaque map"}
        spec = ((self.sources.get(case_id) or {}).get(check_id))
        if not spec:
            return {
                "status": "no_match",
                "records": [],
                "reason": "no frozen evidence source for this assessment/check (no negative result implied)",
            }
        artifact = spec.get("artifact")
        try:
            raw_text = self.manifest.read_text(artifact, source=f"evidence:{assessment_id}:{check_id}")
            artifact_sha = self.manifest.sha256(artifact, source=f"evidence:{assessment_id}:{check_id}")
        except OSError as exc:
            return {
                "status": "unavailable",
                "records": [],
                "reason": f"raw artifact unavailable: {type(exc).__name__}",
            }
        excerpt = self._excerpt(raw_text, spec)
        if not excerpt:
            return {
                "status": "no_match",
                "records": [],
                "reason": "evidence source exists but produced an empty excerpt",
            }
        conditions = list(spec.get("conditions") or [])
        if not conditions:
            contract = self.contracts.get(check_id) or {}
            if contract.get("assertion"):
                conditions = [contract["assertion"]]
        records = []
        for condition in conditions:
            excerpt_entry = self.manifest.record_excerpt(
                artifact, excerpt, source=f"evidence:{assessment_id}:{check_id}",
                check_id=check_id, assertion_id=condition, artifact_sha256=artifact_sha,
            )
            record = {
                "condition_id": condition,
                "probe_id": check_id,
                "artifact_ref": artifact,
                "artifact_sha256": artifact_sha,
                "excerpt": excerpt,
                "excerpt_sha256": excerpt_entry["excerpt_sha256"],
                "source": spec.get("source") or artifact,
                "evidence_mode": "evidence_replay",
                "validation_status": (self.contracts.get(check_id) or {}).get("validation_status"),
            }
            records.append(record)
            self._provenance.append({
                "assessment_id": assessment_id,
                "check_id": check_id,
                "assertion_id": condition,
                "artifact": artifact,
                "artifact_sha256": artifact_sha,
                "excerpt_sha256": excerpt_entry["excerpt_sha256"],
            })
        return {"status": "ok", "records": records, "reason": "redacted excerpt extracted from frozen raw artifact"}

    # -- integrity -------------------------------------------------------- #
    def artifact_sha256(self, ref: str) -> Optional[str]:
        try:
            return self.manifest.sha256(ref, source="evidence-artifact")
        except OSError:
            return None

    def verify_artifact(self, ref: str, expected_sha256: str) -> bool:
        return self.manifest.verify(ref, expected_sha256, source="evidence-verifier")

    # -- provenance ------------------------------------------------------- #
    def provenance(self) -> dict:
        return {
            "source": "config/evidence-sources.json + config/evidence-contracts.json",
            "acquisition_mode": self.acquisition_mode,
            "replay": True,
            "note": "redacted raw excerpts from frozen artifacts; no live collection and no reference predicate value",
            "data_hashes": self.data_hashes,
            "contracts_version": self.contracts_doc.get("version"),
            "sources_version": self.sources_doc.get("version"),
            "dependencies_version": self.dependencies_doc.get("version"),
            "tool_version": self.tool_version,
            "n_sources": sum(len(v) for v in self.sources.values()),
            "n_contracts": len(self.contracts),
        }

    def excerpt_provenance(self) -> List[dict]:
        return list(self._provenance)
