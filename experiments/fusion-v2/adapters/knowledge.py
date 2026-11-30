"""Knowledge adapter: frozen mapping + public snapshot -> ``CVEKnowledge``.

Read-only.  The mapping ``notes/collector-mapping-30cve.md`` is hash-pinned at
``c56fb643…`` (amended 2026-11-25 under the D-105 protocol, GĐ4 P3: four probes and
three `observable` flips for the authenticated arm, D-110/D-111;
**frozen artifact, never edited here without a new amendment + hash**).
The snapshot cohorts are read for the public CPE product keys and their manifest
hashes; they are never modified.

The adapter produces the *public view* of the knowledge, not the lab registry:

* label / branch / ground-truth / ``development_use`` blocks are dropped;
* fixture descriptions, container names, control-state ids, case suffixes and
  absolute experiment artifact paths are removed (design §8.1);
* artifact references become stable opaque ids; the real paths stay in the
  evaluator-side replay adapter.

The scrubbing is deliberately conservative and is **not** claimed to be a proof
of perfect de-identification (the design document says the same).
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Dict, List, Optional

import yaml

from schemas import CVEKnowledge
from runtime.policy import redact

__all__ = [
    "MAPPING_PATH",
    "MAPPING_SHA256",
    "SNAPSHOT_COHORTS",
    "KnowledgeHashMismatch",
    "KnowledgeAdapter",
    "load_mapping",
    "sha256_file",
]

REPO = Path(__file__).resolve().parents[3]
MAPPING_PATH = REPO / "notes" / "collector-mapping-30cve.md"
MAPPING_SHA256 = "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d"
SNAPSHOT_COHORTS = (
    REPO / "data" / "public-snapshot",
    REPO / "data" / "public-snapshot-2026-10-17",
)

N_CVE_BLOCKS = 32

#: Keys that must never reach a model context.
DENY_KEYS = {
    "development_use",
    "ground_truth_note",
    "ground_truth_label",
    "label",
    "labels",
    "label_branch",
    "label_source",
    "fixture",
    "fixtures",
    "fixture_description",
    "container",
    "container_name",
    "case_id",
    "case_ids",
    "artifact_state_key",
    "control_state_ids",
    "artifact_refs",
    "vuln_build",
    "fixed_build",
    "build",
    "config_state",
    "note",
    "notes",
}

_STATE_TOKEN_RE = re.compile(
    r"\b(?:rq-c1-[a-z0-9-]+|httpd\d{4}[a-z0-9_]*|wp\d{3,4}[a-z0-9_]*|drupal\d+[a-z0-9_]*|"
    r"rss_\d+[a-z0-9_]*|um_\d+[a-z0-9_]*|jl\d+[a-z0-9_]*|asst_\d+[a-z0-9_]*|rc\d+[a-z0-9_]*|"
    r"(?:wp|drupal|roundcube|joomla)-(?:vuln|fixed)[a-z0-9_.-]*)\b",
    re.I,
)
_PORT_RE = re.compile(r":(?:80\d{2}|8\d{3}|9\d{3})\b")
_CASE_SUFFIX_RE = re.compile(r"__[a-z0-9_]+")
_EXPERIMENT_PATH_RE = re.compile(r"experiments/[^\s,;)\]]+")
_FIXTURE_PHRASE_RE = re.compile(r"(?i)\bfixtures?\b[^.;]*")
_CPE_NAME_RE = re.compile(r"^cpe:2\.3:[aho*]:([^:]*):([^:]*):")


class KnowledgeHashMismatch(RuntimeError):
    """The frozen mapping does not match its recorded sha256."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _scrub(text: str) -> str:
    """Remove secrets, lab state names, case suffixes and raw artifact paths."""
    if not isinstance(text, str):
        return text
    text = redact(text)
    text = _FIXTURE_PHRASE_RE.sub("<fixture detail removed>", text)
    text = _EXPERIMENT_PATH_RE.sub("<artifact>", text)
    text = _STATE_TOKEN_RE.sub("<state>", text)
    text = _PORT_RE.sub(":<port>", text)
    text = _CASE_SUFFIX_RE.sub("__<state>", text)
    return text


def _artifact_id(path: str) -> str:
    return "art-" + hashlib.sha256(str(path).encode("utf-8")).hexdigest()[:12]


def public_text(text: str) -> str:
    """Public-view scrubber for any string sent to a model (secrets/state/paths)."""
    return _scrub(text)


def public_view(value):
    """Sanitised projection of an internal record for a model context.

    Drops denied keys (labels, fixtures, container/state ids) and replaces
    artifact paths with opaque ids.  This is best-effort de-identification, not a
    proof of anonymity (design §8.1).
    """
    return _sanitise(value)


def _sanitise(value, key: Optional[str] = None):
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if k in DENY_KEYS:
                continue
            if key == "artifact_refs":
                continue
            out[_scrub(k) if isinstance(k, str) else k] = _sanitise(v, k)
        return out
    if isinstance(value, list):
        if key == "artifact_refs":
            return [_artifact_id(v) for v in value if isinstance(v, str)]
        return [_sanitise(v, key) for v in value]
    if isinstance(value, str):
        return _scrub(value)
    return value


def parse_mapping_text(text: str) -> Dict[str, dict]:
    blocks = re.findall(r"```yaml\n(.*?)```", text, re.S)
    mapping: Dict[str, dict] = {}
    for block in blocks:
        parsed = yaml.safe_load(block)
        if not isinstance(parsed, dict):
            raise KnowledgeHashMismatch("mapping block did not parse to a mapping")
        for cve_id, body in parsed.items():
            if cve_id in mapping:
                raise KnowledgeHashMismatch(f"duplicate CVE block {cve_id}")
            mapping[cve_id] = body
    return mapping


def load_mapping(path: Path = MAPPING_PATH, expected_sha: str = MAPPING_SHA256) -> dict:
    path = Path(path)
    if not path.exists():
        raise KnowledgeHashMismatch(f"mapping not found: {path}")
    actual = sha256_file(path)
    if expected_sha and actual != expected_sha:
        raise KnowledgeHashMismatch(
            f"mapping sha256 mismatch: expected {expected_sha}, actual {actual} ({path})"
        )
    text = path.read_text(encoding="utf-8")
    mapping = parse_mapping_text(text)
    if len(mapping) != N_CVE_BLOCKS:
        raise KnowledgeHashMismatch(f"expected {N_CVE_BLOCKS} CVE blocks, parsed {len(mapping)}")
    return {
        "path": str(path.relative_to(REPO)) if REPO in path.parents else str(path),
        "sha256": actual,
        "expected_sha256": expected_sha,
        "mapping": mapping,
    }


class KnowledgeAdapter:
    """Builds public ``CVEKnowledge`` objects from the frozen artifacts."""

    def __init__(self, mapping_path: Path = MAPPING_PATH, expected_sha: str = MAPPING_SHA256,
                 snapshot_cohorts=None, verify_mapping: bool = True):
        loaded = load_mapping(mapping_path, expected_sha if verify_mapping else None)
        self.mapping = loaded["mapping"]
        self.mapping_meta = {k: loaded[k] for k in ("path", "sha256", "expected_sha256")}
        self.snapshot_cohorts = list(snapshot_cohorts or SNAPSHOT_COHORTS)
        self._snapshot_meta = self._read_snapshot_meta()
        self._cache: Dict[str, CVEKnowledge] = {}

    # -- snapshot (public product keys + manifest hashes) ---------------- #
    def _read_snapshot_meta(self) -> List[dict]:
        out = []
        for cohort in self.snapshot_cohorts:
            cohort = Path(cohort)
            if not cohort.exists():
                continue
            manifest = cohort / "manifest.json"
            out.append({
                "path": str(cohort.relative_to(REPO)) if REPO in cohort.parents else str(cohort),
                "exists": True,
                "manifest_sha256": sha256_file(manifest) if manifest.exists() else None,
            })
        return out

    def _cohort_dir(self, cve_id: str) -> Optional[Path]:
        for cohort in self.snapshot_cohorts:
            if (Path(cohort) / cve_id).is_dir():
                return Path(cohort)
        return None

    def _cpe_products(self, cve_id: str) -> List[str]:
        cohort = self._cohort_dir(cve_id)
        if cohort is None:
            return []
        path = cohort / cve_id / "cpe.json"
        if not path.exists():
            return []
        doc = json.loads(path.read_text(encoding="utf-8"))
        products = set()
        for entry in doc.get("cpe_match") or doc.get("cpeMatch") or []:
            name = entry.get("cpeName") or entry.get("criteria") or ""
            match = _CPE_NAME_RE.match(name)
            if match:
                vendor, product = match.group(1), match.group(2)
                if vendor not in ("", "*", "-"):
                    products.add(f"{vendor}:{product}")
        return sorted(products)

    # -- public knowledge view ------------------------------------------ #
    def _public_probe_contracts(self, block: dict) -> dict:
        probes = ((block.get("method") or {}).get("probes") or [])
        out = {}
        for probe in probes:
            probe_id = probe.get("id")
            if not probe_id:
                continue
            validation = probe.get("validation") or {}
            interpret = probe.get("interpret") or {}
            artifact_ids = [_artifact_id(p) for p in (validation.get("artifact_refs") or []) if isinstance(p, str)]
            out[probe_id] = {
                "check_id": probe_id,
                "maps_to": probe.get("maps_to"),
                "request": _sanitise(probe.get("request") or {}),
                "interpret": {
                    "true_when": _scrub(interpret.get("true_when") or ""),
                    "false_when": _scrub(interpret.get("false_when") or ""),
                    "ambiguity_when": _scrub(interpret.get("ambiguity_when") or ""),
                    "otherwise": _scrub(interpret.get("otherwise") or "Unknown"),
                },
                # G7 gate input: only "verified" may yield True/False at runtime.
                "validation_status": validation.get("status"),
                "artifact_ids": artifact_ids,
            }
        return out

    def get(self, cve_id: str) -> CVEKnowledge:
        if cve_id in self._cache:
            return copy.deepcopy(self._cache[cve_id])
        if cve_id not in self.mapping:
            raise KeyError(f"CVE {cve_id} is not in the frozen mapping")
        block = self.mapping[cve_id]
        reference = block.get("reference") or {}
        ranges = reference.get("ranges_by_source") or {}
        public_ranges = {}
        for source, body in ranges.items():
            body = body if isinstance(body, dict) else {}
            public_ranges[source] = {
                "field": _scrub(body.get("field") or ""),
                "literal": _scrub(body.get("literal") or ""),
                "artifact_id": _artifact_id(body.get("artifact")) if body.get("artifact") else None,
            }
        conditions = {}
        for cond_id, spec in (reference.get("conditions") or {}).items():
            spec = spec if isinstance(spec, dict) else {}
            conditions[cond_id] = {
                "kind": spec.get("kind"),
                # observable must survive as bool / "indirect" for the runtime
                "observable": spec.get("observable"),
                "source_ref": _scrub(spec.get("source_ref") or ""),
                "description": _scrub(spec.get("description") or ""),
                # D-113: an explicit, per-condition annotation.  `is_version_condition`
                # says an accepted BOOLEAN claim on this condition IS the affected-build
                # verdict (B); `version_condition_of` names the identity condition it is
                # conjoined with (B = identity ∧ this).  No CVE is hard-coded: the
                # conclusion engine reads these two keys and nothing else.
                "is_version_condition": bool(spec.get("is_version_condition")),
                "version_condition_of": (
                    str(spec.get("version_condition_of")) if spec.get("version_condition_of") else None),
            }
        paths = []
        for path in reference.get("paths") or []:
            paths.append({
                "id": path.get("id"),
                "all_of": list(path.get("all_of") or []),
                "scope_ref": _scrub(path.get("scope_ref") or ""),
            })
        knowledge = CVEKnowledge(
            cve_id=cve_id,
            product_scope={
                "cpe_products": self._cpe_products(cve_id),
                "source_statements": {src: public_ranges[src]["literal"] for src in public_ranges},
                "path_scope_refs": [p["scope_ref"] for p in paths],
            },
            ranges_by_source=public_ranges,
            paths=paths,
            conditions=conditions,
            source_refs={
                "mapping": dict(self.mapping_meta),
                "snapshot": copy.deepcopy(self._snapshot_meta),
                "artifacts": "opaque ids only; evaluator-side replay holds the real paths",
            },
            interpretation_contracts={
                "probes": self._public_probe_contracts(block),
                "g7_gate": {
                    "description": "interpret.true_when/false_when may only yield True/False when "
                                   "validation_status == 'verified'; pending/needs_control -> Unknown",
                    "decisive_statuses": ["verified"],
                },
            },
        ).seal()
        knowledge.assert_valid()
        self._cache[cve_id] = copy.deepcopy(knowledge)
        return knowledge

    def cve_ids(self) -> List[str]:
        return sorted(self.mapping)

    # -- live request contract (raw, not sanitised) ---------------------- #
    def probe_request(self, cve_id: str, check_id: str) -> dict:
        """Return the **raw** mapping request for one probe (live spec §2.3).

        The public knowledge view (``interpretation_contracts.probes``) is
        sanitised for a model; the live path needs the literal request to send
        and to enforce, so this reads the frozen mapping directly.  The mapping
        is never modified.  Returns ``{}`` when the probe has no request.
        """
        block = self.mapping.get(cve_id)
        if not isinstance(block, dict):
            return {}
        probes = ((block.get("method") or {}).get("probes") or [])
        for probe in probes:
            if not isinstance(probe, dict) or probe.get("id") != check_id:
                continue
            request = probe.get("request")
            return copy.deepcopy(request) if isinstance(request, dict) else {}
        return {}
