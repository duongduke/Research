"""Per-run raw-artifact manifest (phase 2 spec §1.4).

Every raw file the replay/evidence adapters read is hashed **once**, recorded
with its byte size, source and timestamp, and cached in memory.  Reading the same
path again returns the same hash without a second disk read.  Extracted excerpts
are recorded separately with their own hash, so a claim can be traced
``claim -> observation -> excerpt -> raw artifact``.

The manifest only lists target/raw evidence artifacts (not the frozen mapping,
snapshot or case metadata, which are public/evaluator inputs).
"""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

__all__ = ["RawManifest", "MANIFEST_VERSION", "now_utc"]

MANIFEST_VERSION = "fusion-v2/raw-manifest-1"
REPO = Path(__file__).resolve().parents[3]


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _coverage_gap_entry(item) -> dict:
    """One ``coverage_gaps`` entry as a mapping.

    Two callers record gaps: the live HTTP adapter records the omitted slices as
    ``{"raw_offset": int, "length": int}`` mappings, while the nuclei runner's
    evidence-view truncation has no per-slice offsets and records a
    human-readable reason string.  Both are legitimate provenance.

    The old ``[dict(item) for item in coverage_gaps]`` coerced the string with
    ``dict()``, which raises ``ValueError: dictionary update sequence element #0
    has length 1`` and aborted the whole nuclei adapter call whenever a captured
    body exceeded the 64 KiB evidence window.  A malformed/shape-mismatched entry
    must be reported as a clear diagnostic — never crash, and never be read as
    evidence of absence.
    """
    if isinstance(item, Mapping):
        return dict(item)
    return {"reason": str(item)}


class RawManifest:
    """Read-through cache + provenance manifest for raw artifacts."""

    def __init__(self, run_id: str, repo_root: Path = REPO):
        if not run_id:
            raise ValueError("run_id is required")
        self.run_id = run_id
        self.repo_root = Path(repo_root)
        self._entries: Dict[str, dict] = {}
        self._bytes: Dict[str, bytes] = {}
        self._text: Dict[str, str] = {}
        self.excerpts: list = []
        #: D-093 §A: two parallel branches may hash/read raw artifacts at the same
        #: time.  The cache is a read-through memo, so the lock only guards the
        #: mutation of the per-file entries (never a network call).
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ #
    def _resolve(self, path) -> Path:
        path = Path(path)
        return path if path.is_absolute() else self.repo_root / path

    def _relative(self, path: Path) -> str:
        try:
            return str(path.resolve().relative_to(self.repo_root.resolve()))
        except ValueError:
            return str(path)

    def read_bytes(self, path, source: str = "replay") -> bytes:
        with self._lock:
            key = str(self._resolve(path).resolve())
            if key in self._bytes:
                return self._bytes[key]
            resolved = Path(key)
            data = resolved.read_bytes()
            self._bytes[key] = data
            self._entries[key] = {
                "kind": "file",
                "path": self._relative(resolved),
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
                "source": source,
                "read_at_utc": now_utc(),
            }
            return data

    def read_text(self, path, source: str = "replay", encoding: str = "utf-8") -> str:
        with self._lock:
            key = str(self._resolve(path).resolve())
            if key not in self._text:
                data = self.read_bytes(path, source=source)
                self._text[key] = data.decode(encoding, errors="replace")
            return self._text[key]

    def sha256(self, path, source: str = "replay") -> str:
        """Hex sha256 of the file (reads it once, then uses the cache)."""
        data = self.read_bytes(path, source=source)
        return hashlib.sha256(data).hexdigest()

    def sha256_hex(self, path, source: str = "replay") -> str:
        return self.sha256(path, source=source)

    def entry_for(self, path) -> Optional[dict]:
        return self._entries.get(str(self._resolve(path).resolve()))

    def verify(self, path, expected_sha256: str, source: str = "replay") -> bool:
        try:
            return self.sha256_hex(path, source=source) == expected_sha256
        except OSError:
            return False

    # ------------------------------------------------------------------ #
    def record_excerpt(self, artifact_path, excerpt: str, *, source: str,
                       check_id: Optional[str] = None, assertion_id: Optional[str] = None,
                       artifact_sha256: Optional[str] = None,
                       raw_sha256: Optional[str] = None,
                       excerpt_offset: Optional[int] = None,
                       excerpt_length: Optional[int] = None,
                       truncated: Optional[bool] = None,
                       truncated_at: Optional[int] = None,
                       windows: Optional[list] = None,
                       coverage_incomplete: Optional[bool] = None,
                       coverage_gaps: Optional[list] = None) -> dict:
        """Record a (redacted) excerpt extracted from an artifact.

        Traceability fields (Fix 1, D-070 §2a) are written **only when supplied**
        so the frozen replay path (which passes none of them) keeps producing the
        exact same manifest entries:

        ``raw_sha256``
            sha256 of the raw artifact the excerpt was cut from (same value as
            ``artifact_sha256`` for the live path).
        ``excerpt_offset``
            byte offset **in the raw artifact** where the excerpt's response
            section starts (the excerpt is a rendering of that section, so the
            offset always points at a byte the excerpt reproduces).
        ``excerpt_length``
            byte length of the primary (head) slice taken from the raw.
        ``truncated`` / ``truncated_at``
            whether bytes were omitted after the head slice, and the raw byte
            offset of the first omitted byte.
        ``windows``
            additional ``{raw_offset, length, kind}`` slices appended after the
            head when a contract-declared pattern matched beyond the head window
            (signal-preserving view).  Empty when the excerpt is head-only.
        ``coverage_incomplete`` / ``coverage_gaps``
            Fix 2 (D-070 §8): True when the window budget could not hold every
            contract anchor, with the omitted ``{raw_offset, length}`` slices.
            Absence inside such a view is not evidence of absence.  A gap entry
            that carries no offsets (the nuclei evidence-view truncation records
            a reason string) is kept as ``{"reason": <text>}`` rather than being
            coerced with ``dict()`` (which used to abort the adapter call).
        """
        data = excerpt.encode("utf-8")
        entry = {
            "kind": "excerpt",
            "path": self._relative(self._resolve(artifact_path)),
            "artifact_sha256": artifact_sha256,
            # `sha256`/`bytes` are the generic per-entry aliases; the excerpt-*
            # fields keep the distinction explicit.
            "sha256": hashlib.sha256(data).hexdigest(),
            "excerpt_sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
            "excerpt_bytes": len(data),
            "source": source,
            "check_id": check_id,
            "assertion_id": assertion_id,
            "read_at_utc": now_utc(),
        }
        if raw_sha256 is not None:
            entry["raw_sha256"] = raw_sha256
        if excerpt_offset is not None:
            entry["excerpt_offset"] = int(excerpt_offset)
        if excerpt_length is not None:
            entry["excerpt_length"] = int(excerpt_length)
        if truncated is not None:
            entry["truncated"] = bool(truncated)
        if truncated_at is not None:
            entry["truncated_at"] = int(truncated_at)
        if windows is not None:
            entry["windows"] = [dict(item) for item in windows]
        if coverage_incomplete is not None:
            entry["coverage_incomplete"] = bool(coverage_incomplete)
        if coverage_gaps is not None:
            entry["coverage_gaps"] = [_coverage_gap_entry(item) for item in coverage_gaps]
        self.excerpts.append(entry)
        return entry

    # ------------------------------------------------------------------ #
    def to_dict(self) -> dict:
        with self._lock:
            return {
                "version": MANIFEST_VERSION,
                "run_id": self.run_id,
                "n_files": len(self._entries),
                "n_excerpts": len(self.excerpts),
                "files": list(self._entries.values()),
                "excerpts": list(self.excerpts),
            }

    def write(self, out_dir) -> str:
        import json

        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / "raw-manifest.json"
        path.write_text(json.dumps(self.to_dict(), indent=1, ensure_ascii=False, sort_keys=True), encoding="utf-8")
        return str(path)
