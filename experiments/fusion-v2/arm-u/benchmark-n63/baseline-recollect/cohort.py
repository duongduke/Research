#!/usr/bin/env python3
"""cohort.py — the N=63 cohort for the D-088 baseline re-collection, **label-free**.

Source of truth: the D-080 freeze manifest
``arm-u/benchmark-n63/freeze-manifest-n63-2026-11-09.json`` (sha256 ``0728dc9e…``,
read-only).  That file is an evaluator-side artifact: each ``case_ids[]`` row also
carries ``ground_truth_label``, ``label_branch`` and ``build``.

The acquisition step must never see those fields, so this module projects every
row down to :data:`ACQUISITION_CASE_FIELDS` and refuses to hand out anything else:

* :func:`acquisition_view` builds the allowlisted view (a row missing a required
  field is an error, never a silent default);
* :func:`assert_acquisition_view` is the runtime tripwire called before every
  request: a view that still carries a label/build/state field raises
  :class:`LabelLeakError`.

The returned document is also scrubbed: only the cohort-level keys the recipe
needs (``benchmark_id``, ``n``, manifest path/sha256) and the projected rows are
kept, so a caller cannot reach the label block even by accident.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

#: Fields the acquisition recipe may read from a D-080 manifest row.
#: ``app_group`` is a coarse product family (wp_core / wp_plugin / drupal7 / …)
#: used for the recipe table and the report; it carries no release identity.
ACQUISITION_CASE_FIELDS = ("case_id", "cve_id", "token", "hostname", "ingress_url", "app_group")

#: Fields that exist in the manifest but must NEVER reach the scanner.  The first
#: four are the frozen method-level label keys (``methods.FORBIDDEN_CASE_KEYS``);
#: the rest are evaluator-side ground truth / deployment identity or gate plumbing.
NOT_ACQUISITION_CASE_FIELDS = (
    "ground_truth_label", "label", "label_branch", "label_source",
    "build", "config_state", "clone_backend_port", "clone_container",
    "gate", "gate_log", "gate_evidence_ref",
)

#: The only ingress port the cohort may use (D-076 / D-080).
INGRESS_PORT = 18080
#: Lab DNS suffix; the host must be ``case-<token>.lab.test``.
INGRESS_HOST_SUFFIX = ".lab.test"

EXPECTED_N = 63


class CohortError(RuntimeError):
    """The cohort manifest is not the frozen 63-case PASS set."""


class LabelLeakError(CohortError):
    """A ground-truth / build field reached the acquisition path."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_ingress_url(url: str, token: str, hostname: str) -> str:
    """Return the normalised ingress base URL or raise.

    Accepted form (and nothing else): ``http://case-<token>.lab.test:18080/``.
    No credentials, no query, no other scheme/port/host.
    """
    if not isinstance(url, str) or not url.strip():
        raise CohortError(f"case {token!r}: empty ingress_url")
    parts = urlsplit(url.strip())
    if parts.scheme != "http":
        raise CohortError(f"case {token!r}: ingress_url scheme {parts.scheme!r} is not http")
    if parts.port != INGRESS_PORT:
        raise CohortError(f"case {token!r}: ingress_url port {parts.port!r} is not {INGRESS_PORT}")
    if parts.username is not None or parts.password is not None:
        raise CohortError(f"case {token!r}: ingress_url carries credentials")
    if parts.query or parts.fragment:
        raise CohortError(f"case {token!r}: ingress_url carries a query/fragment")
    host = (parts.hostname or "").lower()
    if host != f"case-{token.lower()}{INGRESS_HOST_SUFFIX}" or host != hostname.lower():
        raise CohortError(
            f"case {token!r}: host {host!r} is not case-{token!r}{INGRESS_HOST_SUFFIX} "
            f"(manifest hostname {hostname!r})"
        )
    if parts.path not in ("", "/"):
        raise CohortError(f"case {token!r}: ingress_url path {parts.path!r} is not '/'")
    return f"http://{host}:{INGRESS_PORT}/"


def assert_acquisition_view(view: dict) -> bool:
    """Raise :class:`LabelLeakError` if a label/build/state field is present."""
    if not isinstance(view, dict):
        raise LabelLeakError(f"acquisition case must be a dict, got {type(view).__name__}")
    leaked = sorted(k for k in NOT_ACQUISITION_CASE_FIELDS if k in view)
    if leaked:
        raise LabelLeakError(
            f"label isolation violated: acquisition case view carries {leaked} "
            "(ground truth / build / deployment state never enter the scanner)"
        )
    extra = sorted(set(view) - set(ACQUISITION_CASE_FIELDS))
    if extra:
        raise LabelLeakError(f"acquisition case view carries non-allowlisted field(s) {extra}")
    return True


def acquisition_view(entry: dict) -> dict:
    """Project one manifest row onto :data:`ACQUISITION_CASE_FIELDS`."""
    if not isinstance(entry, dict):
        raise CohortError(f"case row must be an object, got {type(entry).__name__}")
    missing = [k for k in ACQUISITION_CASE_FIELDS if k not in entry]
    if missing:
        raise CohortError(f"case row {entry.get('case_id')!r} is missing required field(s) {missing}")
    view = {k: entry[k] for k in ACQUISITION_CASE_FIELDS}
    view["ingress_url"] = validate_ingress_url(view["ingress_url"], view["token"], view["hostname"])
    assert_acquisition_view(view)
    return view


def load_cohort(manifest_path: Path) -> dict:
    """Load the frozen D-080 manifest and return the **projected** 63-case cohort."""
    manifest_path = Path(manifest_path)
    if not manifest_path.is_file():
        raise CohortError(f"cohort manifest not found: {manifest_path}")
    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    rows = doc.get("case_ids")
    if not isinstance(rows, list):
        raise CohortError(f"{manifest_path}: no 'case_ids' list")
    n_declared = doc.get("N")
    if n_declared != EXPECTED_N or len(rows) != EXPECTED_N:
        raise CohortError(
            f"{manifest_path}: N={n_declared!r} with {len(rows)} rows; expected {EXPECTED_N}"
        )
    cases = [acquisition_view(row) for row in rows]
    case_ids = [c["case_id"] for c in cases]
    tokens = [c["token"] for c in cases]
    if len(set(case_ids)) != EXPECTED_N or len(set(tokens)) != EXPECTED_N:
        raise CohortError(f"{manifest_path}: duplicate case_id/token in the cohort")
    # Read + verify the two cohort-level facts the recipe/runner record.
    cohort = {
        "manifest_path": str(manifest_path),
        "manifest_sha256": sha256_file(manifest_path),
        "benchmark_id": doc.get("benchmark_id"),
        "access_path": doc.get("access_path"),
        "n": EXPECTED_N,
        "n_unique_cves": len({c["cve_id"] for c in cases}),
        "app_groups": sorted({c["app_group"] for c in cases}),
        "cases": cases,
    }
    # Structural guarantee: the returned document carries no forbidden key at any depth.
    leaked = _find_forbidden_keys(cohort)
    if leaked:
        raise LabelLeakError(f"cohort document still carries label/build keys: {sorted(leaked)}")
    return cohort


def _find_forbidden_keys(obj, *, path: str = "") -> set:
    """Recursively collect any forbidden key name present in ``obj``."""
    found: set = set()
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in NOT_ACQUISITION_CASE_FIELDS:
                found.add(f"{path}/{key}")
            found |= _find_forbidden_keys(value, path=f"{path}/{key}")
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            found |= _find_forbidden_keys(value, path=f"{path}[{index}]")
    return found


def case_by_id(cohort: dict) -> dict:
    return {c["case_id"]: c for c in cohort["cases"]}


def ingress_origins(cohort: dict) -> list:
    return sorted({f"http://{urlsplit(c['ingress_url']).hostname}:{INGRESS_PORT}" for c in cohort["cases"]})
