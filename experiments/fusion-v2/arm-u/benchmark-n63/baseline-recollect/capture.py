#!/usr/bin/env python3
"""capture.py — read-only acquisition of the fresh HTTP evidence (D-088 §1).

Per case, the recipe's probe requests are sent through the shared ingress
``http://case-<token>.lab.test:18080`` with the **existing** fusion-v2 transport
and scope policy:

* ``runtime.transport.HttpTransport`` — one request per call, no redirect
  following, empty proxy handler, short reads kept as valid partial bodies;
* ``runtime.policy.validate_check_request`` — method ∈ HEAD/GET/POST, no
  ``Authorization``/``Cookie`` headers, path/query/header/body equality with the
  frozen mapping request, and the origin gate (loopback **or** an origin in the
  evaluator-side Arm U ingress allowlist, D-076).

Every response is written verbatim in the same request/response capture format
the fusion-v2 live adapter uses, under the run's own ``captures/`` directory —
never over an existing artifact.  A per-request ``.meta.json`` keeps the
transport-level facts (status, received bytes, declared Content-Length,
``complete``) that the projection needs and that a decoded body cannot reproduce
(e.g. CVE-2023-6553 declares 63 bytes and sends 0).
"""

from __future__ import annotations

import json
import os
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

import sys

HERE = Path(__file__).resolve().parent
FUSION_ROOT = HERE.parents[2]
REPO = FUSION_ROOT.parents[1]
for _path in (REPO, FUSION_ROOT, HERE):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from runtime import policy as scope_policy  # noqa: E402
from runtime.transport import HttpTransport, TransportError  # noqa: E402

CAPTURE_DIRNAME = "captures"


class AcquisitionError(RuntimeError):
    """Acquisition cannot continue (configuration/plumbing, not target state)."""


# --------------------------------------------------------------------------- #
# ingress allowlist (evaluator side, D-076)
# --------------------------------------------------------------------------- #
@contextmanager
def ingress_allowlist(origins):
    """Temporarily register the cohort's ingress origins for the scope policy.

    ``runtime.policy`` reads ``FUSION_V2_INGRESS_ORIGINS`` on every call; the
    variable is only ever set for the duration of the acquisition and restored
    afterwards, so no other code path silently gains egress.
    """
    key = scope_policy.INGRESS_ORIGIN_ENV
    previous = os.environ.get(key)
    os.environ[key] = json.dumps(sorted(origins))
    try:
        yield sorted(origins)
    finally:
        if previous is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = previous


# --------------------------------------------------------------------------- #
# capture writer (same format as adapters/live.py::_raw_text)
# --------------------------------------------------------------------------- #
def raw_capture_text(method: str, url: str, headers: Dict[str, str], body: Optional[bytes],
                     response) -> str:
    lines = [f"{method} {url} HTTP/1.1"]
    lines.extend(f"{name}: {value}" for name, value in headers.items())
    lines.append("")
    if body:
        lines.append(body.decode("utf-8", errors="replace"))
    lines.append("--- response ---")
    lines.append(f"HTTP/1.1 {response.status} {response.reason}".rstrip())
    response_headers = getattr(response, "raw_headers", None) or response.headers
    lines.extend(f"{name}: {value}" for name, value in response_headers.items())
    lines.append("")
    lines.append(response.body.decode("utf-8", errors="replace"))
    return "\n".join(lines)


def _capture_name(index: int, probe_ids: List[str]) -> str:
    slug = "+".join(probe_ids)
    safe = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in slug)[:120]
    return f"{index:02d}-{safe}.txt"


def ensure_fresh_dir(path, allow_existing: bool = False) -> Path:
    """Create ``path`` (or accept it) only when it is new/empty.

    Public so a driver can validate the run directory *before* it writes the
    recipe into it (the acquisition then accepts the driver-created directory).
    """
    path = Path(path)
    _ensure_empty_or_new(path, allow_existing)
    return path


def _ensure_empty_or_new(path: Path, allow_existing: bool) -> None:
    if path.exists() and any(path.iterdir()) and not allow_existing:
        raise AcquisitionError(
            f"output directory already contains files: {path} "
            "(fresh outputs go to a new directory; pass --allow-existing only for a deliberate resume)"
        )
    path.mkdir(parents=True, exist_ok=True)


def fake_transport_from_entries(entries):
    """Build a deterministic ``FakeTransport`` from saved captures (offline replay).

    ``entries`` = iterable of ``{"method", "url", "capture"}``.  The capture is
    parsed back into a response so the replay exercises the *same* capture writer
    and the *same* extractor path as a live run — no socket is opened.
    """
    from runtime.transport import FakeTransport, TransportResponse

    import projection as projection_mod

    responses = {}
    for entry in entries:
        text = Path(entry["capture"]).read_text(encoding="utf-8", errors="replace")
        view = projection_mod.parse_response(text)
        raw_headers = {}
        for line in view.header_lines:
            name, _, value = line.partition(":")
            if name:
                raw_headers[name.strip()] = value.strip()
        responses[f"{str(entry['method']).upper()} {entry['url']}"] = TransportResponse(
            status=view.status, reason=view.reason, headers=dict(view.headers),
            body=view.body.encode("utf-8"), url=entry["url"], raw_headers=raw_headers,
        )
    return FakeTransport(responses=responses, transport_location="replay", transport_host="none")


def load_replay_entries(run_dir: Path, acquisition_filename: str = None) -> list:
    """Read a previous run directory's acquisition index into replay entries."""
    run_dir = Path(run_dir)
    candidates = []
    if acquisition_filename:
        candidates.append(run_dir / acquisition_filename)
    candidates.extend(sorted(run_dir.glob("acquisition-*.json")))
    candidates.append(run_dir / "acquisition.json")
    path = next((c for c in candidates if c.is_file()), None)
    if path is None:
        raise AcquisitionError(f"no acquisition index found under {run_dir}")
    doc = json.loads(path.read_text(encoding="utf-8"))
    entries = []
    for case in (doc.get("cases") or {}).values():
        for step in case.get("steps") or []:
            if step.get("status") != "ran" or not step.get("capture"):
                continue
            entries.append({"method": step["method"], "url": step["url"],
                            "capture": run_dir / step["capture"]})
    if not entries:
        raise AcquisitionError(f"{path}: no ran capture to replay")
    return entries


# --------------------------------------------------------------------------- #
# acquisition
# --------------------------------------------------------------------------- #
@dataclass
class CaseResult:
    case_id: str
    token: str
    status: str
    n_steps: int
    n_ran: int
    n_not_run: int
    steps: List[dict]


def acquire_case(case: dict, steps: List[dict], *, transport, out_root: Path,
                 timeout: float = 10.0) -> CaseResult:
    """Send (or gate-refuse) every step of one case and write the captures."""
    from urllib.parse import urlsplit

    case_id, token = case["case_id"], case["token"]
    base_url = case["ingress_url"]
    origin = scope_policy.origin_of(base_url)
    if origin is None:
        raise AcquisitionError(f"case {case_id}: unparseable ingress_url {base_url!r}")
    allowed_paths = sorted({urlsplit(step["path"]).path or "/" for step in steps})
    case_dir = Path(out_root) / CAPTURE_DIRNAME / case_id
    case_dir.mkdir(parents=True, exist_ok=True)

    results: List[dict] = []
    by_request: Dict[str, List[dict]] = {}
    for step in steps:
        by_request.setdefault(step["request_id"], []).append(step)
    ordered = sorted(by_request.items(),
                     key=lambda item: (item[1][0]["method"], item[1][0]["path"]))

    for index, (request_id, group) in enumerate(ordered, start=1):
        step = group[0]
        probe_ids = [s["probe_id"] for s in group]
        contract_request = {
            "method": step["method"],
            "path": step["path"],
            "headers": list(step["headers"]),
            "body": step["body"],
        }
        ok, reason = scope_policy.validate_check_request(
            contract_request, base_url=base_url, allowed_origins=[origin],
            allowed_paths=allowed_paths, request_to_send=dict(contract_request),
        )
        entry = {
            "probe_ids": probe_ids,
            "request_id": request_id,
            "method": step["method"],
            "path": step["path"],
            "url": step["url"],
            "policy_class": "get_head" if step["method"] in ("GET", "HEAD") else "verified_post",
            "capture": None,
            "http_status": None,
            "received_bytes": None,
            "declared_content_length": None,
            "complete": None,
            "elapsed_ms": None,
            "status": "not_run",
            "reason": None,
        }
        if not ok:
            entry["reason"] = f"policy_gate:{reason}"
            results.append(entry)
            continue
        sent_headers = {}
        for pair in step["headers"]:
            name, _, value = pair.partition(":")
            sent_headers[name.strip()] = value.strip()
        body = scope_policy.wire_body(step["body"])
        try:
            response = transport.request(step["method"], step["url"],
                                         headers=sent_headers,
                                         body=body if body else None,
                                         timeout=timeout)
        except TransportError as exc:
            entry["reason"] = f"transport_error:{exc}"
            results.append(entry)
            continue
        name = _capture_name(index, probe_ids)
        capture_path = case_dir / name
        capture_path.write_text(
            raw_capture_text(step["method"], step["url"], sent_headers,
                             body if body else None, response),
            encoding="utf-8",
        )
        meta = {
            "case_id": case_id,
            "token": token,
            "probe_ids": probe_ids,
            "request_id": request_id,
            "method": step["method"],
            "path": step["path"],
            "url": step["url"],
            "status": response.status,
            "reason": response.reason,
            "received_bytes": response.received_bytes,
            "declared_content_length": response.declared_content_length,
            "complete": response.complete,
            "incomplete_reason": response.incomplete_reason,
            "elapsed_ms": round(response.elapsed_ms, 3),
        }
        capture_path.with_suffix(".meta.json").write_text(
            json.dumps(meta, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
        entry.update({
            "capture": str(capture_path.relative_to(out_root)),
            "http_status": response.status,
            "received_bytes": response.received_bytes,
            "declared_content_length": response.declared_content_length,
            "complete": response.complete,
            "elapsed_ms": round(response.elapsed_ms, 3),
            "status": "ran",
        })
        results.append(entry)

    n_ran = sum(1 for entry in results if entry["status"] == "ran")
    n_not_run = len(results) - n_ran
    status = "ran" if n_ran and not n_not_run else ("partial" if n_ran else "not_run")
    return CaseResult(case_id=case_id, token=token, status=status, n_steps=len(results),
                      n_ran=n_ran, n_not_run=n_not_run, steps=results)


def acquire(recipe: dict, cohort: dict, *, out_root: Path, transport=None,
            allow_existing: bool = False, timeout: float = 10.0,
            tokens: Optional[List[str]] = None) -> dict:
    """Run the whole cohort (or ``tokens``) and return the acquisition document."""
    out_root = Path(out_root)
    _ensure_empty_or_new(out_root, allow_existing)
    _ensure_empty_or_new(out_root / CAPTURE_DIRNAME, allow_existing)
    transport = transport or HttpTransport(timeout=timeout, transport_location="scanner",
                                           transport_host=os.uname().nodename)
    origins = sorted({scope_policy.origin_of(c["ingress_url"]) for c in cohort["cases"]})
    origins = [o for o in origins if o]
    selected = [c for c in cohort["cases"] if not tokens or c["token"] in tokens]
    only = set(tokens or [])
    per_case: Dict[str, dict] = {}
    with ingress_allowlist(origins):
        for case in selected:
            steps = (recipe["cases"].get(case["case_id"]) or {}).get("steps") or []
            if not steps:
                per_case[case["case_id"]] = {
                    "case_id": case["case_id"], "token": case["token"], "app_group": case["app_group"],
                    "cve_id": case["cve_id"], "status": "not_run", "n_steps": 0,
                    "n_ran": 0, "n_not_run": 0, "steps": [],
                    "reason": "no probe in the recipe for this case (see excluded_probes)",
                }
                continue
            result = acquire_case(case, steps, transport=transport, out_root=out_root, timeout=timeout)
            per_case[case["case_id"]] = {
                "case_id": case["case_id"], "token": case["token"], "app_group": case["app_group"],
                "cve_id": case["cve_id"], "status": result.status,
                "n_steps": result.n_steps, "n_ran": result.n_ran, "n_not_run": result.n_not_run,
                "steps": result.steps,
            }
    transport_summary = transport.summary() if hasattr(transport, "summary") else {"name": getattr(transport, "name", "?")}
    return {
        "schema": "rq-c1/n63-baseline-acquisition/1",
        "decision": "D-088 §1",
        "access_path": "hostname-routed ingress http://case-<token>.lab.test:18080",
        "method_policy": recipe["method_policy"],
        "ingress_allowlist_env": scope_policy.INGRESS_ORIGIN_ENV,
        "ingress_origins": origins,
        "transport": transport_summary,
        "only_tokens": sorted(only) or None,
        "counts": {
            "n_cases": len(per_case),
            "n_ran": sum(1 for c in per_case.values() if c["status"] == "ran"),
            "n_partial": sum(1 for c in per_case.values() if c["status"] == "partial"),
            "n_not_run": sum(1 for c in per_case.values() if c["status"] == "not_run"),
            "n_requests_ran": sum(c["n_ran"] for c in per_case.values()),
            "n_requests_not_run": sum(c["n_not_run"] for c in per_case.values()),
        },
        "cases": per_case,
    }
