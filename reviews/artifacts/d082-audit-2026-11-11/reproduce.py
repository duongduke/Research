"""Offline reproductions for the D-082 independent review.

Run from any directory with Python and PyYAML. The real native runner is fed
mock subprocess outputs; sockets are blocked. All candidate files live in a
TemporaryDirectory. No source, lab, or historical artifact is modified.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
import json
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[3]
FUSION_ROOT = REPO / "experiments" / "fusion-v2"
sys.path.insert(0, str(FUSION_ROOT))

import yaml
import cli
from runtime.nuclei_execution import gate_execution
from runtime.nuclei_runner import SubprocessNucleiRunner
from runtime.raw_manifest import RawManifest
from runtime.template_draft import evaluate_draft_for_plan
from runtime.template_research import (
    MockTemplateDrafter,
    draft_template,
    nuclei_template_projection,
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def reproduce() -> dict:
    previous_cwd = Path.cwd()
    try:
        os.chdir(FUSION_ROOT)
        with tempfile.TemporaryDirectory(prefix="d082-review-") as td, patch(
            "socket.socket", side_effect=AssertionError("network forbidden during offline audit")
        ):
            root = Path(td)
            url = "http://127.0.0.1:8830/"
            template_id = "CVE-2017-1001000-version-draft"
            template = root / "candidate.yaml"
            template.write_bytes(yaml.safe_dump({
                "id": template_id,
                "info": {"name": "WordPress version", "severity": "info"},
                "http": [{
                    "method": "GET", "path": ["{{BaseURL}}/"],
                    "matchers": [{"type": "word", "words": ["WordPress 4.7.1"]}],
                }],
            }).encode("utf-8"))
            body = '<meta name="generator" content="WordPress 4.7.1">'
            response = (
                "HTTP/1.1 200 OK\r\nContent-Length: "
                + str(len(body.encode("utf-8"))) + "\r\n\r\n" + body
            )
            dump = (
                f"[{template_id}] Dumped HTTP request for {url}\n\n"
                "GET / HTTP/1.1\nHost: 127.0.0.1:8830\n\n"
                f"[{template_id}] Dumped HTTP response for {url}\n\n" + response
            )
            subprocess_calls = []

            def fake_subprocess(argv, **kwargs):
                subprocess_calls.append(list(argv))
                output = Path(argv[argv.index("-o") + 1])
                http_dir = Path(argv[argv.index("-srd") + 1]) / "http"
                http_dir.mkdir(parents=True)
                # bytes avoids Windows translating existing CRLF to CRCRLF.
                (http_dir / "capture.txt").write_bytes(dump.encode("utf-8"))
                output.write_bytes((json.dumps({
                    "template-id": template_id, "matcher-status": True,
                    "url": url, "matched-at": url, "response": response,
                }) + "\n").encode("utf-8"))
                return SimpleNamespace(returncode=0)

            runner = SubprocessNucleiRunner(
                None, template_path=template, template_sha256=sha256(template),
                template_id=template_id, verify_binary=False,
                subprocess_runner=fake_subprocess, workdir=root / "runner",
                manifest=RawManifest("d082-independent-offline-audit", repo_root=REPO),
            )
            result = runner.run(target_url=url)
            native_stub = {
                key: result[key] for key in (
                    "matcher_status", "matcher_branch", "response_status",
                    "evidence_inconsistent", "response_complete", "excerpt",
                )
            }
            native_stub.update({
                "subprocess_stub_calls": len(subprocess_calls),
                "body_token_in_excerpt": "WordPress 4.7.1" in result["excerpt"],
                "expected": "valid generic body matcher, complete response, body witness retained",
            })

            services = cli.Services()
            cve = "CVE-2017-1001000"
            registry = json.loads((FUSION_ROOT / "config" / "template-drafts" /
                                   "fixture-registry.json").read_text(encoding="utf-8"))[cve]
            drafted = draft_template(
                cve, provider=MockTemplateDrafter(), knowledge=services.knowledge.get(cve),
                draft_dir=root / "drafts", fixtures=registry,
            )
            document = drafted["document"]
            document["http"].append({
                "method": "GET", "path": ["{{BaseURL}}/outside-allowlist"],
                "matchers": [{"type": "status", "status": [200]}],
            })
            draft_path = Path(drafted["written"]["draft"]["path"])
            projection_path = Path(drafted["written"]["template"]["path"])
            draft_path.write_bytes(yaml.safe_dump(document, sort_keys=False).encode("utf-8"))
            projection_path.write_bytes(nuclei_template_projection(document).encode("utf-8"))
            case_view = services.bridge.case_view(services.bridge.assessment_id(cve + "__vuln"))
            evaluated = evaluate_draft_for_plan(
                draft_path, cve_id=cve, knowledge=services.knowledge.get(cve), case_view=case_view,
            )
            gate = gate_execution(
                kind="draft", cve_id=cve, transport="http", target_url=url,
                draft_result=evaluated, template_path=projection_path,
                template_sha256=sha256(projection_path), template_id=document["id"],
                knowledge=services.knowledge.get(cve), case_view=case_view, repo_root=REPO,
                live_scope_approved=True, request_path="{{BaseURL}}/", allowed_paths=["/"],
            )
            unvalidated_second_request = {
                "draft_gate": evaluated["gate"]["verdict"],
                "execution_verdict": gate["verdict"],
                "live_authorized": gate["live_authorized"], "blockers": gate["blockers"],
                "actual_template_paths": [item["path"] for item in document["http"]],
                "allowed_paths": ["/"],
                "expected": "pending because second request is outside allowlist",
            }
            return {
                "audit_date": "2026-11-11",
                "execution": {
                    "offline": True, "socket_blocked": True,
                    "real_subprocess_executed": False, "source_modified": False,
                    "candidate_files": "temporary directory, removed automatically",
                },
                "generic_native_stub": native_stub,
                "unvalidated_second_request": unvalidated_second_request,
            }
    finally:
        os.chdir(previous_cwd)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(reproduce(), ensure_ascii=False, indent=2))
