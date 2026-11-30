"""Offline D-082 review reproductions. No socket or real subprocess is used."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import types
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
FUSION = REPO / "experiments" / "fusion-v2"
sys.path.insert(0, str(FUSION))

import cli
from runtime.nuclei_execution import gate_execution
from runtime.nuclei_runner import SubprocessNucleiRunner
from runtime.raw_manifest import RawManifest
from runtime.template_draft import gate_draft, load_draft
from runtime.template_research import nuclei_template_projection


def gate_reproductions():
    services = cli.Services()
    cve = "CVE-2017-1001000"
    knowledge = services.knowledge.get(cve)
    view = services.bridge.case_view(services.bridge.assessment_id(cve + "__vuln"))
    original = load_draft(FUSION / "config/template-drafts" / (cve + ".yaml"))
    cases = {"original": copy.deepcopy(original)}
    cases["extra_post"] = copy.deepcopy(original)
    cases["extra_post"]["document"]["http"].append({
        "method": "POST", "path": ["{{BaseURL}}/must-not-run"],
        "body": "audit-only", "matchers": [{"type": "status", "status": [200]}],
    })
    cases["raw_post_added"] = copy.deepcopy(original)
    cases["raw_post_added"]["document"]["http"][0]["raw"] = [
        "POST /must-not-run HTTP/1.1\nHost: {{Hostname}}\n\naudit-only"
    ]
    cases["native_matcher_disagrees"] = copy.deepcopy(original)
    cases["native_matcher_disagrees"]["document"]["http"][0]["matchers"] = [
        {"type": "status", "status": [599]}
    ]
    results = {}
    for name, candidate in cases.items():
        result = gate_draft(candidate, cve_id=cve, knowledge=knowledge,
                            case_view=view, repo_root=REPO)
        results[name] = {"verdict": result["verdict"], "failures": result["reasons"]}

    # Test a pure gate result, not permission to invoke any process.
    candidate = cases["extra_post"]
    validated = gate_draft(candidate, cve_id=cve, knowledge=knowledge,
                           case_view=view, repo_root=REPO)
    with tempfile.TemporaryDirectory(prefix="d082-gate-review-") as tmp:
        template = Path(tmp) / "candidate.yaml"
        template.write_text(nuclei_template_projection(candidate["document"]), encoding="utf-8")
        result = gate_execution(
            kind="draft", cve_id=cve, transport="http",
            target_url="http://127.0.0.1:8830", draft_result={"gate": validated},
            template_path=template, template_sha256=hashlib.sha256(template.read_bytes()).hexdigest(),
            template_id=candidate["document"]["id"], knowledge=knowledge, case_view=view,
            repo_root=REPO, live_scope_approved=True, request_path="/", allowed_paths=["/"],
        )
        results["extra_post_execution_gate"] = {
            "verdict": result["verdict"], "live_authorized": result["live_authorized"],
            "blockers": result["blockers"], "http_blocks": 2,
            "binary_executed": False,
        }
    return results


def runner_reproduction():
    with tempfile.TemporaryDirectory(prefix="d082-runner-review-") as tmp:
        root = Path(tmp)
        template_id = "CVE-2017-1001000-version-draft"
        target = "http://127.0.0.1:8830/"
        template = root / "candidate.yaml"
        template.write_text(
            "id: " + template_id + "\ninfo: {name: harmless, severity: info}\n"
            'http:\n  - method: GET\n    path: ["{{BaseURL}}/"]\n'
            '    matchers:\n      - type: word\n        words: ["WordPress 4.7.1"]\n',
            encoding="utf-8",
        )
        body = '<meta name="generator" content="WordPress 4.7.1">'
        response = "HTTP/1.1 200 OK\nContent-Length: " + str(len(body.encode())) + "\n\n" + body

        def fake_process(argv, **kwargs):
            output = Path(argv[argv.index("-o") + 1])
            rr = Path(argv[argv.index("-srd") + 1]) / "http"
            rr.mkdir(parents=True)
            output.write_text(json.dumps({
                "template-id": template_id, "matcher-status": True,
                "url": target, "matched-at": target, "response": response,
            }) + "\n", encoding="utf-8")
            dump = (
                "[" + template_id + "] Dumped HTTP request for " + target
                + "\nGET / HTTP/1.1\nHost: 127.0.0.1:8830\n\n["
                + template_id + "] Dumped HTTP response for " + target + "\n" + response
            )
            (rr / "capture.txt").write_text(dump, encoding="utf-8")
            return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

        runner = SubprocessNucleiRunner(
            manifest=RawManifest("d082-review", repo_root=root), repo_root=root,
            verify_binary=False, template_path=template,
            template_sha256=hashlib.sha256(template.read_bytes()).hexdigest(),
            template_id=template_id, subprocess_runner=fake_process,
            workdir=root / "runs", allowed_origin=target,
        )
        finding = runner.run(target_url=target, template_id=template_id, assessment_id="asm-review")
        result = {key: finding.get(key) for key in (
            "template_id", "matcher_status", "matcher_branch", "evidence_inconsistent",
            "evidence_inconsistency_reason", "excerpt", "response_complete", "received_bytes",
        )}
        result["body_token_in_excerpt"] = "WordPress 4.7.1" in finding["excerpt"]
        result["real_binary_executed"] = False
        return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    with patch("socket.socket", side_effect=AssertionError("network forbidden during review")):
        result = {
            "date": "2026-11-11", "offline_only": True,
            "gate": gate_reproductions(), "runner": runner_reproduction(),
        }
    rendered = json.dumps(result, ensure_ascii=True, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()
