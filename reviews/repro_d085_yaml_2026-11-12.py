"""Replay saved model YAML with an isolated loader; no API, socket or binary."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import sys
from unittest.mock import patch

import yaml

REPO = Path(__file__).resolve().parents[1]
FUSION = REPO / "experiments/fusion-v2"
sys.path.insert(0, str(FUSION))

import cli
from runtime.template_draft import gate_draft
from runtime.template_research import validate_draft_schema


class ReviewLoader(yaml.SafeLoader):
    """Review-only: preserve on/off keys; keep true/false boolean semantics."""


# Copy the resolver table; never mutate PyYAML's global SafeLoader.
ReviewLoader.yaml_implicit_resolvers = {
    key: [(tag, rx) for tag, rx in values if tag != "tag:yaml.org,2002:bool"]
    for key, values in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
ReviewLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$", re.IGNORECASE), list("tTfF"),
)


def reproduce():
    services = cli.Services()
    cve = "CVE-2017-1001000"
    knowledge = services.knowledge.get(cve)
    view = cli._synthetic_case_view(services, cve, "http://127.0.0.1:8830")
    root = FUSION / "arm-u/benchmark-n63/offline-review/D085-resmoke-1001000/generations"
    rows = []
    for directory in sorted(root.glob("gen*")):
        if "oldsync" in directory.name:
            continue
        paths = list((directory / "drafts").glob("draft-*.yaml"))
        if not paths:
            continue
        report = json.loads((directory / "assess-report.json").read_text(encoding="utf-8"))
        research = report.get("draft_research") or {}
        attempts = (research.get("draft_attempts") or research.get("attempts")
                    or (research.get("provenance") or {}).get("attempts") or [])
        raw_envelope = attempts[-1]["raw_text"]
        envelope = json.loads(raw_envelope)
        raw_yaml = envelope.get("yaml") or envelope.get("template")
        current = yaml.safe_load(raw_yaml)
        corrected = yaml.load(raw_yaml, Loader=ReviewLoader)
        stored = yaml.safe_load(paths[0].read_text(encoding="utf-8"))
        # Same evaluator controls as the real run; no semantic contract is added.
        corrected["rq_c1"]["fixtures"] = copy.deepcopy(stored["rq_c1"]["fixtures"])
        gate = gate_draft({"document": corrected}, cve_id=cve, knowledge=knowledge,
                          case_view=view, repo_root=REPO)
        row = {
            "generation": directory.name,
            "raw_envelope_sha256": hashlib.sha256(raw_envelope.encode()).hexdigest(),
            "raw_has_on_extracted": bool(re.search(r"^\s+on:\s*extracted\s*$", raw_yaml, re.MULTILINE)),
            "current_true_when_keys": [repr(k) for k in current["rq_c1"]["contract"]["true_when"]],
            "review_true_when_keys": [repr(k) for k in corrected["rq_c1"]["contract"]["true_when"]],
            "current_schema_errors": validate_draft_schema(current, cve_id=cve),
            "gate_with_key_preserving_loader": gate["verdict"],
            "gate_reasons": gate["reasons"],
        }
        if gate["verdict"] == "passed":
            row["gate_checks"] = gate["checks"]
            row["fixtures"] = gate["fixtures"]
        rows.append(row)
    return {"date": "2026-11-12", "offline_only": True, "api_called": False,
            "binary_executed": False, "runtime_modified": False, "results": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    with patch("socket.socket", side_effect=AssertionError("network forbidden during review")):
        result = reproduce()
    text = json.dumps(result, ensure_ascii=True, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(json.dumps({
        "offline_only": True, "n_saved_drafts": len(result["results"]),
        "raw_on_preserved_by_model": sum(row["raw_has_on_extracted"] for row in result["results"]),
        "passing_after_parser_correction": [row["generation"] for row in result["results"]
                                            if row["gate_with_key_preserving_loader"] == "passed"],
    }, ensure_ascii=True))
