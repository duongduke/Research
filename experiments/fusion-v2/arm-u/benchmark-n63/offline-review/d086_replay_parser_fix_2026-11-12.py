"""D-086 §1 replay: re-read the saved D-085 model answers with the fixed YAML loader.

Offline diagnostic over **saved** model output.  No model call, no socket, no
nuclei binary, no target request.  The D-085 run directory is read-only here: the
original artifacts and their ``SHA256SUMS`` are never rewritten; this script
writes a **new derivative** directory with the recomputed hashes and the gate
result under the current runtime.

What it does per saved generation (``arm-u/benchmark-n63/offline-review/
D085-resmoke-1001000/generations/gen*``):

1. reads the last raw model answer from ``assess-report.json``
   (``draft_research.draft_attempts[-1].raw_text``) — the model's own bytes;
2. parses it through the **production** path
   (``runtime.template_research.parse_drafter_output`` -> the shared
   ``runtime.yaml_safe`` loader, so the key ``on`` stays a string);
3. validates it with ``validate_draft_schema`` (D-086 §2);
4. injects the **stored** D-085 fixture registry (evaluator-side validation
   captures; never target evidence) and runs the unchanged
   ``runtime.template_draft.gate_draft``;
5. recomputes the hashes of the re-serialized draft and records everything.

Attribution correction (D-086 §1): the D-085 README §3.1 said the model wrote
``true: extracted`` instead of ``on: extracted`` for gen7.  The raw answer of
every saved generation contains the literal ``on: extracted``; the *reader* turned
it into the boolean key ``True`` and the *serializer* wrote ``true:``.  The
original D-085 artifact is kept as-is; this file is the corrected record.

Usage (offline):

    python -B arm-u/benchmark-n63/offline-review/d086_replay_parser_fix_2026-11-12.py \
        --out arm-u/benchmark-n63/offline-review/D086-parser-replay-2026-11-12

"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from pathlib import Path
from unittest.mock import patch

FUSION = Path(__file__).resolve().parents[3]
REPO = FUSION.parents[1]
if str(FUSION) not in sys.path:
    sys.path.insert(0, str(FUSION))

import cli  # noqa: E402
from runtime import yaml_safe  # noqa: E402
from runtime.template_draft import gate_draft  # noqa: E402
from runtime.template_research import (  # noqa: E402
    parse_drafter_output,
    validate_draft_schema,
)

D085_RUN = Path(__file__).resolve().parent / "D085-resmoke-1001000"
CVE = "CVE-2017-1001000"
URL = "http://127.0.0.1:8830"

ATTRIBUTION_CORRECTION = {
    "artifact_kept": (
        "offline-review/D085-resmoke-1001000/ (README §3.1, SHA256SUMS, reports): unchanged"
    ),
    "d085_claim": (
        "gen7 gate reason: 'contract.true_when thiếu on — model ghi true: extracted thay vì "
        "on: extracted'"
    ),
    "corrected_claim": (
        "The model wrote the string key: every saved raw answer contains 'on: extracted' "
        "(see raw_has_on_extracted below). PyYAML's YAML-1.1 boolean resolver read the key "
        "`on` as boolean True, and yaml.safe_dump wrote it back as `true:` in the serialized "
        "draft artifact. The defect is in the parser/serializer, not in the model output."
    ),
    "fix": (
        "runtime/yaml_safe.py: isolated SafeLoader copy without the YAML-1.1 boolean tag plus "
        "a narrow ^(?:true|false)$ resolver; used by every draft read/write. No global "
        "resolver was mutated, and no semantic field of the model output was edited."
    ),
    "scope": (
        "Representation only: no contract/match/assertion was filled in, no verdict was "
        "chosen, no gate check was lowered. The saved fixtures are the D-085 evaluator "
        "registry, used for template validation only."
    ),
}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fixture_registry() -> dict:
    path = D085_RUN / "fixture-registry" / "fixture-registry.json"
    return json.loads(path.read_text(encoding="utf-8"))[CVE]


def _raw_answers() -> dict:
    out = {}
    for directory in sorted((D085_RUN / "generations").glob("gen*")):
        if "oldsync" in directory.name:
            continue
        if not list((directory / "drafts").glob("draft-*.yaml")):
            continue
        report = json.loads((directory / "assess-report.json").read_text(encoding="utf-8"))
        research = report.get("draft_research") or {}
        attempts = (research.get("draft_attempts") or research.get("attempts")
                    or (research.get("provenance") or {}).get("attempts") or [])
        out[directory.name] = attempts[-1]["raw_text"]
    return out


def _model_yaml_text(raw: str) -> str:
    """The YAML text inside the model's JSON envelope (fallback: the raw answer)."""
    try:
        envelope = json.loads(raw)
    except (TypeError, ValueError):
        return raw
    if isinstance(envelope, dict):
        value = envelope.get("yaml") or envelope.get("template")
        if isinstance(value, str):
            return value
    return raw


def replay() -> dict:
    services = cli.Services()
    knowledge = services.knowledge.get(CVE)
    case_view = cli._synthetic_case_view(services, CVE, URL)
    registry = _fixture_registry()
    results = []
    for generation, raw in _raw_answers().items():
        row = {
            "generation": generation,
            "raw_sha256": _sha256(raw.encode("utf-8")),
            "raw_has_on_extracted": bool(
                re.search(r"^\s+on:\s*extracted\s*$", _model_yaml_text(raw), re.MULTILINE)
            ),
        }
        try:
            parsed = parse_drafter_output(raw)
        except Exception as exc:  # parse failure is a result, not a crash
            row.update({"parse": f"{type(exc).__name__}: {exc}", "schema_errors": [],
                        "gate_verdict": "pending", "gate_reasons": [str(exc)]})
            results.append(row)
            continue
        document = parsed["document"]
        contract = ((document.get("rq_c1") or {}).get("contract") or {})
        row["parse"] = "drafted"
        row["true_when_keys"] = sorted(str(key) for key in (contract.get("true_when") or {}))
        row["true_when_on"] = (contract.get("true_when") or {}).get("on")
        row["assertion"] = (document.get("rq_c1") or {}).get("assertion")
        row["assertion_kind"] = (document.get("rq_c1") or {}).get("assertion_kind")
        row["match"] = (document.get("rq_c1") or {}).get("match")
        row["schema_errors"] = validate_draft_schema(document, cve_id=CVE)
        # re-serialize with the fixed writer and hash what the run would pin
        serialized = yaml_safe.dump_yaml(document)
        row["reserialized_sha256"] = _sha256(serialized.encode("utf-8"))
        row["reserialized_keeps_string_on"] = '"on":' in serialized and "true:" not in serialized
        with_fixtures = copy.deepcopy(document)
        with_fixtures.setdefault("rq_c1", {})["fixtures"] = copy.deepcopy(registry)
        gate = gate_draft({"document": with_fixtures}, cve_id=CVE, knowledge=knowledge,
                          case_view=case_view, repo_root=REPO)
        row["gate_verdict"] = gate["verdict"]
        row["gate_checks_passed"] = sum(1 for item in gate["checks"] if item["ok"])
        row["gate_checks_total"] = len(gate["checks"])
        row["gate_reasons"] = gate["reasons"]
        row["fixtures"] = gate["fixtures"]
        results.append(row)
    return {
        "date": "2026-11-12",
        "decision": "D-086 §1 (parser) + §2 (grammar/schema) offline replay",
        "offline_only": True,
        "api_called": False,
        "socket_used": False,
        "binary_executed": False,
        "target_contacted": False,
        "d085_run_dir": str(D085_RUN.relative_to(REPO)),
        "d085_run_dir_modified": False,
        "fixture_registry_sha256": _sha256(
            (D085_RUN / "fixture-registry" / "fixture-registry.json").read_bytes()
        ),
        "attribution_correction": ATTRIBUTION_CORRECTION,
        "summary": {
            "n_saved_drafts": len(results),
            "raw_on_preserved_by_model": sum(row["raw_has_on_extracted"] for row in results),
            "gate_passed": [row["generation"] for row in results
                            if row["gate_verdict"] == "passed"],
        },
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=None,
                        help="output directory for the derivative JSON")
    args = parser.parse_args()
    with patch("socket.socket", side_effect=AssertionError("network forbidden in this replay")):
        result = replay()
    text = json.dumps(result, ensure_ascii=True, indent=2) + "\n"
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        target = args.out / "parser-replay.json"
        target.write_text(text, encoding="utf-8")
        print(json.dumps({"written": str(target), **result["summary"]}, ensure_ascii=True))
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
