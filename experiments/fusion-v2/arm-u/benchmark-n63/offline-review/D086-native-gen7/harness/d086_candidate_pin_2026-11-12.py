#!/usr/bin/env python3
"""D-086 §4 — rebuild the pinned candidate from the SAVED raw gen7 model output.

This is **not** a new generation and not a yield measurement.  It re-reads the
model's own bytes that were saved in the D-085 run directory, parses them through
the production path (``runtime.template_research.parse_drafter_output`` →
``runtime.yaml_safe`` loader, D-086 §1), validates them (D-086 §2), and writes the
two artifacts the native diagnostic pins:

* ``draft-CVE-2017-1001000.yaml`` — the full draft (``id``/``info``/``http``/``rq_c1``),
  exactly the re-serialized model document; its sha256 must be the D-086 value
  ``d4534b26721db9c9e6e01b8828541e5187f4c94c1fc52f8c8ee4366981900bee``.
* ``template-CVE-2017-1001000.yaml`` — the nuclei projection (``id``/``info``/``http``
  only) produced by the production ``nuclei_template_projection``; its sha256 is
  computed here and pinned in ``candidate-pin.json``.

No semantic field is edited: ``on``/``match``/``assertion``/``contract`` are the
model's.  The only thing that changes vs the D-085 artifact is the reader/writer
(the key ``on`` stays a string instead of being read as boolean ``True``).

Offline only: no socket, no model call, no binary.

Usage:
    python3 d086_candidate_pin_2026-11-12.py \
        --assess-report <...>/D085-resmoke-1001000/generations/gen7/assess-report.json \
        --out <...>/D086-native-gen7/candidate [--write]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
FUSION = HERE.parents[5]  # .../experiments/fusion-v2
if str(FUSION) not in sys.path:
    sys.path.insert(0, str(FUSION))

from runtime import yaml_safe  # noqa: E402
from runtime.template_research import (  # noqa: E402
    nuclei_template_projection,
    parse_drafter_output,
    validate_draft_schema,
)

CVE = "CVE-2017-1001000"
RAW_SHA_PIN = "4b6fa0d126ed4a77728d18e92e9338fc2344ce8e08d8dc407bbef26e5a8c764c"
DRAFT_SHA_PIN = "d4534b26721db9c9e6e01b8828541e5187f4c94c1fc52f8c8ee4366981900bee"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build(assess_report: Path) -> dict:
    report = json.loads(assess_report.read_text(encoding="utf-8"))
    research = report.get("draft_research") or {}
    attempts = (research.get("draft_attempts") or research.get("attempts")
                or (research.get("provenance") or {}).get("attempts") or [])
    if not attempts:
        raise SystemExit(f"no saved draft attempt in {assess_report}")
    raw = attempts[-1]["raw_text"]
    raw_sha = sha256(raw.encode("utf-8"))
    if raw_sha != RAW_SHA_PIN:
        raise SystemExit(f"raw envelope sha {raw_sha} != generation provenance pin {RAW_SHA_PIN}")

    parsed = parse_drafter_output(raw)
    document = parsed["document"]
    schema_errors = validate_draft_schema(document, cve_id=CVE)
    if schema_errors:
        raise SystemExit(f"schema errors on the saved model document: {schema_errors}")

    draft_text = yaml_safe.dump_yaml(document)
    draft_sha = sha256(draft_text.encode("utf-8"))
    if draft_sha != DRAFT_SHA_PIN:
        raise SystemExit(
            f"re-serialized draft sha {draft_sha} != D-086 replay pin {DRAFT_SHA_PIN}"
        )
    projection_text = nuclei_template_projection(document)
    projection_sha = sha256(projection_text.encode("utf-8"))

    rq = document.get("rq_c1") or {}
    contract = rq.get("contract") or {}
    true_when = contract.get("true_when") or {}
    return {
        "cve_id": CVE,
        "generation_provenance": {
            "assess_report": str(assess_report),
            "gen": str(assess_report.parent.name),
            "run_id": report.get("run_id"),
            "model": research.get("model"),
            "provider": research.get("provider"),
            "not_a_real_model": research.get("not_a_real_model"),
            "raw_envelope_sha256": raw_sha,
            "raw_envelope_sha256_matches_pin": True,
            "attempts_saved": len(attempts),
            "note": ("saved D-085 model output re-processed after the D-086 parser fix; "
                     "this is NOT a new generation"),
        },
        "draft": {
            "path": None,
            "sha256": draft_sha,
            "matches_d086_replay_pin": True,
            "bytes": len(draft_text.encode("utf-8")),
            "text": draft_text,
        },
        "projection": {
            "path": None,
            "sha256": projection_sha,
            "bytes": len(projection_text.encode("utf-8")),
            "text": projection_text,
            "template_id": str(document.get("id") or ""),
        },
        "contract": {
            "true_when_keys": sorted(str(key) for key in true_when),
            "true_when_on": true_when.get("on"),
            "true_when_pattern": true_when.get("pattern"),
            "ambiguity_when_on": (contract.get("ambiguity_when") or {}).get("on"),
            "check_id": rq.get("check_id"),
            "assertion": rq.get("assertion"),
            "assertion_kind": rq.get("assertion_kind"),
            "match": rq.get("match"),
            "schema_errors": schema_errors,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--assess-report", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--write", action="store_true",
                        help="write the two YAML artifacts (default: verify against existing)")
    args = parser.parse_args()

    result = build(args.assess_report)
    draft_name = f"draft-{CVE}.yaml"
    projection_name = f"template-{CVE}.yaml"
    draft_path = args.out / draft_name
    projection_path = args.out / projection_name
    result["draft"]["path"] = str(draft_path)
    result["projection"]["path"] = str(projection_path)

    if args.write:
        args.out.mkdir(parents=True, exist_ok=True)
        draft_path.write_bytes(result["draft"]["text"].encode("utf-8"))
        projection_path.write_bytes(result["projection"]["text"].encode("utf-8"))
    else:
        for path, expected in ((draft_path, result["draft"]["sha256"]),
                               (projection_path, result["projection"]["sha256"])):
            if not path.is_file():
                raise SystemExit(f"pinned artifact missing: {path}")
            actual = sha256(path.read_bytes())
            if actual != expected:
                raise SystemExit(f"pinned artifact {path} sha {actual} != reproduced {expected}")

    pin = {
        "decision": "D-086 §4 native diagnostic — pinned candidate (same artifact for both targets)",
        "cve_id": CVE,
        "scripted_diagnostic": True,
        "new_generation": False,
        "model_called": False,
        "hand_written_draft": False,
        **result,
    }
    pin.pop("draft", None)
    pin.pop("projection", None)
    pin["draft"] = {key: value for key, value in result["draft"].items() if key != "text"}
    pin["projection"] = {key: value for key, value in result["projection"].items() if key != "text"}
    (args.out / "candidate-pin.json").write_text(
        json.dumps(pin, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps({
        "draft_sha256": pin["draft"]["sha256"],
        "projection_sha256": pin["projection"]["sha256"],
        "raw_sha256": pin["generation_provenance"]["raw_envelope_sha256"],
        "true_when_on": pin["contract"]["true_when_on"],
        "template_id": pin["projection"]["template_id"],
        "check_id": pin["contract"]["check_id"],
    }, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
