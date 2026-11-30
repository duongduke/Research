"""Offline reproduction: confirmed conclusion and planner stop guard disagree.

Synthetic state/candidate only; no target, model, binary, labels or GT are used.
This does not simulate a successful verifier. It isolates the meaning of an
already accepted impact claim from the guard that decides whether to try one.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "experiments" / "fusion-v2"))

from runtime.coordinator import Coordinator
from rules.conclusion import apply_impact_confirmed


def main():
    inferred = {
        "prediction": "Unknown",
        "reasons": ["synthetic: version and product identity have not been observed"],
        "evidence": {
            "B": None,
            "tier1_identity": {"identified": False},
            "undecided_conditions": ["p_route"],
        },
    }
    candidates = [SimpleNamespace(
        task_id="synthetic-impact", check_id="nuclei_synthetic",
        assertions=["impact_confirmed"],
    )]
    selected = Coordinator._decisive_candidates(candidates, inferred)
    impact = {
        "confirmed": True,
        "claims": ["synthetic-already-accepted-impact"],
        "observations": ["synthetic-observation"],
        "reason": "synthetic accepted CVE-specific effect for this bound target",
    }
    concluded = apply_impact_confirmed(copy.deepcopy(inferred), impact)
    out = {
        "kind": "offline synthetic reproduction, not an assessment result",
        "network_or_binary_or_model_used": False,
        "product_identified_before": False,
        "B_before": None,
        "candidate_assertion": "impact_confirmed",
        "decisive_candidate_count": len(selected),
        "prediction_if_impact_were_accepted": concluded["prediction"],
        "evidence_basis_if_accepted": concluded["evidence"].get("evidence_basis"),
        "mismatch": not selected and concluded["prediction"] == "Applicable",
    }
    if "--out" in sys.argv:
        path = Path(sys.argv[sys.argv.index("--out") + 1])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
