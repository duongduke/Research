"""Conclusion must reuse methods.py — cross-check on the pilot cases."""

from __future__ import annotations

import json

import harness
import methods as v1_methods

from rules import conclusion
from schemas import canonical_json

PILOT = (
    "CVE-2021-41773__weakened_249",
    "CVE-2021-41773__default_249",
    "CVE-2021-41773__fixed_251",
    "CVE-2024-10924__9_1_1_1_2fa_on",
    "CVE-2024-10924__9_1_1_1_2fa_off",
    "CVE-2024-10924__9_1_2_2fa_on_fixed",
    "CVE-2023-23752__4_2_7_default",
    "CVE-2023-23752__4_2_8_default_fixed",
    "CVE-2017-1001000__vuln",
    "CVE-2017-1001000__fixed",
)


def _v1_result(services, case_id):
    case = {c["case_id"]: c for c in services.cases}[case_id]
    view = harness.case_view(case)
    return view, v1_methods.fusion(view, services.ctx)


def test_conclusion_is_the_frozen_v1_module(services):
    assert conclusion.v1_methods is v1_methods
    assert conclusion.v1_methods.__file__.endswith("experiments/methods/methods.py")
    assert conclusion.v1_methods._conclude_level2 is v1_methods._conclude_level2


def test_pure_conclusion_is_byte_identical_to_methods_py_on_pilot(services):
    for case_id in PILOT:
        view, reference = _v1_result(services, case_id)
        evidence = reference["evidence"]
        # rebuild the exact inputs methods.fusion passed to the shared tail
        shared_evidence = {
            key: value for key, value in evidence.items()
            if key not in ("B", "P_i", "b_reasons", "undecided_conditions", "tier4_paths")
        }
        shared_evidence["tier4_paths"] = []
        preds = services.ctx.accepted_predicates(view)
        out = conclusion.conclude(
            view,
            services.ctx,
            preds,
            evidence["B"],
            evidence["tier1_identity"]["identified"],
            evidence["tier2_range"]["reasons"],
            shared_evidence,
            reference["provenance"],
        )
        assert canonical_json(out) == canonical_json(reference), case_id


def test_runtime_prediction_matches_v1_fusion_on_pilot(run_case, services):
    for case_id in PILOT:
        view, reference = _v1_result(services, case_id)
        decision, result, _, _ = run_case(case_id)
        assert decision.prediction == reference["prediction"], case_id
        assert decision.B == (
            "True" if reference["evidence"]["B"] is True
            else "False" if reference["evidence"]["B"] is False
            else "Unknown"
        ), case_id


def test_runtime_uses_shared_tail_not_a_local_rule(monkeypatch, run_case):
    called = {}

    def sentinel(*args, **kwargs):
        called["hit"] = True
        return {
            "prediction": "Unknown",
            "reasons": ["sentinel"],
            "evidence": {"B": "Unknown", "P_i": [], "tier1_identity": {}, "tier2_range": {},
                         "tier3_patch": {}, "tier4_paths": []},
            "provenance": {},
        }

    monkeypatch.setattr(v1_methods, "_conclude_level2", sentinel)
    decision, _, _, _ = run_case("CVE-2021-41773__fixed_251")
    assert called.get("hit") is True
    assert decision.prediction == "Unknown"


def test_decision_contains_no_case_id_or_label(services, run_case):
    decision, _, _, _ = run_case("CVE-2024-10924__9_1_1_1_2fa_on")
    blob = json.dumps(decision.to_dict(), ensure_ascii=False)
    assert "__9_1_1_1_2fa_on" not in blob
    assert "ground_truth" not in blob
    assert "label" not in blob.lower()
