"""Phase 3: shared conditions with different remaining conditions per path."""

from __future__ import annotations

from rules import conclusion


def _preds(knowledge, **values):
    preds = {}
    for cond in knowledge.conditions:
        preds[cond] = {"value": values.get(cond, "Unknown"), "probe_id": None,
                       "why": "test", "kind": knowledge.conditions[cond].get("kind")}
    return preds


def test_6340_shared_conditions_per_path_p_i(services):
    case_id = "CVE-2019-6340__rest_on_869"
    assessment_id = services.bridge.assessment_id(case_id)
    knowledge = services.knowledge.get("CVE-2019-6340")
    case = services.replay.case_for(assessment_id)

    # path_rest is blocked by its own condition; path_jsonapi stays open.
    preds = _preds(
        knowledge,
        p_rest_module_on="False",
        p_jsonapi_route_on="True",
        p_link_field_fixture="True",
        p_auth_content_creation="True",
    )
    result = conclusion.conclude(
        case, services.ctx, preds, B=True, product_identified=True,
        b_reasons=["test build"], evidence={}, prov={},
    )
    paths = {path["path_id"]: path for path in result["evidence"]["P_i"]}
    assert paths["path_rest"]["P_i"] == "False"
    assert paths["path_jsonapi"]["P_i"] == "True"
    assert result["prediction"] == "Applicable"
    # both paths reference the same two shared conditions
    for path_id in ("path_rest", "path_jsonapi"):
        conditions = {item["condition"]: item["value"] for item in paths[path_id]["conditions"]}
        assert conditions["p_link_field_fixture"] == "True"
        assert conditions["p_auth_content_creation"] == "True"
    # the blocked path does not alter the open path
    assert paths["path_rest"]["conditions"] != paths["path_jsonapi"]["conditions"]

    # now both paths are blocked -> branch b (all paths False)
    preds_both = _preds(
        knowledge,
        p_rest_module_on="False",
        p_jsonapi_route_on="False",
        p_link_field_fixture="True",
        p_auth_content_creation="True",
    )
    result_both = conclusion.conclude(
        case, services.ctx, preds_both, B=True, product_identified=True,
        b_reasons=["test build"], evidence={}, prov={},
    )
    paths_both = {path["path_id"]: path["P_i"] for path in result_both["evidence"]["P_i"]}
    assert paths_both == {"path_rest": "False", "path_jsonapi": "False"}
    assert result_both["prediction"] == "Not Applicable"
