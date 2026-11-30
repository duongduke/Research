#!/usr/bin/env python3
"""score.py — attach the frozen ground-truth labels **after** prediction.

This is deliberately a separate module/step from acquisition and prediction:

1. ``run_recollect.py`` writes ``predictions-recollect-*.json`` first;
2. ``score_recollect.py`` (or ``run_recollect.py --score``) reads that file and
   the frozen ``cases.json`` labels and calls the frozen
   ``experiments/methods/metrics.py::evaluate`` (D-026/D-027 R5 convention:
   unit = case, ``Unknown = U_A + U_N``, ``recall`` keeps ``U_A`` in the
   denominator, ``Unresolved`` excluded).

No label is ever an input to the acquisition or the prediction step; nothing
here can change a prediction.
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FUSION_ROOT = HERE.parents[2]
REPO = FUSION_ROOT.parents[1]
METHODS_DIR = REPO / "experiments" / "methods"
for _path in (REPO, FUSION_ROOT, METHODS_DIR, HERE):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import metrics as metrics_mod  # noqa: E402


class ScoreError(RuntimeError):
    """The prediction file cannot be scored against the frozen labels."""


def score(per_method_predictions: dict, cases: list) -> dict:
    """Confusion + scores per method (frozen metric code, frozen labels)."""
    if not per_method_predictions:
        raise ScoreError("no predictions to score")
    return metrics_mod.evaluate(per_method_predictions, cases)


def case_labels(cases: list) -> dict:
    """case_id -> frozen label (read only in the scoring step)."""
    return {case["case_id"]: case["ground_truth_label"] for case in cases}
