"""Provenance note — the CVE-2020-25213 upload-success witness (D-094).

Historical (D-093 §D3): this module used to carry an env-gated, default-OFF
``FUSION_V2_UPLOAD_SUCCESS_PROFILE`` override.  The verifier merged its
``upload_success_contract()`` result over the check's contract at run time.

**D-094 (ACCEPTED 2026-11-17) supersedes that.**  The tightened witness now lives
in the contract itself — ``config/evidence-contracts-nuclei.json``, check
``nuclei_2020_25213`` (in BOTH ``checks`` and
``probe_additions.CVE-2020-25213``):

* HTTP 200 status line + ``application/json`` content type;
* a **non-empty** ``added`` array (``"added" : [ {``);
* **no** ``errUploadFile`` and **no** ``errPerm``.

There is no second pattern and no environment flag: the contract JSON is the
single source of truth for the witness.  This module therefore keeps only a
provenance note for the run report (``profile_notes``); it defines no profile,
no env gate and no contract override.

Nothing here reads ground truth, a label or a current result.
"""

from __future__ import annotations

from typing import List

__all__ = ["profile_notes", "UPLOAD_SUCCESS_WITNESS_PROVENANCE"]

#: D-094: the witness is applied by the contract JSON, never by an env-gated profile.
UPLOAD_SUCCESS_WITNESS_PROVENANCE = {
    "version": "d094-upload-success-witness-2026-11-17",
    "status": (
        "superseded by D-094: the tightened upload-success witness is applied by "
        "config/evidence-contracts-nuclei.json (nuclei_2020_25213); no runtime profile "
        "and no env flag exist"
    ),
    "check_ids": ["nuclei_2020_25213"],
    "cve_ids": ["CVE-2020-25213"],
    "applied_by": "config/evidence-contracts-nuclei.json",
    "runtime_override": False,
    "observed_non_witness": {
        "response_shape": '{"added":[],"warning":["errUploadFile","poc.txt","errPerm"],"removed":[]}',
        "why_not_a_witness": (
            "an empty `added` list with an errUploadFile/errPerm warning means the upload "
            "was refused; it witnesses endpoint reachability, not that a file was written "
            "(D-093 §D3, D-094)."
        ),
    },
    "note": (
        "the historical stock template and the standalone nuclei_only baseline are "
        "unchanged; only the Fusion v2 conclusion path is tightened by the contract"
    ),
}


def profile_notes() -> List[dict]:
    """Traceable provenance for the run report (no result is changed)."""
    return [dict(UPLOAD_SUCCESS_WITNESS_PROVENANCE, observed_non_witness=dict(
        UPLOAD_SUCCESS_WITNESS_PROVENANCE["observed_non_witness"]))]
