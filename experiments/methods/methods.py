"""methods.py — the evaluation methods for RQ-C1 (D-046 final set = 6 methods).

Implements the frozen rules of `notes/fusion-design-2026-10-10.md` §3–§4 (D-026 +
R1/R2 amendment D-027) against the frozen collector/mapping
`notes/collector-mapping-30cve.md` (D-030 as amended through the 2026-10-17 top-up;
32 blocks, D-037 freeze pending) and the frozen snapshot cohorts
`data/public-snapshot/` (D-026, 2026-10-11) + `data/public-snapshot-2026-10-17/`
(D-035, 2 top-up CVE IDs).  Each `snapshot` entry carries `_cohort_dir`, so evidence
provenance points at the cohort that actually holds the artifact.

Method set (D-044/D-045 step 1 + the D-046 advisory split + D-044 steps 2–3)
--------------------------------------------------------------------------
Level 1 — "version ∈ affected range" only (no E6, no precondition reasoning):
cpe_only            E1 from `cpe.json` (product-filtered) + E5
advisory_only       E1 from the **folded** range (advisory primary, NVD CNA
                    `affected[]` fallback) + E5.  **Pure range matching, symmetric
                    with `cpe_only`** — it does not abstain on named preconditions
                    and has no E4 patch tier (D-046).
patch_only          E1 from the **fix-commit → release** mapping
                    (`data/patch_ranges.json`, D-044 step 2) + E5.  Upper bound
                    only ("versions < fixed_release"); a CVE whose fix commit or
                    release could not be traced from public sources is **Unknown**
                    (missing data, never "outside the range").

Level 2 — `B ∧ P_i` (version + observed preconditions):
advisory_observed   E1 from the folded range + E3 + E5 + E6; `B` from the folded
                    range **only** (`= fusion minus CPE minus patch`, D-046)
fusion              E1–E6, tiered, canonical B / P_i conclusion; tier-2 range
                    channels = folded advisory + **patch** + cpe
                    (precedence: advisory > patch > cpe, D-044 step 2)

Scanner baseline (real tool, not a B/P_i method — D-044 step 3 / D-046)
nuclei_only         ProjectDiscovery nuclei, one public detection template per CVE
                    (`experiments/methods/data/nuclei_scan.json`, frozen + hash-pinned).
                    Rule: **matched -> Applicable; anything else -> Unknown**.  A CVE with
                    no template, a template that is exploit-shaped and therefore not run
                    under the no-exploitation boundary, and a clean non-match all yield
                    `Unknown` — the scanner's silence is never read as "not applicable".

Removed by D-044 (do not reintroduce): `http_version_only` (a code duplicate of
`cpe_only` — both called ``_level1(source="cpe")``) and `nvd_only` (read the NVD
`configurations` CPE tree, i.e. the same literals as `cpe.json`; NVD is an
aggregator, so its CNA `affected[]` now folds into the advisory channel, D-044/D-045).

Hard rules enforced in this module
----------------------------------
* **G7 runtime gate** — only `validation.status == "verified"` probes may produce
  True/False or an E5 value.  `pending` / `needs_control` -> Unknown, regardless of
  any recorded response.
* **Source isolation** — each method reads only its own sources.  `cpe_only` never
  reads the advisory or the NVD `affected[]`; `advisory_only`/`advisory_observed`
  never borrow a CPE range (their fallback is the *NVD CNA statement*, not the NVD
  `configurations` CPE tree, which is the machine-matching channel `cpe_only` and
  `fusion` own).
* **Fold semantics (D-045 DD-1)** — the advisory channel uses the advisory
  normalised range as primary; only when that is null/empty does it fall back to
  NVD `affected[]`.  `affected[]` entries that are `n/a`, free-text (no
  `versionType`/`lessThan*`) or carry a non-numeric bound are **ignored** (recorded,
  never guessed); `changes[]` is fixed-version provenance only, never a range.  If
  both sources exist and disagree on the observed version, advisory wins (D-019)
  and the disagreement is recorded in `evidence`/`provenance`.
* **Level-1 symmetry (D-046)** — `cpe_only`, `advisory_only` and `patch_only` share
  one matching helper: same guard order (product identity → range present → version
  present → match), same missing-data semantics, same reason shapes.  They differ
  **only** in the range source.
* **B / P_i separation** — `B` (build affected) is computed from
  product/version/range/patch; `P_i` is the all-of of `kind: precondition`
  conditions of impact path *i*.  A blocked path (Not Applicable branch b) does
  **not** require `B = True`.  `advisory_observed` and `fusion` share one tier-4 +
  conclusion implementation, so they cannot drift apart.
* **E4 first (fusion only)** — in `fusion`, a verified target↔patched-build linkage
  (`Context.patch_linkage`) is evaluated *before* the version/range tiers and
  establishes `B = False` (branch a) on its own, even when the version is hidden or a
  source has no range for the product.  E4 is patch evidence, so the level-1
  baselines and `advisory_observed` do **not** use it (D-046).
* **Empty range is missing data, not a negative** — a source whose range list is empty
  after the product filter yields `Unknown`; `versioncmp.match_ranges(v, [])` returns
  `False`, so `fusion` guards the call (2026-10-15 review findings 2/3).
* **Patch source (D-044 step 2)** — `patch_only`/`fusion` read the frozen
  `data/patch_ranges.json`, never a live git/SVN call.  A CVE whose `status` is not
  `resolved` (no public fix commit, or no traced release) yields `Unknown`; an empty
  patch range is never "outside the range".  The patch range is **upper bound only**
  (`< fixed_release`), so it never claims a lower bound the trace does not establish.
  D-048 added `provenance_kind` to the frozen input (`advisory_named` = the commit
  came from the advisory/NVD reference, `release_diff_located` = the commit was
  located by diffing the fixed release against the previous one in the official
  public repository); it is carried through the provenance/evidence blocks and does
  **not** change the rule or the precedence.
* **No ground truth** — no function here accepts a case label; the case view is
  asserted to be label-free (see `_assert_label_free`).
* **Scanner silence is not a safe verdict (D-046 `nuclei_only`)** — a nuclei non-match,
  a CVE with no public template, and a template withheld for safety all map to
  `Unknown`; `nuclei_only` can only ever emit `Applicable` or `Unknown`.  The scan
  input records *why* there is no match (`scan_status`) so the abstention is auditable.

Every method returns a dict:
``{case_id, cve_id, method, prediction, reasons[], evidence{}, provenance{}}``
where ``prediction`` ∈ {"Applicable", "Not Applicable", "Unknown"}.
"""

from __future__ import annotations

import re

import versioncmp

APPLICABLE = "Applicable"
NOT_APPLICABLE = "Not Applicable"
UNKNOWN = "Unknown"

METHODS = ("cpe_only", "advisory_only", "patch_only", "advisory_observed", "fusion", "nuclei_only")

FORBIDDEN_CASE_KEYS = ("ground_truth_label", "label", "label_branch", "label_source")

# --------------------------------------------------------------------------- #
# nuclei_only input versions (D-044 step 3 -> V10; D-049 -> V11; D-050 -> V12)
# --------------------------------------------------------------------------- #
#: ``v10`` = detection-only public templates (no-exploitation boundary).
#: ``v11`` = V10 extended with the 12 exploit-shaped templates run against the project's own
#: disposable loopback lab (D-049, level 3 / max-capability measurement).
#: ``v12`` = V11 with exactly 11 records re-scanned after restoring the case's declared
#: deployment state (D-050).  Same rule, same pins, same templates; measurement correction,
#: not an engine ceiling and not a new method.
NUCLEI_SCAN_VERSIONS = ("v10", "v11", "v12")
NUCLEI_SCAN_FILES = {"v10": "nuclei_scan.json", "v11": "nuclei_scan_v11.json",
                     "v12": "nuclei_scan_v12.json"}
NUCLEI_SCAN_VERSION_ENV = "RQ_C1_NUCLEI_SCAN_VERSION"
DEFAULT_NUCLEI_SCAN_VERSION = "v10"


def nuclei_scan_version(version: str = None) -> str:
    """Resolve the ``nuclei_only`` input version (explicit > env > default ``v10``).

    Defaulting to ``v10`` keeps ``output/benchmark-v10`` reproducible with the same
    command; V11/V12 are opt-in via ``--scan-version v11|v12`` or
    ``RQ_C1_NUCLEI_SCAN_VERSION=v11|v12``.
    """
    import os

    resolved = version or os.environ.get(NUCLEI_SCAN_VERSION_ENV) or DEFAULT_NUCLEI_SCAN_VERSION
    resolved = str(resolved).strip().lower()
    if resolved not in NUCLEI_SCAN_VERSIONS:
        raise ValueError(f"unknown nuclei scan version {version!r}; expected one of {NUCLEI_SCAN_VERSIONS}")
    return resolved


def nuclei_scan_filename(version: str = None) -> str:
    """File name of the frozen ``nuclei_only`` input for ``version``."""
    return NUCLEI_SCAN_FILES[nuclei_scan_version(version)]

IDENTITY_CONDITION_RE = re.compile(r"^p_(version_observed|product_)")
PATCH_CONDITION_RE = re.compile(r"(patched|backport|_fix)", re.I)
_VERSION_DIGIT_RE = re.compile(r"\d")


def _assert_label_free(case: dict) -> None:
    leaked = [k for k in FORBIDDEN_CASE_KEYS if k in case]
    if leaked:
        raise AssertionError(f"label isolation violated: case view carries {leaked}")


def _is_numeric_version(token) -> bool:
    """True when a CNA bound token can be parsed as a version (contains a digit).

    ``"unspecified"`` / ``"n/a"`` / free-text sentences are not version tokens;
    treating them as a bound would silently fabricate a lower bound (e.g.
    CVE-2018-7602's ``{"version": "unspecified", "lessThan": "7.59"}``).
    """
    return bool(token) and bool(_VERSION_DIGIT_RE.search(str(token)))


def _cna_version_entries(versions: list) -> tuple:
    """Normalise CNA ``affectedData[].versions[]`` -> ``(ranges, structured, ignored, changes)``.

    Mirrors the ``build_inputs.cna_affected_from_json`` precedent (the advisory JSON
    branch): only ``status == "affected"`` entries with an explicit ``versionType``
    and a ``lessThan``/``lessThanOrEqual`` bound contribute; ``version`` is the
    inclusive lower bound (the CVE 5.x ``"0"`` convention is kept verbatim rather
    than inferred).  An entry whose bound is not a numeric version token is
    **ignored** (recorded), never guessed.  ``changes[]`` is fixed-version
    provenance only and never contributes a range.
    """
    ranges, structured, ignored, changes = [], [], [], []
    for v in versions or []:
        status = v.get("status")
        vtype = v.get("versionType")
        for ch in v.get("changes") or []:
            changes.append({"at": ch.get("at"), "status": ch.get("status"), "literal": v})
        if status != "affected":
            ignored.append({"literal": v, "reason": f"status={status!r} is not 'affected'"})
            continue
        lower = v.get("version")
        if lower in (None, "", "*"):
            lower = None
        elif not _is_numeric_version(lower):
            ignored.append({"literal": v, "reason": "lower bound is not a numeric version token"})
            continue
        if v.get("lessThanOrEqual") is not None:
            bound, op = v["lessThanOrEqual"], "end_including"
        elif v.get("lessThan") is not None:
            bound, op = v["lessThan"], "end_excluding"
        else:
            bound, op = None, None
        if bound is not None:
            if not _is_numeric_version(bound):
                ignored.append({"literal": v, "reason": "upper bound is not a numeric version token"})
                continue
            rng = {} if lower is None else {"start_including": str(lower)}
            rng[op] = str(bound)
            ranges.append(rng)
            structured.append({"literal": v, "range": rng, "lower_bound": lower, "upper_bound": str(bound),
                               "upper_op": op, "version_type": vtype})
            continue
        if vtype is None:
            ignored.append({"literal": v, "reason": "free text: no versionType and no lessThan*"})
            continue
        rng = {"eq": str(lower)}
        ranges.append(rng)
        structured.append({"literal": v, "range": rng, "lower_bound": lower, "upper_op": "eq",
                           "version_type": vtype})
    return ranges, structured, ignored, changes


# --------------------------------------------------------------------------- #
# Context: read-only accessor over the frozen inputs.
# --------------------------------------------------------------------------- #
class Context:
    """Accessors over (mapping, snapshot, advisory_ranges, observations, patch_ranges).

    ``snapshot`` = ``{cve_id: {"cpe": <cpe.json dict>, "nvd": <nvd.json dict>}}``
    ``observations`` = ``{case_id: {"observations": [...], "unobserved": [...]}}``
    ``patch_ranges`` = ``{cve_id: <patch_ranges.json entry>}`` (D-044 step 2)
    ``nuclei_scan`` = the frozen ``nuclei_scan.json`` document (D-044 step 3); only
    ``nuclei_only`` reads it.  ``None`` means "no scan input" -> every case Unknown.
    ``nuclei_scan_version`` names which frozen input that document came from
    (``v10`` = detection-only, ``v11`` = detection + exploit templates, D-049).
    """

    def __init__(self, mapping: dict, snapshot: dict, advisory_ranges: dict, observations: dict, cases_meta: dict,
                 patch_ranges: dict = None, nuclei_scan: dict = None,
                 nuclei_scan_version: str = DEFAULT_NUCLEI_SCAN_VERSION):
        self.mapping = mapping
        self.snapshot = snapshot
        self.advisory_ranges = advisory_ranges
        self.observations = observations
        self.cases_meta = cases_meta
        self.patch_ranges = patch_ranges or {}
        self.nuclei_scan = nuclei_scan or {}
        self.nuclei_scan_version = nuclei_scan_version

    # -- reference data ---------------------------------------------------- #
    def ref(self, cve_id: str) -> dict:
        return (self.mapping.get(cve_id) or {}).get("reference", {}) or {}

    def conditions(self, cve_id: str) -> dict:
        return self.ref(cve_id).get("conditions") or {}

    def paths(self, cve_id: str) -> list:
        return self.ref(cve_id).get("paths") or []

    def probes(self, cve_id: str) -> list:
        return ((self.mapping.get(cve_id) or {}).get("method", {}) or {}).get("probes") or []

    def decision_inputs(self, cve_id: str) -> list:
        return ((self.mapping.get(cve_id) or {}).get("method", {}) or {}).get("decision_inputs") or []

    # -- range sources ----------------------------------------------------- #
    def _cohort(self, cve_id: str) -> str:
        """Snapshot cohort root of ``cve_id`` (2026-10-11 or the 2026-10-17 top-up)."""
        return ((self.snapshot.get(cve_id) or {}).get("_cohort_dir")) or "data/public-snapshot"

    def _cpe_entries(self, cve_id: str) -> list:
        return ((self.snapshot.get(cve_id) or {}).get("cpe") or {}).get("cpe_match") or []

    @staticmethod
    def _product_filter(entries: list, product_keys: list) -> list:
        """Keep only vulnerable CPE entries scoped to the case product (G-ruling B9)."""
        keep = []
        for e in entries:
            if e.get("vulnerable") is False:
                continue
            name = e.get("cpeName") or e.get("criteria") or ""
            parts = name.split(":")
            key = f"{parts[3]}:{parts[4]}" if len(parts) > 4 else ""
            if key in product_keys:
                keep.append(e)
        return keep

    def cpe_ranges(self, cve_id: str, product_keys: list) -> dict:
        entries = self._product_filter(self._cpe_entries(cve_id), product_keys)
        return {
            "source": "cpe",
            "artifact": f"{self._cohort(cve_id)}/{cve_id}/cpe.json",
            "entries": entries,
            "ranges": [versioncmp.normalise_cpe_entry(e) for e in entries],
        }

    def advisory_entry(self, cve_id: str) -> dict:
        return (self.advisory_ranges.get(cve_id) or {}) if self.advisory_ranges else {}

    def nvd_cna_affected(self, cve_id: str) -> list:
        """Raw NVD CNA `affected[]` statements (D-044/D-045 provenance + fold input).

        NVD 2.0 shape: ``cve.affected[]`` (a LIST of ``{source, affectedData[]}``)
        where each ``affectedData`` entry carries ``vendor``/``product`` and
        ``versions[]`` of ``{version, lessThan|lessThanOrEqual, versionType, status,
        changes[]}``.
        """
        nvd = (self.snapshot.get(cve_id) or {}).get("nvd") or {}
        out = []
        for vuln in nvd.get("vulnerabilities") or []:
            for aff in vuln.get("cve", {}).get("affected") or []:
                out.append({"source": aff.get("source"), "affectedData": aff.get("affectedData")})
        return out

    def nvd_affected_ranges(self, cve_id: str) -> dict:
        """Structured NVD CNA `affected[]` ranges (the DD-1 fallback, never a CPE read).

        Only ``status == "affected"`` entries with an explicit ``versionType`` and a
        ``lessThan``/``lessThanOrEqual`` bound contribute (mirrors the
        ``build_inputs.cna_affected_from_json`` precedent).  ``n/a``, free-text and
        non-numeric bounds are ignored and recorded — a range is never guessed.
        ``changes[]`` is recorded as fixed-version provenance only.
        """
        ranges, entries, ignored, changes = [], [], [], []
        for aff in self.nvd_cna_affected(cve_id):
            for ad in aff.get("affectedData") or []:
                r, s, ig, ch = _cna_version_entries(ad.get("versions"))
                where = {"source": aff.get("source"), "vendor": ad.get("vendor"), "product": ad.get("product")}
                ranges.extend(r)
                entries.extend({**where, **item} for item in s)
                ignored.extend({**where, **item} for item in ig)
                changes.extend({**where, **item} for item in ch)
        return {
            "source": "nvd_cna_affected",
            "artifact": f"{self._cohort(cve_id)}/{cve_id}/nvd.json",
            "ranges": ranges,
            "entries": entries,
            "ignored": ignored,
            "changes": changes,
        }

    def advisory_folded(self, cve_id: str) -> dict:
        """DD-1 folded range source: **advisory primary, NVD `affected[]` fallback**.

        ``source`` ∈ {"advisory", "nvd_affected", None}.  ``source=None`` (with an
        empty ``ranges`` list) means *no machine-readable range at all* — missing
        data, which must never be turned into "outside the range".
        """
        adv = self.advisory_entry(cve_id)
        adv_ranges = list(adv.get("ranges") or [])
        affected = self.nvd_affected_ranges(cve_id)
        if adv_ranges:
            source, ranges, artifact = "advisory", adv_ranges, adv.get("artifact")
        elif affected["ranges"]:
            source, ranges, artifact = "nvd_affected", affected["ranges"], affected["artifact"]
        else:
            source, ranges, artifact = None, [], None
        return {
            "source": source,
            "ranges": ranges,
            "artifact": artifact,
            "fallback_used": source == "nvd_affected",
            "advisory": {k: adv.get(k) for k in ("artifact", "ranges", "extraction_kind", "null_reason", "scope_note", "quotes")},
            "affected": affected,
        }

    # -- patch source (D-044 step 2) --------------------------------------- #
    def patch_entry(self, cve_id: str) -> dict:
        """The frozen fix-commit → release record of ``cve_id`` (``patch_ranges.json``)."""
        return (self.patch_ranges.get(cve_id) or {}) if self.patch_ranges else {}

    def patch_ranges_for(self, cve_id: str) -> dict:
        """Effective patch range: only a `resolved` trace with a non-empty range list.

        ``status != "resolved"`` (no public fix commit, or no traced release) and an
        empty range list both mean **missing data** — ``ranges`` is emptied and the
        caller must return `Unknown`, never "outside the range".  The ranges are
        upper-bound only (``< fixed_release``), optionally line-scoped where the fix
        was released per line.
        """
        entry = self.patch_entry(cve_id)
        resolved = entry.get("status") == "resolved"
        return {
            "status": entry.get("status"),
            "null_reason": entry.get("null_reason"),
            "ranges": list(entry.get("ranges") or []) if resolved else [],
            "provenance_kind": entry.get("provenance_kind"),
            "fix_commit": entry.get("fix_commit"),
            "fix_commits": entry.get("fix_commits"),
            "fix_commit_source": entry.get("fix_commit_source"),
            "fixed_release": entry.get("fixed_release"),
            "trace_method": entry.get("trace_method"),
            "scope_note": entry.get("scope_note"),
            "artifact": entry.get("artifact") or f"experiments/methods/data/patch_ranges.json#{cve_id}",
        }

    @staticmethod
    def fold_disagreement(version: str, folded: dict):
        """Record an advisory↔`affected[]` disagreement on the observed version.

        Both sources present and decidable but different -> advisory wins (D-019
        precedence + D-045 DD-1); the fallback never overrides a present advisory
        range.  Returns ``None`` when there is nothing to record.
        """
        adv_ranges = list((folded.get("advisory") or {}).get("ranges") or [])
        aff_ranges = list((folded.get("affected") or {}).get("ranges") or [])
        if not adv_ranges or not aff_ranges:
            return None
        adv_v = versioncmp.match_ranges(version, adv_ranges)[0]
        aff_v = versioncmp.match_ranges(version, aff_ranges)[0]
        if adv_v is None or aff_v is None or adv_v == aff_v:
            return None
        return {
            "version": version,
            "advisory": adv_v,
            "nvd_affected": aff_v,
            "resolution": "advisory wins (D-019 precedence); the fallback does not override a present advisory range",
        }

    def nvd_metadata(self, cve_id: str) -> dict:
        """E2 only: CVSS/CWE metadata (never changes an Applicable/Not conclusion)."""
        nvd = (self.snapshot.get(cve_id) or {}).get("nvd") or {}
        out = {"cvss": [], "cwe": []}
        for vuln in nvd.get("vulnerabilities") or []:
            cve = vuln.get("cve", {})
            for key, metrics in (cve.get("metrics") or {}).items():
                for m in metrics:
                    data = m.get("cvssData") or {}
                    out["cvss"].append({"source": m.get("source"), "type": m.get("type"), "metric": key, "base": data.get("baseScore"), "severity": data.get("baseSeverity")})
            for w in cve.get("weaknesses") or []:
                for d in w.get("description") or []:
                    out["cwe"].append({"source": w.get("source"), "value": d.get("value")})
        return out

    # -- observations ------------------------------------------------------ #
    def case_observations(self, case: dict) -> dict:
        return self.observations.get(case["case_id"]) or {"observations": [], "unobserved": []}

    def accepted_predicates(self, case: dict) -> dict:
        """condition_id -> {"value": "True"|"False"|"Unknown", "probe_id", "why"}.

        G7 gate: a predicate is only True/False when the probe that carries it is
        ``validation.status == verified``; otherwise Unknown (no True/False, no E5).
        """
        cve_id = case["cve_id"]
        probes = {p.get("id"): p for p in self.probes(cve_id)}
        out = {}
        for obs in self.case_observations(case)["observations"]:
            probe = probes.get(obs["probe_id"])
            if probe is None:
                continue
            cond = obs["condition_id"]
            status = (probe.get("validation") or {}).get("status")
            if status != "verified":
                out[cond] = {"value": UNKNOWN, "probe_id": obs["probe_id"], "why": f"G7 gate: probe status={status!r} is not verified"}
                continue
            value = obs.get("predicate_value")
            if value is None:
                out[cond] = {"value": UNKNOWN, "probe_id": obs["probe_id"], "why": "verified probe carries no decidable predicate value"}
            else:
                out[cond] = {"value": "True" if value else "False", "probe_id": obs["probe_id"], "why": obs.get("predicate_reason", "")}
        for obs in self.case_observations(case)["unobserved"]:
            cond = obs["condition_id"]
            status = obs.get("validation_status")
            out.setdefault(
                cond,
                {"value": UNKNOWN, "probe_id": obs["probe_id"], "why": f"G7 gate: probe status={status!r} -> Unknown (no accepted capture)"},
            )
        for cond in self.conditions(cve_id):
            out.setdefault(cond, {"value": UNKNOWN, "probe_id": None, "why": "no probe for this condition (observable=false or not evaluated)"})
        return out

    # -- scanner input (D-044 step 3) -------------------------------------- #
    def nuclei_case(self, case_id: str) -> dict:
        """The frozen nuclei result of ``case_id`` (``{}`` when the input has no entry)."""
        return ((self.nuclei_scan.get("cases") or {}).get(case_id)) or {}

    def nuclei_scanner_meta(self) -> dict:
        """Scanner provenance block of the frozen scan input (version, template commit)."""
        return dict(self.nuclei_scan.get("scanner") or {})

    def e5(self, case: dict) -> dict:
        """E5: product/version inferred from accepted HTTP evidence only."""
        cve_id = case["cve_id"]
        identity_conds = {c for c in self.conditions(cve_id) if IDENTITY_CONDITION_RE.match(c)}
        observations = []
        for obs in self.case_observations(case)["observations"]:
            if obs["condition_id"] not in identity_conds:
                continue
            probe = next((p for p in self.probes(cve_id) if p.get("id") == obs["probe_id"]), None)
            status = ((probe or {}).get("validation") or {}).get("status")
            if status != "verified":
                continue
            observations.append(obs)
        tokens = [t.lower() for t in (case.get("identity_tokens") or [])]
        family = (case.get("identity_family") or "").lower()
        identified = False
        identity_text = None
        for obs in observations:
            text = (obs.get("identity_text") or "").lower()
            if not tokens:
                # no declared identity tokens for this case product -> cannot claim identification
                continue
            if not any(t in text for t in tokens):
                continue
            if family and not re.search(rf"(^|\D){re.escape(family)}(\.|\D|$)", text):
                continue
            identified = True
            identity_text = obs.get("identity_text")
            if obs.get("version"):
                return {
                    "identified": True,
                    "identity_text": identity_text,
                    "version": obs["version"],
                    "version_status": obs.get("version_status", "observed"),
                    "observations": observations,
                }
        version = None
        version_status = "not_observed"
        for obs in observations:
            if obs.get("version"):
                version = obs["version"]
                version_status = obs.get("version_status", "observed")
        if not observations:
            version_status = "no_capture"
        return {
            "identified": identified,
            "identity_text": identity_text,
            "version": version if version_status == "observed" else None,
            "version_status": version_status,
            "observations": observations,
        }

    def patch_linkage(self, case: dict) -> dict:
        """E4: accepted evidence that the *target* runs a patched build.

        Requires a build-kind patch condition with a verified probe whose value is
        True (a linked, verified patch signal).  A distro fix that is not linked to
        the observed target does **not** count (R2 / fusion-design §4 tier 3).
        """
        cve_id = case["cve_id"]
        conds = self.conditions(cve_id)
        preds = self.accepted_predicates(case)
        for cond_id, spec in conds.items():
            if (spec or {}).get("kind") != "build":
                continue
            if not PATCH_CONDITION_RE.search(cond_id):
                continue
            p = preds.get(cond_id)
            if p and p["value"] == "True":
                return {"linked": True, "condition": cond_id, "why": p["why"]}
        return {"linked": False, "why": "no accepted target<->patched-build linkage (E4)"}


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _pred(preds: dict, cond_id: str) -> dict:
    return preds.get(cond_id) or {"value": UNKNOWN, "probe_id": None, "why": "condition not present in mapping"}


def _result(case: dict, method: str, prediction: str, reasons: list, evidence: dict, provenance: dict) -> dict:
    return {
        "case_id": case["case_id"],
        "cve_id": case["cve_id"],
        "method": method,
        "prediction": prediction,
        "reasons": reasons,
        "evidence": evidence,
        "provenance": provenance,
    }


def _level1(case: dict, e5: dict, method: str, source_label: str, ranges: list,
            prov: dict, evidence: dict, empty_reason: str) -> dict:
    """Shared level-1 decision — ``version ∈ affected range`` (D-026 §3.1, D-046).

    Used by **all three** level-1 baselines (`cpe_only`, `advisory_only`, `patch_only`,
    D-044 step 2): the guard order, the missing-data semantics and the reason shapes are
    identical, so the methods differ only in *which* range list is passed (D-046 makes
    the split symmetric).  An empty list is always "no data" → `Unknown`.
    ``nvd_only`` / ``http_version_only`` were removed by D-044.
    """
    _assert_label_free(case)
    if not e5["identified"]:
        return _result(case, method, UNKNOWN, [f"E5: target product not identified from accepted HTTP evidence ({e5['version_status']})"], evidence, prov)
    if not ranges:
        return _result(case, method, UNKNOWN, [empty_reason], evidence, prov)
    version = e5["version"]
    if version is None:
        return _result(case, method, UNKNOWN, [f"E5: version {e5['version_status']}; missing version is not 'outside the range'"], evidence, prov)
    ok, reasons = versioncmp.match_ranges(version, ranges)
    evidence["decisions"] = reasons
    if ok is True:
        return _result(case, method, APPLICABLE, [f"observed {version} ∈ {source_label} (level 1: version-only rule)"], evidence, prov)
    if ok is False:
        return _result(case, method, NOT_APPLICABLE, [f"observed {version} ∉ {source_label}"], evidence, prov)
    return _result(case, method, UNKNOWN, [f"observed {version} not comparable to {source_label}: {reasons}"], evidence, prov)


# --------------------------------------------------------------------------- #
# 1. CPE-only (level 1)
# --------------------------------------------------------------------------- #
def cpe_only(case: dict, ctx: Context) -> dict:
    """E1 (cpe.json only) + E5.  Level 1: version-only.  Never reads nvd.json or the advisory."""
    cve_id = case["cve_id"]
    product_keys = case.get("cpe_vendor_product") or case.get("product_key") or []
    src = ctx.cpe_ranges(cve_id, product_keys)
    prov = {"source": "cpe", "cve": cve_id, "decision_inputs": ctx.decision_inputs(cve_id)}
    prov["range_artifact"] = src["artifact"]
    prov["ranges"] = [dict(r) for r in src["ranges"]]
    evidence = {"e5": ctx.e5(case), "ranges": src["ranges"], "decisions": []}
    return _level1(
        case, evidence["e5"], "cpe_only", "cpe", src["ranges"], prov, evidence,
        f"no cpe range record scoped to the case product {product_keys}",
    )


# --------------------------------------------------------------------------- #
# 2. Advisory-only — LEVEL 1 (D-046): pure range matching on the folded range
# --------------------------------------------------------------------------- #
def advisory_only(case: dict, ctx: Context) -> dict:
    """Level 1: E1 (folded range) + E5 — symmetric with `cpe_only` (D-046).

    Range source = **advisory normalised range (primary)**; when the advisory has no
    machine-readable range, the **NVD CNA `affected[]`** structured versions are used
    as a fallback (D-044: NVD is an aggregator, so it folds here instead of being a
    separate method).  `affected[]` that is `n/a`/free-text is ignored, and if both
    sources are present and disagree on the observed version the advisory wins and
    the disagreement is recorded (§DD-1).

    **D-046 rule change:** this method no longer abstains because the advisory *names*
    a precondition, and it no longer runs the E4 patch tier.  It answers only "is the
    observed version inside the stated affected range?", exactly like `cpe_only`; the
    precondition/patch reasoning belongs to the level-2 methods (`advisory_observed`,
    `fusion`).
    """
    _assert_label_free(case)
    cve_id = case["cve_id"]
    folded = ctx.advisory_folded(cve_id)
    adv = folded["advisory"]
    e5 = ctx.e5(case)
    prov = {
        "source": "advisory",
        "range_source": folded["source"],
        "folded_range": {
            "source": folded["source"],
            "fallback_used": folded["fallback_used"],
            "ranges": folded["ranges"],
            "artifact": folded["artifact"],
        },
        "cve": cve_id,
        "advisory_artifact": adv.get("artifact"),
        "range_artifact": folded["artifact"],
        "extraction_kind": adv.get("extraction_kind"),
        "ranges": folded["ranges"],
        "decision_inputs": ctx.decision_inputs(cve_id),
    }
    evidence = {
        "e5": e5,
        "advisory": adv,
        "folded_range": {
            "source": folded["source"],
            "fallback_used": folded["fallback_used"],
            "ranges": folded["ranges"],
            "nvd_affected": {k: folded["affected"][k] for k in ("artifact", "ranges", "entries", "ignored", "changes")},
        },
    }
    # advisory↔affected[] disagreement on the observed version (D-045 DD-1): recorded,
    # advisory wins.  Computed up-front so the provenance carries it for every outcome.
    version = e5["version"]
    if version is not None:
        disagreement = ctx.fold_disagreement(version, folded)
        if disagreement:
            evidence["fold_disagreement"] = disagreement
            prov["folded_range"]["fold_disagreement"] = disagreement

    src_label = "the advisory affected range" if folded["source"] == "advisory" else "the NVD affected[] fallback range"
    return _level1(
        case, e5, "advisory_only", src_label, folded["ranges"], prov, evidence,
        f"no machine-readable affected range: advisory "
        f"({adv.get('null_reason') or 'not recorded'}) and NVD affected[] "
        f"({len(folded['affected']['ignored'])} ignored n/a/free-text entries) "
        f"— missing data is not 'outside the range'",
    )


# --------------------------------------------------------------------------- #
# 3. Patch-only — LEVEL 1 (D-044 step 2): fix-commit -> release range
# --------------------------------------------------------------------------- #
def patch_only(case: dict, ctx: Context) -> dict:
    """Level 1: E1 from the **fix-commit → release** mapping + E5 (D-044 step 2).

    Range source = ``data/patch_ranges.json``: for the CVE, the public fix commit
    (from the advisory artifact or an NVD reference tagged ``Patch``) and the release
    that first contains it, traced in the product's official public code history
    (wordpress.org / develop.svn.wordpress.org / svn.apache.org /
    github.com/roundcube / git.drupalcode.org).  ``ranges`` is **upper bound only**
    (``versions < fixed_release``), line-scoped where the fix shipped per release
    line — no lower bound is pinned, so a version below the advisory's introduced
    release also falls inside the patch range.

    Symmetric with `cpe_only` / `advisory_only` (one shared `_level1` helper):
    product identity → range present → version present → match.  A CVE whose trace
    is not `resolved` (no public fix commit, or no traced release) yields
    **Unknown**: missing patch data is not "outside the range".
    """
    _assert_label_free(case)
    cve_id = case["cve_id"]
    e5 = ctx.e5(case)
    patch = ctx.patch_ranges_for(cve_id)
    prov = {
        "source": "patch",
        "cve": cve_id,
        "range_artifact": patch["artifact"],
        "provenance_kind": patch["provenance_kind"],
        "fix_commit": patch["fix_commit"],
        "fix_commits": patch["fix_commits"],
        "fix_commit_source": patch["fix_commit_source"],
        "fixed_release": patch["fixed_release"],
        "trace_method": patch["trace_method"],
        "patch_status": patch["status"],
        "scope_note": patch["scope_note"],
        "ranges": patch["ranges"],
        "decision_inputs": ctx.decision_inputs(cve_id),
    }
    evidence = {
        "e5": e5,
        "patch": {
            "status": patch["status"],
            "provenance_kind": patch["provenance_kind"],
            "null_reason": patch["null_reason"],
            "fix_commit": patch["fix_commit"],
            "fix_commit_source": patch["fix_commit_source"],
            "fixed_release": patch["fixed_release"],
            "trace_method": patch["trace_method"],
            "ranges": patch["ranges"],
            "artifact": patch["artifact"],
        },
        "ranges": patch["ranges"],
        "decisions": [],
    }
    empty_reason = (
        f"no patch range: fix-commit trace status={patch['status']!r} "
        f"({patch['null_reason'] or 'no range recorded'}) "
        f"— missing data is not 'outside the range'"
    )
    return _level1(
        case, e5, "patch_only", "the patch (fix-commit -> release) range",
        patch["ranges"], prov, evidence, empty_reason,
    )


# --------------------------------------------------------------------------- #
# Level-2 shared tail: Tier 4 (`P_i`) + canonical conclusion (D-026 §4.5)
# --------------------------------------------------------------------------- #
def _conclude_level2(case: dict, ctx: Context, method: str, preds: dict, B: str,
                     product_identified: bool, b_reasons: list, evidence: dict, prov: dict) -> dict:
    """Tier-4 `P_i` + canonical conclusion, shared by both level-2 methods.

    D-046 defines `advisory_observed` as `fusion` **minus CPE minus patch**, i.e. the
    two methods differ only in how `B` is derived; everything below (`P_i`,
    branch a/b, `Unknown` fallback) is one implementation so the two cannot drift.
    """
    cve_id = case["cve_id"]
    paths = ctx.paths(cve_id)
    path_results = []
    for path in paths:
        cond_ids = path.get("all_of") or []
        values = []
        for c in cond_ids:
            p = _pred(preds, c)
            values.append({"condition": c, "value": p["value"], "why": p["why"], "kind": (ctx.conditions(cve_id).get(c) or {}).get("kind")})
        if any(v["value"] == "False" for v in values):
            p_i = "False"
        elif values and all(v["value"] == "True" for v in values):
            p_i = "True"
        elif not values:
            p_i = "True"  # empty conjunction: no observable precondition (e.g. nginx 23017)
        else:
            p_i = "Unknown"
        path_results.append({"path_id": path.get("id"), "scope_ref": path.get("scope_ref"), "P_i": p_i, "conditions": values})
    evidence["tier4_paths"] = path_results

    scope_determined = len(paths) > 0
    any_path_true = any(p["P_i"] == "True" for p in path_results)
    all_paths_false = bool(path_results) and all(p["P_i"] == "False" for p in path_results)
    undecided = [c["condition"] for p in path_results for c in p["conditions"] if c["value"] == UNKNOWN]

    if B is True and any_path_true:
        pred = APPLICABLE
        reasons = [f"B=True and path(s) {[p['path_id'] for p in path_results if p['P_i']=='True']} have all preconditions True"]
    elif B is False:
        pred = NOT_APPLICABLE
        reasons = [f"branch a: B=False ({b_reasons[-1] if b_reasons else 'build not affected'})"]
    elif product_identified and scope_determined and all_paths_false:
        pred = NOT_APPLICABLE
        reasons = ["branch b: target identified, path scope determined, every impact path has a precondition determined False (B not required)"]
    else:
        pred = UNKNOWN
        reasons = [
            f"B={B}; product_identified={product_identified}; scope_determined={scope_determined}; "
            f"P_i={[p['P_i'] for p in path_results]}"
            + (f"; undecided precondition(s) {undecided} (G7 gate / no accepted capture)" if undecided else "")
        ]

    return _result(
        case, method, pred, reasons,
        {"B": B, "P_i": path_results, "b_reasons": b_reasons, "undecided_conditions": undecided, **evidence},
        prov,
    )


# --------------------------------------------------------------------------- #
# 3. Advisory + observed preconditions (`advisory_observed`, level 2, D-046)
# --------------------------------------------------------------------------- #
def advisory_observed(case: dict, ctx: Context) -> dict:
    """Level-2 "advisory + E6" method (D-046): folded-advisory range + observed P_i.

    `= fusion minus CPE minus patch`:
    * `B` comes from the **folded advisory range only** (advisory primary, NVD CNA
      `affected[]` fallback, DD-1) — no CPE channel, no E4 target↔patched-build
      linkage (E4 is *patch* evidence and belongs to `fusion`/`patch_only`);
    * `P_i` (tier 4) and the canonical conclusion (branch a `B=False`, branch b
      every path blocked, else `Unknown`) are **identical** to `fusion()` and are
      implemented once in :func:`_conclude_level2`.
    """
    _assert_label_free(case)
    cve_id = case["cve_id"]
    preds = ctx.accepted_predicates(case)
    e5 = ctx.e5(case)
    folded = ctx.advisory_folded(cve_id)
    adv = folded["advisory"]
    prov = {
        "cve": cve_id,
        "sources": {
            "e1_advisory_folded": {
                "artifact": folded["artifact"],
                "ranges": folded["ranges"],
                "range_source": folded["source"],
                "fallback_used": folded["fallback_used"],
                "extraction_kind": adv.get("extraction_kind"),
            },
        },
        "channels": ["folded_advisory"],
        "excluded_channels": {
            "e1_cpe": "not used by advisory_observed (D-046: fusion minus CPE minus patch)",
            "e4_patch_linkage": "not used by advisory_observed (patch evidence belongs to fusion / patch_only)",
        },
        "e2_metadata": ctx.nvd_metadata(cve_id),
        "decision_inputs": ctx.decision_inputs(cve_id),
    }
    evidence = {"e5": e5, "tier1_identity": {}, "tier2_range": {}, "tier4_paths": []}

    # ---- Tier 1/2: B from the folded advisory range ONLY ------------------- #
    b_reasons = []
    product_identified = e5["identified"]
    version = e5["version"]
    B = UNKNOWN
    if not product_identified:
        b_reasons.append("tier 1: target product not identified from accepted HTTP evidence")
    elif version is None:
        b_reasons.append(f"tier 1/2: version {e5['version_status']} — B undetermined (no version is not 'outside the range')")
    else:
        adv_ranges = folded["ranges"] or []
        adv_verdict = None
        if adv_ranges:
            adv_verdict, why = versioncmp.match_ranges(version, adv_ranges)
            b_reasons.append(
                f"tier 2 folded-advisory({folded['source']}, extraction={adv.get('extraction_kind')}): "
                f"{version} -> {adv_verdict} [{why}]"
            )
        else:
            b_reasons.append("tier 2 folded-advisory: no machine-readable range (advisory null/empty and NVD affected[] n/a or free-text)")
        B = adv_verdict if adv_verdict is not None else UNKNOWN
        if adv_verdict is None:
            b_reasons.append("tier 2: the folded advisory yields no decidable verdict for the observed version -> B Unknown")
        fold_dis = ctx.fold_disagreement(version, folded)
        if fold_dis:
            b_reasons.append(f"tier 2 note: advisory vs NVD affected[] disagree on {version} ({fold_dis['advisory']} vs {fold_dis['nvd_affected']}); advisory wins (DD-1)")
        evidence["tier2_source_verdicts"] = {
            "advisory": adv_verdict,
            "advisory_range_source": folded["source"],
            "fold_fallback_used": folded["fallback_used"],
            "chosen": "advisory" if adv_verdict is not None else None,
            "fold_disagreement": fold_dis,
        }
    evidence["tier1_identity"] = {"identified": product_identified, "identity_text": e5.get("identity_text"), "version": version, "status": e5["version_status"]}
    evidence["tier2_range"] = {"B_from_range": B, "reasons": b_reasons}

    return _conclude_level2(case, ctx, "advisory_observed", preds, B, product_identified, b_reasons, evidence, prov)


# --------------------------------------------------------------------------- #
# 4. Fusion
# --------------------------------------------------------------------------- #
def fusion(case: dict, ctx: Context) -> dict:
    """Tiered fusion over E1–E6 with the canonical B / P_i conclusion (§4, §4.5).

    Tier-2 range channels (D-045 §2 + D-044 step 2): **folded advisory** (advisory
    primary, NVD `affected[]` fallback) + **patch** (fix-commit → release) + **cpe**.
    Precedence **folded-advisory > patch > cpe** — advisory is the authoritative
    vendor statement, the patch trace corroborates it (and is itself advisory-derived
    at the *fix-finding* level, independent only at the *range* level), CPE is machine
    matching.  When two channels disagree the higher-precedence one wins and the
    disagreement is recorded in `evidence.tier2_source_verdicts`.  The old `nvd`
    channel (NVD `configurations`, i.e. the same CPE literals as `cpe.json`) and its
    "nvd≠cpe same-tier conflict -> Unknown" branch are gone (D-044).
    Tier-4 `P_i` and the conclusion are shared with `advisory_observed`
    (:func:`_conclude_level2`).
    """
    _assert_label_free(case)
    cve_id = case["cve_id"]
    preds = ctx.accepted_predicates(case)
    e5 = ctx.e5(case)
    folded = ctx.advisory_folded(cve_id)
    adv = folded["advisory"]
    patch = ctx.patch_ranges_for(cve_id)
    cpe = ctx.cpe_ranges(cve_id, case["cpe_vendor_product"])
    prov = {
        "cve": cve_id,
        "sources": {
            "e1_advisory_folded": {
                "artifact": folded["artifact"],
                "ranges": folded["ranges"],
                "range_source": folded["source"],
                "fallback_used": folded["fallback_used"],
                "extraction_kind": adv.get("extraction_kind"),
            },
            "e1_patch": {
                "artifact": patch["artifact"],
                "ranges": patch["ranges"],
                "status": patch["status"],
                "provenance_kind": patch["provenance_kind"],
                "fix_commit": patch["fix_commit"],
                "fix_commit_source": patch["fix_commit_source"],
                "fixed_release": patch["fixed_release"],
                "trace_method": patch["trace_method"],
            },
            "e1_cpe": {"artifact": cpe["artifact"], "ranges": cpe["ranges"]},
        },
        "e2_metadata": ctx.nvd_metadata(cve_id),
        "decision_inputs": ctx.decision_inputs(cve_id),
    }
    evidence = {"e5": e5, "tier1_identity": {}, "tier2_range": {}, "tier3_patch": {}, "tier4_paths": []}

    # ---- Tier 1/2/3: B ---------------------------------------------------- #
    b_reasons = []
    product_identified = e5["identified"]
    version = e5["version"]
    B = UNKNOWN
    # Tier 3 (E4) is evaluated FIRST and independently of the version/range tiers:
    # a verified target<->patched-build linkage establishes B=False (branch a) even
    # when the version is hidden or a source range is missing (§3.3 rule (1), §4
    # tier 3; review finding 3).  Only `fusion` uses E4: `advisory_observed` is
    # "fusion minus CPE minus patch" (D-046), and the level-1 baselines never had it.
    link = ctx.patch_linkage(case)
    if link["linked"]:
        B = False
        b_reasons.append(f"tier 3 (E4): {link['why']}")
    else:
        b_reasons.append("tier 3 (E4): no accepted target<->patched-build linkage")
        if not product_identified:
            b_reasons.append("tier 1: target product not identified from accepted HTTP evidence")
        elif version is None:
            b_reasons.append(f"tier 1/2: version {e5['version_status']} — B undetermined (no version is not 'outside the range')")
        else:
            adv_ranges = folded["ranges"] or []
            adv_verdict = None
            if adv_ranges:
                adv_verdict, why = versioncmp.match_ranges(version, adv_ranges)
                b_reasons.append(
                    f"tier 2 folded-advisory({folded['source']}, extraction={adv.get('extraction_kind')}): "
                    f"{version} -> {adv_verdict} [{why}]"
                )
            else:
                b_reasons.append("tier 2 folded-advisory: no machine-readable range (advisory null/empty and NVD affected[] n/a or free-text)")
            # An empty range list after the product filter means *no data for this
            # product*, not "outside the range" (review finding 2): match_ranges([])
            # returns False, which would fabricate a negative.  Empty -> None (Unknown).
            patch_ranges = patch["ranges"] or []
            patch_verdict, patch_why = (versioncmp.match_ranges(version, patch_ranges) if patch_ranges
                                        else (None, f"no resolved patch range (status={patch['status']!r}) — missing data is not 'outside the range'"))
            b_reasons.append(
                f"tier 2 patch(status={patch['status']}, fixed_release={patch['fixed_release']}): "
                f"{version} -> {patch_verdict}"
            )
            cpe_ranges = cpe["ranges"] or []
            cpe_verdict, cpe_why = (versioncmp.match_ranges(version, cpe_ranges) if cpe_ranges
                                    else (None, "no CPE range scoped to the case product (missing data is not 'outside the range')"))
            b_reasons.append(f"tier 2 cpe: {version} -> {cpe_verdict}")
            # precedence for the same assertion + same scope: folded advisory > patch > cpe
            # (D-019 §4.1, D-045 §2, D-044 step 2)
            decidable = {k: v for k, v in (("advisory", adv_verdict), ("patch", patch_verdict), ("cpe", cpe_verdict)) if v is not None}
            if adv_verdict is not None:
                B, chosen_src = adv_verdict, "advisory"
            elif patch_verdict is not None:
                B, chosen_src = patch_verdict, "patch"
            elif cpe_verdict is not None:
                B, chosen_src = cpe_verdict, "cpe"
            else:
                B, chosen_src = UNKNOWN, None
            if chosen_src:
                b_reasons.append(f"tier 2: B from {chosen_src} (precedence folded-advisory > patch > cpe for the same assertion+scope)")
            else:
                b_reasons.append("tier 2: no source yields a decidable verdict for the observed version -> B Unknown")
            if len(decidable) > 1 and len(set(decidable.values())) > 1:
                b_reasons.append(f"tier 2 note: source verdicts disagree {decidable}; precedence applied, disagreement reported")
            adv_patch_disagree = (adv_verdict is not None and patch_verdict is not None
                                  and adv_verdict != patch_verdict)
            if adv_patch_disagree:
                b_reasons.append(
                    f"tier 2 note: advisory ({adv_verdict}) and patch ({patch_verdict}) disagree; advisory wins "
                    f"(authoritative vendor statement — the fix commit is itself advisory-derived)"
                )
            fold_dis = ctx.fold_disagreement(version, folded)
            if fold_dis:
                b_reasons.append(f"tier 2 note: advisory vs NVD affected[] disagree on {version} ({fold_dis['advisory']} vs {fold_dis['nvd_affected']}); advisory wins (DD-1)")
            evidence["tier2_source_verdicts"] = {
                "advisory": adv_verdict,
                "advisory_range_source": folded["source"],
                "fold_fallback_used": folded["fallback_used"],
                "patch": patch_verdict,
                "patch_status": patch["status"],
                "patch_fixed_release": patch["fixed_release"],
                "patch_range_artifact": patch["artifact"],
                "cpe": cpe_verdict,
                "chosen": chosen_src,
                "precedence": ["advisory", "patch", "cpe"],
                "disagreement": len(set(decidable.values())) > 1,
                "advisory_patch_disagreement": adv_patch_disagree,
                "fold_disagreement": fold_dis,
            }
    evidence["tier1_identity"] = {"identified": product_identified, "identity_text": e5.get("identity_text"), "version": version, "status": e5["version_status"]}
    evidence["tier2_range"] = {"B_from_range": B, "reasons": b_reasons}
    evidence["tier3_patch"] = link

    return _conclude_level2(case, ctx, "fusion", preds, B, product_identified, b_reasons, evidence, prov)


# --------------------------------------------------------------------------- #
# 5. Nuclei-only — real scanner baseline (D-044 step 3 / D-046)
# --------------------------------------------------------------------------- #
def nuclei_only(case: dict, ctx: Context) -> dict:
    """Real-scanner baseline: **matched -> Applicable, everything else -> Unknown**.

    The frozen input `data/nuclei_scan.json` records, per benchmark case, the public
    ProjectDiscovery nuclei template that covers the case's CVE (if any), whether the
    template could be run unmodified inside the project's no-exploitation boundary, and
    the raw scan result.  This method reads that record only; it never scans anything.

    * ``matched == True``  -> `Applicable` (the template fired on the target).
    * no template, template withheld as exploit-shaped, template did not match, or the
      case's deployment state was not the labelled one -> `Unknown`.

    Which frozen input is read is decided by ``Context.nuclei_scan_version``: ``v10`` =
    detection templates only (no-exploitation boundary), ``v11`` = the same records extended
    with the 12 exploit-shaped templates run against the project's own disposable lab under
    **D-049**, ``v12`` = V11 with 11 records re-scanned after restoring each case's declared
    deployment state under **D-050**.  All three use the identical rule; only the evidence
    differs, so V11/V12 are scanner *measurements* on the lab, not a different inference.

    It can **never** return `Not Applicable`: a scanner that stays silent has said
    nothing about whether the deployment is safe (D-044/D-046).  Unlike the five
    B/P_i methods, this one does not consult the mapping, the snapshot, the advisory
    ranges or the HTTP observations — its only input is the scanner record.
    """
    _assert_label_free(case)
    cve_id = case["cve_id"]
    rec = ctx.nuclei_case(case["case_id"])
    scanner = ctx.nuclei_scanner_meta()
    prov = {
        "source": "nuclei",
        "cve": cve_id,
        "scan_version": ctx.nuclei_scan_version,
        "scanner": {
            "name": scanner.get("name"),
            "version": scanner.get("version"),
            "binary_sha256": scanner.get("binary_sha256"),
            "templates_commit": scanner.get("templates_commit"),
        },
        "template_ids": rec.get("template_ids") or [],
        "template_type": rec.get("template_type"),
        "template_artifact": rec.get("template_artifact"),
        "artifact_ref": rec.get("artifact_ref"),
        "coverage_status": rec.get("coverage_status"),
        "scan_status": rec.get("scan_status"),
        "state_valid": rec.get("state_valid"),
        "matched": bool(rec.get("matched")),
        "rule": "matched -> Applicable; everything else -> Unknown (scanner silence is not a safe verdict)",
    }
    evidence = {
        "nuclei": {
            "matched": bool(rec.get("matched")),
            "matched_at": rec.get("matched_at"),
            "template_ids": rec.get("template_ids") or [],
            "template_type": rec.get("template_type"),
            "scan_status": rec.get("scan_status"),
            "state_valid": rec.get("state_valid"),
            "artifact_ref": rec.get("artifact_ref"),
            "exploit_target": rec.get("exploit_target"),
            "exploit_cleanup": rec.get("exploit_cleanup"),
            "note": rec.get("note"),
        }
    }
    if not rec:
        return _result(
            case, "nuclei_only", UNKNOWN,
            ["no nuclei scan record for this case in the frozen input -> no scanner verdict -> Unknown"],
            evidence, prov,
        )
    if rec.get("matched") is True:
        return _result(
            case, "nuclei_only", APPLICABLE,
            [f"nuclei template(s) {rec.get('template_ids')} ({rec.get('template_type')}) matched at "
             f"{rec.get('matched_at')} -> Applicable"],
            evidence, prov,
        )
    reasons = [f"no nuclei match ({rec.get('scan_status')}): {rec.get('note')}"]
    if rec.get("state_valid") is False:
        reasons.append("the scan ran against a run-time state that is not the labelled one; "
                       "the non-match carries no signal about this case")
    reasons.append("scanner silence is not a safe verdict -> Unknown")
    return _result(case, "nuclei_only", UNKNOWN, reasons, evidence, prov)


DISPATCH = {
    "cpe_only": cpe_only,
    "advisory_only": advisory_only,
    "patch_only": patch_only,
    "advisory_observed": advisory_observed,
    "fusion": fusion,
    "nuclei_only": nuclei_only,
}


def run_method(method: str, case: dict, ctx: Context) -> dict:
    return DISPATCH[method](case, ctx)
