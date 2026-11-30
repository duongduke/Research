#!/usr/bin/env python3
"""Arm U / Phase-1 — build the 70-case hostname map + the 70-case table.

Spec: `methodology/fusion-v2-arm-u-phase1-spec-2026-11-07.md` §3 + §4.1 + §4.2.
Decision: D-076 (ACCEPTED 2026-11-07).

This script is READ-ONLY over the frozen anchors.  It verifies their sha256
**before** writing anything, then writes (all evaluator-side):

    experiments/fusion-v2/arm-u/hostname-map-70.json     token <-> case map
    experiments/fusion-v2/arm-u/case-table-70.csv        70 rows (65 scored + 5)
    experiments/fusion-v2/arm-u/case-table-70.md         markdown rendering
    experiments/fusion-v2/arm-u/ops/cases-ready.json     token -> runtime params
                                                         for the two `ready` cases

Phase-2 status fold-in (2026-11-07): the CSV/MD status columns are overlaid from
`arm-u/verify-phase2/verify-summary.md` + `arm-u/verify-41773/verify-summary.md`
(65 ready / 5 pending) via `PHASE2_PENDING_BLOCKER`.  That evidence is not a
function of the frozen inputs, so it is frozen here.  `hostname-map-70.json` (a
pinned anchor of `phase2/build_plan_phase2.py`) and `ops/cases-ready.json` stay
on the Phase-1 rows.

Frozen inputs (never modified):
    experiments/methods/data/cases.json                       504ecf92...
    experiments/fusion-v2/config/benchmark-eligibility.json   89f565dc...  (D-068)
    experiments/fusion-v2/design-65-case-map-2026-11-06.csv   f32aee29...  (derived
        input: source_vm / source_container / source_port / fixture columns)

Token scheme (spec §3):
    * alphabet  = Crockford base32 **minus the ambiguous 0/1** and minus I/L/O/U
                  -> 30 symbols `23456789abcdefghjkmnpqrstvwxyz` (lowercase for DNS)
    * length    = 3 chars  (30^3 = 27,000 >= 70); a deterministic 4-char extension
                  is used only if 3 chars cannot give 70 unique tokens
    * derivation= token = base30(HMAC-SHA256(SEED, "v1|<case_id>|<attempt>"))
                  truncated to `length` symbols; on a collision the attempt
                  counter is incremented (deterministic, reproducible)
    * SEED      = fixed literal **only** in this generator (evaluator-side);
                  the map records its sha256, never the literal.
    * the token is NOT derived from CVE / version / vuln-fixed / GT / port order.

Usage:
    python3 experiments/fusion-v2/arm-u/build_hostname_map.py
    python3 experiments/fusion-v2/arm-u/build_hostname_map.py --check   # no writes

Exit codes: 0 ok / 1 drift in --check mode / 2 fatal (anchor or data problem).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # workspace root
FV2 = ROOT / "experiments" / "fusion-v2"
ARMU = FV2 / "arm-u"

CASES = ROOT / "experiments" / "methods" / "data" / "cases.json"
ELIG = FV2 / "config" / "benchmark-eligibility.json"
DESIGN = FV2 / "design-65-case-map-2026-11-06.csv"

OUT_MAP = ARMU / "hostname-map-70.json"
OUT_CSV = ARMU / "case-table-70.csv"
OUT_MD = ARMU / "case-table-70.md"
OUT_READY = ARMU / "ops" / "cases-ready.json"

EXPECTED_SHA = {
    CASES: "504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f",
    ELIG: "89f565dc6ce8d2cb050caacffcf9220f09bae4a901e1413a70ebf069c62c89d0",
    DESIGN: "f32aee29a1aa721df2dfa69208acb8f8448117249fba3da7e8028335681e48b8",
}

REVISION = "2026-11-07"
VISIBILITY = "EVALUATOR-SIDE ONLY - do not give to the scanner"

# --------------------------------------------------------------------------- #
# Token scheme
# --------------------------------------------------------------------------- #
# Fixed seed. Evaluator-side only; it lives in this generator and nowhere else
# (the map records seed_sha256, never the literal). Changing it re-issues every
# hostname, so it must be treated as frozen for Phase-1.
SEED = "rq-c1-armu-hostname-seed-2026-11-07::0f6f2a5c1d8b4e93"

# Crockford base32 (0123456789ABCDEFGHJKMNPQRSTVWXYZ) minus 0 and 1 (ambiguous).
# 8 digits + 22 letters (A-Z without I, L, O, U) = 30 symbols.
ALPHABET = "23456789abcdefghjkmnpqrstvwxyz"
TOKEN_LENGTHS = (3, 4)  # try 3 first; 4 is the recorded deterministic extension
MAX_ATTEMPTS_PER_LENGTH = 5000
HOSTNAME_TEMPLATE = "case-{token}.lab.test"

# Anti-leak filter (spec §3: the token must not be derivable from the case's own
# identity). A candidate token is rejected when it is a substring of the case_id,
# the CVE id, or of a label word that would otherwise show up in the hostname.
# This only removes coincidences; it never *derives* the token from the case.
TOKEN_HAYSTACKS = ("vuln", "fixed", "applicable", "unknown", "scored", "pending", "ready")

# --------------------------------------------------------------------------- #
# The two Phase-1 pilot cases (values traced to the pilot files, see module doc)
# --------------------------------------------------------------------------- #
PILOT = {
    "CVE-2021-24917__vuln": {
        "state": "vuln",
        "plugin_version": "1.9",
        "expected_label": "Applicable",
        "service": "wp-vuln",
        "container": "armu-pilot24917-vuln",
        "backend_port": 18830,
        "db": "wp_pilot24917_v",
        "wp_dir": "v",
        "siteurl_restore": "http://127.0.0.1:18830",
        "readme_stable_tag": "1.9",
        "options_php_marker": "?rqsecret&redirect_to=",
        "wp_login_status": 301,
        "options_status": 302,
    },
    "CVE-2021-24917__fixed": {
        "state": "fixed",
        "plugin_version": "1.9.1",
        "expected_label": "Not Applicable (branch a - patched)",
        "service": "wp-fixed",
        "container": "armu-pilot24917-fixed",
        "backend_port": 18831,
        "db": "wp_pilot24917_f",
        "wp_dir": "f",
        "siteurl_restore": "http://127.0.0.1:18831",
        "readme_stable_tag": "1.9.1",
        "options_php_marker": "?404",
        "wp_login_status": 301,
        "options_status": 302,
    },
}
PILOT_READY_NOTE = (
    "pilot Phase-1 (clone 24917): backend 127.0.0.1:{port}, DB {db}, "
    "ingress 127.0.0.1:80 route theo Host; xem arm-u/ops/README.md"
)

# The six scored cases whose fixture must be rebuilt (spec §4.2 (a)).
REBUILD_EXPECTED = {
    "CVE-2020-13671__config_on_fixed",
    "CVE-2020-13671__config_on_vuln",
    "CVE-2023-6553__1_3_7_active",
    "CVE-2023-6553__1_3_7_inactive",
    "CVE-2023-2745__fixed",
    "CVE-2023-2745__vuln",
}

# Blocker strings, verbatim from spec §4.2 (a)-(d).
BLOCKER_REBUILD = "fixture cần dựng lại"
BLOCKER_EXCLUDED = "GT config không tái lập (pending equivalence, D-068)"
BLOCKER_NO_GT = "chạy được, không chấm (no GT, D-024)"
BLOCKER_NOT_CLONED = "chưa clone (Phase-2, theo nhóm app)"
BLOCKER_MISSING_SOURCE = "chưa ghi vm/container/port nguồn (design map)"

NOT_SCORED_FIXTURE_NOTE = {
    # design-65-case-map-2026-11-06.md §6: "`CVE-2019-6341__unresolved` chạy được
    # nhưng không chấm (D-024); 4 ca config_on của 12640/12641 không chạy (D-068)".
    "CVE-2019-6341__unresolved": "chạy được nhưng không chấm (D-024)",
}
DEFAULT_NOT_SCORED_NOTE = "không chạy (D-068)"

# --------------------------------------------------------------------------- #
# Phase-2 status fold-in (2026-11-07)
# --------------------------------------------------------------------------- #
# The Phase-1 table is derived from the frozen inputs above and can only say
# `pending` for the 68 non-pilot cases.  After the per-case Phase-2 clones were
# built and verified, the authoritative status lives in
#   experiments/fusion-v2/arm-u/verify-phase2/verify-summary.md
#   experiments/fusion-v2/arm-u/verify-41773/verify-summary.md   (3 httpd clones)
# (65 ready / 5 pending).  That status is *evidence*, not a function of the
# frozen inputs, so it is frozen here as a dated overlay.  The overlay applies
# to the CSV + MD outputs only; `hostname-map-70.json` (a pinned anchor of
# phase2/build_plan_phase2.py) and `ops/cases-ready.json` (pilot runtime
# params) deliberately stay on the Phase-1 rows.
PHASE2_FOLDIN_DATE = "2026-11-07"
PHASE2_PENDING_BLOCKER = {
    # 12640/12641 config_on — excluded by D-068 (GT config not reproducible)
    "CVE-2020-12640__config_on_fixed": "excluded D-068 — GT config không tái lập",
    "CVE-2020-12640__config_on_vuln": "excluded D-068 — GT config không tái lập",
    "CVE-2020-12641__config_on_fixed": "excluded D-068 — GT config không tái lập",
    "CVE-2020-12641__config_on_vuln": "excluded D-068 — GT config không tái lập",
    # 6341 — runnable, not scored (no ground truth)
    "CVE-2019-6341__unresolved": "no GT (D-024) — chạy được, không chấm",
}
PHASE2_PENDING_COUNT = 5

# The three CVE-2021-41773 httpd clones were built + verified on labtest on
# 2026-11-07 (`verify-41773/verify-summary.md`: marker-equivalence PASS; nginx
# forwards the approved `%2e` traversal unaltered, direct-on-clone == ingress).
# They fold in as `ready`; the CSV/MD `note` records clone token + backend port.
PHASE2_READY_41773 = {
    "CVE-2021-41773__default_249": 19032,
    "CVE-2021-41773__fixed_251": 19033,
    "CVE-2021-41773__weakened_249": 19034,
}


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def verify_anchors() -> dict:
    out = {}
    for path, want in EXPECTED_SHA.items():
        if not path.exists():
            print(f"FATAL: frozen anchor missing: {path}", file=sys.stderr)
            raise SystemExit(2)
        got = sha256_file(path)
        out[str(path.relative_to(ROOT))] = {"want": want, "got": got, "ok": got == want}
    bad = [k for k, v in out.items() if not v["ok"]]
    if bad:
        print(f"FATAL: frozen anchor hash mismatch: {bad}", file=sys.stderr)
        for k in bad:
            print(f"  {k}: want {out[k]['want']} got {out[k]['got']}", file=sys.stderr)
        raise SystemExit(2)
    return out


def base30_token(case_id: str, length: int, attempt: int) -> str:
    """Deterministic, seed-keyed token of ``length`` symbols from :data:`ALPHABET`."""
    message = f"v1|{case_id}|{attempt}".encode("utf-8")
    digest = hmac.new(SEED.encode("utf-8"), message, hashlib.sha256).digest()
    number = int.from_bytes(digest, "big")
    chars = []
    for _ in range(length):
        number, rem = divmod(number, len(ALPHABET))
        chars.append(ALPHABET[rem])
    return "".join(chars)


def build_tokens(case_ids, case_meta: dict) -> tuple[dict, dict]:
    """Assign one unique token per case. Deterministic over ``sorted(case_ids)``.

    ``case_meta`` maps ``case_id -> cve_id``; together with ``case_ids`` it forms
    the anti-leak haystack: a candidate token is rejected when it is a substring
    of **any** case_id / cve_id in the cohort, or of a label word.  That removes
    accidental read-offs ("346" inside "CVE-2023-3460") without ever deriving a
    token from a case.
    """
    ordered = sorted(case_ids)
    meta = {
        "alphabet": ALPHABET,
        "alphabet_size": len(ALPHABET),
        "token_length": None,
        "token_length_extended": False,
        "space": None,
        "collisions_resolved": 0,
        "filtered_candidates": 0,
        "attempts_max": 0,
    }
    haystacks = [c.lower() for c in ordered]
    haystacks += [v.lower() for v in case_meta.values() if v]
    haystacks += list(TOKEN_HAYSTACKS)

    def rejected(candidate: str) -> bool:
        return any(candidate in hay for hay in haystacks)

    for length in TOKEN_LENGTHS:
        tokens: dict[str, str] = {}
        used: set[str] = set()
        collisions = 0
        filtered = 0
        attempts_max = 0
        failed = False
        for case_id in ordered:
            assigned = None
            for attempt in range(MAX_ATTEMPTS_PER_LENGTH):
                candidate = base30_token(case_id, length, attempt)
                if candidate in used:
                    collisions += 1
                    continue
                if rejected(candidate):
                    filtered += 1
                    continue
                assigned = candidate
                attempts_max = max(attempts_max, attempt)
                break
            if assigned is None:
                failed = True
                break
            used.add(assigned)
            tokens[case_id] = assigned
        if not failed:
            meta.update(
                token_length=length,
                token_length_extended=(length != TOKEN_LENGTHS[0]),
                space=len(ALPHABET) ** length,
                collisions_resolved=collisions,
                filtered_candidates=filtered,
                attempts_max=attempts_max,
            )
            return tokens, meta
    print("FATAL: could not assign unique tokens", file=sys.stderr)
    raise SystemExit(2)


# --------------------------------------------------------------------------- #
# data assembly
# --------------------------------------------------------------------------- #
def load_design_rows() -> dict:
    if not DESIGN.exists():
        print(f"FATAL: design map missing: {DESIGN}", file=sys.stderr)
        raise SystemExit(2)
    with open(DESIGN, encoding="utf-8", newline="") as fh:
        rows = {r["case_id"]: r for r in csv.DictReader(fh)}
    return rows


def build_rows(cases_doc, elig, design_rows, tokens, token_meta) -> list[dict]:
    cases = {c["case_id"]: c for c in cases_doc["cases"]}
    scored = set(elig["scored_case_ids"])
    excluded = {e["case_id"] for e in elig["excluded"]}

    if len(cases) != 70:
        print(f"FATAL: cases.json has {len(cases)} cases, expected 70", file=sys.stderr)
        raise SystemExit(2)
    if len(scored) != 65 or len(excluded) != 5:
        print(f"FATAL: eligibility split is {len(scored)}/{len(excluded)}, expected 65/5",
              file=sys.stderr)
        raise SystemExit(2)
    if set(cases) != scored | excluded:
        print("FATAL: cases.json ids != scored + excluded", file=sys.stderr)
        raise SystemExit(2)
    if set(tokens) != set(cases):
        print("FATAL: token set != case set", file=sys.stderr)
        raise SystemExit(2)

    # Derive the rebuild set from the design map, then check it against the
    # spec's named six cases so a design-map change cannot drift silently.
    rebuild = {cid for cid in scored if design_rows.get(cid, {}).get("fixture") == "cần dựng lại"}
    if rebuild != REBUILD_EXPECTED:
        print("FATAL: rebuild-needed set differs from the spec's six cases", file=sys.stderr)
        print(f"  design map: {sorted(rebuild)}", file=sys.stderr)
        print(f"  spec      : {sorted(REBUILD_EXPECTED)}", file=sys.stderr)
        raise SystemExit(2)

    rows = []
    for case_id in sorted(cases):
        case = cases[case_id]
        design = design_rows.get(case_id, {})
        is_scored = case_id in scored

        vm = design.get("vm", "").strip()
        container = design.get("container", "").strip()
        port = design.get("container_port", "").strip()

        fixture = design.get("fixture", "").strip() or "chưa ghi"
        if is_scored:
            fixture_note = design.get("fixture_note", "").strip() or "chưa ghi"
        else:
            fixture = "—"
            fixture_note = NOT_SCORED_FIXTURE_NOTE.get(case_id, DEFAULT_NOT_SCORED_NOTE)

        if case_id in PILOT:
            status, blocker = "ready", ""
            clone_backend_port = str(PILOT[case_id]["backend_port"])
            clone_db = PILOT[case_id]["db"]
            note = PILOT_READY_NOTE.format(
                port=clone_backend_port, db=clone_db
            )
        elif is_scored:
            status = "pending"
            if case_id in rebuild:
                blocker = BLOCKER_REBUILD
            else:
                blocker = BLOCKER_NOT_CLONED
            clone_backend_port, clone_db, note = "", "", ""
        else:
            status, blocker = "pending", (
                BLOCKER_NO_GT if case_id == "CVE-2019-6341__unresolved" else BLOCKER_EXCLUDED
            )
            clone_backend_port, clone_db, note = "", "", ""

        if not (vm and container and port):
            missing = [n for n, v in (("vm", vm), ("container", container), ("port", port)) if not v]
            vm, container, port = vm or "chưa ghi", container or "chưa ghi", port or "chưa ghi"
            if blocker:
                blocker = f"{blocker}; {BLOCKER_MISSING_SOURCE}: {','.join(missing)}"
            else:  # a `ready` case with no source row cannot stay ready
                status, blocker = "pending", f"{BLOCKER_MISSING_SOURCE}: {','.join(missing)}"

        if status == "pending" and not blocker:
            print(f"FATAL: pending case without blocker: {case_id}", file=sys.stderr)
            raise SystemExit(2)

        rows.append(
            {
                "hostname": HOSTNAME_TEMPLATE.format(token=tokens[case_id]),
                "case_id": case_id,
                "cve_id": case["cve_id"],
                "scored": "yes" if is_scored else "no",
                "status": status,
                "blocker": blocker,
                "source_vm": vm,
                "source_container": container,
                "source_port": port,
                "fixture": fixture,
                "fixture_note": fixture_note,
                "build": case.get("build", "") or "",
                "config_state": case.get("config_state", "") or "",
                "batch": design.get("batch", "") or "",
                "verify_action": design.get("verify_action", "") or "",
                "clone_backend_port": clone_backend_port,
                "clone_db": clone_db,
                "note": note,
            }
        )

    # Deterministic order: ready first, then pending scored, then non-scored;
    # inside each block sorted by case_id.
    block = {"ready": 0, "pending-scored": 1, "pending-non-scored": 2}
    rows.sort(key=lambda r: (
        block["ready"] if r["status"] == "ready"
        else (block["pending-scored"] if r["scored"] == "yes" else block["pending-non-scored"]),
        r["case_id"],
    ))
    return rows


def apply_phase2_status(rows: list[dict]) -> list[dict]:
    """Overlay the verified Phase-2 status onto the Phase-1 rows (CSV/MD only).

    Row order is preserved so the CSV diff is a status fold-in, not a reshuffle.
    Every case not named in :data:`PHASE2_PENDING_BLOCKER` is `ready`.
    """
    if len(PHASE2_PENDING_BLOCKER) != PHASE2_PENDING_COUNT:
        print(f"FATAL: Phase-2 pending map is not {PHASE2_PENDING_COUNT} cases", file=sys.stderr)
        raise SystemExit(2)
    unknown = set(PHASE2_PENDING_BLOCKER) - {r["case_id"] for r in rows}
    if unknown:
        print(f"FATAL: Phase-2 overlay names unknown cases: {sorted(unknown)}", file=sys.stderr)
        raise SystemExit(2)
    out = []
    for row in rows:
        row = dict(row)
        blocker = PHASE2_PENDING_BLOCKER.get(row["case_id"], "")
        row["status"] = "pending" if blocker else "ready"
        row["blocker"] = blocker
        if row["case_id"] in PHASE2_READY_41773:
            token = row["hostname"].removeprefix("case-").split(".")[0]
            port = PHASE2_READY_41773[row["case_id"]]
            note = (
                f"clone 41773 done (armu-{token}@{port}); "
                "marker-equivalence PASS — nginx passes %2e unaltered"
            )
            row["note"] = (row["note"] + "; " if row["note"] else "") + note
        out.append(row)
    return out


# --------------------------------------------------------------------------- #
# renderers
# --------------------------------------------------------------------------- #
CSV_FIELDS = [
    "hostname", "case_id", "cve_id", "scored", "status", "blocker",
    "source_vm", "source_container", "source_port", "fixture", "fixture_note",
    "build", "config_state", "batch", "verify_action",
    "clone_backend_port", "clone_db", "note",
]


def render_map(anchors, rows, tokens, token_meta) -> str:
    entries = []
    for row in sorted(rows, key=lambda r: r["case_id"]):
        if row["status"] == "ready":
            note = f"ready — pilot Phase-1 clone 24917 (backend 127.0.0.1:{row['clone_backend_port']}, DB {row['clone_db']})"
        elif row["scored"] == "no":
            note = "non-scored — " + (
                "no GT (D-024)" if row["case_id"] == "CVE-2019-6341__unresolved"
                else "excluded by D-068 (config_on không tái lập)"
            )
        elif row["blocker"] == BLOCKER_REBUILD:
            note = "scored — pending: fixture cần dựng lại"
        else:
            note = "scored — pending: chưa clone (Phase-2)"
        entries.append(
            {
                "case_id": row["case_id"],
                "cve_id": row["cve_id"],
                "hostname": row["hostname"],
                "scored": row["scored"] == "yes",
                "note": note,
            }
        )

    doc = {
        "artifact": "fusion-v2-arm-u-hostname-map",
        "revision": REVISION,
        "spec": "methodology/fusion-v2-arm-u-phase1-spec-2026-11-07.md",
        "decision": "D-076",
        "visibility": VISIBILITY,
        "generated_by": "experiments/fusion-v2/arm-u/build_hostname_map.py",
        "anchors": {k: v["got"] for k, v in anchors.items()},
        "scheme": {
            "hostname_template": HOSTNAME_TEMPLATE,
            "token_alphabet": token_meta["alphabet"],
            "token_alphabet_size": token_meta["alphabet_size"],
            "token_alphabet_note": (
                "Crockford base32 minus the ambiguous 0/1 and minus I/L/O/U "
                "(30 symbols); lowercased because DNS is case-insensitive"
            ),
            "token_length": token_meta["token_length"],
            "token_length_extended": token_meta["token_length_extended"],
            "token_space": token_meta["space"],
            "collisions_resolved": token_meta["collisions_resolved"],
            "filtered_candidates": token_meta["filtered_candidates"],
            "anti_leak_filter": (
                "a candidate is rejected when it is a substring of that case's case_id, "
                "its cve_id, or one of " + ", ".join(TOKEN_HAYSTACKS) +
                " (removes coincidences; never derives the token from the case)"
            ),
            "derivation": (
                "token = base30(HMAC-SHA256(seed, 'v1|<case_id>|<attempt>')) truncated to "
                "token_length; attempt increments on a collision (deterministic)"
            ),
            "seed_sha256": sha256_text(SEED),
            "seed_location": "literal lives only in build_hostname_map.py (evaluator-side)",
            "not_derived_from": [
                "case_id", "cve_id", "version/build", "vuln/fixed", "ground_truth_label",
                "port order", "case_id sort order",
            ],
        },
        "counts": {
            "total": len(rows),
            "scored": sum(1 for r in rows if r["scored"] == "yes"),
            "non_scored": sum(1 for r in rows if r["scored"] == "no"),
            "tokens_unique": len(set(tokens.values())),
            "ready": sum(1 for r in rows if r["status"] == "ready"),
            "pending": sum(1 for r in rows if r["status"] == "pending"),
        },
        "entries": entries,
    }
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


def render_ready_doc(rows, tokens) -> str:
    cases = []
    for row in sorted(rows, key=lambda r: r["case_id"]):
        if row["status"] != "ready":
            continue
        pilot = PILOT[row["case_id"]]
        cases.append(
            {
                "case_id": row["case_id"],
                "token": tokens[row["case_id"]],
                "hostname": row["hostname"],
                "state": pilot["state"],
                "plugin": "wps-hide-login",
                "plugin_version": pilot["plugin_version"],
                "expected_label": pilot["expected_label"],
                "compose_service": pilot["service"],
                "container": pilot["container"],
                "backend_port": pilot["backend_port"],
                "db": pilot["db"],
                "wp_bind_dir": pilot["wp_dir"],
                "siteurl_ingress": f"http://{row['hostname']}:18080",
                "siteurl_restore": pilot["siteurl_restore"],
                "readme_stable_tag": pilot["readme_stable_tag"],
                "options_php_marker": pilot["options_php_marker"],
                "expected": {
                    "wp_login_status": pilot["wp_login_status"],
                    "options_php_status": pilot["options_status"],
                },
            }
        )
    doc = {
        "artifact": "fusion-v2-arm-u-ops-ready-cases",
        "revision": REVISION,
        "visibility": VISIBILITY,
        "generated_by": "experiments/fusion-v2/arm-u/build_hostname_map.py",
        "note": "Only the Phase-1 pilot cases. All other 68 cases are `pending` "
                "in case-table-70.csv and are not resolvable by case-ops.sh yet.",
        "compose_project": "armu-pilot-24917",
        "compose_dir_default": "$HOME/armu-pilot-24917",
        "network": "armu-pilot24917-net",
        "ingress": {"listen": "127.0.0.1:80", "scanner_port": 18080},
        "cases": cases,
    }
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


def render_md(anchors, rows, tokens, token_meta) -> str:
    ready = [r for r in rows if r["status"] == "ready"]
    pending = [r for r in rows if r["status"] == "pending"]
    scored_pending = [r for r in pending if r["scored"] == "yes"]
    non_scored = [r for r in rows if r["scored"] == "no"]
    d068 = [r for r in pending if "D-068" in r["blocker"]]
    no_gt = [r for r in pending if "D-024" in r["blocker"]]

    L: list[str] = []
    A = L.append
    A("# Bảng 70 ca Arm U — hostname → case → trạng thái (Phase-1 + Phase-2 fold-in, 2026-11-07)")
    A("")
    A(f"> **{VISIBILITY}.**")
    A("> Sinh bởi `experiments/fusion-v2/arm-u/build_hostname_map.py` (idempotent; kiểm sha256 neo trước khi ghi).")
    A("> Căn cứ: `methodology/fusion-v2-arm-u-phase1-spec-2026-11-07.md` §3–§4 + **D-076**.")
    A(f"> **Phase-2 status fold-in {PHASE2_FOLDIN_DATE}:** `ready`/`pending` theo")
    A("> `verify-phase2/verify-summary.md` + `verify-41773/verify-summary.md`")
    A("> (**65 ready / 5 pending**). `hostname-map-70.json`")
    A("> giữ nguyên trạng thái Phase-1 (nó là neo sha256 của `phase2/build_plan_phase2.py`).")
    A("> Bảng chỉ ĐỌC dữ liệu đóng băng; không sửa cases / mapping / methods / metrics / contract / freeze / nhãn.")
    A("")
    A("## 0. Neo đầu vào (đã kiểm sha256 khi dựng)")
    A("")
    A("| Tệp | sha256 |")
    A("|---|---|")
    for path, info in anchors.items():
        A(f"| `{path}` | `{info['got']}` |")
    A("")
    A("## 1. Tóm tắt")
    A("")
    A("| | n |")
    A("|---|---:|")
    A(f"| Tổng ca (map hostname) | {len(rows)} |")
    A(f"| Scored (D-068) | {sum(1 for r in rows if r['scored'] == 'yes')} |")
    A(f"| Non-scored (6341 + 4 excluded) | {len(non_scored)} |")
    A(f"| `ready` | {len(ready)} |")
    A(f"| — trong đó: clone 41773 đã xong (marker-equivalence PASS) | {len(PHASE2_READY_41773)} |")
    A(f"| `pending` | {len(pending)} |")
    A(f"| — trong đó: excluded D-068 (12640/12641 config_on) | {len(d068)} |")
    A(f"| — trong đó: no GT D-024 (6341) | {len(no_gt)} |")
    A("")
    A("## 2. Token scheme (spec §3)")
    A("")
    A(f"- Hostname: `case-<token>.lab.test`; token **{token_meta['token_length']} ký tự**, "
      f"alphabet `{token_meta['alphabet']}` ({token_meta['alphabet_size']} ký tự — Crockford base32 "
      "bỏ `0/1` và `I/L/O/U`), viết thường cho DNS.")
    A(f"- Không gian token: {token_meta['space']} chuỗi; dùng {len(rows)}; "
      f"**{len(set(tokens.values()))} unique**; "
      f"collision đã xử lý: {token_meta['collisions_resolved']}; "
      f"ứng viên bị lọc (trùng chuỗi con với id/CVE/nhãn): {token_meta['filtered_candidates']}; "
      f"extension 4 ký tự: {'có' if token_meta['token_length_extended'] else 'không'}.")
    A("- Token = `base30(HMAC-SHA256(seed, 'v1|<case_id>|<attempt>'))`; seed cố định chỉ nằm trong")
    A("  generator (evaluator-side), map chỉ ghi `seed_sha256`.")
    A("- Token **không** phái sinh từ `case_id`/CVE/version/vuln-fixed/GT/thứ tự port.")
    A("")
    A(f"## 3. `ready` — {len(ready)} ca (2 pilot Phase-1 + {len(ready) - 2} clone Phase-2)")
    A("")
    A("Các clone Phase-2 đã **stop** sau verify để giới hạn RAM (state nằm trên đĩa):")
    A("bật lại bằng `docker start armu-<token>`; 2 ca pilot Phase-1 đang chạy trên port 18830/18831.")
    A("3 clone CVE-2021-41773 (`armu-83w/76a/5tm`, 19032–19034) được giữ chạy để kiểm tra.")
    A("Cột `clone backend` / `clone DB` của clone Phase-2 để `—` ở đây; port/DB/container")
    A("đầy đủ nằm trong `phase2/plan-phase2.json` (bảng này giữ schema Phase-1).")
    A("")
    A("| hostname | case_id | CVE | build | plugin | source (vm · container:port) | clone backend | clone DB | verify_action | fixture_note | note |")
    A("|---|---|---|---|---|---|---|---:|---|---|---|---|")
    for r in ready:
        pilot = PILOT.get(r["case_id"])
        plugin = f"wps-hide-login {pilot['plugin_version']}" if pilot else "—"
        backend = f"127.0.0.1:{r['clone_backend_port']}" if r["clone_backend_port"] else "—"
        db = f"`{r['clone_db']}`" if r["clone_db"] else "—"
        A(f"| `{r['hostname']}` | `{r['case_id']}` | {r['cve_id']} | {r['build']} | "
          f"{plugin} | {r['source_vm']} · `{r['source_container']}:{r['source_port']}` | "
          f"{backend} | {db} | {r['verify_action']} | {r['fixture_note']} | {r['note']} |")
    A("")
    A("Scanner URL: `http://<hostname>:18080/` (tunnel `-L 18080:127.0.0.1:80` tới ingress labtest).")
    A("Ingress loopback `127.0.0.1:80` route theo `Host`; backend + DB chỉ bind `127.0.0.1` (D-005).")
    A("")
    A(f"## 4. `pending` — {len(scored_pending)} ca scored")
    A("")
    A("| hostname | case_id | CVE | build | config_state | source (vm · container:port) | blocker | fixture |")
    A("|---|---|---|---|---|---|---|---|")
    for r in scored_pending:
        A(f"| `{r['hostname']}` | `{r['case_id']}` | {r['cve_id']} | {r['build']} | "
          f"`{r['config_state']}` | {r['source_vm']} · `{r['source_container']}:{r['source_port']}` | "
          f"{r['blocker']} | {r['fixture']} |")
    A("")
    A(f"## 5. Non-scored — {len(non_scored)} ca (không vào mẫu số)")
    A("")
    A("| hostname | case_id | CVE | source (vm · container:port) | blocker | fixture_note |")
    A("|---|---|---|---|---|---|")
    for r in non_scored:
        A(f"| `{r['hostname']}` | `{r['case_id']}` | {r['cve_id']} | "
          f"{r['source_vm']} · `{r['source_container']}:{r['source_port']}` | {r['blocker']} | {r['fixture_note']} |")
    A("")
    A("## 6. Ghi chú")
    A("")
    A("- `status = ready` **chỉ** sau khi URL/build/config/data-isolation/restore đã verify (D-076.6).")
    A(f"  Phase-2: **{len(ready) - 2}** clone đã dựng + verify (scan sạch, tín hiệu version, không lộ port);")
    A("  clone đã stop sau verify để giới hạn RAM — bật lại bằng `docker start armu-<token>`.")
    A(f"- `pending` = {len(pending)}: 4 ca `12640/12641__config_on` (loại bởi D-068 — GT config")
    A("  không tái lập), 1 ca `CVE-2019-6341__unresolved` (chạy được nhưng **không chấm**, D-024).")
    A("- 3 ca `CVE-2021-41773` đã clone sang labtest (`armu-83w/76a/5tm` @ `127.0.0.1:19032–19034`)")
    A("  và PASS **marker-equivalence** (nginx chuyển `%2e` nguyên vẹn, direct == ingress);")
    A("  evidence: `verify-41773/` (D-078.1/2).")
    A("- 6 ca `fixture cần dựng lại` (13671 ×2, 6553 ×2, 2745 ×2) đã được dựng lại **trên clone** và")
    A("  verify trong Phase-2; source gốc không bị sửa.")
    A("- `source_*` lấy nguyên từ `design-65-case-map-2026-11-06.csv` (vm / container / container_port);")
    A("  ô nào thiếu dữ liệu đóng băng thì ghi `chưa ghi` + blocker, **không** suy đoán.")
    A("- Bảng này là evaluator-side: có `case_id`, CVE và GT-adjacent info. **Không** đưa cho scanner.")
    A("- Chưa dựng ingress trên VM, chưa chạy lab, chưa benchmark trong lần sinh bảng này.")
    A("")
    return "\n".join(L) + "\n"


# --------------------------------------------------------------------------- #
# writer
# --------------------------------------------------------------------------- #
def emit(path: Path, text: str, check: bool, report: list) -> bool:
    """Write ``text`` to ``path`` unless it is already byte-identical.

    Returns True when the on-disk content already matched (idempotent).
    """
    current = path.read_text(encoding="utf-8") if path.exists() else None
    if current == text:
        report.append((path, "unchanged"))
        return True
    report.append((path, "would-write" if check else "wrote"))
    if not check:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return False


def check_nginx_consistency(rows) -> None:
    """Every host the Phase-1 ingress routes must be a ``ready`` Phase-1 case.

    Catches the drift that would silently serve the wrong fixture: a map
    regenerated with a different seed while `nginx/ingress-hostname.conf` still
    names the old hostnames.  Only real directives are considered (a commented
    ``# `server_name _` ...`` line is not a directive), and a catch-all
    ``server_name _;`` is allowed.

    The check is one-directional (``declared ⊆ ready``) because the Phase-2
    fold-in marks 62 cases ready while this Phase-1 ingress still routes only
    the 2 pilot hostnames.  Routing a *non-ready* host is still a hard error.
    """
    conf = ARMU / "nginx" / "ingress-hostname.conf"
    if not conf.exists():
        return
    text = conf.read_text(encoding="utf-8")
    declared = {
        name
        for name in re.findall(r"(?m)^\s*server_name\s+([^;]+);", text)
        if name != "_"
    }
    ready = {row["hostname"] for row in rows if row["status"] == "ready"}
    unexpected = declared - ready
    if unexpected:
        print(
            f"FATAL: {conf.relative_to(ROOT)} routes hostnames that are not ready: "
            f"{sorted(unexpected)} (ready={sorted(ready)})",
            file=sys.stderr,
        )
        raise SystemExit(2)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="verify the outputs are up to date without writing")
    args = parser.parse_args(argv)

    anchors = verify_anchors()
    cases_doc = json.loads(CASES.read_text(encoding="utf-8"))
    elig = json.loads(ELIG.read_text(encoding="utf-8"))
    design_rows = load_design_rows()

    tokens, token_meta = build_tokens(
        [c["case_id"] for c in cases_doc["cases"]],
        {c["case_id"]: c.get("cve_id", "") for c in cases_doc["cases"]},
    )
    rows = build_rows(cases_doc, elig, design_rows, tokens, token_meta)
    rows_p2 = apply_phase2_status(rows)
    check_nginx_consistency(rows)

    outputs = [
        (OUT_MAP, render_map(anchors, rows, tokens, token_meta)),
        (OUT_CSV, csv_text(rows_p2)),
        (OUT_MD, render_md(anchors, rows_p2, tokens, token_meta)),
        (OUT_READY, render_ready_doc(rows, tokens)),
    ]

    report: list = []
    drift = False
    for path, text in outputs:
        unchanged = emit(path, text, args.check, report)
        drift = drift or not unchanged

    for path, state in report:
        print(f"{state:>10}  {path.relative_to(ROOT)}")

    print(json.dumps({
        "cases": len(rows_p2),
        "scored": sum(1 for r in rows_p2 if r["scored"] == "yes"),
        "non_scored": sum(1 for r in rows_p2 if r["scored"] == "no"),
        "ready": sum(1 for r in rows_p2 if r["status"] == "ready"),
        "pending": sum(1 for r in rows_p2 if r["status"] == "pending"),
        "phase2_foldin": PHASE2_FOLDIN_DATE,
        "phase1_map_ready": sum(1 for r in rows if r["status"] == "ready"),
        "token_length": token_meta["token_length"],
        "token_length_extended": token_meta["token_length_extended"],
        "tokens_unique": len(set(tokens.values())),
        "collisions_resolved": token_meta["collisions_resolved"],
        "filtered_candidates": token_meta["filtered_candidates"],
        "seed_sha256": sha256_text(SEED),
        "pilot_tokens": {cid: tokens[cid] for cid in sorted(PILOT)},
    }, ensure_ascii=False, indent=2))

    if args.check and drift:
        print("DRIFT: outputs are not up to date", file=sys.stderr)
        return 1
    return 0


def csv_text(rows) -> str:
    import io

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({k: row.get(k, "") for k in CSV_FIELDS})
    return buf.getvalue()


if __name__ == "__main__":
    raise SystemExit(main())
