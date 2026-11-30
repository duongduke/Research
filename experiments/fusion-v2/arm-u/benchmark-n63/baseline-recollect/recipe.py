#!/usr/bin/env python3
"""recipe.py — the fixed acquisition recipe for the D-088 baseline re-collection.

What the recipe is
------------------
For each of the 63 cohort cases, the recipe is the set of **mapping probes that
can produce an accepted observation**, i.e. probes whose frozen
``validation.status == "verified"`` *and* that have a
``build_inputs.VERIFIED_EXTRACTORS`` spec.  Anything else cannot emit a value
under the G7 gate, so requesting it would spend budget for no evidence; it is
listed as ``not_run`` **with a reason** in the plan (never silently skipped).

Everything the recipe reads is either frozen public-source material (the
collector mapping) or the allowlisted cohort fields (case_id / cve_id / token /
hostname / ingress_url / app_group).  No build, config state or label is read:
:mod:`cohort` refuses to hand those over.

Policy switch (must be frozen before the campaign)
--------------------------------------------------
D-089 §1 (ACCEPTED, 2026-11-12) refines D-088 §1: the campaign default is
:data:`POLICY_PINNED_OBSERVATION_POST` — read-only **GET/HEAD plus exactly the
three frozen verified observation POST probes**, allowlisted by ``(CVE, probe)``
(:data:`PINNED_OBSERVATION_POST_PROBES`).  It is *not* a general POST policy: a
verified POST probe outside the allowlist is recorded ``not_run``
(``method_not_in_policy:POST``) and its predicate stays ``Unknown``.

The three pinned probes carry their benign wire requests *effective*, i.e. with
the mapping's inline prose stripped and every body replaced by the body the
frozen evidence records as sent (:data:`REQUEST_PINS`):

* ``CVE-2024-10924`` ``probe_two_fa_route`` — ``POST
  /?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding``, ``Content-Type:
  application/json``, wire body ``{}`` (route-existence observation only; no
  ``user_id``/``login_nonce``/cookie/auth).  The mapping body is
  ``"{}  # KHÔNG gửi nonce/user_id …"``: the inline ``# …`` is a mapping note,
  **not** wire bytes.
* ``CVE-2023-6553`` ``probe_direct_file_reachable`` — ``POST
  /wp-content/plugins/backup-backup/includes/backup-heart.php``, **no body**,
  exactly the 18 benign ``Content-*`` headers of the mapping (``Content-Url:
  http://<target>`` stays literal); no filter chain, no upload, no execution.
* ``CVE-2022-21661`` ``probe_fixture_route`` — ``POST /wp-admin/admin-ajax.php``,
  ``Content-Type: application/x-www-form-urlencoded``, body = the benign numeric
  body pinned in ``captures-v4/MANIFEST-2026-10-25.md``.  The mapping's
  placeholder body ``action=ecsload&ecs_ajax_settings={…}&query={…}`` is **never**
  sent: the lab answers ``400 + "0"`` (the mapping's own ``ambiguity_when``), so
  the placeholder would destroy the probe.

The two alternatives stay selectable and named in the recipe document:
:data:`POLICY_GET_HEAD` (GET/HEAD only; all three POST probes ``not_run``) and
:data:`POLICY_VERIFIED_POST` (also sends any verified POST probe).  See
``offline-review/N63-BASELINE-RECIPE-2026-11-12.md`` §8 for the recorded choice.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FUSION_ROOT = HERE.parents[2]                 # experiments/fusion-v2
REPO = FUSION_ROOT.parents[1]                 # workspace root
METHODS_DIR = REPO / "experiments" / "methods"
for _path in (REPO, FUSION_ROOT, METHODS_DIR, HERE):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import build_inputs  # noqa: E402  (frozen extractor specs + hash-pinned mapping loader)

RECIPE_VERSION = "rq-c1/n63-baseline-recipe/1"

#: Campaign default (D-089 §1): GET/HEAD + exactly the three pinned observation POST probes.
POLICY_PINNED_OBSERVATION_POST = "pinned_observation_post"
#: Opt-out: read-only GET/HEAD only (the pre-D-089 constraint).
POLICY_GET_HEAD = "get_head_only"
#: Opt-out: also send **any** verified POST probe (not just the three pinned ones).
POLICY_VERIFIED_POST = "verified_post_allowed"
POLICIES = (POLICY_PINNED_OBSERVATION_POST, POLICY_GET_HEAD, POLICY_VERIFIED_POST)
ALLOWED_METHODS = {
    POLICY_GET_HEAD: ("GET", "HEAD"),
    POLICY_PINNED_OBSERVATION_POST: ("GET", "HEAD", "POST"),
    POLICY_VERIFIED_POST: ("GET", "HEAD", "POST"),
}

#: The only ``(CVE, probe)`` pairs whose POST request the default policy sends
#: (D-089 §1: allowlist by CVE/check, not a general POST policy).
PINNED_OBSERVATION_POST_PROBES = frozenset({
    ("CVE-2022-21661", "probe_fixture_route"),
    ("CVE-2023-6553", "probe_direct_file_reachable"),
    ("CVE-2024-10924", "probe_two_fa_route"),
})

#: mapping ``method.max_requests_per_case`` (frozen contract §2).  Asserted, not enforced
#: by truncation: a case that needs more is a recipe bug, not a case to drop.
MAX_REQUESTS_PER_CASE = 20

#: ``(CVE, probe)`` -> capture dialect used by the frozen extractor.
#: ``None`` = the extractor regex reads the wire response as-is.
#: Any other value is a :data:`projection.PROJECTIONS` id.  A verified probe with
#: an extractor spec but no row here is a hard error in :func:`build_recipe`
#: (fail closed) — this is what stops a new extractor from being fed the wrong text.
CAPTURE_DIALECT = {
    # ---- wire-dialect extractors ---------------------------------------- #
    ("CVE-2014-3704", "observe_xgenerator_drupal"): None,
    ("CVE-2018-7600", "observe_xgenerator_drupal"): None,
    ("CVE-2019-6341", "observe_xgenerator_drupal"): None,   # not in the 63 cohort (Unresolved)
    ("CVE-2020-13671", "observe_xgenerator_drupal"): None,
    ("CVE-2017-1001000", "probe_rest_root"): None,
    ("CVE-2021-29447", "observe_php_version"): None,
    ("CVE-2021-41773", "observe_server_header"): None,
    ("CVE-2021-24917", "observe_plugin_readme_version"): None,
    ("CVE-2021-24917", "probe_secret_login_redirect"): None,
    ("CVE-2023-3460", "observe_plugin_readme_version"): None,
    ("CVE-2023-3460", "probe_um_register_form"): None,
    ("CVE-2023-23752", "observe_joomla_version"): None,
    ("CVE-2023-23752", "probe_config_application_public"): None,
    ("CVE-2023-6553", "observe_plugin_readme_version"): None,
    ("CVE-2022-21661", "probe_fixture_route"): None,
    ("CVE-2024-10924", "probe_two_fa_route"): None,
    # ---- annotated dialects (mapping regex reads a projection line) ------ #
    ("CVE-2015-3440", "observe_wp_generator"): "wp_generator_colon",
    ("CVE-2017-1001000", "observe_wp_generator"): "wp_generator_colon",
    ("CVE-2023-2745", "observe_wp_generator"): "wp_generator_colon",
    ("CVE-2019-8942", "observe_wp_generator"): "wp_generator_meta_colon",
    ("CVE-2021-29447", "observe_wp_generator"): "wp_generator_meta_colon",
    ("CVE-2022-21661", "observe_wp_generator"): "wp_generator_meta_colon",
    ("CVE-2024-10924", "observe_wp_generator"): "wp_generator_meta_arrow",
    ("CVE-2024-10924", "observe_plugin_asset_version"): "rsssl_asset_ver",
    ("CVE-2022-21661", "observe_fixture_asset_version"): "ecs_fixture_asset",
    ("CVE-2023-5798", "probe_home_no_assistant_version"): "assistant_asset",
    ("CVE-2023-6553", "probe_direct_file_reachable"): "response_bytes",
}

#: Probe requests pinned to their **benign wire request** (D-089 §1).  Two kinds:
#:
#: * a mapping body that is a **placeholder** and would destroy the probe
#:   (CVE-2022-21661: sent literally, the lab answers ``400 + "0"`` = the
#:   mapping's own ``ambiguity_when``), and
#: * a mapping body that embeds a **prose note** (CVE-2024-10924: the inline
#:   ``# KHÔNG gửi nonce/user_id …`` is a note, not wire bytes) and a probe whose
#:   pin is "no body at all" (CVE-2023-6553).
#:
#: ``body_source`` / ``body_note`` are written into the plan next to every step so
#: the executed request is auditable without re-reading the mapping.  The frozen
#: mapping (``02eede51…``) is never edited.
REQUEST_PINS = {
    ("CVE-2022-21661", "probe_fixture_route"): {
        "body": ('action=ecsload&ecs_ajax_settings={"post_id":1,"current_page":1,"max_num_pages":10,'
                 '"widget_id":"abc123","theme_id":1}&query={"tax_query":[{"field":"term_taxonomy_id",'
                 '"terms":["1"]}]}'),
        "body_source": "experiments/methods/captures-v4/MANIFEST-2026-10-25.md",
        "body_note": "mapping body is 'action=ecsload&ecs_ajax_settings={…}&query={…}' (placeholders); "
                     "this is the benign body the frozen capture manifest records as sent (no SLEEP/injection)",
    },
    ("CVE-2024-10924", "probe_two_fa_route"): {
        "body": "{}",
        "body_source": "notes/collector-mapping-30cve.md (probe_two_fa_route.request.body, "
                       "inline note stripped) + experiments/methods/captures-v2/CVE-2024-10924/"
                       "8081-2fa-on-POST-skip_onboarding.txt (curl -d \"{}\")",
        "body_note": "mapping body is '{}  # KHÔNG gửi nonce/user_id — chỉ dò sự tồn tại route': the "
                     "inline '# …' is a mapping note, not part of the wire body, so the wire body is "
                     "exactly '{}' (runtime.policy.wire_body applies the identical rule). The "
                     "'Content-Type: application/json' header comes from the mapping request. "
                     "Route-existence observation only: no user_id/login_nonce, no cookie, no auth.",
    },
    ("CVE-2023-6553", "probe_direct_file_reachable"): {
        "body": None,
        "body_source": "notes/collector-mapping-30cve.md (probe_direct_file_reachable.request declares "
                       "no body field)",
        "body_note": "no wire body: the probe is a bodiless POST carrying exactly the mapping's 18 benign "
                     "Content-* headers (Content-Url stays the literal 'http://<target>'); no filter "
                     "chain, no random header, no upload, no command execution.",
    },
}

#: Probes deliberately outside this re-collection, with the reason recorded in the plan.
NOT_IN_RECIPE = {
    ("CVE-2021-42013", "observe_server_header"): (
        "CVE-2021-42013 is excluded from the N=63 cohort (D-080 pending-equivalence: the nginx "
        "ingress rejects the double-encoded traversal at URI parse time); its extractor also reads a "
        "double-prefixed 'Server: Server:' annotation that a wire response cannot produce"
    ),
}


#: **State-changing probes are never part of this acquisition plan.** The D-088
#: baseline is a read-only GET/HEAD re-collection; D-107's
#: ``probe_comment_content_full`` posts one comment (and needs a restore), so it is
#: refused by name here instead of relying on "no extractor spec" — a future
#: extractor must not be able to pull a mutating probe into the baseline.
STATE_CHANGING_OUT_OF_BASELINE = frozenset({
    ("CVE-2015-3440", "probe_comment_content_full"),      # D-107, 2026-11-23
})

#: **GĐ4 (D-110/D-111, 2026-11-25): the authenticated-arm probes are out of the
#: unauth baseline.**  The D-088/D-089 baseline re-collects level-1 evidence over
#: plain HTTP with no credential; D-110 opens a *separate* arm whose probes attach a
#: lab-provisioned credential (and the 7602 version signal is unauth but belongs to
#: the same amendment).  They are recorded ``not_run`` **by name and reason**, exactly
#: like the D-107 state-changing probe — never dropped silently and never run
#: unauthenticated, which would produce a fabricated negative.
AUTH_ARM_OUT_OF_BASELINE = frozenset({
    ("CVE-2021-29447", "probe_author_upload"),
    ("CVE-2019-8942", "probe_upload_capable_author"),
    ("CVE-2018-7602", "probe_authenticated_session"),
    ("CVE-2018-7602", "observe_changelog_version"),
})


class RecipeError(RuntimeError):
    """The recipe cannot be built deterministically from the frozen inputs."""


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def wire_headers(headers) -> list:
    """Headers actually sent: entries without ':' are mapping notes ("no Referer").

    Mirrors ``runtime.policy._header_pairs`` (asserted by the phase-27 test).
    """
    out = []
    for entry in headers or []:
        if not isinstance(entry, str) or ":" not in entry:
            continue
        name, _, value = entry.partition(":")
        out.append([name.strip().lower(), value.strip()])
    return out


def _request_key(method: str, path: str, headers: list, body) -> str:
    payload = json.dumps({"method": method.upper(), "path": path, "headers": headers, "body": body},
                         sort_keys=True, ensure_ascii=False)
    return sha256_text(payload)[:16]


def _probes_for(mapping: dict, cve_id: str) -> list:
    return list(((mapping.get(cve_id) or {}).get("method") or {}).get("probes") or [])


def _method_allowed(policy: str, cve_id: str, probe_id: str, method: str) -> bool:
    """Is ``method`` allowed for this probe under ``policy`` (D-089 §1)?"""
    if method not in ALLOWED_METHODS[policy]:
        return False
    if method != "POST":
        return True
    if policy == POLICY_VERIFIED_POST:
        return True
    # POLICY_PINNED_OBSERVATION_POST: POST only for the three allowlisted pairs.
    return (cve_id, probe_id) in PINNED_OBSERVATION_POST_PROBES


def build_recipe(mapping: dict, cohort: dict, *,
                 policy: str = POLICY_PINNED_OBSERVATION_POST,
                 mapping_sha256: str = None) -> dict:
    """Build the deterministic per-case request plan."""
    if policy not in POLICIES:
        raise RecipeError(f"unknown method policy {policy!r}; expected one of {POLICIES}")
    allowed = ALLOWED_METHODS[policy]
    cases_out: dict = {}
    requests_out: dict = {}

    for case in cohort["cases"]:
        case_id, cve_id, token = case["case_id"], case["cve_id"], case["token"]
        if cve_id not in mapping:
            raise RecipeError(f"case {case_id}: CVE {cve_id} is not in the frozen mapping")
        steps, excluded = [], []
        for probe in _probes_for(mapping, cve_id):
            probe_id = probe.get("id")
            status = ((probe.get("validation") or {}).get("status"))
            spec = build_inputs.VERIFIED_EXTRACTORS.get((cve_id, probe_id))
            request = probe.get("request") or {}
            reason = None
            if (cve_id, probe_id) in NOT_IN_RECIPE:
                reason = "out_of_cohort"
            elif (cve_id, probe_id) in STATE_CHANGING_OUT_OF_BASELINE:
                reason = "state_changing_out_of_scope"
            elif (cve_id, probe_id) in AUTH_ARM_OUT_OF_BASELINE:
                reason = "auth_arm_out_of_scope"
            elif status != "verified":
                reason = f"probe_not_verified:{status}"
            elif spec is None:
                reason = "no_verified_extractor_mapping"
            elif (cve_id, probe_id) not in CAPTURE_DIALECT:
                raise RecipeError(
                    f"{cve_id}/{probe_id}: verified probe with an extractor spec but no capture dialect "
                    "declared in recipe.CAPTURE_DIALECT (fail closed)"
                )
            if reason is None and not _method_allowed(
                    policy, cve_id, probe_id, str(request.get("method", "")).upper()):
                reason = f"method_not_in_policy:{str(request.get('method', '')).upper()}"
            if reason is not None:
                excluded.append({
                    "probe_id": probe_id,
                    "reason": reason,
                    "requested_method": str(request.get("method", "")).upper() or None,
                    "requested_path": request.get("path"),
                    "status": "not_run",
                })
                continue

            method = str(request["method"]).upper()
            path = request["path"]
            pin = REQUEST_PINS.get((cve_id, probe_id)) or {}
            body = pin.get("body", request.get("body"))
            headers = wire_headers(request.get("headers"))
            key = _request_key(method, path, headers, body)
            step = {
                "probe_id": probe_id,
                "condition_id": probe.get("maps_to"),
                # R4 (same response, several conditions) is declared on the frozen
                # extractor spec, not on the mapping probe block.
                "also_maps_to": list(spec.get("also_maps_to") or []),
                "request_id": key,
                "method": method,
                "path": path,
                "headers": [f"{name}: {value}" for name, value in headers],
                "body": body,
                "body_source": pin.get("body_source"),
                "body_note": pin.get("body_note"),
                "url": case["ingress_url"].rstrip("/") + path,
                "capture_dialect": CAPTURE_DIALECT[(cve_id, probe_id)],
                "extractor": {
                    "regex": spec["regex"],
                    "kind": spec["kind"],
                    "product": spec["product"],
                    "extractor_source": "experiments/methods/build_inputs.py::VERIFIED_EXTRACTORS",
                },
                "status": "planned",
            }
            steps.append(step)
            record = requests_out.setdefault(key, {
                "request_id": key,
                "method": method,
                "path": path,
                "headers": step["headers"],
                "body": body,
                "app_groups": [],
                "cases": [],
                "probes": [],
            })
            if case["app_group"] not in record["app_groups"]:
                record["app_groups"].append(case["app_group"])
            if case_id not in record["cases"]:
                record["cases"].append(case_id)
            if probe_id not in record["probes"]:
                record["probes"].append(probe_id)

        if len(steps) > MAX_REQUESTS_PER_CASE:
            raise RecipeError(f"case {case_id}: {len(steps)} probe requests > max_requests_per_case "
                              f"{MAX_REQUESTS_PER_CASE}")
        # probes that share one wire request (same method/path/headers/body) share a request_id
        by_request: dict = {}
        for step in steps:
            by_request.setdefault(step["request_id"], []).append(step["probe_id"])
        for step in steps:
            shared = by_request[step["request_id"]]
            if len(shared) > 1:
                step["shared_request_with"] = [p for p in shared if p != step["probe_id"]]

        cases_out[case_id] = {
            "cve_id": cve_id,
            "token": token,
            "app_group": case["app_group"],
            "ingress_url": case["ingress_url"],
            "steps": steps,
            "excluded_probes": excluded,
        }

    n_steps = sum(len(c["steps"]) for c in cases_out.values())
    n_requests = len({(c["token"], step["request_id"])
                      for c in cases_out.values() for step in c["steps"]})
    doc = {
        "schema": RECIPE_VERSION,
        "decision": "D-088 §1 (fixed acquisition recipe) refined by D-089 §1 "
                    "(three pinned observation POST probes + 6553 completeness fix)",
        "generated_by": "experiments/fusion-v2/arm-u/benchmark-n63/baseline-recollect/recipe.py",
        "method_policy": policy,
        "method_policy_note": {
            POLICY_PINNED_OBSERVATION_POST:
                "D-089 §1 campaign default: read-only GET/HEAD plus exactly the three pinned "
                "observation POST probes (allowlist by (CVE, probe): "
                "CVE-2022-21661/probe_fixture_route, CVE-2023-6553/probe_direct_file_reachable, "
                "CVE-2024-10924/probe_two_fa_route). Any other POST probe is not_run "
                "(method_not_in_policy) — this is not a general POST policy",
            POLICY_GET_HEAD: "read-only GET/HEAD only; the 3 verified POST probes are recorded not_run "
                             "(method_not_in_policy) and their predicates stay Unknown",
            POLICY_VERIFIED_POST: "also sends **any** verified POST probe, not only the three pinned "
                                  "ones; the three pinned bodies are still applied; requires an explicit "
                                  "freeze decision",
        }[policy],
        "allowed_methods": list(allowed),
        "allowed_post_probes": sorted(f"{cve}/{probe}" for cve, probe in PINNED_OBSERVATION_POST_PROBES),
        "request_pins": {f"{cve}/{probe}": {key: pin.get(key) for key in
                                            ("body", "body_source", "body_note")}
                         for (cve, probe), pin in sorted(REQUEST_PINS.items())},
        "label_free_inputs": {
            "cohort_fields_read": ["case_id", "cve_id", "token", "hostname", "ingress_url", "app_group"],
            "cohort_fields_never_read": ["ground_truth_label", "label_branch", "build", "config_state",
                                         "clone_backend_port", "clone_container", "gate", "gate_log",
                                         "gate_evidence_ref"],
            "non_cohort_inputs": ["notes/collector-mapping-30cve.md (frozen, hash-pinned)",
                                  "build_inputs.VERIFIED_EXTRACTORS (frozen extractor specs)"],
            "note": "no build/version/label is a recipe input; version enters only from the fresh HTTP "
                    "capture at extraction time",
        },
        "mapping": {"path": str(REPO / "notes" / "collector-mapping-30cve.md"),
                    "sha256": mapping_sha256 or build_inputs.MAPPING_SHA256,
                    "sha256_source": "build_inputs.load_mapping() hash check"},
        "manifest": {"path": cohort["manifest_path"], "sha256": cohort["manifest_sha256"],
                     "benchmark_id": cohort["benchmark_id"], "n": cohort["n"]},
        "limits": {"max_requests_per_case": MAX_REQUESTS_PER_CASE,
                   "redirects_followed": False,
                   "transport": "runtime.transport.HttpTransport (no proxy, no redirect follow)",
                   "gate": "runtime.policy.validate_check_request (method/path/header/body + loopback-or-ingress)"},
        "totals": {
            "n_cases": len(cases_out),
            "n_probe_steps": n_steps,
            "n_wire_requests": n_requests,
            "n_not_run_probes": sum(len(c["excluded_probes"]) for c in cases_out.values()),
            "n_probe_steps_by_method": _count_by([s["method"] for c in cases_out.values() for s in c["steps"]]),
            "n_not_run_by_reason": _count_by([e["reason"] for c in cases_out.values()
                                              for e in c["excluded_probes"]]),
        },
        "requests": [requests_out[key] for key in sorted(requests_out)],
        "cases": cases_out,
    }
    return doc


def _count_by(values) -> dict:
    out: dict = {}
    for value in values:
        out[value] = out.get(value, 0) + 1
    return out


def render_table(recipe: dict) -> str:
    """Markdown table: request × app-family × extractor field (Deliverable 1)."""
    lines = [
        "| # | request | app family | probes | condition(s) | extractor field | extractor kind | dialect | policy |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    index = 0
    for request in recipe["requests"]:
        probes, conditions, fields, kinds, dialects = [], [], [], [], []
        for case in recipe["cases"].values():
            for step in case["steps"]:
                if step["request_id"] != request["request_id"]:
                    continue
                if step["probe_id"] not in probes:
                    probes.append(step["probe_id"])
                    conditions.append(step["condition_id"] + (
                        " + " + ", ".join(step["also_maps_to"]) if step["also_maps_to"] else ""))
                    fields.append(step["extractor"]["regex"])
                    kinds.append(step["extractor"]["kind"])
                    dialects.append(step["capture_dialect"] or "wire")
        index += 1
        lines.append(
            f"| {index} | `{request['method']} {request['path']}` | {', '.join(request['app_groups'])} | "
            f"{', '.join(probes)} | {'; '.join(conditions)} | "
            f"{'; '.join('`' + f + '`' for f in fields)} | {', '.join(kinds)} | {', '.join(dialects)} | "
            f"{'run' if request['method'] in recipe['allowed_methods'] else 'not_run'} |"
        )
    return "\n".join(lines)
