"""Phase 53 — the two defects of the round-2 targeted measure (OFFLINE, D-108 PROPOSED).

Both defects were measured on the 2026-11-24 round-2 re-measure
(``arm-u/benchmark-n63/offline-review/TARGETED-MEASURE-D107-D106-round2-2026-11-24.md``,
CURRENT_STATE §232).  Nothing here touches a target: mock providers, ``FakeTransport``,
a stub ``subprocess.run`` and ``tmp_path`` only.  No API, lab, docker, nuclei binary
or benchmark.

1. **An admitted D-106 draft could not be dispatched.**  The nuclei runner attached
   to the assessment is built for the approved **stock** template, i.e. with
   ``pinned_stock=True`` (``cli._assess_candidate_pins`` → ``_assess_adapters``).
   ``Coordinator._bind_native_runner`` then bound the model draft **without**
   overriding that flag, so ``bind_candidate`` re-read the draft projection under
   the pinned-stock gate.  That gate refuses every model document by construction
   (here: ``info.classification.cve-id`` ≠ the draft's own template id — a
   projection carries no ``rq_c1``, so the id rule is what fires), the binding came
   back ``bound: False`` — and the coordinator still added the check id to
   ``_native_checks``, so the next ``run()`` raised
   ``requested template '<draft id>' does not match the pinned template
   'CVE-2019-6340'`` at ``stage=preflight``.  Fixed by binding a generated draft
   under the **draft gate** (``pinned_stock=False``) and by routing a check whose
   binding failed to the read-only HTTP path instead of the runner.  The
   pinned-stock gate is untouched for the real stock templates.

2. **A state-changing probe's obligation was dropped by the routing wrapper.**  The
   ``state_changes`` block (entries with ``origin_admission``/``resolved_ips``, the
   restore descriptor) lives on the **inner** ``LiveAdapter``; the
   ``WpscanRoutingAdapter``/``NucleiReplayAdapter`` wrapper only delegated the
   lookup, so ``cli.py`` — which reads the wrapper — reported
   ``state_changes: {n: 0, "no state-changing probe ran"}`` although the D-107 POST
   had run and needed a restore.  Fixed in ``NucleiReplayAdapter.provenance()``: the
   inner block is merged verbatim (tagged ``state_changes_source: inner-adapter``).
   The model-visible observation record is unchanged (``state_changing`` +
   ``restore_required`` only, no schema/restore detail).

Reachability note for test 1: the live 2026-11-24 mapping amendment promotes
``probe_jsonapi_route`` to ``verified``, so a *deciding* check now covers
``p_jsonapi_route_on`` and the D-106 trigger legitimately does not open for
CVE-2019-6340 any more (``blocked_by_existing_check``).  The *dispatch* defect the
round-2 run hit is downstream of the trigger, so test 1 forces the trigger with a
test double to exercise the round-2 shape (admitted draft + stock-built runner).
The trigger itself is covered by ``test_phase49``/``test_phase51``.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import socket
import types
from pathlib import Path

import pytest
import yaml

import cli
import runtime.state_changing as state_changing
from adapters.demo import WpscanRoutingAdapter
from adapters.live import LiveAdapter, load_live_contracts
from adapters.nuclei import NucleiReplayAdapter
from provider.base import MockProvider
from provider.interpreter import MockContractInterpreter
from runtime.coordinator import APPROVED_TRIGGER_BRANCH, Coordinator
from runtime.nuclei_matchers import (
    PINNED_STOCK_GATE,
    PinnedStockGateError,
    load_pinned_artifact,
)
from runtime.nuclei_runner import (
    FixtureNucleiRunner,
    SubprocessNucleiRunner,
)
from runtime.raw_manifest import RawManifest
from runtime.state_changing import CHECK_ID as D107_CHECK
from runtime.state_changing import CVE_ID as CVE_3440
from runtime.template_research import (
    DRAFTER_ROLE,
    MockTemplateDrafter,
    nuclei_template_projection,
)
from runtime.transport import FakeTransport
from runtime.wpscan_runner import FixtureWpscanRunner

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]

URL = "http://127.0.0.1:8830"

# --- CVE-2019-6340 (D-106 condition draft) -------------------------------- #
CVE_6340 = "CVE-2019-6340"
CASE_6340 = "CVE-2019-6340__rest_on_869"
JSONAPI_CONDITION = "p_jsonapi_route_on"
#: the *document* id the drafter writes (this is what the runner is bound to)
DRAFT_DOC_ID = "cve-2019-6340-state-draft"
#: the check id the contract layer uses for the same candidate
DRAFT_CHECK = "draft_2019_6340_jsonapi_route"
STOCK_TEMPLATE = FUSION_ROOT.parent / "methods" / "nuclei" / "templates" / "CVE-2019-6340.yaml"
STOCK_SHA256 = "6a345d9fb356be17930b848006b79dd3210a33f27dc4a637e651c421f8f10e67"
DRAFT_PATH = "/jsonapi/node/article"
DRAFT_HEADERS = ["Accept: application/vnd.api+json"]
POSITIVE_BODY = '{"data": [], "links": {}, "jsonapi": {"version": "1.0"}}'

# --- CVE-2015-3440 (D-107 state-changing probe) --------------------------- #
CASE_3440 = "CVE-2015-3440__vuln"
CASE_12625 = "CVE-2020-12625__1_4_3"


# --------------------------------------------------------------------------- #
# helpers — the D-106 draft run
# --------------------------------------------------------------------------- #
def _d106_document() -> dict:
    """The D-106 state draft for ``p_jsonapi_route_on`` (the measured request)."""
    return {
        "id": DRAFT_DOC_ID,
        "info": {
            "name": "Drupal JSON:API collection route enabled",
            "author": "phase 52 test double (offline)",
            "severity": "info",
            "classification": {"cve-id": CVE_6340},
            "metadata": {"product": "drupal", "product_tokens": ["drupal"]},
        },
        "http": [{
            "method": "GET",
            "path": [f"{{{{BaseURL}}}}{DRAFT_PATH}"],
            "headers": list(DRAFT_HEADERS),
            "matchers-condition": "and",
            "matchers": [
                {"type": "status", "status": [200]},
                {"type": "dsl", "dsl": ["regex(body, '(?i)\"data\"')"]},
            ],
        }],
        "rq_c1": {
            "check_id": DRAFT_CHECK,
            "cve_id": CVE_6340,
            "product": "drupal",
            "product_tokens": ["drupal"],
            "access_model": "unauth",
            "request_class": "read_only",
            "assertion": JSONAPI_CONDITION,
            "assertion_kind": "state",
            "match": "status == 200 && regex(body, '(?i)\"data\"')",
            "contract": {
                "true_when": {"pattern": "(?s)HTTP/1\\.[01]\\s+200\\b.*?\"data\"",
                              "on": "excerpt"},
                "ambiguity_when": {
                    "pattern": "(?m)^HTTP/1\\.[01]\\s+(?:401|403|404|406|500)\\b",
                    "on": "excerpt"},
            },
            "source_references": [{"surface_id": "drupal8_jsonapi_collection_route"}],
        },
    }


class _Planner(MockProvider):
    """Pick a preferred task (exact check id or prefix) when it is a candidate."""

    role = "coordinator"

    def __init__(self, preference="draft_"):
        if isinstance(preference, str):
            preference = (preference,)
        self.preference = tuple(preference)

    def _preferred(self, check_id) -> bool:
        text = str(check_id or "")
        return any(text == item or text.startswith(item) for item in self.preference)

    def _coordinator(self, ctx: dict) -> dict:
        candidates = ctx.get("candidate_tasks") or []
        if not candidates:
            return {"kind": "plan", "stop": True, "stop_reason": "no-candidate-task"}
        chosen = next((item for item in candidates
                       if self._preferred(item.get("check_id"))), None)
        chosen = chosen or candidates[0]
        return {"kind": "plan", "stop": False, "task_id": chosen.get("task_id"),
                "discriminating_question": chosen.get("discriminating_question"),
                "why_useful": chosen.get("why_useful")}


def _forced_d106_trigger(monkeypatch) -> None:
    """Force the D-106 branch for ``p_jsonapi_route_on`` (see the module docstring).

    Only the *trigger* is stubbed: everything downstream (sources, drafter, schema
    validation, gate, admission, binding, dispatch, claim) runs for real.
    """
    real = Coordinator._generation_trigger

    def trigger(self, status):
        if status != "approved":
            return real(self, status)
        return {
            "branch": APPROVED_TRIGGER_BRANCH,
            "applies": True,
            "catalog_status": status,
            "condition": JSONAPI_CONDITION,
            "candidates": [JSONAPI_CONDITION],
            "blocked_by_existing_check": [],
            "has_cve_description": True,
            "has_supported_observation": True,
            "surfaces": ["drupal8_jsonapi_collection_route"],
            "reasons": [],
            "decision": "D-106 (forced by test_phase53)",
        }

    monkeypatch.setattr(Coordinator, "_generation_trigger", trigger)


def _fake_nuclei_subprocess(*, matching_doc_id: str, body: str = POSITIVE_BODY,
                            path: str = DRAFT_PATH):
    """A stub ``subprocess.run`` writing one JSONL record + one rr dump.

    The template tag is read from the ``-t`` YAML, so the same stub serves the
    stock-template run (no match: a different document id) and the draft run
    (match).  The dump markers carry the full request URL, exactly as nuclei writes
    them, so the runner can bind the JSONL match to its own response.
    """
    calls = {"argv": []}

    def run(argv, **kwargs):
        calls["argv"].append(list(argv))
        target = argv[argv.index("-u") + 1]
        out = Path(argv[argv.index("-o") + 1])
        rr_dir = Path(argv[argv.index("-srd") + 1]) / "http"
        rr_dir.mkdir(parents=True, exist_ok=True)
        tagged = yaml.safe_load(Path(argv[argv.index("-t") + 1]).read_text())["id"]
        response = (
            "HTTP/1.1 200 OK\n"
            "Content-Type: application/vnd.api+json\n"
            f"Content-Length: {len(body.encode())}\n\n{body}"
        )
        full = target.rstrip("/") + path
        if tagged == matching_doc_id:
            out.write_text(json.dumps({
                "template-id": tagged,
                "matcher-status": True,
                "url": full,
                "matched-at": full,
                "response": response,
            }) + "\n", encoding="utf-8")
        else:
            out.write_text("", encoding="utf-8")
        dump = (
            f"[{tagged}] Dumped HTTP request for {full}\n"
            f"GET {path} HTTP/1.1\nHost: 127.0.0.1:8830\n"
            "Accept: application/vnd.api+json\n\n"
            f"[{tagged}] Dumped HTTP response for {full}\n" + response
        )
        (rr_dir / "capture.txt").write_text(dump, encoding="utf-8")
        return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    return run, calls


def _stock_runner(services, tmp_path, subprocess_runner, **overrides) -> SubprocessNucleiRunner:
    """The runner ``cli._assess_adapters`` builds for an approved stock CVE."""
    kwargs = dict(
        bridge=services.bridge,
        manifest=RawManifest("phase52-6340", repo_root=REPO),
        repo_root=REPO,
        verify_binary=False,
        template_path=STOCK_TEMPLATE,
        template_sha256=STOCK_SHA256,
        template_id=CVE_6340,
        pinned_stock=True,
        subprocess_runner=subprocess_runner,
        workdir=tmp_path / "tools",
        run_id="phase52-6340",
        allowed_origin=URL,
    )
    kwargs.update(overrides)
    return SubprocessNucleiRunner(**kwargs)


def _assess_args(tmp_path, *, cve=CVE_6340, case_id=CASE_6340,
                 run_id="phase52-6340", tools="on") -> argparse.Namespace:
    return argparse.Namespace(
        url=URL, cve=cve, provider="mock", transport="http", tools=tools,
        allow_native_tools=True, nuclei_binary=None, wpscan_binary=None,
        case_id=case_id, fake_responses=None, run_id=run_id,
        out=str(tmp_path / "run"), config=str(cli.DEFAULT_CONFIG), timeout=5.0,
        draft_fixture_dir=None, draft_sources_root=None,
        validation_controls_dir=None, draft_surfaces_root=None, generation="on",
    )


def _run_6340(tmp_path, services, *, subprocess_runner, nuclei_runner=None,
              run_id="phase52-6340") -> dict:
    args = _assess_args(tmp_path, run_id=run_id)
    contracts = cli._assess_contracts(services, True)
    providers = {"coordinator": _Planner("draft_"),
                 "verifier": MockProvider("verifier")}
    for role in ("recon", "nuclei", "specialist"):
        providers[role] = MockContractInterpreter(role, contracts)
    providers[DRAFTER_ROLE] = MockTemplateDrafter(scripted={
        CVE_6340: [json.dumps({"kind": "template_draft",
                               "yaml": yaml.safe_dump(_d106_document(),
                                                      sort_keys=False)})],
    })
    runner = nuclei_runner or _stock_runner(services, tmp_path, subprocess_runner)
    with contextlib.redirect_stdout(io.StringIO()):
        return cli._run_assess(
            args, providers=providers,
            transport=FakeTransport(default_response={
                "status": 200, "headers": {"Content-Type": "text/html"},
                "body": b"<html><body>Drupal</body></html>",
            }),
            nuclei_runner=runner,
        )


def _claims(report, check_id):
    return [claim for step in (report.get("steps") or [])
            if step.get("check_id") == check_id
            for claim in (step.get("claims") or [])]


def _runner_errors(report, check_id=None) -> list:
    path = Path(report["out_dir"]) / "ledger.jsonl"
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        if record.get("kind") != "nuclei_runner_error":
            continue
        payload = record.get("payload") or {}
        if check_id is None or payload.get("check_id") == check_id:
            out.append(payload)
    return out


# --------------------------------------------------------------------------- #
# Fix 1a — an admitted draft RUNS on a runner built for the pinned stock template
# --------------------------------------------------------------------------- #
def test_a_d106_draft_dispatches_on_a_runner_built_for_the_pinned_stock_template(
        tmp_path, services, monkeypatch):
    """The round-2 defect: binding the draft must switch the runner to the draft gate."""
    _forced_d106_trigger(monkeypatch)
    fake, calls = _fake_nuclei_subprocess(matching_doc_id=DRAFT_DOC_ID)
    runner = _stock_runner(services, tmp_path, fake)
    assert runner.pinned_stock is True          # the lab shape: built for the stock pin
    assert runner.template_gate == PINNED_STOCK_GATE

    report = _run_6340(tmp_path, services, subprocess_runner=fake, nuclei_runner=runner)

    # 1. the draft was drafted and admitted (the control pair is registered)
    research = report["draft_research"]
    assert research["branch"] == "model-research-condition"
    assert research["condition"] == JSONAPI_CONDITION
    trace = report["nuclei_trace"]
    assert trace["draft"]["gate"]["verdict"] == "passed"
    assert trace["admission"]["state"] == "admitted"

    # 2. the binding is a DRAFT binding: id/request of the candidate, draft gate
    binding = report["tools"]["nuclei"]["candidate"]["native_binding"]
    assert binding["bound"] is True, binding.get("reason")
    assert binding["template_kind"] == "draft"
    assert binding["template_id"] == DRAFT_DOC_ID
    assert binding["gate"].startswith("draft")
    # the runner object itself was moved off the pinned-stock gate
    assert runner.template_id == DRAFT_DOC_ID
    assert runner.pinned_stock is False
    assert runner.template_gate != PINNED_STOCK_GATE
    # ...and the binary was handed the draft's projection, not the stock file
    draft_argv = calls["argv"][-1]
    handed = Path(draft_argv[draft_argv.index("-t") + 1])
    assert handed.name == f"template-{CVE_6340}.yaml"
    assert handed != STOCK_TEMPLATE
    assert "drafts" in handed.parts

    # 3. it dispatched: the preflight id mismatch is gone
    assert _runner_errors(report, DRAFT_CHECK) == []
    # `called.checks` is the binary-only list: the draft's native call is recorded
    # there (its task is dispatched through the planner path, so the pre-run
    # `binary_attempt` record names only the scheduled catalog template — a
    # pre-existing trace gap, not a claim of this fix).
    assert DRAFT_CHECK in (trace["called"].get("checks") or [])
    draft_call = next(record for record in trace["called"]["records"]
                      if record.get("check_id") == DRAFT_CHECK)
    assert draft_call["nuclei_called"] is True
    assert draft_call["launched"] is True
    assert DRAFT_CHECK in (report.get("tool_sequence") or [])

    # 4. and it yields a claim (decided by the draft's own contract, not the tool)
    claims = _claims(report, DRAFT_CHECK)
    assert len(claims) == 1, claims
    claim = claims[0]
    assert claim["assertion_id"] == JSONAPI_CONDITION
    assert str(claim["value"]) == "True"
    assert claim["acceptance"] == "accepted"
    assert "true_when" in (claim.get("reason") or "")


def test_the_pinned_stock_gate_is_unchanged_for_real_stock_templates(tmp_path):
    """The fix narrows the *draft* path only; the stock pin is still the stock pin."""
    # (a) the production pin chooser still tags an approved plan as pinned stock
    pins = cli._assess_candidate_pins({
        "status": "approved", "scheduled": True,
        "template": {"path": str(STOCK_TEMPLATE), "sha256": STOCK_SHA256,
                     "id": CVE_6340},
    })
    assert pins["pinned_stock"] is True and pins["template_id"] == CVE_6340

    # (b) the stock artifact is accepted by the pinned-stock gate …
    stock = load_pinned_artifact(STOCK_TEMPLATE, expected_sha256=STOCK_SHA256,
                                 mode=PINNED_STOCK_GATE, cve_id=CVE_6340)
    assert stock["template_id"] == CVE_6340
    assert stock["sha256"] == STOCK_SHA256

    # (c) … and the same gate still refuses the model draft (the root cause)
    projection = tmp_path / "projection.yaml"
    projection.write_text(nuclei_template_projection(_d106_document()), encoding="utf-8")
    sha = hashlib.sha256(projection.read_bytes()).hexdigest()
    with pytest.raises(PinnedStockGateError):
        load_pinned_artifact(projection, expected_sha256=sha, mode=PINNED_STOCK_GATE)
    # the draft gate is what validates the same file
    draft = load_pinned_artifact(projection, expected_sha256=sha, mode="draft")
    assert draft["template_id"] == DRAFT_DOC_ID
    assert draft["request"]["path"] == DRAFT_PATH


# --------------------------------------------------------------------------- #
# Fix 1b — an UNBOUND draft is never routed into the runner (fail closed)
# --------------------------------------------------------------------------- #
class _DraftRefusingBinder:
    """A live runner that accepts the stock bind and refuses the draft bind.

    Stands in for any binder failure (a hash/id refusal, a foreign runner): the
    coordinator must not route a check into a runner it could not bind.
    """

    is_live = True
    name = "stub-nuclei-binder"

    def __init__(self, inner):
        self.inner = inner
        self.bind_calls = []
        self.binding = getattr(inner, "binding", None)
        self.template_id = inner.template_id
        self.template_sha256 = inner.template_sha256
        self.pinned_stock = inner.pinned_stock

    def bind_candidate(self, **kwargs):
        self.bind_calls.append(dict(kwargs))
        # D-114: CVE-2019-6340 now pins two artifacts (HAL + JSON:API), so the
        # adapter legitimately binds more than once before the draft.  Only the
        # DRAFT bind (pinned_stock=False) is the one this double refuses.
        if kwargs.get("pinned_stock") is False:
            raise RuntimeError("test double: the draft binding was refused")
        return self.inner.bind_candidate(**kwargs)

    def run(self, *args, **kwargs):
        return self.inner.run(*args, **kwargs)


def test_a_draft_whose_binding_is_refused_is_not_routed_to_the_nuclei_runner(
        tmp_path, services, monkeypatch):
    _forced_d106_trigger(monkeypatch)
    fake, _calls = _fake_nuclei_subprocess(matching_doc_id=DRAFT_DOC_ID)
    binder = _DraftRefusingBinder(_stock_runner(services, tmp_path, fake))

    report = _run_6340(tmp_path, services, subprocess_runner=fake, nuclei_runner=binder)

    # the coordinator asked for the pinned artifacts and then the draft; only the
    # draft bind (pinned_stock=False) was refused by the test double, not by the
    # pinned-stock gate.
    pinned_calls = [call for call in binder.bind_calls if call["pinned_stock"] is True]
    draft_calls = [call for call in binder.bind_calls if call["pinned_stock"] is False]
    assert pinned_calls and binder.bind_calls[0]["pinned_stock"] is True
    assert len(draft_calls) == 1
    assert draft_calls[0]["template_id"] == DRAFT_DOC_ID

    trace = report["nuclei_trace"]
    binding = report["tools"]["nuclei"]["candidate"]["native_binding"]
    assert binding["bound"] is False
    assert binding["fallback"] == "read-only-http"
    assert "refused" in binding["reason"]
    # the draft did NOT reach the binary …
    assert DRAFT_CHECK not in (trace["called"].get("checks") or [])
    assert DRAFT_CHECK not in (trace["binary_attempt"].get("checks") or [])
    # … it ran as the read-only HTTP (recon) probe instead, and stayed Unknown
    assert DRAFT_CHECK in (trace["draft_http"].get("checks") or [])
    assert report["tools"]["nuclei"]["candidate"]["draft_execution"]["route"] == "http"
    claims = _claims(report, DRAFT_CHECK)
    assert len(claims) == 1 and str(claims[0]["value"]) == "Unknown"


# --------------------------------------------------------------------------- #
# Fix 2 — the wrapper carries the inner adapter's state_changes block
# --------------------------------------------------------------------------- #
def _redirect_response(status=302, location=f"{URL}/?p=1#comment-3", body=b""):
    return {"status": status, "reason": "Found",
            "headers": {"Location": location, "Content-Length": str(len(body))},
            "body": body}


def _resolver(mapping: dict):
    def resolve(host, port=None):
        key = str(host).lower()
        if key not in mapping:
            raise socket.gaierror(f"test resolver: {host} does not resolve")
        return list(mapping[key])
    return resolve


def _wrapped_live_adapter(services, tmp_path, *, base, case_id, response=None,
                          transport=None):
    manifest = RawManifest("phase52-wrapper", repo_root=REPO)
    transport = transport or FakeTransport(default_response=response)
    inner = LiveAdapter(
        bridge=services.bridge,
        knowledge=services.knowledge,
        transport=transport,
        target_config={case_id: {"base_url": base}},
        raw_dir=tmp_path / "raw",
        raw_manifest=manifest,
        evidence_contracts=load_live_contracts(),
        repo_root=REPO,
    )
    wrapper = WpscanRoutingAdapter(
        inner,
        wpscan_runner=FixtureWpscanRunner(services.bridge, manifest=manifest,
                                          repo_root=REPO),
        bridge=services.bridge,
        runner=FixtureNucleiRunner(services.bridge, manifest=manifest, repo_root=REPO),
        contracts=load_live_contracts(),
        manifest=manifest,
        knowledge=services.knowledge,
        target_url=base,
    )
    return wrapper, inner


def test_the_wrapper_provenance_carries_the_inner_state_change_block(
        services, tmp_path, monkeypatch):
    """The round-2 shape: the campaign hostname resolves to loopback."""
    import runtime.state_changing as state_changing_module
    monkeypatch.setattr(state_changing_module, "RESOLVER",
                        _resolver({"case-dkg.lab.test": ["127.0.0.1"]}))
    base = "http://case-dkg.lab.test:18080"
    monkeypatch.setenv("FUSION_V2_INGRESS_ORIGINS", base)
    wrapper, inner = _wrapped_live_adapter(
        services, tmp_path, base=base, case_id=CASE_3440,
        response=_redirect_response(location=f"{base}/?p=1#comment-3"),
    )

    outcome = wrapper.lookup(services.bridge.assessment_id(CASE_3440), D107_CHECK)
    assert outcome["status"] == "ok", outcome.get("reason")

    # 1. the wrapper's provenance now carries the inner block, verbatim
    provenance = wrapper.provenance()
    assert provenance["state_changes_source"] == "inner-adapter"
    block = provenance["state_changes"]
    assert block == inner.provenance()["state_changes"]
    assert block["n"] == 1 and block["restore_required"] is True
    entry = block["entries"][0]
    assert entry["check_id"] == D107_CHECK
    assert entry["origin_admission"]["host"] == "case-dkg.lab.test"
    assert entry["origin_admission"]["port"] == 18080
    assert entry["origin_admission"]["resolved_ips"] == ["127.0.0.1"]
    assert entry["origin_admission"]["basis"] == "resolved-loopback"
    assert entry["deterministic_read"]["value"] is True
    assert block["restore"][0]["marker"] == "D107COLUMNPROBE"

    # 2. the wrapper's own tool blocks are still there (nothing was replaced)
    assert provenance["instrument"] == "wpscan + nuclei tools"
    assert "nuclei" in provenance and "wpscan" in provenance

    # 3. the model-visible record is unchanged: process facts only, no schema detail
    record = outcome["records"][0]
    assert record["state_changing"] is True
    assert record["restore_required"] is True
    for hidden in ("restore", "delete_sql", "verify_sql", "read_sql",
                   "origin_admission", "deterministic_read"):
        assert hidden not in record, hidden
    assert "D107COLUMNPROBE" not in json.dumps(record)


def test_a_wrapped_run_without_a_state_change_reports_zero(services, tmp_path):
    """A non-state-changing check still reports n:0 — from the adapter, not a lie."""
    wrapper, inner = _wrapped_live_adapter(
        services, tmp_path, base=URL, case_id=CASE_12625,
        response={"status": 200, "headers": {"Content-Type": "text/html"},
                  "body": b"<html>roundcube</html>"},
    )
    outcome = wrapper.lookup(services.bridge.assessment_id(CASE_12625),
                             "observe_plugin_readme_version")
    assert outcome["status"] in ("ok", "no_match", "unavailable")
    block = wrapper.provenance()["state_changes"]
    assert block["n"] == 0 and block["entries"] == []
    assert block["restore_required"] is False
    # the block is the adapter's own (it explains the bound), not the cli fallback
    assert "no state-changing probe ran in this assessment" != block.get("note")


# --------------------------------------------------------------------------- #
# Fix 2 — the assess REPORT of a tools-on run carries it end to end
# --------------------------------------------------------------------------- #
def _run_3440(tmp_path, services, *, preference, responses, case_id=CASE_3440,
              cve=CVE_3440, run_id="phase52-3440") -> dict:
    args = _assess_args(tmp_path, cve=cve, case_id=case_id, run_id=run_id)
    contracts = cli._assess_contracts(services, True)
    providers = {"coordinator": _Planner(preference),
                 "verifier": MockProvider("verifier")}
    for role in ("recon", "nuclei", "specialist"):
        providers[role] = MockContractInterpreter(role, contracts)
    with contextlib.redirect_stdout(io.StringIO()):
        return cli._run_assess(args, providers=providers,
                               transport=FakeTransport(responses=responses))


def _3440_responses() -> dict:
    return {
        f"GET {URL}/": {"status": 200, "headers": {"Content-Type": "text/html"},
                        "body": b'<meta name="generator" content="WordPress 4.2-src">'},
        f"GET {URL}/?p=1": {"status": 200, "headers": {"Content-Type": "text/html"},
                            "body": b'<form id="commentform"><textarea name="comment">'},
        f"POST {URL}/wp-comments-post.php": _redirect_response(),
    }


def test_the_assess_report_carries_the_state_change_through_the_wrapper(tmp_path, services):
    """The reported defect: ``state_changes.n = 0`` although the D-107 POST ran."""
    report = _run_3440(tmp_path, services, preference=[D107_CHECK],
                       responses=_3440_responses())
    assert report["tool_sequence"].count(D107_CHECK) == 1

    block = report["state_changes"]
    assert block["n"] == 1, block
    assert block["restore_required"] is True
    entry = block["entries"][0]
    assert entry["check_id"] == D107_CHECK
    assert entry["method"] == "POST"
    assert entry["origin_admission"]["host"] == "127.0.0.1"
    assert entry["origin_admission"]["resolved_ips"] == ["127.0.0.1"]
    assert entry["deterministic_read"]["value"] is True
    assert block["restore"][0]["table"] == "wp_comments"
    # the block reached provenance.json too (the wrapper is what cli reads)
    provenance = json.loads((Path(report["out_dir"]) / "provenance.json").read_text())
    assert provenance["adapter"]["state_changes"]["n"] == 1
    assert provenance["adapter"]["state_changes_source"] == "inner-adapter"


def test_a_non_state_changing_assess_reports_n_zero(tmp_path, services):
    """Same pipeline, a CVE that has no D-107 allowance: n:0 with the adapter's note."""
    report = _run_3440(
        tmp_path, services, preference=["p_product_roundcube"],
        responses={f"GET {URL}/": {"status": 200,
                                   "headers": {"Content-Type": "text/html"},
                                   "body": b"<html>roundcube</html>"},
                   f"GET {URL}/README.md": {"status": 200,
                                            "headers": {"Content-Type": "text/plain"},
                                            "body": b"Stable tag: 1.4.3\n"}},
        case_id=CASE_12625, cve="CVE-2020-12625", run_id="phase52-12625",
    )
    block = report["state_changes"]
    assert block["n"] == 0 and block["entries"] == []
    assert block["restore_required"] is False
    assert D107_CHECK not in (report["tool_sequence"] or [])
    assert block.get("note") != "no state-changing probe ran in this assessment"
