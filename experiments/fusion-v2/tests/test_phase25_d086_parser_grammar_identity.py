"""Phase 25 — D-086 offline regressions: YAML parser, grammar/schema sync, identity.

Everything here is **offline**: the mock drafter, the mock contract interpreter,
one injected DeepSeek transport (canned HTTP responses, no socket), an in-memory
ledger and the frozen public artifacts read-only.  No model call, no nuclei
binary, no network.

Coverage maps to the three D-086 root causes:

1. **R1 — YAML parser.** PyYAML's ``safe_load`` reads the *key* ``on`` as boolean
   ``True`` (YAML 1.1) and ``safe_dump`` writes it back as ``true``, so
   ``contract.true_when.on`` disappeared.  The shared loader keeps ``on``/``off``
   as strings while ``true``/``false`` stay booleans, the global resolver is
   untouched, and raw -> parse -> serialize -> reload -> gate preserve the key.
   The saved D-085 raw model output of ``gen7`` passes the **unchanged** gate 9/9
   through the production path, with no hand edit of ``on``/``match``/``assertion``.
2. **R2 — grammar/schema sync.** The drafter prompt publishes the exact safe
   ``rq_c1.match`` grammar, the ``assertion_kind`` enum (version|state|impact, not
   the mapping's ``conditions[].kind=build``) and the contract/``on``/``extract``
   shape; ``validate_draft_schema`` enforces them *before* any fixture with field
   paths in the errors; a malformed provider answer is kept so the single repair
   turn can see it (never trimmed into a "valid" output).
3. **R3 — identity correctness.** ``b_from_version_claim`` no longer concatenates
   the expected product tokens with the version: identity comes from accepted HTTP
   evidence or a verified probe binding, otherwise ``B`` is ``Unknown``.  A bare
   ``4.7.1`` / ``Drupal 4.7.1`` body no longer becomes ``wordpress 4.7.1``; a
   pinned probe with a verified binding keeps ``B=True``.
"""

from __future__ import annotations

import copy
import hashlib
import json
import types
from pathlib import Path

import pytest
import yaml

import cli
import d097_support
from provider.deepseek import DeepseekOutputError, DeepseekProvider
from rules import conclusion as conclusion_rules
from rules import claims as claims_rules
from rules.conclusion import assertion_ids_for, b_from_version_claim
from rules.claims import scope_key_for
from runtime import yaml_safe
from runtime.ledger import Ledger
from runtime.template_draft import draft_contracts_for_plan, gate_draft, load_draft
from runtime.template_research import (
    ALLOWED_ASSERTION_KINDS,
    DRAFTER_KEY_ENV,
    DRAFTER_MODEL_ENV,
    DRAFTER_ROLE,
    MockTemplateDrafter,
    build_drafter_messages,
    collect_sources,
    draft_template,
    parse_drafter_output,
    validate_draft_schema,
)
from schemas import Claim, Observation

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
DRAFTS_DIR = FUSION_ROOT / "config" / "template-drafts"
DRAFT_CVE = "CVE-2017-1001000"
DRAFT_CHECK = "draft_2017_1001000_version"
GEN_ROOT = (FUSION_ROOT / "arm-u" / "benchmark-n63" / "offline-review"
            / "D085-resmoke-1001000")
GEN_REGISTRY = GEN_ROOT / "fixture-registry" / "fixture-registry.json"
URL = "http://127.0.0.1:8830"


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _case_view(services, case_id=f"{DRAFT_CVE}__vuln"):
    return services.bridge.case_view(services.bridge.assessment_id(case_id))


def _fixture_registry() -> dict:
    return json.loads(GEN_REGISTRY.read_text(encoding="utf-8"))[DRAFT_CVE]


_GOAL = {
    "goal_kind": "component_version",
    "channel": "p_version_observed",
    "assertion": "p_version_observed",
    "component": "wordpress:wordpress",
    "surfaces": [{"surface_id": "product_generator_meta"}],
}


def _mock_answer() -> str:
    """The mock's goal-directed answer (D-097: no canned CVE template without a goal)."""
    from runtime.template_research import mock_goal_document

    return json.dumps({"kind": "template_draft",
                       "yaml": yaml_safe.dump_yaml(mock_goal_document(_GOAL, DRAFT_CVE))})


def _document(text: str | None = None) -> dict:
    return yaml_safe.load_yaml(json.loads(text or _mock_answer())["yaml"])


def _drafted(text: str) -> str:
    """The same document, serialized back into the drafter's JSON envelope."""
    return json.dumps({"kind": "template_draft",
                       "yaml": yaml_safe.dump_yaml(yaml_safe.load_yaml(text))})


def _d097_material(tmp_path: Path, *, kind: str = "capture") -> dict:
    """Synthetic observation packet + typed control registry (D-097 test double)."""
    packet = d097_support.write_packet(tmp_path / "d097-packet", cve_id=DRAFT_CVE)
    controls = d097_support.write_controls(tmp_path / "d097-controls", cve_id=DRAFT_CVE,
                                           kind=kind)
    registry = d097_support.write_control_registry(tmp_path / "validation-controls", controls)
    return {"packet": packet, "controls": controls, "registry": registry,
            "sources_root": str(packet["root"]), "controls_dir": str(registry.parent)}


def _draft_one(services, provider, tmp_path, name="drafts"):
    material = _d097_material(tmp_path)
    return draft_template(
        DRAFT_CVE, provider=provider, knowledge=services.knowledge.get(DRAFT_CVE),
        source_roots=[material["sources_root"]],
        draft_dir=tmp_path / name, controls=material["controls"],
    )


class _SeqTransport:
    """Canned DeepSeek responses, one per call (no socket)."""

    def __init__(self, contents, status=200, finish_reason="stop"):
        self.contents = list(contents)
        self.status = status
        self.finish_reason = finish_reason
        self.calls = 0
        self.bodies = []

    def __call__(self, url, headers, body, timeout):
        self.calls += 1
        self.bodies.append(json.loads(body.decode("utf-8")))
        content = self.contents.pop(0)
        return self.status, json.dumps({
            "choices": [{"message": {"content": content},
                         "finish_reason": self.finish_reason}],
        }).encode()


def _drafter_provider(transport, *, preserve=True):
    return DeepseekProvider(
        DRAFTER_ROLE,
        environ={DRAFTER_KEY_ENV: "key-0123456789",
                 DRAFTER_MODEL_ENV: "model-under-test"},
        key_env=DRAFTER_KEY_ENV,
        model_env=DRAFTER_MODEL_ENV,
        transport=transport,
        preserve_invalid_output=preserve,
    )


# --------------------------------------------------------------------------- #
# R1 — the isolated loader (on/off strings, true/false booleans)
# --------------------------------------------------------------------------- #
def test_the_draft_loader_keeps_on_off_as_strings_and_true_false_as_booleans():
    parsed = yaml_safe.load_yaml(
        "on: extracted\noff: excerpt\ntrue_key: true\nfalse_key: false\n"
    )
    assert parsed == {"on": "extracted", "off": "excerpt",
                      "true_key": True, "false_key": False}
    assert list(parsed)[0] == "on" and isinstance(list(parsed)[0], str)

    # the YAML-1.1 boolean resolver is *not* mutated globally
    assert yaml.safe_load("on: extracted") == {True: "extracted"}
    assert yaml.safe_load("true_key: true") == {"true_key": True}


def test_the_serializer_quotes_words_a_yaml11_reader_would_turn_into_booleans():
    text = yaml_safe.dump_yaml({"on": "extracted", "off": "excerpt",
                                "true": "true", "pattern": "^4\\.7\\.1$"})
    assert '"on": extracted' in text and '"off": excerpt' in text
    assert text.count("true:") == 0
    assert yaml_safe.load_yaml(text) == {"on": "extracted", "off": "excerpt",
                                         "true": "true", "pattern": "^4\\.7\\.1$"}


def test_raw_parse_serialize_reload_keeps_the_unquoted_on_key(tmp_path, services):
    """The model writes ``on: extracted`` (unquoted); it must survive every step."""
    raw_document = json.loads(_mock_answer())["yaml"]
    # exactly what the D-085 model wrote: an unquoted `on:` key
    raw_document = raw_document.replace('"on": extracted', "on: extracted") \
                               .replace('"on": excerpt', "on: excerpt")
    assert "\n      on: extracted" in raw_document
    raw = json.dumps({"kind": "template_draft", "yaml": raw_document})

    parsed = parse_drafter_output(raw)
    assert validate_draft_schema(parsed["document"], cve_id=DRAFT_CVE) == []
    true_when = parsed["document"]["rq_c1"]["contract"]["true_when"]
    assert "on" in true_when and true_when["on"] == "extracted"
    assert all(isinstance(key, str) for key in true_when)
    assert parsed["document"]["rq_c1"]["contract"]["ambiguity_when"]["on"] == "excerpt"

    written = _draft_one(services, MockTemplateDrafter(), tmp_path)
    assert written["state"] == "drafted", written["reasons"]
    path = Path(written["written"]["draft"]["path"])
    serialized = path.read_text(encoding="utf-8")
    assert '"on": extracted' in serialized and "true:" not in serialized

    reloaded = load_draft(path)
    contract = reloaded["document"]["rq_c1"]["contract"]
    assert contract["true_when"]["on"] == "extracted"
    assert contract["ambiguity_when"]["on"] == "excerpt"
    # the gate reads the serialized+reloaded draft, not the in-memory copy
    gate = gate_draft(reloaded, cve_id=DRAFT_CVE,
                      knowledge=services.knowledge.get(DRAFT_CVE),
                      case_view=_case_view(services), repo_root=REPO)
    assert gate["verdict"] == "passed", gate["reasons"]
    # D-097 §3: the version claim is judged on the affected AND the fixed release
    assert gate["controls"]["affected"]["claim_value"] == "True"
    assert gate["controls"]["fixed"]["claim_value"] == "True"
    assert gate["controls"]["fixed"]["version_matches_declared"] is True


# --------------------------------------------------------------------------- #
# R1/R4 — replay of the saved D-085 raw model output (gen7) through the gate
# --------------------------------------------------------------------------- #
def _generations() -> dict:
    """``{gen: raw model answer}`` for the saved D-085 drafts (old-sync excluded)."""
    out = {}
    for directory in sorted(GEN_ROOT.glob("generations/gen*")):
        if "oldsync" in directory.name:
            continue
        if not list((directory / "drafts").glob("draft-*.yaml")):
            continue
        report = json.loads((directory / "assess-report.json").read_text(encoding="utf-8"))
        research = report.get("draft_research") or {}
        attempts = (research.get("draft_attempts") or research.get("attempts")
                    or (research.get("provenance") or {}).get("attempts") or [])
        out[directory.name] = attempts[-1]["raw_text"]
    return out


def test_the_saved_gen7_model_output_passes_the_unchanged_gate(services):
    """D-086 §1/§4: the raw model output re-read with the fixed loader -> 9/9."""
    raw = _generations()["gen7"]
    assert "on: extracted" in raw and "on: excerpt" in raw   # what the model wrote

    parsed = parse_drafter_output(raw)
    document = parsed["document"]
    assert validate_draft_schema(document, cve_id=DRAFT_CVE) == []
    assert document["rq_c1"]["contract"]["true_when"]["on"] == "extracted"
    # the semantic contract is the model's own: nothing filled in, nothing edited
    assert document["rq_c1"]["match"].startswith("status == 200 && regex(body, ")
    assert document["rq_c1"]["assertion"] == "p_version_observed"
    assert document["rq_c1"]["assertion_kind"] == "version"

    document = copy.deepcopy(document)
    document["rq_c1"]["fixtures"] = copy.deepcopy(_fixture_registry())
    gate = gate_draft({"document": document}, cve_id=DRAFT_CVE,
                      knowledge=services.knowledge.get(DRAFT_CVE),
                      case_view=_case_view(services), repo_root=REPO)
    assert gate["verdict"] == "passed", gate["reasons"]
    assert len(gate["checks"]) == 9
    assert all(item["ok"] for item in gate["checks"])
    positive = gate["fixtures"]["positive"]
    assert positive["native_matched"] is True
    assert positive["claim_value"] == "True" and positive["extracted"] == "4.7.1"
    control = gate["fixtures"]["control"]
    assert control["native_matched"] is False and control["claim_value"] == "Unknown"


def test_only_gen7_passes_so_the_gate_was_not_lowered(services):
    """The other eight drafts stay pending for their own grammar/enum/option errors."""
    passing = []
    for generation, raw in _generations().items():
        parsed = parse_drafter_output(raw)
        document = copy.deepcopy(parsed["document"])
        document.setdefault("rq_c1", {})["fixtures"] = copy.deepcopy(_fixture_registry())
        gate = gate_draft({"document": document}, cve_id=DRAFT_CVE,
                          knowledge=services.knowledge.get(DRAFT_CVE),
                          case_view=_case_view(services), repo_root=REPO)
        if gate["verdict"] == "passed":
            passing.append(generation)
    assert passing == ["gen7"]


# --------------------------------------------------------------------------- #
# R2 — the prompt publishes the contract the runtime enforces
# --------------------------------------------------------------------------- #
def test_the_prompt_publishes_the_match_grammar_the_kind_enum_and_the_contract():
    messages = build_drafter_messages(DRAFT_CVE, collect_sources(DRAFT_CVE))
    payload = json.loads(messages[1]["content"])
    grammar = payload["match_grammar"]
    assert any("status <op> <3-digit code>" in atom for atom in grammar["atoms"])
    assert any("contains(<operand>" in atom for atom in grammar["atoms"])
    assert "&&" in grammar["operators"] and "||" in grammar["operators"]
    assert any("=~" in item for item in grammar["rejected_examples"])
    assert any("compare_versions" in item for item in grammar["rejected_examples"])
    assert payload["assertion_kind_enum"] == list(ALLOWED_ASSERTION_KINDS)
    assert "conditions[].kind" in payload["condition_kind_note"]
    assert payload["contract_schema"]["true_when"]["on"] == "extracted | excerpt  " \
        "(a STRING key: write it as \"on\": extracted)"
    assert payload["output_schema"]["rq_c1"]["contract"]["true_when"]["on"] == \
        "extracted|excerpt"

    system = messages[0]["content"]
    for phrase in ("status <op> <3-digit code>", "contains(<operand>, '<text>')",
                   "version | state | impact", "`on` MUST be present",
                   "assertion_kind: version"):
        assert phrase in system, phrase
    # the old, ambiguous wording ("same matcher expression as native") is gone
    assert "same matcher expression" not in system
    assert "same matcher expression" not in json.dumps(payload)


def test_the_schema_names_the_boolean_on_key_with_its_field_path():
    document = _document()
    contract = document["rq_c1"]["contract"]
    contract["true_when"] = {True: "extracted",
                             "pattern": contract["true_when"]["pattern"]}
    errors = validate_draft_schema(document, cve_id=DRAFT_CVE)
    assert any("rq_c1.contract.true_when" in item for item in errors)
    assert any("boolean key" in item or "`on`" in item for item in errors)


def test_the_schema_checks_the_contract_regex_dialect_and_kind():
    base = _document()

    missing = copy.deepcopy(base)
    missing["rq_c1"].pop("contract")
    assert any("rq_c1.contract" in item and "required" in item
               for item in validate_draft_schema(missing))

    no_on = copy.deepcopy(base)
    no_on["rq_c1"]["contract"]["true_when"].pop("on")
    assert any("rq_c1.contract.true_when.on" in item
               for item in validate_draft_schema(no_on))

    bad_on_type = copy.deepcopy(base)
    bad_on_type["rq_c1"]["contract"]["true_when"]["on"] = True
    assert any("rq_c1.contract.true_when.on must be the string" in item
               for item in validate_draft_schema(bad_on_type))

    bad_on_value = copy.deepcopy(base)
    bad_on_value["rq_c1"]["contract"]["ambiguity_when"]["on"] = "status"
    assert any("rq_c1.contract.ambiguity_when.on must be one of" in item
               for item in validate_draft_schema(bad_on_value))

    bad_regex = copy.deepcopy(base)
    bad_regex["rq_c1"]["contract"]["true_when"]["pattern"] = "^(4\\.7\\.1$"
    assert any("rq_c1.contract.true_when.pattern is not a valid python regex" in item
               for item in validate_draft_schema(bad_regex))

    bad_dialect = copy.deepcopy(base)
    bad_dialect["rq_c1"]["match"] = "body =~ /<meta name=\"generator\"/"
    assert any("rq_c1.match is outside the safe grammar" in item
               for item in validate_draft_schema(bad_dialect))

    bad_kind = copy.deepcopy(base)
    bad_kind["rq_c1"]["assertion_kind"] = "build"
    message = next(item for item in validate_draft_schema(bad_kind)
                   if "assertion_kind" in item)
    assert "version" in message and "conditions[].kind" in message

    extracted_without_regex = copy.deepcopy(base)
    extracted_without_regex["rq_c1"].pop("extract")
    assert any("rq_c1.extract is required" in item
               for item in validate_draft_schema(extracted_without_regex))

    # the validator never reads or names an evaluator fixture
    assert "fixtures" not in json.dumps(validate_draft_schema(bad_kind))


def test_a_malformed_provider_answer_reaches_the_single_repair_turn(tmp_path, services):
    """D-086 §2: the provider keeps JSON+prose so the drafter can repair it."""
    prose = ('{"kind":"template_draft","yaml":"id: x\\nrq_c1:\\n  check_id: draft_x\\n"}\n'
             "Note: here it is in full:\n{\"kind\": \"template_draft\"}")
    transport = _SeqTransport([prose, _mock_answer()])
    provider = _drafter_provider(transport, preserve=True)
    result = _draft_one(services, provider, tmp_path)

    assert result["state"] == "drafted", result["reasons"]
    assert result["schema_repairs"] == 1
    assert result["transport_retries"] == 0
    attempts = result["provenance"]["attempts"]
    assert [item["kind"] for item in attempts] == ["initial", "schema_repair"]
    assert attempts[0]["parse_state"] == "unparsable"
    assert "could not be parsed" in attempts[0]["schema_errors"][0]
    # the raw malformed answer is kept verbatim (redacted) and was *not* trimmed
    assert "Note: here it is in full" in attempts[0]["raw_text"]
    assert provider.attempts[0]["preserved_invalid_output"] is True
    assert "preserved_invalid_output" not in provider.attempts[-1]

    # the repair request carries the prior answer + the parse error, nothing else
    repair_messages = transport.bodies[-1]["messages"]
    assert repair_messages[-2]["role"] == "assistant"
    assert repair_messages[-2]["content"] == prose
    feedback = json.loads(repair_messages[-1]["content"])
    assert feedback["kind"] == "schema_repair"
    assert any("could not be parsed" in item for item in feedback["schema_errors"])
    feedback_text = json.dumps(feedback).lower()
    for forbidden in ("__vuln", "__fixed", "not applicable", "unresolved", "4.7.2",
                      "fixtures", "control capture", "sha256"):
        assert forbidden not in feedback_text, forbidden
    # ... and the second turn still used one model call only (no retry hunting)
    assert transport.calls == 2


def test_the_preserve_flag_is_off_by_default_for_the_method_roles():
    class _Bad:
        def __init__(self):
            self.calls = 0

        def __call__(self, url, headers, body, timeout):
            self.calls += 1
            return 200, json.dumps({
                "choices": [{"message": {"content": '{"kind":"claim"}\nprose'},
                             "finish_reason": "stop"}],
            }).encode()

    transport = _Bad()
    provider = DeepseekProvider(
        "verifier",
        environ={"FUSION_V2_DEEPSEEK_VERIFIER_API_KEY": "k-1",
                 "FUSION_V2_VERIFIER_MODEL": "model-under-test"},
        transport=transport,
    )
    with pytest.raises(DeepseekOutputError):
        provider.complete([{"role": "user", "content": "{}"}], json_mode=True)
    assert transport.calls == 2  # unchanged: one bounded retry, then the error


# --------------------------------------------------------------------------- #
# R3 — identity must be grounded (no synthetic "product + version")
# --------------------------------------------------------------------------- #
def _version_claim_setup(services, *, check_id, contracts, body, version=None,
                         identity_text=None):
    """accept -> Ledger -> b_from_version_claim for one HTTP body (real rules)."""
    cve = DRAFT_CVE
    knowledge = services.knowledge.get(cve)
    case = cli._synthetic_case_view(services, cve, URL)
    request = types.SimpleNamespace(assessment_id="asm-d086", target_id="target-d086",
                                    access_model="U", actor_scope="unauth")
    scope = {"assessment_id": request.assessment_id, "target_id": request.target_id,
             "cve_id": cve, "access_model": "U", "actor_scope": "unauth"}
    scope_key = scope_key_for(scope)
    excerpt = "HTTP/1.1 200 OK\n\n" + body
    digest = hashlib.sha256(excerpt.encode()).hexdigest()
    observation = Observation(
        observation_id="obs-d086", run_id="run-d086", assessment_id=request.assessment_id,
        task_id="task-d086", target_id=request.target_id, component="core", cve_id=cve,
        actor_scope="unauth", timestamp="2026-11-12T00:00:00Z", tool="derived-http",
        tool_version="d086", check_id=check_id, execution_status="ok",
        artifact_refs=["memory-capture"], artifact_hashes=[digest],
        acquisition_mode="live",
        result={"condition_id": "p_version_observed", "excerpt": excerpt,
                "excerpt_sha256": digest, "response_complete": True},
    )
    claim = Claim(
        claim_id="claim-d086", run_id="run-d086", assessment_id=request.assessment_id,
        assertion_id="p_version_observed", value="True", evidence_refs=[observation.observation_id],
        source_group="derived-http", scope=scope, acceptance="pending",
        reason="version token observed",
        details={"check_id": check_id, "excerpt_sha256": digest}, version=version,
    )
    if identity_text is not None:
        claim.details["identity_text"] = identity_text
    accepted = claims_rules.accept(
        claim, knowledge=knowledge, request=request,
        observations={observation.observation_id: observation},
        artifact_verifier=lambda ref, sha: ref == "memory-capture" and sha == digest,
        evidence_contracts=contracts,
    )
    assert accepted.acceptance == "accepted", accepted.reason
    ledger = Ledger("run-d086", request.assessment_id)
    ledger.init_assertions(assertion_ids_for(knowledge), assessment_id=request.assessment_id,
                           cve_id=cve, scope_key=scope_key)
    ledger.record_observation(observation)
    record = ledger.record_claim(accepted, cve_id=cve, scope_key=scope_key)
    ledger.apply_claim(accepted, cve_id=cve, scope_key=scope_key, evidence=[],
                       claim_record_id=record["record_id"])
    derived = b_from_version_claim(
        ledger=ledger, knowledge=knowledge, methods_case=case, ctx=services.ctx,
        assessment_id=request.assessment_id, cve_id=cve, scope_key=scope_key,
        evidence_contracts=contracts,
    )
    return accepted, derived


def _draft_contracts(services, *, check_id):
    """A model-drafted check merged through the production draft-contract path.

    ``draft_contracts_for_plan`` is what the coordinator uses for a gated model
    draft, so the records keep their real provenance (``identity_binding: false``).
    Only the extraction/verdict patterns are simplified so a bare ``4.7.1`` body
    is the observation under test.
    """
    from runtime.template_draft import with_draft_contracts

    draft = load_draft(DRAFTS_DIR / f"{DRAFT_CVE}.yaml")
    contracts, additions = draft_contracts_for_plan(draft, check_id=check_id)
    contract = contracts[check_id]
    addition = additions[DRAFT_CVE][check_id]
    contract["extract"] = {"patterns": [r"(4\.7\.1)"], "group": 1}
    contract["true_when"] = {"pattern": r"^4\.7\.1$", "on": "extracted"}
    contract["ambiguity_when"] = None
    addition["extract"] = copy.deepcopy(contract["extract"])
    addition["true_when"] = copy.deepcopy(contract["true_when"])
    addition["ambiguity_when"] = None
    return with_draft_contracts(services.live_contracts, contracts={check_id: contract},
                                probe_additions={DRAFT_CVE: {check_id: addition}}, meta={})


def test_bare_version_and_wrong_product_no_longer_get_a_synthetic_identity(services):
    contracts = _draft_contracts(services, check_id="draft_2017_1001000_version")
    rows = {}
    for body in ("4.7.1", "Drupal 4.7.1", "WordPress 4.7.1"):
        accepted, derived = _version_claim_setup(
            services, check_id="draft_2017_1001000_version", contracts=contracts, body=body,
        )
        rows[body] = (accepted, derived)

    for body in ("4.7.1", "Drupal 4.7.1"):
        accepted, derived = rows[body]
        assert accepted.value == "True" and accepted.version == "4.7.1"
        assert derived["B"] is conclusion_rules.v1_methods.UNKNOWN
        assert derived["identified"] is False
        assert derived["evidence"]["e5"]["identified"] is False
        # the old bug: "wordpress <version>" invented by the conclusion
        assert "wordpress" not in json.dumps(derived["evidence"]["e5"]).lower()
        assert derived["identity_basis"].startswith("accepted HTTP evidence")

    accepted, derived = rows["WordPress 4.7.1"]
    assert accepted.value == "True"
    assert derived["B"] is True and derived["identified"] is True
    assert derived["identity_basis"] == "accepted HTTP evidence (product token present)"


def test_the_draft_contract_is_marked_as_having_no_identity_binding(services, tmp_path):
    draft_path = DRAFTS_DIR / f"{DRAFT_CVE}.yaml"
    draft = load_draft(draft_path)
    contracts, additions = draft_contracts_for_plan(draft, check_id=DRAFT_CHECK)
    assert contracts[DRAFT_CHECK]["identity_binding"] is False
    assert additions[DRAFT_CVE][DRAFT_CHECK]["identity_binding"] is False


def test_a_verified_pinned_probe_keeps_its_binding(services):
    """A curated probe (frozen live contract) still identifies the component."""
    cve = "CVE-2024-10924"
    case_id = f"{cve}__9_1_1_1_2fa_off"
    knowledge = services.knowledge.get(cve)
    assessment_id = services.bridge.assessment_id(case_id)
    request = services.bridge.assessment_request(
        assessment_id,
        allowed_paths=["/wp-content/plugins/really-simple-ssl/readme.txt"],
    )
    excerpt = ("HTTP/1.1 200 OK\n\n=== Really Simple Security ===\n"
               "Contributors: reallysimpleplugins\nStable tag: 9.1.1.1\n")
    digest = hashlib.sha256(excerpt.encode()).hexdigest()
    check_id = "observe_plugin_readme_version"
    observation = Observation(
        observation_id="obs-readme", run_id="run-readme",
        assessment_id=request.assessment_id, task_id="task-readme",
        target_id=request.target_id, component="Really Simple Security", cve_id=cve,
        actor_scope=request.actor_scope, timestamp="2026-11-12T00:00:00Z",
        tool="derived-http", tool_version="d086", check_id=check_id,
        execution_status="ok", artifact_refs=["readme-capture"],
        artifact_hashes=[digest], acquisition_mode="live",
        result={"condition_id": "p_version_observed", "excerpt": excerpt,
                "excerpt_sha256": digest, "response_complete": True},
    )
    claim = Claim(
        claim_id="claim-readme", run_id="run-readme", assessment_id=request.assessment_id,
        assertion_id="p_version_observed", value="True", evidence_refs=["obs-readme"],
        source_group="derived-http", scope=claims_rules.scope_for(request, cve),
        acceptance="pending", reason="Stable tag observed",
        details={"check_id": check_id, "excerpt_sha256": digest},
    )
    accepted = claims_rules.accept(
        claim, knowledge=knowledge, request=request,
        observations={"obs-readme": observation},
        artifact_verifier=lambda ref, sha: ref == "readme-capture" and sha == digest,
        evidence_contracts=services.live_contracts,
    )
    assert accepted.acceptance == "accepted", accepted.reason
    scope_key = scope_key_for(claim.scope)
    ledger = Ledger("run-readme", request.assessment_id)
    ledger.init_assertions(assertion_ids_for(knowledge), assessment_id=request.assessment_id,
                           cve_id=cve, scope_key=scope_key)
    ledger.record_observation(observation)
    record = ledger.record_claim(accepted, cve_id=cve, scope_key=scope_key)
    ledger.apply_claim(accepted, cve_id=cve, scope_key=scope_key, evidence=[],
                       claim_record_id=record["record_id"])
    derived = b_from_version_claim(
        ledger=ledger, knowledge=knowledge,
        methods_case=services.bridge.case_view(request.assessment_id), ctx=services.ctx,
        assessment_id=assessment_id, cve_id=cve, scope_key=scope_key,
        evidence_contracts=services.live_contracts,
    )
    assert derived["identified"] is True, derived["identity_basis"]
    assert derived["B"] is True
    assert derived["identity_basis"] == f"verified probe binding ({check_id})"


def test_the_same_probe_without_a_verified_binding_stays_unknown(services):
    """A curate-looking contract marked ``identity_binding: false`` is not a binding."""
    cve = DRAFT_CVE
    knowledge = services.knowledge.get(cve)
    draft_contracts = _draft_contracts(services, check_id="draft_2017_1001000_version")
    # D-086 §3: with a body that carries no product token and no verified binding,
    # identity stays Unknown even though the case "expects" wordpress.
    accepted, derived = _version_claim_setup(
        services, check_id="draft_2017_1001000_version", contracts=draft_contracts,
        body="4.7.1",
    )
    assert accepted.value == "True"
    assert derived["B"] is conclusion_rules.v1_methods.UNKNOWN
    assert derived["identity_basis"] == "accepted HTTP evidence (no product token)"
    assert knowledge.cve_id == cve


def test_a_worker_identity_text_absent_from_the_evidence_is_not_used(services):
    """A proposed ``identity_text`` only counts when it is in the accepted response."""
    contracts = _draft_contracts(services, check_id="draft_2017_1001000_version")
    accepted, derived = _version_claim_setup(
        services, check_id="draft_2017_1001000_version", contracts=contracts,
        body="4.7.1", identity_text="wordpress 4.7.1",
    )
    assert accepted.value == "True"
    assert derived["B"] is conclusion_rules.v1_methods.UNKNOWN
    assert derived["identity_basis"] != "claim identity_text (accepted HTTP evidence)"
    assert "wordpress" not in json.dumps(derived["evidence"]["e5"]).lower()
