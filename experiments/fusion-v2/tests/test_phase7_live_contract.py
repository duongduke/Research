"""Phase 7 (live) — live executable contracts: raw HTML → version (§10 F1/F2)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from adapters.benchmark import DEFAULT_CATALOG_VERSION
from adapters.live import LIVE_CONTRACTS_PATH, LiveAdapter, load_live_contracts
from cli import _allowed_paths
from provider.interpreter import MockContractInterpreter
from rules import conclusion as conclusion_rules
from runtime.coordinator import Coordinator
from runtime.executor import Executor
from runtime.ledger import Ledger
from runtime.raw_manifest import RawManifest
from runtime.transport import FakeTransport

BASE = "http://127.0.0.1:8080"
REPO = Path(__file__).resolve().parents[3]

RSS_LOGIN_HTML = (
    "<html><head>"
    "<link rel='stylesheet' id='rlrsssl-css' "
    "href='/wp-content/plugins/really-simple-ssl/assets/css/style.min.css?ver=9.1.1.1' "
    "media='all' />"
    "<meta name='generator' content='WordPress 6.7.1' />"
    "</head><body><form id='loginform'></form></body></html>"
)
WP_GENERATOR_HTML = "<html><head><meta name=\"generator\" content=\"WordPress 4.7.1\" /></head></html>"


def _two_fa_400(url: str):
    return {
        "status": 400, "reason": "Bad Request",
        "headers": {"Content-Type": "application/json"},
        "body": '{"code":"rest_missing_callback_param","message":"Missing parameter(s): nonce, user_id"}',
    }


def _interpreter_claim(role: str, contracts, check_id: str, assertion: str, excerpt: str) -> dict:
    provider = MockContractInterpreter(role, contracts)
    payload = {
        "assessment_id": "asm-000000000000000000000000",
        "cve_id": "CVE-2024-10924",
        "assertion_id": assertion,
        "check_id": check_id,
        "observation_id": "obs-unit",
        "excerpt": excerpt,
        "contract": {},
        "scope": {},
    }
    messages = [
        {"role": "system", "content": "unit"},
        {"role": "user", "content": json.dumps(payload)},
    ]
    return json.loads(provider.complete(messages, json_mode=True))


class _Run:
    def __init__(self, services, tmp_path, case_id: str, responses: dict, *,
                 live: bool = True, run_id: str):
        self.services = services
        self.case_id = case_id
        self.run_id = run_id
        self.transport = FakeTransport(responses=responses)
        self.raw_dir = tmp_path / run_id / "raw"
        self.raw_manifest = RawManifest(run_id, repo_root=REPO)
        self.contracts = services.live_contracts if live else services.evidence.contracts
        self.providers = services.live_providers() if live else services.evidence_providers()
        self.adapter = LiveAdapter(
            bridge=services.bridge, knowledge=services.knowledge, transport=self.transport,
            target_config={case_id: {"base_url": BASE}}, raw_dir=self.raw_dir,
            raw_manifest=self.raw_manifest, evidence_contracts=self.contracts, repo_root=REPO,
        )
        self.ledger = Ledger(run_id)

    def run(self):
        services = self.services
        assessment_id = services.bridge.assessment_id(self.case_id)
        cve_id = services.bridge.case_view(assessment_id)["cve_id"]
        knowledge = services.knowledge.get(cve_id)
        request = services.bridge.assessment_request(
            assessment_id, allowed_paths=_allowed_paths(knowledge),
            catalog_version=DEFAULT_CATALOG_VERSION, access_model="U", target_url=BASE,
        )
        coordinator = Coordinator(
            request=request, knowledge=knowledge, ledger=self.ledger, providers=self.providers,
            executor=Executor(request, self.adapter, self.run_id, mode="live"),
            replay_adapter=self.adapter, methods_ctx=services.ctx, bridge=services.bridge,
            worker_mode="evidence", source_dependency_groups=services.evidence.source_dependency_groups,
            b_deriver=conclusion_rules.b_from_version_claim,
            raw_manifest=self.raw_manifest, evidence_contracts=self.contracts,
        )
        self.result = coordinator.run()
        return self

    def claims(self):
        return [r["payload"] for r in self.ledger.records if r["kind"] == "claim"]


# --------------------------------------------------------------------------- #
# contract document
# --------------------------------------------------------------------------- #
def test_live_contracts_document_is_valid_and_separate_from_replay():
    live = load_live_contracts()
    replay_doc = json.loads((LIVE_CONTRACTS_PATH.parent / "evidence-contracts.json").read_text(encoding="utf-8"))

    # D-070 Fix 3 bumped v3 -> v4 (redirect flag); D-070 §8 Fix 1 bumped
    # v4 -> v5 (body_required, a top-level per-check map); D-107 bumped
    # v5 -> v6 (the one bounded state-changing comment probe); 2026-11-24 bumped
    # v6 -> v7 (the one-sided JSON:API route contract for CVE-2019-6340).
    assert live.meta["version"] == "fusion-v2/evidence-contracts-live-7"
    assert live.meta["path"].endswith("config/evidence-contracts-live.json")
    assert live.meta["sha256"] == hashlib.sha256(LIVE_CONTRACTS_PATH.read_bytes()).hexdigest()
    assert live.meta["sha256"] != hashlib.sha256(
        (LIVE_CONTRACTS_PATH.parent / "evidence-contracts.json").read_bytes()
    ).hexdigest()
    assert live.meta["n_checks"] == 15
    assert set(live) == set(replay_doc["checks"]) | {
        "observe_plugin_readme_version",
        "observe_php_version",
        "observe_fixture_asset_version",
        "probe_fixture_route",
        "probe_secret_login_redirect",
        "probe_um_register_form",
        "probe_comment_content_full",      # D-107
        "probe_jsonapi_route",             # 2026-11-24 (D-105 protocol, CVE-2019-6340)
    }
    assert live.meta["n_request_overrides"] == 1
    assert live.meta["n_probe_additions"] == 1
    assert set(live.request_overrides) == {"probe_config_application_public"}
    assert set(live.probe_additions) == {"CVE-2024-10924"}

    # the five raw-compatible checks are copied verbatim
    for check_id in ("observe_server_header", "observe_joomla_version",
                     "probe_rest_root", "probe_config_application_public"):
        assert live[check_id] == replay_doc["checks"][check_id], check_id
    # two_fa keeps every replay field and only adds also_assertions
    replay_two_fa = dict(replay_doc["checks"]["probe_two_fa_route"])
    live_two_fa = dict(live["probe_two_fa_route"])
    assert live_two_fa.pop("also_assertions") == ["p_skip_onboarding_route"]
    assert live_two_fa == replay_two_fa

    # every pattern compiles, and the two version contracts differ from replay
    for check_id, contract in live.items():
        for pattern in (contract.get("extract") or {}).get("patterns") or []:
            re.compile(pattern)
        for key in ("true_when", "false_when", "ambiguity_when"):
            spec = contract.get(key) or {}
            if spec.get("pattern"):
                re.compile(spec["pattern"])
    for spec in live.request_overrides.values():
        for item in spec.get("headers") or []:
            assert ":" in item
    for per_cve in live.probe_additions.values():
        for spec in per_cve.values():
            for pattern in (spec.get("extract") or {}).get("patterns") or []:
                re.compile(pattern)
            re.compile((spec.get("true_when") or {})["pattern"])
            re.compile((spec.get("ambiguity_when") or {})["pattern"])

    assert live["observe_plugin_asset_version"]["extract"]["patterns"] == [
        "really-simple-ssl[^\"'\\s]*[?&]ver=([0-9][0-9A-Za-z.\\-]*)"
    ]
    assert live["observe_wp_generator"]["extract"]["patterns"] == [
        "content=[\"']WordPress ([0-9][0-9A-Za-z.\\-]*)[\"']"
    ]
    assert live["observe_plugin_asset_version"]["version_from"] == "extracted"
    assert live["observe_plugin_asset_version"]["true_when"]["on"] == "extracted"

    readme = live["observe_plugin_readme_version"]
    assert readme["assertion"] == "p_version_observed"
    assert readme["extract"]["patterns"] == ["Stable tag:\\s*([0-9][0-9A-Za-z.\\-]*)"]
    assert readme["true_when"] == {"pattern": "^[0-9][0-9A-Za-z.\\-]*$", "on": "extracted"}
    assert readme["version_from"] == "extracted"
    addition = live.probe_additions["CVE-2024-10924"]["observe_plugin_readme_version"]
    assert addition["maps_to"] == "p_version_observed"
    assert addition["request"] == {
        "method": "GET", "path": "/wp-content/plugins/really-simple-ssl/readme.txt",
    }
    assert addition["validation_status"] == "verified"
    # the probe-addition interpretation and the executable check cannot drift apart
    for key in ("extract", "true_when", "false_when", "ambiguity_when", "version_from"):
        assert addition[key] == readme[key], key


def test_live_contracts_extract_version_from_raw_html():
    live = load_live_contracts()

    rss = _interpreter_claim("recon", live, "observe_plugin_asset_version",
                             "p_version_observed", RSS_LOGIN_HTML)
    assert rss["value"] == "True"
    assert rss["version"] == "9.1.1.1"
    assert rss["details"]["version_raw"] == "9.1.1.1"

    wp = _interpreter_claim("recon", live, "observe_wp_generator",
                            "p_version_observed", WP_GENERATOR_HTML)
    assert wp["value"] == "True"
    assert wp["version"] == "4.7.1"


def test_replay_contract_does_not_match_the_same_raw_html():
    """The frozen replay contract is untouched: it expects the v1 summary form."""
    replay = json.loads(
        (LIVE_CONTRACTS_PATH.parent / "evidence-contracts.json").read_text(encoding="utf-8")
    )["checks"]
    claim = _interpreter_claim("recon", replay, "observe_plugin_asset_version",
                               "p_version_observed", RSS_LOGIN_HTML)
    assert claim["value"] == "Unknown"
    assert claim["version"] is None


# --------------------------------------------------------------------------- #
# verifier accepts the version claim from raw HTML
# --------------------------------------------------------------------------- #
def test_verifier_accepts_rss_version_from_raw_html(services, tmp_path):
    url = f"{BASE}/wp-login.php"
    run = _Run(services, tmp_path, "CVE-2024-10924__9_1_1_1_2fa_on", {
        f"GET {url}": {"status": 200, "headers": {"Content-Type": "text/html"}, "body": RSS_LOGIN_HTML},
        f"POST {BASE}/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding": _two_fa_400(url),
    }, run_id="contract-rss").run()

    version_claims = [c for c in run.claims() if c["assertion_id"] == "p_version_observed"]
    assert len(version_claims) == 1
    claim = version_claims[0]
    assert claim["value"] == "True"
    assert claim["acceptance"] == "accepted"  # not downgraded to Unknown
    assert claim["version"] == "9.1.1.1"
    verification = claim["details"]["verification"]
    assert verification["checks"]["g7"] == "verified"
    assert verification["checks"]["hash"] == "ok"
    assert verification["checks"]["contract"][0]["true_match"] is True
    assert (verification["checks"]["contract"][0]["extracted"] == "9.1.1.1")

    assert run.result.decision.prediction == "Applicable"
    assert run.result.decision.B == "True"


def test_verifier_accepts_wordpress_generator_version_from_raw_html(services, tmp_path):
    url = f"{BASE}/"
    run = _Run(services, tmp_path, "CVE-2017-1001000__vuln", {
        f"GET {url}": {"status": 200, "headers": {"Content-Type": "text/html"}, "body": WP_GENERATOR_HTML},
        f"GET {BASE}/?rest_route=/": {
            "status": 200, "headers": {"Content-Type": "application/json"},
            "body": '{"namespace":"wp/v2","routes":{"/":{"methods":["GET"]}}}',
        },
    }, run_id="contract-wp").run()

    claim = next(c for c in run.claims() if c["assertion_id"] == "p_version_observed")
    assert claim["value"] == "True"
    assert claim["acceptance"] == "accepted"
    assert claim["version"] == "4.7.1"
    assert claim["details"]["verification"]["checks"]["contract"][0]["true_match"] is True
    assert run.result.decision.prediction == "Applicable"


def test_two_fa_response_yields_two_accepted_conditions_in_one_request(services, tmp_path):
    """F2 end-to-end: the single 400 response decides both path conditions."""
    url = f"{BASE}/wp-login.php"
    run = _Run(services, tmp_path, "CVE-2024-10924__9_1_1_1_2fa_on", {
        f"GET {url}": {"status": 200, "headers": {"Content-Type": "text/html"}, "body": RSS_LOGIN_HTML},
        f"POST {BASE}/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding": _two_fa_400(url),
    }, run_id="contract-two-fa").run()

    conditions = {c["assertion_id"]: c for c in run.claims()}
    assert conditions["p_2fa_enabled"]["value"] == "True"
    assert conditions["p_skip_onboarding_route"]["value"] == "True"
    assert conditions["p_2fa_enabled"]["acceptance"] == "accepted"
    assert conditions["p_skip_onboarding_route"]["acceptance"] == "accepted"
    # one request, two observation records over the same raw artifact
    observations = [r["payload"] for r in run.ledger.records
                    if r["kind"] == "observation"
                    and r["payload"]["check_id"] == "probe_two_fa_route"]
    assert len(observations) == 2
    assert observations[0]["artifact_refs"] == observations[1]["artifact_refs"]
    assert observations[0]["artifact_hashes"] == observations[1]["artifact_hashes"]
    assert observations[0]["check_id"] == observations[1]["check_id"] == "probe_two_fa_route"
    assert conditions["p_2fa_enabled"]["evidence_refs"] != \
        conditions["p_skip_onboarding_route"]["evidence_refs"]  # one record per condition
    # shared provenance: both claims are tagged with the same-response group
    for condition_id in ("p_2fa_enabled", "p_skip_onboarding_route"):
        group = conditions[condition_id]["details"]["verification"]["checks"]["dependency"]["group"]
        assert group == "same-response:two_fa_skip_onboarding", condition_id
    # 1 version request + 1 two_fa request; the two_fa task is planned for both conditions
    assert run.transport.request_count() == 2
    posts = [r for r in run.transport.requests if r["method"] == "POST"]
    assert len(posts) == 1
    assert run.result.decision.prediction == "Applicable"
