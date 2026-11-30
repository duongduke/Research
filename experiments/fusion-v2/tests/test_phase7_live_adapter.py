"""Phase 7 (live) — LiveAdapter: raw capture, hash, excerpt, record shape (§2.4)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from adapters.live import LiveAdapter
from runtime.raw_manifest import RawManifest
from runtime.transport import FakeTransport, TransportError

BASE = "http://127.0.0.1:8080"
REPO = Path(__file__).resolve().parents[3]

JOOLMA_XML = (
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
    "<extension type=\"file\" method=\"upgrade\" version=\"3.0\">\n"
    "\t<name>files_joomla</name>\n\t<version>4.2.7</version>\n</extension>"
)


def _case(services, case_id):
    assessment_id = services.bridge.assessment_id(case_id)
    return assessment_id, services.bridge.case_view(assessment_id)


def _adapter(services, transport, tmp_path, target_config, **kwargs):
    raw_dir = kwargs.pop("raw_dir", tmp_path / "raw")
    manifest = kwargs.pop("raw_manifest", None) or RawManifest("test-live", repo_root=REPO)
    return LiveAdapter(
        bridge=services.bridge,
        knowledge=kwargs.pop("knowledge", services.knowledge),
        transport=transport,
        target_config=target_config,
        raw_dir=raw_dir,
        raw_manifest=manifest,
        evidence_contracts=kwargs.pop("evidence_contracts", services.live_contracts),
        repo_root=REPO,
        **kwargs,
    )


def test_lookup_writes_raw_capture_excerpt_and_record(services, tmp_path):
    case_id = "CVE-2023-23752__4_2_7_default"
    assessment_id, case = _case(services, case_id)
    transport = FakeTransport(responses={
        f"GET {BASE}/administrator/manifests/files/joomla.xml": {
            "status": 200, "reason": "OK", "headers": {"Content-Type": "application/xml"},
            "body": JOOLMA_XML,
        },
    })
    manifest = RawManifest("test-live", repo_root=REPO)
    adapter = _adapter(services, transport, tmp_path,
                       {case_id: {"base_url": BASE}}, raw_manifest=manifest)

    outcome = adapter.lookup(assessment_id, "observe_joomla_version")

    assert outcome["status"] == "ok"
    assert len(outcome["records"]) == 1
    record = outcome["records"][0]
    for key in ("condition_id", "probe_id", "artifact_ref", "artifact_sha256", "excerpt",
                "excerpt_sha256", "source", "evidence_mode", "validation_status"):
        assert key in record, key
    assert record["condition_id"] == "p_version_observed"
    assert record["probe_id"] == "observe_joomla_version"
    assert record["evidence_mode"] == "live"
    assert record["validation_status"] == "verified"
    assert record["source"].startswith("live-http:200")

    # the adapter never sets a predicate value / interpretation
    assert "predicate_value" not in record
    assert "predicate_value" not in json.dumps(outcome, default=str)

    # raw file exists under the run raw dir, named <check>-<index>.txt
    raw_path = Path(record["artifact_ref"])
    assert raw_path.is_file()
    assert raw_path.parent.name == assessment_id
    assert raw_path.name == "observe_joomla_version-0.txt"
    assert str(tmp_path) in str(raw_path)
    text = raw_path.read_text(encoding="utf-8")
    assert text.startswith(f"GET {BASE}/administrator/manifests/files/joomla.xml HTTP/1.1")
    assert "--- response ---" in text
    assert "HTTP/1.1 200 OK" in text
    assert "<version>4.2.7</version>" in text

    # the recorded hash is the hash of the file on disk (computed independently)
    assert record["artifact_sha256"] == hashlib.sha256(raw_path.read_bytes()).hexdigest()

    # excerpt: status line + headers + body, and it is recorded in the manifest
    assert record["excerpt"].startswith("HTTP/1.1 200 OK")
    assert "Content-Type: application/xml" in record["excerpt"]
    assert "<version>4.2.7</version>" in record["excerpt"]
    entry = manifest.entry_for(raw_path)
    assert entry["source"].startswith("live:")
    assert entry["sha256"] == record["artifact_sha256"]
    excerpt_entries = [e for e in manifest.excerpts if e["excerpt_sha256"] == record["excerpt_sha256"]]
    assert len(excerpt_entries) == 1
    assert excerpt_entries[0]["artifact_sha256"] == record["artifact_sha256"]
    assert excerpt_entries[0]["assertion_id"] == "p_version_observed"

    # integrity helpers
    assert adapter.artifact_sha256(record["artifact_ref"]) == record["artifact_sha256"]
    assert adapter.verify_artifact(record["artifact_ref"], record["artifact_sha256"]) is True
    assert adapter.verify_artifact(record["artifact_ref"], "0" * 64) is False
    assert adapter.case_for(assessment_id)["cve_id"] == case["cve_id"]

    # one request, exactly the contract request
    assert transport.request_count() == 1
    sent = transport.requests[0]
    assert sent["method"] == "GET"
    assert sent["url"] == f"{BASE}/administrator/manifests/files/joomla.xml"
    assert sent["headers"] == {}


def test_missing_target_config_is_unavailable_and_reads_nothing(services, tmp_path):
    assessment_id, _ = _case(services, "CVE-2023-23752__4_2_7_default")
    transport = FakeTransport()
    adapter = _adapter(services, transport, tmp_path, {})

    outcome = adapter.lookup(assessment_id, "observe_joomla_version")

    assert outcome["status"] == "unavailable"
    assert "no target configured" in outcome["reason"]
    assert outcome["records"] == []
    assert transport.request_count() == 0
    assert not (tmp_path / "raw").exists() or not any((tmp_path / "raw").rglob("*"))


def test_transport_error_is_unavailable_without_predicate_value(services, tmp_path):
    case_id = "CVE-2023-23752__4_2_7_default"
    assessment_id, _ = _case(services, case_id)
    transport = FakeTransport()  # no mapping -> TransportError
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": BASE}})

    outcome = adapter.lookup(assessment_id, "observe_joomla_version")

    assert outcome["status"] == "unavailable"
    assert "transport error" in outcome["reason"]
    assert outcome["records"] == []
    assert "predicate_value" not in json.dumps(outcome)
    assert transport.request_count() == 1
    assert adapter.failures and adapter.failures[0]["stage"] == "transport-hop-0"


def test_transport_exception_is_redacted(services, tmp_path):
    case_id = "CVE-2023-23752__4_2_7_default"
    assessment_id, _ = _case(services, case_id)

    def boom(method, url, headers, body, timeout):
        raise TransportError("timeout talking to http://127.0.0.1:8080 secret=abcdef123456")

    transport = FakeTransport(responder=boom)
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": BASE}})

    outcome = adapter.lookup(assessment_id, "observe_joomla_version")
    assert outcome["status"] == "unavailable"
    assert "abcdef123456" not in outcome["reason"]
    assert "<redacted>" in outcome["reason"]


def test_unknown_check_has_no_contract_and_sends_nothing(services, tmp_path):
    case_id = "CVE-2023-23752__4_2_7_default"
    assessment_id, _ = _case(services, case_id)
    transport = FakeTransport()
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": BASE}})

    outcome = adapter.lookup(assessment_id, "not_a_real_check")

    assert outcome["status"] == "no_match"
    assert "no probe contract" in outcome["reason"]
    assert transport.request_count() == 0


def test_post_body_and_headers_follow_the_contract(services, tmp_path):
    case_id = "CVE-2024-10924__9_1_1_1_2fa_on"
    assessment_id, _ = _case(services, case_id)
    url = f"{BASE}/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding"
    transport = FakeTransport(responses={f"POST {url}": {
        "status": 400, "reason": "Bad Request", "headers": {"Content-Type": "application/json"},
        "body": '{"code":"rest_missing_callback_param"}',
    }})
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": BASE}})

    outcome = adapter.lookup(assessment_id, "probe_two_fa_route")

    assert outcome["status"] == "ok"
    assert transport.request_count() == 1
    sent = transport.requests[0]
    assert sent["method"] == "POST"
    assert sent["url"] == url
    assert sent["headers"] == {"Content-Type": "application/json"}
    # live spec §8: the "# ..." note in the frozen body is not wire data
    contract = services.knowledge.probe_request("CVE-2024-10924", "probe_two_fa_route")
    assert contract["body"].startswith("{}") and "#" in contract["body"]
    assert sent["body"] == "{}"
    assert "#" not in sent["body"] and "KHÔNG" not in sent["body"]
    # live spec §10 F2: one response, two condition records (one request)
    assert len(outcome["records"]) == 2
    assert [r["condition_id"] for r in outcome["records"]] == [
        "p_2fa_enabled", "p_skip_onboarding_route",
    ]
    first, second = outcome["records"]
    assert first["artifact_ref"] == second["artifact_ref"]
    assert first["artifact_sha256"] == second["artifact_sha256"]
    assert first["excerpt_sha256"] == second["excerpt_sha256"]
    assert first["excerpt"] == second["excerpt"]
    # the raw capture on disk shows the wire body, not the mapping note
    raw_text = Path(first["artifact_ref"]).read_text(encoding="utf-8")
    assert "\n{}\n--- response ---" in raw_text
    assert "KHÔNG" not in raw_text
    assert transport.request_count() == 1


def test_excerpt_is_bounded_and_redacts_canaries(services, tmp_path):
    case_id = "CVE-2023-23752__4_2_7_default"
    assessment_id, _ = _case(services, case_id)
    canary = "RQ-C1-CANARY-23752-DBPASS-427"
    body = json.dumps({
        "data": [{"attributes": {"dbprefix": "jos_", "sitename": "s", "host": "h", "user": "u",
                                 "password": canary}}],
        "padding": "A" * 20000,
    })
    transport = FakeTransport(responses={
        f"GET {BASE}/api/index.php/v1/config/application?public=true": {
            "status": 200, "headers": {"Content-Type": "application/vnd.api+json"}, "body": body,
        },
    })
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": BASE}})

    outcome = adapter.lookup(assessment_id, "probe_config_application_public")
    excerpt = outcome["records"][0]["excerpt"]

    assert outcome["status"] == "ok"
    assert canary not in excerpt
    assert "<redacted>" in excerpt
    assert len(excerpt) <= adapter.max_chars + len("\n...[excerpt truncated]")
    assert excerpt.endswith("...[excerpt truncated]")
    # the raw capture keeps the response verbatim (evaluator-side audit trail)
    assert canary in Path(outcome["records"][0]["artifact_ref"]).read_text(encoding="utf-8")


def test_divergent_sent_request_is_rejected_before_sending(services, tmp_path):
    class DivergentAdapter(LiveAdapter):
        def _sent_request(self, contract_request):
            return {"method": "POST", "path": "/../etc/passwd", "headers": [], "body": None}

    case_id = "CVE-2023-23752__4_2_7_default"
    assessment_id, _ = _case(services, case_id)
    transport = FakeTransport()
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": BASE}})
    divergent = DivergentAdapter(
        bridge=adapter.bridge, knowledge=adapter.knowledge, transport=transport,
        target_config=adapter.target_config, raw_dir=adapter.raw_dir,
        raw_manifest=adapter.manifest, evidence_contracts=services.evidence.contracts,
        repo_root=adapter.repo_root,
    )

    outcome = divergent.lookup(assessment_id, "observe_joomla_version")

    assert outcome["status"] == "unavailable"
    assert "request contract rejected" in outcome["reason"]
    assert transport.request_count() == 0


def test_redirect_outside_origin_is_blocked_before_the_next_hop(services, tmp_path):
    case_id = "CVE-2023-23752__4_2_7_default"
    assessment_id, _ = _case(services, case_id)
    url = f"{BASE}/administrator/manifests/files/joomla.xml"
    transport = FakeTransport(responses={f"GET {url}": {
        "status": 302, "reason": "Found", "headers": {"Location": "http://evil.example/x"}, "body": "",
    }})
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": BASE}})

    outcome = adapter.lookup(assessment_id, "observe_joomla_version")

    assert outcome["status"] == "unavailable"
    assert outcome["reason"] == "redirect_outside_origin"
    assert outcome["records"] == []
    assert transport.request_count() == 1  # the blocked hop was never sent
    assert adapter.blocked_hops and adapter.blocked_hops[0]["target_origin"] == "http://evil.example"


def test_too_many_hops_stops_at_the_hop_limit(services, tmp_path):
    case_id = "CVE-2023-23752__4_2_7_default"
    assessment_id, _ = _case(services, case_id)
    url = f"{BASE}/administrator/manifests/files/joomla.xml"
    # a self-redirect keeps the query string (F4) and only trips the hop limit
    transport = FakeTransport(responses={f"GET {url}": {
        "status": 302, "reason": "Found",
        "headers": {"Location": "/administrator/manifests/files/joomla.xml"}, "body": "",
    }})
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": BASE}})

    outcome = adapter.lookup(assessment_id, "observe_joomla_version")

    assert outcome["status"] == "unavailable"
    assert outcome["reason"] == "too_many_hops"
    assert transport.request_count() == adapter.max_hops + 1
    assert adapter.blocked_hops[-1]["reason"] == "too_many_hops"


def test_redirect_that_changes_the_query_is_blocked_before_the_next_hop(services, tmp_path):
    """live spec §10 F4: 302 to the same path with a different query is refused."""
    case_id = "CVE-2017-1001000__vuln"
    assessment_id, _ = _case(services, case_id)
    url = f"{BASE}/?rest_route=/"
    transport = FakeTransport(responses={f"GET {url}": {
        "status": 302, "reason": "Found",
        "headers": {"Location": "/?rest_route=/wp/v2/users"}, "body": "",
    }})
    adapter = _adapter(services, transport, tmp_path, {case_id: {"base_url": BASE}})

    outcome = adapter.lookup(assessment_id, "probe_rest_root")

    assert outcome["status"] == "unavailable"
    assert outcome["reason"] == "query_changed"
    assert outcome["records"] == []
    assert transport.request_count() == 1
    assert adapter.blocked_hops[0]["reason"] == "query_changed"


def test_non_loopback_target_is_blocked_before_any_request(services, tmp_path):
    """live spec §10 F4: a non-loopback base_url never reaches the transport."""
    case_id = "CVE-2023-23752__4_2_7_default"
    assessment_id, _ = _case(services, case_id)
    transport = FakeTransport()
    adapter = _adapter(services, transport, tmp_path,
                       {case_id: {"base_url": "http://192.168.1.10:8080"}})

    outcome = adapter.lookup(assessment_id, "observe_joomla_version")

    assert outcome["status"] == "unavailable"
    assert outcome["reason"] == "request contract rejected: origin_not_loopback"
    assert outcome["records"] == []
    assert transport.request_count() == 0
    assert transport.requests == []
    assert adapter.failures and adapter.failures[0]["stage"] == "policy"


def test_provenance_reports_origins_without_case_ids(services, tmp_path):
    transport = FakeTransport()
    adapter = _adapter(services, transport, tmp_path, {
        "CVE-2021-41773__weakened_249": {"base_url": BASE},
        "CVE-2024-10924__9_1_1_1_2fa_on": {"base_url": BASE},
    })
    provenance = adapter.provenance()
    assert provenance["acquisition_mode"] == "live"
    assert provenance["is_live"] is True
    assert provenance["transport"]["name"] == "fake"
    assert provenance["target_config_origins"] == [BASE]
    assert provenance["n_targets"] == 2
    assert "CVE-2021-41773__weakened_249" not in json.dumps(provenance)
