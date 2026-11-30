"""Phase 7 (live) — `cli.py live` end-to-end over the fake transport (§2.6 / §4.5)."""

from __future__ import annotations

import json
import cli

BASE = "http://127.0.0.1:8080"

JOOLMA_XML = "<extension><name>files_joomla</name><version>4.2.7</version></extension>"
CONFIG_JSON = json.dumps({"data": [{"attributes": {
    "dbprefix": "jos_", "sitename": "demo", "host": "127.0.0.1", "user": "demo",
}}]})

RESPONSES = {
    f"HEAD {BASE}/": {"status": 200, "headers": {"Server": "Apache/2.4.49"}, "body": ""},
    f"GET {BASE}/": {
        "status": 200, "headers": {"Content-Type": "text/html"},
        "body": "<meta name=\"generator\" content=\"WordPress 4.7.1\" />",
    },
    f"GET {BASE}/wp-login.php": {
        "status": 200, "headers": {"Content-Type": "text/html"},
        "body": "<link href='/wp-content/plugins/really-simple-ssl/a.css?ver=9.1.1.1' />",
    },
    f"POST {BASE}/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding": {
        "status": 400, "headers": {"Content-Type": "application/json"},
        "body": '{"code":"rest_missing_callback_param"}',
    },
    f"GET {BASE}/administrator/manifests/files/joomla.xml": {
        "status": 200, "headers": {"Content-Type": "application/xml"}, "body": JOOLMA_XML,
    },
    f"GET {BASE}/api/index.php/v1/config/application?public=true": {
        "status": 200, "headers": {"Content-Type": "application/vnd.api+json"}, "body": CONFIG_JSON,
    },
    f"GET {BASE}/?rest_route=/": {
        "status": 200, "headers": {"Content-Type": "application/json"},
        "body": '{"namespace":"wp/v2","routes":{"/":{"methods":["GET"]}}}',
    },
}


def _target_config(tmp_path, case_ids=None, location="offline-fake"):
    case_ids = case_ids or list(cli.PILOT_CASES)
    path = tmp_path / "live-targets.json"
    path.write_text(json.dumps({
        "_README": "test fixture: every pilot case on the same fake origin",
        **{case_id: {"base_url": BASE, "transport_location": location} for case_id in case_ids},
    }), encoding="utf-8")
    return path


def _responses_file(tmp_path, responses=None):
    path = tmp_path / "fake-responses.json"
    path.write_text(json.dumps({"_README": "test", **(responses or RESPONSES)}), encoding="utf-8")
    return path


def _run(tmp_path, extra=None):
    out = tmp_path / "run"
    argv = [
        "live", "--transport", "fake", "--provider", "mock",
        "--target-config", str(_target_config(tmp_path)),
        "--fake-responses", str(_responses_file(tmp_path)),
        "--cases", *cli.PILOT_CASES,
        "--run-id", "cli-live-test", "--out", str(out),
    ]
    argv.extend(extra or [])
    rc = cli.main(argv)
    return rc, out


def test_live_cli_runs_offline_and_writes_every_artifact(tmp_path, capsys):
    rc, out = _run(tmp_path)
    printed = json.loads(capsys.readouterr().out)

    assert rc == 0
    assert printed["ok"] is True
    assert printed["mode"] == "live"
    assert printed["transport"] == "fake"
    assert printed["n_cases"] == 10
    assert printed["n_requests_nominal"] == 17
    assert printed["n_requests"] == printed["n_requests_nominal"] == 17
    assert printed["n_responses_captured"] == 17
    assert "danh nghĩa" in printed["n_requests_note"]

    for name in ("ledger.jsonl", "raw-manifest.json", "decisions.json", "manifest.json",
                 "provenance.json", "api-attempts.jsonl", "ledger-summary.json"):
        assert (out / name).is_file(), name

    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["mode"] == "live"
    assert manifest["transport"] == "fake"
    assert manifest["transport_location"] == "offline-fake"
    assert manifest["transport_host"] == "none"
    assert manifest["n_requests"] == 17
    assert manifest["n_requests_nominal"] == 17
    assert manifest["target_config_origins"] == [BASE]
    assert manifest["cases_without_target"] == []
    assert manifest["policy"]["mode"] == "live"
    assert manifest["policy"]["historical_artifact_fallback"] is False
    assert manifest["policy"]["max_redirect_hops"] == 3

    # the manifest never carries a real case id (evaluator-side state stays out)
    text = (out / "manifest.json").read_text(encoding="utf-8")
    for case_id in cli.PILOT_CASES:
        assert case_id not in text

    decisions = json.loads((out / "decisions.json").read_text(encoding="utf-8"))
    assert decisions["mode"] == "live"
    assert len(decisions["decisions"]) == 10

    provenance = json.loads((out / "provenance.json").read_text(encoding="utf-8"))
    assert provenance["mode"] == "live"
    assert provenance["live"]["acquisition_mode"] == "live"
    assert provenance["blocked_hops"] == []
    assert provenance["failures"] == []

    raw_files = list((out / "raw").rglob("*.txt"))
    assert len(raw_files) == manifest["n_requests"]
    assert all(str(path).startswith(str(out / "raw")) for path in raw_files)

    # one raw capture per request, and every capture is in the run manifest
    raw_manifest = json.loads((out / "raw-manifest.json").read_text(encoding="utf-8"))
    assert raw_manifest["n_files"] == len(raw_files)
    assert manifest["n_responses_captured"] == raw_manifest["n_files"]
    assert all(entry["source"].startswith("live:") for entry in raw_manifest["files"])
    assert raw_manifest["n_excerpts"] == len(raw_files)


def test_live_cli_subset_uses_the_nominal_table(tmp_path, capsys):
    out = tmp_path / "run"
    rc = cli.main([
        "live", "--transport", "fake", "--provider", "mock",
        "--target-config", str(_target_config(tmp_path)),
        "--fake-responses", str(_responses_file(tmp_path)),
        "--cases", "CVE-2021-41773__weakened_249", "CVE-2023-23752__4_2_7_default",
        "--run-id", "cli-live-subset", "--out", str(out),
    ])
    printed = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert printed["n_cases"] == 2
    assert printed["n_requests_nominal"] == 3  # 1 (41773) + 2 (23752)
    assert printed["n_requests"] == 3


def test_live_cli_reports_actual_below_nominal_when_the_coordinator_stops_early(tmp_path, capsys):
    """A fixed build reaches B=False after one check: the coordinator stops early."""
    responses = dict(RESPONSES)
    responses[f"GET {BASE}/administrator/manifests/files/joomla.xml"] = {
        "status": 200, "headers": {"Content-Type": "application/xml"},
        "body": "<extension><version>4.2.8</version></extension>",
    }
    out = tmp_path / "run"
    rc = cli.main([
        "live", "--transport", "fake", "--provider", "mock",
        "--target-config", str(_target_config(tmp_path)),
        "--fake-responses", str(_responses_file(tmp_path, responses)),
        "--cases", "CVE-2023-23752__4_2_8_default_fixed",
        "--run-id", "cli-live-early-stop", "--out", str(out),
    ])
    printed = json.loads(capsys.readouterr().out)
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))

    assert rc == 0
    assert printed["n_requests_nominal"] == 2
    assert printed["n_requests"] == 1  # stopped after the version check
    assert printed["n_requests"] < printed["n_requests_nominal"] == 2
    assert printed["results"][0]["prediction"] == "Not Applicable"
    assert printed["results"][0]["stop_reason"] == "enough-evidence"
    assert manifest["n_requests"] == 1
    assert "danh nghĩa" in manifest["n_requests_note"]


def test_live_cli_transport_failure_is_unavailable_and_recorded(tmp_path, capsys):
    responses = dict(RESPONSES)
    responses.pop(f"GET {BASE}/administrator/manifests/files/joomla.xml")
    out = tmp_path / "run"
    rc = cli.main([
        "live", "--transport", "fake", "--provider", "mock",
        "--target-config", str(_target_config(tmp_path)),
        "--fake-responses", str(_responses_file(tmp_path, responses)),
        "--cases", "CVE-2023-23752__4_2_7_default",
        "--run-id", "cli-live-failure", "--out", str(out),
    ])
    printed = json.loads(capsys.readouterr().out)

    assert rc == 0  # an unavailable check is not a crashed run
    assert printed["results"][0]["prediction"] == "Unknown"
    assert printed["results"][0]["run_status"] == "partial"
    # attempts vs captures: the failed attempt is counted but has no raw file
    assert printed["n_requests"] == 2
    assert printed["n_responses_captured"] == 1
    provenance = json.loads((out / "provenance.json").read_text(encoding="utf-8"))
    assert provenance["failures"]
    assert "transport error" in provenance["failures"][0]["reason"]
    observations = [
        json.loads(line) for line in (out / "ledger.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    unavailable = [r for r in observations
                   if r["kind"] == "observation" and r["payload"]["execution_status"] == "unavailable"]
    assert unavailable and unavailable[0]["payload"]["artifact_refs"] == []
    assert unavailable[0]["payload"]["result"]["predicate_value"] is None


def test_live_cli_rejects_unknown_case_and_missing_target_config(tmp_path, capsys):
    rc = cli.main([
        "live", "--transport", "fake", "--provider", "mock",
        "--target-config", str(_target_config(tmp_path)),
        "--cases", "CVE-0000-0000__nope",
        "--run-id", "cli-live-unknown", "--out", str(tmp_path / "run-unknown"),
    ])
    assert rc == 2

    rc = cli.main([
        "live", "--transport", "fake", "--provider", "mock",
        "--target-config", str(tmp_path / "does-not-exist.json"),
        "--cases", "CVE-2021-41773__weakened_249",
        "--run-id", "cli-live-noconfig", "--out", str(tmp_path / "run-noconfig"),
    ])
    assert rc == 2


def test_live_cli_requires_an_explicit_cases_batch(tmp_path, capsys):
    """F3: never default to the 10 pilot cases (2fa_on/2fa_off share a state)."""
    out = tmp_path / "run"
    rc = cli.main([
        "live", "--transport", "fake", "--provider", "mock",
        "--target-config", str(_target_config(tmp_path)),
        "--fake-responses", str(_responses_file(tmp_path)),
        "--run-id", "cli-live-no-batch", "--out", str(out),
    ])
    captured = capsys.readouterr()
    payload = json.loads(captured.err)
    assert rc == 2
    assert payload["error"] == "live requires an explicit --cases batch"
    assert "2fa_on" in payload["reason"] and "2fa_off" in payload["reason"]
    assert "target-config per VM" in payload["reason"]
    assert not out.exists()


def test_live_cli_per_state_demo_reaches_the_expected_verdicts(services, tmp_path, capsys):
    """F1+F2 end-to-end: raw HTML versions + one response with two conditions."""
    ports = {
        "CVE-2024-10924__9_1_1_1_2fa_on": 8091,
        "CVE-2024-10924__9_1_1_1_2fa_off": 8092,
        "CVE-2024-10924__9_1_2_2fa_on_fixed": 8093,
        "CVE-2017-1001000__vuln": 8711,
        "CVE-2017-1001000__fixed": 8712,
    }
    target = tmp_path / "targets-per-state.json"
    target.write_text(json.dumps({
        case_id: {"base_url": f"http://127.0.0.1:{port}", "transport_location": "offline-fake"}
        for case_id, port in ports.items()
    }), encoding="utf-8")

    rss = ("<link rel='stylesheet' "
           "href='/wp-content/plugins/really-simple-ssl/assets/css/style.min.css?ver=%s' />")
    wp = '<meta name="generator" content="WordPress %s" />'
    two_fa_url = "/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding"

    responses = {}
    for case_id, port in ports.items():
        base = f"http://127.0.0.1:{port}"
        if case_id.startswith("CVE-2024-10924"):
            version = "9.1.2" if case_id.endswith("fixed") else "9.1.1.1"
            responses[f"GET {base}/wp-login.php"] = {
                "status": 200, "headers": {"Content-Type": "text/html"},
                "body": rss % version,
            }
            if case_id.endswith("2fa_on"):
                responses[f"POST {base}{two_fa_url}"] = {
                    "status": 400, "headers": {"Content-Type": "application/json"},
                    "body": '{"code":"rest_missing_callback_param"}',
                }
            elif case_id.endswith("2fa_off"):
                responses[f"POST {base}{two_fa_url}"] = {
                    "status": 404, "headers": {"Content-Type": "application/json"},
                    "body": '{"code":"rest_no_route"}',
                }
        else:
            version = "4.7.1" if case_id.endswith("vuln") else "4.7.2"
            responses[f"GET {base}/"] = {
                "status": 200, "headers": {"Content-Type": "text/html"},
                "body": wp % version,
            }
            if case_id.endswith("vuln"):
                responses[f"GET {base}/?rest_route=/"] = {
                    "status": 200, "headers": {"Content-Type": "application/json"},
                    "body": '{"namespace":"wp/v2","routes":{"/":{"methods":["GET"]}}}',
                }

    out = tmp_path / "run-demo"
    rc = cli.main([
        "live", "--transport", "fake", "--provider", "mock",
        "--target-config", str(target),
        "--fake-responses", str(_responses_file(tmp_path, responses)),
        "--cases", ",".join(ports),
        "--run-id", "cli-live-per-state", "--out", str(out),
    ])
    printed = json.loads(capsys.readouterr().out)

    assert rc == 0
    by_case = {}
    for case_id in ports:
        assessment_id = services.bridge.assessment_id(case_id)
        by_case[case_id] = next(r for r in printed["results"]
                                if r["assessment_id"] == assessment_id)

    def claims(case_id):
        return {c["assertion_id"]: (c["value"], c["acceptance"])
                for c in by_case[case_id]["claims"]}

    on = "CVE-2024-10924__9_1_1_1_2fa_on"
    assert by_case[on]["prediction"] == "Applicable"
    assert claims(on)["p_version_observed"] == ("True", "accepted")
    assert claims(on)["p_2fa_enabled"] == ("True", "accepted")
    assert claims(on)["p_skip_onboarding_route"] == ("True", "accepted")
    assert by_case[on]["n_tasks"] == 2  # version + two_fa (one request, two conditions)

    off = "CVE-2024-10924__9_1_1_1_2fa_off"
    assert by_case[off]["prediction"] == "Not Applicable"
    assert claims(off)["p_2fa_enabled"] == ("False", "accepted")
    assert claims(off)["p_skip_onboarding_route"] == ("False", "accepted")

    fixed = "CVE-2024-10924__9_1_2_2fa_on_fixed"
    assert by_case[fixed]["prediction"] == "Not Applicable"
    assert set(claims(fixed)) == {"p_version_observed"}
    assert by_case[fixed]["n_tasks"] == 1

    assert by_case["CVE-2017-1001000__vuln"]["prediction"] == "Applicable"
    assert claims("CVE-2017-1001000__vuln")["p_version_observed"] == ("True", "accepted")
    assert by_case["CVE-2017-1001000__fixed"]["prediction"] == "Not Applicable"
    assert set(claims("CVE-2017-1001000__fixed")) == {"p_version_observed"}

    # exactly one POST per 2FA case, and it decided two conditions
    raw_manifest = json.loads((out / "raw-manifest.json").read_text(encoding="utf-8"))
    assert raw_manifest["n_files"] == printed["n_requests"] == printed["n_responses_captured"]
    posts = [p for p in (out / "raw").rglob("probe_two_fa_route-*.txt")]
    assert len(posts) == 2  # 2fa_on + 2fa_off (the fixed case stops after version)
    assert all("#" not in p.read_text(encoding="utf-8") for p in posts)


def test_assess_requires_url_and_cve():
    # D-075 replaced the stub with the agentic assessment entry point.
    try:
        cli.main(["assess"])
    except SystemExit as exc:
        assert exc.code == 2
    else:  # pragma: no cover - argparse must reject the call
        raise AssertionError("assess must require --url and --cve")


def test_live_cli_accepts_a_relative_out_dir(tmp_path, monkeypatch, capsys):
    """The raw manifest resolves relative paths against the repo root."""
    monkeypatch.chdir(tmp_path)
    rc = cli.main([
        "live", "--transport", "fake", "--provider", "mock",
        "--target-config", str(_target_config(tmp_path)),
        "--fake-responses", str(_responses_file(tmp_path)),
        "--cases", "CVE-2023-23752__4_2_7_default",
        "--run-id", "cli-live-relative", "--out", "relative-run",
    ])
    printed = json.loads(capsys.readouterr().out)
    out = tmp_path / "relative-run"

    assert rc == 0
    assert printed["ok"] is True
    assert out.is_dir()
    raw_files = list((out / "raw").rglob("*.txt"))
    assert len(raw_files) == printed["n_requests"] == 2
    manifest = json.loads((out / "raw-manifest.json").read_text(encoding="utf-8"))
    assert manifest["n_files"] == 2
    # no raw-manifest entry points at the repo root by mistake
    for entry in manifest["files"]:
        assert entry["sha256"] and entry["bytes"] > 0


def test_live_cli_refuses_to_overwrite_a_non_empty_run_dir(tmp_path):
    out = tmp_path / "run"
    out.mkdir()
    (out / "keep.txt").write_text("x", encoding="utf-8")
    rc = cli.main([
        "live", "--transport", "fake", "--provider", "mock",
        "--target-config", str(_target_config(tmp_path)),
        "--fake-responses", str(_responses_file(tmp_path)),
        "--cases", "CVE-2021-41773__weakened_249",
        "--run-id", "cli-live-existing", "--out", str(out),
    ])
    assert rc == 2
