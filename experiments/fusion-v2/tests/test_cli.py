"""CLI smoke tests: validate-config and offline-replay (no network, no key)."""

from __future__ import annotations

import json

import cli


def test_validate_config_passes_without_keys(capsys):
    rc = cli.main(["validate-config"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["ok"] is True
    assert out["network"] is False
    assert out["deepseek_calls"] is False
    # .env may populate keys/models locally; only booleans are reported.
    assert all(isinstance(role["key_configured"], bool) for role in out["config_check"]["roles"].values())
    assert all(isinstance(role["model_configured"], bool) for role in out["config_check"]["models"].values())
    assert out["mapping"]["sha256"] == out["mapping"]["expected_sha256"]


def test_offline_replay_writes_ledger_and_opaque_decisions(tmp_path, capsys):
    out_dir = tmp_path / "run"
    rc = cli.main([
        "offline-replay",
        "--cases", "CVE-2021-41773__fixed_251,CVE-2023-23752__4_2_7_default",
        "--run-id", "pytest-run",
        "--out", str(out_dir),
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["n_cases"] == 2
    for name in ("ledger.jsonl", "ledger-summary.json", "decisions.json", "manifest.json"):
        assert (out_dir / name).exists(), name
    decisions = json.loads((out_dir / "decisions.json").read_text())
    assert len(decisions["decisions"]) == 2
    predictions = {d["cve_id"]: d["prediction"] for d in decisions["decisions"]}
    assert predictions == {"CVE-2021-41773": "Not Applicable", "CVE-2023-23752": "Applicable"}
    text = (out_dir / "decisions.json").read_text()
    assert "ground_truth" not in text
    assert "CVE-2021-41773__fixed_251" not in text
    manifest = json.loads((out_dir / "manifest.json").read_text())
    assert manifest["deepseek_calls"] is False
    assert manifest["mapping"]["sha256"] == manifest["mapping"]["expected_sha256"]
    assert manifest["prediction_metrics_computed"] is False
    assert manifest["replay"]["acquisition_mode"] == "replay"


def test_assess_requires_url_and_cve(capsys):
    # D-075 replaced the old stub: the command now needs one URL + one CVE.
    try:
        cli.main(["assess"])
    except SystemExit as exc:
        assert exc.code == 2
    else:  # pragma: no cover - argparse must reject the call
        raise AssertionError("assess must require --url and --cve")
    assert "not implemented" not in capsys.readouterr().err


def test_offline_replay_refuses_unknown_case(tmp_path, capsys):
    rc = cli.main(["offline-replay", "--cases", "CVE-0000-0000__nope", "--out", str(tmp_path / "x")])
    assert rc == 2


def test_validate_config_rejects_a_fallback_variable(tmp_path, capsys):
    text = (cli.DEFAULT_CONFIG).read_text()
    bad = text.replace("FUSION_V2_DEEPSEEK_NUCLEI_API_KEY", "DEEPSEEK_API_KEY")
    path = tmp_path / "bad.yaml"
    path.write_text(bad)
    rc = cli.main(["validate-config", "--config", str(path)])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert payload["ok"] is False
    assert any("key_env" in error for error in payload["config_check"]["errors"])


def test_validate_config_rejects_a_pasted_secret(tmp_path, capsys):
    text = (cli.DEFAULT_CONFIG).read_text()
    bad = text.replace("    skill: skills/recon.md", "    skill: skills/recon.md\n    api_key: sk-abcdefghijklmnop1234")
    path = tmp_path / "secret.yaml"
    path.write_text(bad)
    rc = cli.main(["validate-config", "--config", str(path)])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert payload["ok"] is False
    assert any("secret" in error or "must not exist" in error for error in payload["config_check"]["errors"])
