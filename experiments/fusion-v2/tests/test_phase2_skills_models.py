"""Phase 2: skill loading, model wiring, redaction."""

from __future__ import annotations

import json

import pytest
import yaml

import cli
from provider.deepseek import (
    KEY_ENV_BY_ROLE,
    MODEL_ENV_BY_ROLE,
    DeepseekProvider,
    ProviderConfigError,
    ProviderNotConfigured,
    resolve_role_providers,
)
from runtime.policy import redact
from runtime.skills import SkillMissing, SkillSet


def _keys_and_models():
    env = {name: f"key-{role}-0123456789" for role, name in KEY_ENV_BY_ROLE.items()}
    env.update({name: f"model-{role}" for role, name in MODEL_ENV_BY_ROLE.items()})
    return env


def test_skills_load_into_system_prompt():
    system = SkillSet().system_for("coordinator", "BASE")
    assert "BASE" in system
    assert "# Common skill" in system
    assert "# Coordinator skill" in system
    assert "out of scope" not in system.lower()  # sanity: just the skill docs


def test_missing_role_skill_is_an_error(tmp_path):
    root = tmp_path / "skills"
    root.mkdir()
    (root / "common.md").write_text("common")
    skills = SkillSet(root=root, roles=("recon",))
    assert skills.verify_required()
    with pytest.raises(SkillMissing):
        skills.system_for("recon", "BASE")


def test_validate_config_fails_when_a_configured_skill_is_missing(tmp_path, capsys):
    text = cli.DEFAULT_CONFIG.read_text().replace("skill: skills/recon.md", "skill: skills/does-not-exist.md")
    path = tmp_path / "config.yaml"
    path.write_text(text)
    rc = cli.main(["validate-config", "--config", str(path)])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert payload["ok"] is False
    assert any("skill" in error and "missing" in error for error in payload["config_check"]["errors"])


def test_five_roles_resolve_their_own_model_and_key():
    env = _keys_and_models()
    providers = resolve_role_providers(environ=env)
    assert set(providers) == set(KEY_ENV_BY_ROLE)
    for role, provider in providers.items():
        assert provider.key_env == KEY_ENV_BY_ROLE[role]
        assert provider.model_env == MODEL_ENV_BY_ROLE[role]
        assert provider.model == f"model-{role}"
        assert env[KEY_ENV_BY_ROLE[role]] not in repr(provider)


def test_missing_model_does_not_fallback_to_another_role_or_shared_env():
    env = _keys_and_models()
    env.pop(MODEL_ENV_BY_ROLE["nuclei"])
    env["DEEPSEEK_MODEL"] = "shared-should-not-be-used"
    env["OPENAI_MODEL"] = "openai-should-not-be-used"
    with pytest.raises(ProviderConfigError):
        resolve_role_providers(environ=env)


def test_env_model_wins_over_explicit_and_no_key_leaks():
    env = _keys_and_models()
    provider = DeepseekProvider("recon", model="explicit-model", environ=env)
    assert provider.model == "model-recon"  # env > explicit per phase 3
    assert env[KEY_ENV_BY_ROLE["recon"]] not in repr(provider)
    with pytest.raises(ProviderNotConfigured):
        DeepseekProvider("recon", environ={})


def test_duplicate_model_env_is_rejected_by_config(tmp_path, capsys):
    text = cli.DEFAULT_CONFIG.read_text().replace(
        "model_env: FUSION_V2_NUCLEI_MODEL", "model_env: FUSION_V2_RECON_MODEL"
    )
    path = tmp_path / "dup.yaml"
    path.write_text(text)
    rc = cli.main(["validate-config", "--config", str(path)])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert any("model_env" in error for error in payload["config_check"]["errors"])


def test_run_manifest_records_models_and_never_keys(tmp_path, capsys):
    out = tmp_path / "run"
    rc = cli.main(["smoke", "--provider", "mock", "--cases", "CVE-2021-41773__fixed_251",
                   "--run-id", "model-run", "--out", str(out)])
    assert rc == 0
    capsys.readouterr()
    manifest = json.loads((out / "manifest.json").read_text())
    for role, block in manifest["providers"].items():
        assert block["model"] == "mock-deterministic-v1" or block["model"] == "mock-contract-interpreter-v1"
        assert "key" not in json.dumps(block).lower() or "key_env" in block
        for name in KEY_ENV_BY_ROLE.values():
            assert manifest.get(name) is None
    assert manifest["request_settings"].get("temperature") == 0


def test_redaction_strips_canary_json_secret_and_authorization_word():
    text = (
        'Access-Control-Allow-Headers: Authorization, Content-Type\n'
        '{"password":"RQ-C1-CANARY-23752-DBPASS-427","dbprefix":"jos_"}\n'
        'sitename: "RQ-C1 Joomla 4.2.7"\n'
        'FUSION_V2_DEEPSEEK_RECON_API_KEY=secret-value-42\n'
    )
    cleaned = redact(text)
    assert "RQ-C1" not in cleaned
    assert "secret-value-42" not in cleaned
    assert "Authorization" not in cleaned
    assert '"dbprefix":"jos_"' in cleaned


def test_coordinator_system_message_contains_common_and_role_skill(services):
    from runtime.coordinator import COORDINATOR_SYSTEM, Coordinator
    from runtime.executor import Executor
    from runtime.ledger import Ledger

    case_id = "CVE-2021-41773__fixed_251"
    assessment_id = services.bridge.assessment_id(case_id)
    cve_id = services.bridge.case_view(assessment_id)["cve_id"]
    knowledge = services.knowledge.get(cve_id)
    request = services.bridge.assessment_request(assessment_id, allowed_paths=["/"])
    ledger = Ledger("skill-run")
    coordinator = Coordinator(
        request=request, knowledge=knowledge, ledger=ledger, providers=services.providers,
        executor=Executor(request, services.replay, "skill-run", mode="offline"),
        replay_adapter=services.replay, methods_ctx=services.ctx, bridge=services.bridge,
    )
    messages = coordinator._messages("coordinator", COORDINATOR_SYSTEM, {"x": 1})
    system = messages[0]["content"]
    assert "# Common skill" in system
    assert "# Coordinator skill" in system
    assert "is not \"safe\"" in system
