"""Phase 4 fixes: .env loading + present/absent validate-config."""

from __future__ import annotations

import json
import os

import pytest

import cli
import runtime.env as envmod
from provider.deepseek import KEY_ENV_BY_ROLE, MODEL_ENV_BY_ROLE


def _all_env_names():
    return list(KEY_ENV_BY_ROLE.values()) + list(MODEL_ENV_BY_ROLE.values())


def test_dotenv_parser_and_env_wins(tmp_path):
    path = tmp_path / ".env"
    path.write_text(
        "# comment\n\n"
        "FUSION_V2_DEEPSEEK_RECON_API_KEY=dotenv-key-value\n"
        "export FUSION_V2_RECON_MODEL='dotenv-model-value'\n"
        "FUSION_V2_NUCLEI_MODEL=\"quoted-model\"\n"
        "not a valid line\n"
    )
    target = {}
    loaded = envmod.load_dotenv(paths=[path], environ=target)
    assert target["FUSION_V2_DEEPSEEK_RECON_API_KEY"] == "dotenv-key-value"
    assert target["FUSION_V2_RECON_MODEL"] == "dotenv-model-value"
    assert target["FUSION_V2_NUCLEI_MODEL"] == "quoted-model"
    assert set(loaded) == {
        "FUSION_V2_DEEPSEEK_RECON_API_KEY", "FUSION_V2_RECON_MODEL", "FUSION_V2_NUCLEI_MODEL"
    }
    # a real environment value is never overridden by .env
    target["FUSION_V2_RECON_MODEL"] = "real-env-model"
    envmod.load_dotenv(paths=[path], environ=target)
    assert target["FUSION_V2_RECON_MODEL"] == "real-env-model"


def test_validate_config_sees_dotenv_but_never_prints_values(tmp_path, monkeypatch, capsys):
    dotenv = tmp_path / ".env"
    secret = "dotenv-secret-recon-value"
    model = "dotenv-model-recon-value"
    dotenv.write_text(
        f"FUSION_V2_DEEPSEEK_RECON_API_KEY={secret}\n"
        f"FUSION_V2_RECON_MODEL={model}\n"
    )
    saved = {name: os.environ.get(name) for name in _all_env_names()}
    try:
        for name in _all_env_names():
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setattr(envmod, "default_env_paths", lambda: (dotenv,))
        monkeypatch.setattr(envmod, "_AUTOLOADED", False)
        monkeypatch.setattr(envmod, "_LOADED_KEYS", set())
        rc = cli.main(["validate-config"])
        out = capsys.readouterr().out
        assert rc == 0
        report = json.loads(out)
        roles = report["config_check"]["roles"]
        models = report["config_check"]["models"]
        assert roles["recon"]["key_configured"] is True
        assert models["recon"]["model_configured"] is True
        assert roles["coordinator"]["key_configured"] is False
        assert models["coordinator"]["model_configured"] is False
        # variable names are reported, values are never printed
        assert roles["recon"]["key_env"] == "FUSION_V2_DEEPSEEK_RECON_API_KEY"
        assert models["recon"]["model_env"] == "FUSION_V2_RECON_MODEL"
        assert secret not in out
        assert model not in out
        assert "dotenv-secret" not in out
        assert "dotenv-model" not in out
        assert "model" not in models["recon"]
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        envmod._AUTOLOADED = False
        envmod._LOADED_KEYS.clear()


def test_validate_config_reports_booleans_only_for_all_roles(capsys):
    rc = cli.main(["validate-config"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert set(payload["config_check"]["roles"]) == set(KEY_ENV_BY_ROLE)
    assert set(payload["config_check"]["models"]) == set(MODEL_ENV_BY_ROLE)
    for block in payload["config_check"]["roles"].values():
        assert set(block) == {"key_env", "key_configured"}
        assert isinstance(block["key_configured"], bool)
    for block in payload["config_check"]["models"].values():
        assert set(block) == {"model_env", "model_configured"}
        assert isinstance(block["model_configured"], bool)
