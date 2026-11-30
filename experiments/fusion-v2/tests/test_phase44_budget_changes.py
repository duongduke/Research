"""Phase 44 — D-100 budget changes (verifier 120 s; drafter max_tokens 32768)
+ D-101 §2 (nuclei max_tokens 32768).

Locked-in config changes on top of the d097 baseline:

1. ``config/agents.example.yaml`` — ``verifier.request_settings.timeout_seconds``
   is raised 30 → 120 (the d095b ``amh`` run lost a verification to two 30 s
   transport timeouts).  Coordinator/recon/nuclei/specialist keep 30 s.
2. ``runtime/template_research.py`` — ``DRAFTER_REQUEST_SETTINGS`` now carries
   ``{"timeout_seconds": 120, "max_tokens": 32768}`` (large generated-template
   contexts + deepseek-flash reasoning tokens).  The verifier stays at 8192.
3. D-101 §2 — ``config/agents.example.yaml`` ``nuclei.request_settings`` gets its
   own ``max_tokens: 32768`` (the d095b 24w nuclei-LLM call hit
   ``finish_reason=length`` at the global 2048; the D-100 drafter 32k does not
   cover that role).  The nuclei wall clock stays at the global 30 s.

Everything here is offline: no socket, no real API call, no binary.
"""

from __future__ import annotations

import json

import yaml

from cli import DEFAULT_CONFIG, _check_config_document, load_agent_config
from provider.deepseek import (
    DEFAULT_TIMEOUT,
    KEY_ENV_BY_ROLE,
    MODEL_ENV_BY_ROLE,
    DeepseekProvider,
    resolve_role_providers,
)
from runtime.template_research import (
    DRAFTER_KEY_ENV,
    DRAFTER_MODEL_ENV,
    DRAFTER_REQUEST_SETTINGS,
    drafter_provider,
    drafter_request_settings,
)


# --------------------------------------------------------------------------- #
# helpers (mirror phase 41; no network)
# --------------------------------------------------------------------------- #
def _env():
    env = {name: f"key-{role}-0123456789" for role, name in KEY_ENV_BY_ROLE.items()}
    env.update({name: f"model-{role}" for role, name in MODEL_ENV_BY_ROLE.items()})
    env[DRAFTER_KEY_ENV] = "key-drafter-0123456789"
    env[DRAFTER_MODEL_ENV] = "model-drafter"
    return env


def _transport(url, headers, body, timeout):
    return 200, json.dumps({
        "choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}],
    }).encode()


def _providers(config):
    return resolve_role_providers(
        environ=_env(),
        base_url=config["base_url"],
        models=config["models"],
        model_envs=config["model_envs"] or None,
        request_settings=config["request_settings"],
        role_request_settings=config["role_request_settings"],
        transport=_transport,
    )


def _drafter(config):
    provider, reason = drafter_provider(
        environ=_env(),
        base_url=config["base_url"],
        request_settings=drafter_request_settings(
            config["role_request_settings"]["verifier"]),
        transport=_transport,
    )
    assert reason is None and provider is not None
    return provider


# --------------------------------------------------------------------------- #
# 1. verifier timeout 120; every other role stays at 30
# --------------------------------------------------------------------------- #
def test_real_config_moves_only_the_verifier_to_120_seconds():
    config = load_agent_config()
    providers = _providers(config)

    assert providers["verifier"].timeout == 120.0
    for role in ("coordinator", "recon", "nuclei", "specialist"):
        assert providers[role].timeout == DEFAULT_TIMEOUT == 30.0, role
    # the per-attempt record carries the effective value
    assert providers["verifier"].request_settings["timeout_seconds"] == 120
    assert providers["recon"].request_settings["timeout_seconds"] == 30
    # D-101 §2: nuclei keeps the global 30 s wall clock
    assert providers["nuclei"].request_settings["timeout_seconds"] == 30


# --------------------------------------------------------------------------- #
# 2. the drafter carries BOTH budgets
# --------------------------------------------------------------------------- #
def test_drafter_effective_settings_carry_both_budgets():
    config = load_agent_config()
    effective = drafter_request_settings(config["role_request_settings"]["verifier"])
    assert effective == {"temperature": 0, "max_tokens": 32768, "timeout_seconds": 120}
    assert effective["timeout_seconds"] == 120
    assert effective["max_tokens"] == 32768
    # the verifier-derived temperature survives; the verifier's 8192 is overridden
    assert effective["temperature"] == 0

    provider = _drafter(config)
    assert provider.timeout == 120.0
    assert provider.request_settings["timeout_seconds"] == 120
    assert provider.request_settings["max_tokens"] == 32768


# --------------------------------------------------------------------------- #
# 3. merge semantics: base not mutated, both keys overlaid
# --------------------------------------------------------------------------- #
def test_drafter_request_settings_merge_does_not_mutate_base():
    base = {"temperature": 0, "max_tokens": 8192, "timeout_seconds": 30}
    merged = drafter_request_settings(base)

    assert merged == {"temperature": 0, "max_tokens": 32768, "timeout_seconds": 120}
    assert base == {"temperature": 0, "max_tokens": 8192, "timeout_seconds": 30}
    assert DRAFTER_REQUEST_SETTINGS == {"timeout_seconds": 120, "max_tokens": 32768}
    assert drafter_request_settings() == {"timeout_seconds": 120, "max_tokens": 32768}


# --------------------------------------------------------------------------- #
# 4. the provider actually serialises max_tokens
# --------------------------------------------------------------------------- #
def test_provider_payload_carries_the_drafter_max_tokens():
    provider = DeepseekProvider(
        "drafter", environ=_env(), key_env=DRAFTER_KEY_ENV,
        model_env=DRAFTER_MODEL_ENV,
        request_settings={"timeout_seconds": 120, "max_tokens": 32768},
        transport=_transport,
    )
    assert provider.request_settings["max_tokens"] == 32768
    payload = provider._payload([{"role": "user", "content": "{}"}], None, True)
    assert payload["max_tokens"] == 32768

    # the verifier keeps 8192: the drafter budget is not shared
    verifier = DeepseekProvider(
        "verifier", environ=_env(),
        request_settings={"timeout_seconds": 120, "max_tokens": 8192},
        transport=_transport,
    )
    assert verifier._payload([], None, False)["max_tokens"] == 8192


# --------------------------------------------------------------------------- #
# 5. no in-code validation rejects or clamps 32768
# --------------------------------------------------------------------------- #
def test_no_code_cap_rejects_or_clamps_the_new_budgets():
    doc = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8"))
    result = _check_config_document(doc, {})
    assert result["errors"] == []
    assert result["ok"] is True

    # the only validation is "numeric" (cli.py); nothing clamps the value
    provider = _drafter(load_agent_config())
    assert provider.request_settings["max_tokens"] == 32768
    assert provider.request_settings["timeout_seconds"] == 120
    assert provider._payload([], None, False)["max_tokens"] == 32768


# --------------------------------------------------------------------------- #
# 6. global settings and the other role overrides are untouched
# --------------------------------------------------------------------------- #
def test_global_settings_and_other_overrides_are_unchanged():
    config = load_agent_config()
    assert config["request_settings"] == {
        "temperature": 0, "max_tokens": 2048, "timeout_seconds": 30,
    }
    verifier = config["role_request_settings"]["verifier"]
    assert verifier["max_tokens"] == 8192
    assert verifier["timeout_seconds"] == 120
    for role in ("coordinator", "recon"):
        assert config["role_request_settings"][role]["max_tokens"] == 8192
        assert config["role_request_settings"][role]["timeout_seconds"] == 30
    # D-101 §2: the nuclei role's effective max_tokens is 32768 on top of the
    # global temperature/timeout; the specialist still inherits the global 2048.
    nuclei = config["role_request_settings"]["nuclei"]
    assert nuclei["max_tokens"] == 32768
    assert nuclei["timeout_seconds"] == 30
    nuclei_provider = _providers(config)["nuclei"]
    assert nuclei_provider.request_settings["max_tokens"] == 32768
    assert nuclei_provider._payload([], None, False)["max_tokens"] == 32768
    assert nuclei_provider.timeout == 30.0
    specialist = config["role_request_settings"]["specialist"]
    assert specialist["max_tokens"] == 2048
    assert specialist["timeout_seconds"] == 30
