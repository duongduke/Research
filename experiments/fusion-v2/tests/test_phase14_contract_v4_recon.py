"""Phase 14 (fix version 1, D-070 §2d/§8) — recon output budget + live contract v4/v5.

Two things are pinned here:

* role ``recon`` now requests ``max_tokens: 8192`` (it hit
  ``finish_reason=length`` on the large WP excerpts during the D-069 campaign),
  while the global default and the other roles keep 2048;
* the live contract was bumped v3 -> v4 **only** to add the per-check
  ``redirect`` flag, and v4 -> v5 **only** to add the top-level
  ``body_required`` map (Fix 1).  v3 and v4 are kept as history and the replay
  contract is untouched.

Offline only: the YAML/config files are read, no provider is called.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
import yaml

import cli
from adapters.live import LIVE_CONTRACTS_PATH, load_live_contracts

FUSION_ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = FUSION_ROOT / "config"
AGENTS_YAML = CONFIG_DIR / "agents.example.yaml"

V3_SHA256 = "53396058362f2e37db14a5dd2240e725c2bd96a57665d45604285c444eac84ac"
V4_SHA256 = "0911e3f30fddd676b17a2d5cd021bf25a90e46f3f541d255e8065a5b9dd1faca"
V5_SHA256 = "bf2ddee0ce97035def8415d7726f5c9fae725587db68c1d3a6a7f756ab8fae22"
V6_SHA256 = "12f1746fa843c9bb9aded45a546046614ef1677b72597153c0b655f8cbf1f94c"
REPLAY_CONTRACT_SHA256 = "d4f691c4107fda8ef47ada61cf7210319e115eead7ba7d7186c0bf58a0d726ab"


# --------------------------------------------------------------------------- #
# Fix 4 — recon max_tokens
# --------------------------------------------------------------------------- #
def test_recon_role_requests_the_larger_output_budget():
    document = yaml.safe_load(AGENTS_YAML.read_text(encoding="utf-8"))

    assert document["request_settings"]["max_tokens"] == 2048  # global default kept
    roles = document["agents"]
    assert roles["recon"]["request_settings"]["max_tokens"] == 8192
    assert roles["coordinator"]["request_settings"]["max_tokens"] == 8192
    assert roles["verifier"]["request_settings"]["max_tokens"] == 8192
    # nuclei has its own 32768 output budget (D-101 §2); specialist still inherits
    # the global setting.
    assert roles["nuclei"]["request_settings"]["max_tokens"] == 32768
    assert "request_settings" not in roles["specialist"]


def test_resolved_role_settings_carry_the_recon_bump():
    config = cli.load_agent_config()
    assert config["role_request_settings"]["recon"]["max_tokens"] == 8192
    assert config["role_request_settings"]["recon"]["temperature"] == 0
    assert config["role_request_settings"]["nuclei"]["max_tokens"] == 32768  # D-101 §2


# --------------------------------------------------------------------------- #
# Fix 3 — live contract v4/v5 (kept as history); D-107 — v6; 2026-11-24 — v7
# --------------------------------------------------------------------------- #
def test_live_contract_is_v7_and_every_earlier_version_is_kept_as_history():
    live = load_live_contracts()

    assert live.meta["version"] == "fusion-v2/evidence-contracts-live-7"
    assert live.meta["sha256"] == hashlib.sha256(LIVE_CONTRACTS_PATH.read_bytes()).hexdigest()
    assert live.meta["sha256"] != V3_SHA256
    assert live.meta["sha256"] != V5_SHA256
    assert live.meta["sha256"] != V6_SHA256
    assert live.meta["n_checks"] == 15
    assert live.meta["n_request_overrides"] == 1
    assert live.meta["n_probe_additions"] == 1
    assert live.meta["n_body_required_false"] == 4

    v3_path = CONFIG_DIR / "evidence-contracts-live-v3.json"
    assert v3_path.exists(), "the v3 contract must be kept as history"
    assert hashlib.sha256(v3_path.read_bytes()).hexdigest() == V3_SHA256
    v4_path = CONFIG_DIR / "evidence-contracts-live-v4.json"
    assert v4_path.exists(), "the v4 contract must be kept as history"
    assert hashlib.sha256(v4_path.read_bytes()).hexdigest() == V4_SHA256
    v5_path = CONFIG_DIR / "evidence-contracts-live-v5.json"
    assert v5_path.exists(), "the v5 contract must be kept as history"
    assert hashlib.sha256(v5_path.read_bytes()).hexdigest() == V5_SHA256
    v6_path = CONFIG_DIR / "evidence-contracts-live-v6.json"
    assert v6_path.exists(), "the v6 contract must be kept as history"
    assert hashlib.sha256(v6_path.read_bytes()).hexdigest() == V6_SHA256


def test_v4_only_added_the_redirect_flag():
    v4 = json.loads((CONFIG_DIR / "evidence-contracts-live-v4.json").read_text(encoding="utf-8"))
    v3 = json.loads((CONFIG_DIR / "evidence-contracts-live-v3.json").read_text(encoding="utf-8"))

    assert v4["version"] != v3["version"]
    assert set(v4["checks"]) == set(v3["checks"])
    for check_id, spec in v3["checks"].items():
        expected = dict(spec)
        if check_id == "probe_secret_login_redirect":
            expected["redirect"] = "evidence"
        assert v4["checks"][check_id] == expected, check_id
    assert v4["request_overrides"] == v3["request_overrides"]
    assert v4["probe_additions"] == v3["probe_additions"]


def test_v5_only_added_the_body_required_map():
    # v5 is now history: compare the *kept* v5 bytes to v4 (the live file is v6).
    v5 = json.loads((CONFIG_DIR / "evidence-contracts-live-v5.json").read_text(encoding="utf-8"))
    v4 = json.loads((CONFIG_DIR / "evidence-contracts-live-v4.json").read_text(encoding="utf-8"))

    assert v5["version"] == "fusion-v2/evidence-contracts-live-5"
    assert set(v5) == set(v4) | {"body_required"}
    # the checks map is byte-identical to v4 (and to the replay contract's shared
    # checks): body_required is a top-level map, not a per-check field
    assert v5["checks"] == v4["checks"]
    assert v5["request_overrides"] == v4["request_overrides"]
    assert v5["probe_additions"] == v4["probe_additions"]
    assert set(v5["body_required"]) == set(v5["checks"])
    assert all(isinstance(value, bool) for value in v5["body_required"].values())


def test_v6_only_added_the_bounded_state_changing_probe():
    """D-107: v6 added exactly one check (and its body_required entry).

    v6 is now history: compare the *kept* v6 bytes to v5 (the live file is v7).
    """
    v6 = json.loads((CONFIG_DIR / "evidence-contracts-live-v6.json").read_text(encoding="utf-8"))
    v5 = json.loads((CONFIG_DIR / "evidence-contracts-live-v5.json").read_text(encoding="utf-8"))

    assert v6["version"] == "fusion-v2/evidence-contracts-live-6"
    added = set(v6["checks"]) - set(v5["checks"])
    assert added == {"probe_comment_content_full"}
    for check_id, spec in v5["checks"].items():
        assert v6["checks"][check_id] == spec, check_id
    assert v6["request_overrides"] == v5["request_overrides"]
    assert v6["probe_additions"] == v5["probe_additions"]
    assert set(v6["body_required"]) == set(v6["checks"])
    # the new check is a read-only *interpretation* rule for a state-changing probe:
    # the 3xx + Location is the evidence and must not be followed.
    probe = v6["checks"]["probe_comment_content_full"]
    assert probe["assertion"] == "p_content_column_is_text_64k"
    assert probe["redirect"] == "evidence"
    assert probe["otherwise"] == "Unknown"
    assert v6["body_required"]["probe_comment_content_full"] is True
    # no other check gained/lost the redirect flag
    assert {key for key, spec in v6["checks"].items() if spec.get("redirect") == "evidence"} == {
        "probe_secret_login_redirect", "probe_comment_content_full"}


def test_v7_only_added_the_jsonapi_route_check_and_keeps_it_one_sided():
    """2026-11-24: v7 adds exactly one check (and its body_required entry).

    The check makes the promoted mapping probe's interpretation software-enforced.
    It is deliberately ONE-SIDED: the frozen mapping classifies a bare 404 as
    ``ambiguity_when`` (G3), so the executable contract must never turn the
    disabled-module state into a False.
    """
    v7 = json.loads(LIVE_CONTRACTS_PATH.read_text(encoding="utf-8"))
    v6 = json.loads((CONFIG_DIR / "evidence-contracts-live-v6.json").read_text(encoding="utf-8"))

    assert v7["version"] == "fusion-v2/evidence-contracts-live-7"
    added = set(v7["checks"]) - set(v6["checks"])
    assert added == {"probe_jsonapi_route"}
    for check_id, spec in v6["checks"].items():
        assert v7["checks"][check_id] == spec, check_id
    assert v7["request_overrides"] == v6["request_overrides"]
    assert v7["probe_additions"] == v6["probe_additions"]
    assert set(v7["body_required"]) == set(v7["checks"])
    assert v7["body_required"]["probe_jsonapi_route"] is True
    assert v7["body_required"]["probe_comment_content_full"] is True
    assert v7["body_required"]["observe_server_header"] is False

    probe = v7["checks"]["probe_jsonapi_route"]
    assert probe["assertion"] == "p_jsonapi_route_on"
    assert probe["false_when"] is None, "the contract must stay one-sided (G3: 404 = ambiguity)"
    assert probe["ambiguity_when"]["pattern"]
    assert probe["otherwise"] == "Unknown"
    assert "probe_jsonapi_route.interpret" in probe["contract_ref"]


def test_replay_contract_and_mapping_anchor_are_untouched():
    replay = CONFIG_DIR / "evidence-contracts.json"
    assert hashlib.sha256(replay.read_bytes()).hexdigest() == REPLAY_CONTRACT_SHA256
    assert json.loads(replay.read_text(encoding="utf-8"))["version"] == "fusion-v2/evidence-contracts-2"

    mapping = (FUSION_ROOT.parents[1] / "notes" / "collector-mapping-30cve.md")
    assert hashlib.sha256(mapping.read_bytes()).hexdigest() == \
        "a6b75495b2d4807f8e6056d5892d76c2a35320cbba90bbf84345707c1a36d73d"
