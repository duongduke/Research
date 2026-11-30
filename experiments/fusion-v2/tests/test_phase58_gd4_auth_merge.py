"""Phase 58 — GĐ4 auth-layer survival across the contract **merges** (regression).

The authenticated arm fails open if a merge rebuilds the contracts object and forgets
the auth layer: ``LiveAdapter`` reads ``auth``/``auth_meta`` **by attribute**, so a
rebuilt object without them makes every auth probe run unauthenticated — the exact
failure D-111 ruling 4 forbids.

GĐ4 P4 measured this on the tools-on path (``v2-on``): ``with_nuclei_contracts`` /
``with_demo_contracts`` dropped the layer (``auth 3 -> 0``), the request went out with
no ``Cookie``/``X-WP-Nonce`` and got ``401 rest_not_logged_in``.  The lab fixed those
two functions.  This file:

* pins that fix with an end-to-end regression (tools-on → auth probe still carries the
  credential, and the record carries the reference only);
* covers the **third** instance of the same defect, found in review:
  ``runtime/template_draft.with_draft_contracts`` (the D-106/v2-on draft merge) also
  rebuilt the object without ``auth`` — fixed here;
* pins the fail-closed side: a merged object with **no** layer refuses the probe
  (``layer_missing``) instead of running it unauthenticated.

Offline only: ``FakeTransport``, a temporary registry/secret directory, no socket.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
if str(FUSION_ROOT) not in sys.path:
    sys.path.insert(0, str(FUSION_ROOT))

import cli  # noqa: E402
from adapters.demo import with_demo_contracts  # noqa: E402
from adapters.live import LiveAdapter, LiveContracts  # noqa: E402
from adapters.nuclei import with_nuclei_contracts  # noqa: E402
from runtime.auth_secrets import AUTH_SECRETS_SCHEMA, load_auth_registry  # noqa: E402
from runtime.raw_manifest import RawManifest  # noqa: E402
from runtime.template_draft import with_draft_contracts  # noqa: E402
from runtime.transport import FakeTransport  # noqa: E402

CASE_29447 = "CVE-2021-29447__vuln"
PROBE = "probe_author_upload"
BASE_URL = "http://127.0.0.1:8941"
SECRET_COOKIE = "wordpress_logged_in_9f3c=probe%7C1700000000%7Cdeadbeefcafe"
SECRET_NONCE = "a1b2c3d4e5f60718"
NONCE_HEADER = "X-WP-Nonce"
RESPONSE = {
    "status": 200, "reason": "OK",
    "headers": {"Content-Type": "application/json", "Content-Length": "58"},
    "body": b'{"id":7,"username":"author7","capabilities":{"upload_files":true}}',
}


# --------------------------------------------------------------------------- #
# fixtures / helpers
# --------------------------------------------------------------------------- #
def _store(tmp_path: Path):
    directory = tmp_path / "secrets"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "wp_author_session.txt").write_text(SECRET_COOKIE, encoding="utf-8")
    (directory / "wp_author_nonce.txt").write_text(SECRET_NONCE, encoding="utf-8")
    registry_path = tmp_path / "auth-secrets.json"
    registry_path.write_text(json.dumps({"schema": AUTH_SECRETS_SCHEMA, "roles": {
        "wp_author": {
            "kind": "cookie", "ref_name": "wp_author_session.txt",
            "extra_headers": [{"name": NONCE_HEADER,
                               "ref_name": "wp_author_nonce.txt"}],
        }}}), encoding="utf-8")
    return load_auth_registry(registry_path), directory


def _base_with_auth_binding(services) -> LiveContracts:
    """The real live contract + the P3 29447 binding (as the runtime sees it)."""
    base = services.live_contracts
    additions = copy.deepcopy(base.probe_additions)
    additions.setdefault("CVE-2021-29447", {})[PROBE] = {
        "request": {"method": "GET",
                    "path": "/?rest_route=/wp/v2/users/me&context=edit",
                    "headers": ["Accept: application/json"]},
        "maps_to": "p_author_upload",
        "validation_status": "verified",
    }
    auth = dict(base.auth)
    auth[("CVE-2021-29447", PROBE)] = {"role": "wp_author"}
    return LiveContracts(
        checks=dict(base), meta=dict(base.meta),
        request_overrides=base.request_overrides,
        probe_additions=additions,
        body_required=base.body_required,
        post_pins=base.post_pins, post_pins_meta=base.post_pins_meta,
        auth=auth, auth_meta=base.auth_meta,
    )


def _draft_overlay() -> tuple:
    """A minimal model-authored draft check (only the merge shape matters here)."""
    check_id = "draft_gd4_shape_probe"
    contract = {
        "assertion": "p_author_upload",
        "extract": None,
        "true_when": {"pattern": "^HTTP/1\\.1 200\\b", "on": "excerpt"},
        "false_when": None,
        "ambiguity_when": None,
        "otherwise": "Unknown",
        "validation_status": "pending",
        "contract_ref": "in-memory draft (regression fixture)",
    }
    addition = {
        "request": {"method": "GET", "path": "/wp-login.php"},
        "maps_to": "p_author_upload",
        "validation_status": "pending",
    }
    return {check_id: contract}, {"CVE-2021-29447": {check_id: addition}}


def _adapter(services, tmp_path, contracts, registry, directory, transport):
    return LiveAdapter(
        bridge=services.bridge,
        knowledge=services.knowledge,
        transport=transport,
        target_config={CASE_29447: {"base_url": BASE_URL}},
        raw_dir=tmp_path / "raw",
        raw_manifest=RawManifest("phase58", repo_root=REPO),
        evidence_contracts=contracts,
        repo_root=REPO,
        auth_registry=registry,
        auth_secret_directory=directory,
    )


# --------------------------------------------------------------------------- #
# 1. every merge keeps the layer (the P4 defect + the third instance)
# --------------------------------------------------------------------------- #
def test_the_three_contract_merges_keep_the_auth_layer(services, tmp_path):
    base = _base_with_auth_binding(services)
    # the fixture's (CVE-2021-29447, probe_author_upload) binding IS the real P3
    # binding, so the layer still holds exactly the three P3 entries
    assert len(base.auth) == 3
    assert ("CVE-2021-29447", PROBE) in base.auth
    assert base.auth_meta.get("loaded") is True

    nuclei_merged = with_nuclei_contracts(base, enabled=True)
    assert nuclei_merged is not base and len(nuclei_merged) > len(base)  # merge ran
    assert nuclei_merged.auth == base.auth
    assert nuclei_merged.auth_meta == base.auth_meta
    assert getattr(nuclei_merged, "auth", None) is not None

    demo_merged = with_demo_contracts(nuclei_merged, enabled=True)
    assert len(demo_merged) > len(nuclei_merged)                          # merge ran
    assert demo_merged.auth == base.auth
    assert demo_merged.auth_meta == base.auth_meta

    draft_checks, draft_additions = _draft_overlay()
    draft_merged = with_draft_contracts(
        demo_merged, contracts=draft_checks, probe_additions=draft_additions)
    assert "draft_gd4_shape_probe" in draft_merged                     # merge ran
    assert draft_merged.auth == base.auth
    assert draft_merged.auth_meta == base.auth_meta
    # the tool-on chain used by `assess --tools on` ends at the same place
    cli_merged = cli._assess_contracts(services, True)
    assert cli_merged.auth == services.live_contracts.auth
    assert cli_merged.auth_meta == services.live_contracts.auth_meta


def test_tools_off_returns_the_base_object_untouched(services):
    base = _base_with_auth_binding(services)
    assert with_nuclei_contracts(base, enabled=False) is base
    assert with_demo_contracts(base, enabled=False) is base
    assert with_nuclei_contracts(base, enabled=False).auth == base.auth


# --------------------------------------------------------------------------- #
# 2. end-to-end: an auth probe through the tools-on chain still authenticates
# --------------------------------------------------------------------------- #
def test_the_auth_probe_authenticates_after_the_tools_on_merges(services, tmp_path):
    registry, directory = _store(tmp_path)
    base = _base_with_auth_binding(services)
    draft_checks, draft_additions = _draft_overlay()
    merged = with_draft_contracts(
        with_demo_contracts(with_nuclei_contracts(base, enabled=True), enabled=True),
        contracts=draft_checks, probe_additions=draft_additions)

    transport = FakeTransport(default_response=RESPONSE)
    adapter = _adapter(services, tmp_path, merged, registry, directory, transport)
    outcome = adapter.lookup(services.bridge.assessment_id(CASE_29447), PROBE)

    assert outcome["status"] == "ok", outcome
    sent = transport.requests[0]
    assert sent["headers"]["Cookie"] == SECRET_COOKIE
    assert sent["headers"][NONCE_HEADER] == SECRET_NONCE
    record = outcome["records"][0]
    assert record["auth"]["role"] == "wp_author"
    assert SECRET_COOKIE not in json.dumps(record)
    assert SECRET_NONCE not in json.dumps(record)
    # and the recorded provenance keeps the reference only
    assert adapter.provenance()["auth"]["n_auth_probes"] == 1


def test_a_declaration_without_a_loaded_layer_fails_closed(services, tmp_path):
    """A probe that *declares* auth with no layer must be refused, never downgraded.

    The declaration travels with the probe (the ``probe_additions`` shape P1 allowed);
    the layer itself is empty/unloaded.  A merge must not invent one, and the adapter
    must not send the request unauthenticated (D-111 ruling 4).
    """
    registry, directory = _store(tmp_path)
    base = _base_with_auth_binding(services)
    additions = copy.deepcopy(base.probe_additions)
    additions["CVE-2021-29447"][PROBE]["auth"] = {"role": "wp_author"}
    declared = LiveContracts(
        checks=dict(base), meta=dict(base.meta),
        request_overrides=base.request_overrides,
        probe_additions=additions, body_required=base.body_required,
        post_pins=base.post_pins, post_pins_meta=base.post_pins_meta,
        auth={}, auth_meta={"loaded": False, "n_bindings": 0},
    )
    merged = with_demo_contracts(with_nuclei_contracts(declared, enabled=True), enabled=True)
    assert merged.auth == {}                       # the merge invents nothing
    transport = FakeTransport(default_response=RESPONSE)
    adapter = _adapter(services, tmp_path, merged, registry, directory, transport)
    outcome = adapter.lookup(services.bridge.assessment_id(CASE_29447), PROBE)
    assert outcome["status"] == "unavailable"
    assert "auth_not_admitted: layer_missing" in outcome["reason"]
    assert transport.request_count() == 0
