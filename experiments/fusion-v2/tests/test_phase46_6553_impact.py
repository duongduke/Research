"""Phase 46 — D-103: CVE-2023-6553 reachability -> impact (one `id`, sha-scoped).

D-103 (ACCEPTED 2026-11-20) changes the 6553 evidence from **reachability**
(``p_plugin_files_present``: readme 200 + empty-body 200) to **impact**
(``impact_confirmed``, D-072 path b): one ``POST`` to ``backup-heart.php`` whose
``Content-Dir`` header carries a ``php://filter`` chain that executes exactly one
hard-coded, read-only ``id`` (uid/gid). The authorization is bounded to that one
artifact sha; nothing else inherits it.

What this file pins (all offline — no socket, no binary, no target, no manifest
build, no provider call):

(a) **negative control** — the derived template's request shape is refused by the
    pinned-stock gate for a NON-6553 CVE, and the same request shape under any
    other artifact sha is refused too (the sha is the scope, not the shape);
(b) **positive** — the exact sha256 is admitted for CVE-2023-6553 only, and only
    that one header value (a different command / chain / path / method is not);
(c) **matcher** — ``uid=``/``gid=`` accepts a synthetic real ``id`` output and
    never accepts a 200 empty-body reachability response;
(d) **contract** — the overlay + catalog map 6553 to ``impact_confirmed`` with the
    derived pin; D-104 (2026-11-22) promotes G7 to ``verified`` on the measured
    affected-match / fixed-no-match control pair (n=1 per case, recorded) so an
    ``impact_confirmed=True`` claim can be accepted;
(e) **state-changing** — the artifact is recorded file-less /
    ``state_changing=False``; a variant that writes a payload file is flagged
    state-changing and would need the D-092 §7 restore;
(f) **boundary** — no shell/CGI/second command in the request;
(g) **buffering** — a local PHP harness that reproduces the endpoint
    (``ob_start(); include(chain); ob_end_clean(); exit;``) shows the shipped
    chain's ``id`` line reaches stdout while the print-only control is discarded
    by ``ob_end_clean()``.  This is local evidence, not a lab measurement
    (skipped when ``php`` is not installed).

The one authoritative 6553 artifact is
``experiments/methods/nuclei/templates/derived/CVE-2023-6553-impact.yaml``; its
sha256 is the re-freeze input recorded in the report for this phase.
"""

from __future__ import annotations

import copy
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
TEMPLATES = REPO / "experiments" / "methods" / "nuclei" / "templates"
DERIVED_6553 = TEMPLATES / "derived" / "CVE-2023-6553-impact.yaml"
STOCK_6553 = TEMPLATES / "CVE-2023-6553.yaml"

if str(FUSION_ROOT) not in sys.path:
    sys.path.insert(0, str(FUSION_ROOT))

from adapters.nuclei import load_nuclei_contracts  # noqa: E402
from runtime import yaml_safe  # noqa: E402
from runtime.nuclei_catalog import load_catalog  # noqa: E402
from runtime.nuclei_matchers import (  # noqa: E402
    CODE_EXEC_HEADER_TOKENS,
    PINNED_STOCK_GATE,
    MatcherError,
    PinnedStockGateError,
    evaluate_native_matchers,
    load_pinned_stock_artifact,
    sha256_bytes,
    validate_pinned_stock_artifact,
)
from runtime.policy import (  # noqa: E402
    TEMPLATE_FILTER_CHAIN_ALLOWANCE,
    TEMPLATE_TRAVERSAL_ALLOWANCE,
    filter_chain_allowance_for_template,
    filter_chain_allowance_hit,
)

CVE_6553 = "CVE-2023-6553"
OTHER_CVE = "CVE-2024-10924"          # any other cohort CVE: must never inherit this
CHECK_6553 = "nuclei_2023_6553"
SINK_PATH = "/wp-content/plugins/backup-backup/includes/backup-heart.php"
CHAIN_PREFIX = "php://filter/convert.iconv."
CHAIN_SUFFIX = "/resource=php://temp"
ID_OUTPUT = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
HEADER_VALUE_SHA256 = "d4c483060fcebffcf8fcf111f5015af46fcd845748a173cff8ac096eb10925ce"
HEADER_VALUE_BYTES = 7725
#: the payload the shipped chain prepends (39 bytes): flush the endpoint buffer,
#: print `id`, terminate before the endpoint's ob_end_clean() can discard it.
PAYLOAD = '<?php ob_end_flush();system("id");die?>'
#: the recorded pin for this phase (the later re-freeze must re-pin exactly this).
DERIVED_SHA256 = "c702fc6b780b9122157209dd86ae94efc2e74c8208222c01eaea783517a0b083"


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _document(path: Path = DERIVED_6553) -> dict:
    return yaml_safe.load_yaml(Path(path).read_bytes().decode("utf-8"))


def _request(document: dict) -> tuple:
    """``(method, path, header_name, header_value)`` of the single raw request."""
    raw = document["http"][0]["raw"][0]
    head = raw.split("\n\n", 1)[0].splitlines()
    method, path = head[0].split()[0].upper(), head[0].split()[1]
    header_name = header_value = None
    for line in head[1:]:
        name, _sep, value = line.partition(":")
        if name.strip().lower() == "content-dir":
            header_name, header_value = "content-dir", value.strip()
    return method, path, header_name, header_value


def _with_header_value(document: dict, value: str) -> dict:
    """A copy whose single Content-Dir value is replaced (same shape, new bytes)."""
    mutated = copy.deepcopy(document)
    raw = mutated["http"][0]["raw"][0]
    lines = raw.split("\n")
    lines = [
        (f"Content-Dir: {value}" if line.lower().startswith("content-dir:") else line)
        for line in lines
    ]
    mutated["http"][0]["raw"][0] = "\n".join(lines)
    return mutated


def _rewrite_id(document: dict, template_id: str) -> dict:
    mutated = copy.deepcopy(document)
    mutated["id"] = template_id
    mutated["info"]["classification"]["cve-id"] = template_id
    return mutated


def _allowance() -> dict:
    return filter_chain_allowance_for_template(DERIVED_SHA256)


# --------------------------------------------------------------------------- #
# the artifact itself
# --------------------------------------------------------------------------- #
def test_the_derived_impact_artifact_matches_its_recorded_pin():
    assert DERIVED_6553.is_file(), DERIVED_6553
    assert sha256_bytes(DERIVED_6553.read_bytes()) == DERIVED_SHA256
    document = _document()
    assert document["id"] == CVE_6553
    assert document["info"]["classification"]["cve-id"] == CVE_6553
    assert len(document["http"]) == 1
    assert len(document["http"][0]["raw"]) == 1
    method, path, header_name, header_value = _request(document)
    assert (method, path) == ("POST", SINK_PATH)
    assert header_name == "content-dir"
    assert header_value.startswith(CHAIN_PREFIX)
    assert header_value.endswith(CHAIN_SUFFIX)
    assert len(header_value.encode("utf-8")) == HEADER_VALUE_BYTES
    assert sha256_bytes(header_value.encode("utf-8")) == HEADER_VALUE_SHA256
    # the request header must stay inside Apache's 8 190-byte field limit
    assert len(header_value) + len("Content-Dir: ") < 8190
    text = DERIVED_6553.read_text(encoding="utf-8")
    # the payload is the one hard-coded `id`, nothing else ...
    assert 'system("id")' in text
    assert "whoami" not in text
    # ... and it is the flush+exit form the lab finding requires (the print-only
    # form was discarded by the endpoint's ob_end_clean())
    assert PAYLOAD in text
    assert "ob_end_flush()" in text and "die?>" in text
    # and it is not a traversal artifact
    assert DERIVED_SHA256 not in TEMPLATE_TRAVERSAL_ALLOWANCE


# --------------------------------------------------------------------------- #
# (a) negative control: the same request shape is refused for another CVE / sha
# --------------------------------------------------------------------------- #
def test_a_the_request_shape_is_refused_for_a_non_6553_cve():
    # the exact artifact, gated for another CVE: refused by the template-id binding
    with pytest.raises(PinnedStockGateError) as excinfo:
        load_pinned_stock_artifact(DERIVED_6553, expected_sha256=DERIVED_SHA256,
                                   cve_id=OTHER_CVE)
    assert "does not match the CVE it is pinned for" in str(excinfo.value)

    # the same request shape carrying another CVE's id, at a sha nobody pinned:
    # the filter-chain refusal is what stops it (no allowance inherits the shape)
    document = _rewrite_id(_document(), OTHER_CVE)
    forged = validate_pinned_stock_artifact(document, cve_id=OTHER_CVE,
                                            artifact_sha256="f" * 64)
    assert forged["ok"] is False
    assert forged["requests"][0]["allowed"] is False
    assert forged["requests"][0]["code_exec_header"] == "content-dir"
    assert "stream wrapper" in forged["requests"][0]["blocked_reason"]
    assert forged["filter_chain"] is None
    assert forged["state_changing"] is False


def test_a2_the_same_shape_with_another_header_value_is_refused():
    """The allowance is the exact request, not a family of filter chains."""
    current = _request(_document())[3]
    for label, value in {
        "other-iconv-filter": current.replace("convert.iconv.UTF8.", "convert.iconv.UTF7.", 1),
        "empty-chain": "php://filter/resource=php://temp",
        "data-wrapper": "data://text/plain;base64,PD9waHAgc3lzdGVtKCJpZCIpOz8+",
        "shell-in-value": "php://filter/convert.base64-decode/resource=/bin/sh",
        "trailing-byte": current + "x",
    }.items():
        assert value != current, label
        document = _with_header_value(_document(), value)
        result = validate_pinned_stock_artifact(document, cve_id=CVE_6553,
                                                artifact_sha256=DERIVED_SHA256)
        assert result["ok"] is False, label
        assert result["requests"][0]["allowed"] is False, label
        assert "stream wrapper" in result["requests"][0]["blocked_reason"], label


def test_a3_another_artifacts_php_wrapper_request_is_refused_in_the_gate():
    """No other cohort template may smuggle a php:// header (e.g. a drafted RCE)."""
    document = _rewrite_id(_document(), OTHER_CVE)
    for sha in ("0" * 64, DERIVED_SHA256):
        result = validate_pinned_stock_artifact(document, cve_id=OTHER_CVE,
                                                artifact_sha256=sha)
        assert result["ok"] is False
        assert result["requests"][0]["allowed"] is False
        assert CODE_EXEC_HEADER_TOKENS[0] in result["requests"][0]["blocked_reason"]


# --------------------------------------------------------------------------- #
# (b) the exact sha is admitted for 6553 only
# --------------------------------------------------------------------------- #
def test_b_the_exact_sha_is_admitted_for_6553_only():
    artifact = load_pinned_stock_artifact(DERIVED_6553, expected_sha256=DERIVED_SHA256,
                                          cve_id=CVE_6553)
    assert artifact["ok"] is True, artifact["problems"]
    assert artifact["gate"] == PINNED_STOCK_GATE
    assert artifact["n_requests"] == 1
    assert artifact["sha256"] == DERIVED_SHA256
    assert artifact["template_id"] == CVE_6553
    request = artifact["requests"][0]
    assert request["allowed"] is True
    assert request["filter_chain_allowance"] is True
    assert request["code_exec_header"] == "content-dir"
    assert request["traversal_allowance"] is False

    # the allowance names this sha and this CVE only
    assert set(TEMPLATE_FILTER_CHAIN_ALLOWANCE) == {DERIVED_SHA256}
    allowance = _allowance()
    assert allowance["template_id"] == CVE_6553
    assert allowance["method"] == "POST"
    assert allowance["path"] == SINK_PATH
    assert allowance["header"] == "content-dir"
    assert allowance["header_value_sha256"] == HEADER_VALUE_SHA256
    assert allowance["header_value_bytes"] == HEADER_VALUE_BYTES
    assert allowance["command"] == "id"
    assert filter_chain_allowance_for_template("0" * 64) == {}
    assert filter_chain_allowance_for_template(DERIVED_SHA256) != {}

    # a tampered copy (same shape, different bytes) is not admitted: the pin is
    # re-hashed from the file, so a wrong pin never reaches the shape checks
    with pytest.raises(MatcherError):
        load_pinned_stock_artifact(DERIVED_6553, expected_sha256="f" * 64,
                                   cve_id=CVE_6553)


def test_b2_the_allowance_matcher_is_exact_on_every_fact():
    allowance = _allowance()
    method, path, header, value = _request(_document())
    assert filter_chain_allowance_hit(allowance, method=method, path=path,
                                      header=header, value=value) is True
    # one changed fact is enough to lose the allowance
    assert filter_chain_allowance_hit(allowance, method="GET", path=path,
                                      header=header, value=value) is False
    assert filter_chain_allowance_hit(allowance, method=method, path="/wp-login.php",
                                      header=header, value=value) is False
    assert filter_chain_allowance_hit(allowance, method=method, path=path,
                                      header="x-content-dir", value=value) is False
    assert filter_chain_allowance_hit(allowance, method=method, path=path,
                                      header=header, value=value + " ") is False
    assert filter_chain_allowance_hit({}, method=method, path=path,
                                      header=header, value=value) is False
    assert filter_chain_allowance_hit(None, method=method, path=path,
                                      header=header, value=value) is False


# --------------------------------------------------------------------------- #
# (c) the matcher: `uid=` accepts a real id line, never a bare 200
# --------------------------------------------------------------------------- #
def _native(document: dict, *, status: int, body: str) -> dict:
    block = document["http"][0]
    return evaluate_native_matchers(
        block["matchers"], status=status, body=body,
        condition=block.get("matchers-condition", "or"), pinned_stock=True,
    )


def test_c_the_matcher_accepts_a_real_id_line():
    document = _document()
    result = _native(document, status=200, body=ID_OUTPUT + "\n")
    assert result["matched"] is True
    assert result["branch"] == "regex:pass,status:pass"
    # the binary junk the filter chain leaves after `?>` must not defeat the match
    noisy = ID_OUTPUT + "\n\x1b$)C\x0f\x80\x0f@\x0fC\xe0\x03\xd0"
    assert _native(document, status=200, body=noisy)["matched"] is True
    # root is a legitimate id output too (not hard-coded to www-data)
    assert _native(document, status=200, body="uid=0(root) gid=0(root)")["matched"] is True


def test_c2_a_200_empty_body_or_a_mere_200_never_matches():
    document = _document()
    for label, (status, body) in {
        "reachability-empty-200": (200, ""),
        "reachability-text-200": (200, "Backup Migration"),
        "200-without-id-line": (200, "uid= is not an id line"),
        "404-with-id-text": (404, ID_OUTPUT),
        "500-with-id-text": (500, ID_OUTPUT),
    }.items():
        assert _native(document, status=status, body=body)["matched"] is False, label


def test_c3_the_contract_witness_is_the_same_uid_line():
    contracts = load_nuclei_contracts()
    check = contracts[CHECK_6553]
    pattern = check["true_when"]["pattern"]
    assert re.search(pattern, "HTTP/1.1 200 OK\nContent-Type: text/html\n\n"
                              f"{ID_OUTPUT}\n", re.MULTILINE) is not None
    # the old reachability witness (an empty 200) cannot satisfy it
    assert re.search(pattern, "HTTP/1.1 200 OK\nContent-Type: text/html\n\n",
                     re.MULTILINE) is None
    assert "Backup Migration" not in pattern


# --------------------------------------------------------------------------- #
# (d) contract + catalog: impact_confirmed, derived pin, G7 verified (D-104)
# --------------------------------------------------------------------------- #
def test_d_the_contract_and_catalog_map_6553_to_impact_confirmed():
    contracts = load_nuclei_contracts()
    check = contracts[CHECK_6553]
    addition = contracts.probe_additions[CVE_6553][CHECK_6553]

    for view in (check, addition):
        assert view["assertion" if "assertion" in view else "maps_to"] == "impact_confirmed"
        assert view["tool"]["template_sha256"] == DERIVED_SHA256
        assert view["tool"]["template_rel"] is None
        assert view["derived_of"] == CVE_6553
        assert view["tool"]["template_id"] == CVE_6553
        assert view["false_when"] is None
        assert view["otherwise"] == "Unknown"
    assert "empty_body_required" not in check
    assert "p_plugin_files_present" not in json.dumps(check)

    # no other check's assertion or pin moved
    others = {key: value.get("assertion") for key, value in contracts.items()
              if key != CHECK_6553}
    assert others["nuclei_2023_23752"] == "p_config_object_readable"
    assert others["nuclei_24917"] == "p_secret_login_configured"
    assert others["nuclei_2021_41773"] == "impact_confirmed"
    assert others["nuclei_2024_28000"] == "impact_confirmed"

    catalog = load_catalog()
    entry = catalog.lookup(CVE_6553)
    assert entry["assertion"] == "impact_confirmed"
    assert entry["template_origin"] == "derived"
    assert entry["derived_of"] == CVE_6553
    assert entry["template_path"].endswith("derived/CVE-2023-6553-impact.yaml")
    assert entry["template_sha256"] == DERIVED_SHA256
    assert catalog.pin(CVE_6553)["ok"] is True
    # the stock reachability template keeps its own pin but is no longer scheduled
    assert sha256_bytes(STOCK_6553.read_bytes()) != DERIVED_SHA256
    assert catalog.template_path(CVE_6553) != STOCK_6553
    # counts moved from 14 impact to 15, nothing else changed
    assert catalog.counts() == {"approved": 17, "out_of_scope": 2, "missing": 13}


def test_d2_g7_is_verified_on_the_recorded_control_pair():
    contracts = load_nuclei_contracts()
    addition = contracts.probe_additions[CVE_6553][CHECK_6553]
    assert addition["validation_status"] == "verified"
    note = addition["validation_note"]
    assert "D-104" in note
    # the note records the measured pair: affected id-line match + fixed no-match
    assert "amh" in note and "s8k" in note and "24w" in note
    assert "uid=33(www-data) gid=33(www-data)" in note
    assert "Incorrect parameters." in note
    assert "n=1" in note
    # it cites the rev.2 capture tree and never the old stock scans-v12 captures
    assert "6553-impact/rev2/artifacts" in note
    assert "can NOT validate" not in note
    # no other check's status moved
    others = {cid: spec.get("validation_status")
              for per_cve in contracts.probe_additions.values()
              for cid, spec in per_cve.items() if cid != CHECK_6553}
    assert others["nuclei_2020_25213"] == "pending"
    assert others["nuclei_2021_41773"] == "pending"


# --------------------------------------------------------------------------- #
# (e) state-changing: file-less today, flagged if a payload file is ever written
# --------------------------------------------------------------------------- #
def test_e_the_artifact_is_recorded_file_less_and_not_state_changing():
    artifact = load_pinned_stock_artifact(DERIVED_6553, expected_sha256=DERIVED_SHA256,
                                          cve_id=CVE_6553)
    assert artifact["state_changing"] is False
    assert artifact["filter_chain"]["state_changing"] is False
    assert artifact["filter_chain"]["command"] == "id"
    assert artifact["requests"][0]["allowed"] is True
    # resource=php://temp is what makes it file-less; the registry says so
    assert _allowance()["state_changing"] is False
    assert _allowance()["header_value_suffix"] == CHAIN_SUFFIX


def test_e2_a_file_writing_variant_is_flagged_state_changing(monkeypatch):
    """The flag is derived from the registry entry, not assumed: if a variant writes
    a payload file it must be recorded state-changing (D-092 §7 restore applies)."""
    from runtime import nuclei_matchers, policy

    writing = dict(_allowance())
    writing["state_changing"] = True
    writing["note"] = "synthetic file-writing variant (test only)"
    patched = dict(policy.TEMPLATE_FILTER_CHAIN_ALLOWANCE)
    patched[DERIVED_SHA256] = writing
    monkeypatch.setattr(policy, "TEMPLATE_FILTER_CHAIN_ALLOWANCE", patched)
    monkeypatch.setattr(nuclei_matchers, "TEMPLATE_FILTER_CHAIN_ALLOWANCE", patched)

    artifact = load_pinned_stock_artifact(DERIVED_6553, expected_sha256=DERIVED_SHA256,
                                          cve_id=CVE_6553)
    assert artifact["state_changing"] is True
    assert artifact["filter_chain"]["state_changing"] is True
    # nothing else about the admission changed: same request, same gate
    assert artifact["requests"][0]["allowed"] is True


# --------------------------------------------------------------------------- #
# (g) local PHP harness: the endpoint's ob_end_clean() no longer discards the id line
# --------------------------------------------------------------------------- #
@pytest.mark.skipif(shutil.which("php") is None, reason="the php CLI is not installed")
def test_g_local_php_harness_shows_the_output_is_not_discarded(tmp_path):
    """Reproduce ``ob_start(); include(chain); ob_end_clean(); exit;`` locally.

    The control (a plain print inside the same buffering) is discarded - that is
    the lab's 0-byte body.  The shipped chain flushes the buffer with
    ob_end_flush() and terminates with die, so `id`'s output reaches stdout
    before the endpoint can call ob_end_clean().  This is local CLI evidence, not
    a lab measurement: the CLI SAPI flushes buffers at shutdown, and the
    Apache/mod_php SAPI is expected to behave the same way but is not measured
    here.
    """
    chain = _request(_document())[3]
    assert "'" not in chain                     # safe inside a PHP single-quoted string

    def run(script: str) -> bytes:
        path = tmp_path / "harness.php"
        path.write_text(script, encoding="utf-8")
        return subprocess.run(["php", str(path)], capture_output=True).stdout

    # control: the endpoint's own shape discards a print-only payload
    control = "<?php\nob_start();\nsystem('id');\nob_end_clean();\nexit;\n"
    assert b"uid=" not in run(control), "the harness must reproduce the 0-byte discard"

    # shipped chain: flush + die delivers the id line
    harness = "<?php\nob_start();\ninclude('" + chain + "');\nob_end_clean();\nexit;\n"
    out = run(harness)
    match = re.search(rb"uid=[0-9]+\([^)]+\)\s+gid=[0-9]+\([^)]+\)", out)
    assert match is not None, out[:300]
    assert len(out) > 0


# --------------------------------------------------------------------------- #
# the boundary: no shell / CGI / other command is introduced anywhere
# --------------------------------------------------------------------------- #
def test_f_no_shell_cgi_or_second_command_in_the_request():
    text = DERIVED_6553.read_text(encoding="utf-8")
    request_section = text.split("\nhttp:\n", 1)[1]
    assert "/bin/sh" not in request_section
    assert "/bin/bash" not in request_section
    assert "/cgi-bin/" not in request_section
    assert "/bin/" not in request_section
    # exactly one raw request with exactly one Content-Dir value
    assert request_section.count("Content-Dir:") == 1
    # the single documented payload is `id`; no other command primitive is present
    assert 'system("id")' in text
    assert "`" not in request_section
    for token in ("shell_exec", "passthru", "popen", "proc_open", "eval(", "whoami"):
        assert token not in text, token
    # the matcher is not a bare status matcher
    document = _document()
    kinds = [matcher["type"] for matcher in document["http"][0]["matchers"]]
    assert kinds == ["regex", "status"]
    assert document["http"][0]["matchers-condition"] == "and"
