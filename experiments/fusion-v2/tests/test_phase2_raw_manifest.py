"""Phase 2: per-run raw-hash manifest."""

from __future__ import annotations

import hashlib
import json

import cli
from runtime.raw_manifest import RawManifest

ARTIFACT = "experiments/pilot-3cve/artifacts/http-verification.txt"


def test_manifest_hashes_once_and_caches(tmp_path):
    manifest = RawManifest("run-raw")
    first = manifest.sha256(ARTIFACT, source="test")
    second = manifest.sha256(ARTIFACT, source="test")
    assert first == second
    assert manifest.to_dict()["n_files"] == 1
    entry = manifest.entry_for(ARTIFACT)
    assert entry["sha256"] == first
    assert entry["bytes"] > 0
    assert entry["source"] == "test"
    excerpt = manifest.record_excerpt(ARTIFACT, "redacted excerpt", source="test",
                                      check_id="check", assertion_id="p")
    assert excerpt["excerpt_sha256"] == hashlib.sha256(b"redacted excerpt").hexdigest()
    assert manifest.to_dict()["n_excerpts"] == 1
    path = manifest.write(tmp_path)
    saved = json.loads(open(path).read())
    assert saved["n_files"] == 1 and saved["n_excerpts"] == 1


def test_offline_replay_writes_verifiable_raw_manifest(tmp_path, capsys):
    out = tmp_path / "offline"
    rc = cli.main(["offline-replay", "--cases", "CVE-2021-41773__fixed_251",
                   "--run-id", "raw-offline", "--out", str(out)])
    assert rc == 0
    capsys.readouterr()
    manifest = json.loads((out / "raw-manifest.json").read_text())
    assert manifest["n_files"] >= 1
    for entry in manifest["files"]:
        repo_file = cli.REPO / entry["path"]
        assert hashlib.sha256(repo_file.read_bytes()).hexdigest() == entry["sha256"]


def test_evidence_replay_raw_manifest_includes_excerpts(tmp_path, capsys):
    out = tmp_path / "evidence"
    rc = cli.main(["evidence-replay", "--cases", "CVE-2024-10924__9_1_1_1_2fa_on",
                   "--run-id", "raw-evidence", "--out", str(out)])
    assert rc == 0
    capsys.readouterr()
    manifest = json.loads((out / "raw-manifest.json").read_text())
    assert manifest["n_files"] >= 2
    assert manifest["n_excerpts"] == 3  # version + two conditions from the same 2FA response
    for entry in manifest["excerpts"]:
        assert entry["artifact_sha256"]
        assert entry["excerpt_sha256"]
        assert entry["check_id"]
    provenance = json.loads((out / "provenance.json").read_text())
    assert len(provenance["excerpts"]) == 3
    assert all("excerpts" in provenance and "reference" in provenance["note"] for _ in [0])
