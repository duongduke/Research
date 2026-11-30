"""Offline reproduction of incomplete capture -> baseline complete-empty predicate."""

import argparse
import json
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
BASE = REPO / "experiments/fusion-v2/arm-u/benchmark-n63/baseline-recollect"
sys.path.insert(0, str(BASE))

import extract as extraction
import harness


def reproduce():
    mapping = harness.load_mapping()["mapping"]
    rows = []
    controls = [
        ("complete_empty", {"complete": True, "received_bytes": 0, "declared_content_length": 0}, "Content-Length: 0"),
        ("incomplete_0_of_63", {"complete": False, "received_bytes": 0, "declared_content_length": 63,
                                "incomplete_reason": "IncompleteRead(0 of 63)"}, "Content-Length: 63"),
    ]
    for name, meta, header in controls:
        with tempfile.TemporaryDirectory(prefix="baseline-partial-review-") as tmp:
            out = Path(tmp)
            capture = out / "captures/review.txt"
            capture.parent.mkdir()
            capture.write_text(
                "POST http://127.0.0.1:8830/wp-content/plugins/backup-backup/includes/backup-heart.php HTTP/1.1\n"
                "\n--- response ---\nHTTP/1.1 200 OK\n" + header + "\n\n", encoding="utf-8",
            )
            capture.with_suffix(".meta.json").write_text(json.dumps(meta), encoding="utf-8")
            case = {"case_id": "review-case", "cve_id": "CVE-2023-6553",
                    "token": "review", "app_group": "wp_plugin"}
            recipe = {"steps": [{"probe_id": "probe_direct_file_reachable",
                                  "condition_id": "p_plugin_files_present",
                                  "capture_dialect": "response_bytes", "also_maps_to": []}],
                      "excluded_probes": []}
            acquisition = {"steps": [{"probe_ids": ["probe_direct_file_reachable"], "status": "ran",
                                       "capture": "captures/review.txt", "http_status": 200,
                                       "received_bytes": 0, "complete": meta["complete"]}]}
            entry, report = extraction.extract_case(case, recipe, acquisition,
                                                   mapping=mapping, out_root=out)
            rows.append({"case": name, "metadata": meta, "extraction_status": report["status"],
                         "observations": [{"condition_id": obs.get("condition_id"),
                                           "predicate_value": obs.get("predicate_value"),
                                           "capture_projection": obs.get("capture_projection")}
                                          for obs in entry["observations"]]})
    return {"date": "2026-11-12", "offline_only": True, "network_or_binary_executed": False,
            "results": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    with patch("socket.socket", side_effect=AssertionError("network forbidden during review")):
        result = reproduce()
    rendered = json.dumps(result, ensure_ascii=True, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    print(rendered)
