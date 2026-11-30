#!/usr/bin/env python3
"""Hash every artifact of the Arm S collection run into manifest.json / MANIFEST.md."""
import hashlib
import json
import os

RUN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP = {"manifest.json", "MANIFEST.md", "README.md", "RECORDS.md", "GUARD.md", "ROWS-LEDGER.json"}
entries = []


def h(p):
    x = hashlib.sha256()
    with open(p, "rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""):
            x.update(c)
    return x.hexdigest()


rec_meta = {}
for sub in ("records", "records-walkzz"):
    for d in os.listdir(os.path.join(RUN, sub)):
        mp = os.path.join(RUN, sub, d, "meta.json")
        if os.path.exists(mp):
            m = json.load(open(mp))
            rec_meta[(sub, d)] = m

for root, dirs, files in os.walk(RUN):
    dirs[:] = [d for d in dirs if d not in ("__pycache__",)]
    for f in sorted(files):
        p = os.path.join(root, f)
        rel = os.path.relpath(p, RUN)
        if rel in SKIP:
            continue
        parts = rel.split(os.sep)
        rid, fids = None, []
        if len(parts) >= 3 and parts[0] in ("records", "records-walkzz"):
            m = rec_meta.get((parts[0], parts[1]))
            if m:
                rid, fids = m["record_id"], m.get("fact_ids", [])
        entries.append({"path": rel, "bytes": os.path.getsize(p), "sha256": h(p),
                        "record_id": rid, "fact_ids": fids})

entries.sort(key=lambda e: e["path"])
json.dump({"run_id": "arm-s-collect-1-2026-10-29", "files": len(entries),
           "mapping_sha256": "02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3",
           "cases_sha256": "504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f",
           "spec_sha256": "de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540",
           "entries": entries}, open(os.path.join(RUN, "manifest.json"), "w"), indent=1)

with open(os.path.join(RUN, "MANIFEST.md"), "w") as fh:
    fh.write("# MANIFEST — arm-s-collect-1-2026-10-29\n\n")
    fh.write(f"{len(entries)} files, SHA256 each. Anchors: mapping `02eede51…`, cases `504ecf92…`, spec `de3ff7e5…`.\n\n")
    fh.write("| path | bytes | sha256 | record_id | fact_ids |\n|---|---:|---|---|---|\n")
    for e in entries:
        fh.write(f"| `{e['path']}` | {e['bytes']} | `{e['sha256']}` | {e['record_id'] or '—'} | {', '.join(e['fact_ids']) or '—'} |\n")
print("files", len(entries))
