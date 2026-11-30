#!/usr/bin/env python3
"""Build MANIFEST.json (one JSON object per file) + MANIFEST.md for the run.

Ownership is derived from the path: records/<record_id>/... and
prep/<phase>/records/<record_id>/... belong to a record and inherit its
fact_ids from meta.json. Scripts/docs get record_id null and kind="tool"/"doc".
SHA256 only (D-055 §2).
"""

import hashlib
import json
import os

RUN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP = {"MANIFEST.json", "MANIFEST.md"}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def classify(rel):
    parts = rel.split(os.sep)
    if parts[0] == "records" and len(parts) >= 3:
        return parts[1], "record"
    if parts[0] == "prep" and "records" in parts:
        i = parts.index("records")
        if len(parts) > i + 1:
            return parts[i + 1], "prep-record"
    if parts[0] == "derived":
        return None, "derived"
    if parts[0] in ("tools", "prep"):
        return None, "script-or-doc"
    return None, "other"


def main():
    entries = []
    for root, dirs, files in os.walk(RUN_DIR):
        dirs.sort()
        for name in sorted(files):
            if name in SKIP:
                continue
            full = os.path.join(root, name)
            rel = os.path.relpath(full, RUN_DIR)
            rid, kind = classify(rel)
            fact_ids = []
            if kind == "derived" and name.endswith(".json"):
                with open(full, encoding="utf-8") as fh:
                    d = json.load(fh)
                rid = d.get("source_record")
                fact_ids = [d.get("fact_id")] if d.get("fact_id") else []
            if rid and kind != "derived":
                meta_path = os.path.join(root, "meta.json")
                if name == "meta.json":
                    meta_path = full
                if os.path.exists(meta_path):
                    with open(meta_path, encoding="utf-8") as fh:
                        fact_ids = json.load(fh).get("fact_ids") or []
            entries.append({
                "path": rel.replace(os.sep, "/"),
                "bytes": os.path.getsize(full),
                "sha256": sha256(full),
                "record_id": rid,
                "fact_ids": fact_ids,
                "kind": kind,
            })

    with open(os.path.join(RUN_DIR, "MANIFEST.json"), "w", encoding="utf-8") as fh:
        for e in entries:
            fh.write(json.dumps(e, ensure_ascii=False) + "\n")

    lines = [
        "# MANIFEST — Arm S preflight, six cases (2026-10-29)",
        "",
        "One row per file. `sha256` is computed on the file bytes (SHA256 only, D-055 §2).",
        "`record_id`/`fact_ids` come from the record's `meta.json`; scripts and narrative",
        "docs have no record.",
        "",
        "| path | bytes | sha256 | record_id | fact_ids |",
        "|---|---:|---|---|---|",
    ]
    for e in entries:
        lines.append("| `%s` | %d | `%s` | %s | %s |" % (
            e["path"], e["bytes"], e["sha256"],
            e["record_id"] or "—",
            ", ".join(e["fact_ids"]) if e["fact_ids"] else "—"))
    with open(os.path.join(RUN_DIR, "MANIFEST.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    print("files:", len(entries))


if __name__ == "__main__":
    main()
