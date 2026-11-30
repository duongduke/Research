#!/usr/bin/env python3
"""Generate RECORDS.md and GUARD.md from the run's record metadata."""
import json
import os
import glob
from collections import Counter, defaultdict

RUN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
rows = []
for sub in ("records", "records-walkzz"):
    for p in sorted(glob.glob(os.path.join(RUN, sub, "*", "meta.json"))):
        m = json.load(open(p))
        m["_host"] = sub
        rows.append(m)
rows.sort(key=lambda m: (m.get("case_id") or "~", m["record_id"]))

by_case = defaultdict(list)
for m in rows:
    by_case[m.get("case_id") or "(run-level/instance)"].append(m)

with open(os.path.join(RUN, "RECORDS.md"), "w") as fh:
    fh.write("# RECORDS — arm-s-collect-1-2026-10-29\n\n")
    fh.write(f"{len(rows)} records. Status vocabulary is the frozen spec D-055 §2.1 "
             "(`value`/`negative`/`unavailable`/`ambiguous`/`state_mismatch`).\n\n")
    c = Counter(m["status"] for m in rows)
    fh.write("Status totals: " + ", ".join(f"`{k}` {v}" for k, v in sorted(c.items())) + "\n\n")
    for case in sorted(by_case):
        fh.write(f"## {case}\n\n| record_id | channel | phase | status | status_reason | fact_ids |\n|---|---|---|---|---|---|\n")
        for m in by_case[case]:
            fh.write(f"| `{m['record_id']}` | {m['channel']} | {m['phase']} | {m['status']} | "
                     f"{(m.get('status_reason') or '—')} | {', '.join(m.get('fact_ids') or []) or '—'} |\n")
        fh.write("\n")

guard = json.load(open(os.path.join(RUN, "prep", "guard-config-verification.json")))
with open(os.path.join(RUN, "GUARD.md"), "w") as fh:
    fh.write("# GUARD — bootstrap guard for the Drupal 8.6.9 / 8.6.10 read window\n\n")
    fh.write("Scope: `drush` reads in `pilot-drupal-vuln` / `pilot-drupal-fixed` (rows C3, C6, C7, C10, C16, C19).\n\n")
    fh.write("## Recovery data taken BEFORE the reads\n\n")
    fh.write("- DB dumps (consistent, `--single-transaction`, routines+triggers): "
             "`prep/db/drupal_vuln.sql` (8,298,075 B, sha256 `447339f652435c0b5697b1bd41990261de21f4e483f41fef357b18ad254b3249`), "
             "`prep/db/drupal_fixed.sql` (6,453,635 B, sha256 `0557a8b47a2c93b370d3d5742df7ed76b4c5cadd01ae976032a5098fabb8087b`).\n")
    fh.write("- File side-effect surface (`sites/default`, 6 files each): `prep/fs-before-{vuln,fixed}.txt` "
             "(`92653e03…` / `e240eca0…`), re-hashed after the reads: `prep/fs-after-*.txt`.\n")
    fh.write("- Config-table content hash before/after (canonical, name+collection keyed): see "
             "`prep/guard-config-verification.json`.\n\n")
    fh.write("## Observed side effect\n\n")
    fh.write("| metric | before | after |\n|---|---|---|\n")
    before = dict(l.split("\t") for l in open(os.path.join(RUN, "prep", "cache-before.txt")).read().strip().splitlines())
    after = dict(l.split("\t") for l in open(os.path.join(RUN, "prep", "cache-after.txt")).read().strip().splitlines())
    for k in before:
        fh.write(f"| `{k}` | {before[k]} | {after.get(k)} |\n")
    fh.write("\n")
    fh.write("Config rows identical before/after: "
             + ", ".join(f"`{db}` = {v['identical']} (sha256 {v['canonical_sha256_before'][:16]}…)"
                         for db, v in guard.items()) + ".\n\n")
    fh.write("File surface (`sites/default`) identical: `diff` empty for both instances.\n\n")
    fh.write("Conclusion recorded, not interpreted: the reads wrote **cache rows only** "
             "(cache_config +2 on each instance); no config, no schema, no file change. "
             "Recovery path = restore the two DB dumps if a later step needs the exact pre-read cache state. "
             "`state_effect: observed` is set on the drush records.\n")
print("records", len(rows))
