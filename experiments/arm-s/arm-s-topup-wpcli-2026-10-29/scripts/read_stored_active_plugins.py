#!/usr/bin/env python3
"""Read the stored `active_plugins` option out of the pre-read DB dumps.

This is a stored-option read of the pre-read database file (channel: server-read,
phase: pre-read). It is component evidence for the plugin state of the case; it is NOT a
runtime route/capability read and is not used as one.

Usage: python3 read_stored_active_plugins.py <dump.sql> [...]
"""
import json
import sys

out = {}
for path in sys.argv[1:]:
    txt = open(path, encoding="utf-8", errors="surrogateescape").read()
    i = txt.find("'active_plugins'")
    if i < 0:
        out[path] = {"found": False}
        continue
    j = txt.find(",'", i + len("'active_plugins'"))
    k = txt.find("','", j + 2)
    raw = txt[j + 2:txt.find("'", j + 2)]
    # unserialize only the top level list of strings: a:N:{i:0;s:L:"slug/plugin.php";...}
    val = txt[j + 2:k] if k > 0 else raw
    out[path] = {"found": True, "serialized": val[:600]}
print(json.dumps(out, indent=1, ensure_ascii=False))
