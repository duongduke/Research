#!/usr/bin/env python3
"""Arm S collector runner (runs ON the lab VM).

Usage: python3 runner.py <rows.json> <outdir> [key_prefix_filter]

For each row: records/<key>__<utc_start>/ with cmd.txt, stdout.txt, stderr.txt,
rc.txt, utc_start.txt, utc_end.txt. Read-only: no state-changing command is issued
by this runner; it never starts/stops containers.
"""
import json
import os
import subprocess
import sys
import datetime

rows_path, outdir = sys.argv[1], sys.argv[2]
prefix = sys.argv[3] if len(sys.argv) > 3 else None
rows = json.load(open(rows_path))
os.makedirs(os.path.join(outdir, "records"), exist_ok=True)


def utc():
    return datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_id():
    return datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")


for row in rows:
    key = row["key"]
    if prefix and not key.startswith(prefix):
        continue
    target = row["target"]
    argv = list(row["argv"])
    if target != "HOST":
        argv = ["docker", "exec", target] + argv
    ts = utc_id()
    d = os.path.join(outdir, "records", f"{key}__{ts}")
    os.makedirs(d, exist_ok=False)
    with open(os.path.join(d, "utc_start.txt"), "w") as fh:
        fh.write(utc() + "\n")
    with open(os.path.join(d, "cmd.txt"), "w") as fh:
        fh.write("target=" + target + "\n")
        fh.write("argv=" + json.dumps(argv) + "\n")
    try:
        p = subprocess.run(argv, capture_output=True, timeout=180)
        out, err, rc = p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired as e:
        out = e.stdout or b""
        err = (e.stderr or b"") + b"\nRUNNER_TIMEOUT_180s\n"
        rc = 124
    except FileNotFoundError as e:
        out, err, rc = b"", str(e).encode(), 127
    with open(os.path.join(d, "stdout.txt"), "wb") as fh:
        fh.write(out)
    with open(os.path.join(d, "stderr.txt"), "wb") as fh:
        fh.write(err)
    with open(os.path.join(d, "rc.txt"), "w") as fh:
        fh.write(str(rc) + "\n")
    with open(os.path.join(d, "utc_end.txt"), "w") as fh:
        fh.write(utc() + "\n")
    print(f"{key} rc={rc} out={len(out)}b err={len(err)}b", flush=True)

print("DONE")
