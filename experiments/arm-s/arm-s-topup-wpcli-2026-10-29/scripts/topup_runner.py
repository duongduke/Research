#!/usr/bin/env python3
"""Arm S top-up runner (runs ON the lab VM, hostlabtest).

Executes one row per invocation (or a list) and writes a spec-shaped record:
  records/<record_id>/{cmd.txt,stdout.txt,stderr.txt,rc.txt,utc_start.txt,utc_end.txt,record.json}

Row kinds:
  host   : argv executed directly on the VM host (docker inspect/start/stop, mysqldump wrapper)
  helper : `docker run --rm ...` from an app image digest, tool PHAR mounted read-only.
           No published port, no --privileged, no docker socket; env-file path only in argv
           (credential values are never written to argv or to the record).

Read-only by construction for `helper` rows: the app tree is bind-mounted `:ro` and the
helper publishes no port. Host rows that change state (`docker start|stop`) are marked
`state_effect` in the row spec and recorded as such.

Usage: python3 topup_runner.py <rows.json> [record_id_prefix]
"""
import json
import os
import subprocess
import sys
import datetime

ROWS_PATH = sys.argv[1]
PREFIX = sys.argv[2] if len(sys.argv) > 2 else None
OUTDIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.makedirs(os.path.join(OUTDIR, "records"), exist_ok=True)


def utc():
    return datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


rows = json.load(open(ROWS_PATH))
for row in rows:
    rid = row["record_id"]
    if PREFIX and not rid.startswith(PREFIX):
        continue
    d = os.path.join(OUTDIR, "records", rid)
    os.makedirs(d, exist_ok=True)
    started = utc()
    with open(os.path.join(d, "utc_start.txt"), "w") as fh:
        fh.write(started + "\n")

    if row["kind"] == "host":
        target = "HOST"
        argv = list(row["argv"])
        display = argv
    elif row["kind"] == "helper":
        h = row["helper"]
        target = "HELPER:" + h["image"]
        argv = [
            "docker", "run", "--rm",
            "--name", h["name"],
            "--network", h["network"],
            "--user", h.get("user", "33"),
            "-w", "/var/www/html",
            "--entrypoint", h.get("entrypoint", "php"),
        ]
        for m in h["mounts"]:
            argv += ["-v", m]
        if h.get("env_file"):
            argv += ["--env-file", h["env_file"]]
        argv += [h["image"]]
        argv += [h.get("phar", "/opt/wp-cli.phar")] + list(h["args"])
        display = argv
    else:
        raise SystemExit("bad kind: " + row["kind"])

    with open(os.path.join(d, "cmd.txt"), "w") as fh:
        fh.write("target=" + target + "\n")
        fh.write("argv=" + json.dumps(display) + "\n")
        if row.get("note"):
            fh.write("note=" + row["note"] + "\n")
        if row.get("state_effect"):
            fh.write("state_effect=" + row["state_effect"] + "\n")

    try:
        p = subprocess.run(argv, capture_output=True, timeout=int(row.get("timeout", 300)))
        out, err, rc = p.stdout, p.stderr, p.returncode
    except subprocess.TimeoutExpired as e:
        out = e.stdout or b""
        err = (e.stderr or b"") + b"\nRUNNER_TIMEOUT\n"
        rc = 124
    except FileNotFoundError as e:
        out, err, rc = b"", str(e).encode(), 127

    with open(os.path.join(d, "stdout.txt"), "wb") as fh:
        fh.write(out)
    with open(os.path.join(d, "stderr.txt"), "wb") as fh:
        fh.write(err)
    with open(os.path.join(d, "rc.txt"), "w") as fh:
        fh.write(str(rc) + "\n")
    ended = utc()
    with open(os.path.join(d, "utc_end.txt"), "w") as fh:
        fh.write(ended + "\n")

    rec = {
        "record_id": rid,
        "kind": row["kind"],
        "target": target,
        "argv": display,
        "state_effect": row.get("state_effect"),
        "note": row.get("note"),
        "utc_start": started,
        "utc_end": ended,
        "rc": rc,
        "stdout_bytes": len(out),
        "stderr_bytes": len(err),
        "helper": row.get("helper"),
    }
    with open(os.path.join(d, "record.json"), "w") as fh:
        json.dump(rec, fh, indent=1, sort_keys=True)
    print(rid, "rc=" + str(rc), "out=" + str(len(out)), "err=" + str(len(err)))
