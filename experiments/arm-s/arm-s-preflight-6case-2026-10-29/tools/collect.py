#!/usr/bin/env python3
"""Arm S preflight collector — workspace side runner.

Implements the frozen D-055 record layout:
  records/<record_id>/{cmd,stdout,stderr,rc}.txt + meta.json

The runner does NOT decide `status`: it writes `status="PENDING_REVIEW"` and the
operator sets the D-055 §2.1 status only after reading the raw streams (see
finalize.py). This keeps status independent of exit code and of expectations.

Every command is executed on the lab VM (`labtest`) over SSH; the VM password is
supplied through the SSHPASS environment variable and is never written to the
record.
"""

import argparse
import json
import os
import shlex
import subprocess
import sys
import datetime
import hashlib

VM_HOST = "labtest@192.168.153.141"
RUN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_compact():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def ssh_run(command, timeout):
    """Run one command string on the VM through /bin/sh -c."""
    argv = [
        "sshpass", "-e", "ssh",
        "-o", "StrictHostKeyChecking=no",
        "-o", "PreferredAuthentications=password",
        "-o", "PubkeyAuthentication=no",
        VM_HOST, "--", command,
    ]
    env = dict(os.environ)
    proc = subprocess.run(argv, capture_output=True, env=env, timeout=timeout)
    return argv, proc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--record-id", required=True)
    ap.add_argument("--records-dir", default="records",
                    help="output root relative to the run dir (use prep/P-A/records for state-changing phases)")
    ap.add_argument("--case-id", required=True)
    ap.add_argument("--fact-group", required=True)
    ap.add_argument("--fact-ids", default="")
    ap.add_argument("--channel", required=True,
                    choices=["server-read", "http", "deployment-definition"])
    ap.add_argument("--container", default="")
    ap.add_argument("--port", default="")
    ap.add_argument("--image-digest", default="")
    ap.add_argument("--component", default="")          # JSON string or plain path
    ap.add_argument("--state-note", default="")
    ap.add_argument("--supports", default="")
    ap.add_argument("--state-effect", default="observed")
    ap.add_argument("--limitation", action="append", default=[])
    ap.add_argument("--tool", default="")               # JSON string
    ap.add_argument("--cmd", required=True, dest="command")
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--fetch", action="append", default=[],
                    help="remote_path:local_name — copy artifact after the command")
    ap.add_argument("--no-run", action="store_true",
                    help="only write cmd.txt/meta.json (command was run elsewhere)")
    ap.add_argument("--stdout-text", default=None)
    args = ap.parse_args()

    rec_dir = os.path.join(RUN_DIR, args.records_dir, args.record_id)
    if os.path.isdir(rec_dir):
        sys.exit("refusing to reuse record dir: %s" % rec_dir)
    os.makedirs(rec_dir)

    # ---- cmd.txt: full argv + container + cwd + user (no secrets)
    cmd_lines = [
        "# record_id: %s" % args.record_id,
        "# host: %s (ssh; password via SSHPASS env, never persisted)" % VM_HOST,
        "# remote shell: /bin/sh -c",
        "# remote cwd: /   remote user: labtest",
        "# container: %s" % (args.container or "-"),
        "# record argv:",
        " ".join(shlex.quote(x) for x in [
            "sshpass", "-e", "ssh", "-o", "StrictHostKeyChecking=no",
            "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
            VM_HOST, "--", args.command]),
        "",
        "# executed command string:",
        args.command,
        "",
    ]
    with open(os.path.join(rec_dir, "cmd.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(cmd_lines))

    utc_start = utc_now()
    rc = None
    stdout_bytes = b""
    stderr_bytes = b""

    if not args.no_run:
        argv, proc = ssh_run(args.command, args.timeout)
        stdout_bytes, stderr_bytes, rc = proc.stdout, proc.stderr, proc.returncode
    else:
        rc = -1
        if args.stdout_text is not None:
            stdout_bytes = args.stdout_text.encode()

    with open(os.path.join(rec_dir, "stdout.txt"), "wb") as fh:
        fh.write(stdout_bytes)
    with open(os.path.join(rec_dir, "stderr.txt"), "wb") as fh:
        fh.write(stderr_bytes)
    with open(os.path.join(rec_dir, "rc.txt"), "w", encoding="utf-8") as fh:
        fh.write("%d\n" % rc)

    # ---- artifacts fetched from the VM (HTTP header/body files)
    artifacts = []
    for item in args.fetch:
        remote_path, local_name = item.split(":", 1)
        local_path = os.path.join(rec_dir, local_name)
        a, p = ssh_run("cat " + shlex.quote(remote_path), 30)
        with open(local_path, "wb") as fh:
            fh.write(p.stdout)
        artifacts.append({
            "local": local_name,
            "remote_path": remote_path,
            "bytes": len(p.stdout),
            "sha256": sha256_file(local_path),
            "fetch_rc": p.returncode,
        })

    utc_end = utc_now()

    component = {}
    if args.component:
        try:
            component = json.loads(args.component)
        except json.JSONDecodeError:
            component = {"name": "", "path": args.component,
                         "tree": {"container": args.container,
                                  "docroot_served": "", "realpath": "",
                                  "mount_source": ""}}

    tool = {}
    if args.tool:
        try:
            tool = json.loads(args.tool)
        except json.JSONDecodeError:
            tool = {"name": args.tool, "version": "", "sha256": ""}

    meta = {
        "record_id": args.record_id,
        "fact_ids": ([x for x in args.fact_ids.split(",") if x] if args.fact_ids else []),
        "case_id": args.case_id,
        "instance": {
            "container": args.container,
            "port": args.port,
            "image_digest": args.image_digest,
        },
        "channel": args.channel,
        "phase": "standalone",
        "utc_start": utc_start,
        "utc_end": utc_end,
        "tool": tool,
        "component": component,
        "state_note": args.state_note,
        "status": "PENDING_REVIEW",
        "status_reason": "operator must set D-055 §2.1 status after reading raw streams",
        "state_effect": args.state_effect,
        "supports": args.supports,
        "limitations": args.limitation,
        "raw": {
            "stdout_bytes": len(stdout_bytes),
            "stderr_bytes": len(stderr_bytes),
            "rc": rc,
            "artifacts": artifacts,
        },
    }
    with open(os.path.join(rec_dir, "meta.json"), "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2, ensure_ascii=False)
        fh.write("\n")

    print(json.dumps({"record_id": args.record_id, "rc": rc,
                      "stdout_bytes": len(stdout_bytes),
                      "stderr_bytes": len(stderr_bytes)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
