#!/usr/bin/env python3
"""Consistency check for the verify-41773 evidence set.

Re-derives every claim in verify-summary.md from the raw artifacts:
  1. comparison.tsv vs state/<token>.state.txt   (image / config / CGI / marker / port)
  2. route-version/matrix.tsv vs *.ingress.headers (status / Server)
  3. marker-equivalence/matrix.tsv vs the raw direct/ingress bodies (verdicts, bytes, ETag)
  4. SHA256SUMS over every file in this directory

Run from this directory:  python3 scripts/validate.py
Exit 0 = all checks pass.
"""
import csv
import hashlib
import re
import sys

ok = True


def fail(msg):
    global ok
    ok = False
    print("FAIL:", msg)


# 1) comparison.tsv vs state files
for r in csv.DictReader(open("comparison.tsv"), delimiter="\t"):
    t = r["token"]
    st = dict(l.split("=", 1) for l in open(f"state/{t}.state.txt").read().splitlines() if "=" in l)
    if not (r["source_image_id"] == st["source_image_id"] == st["clone_image_id"]):
        fail(f"{t} image ids")
    if r["conf_sha256"] != st["conf_sha256"]:
        fail(f"{t} conf sha")
    if st["cgi_verdict"] != "NO_CGI_MODULE":
        fail(f"{t} cgi")
    if not r["marker_clone"].startswith(st["marker"]):
        fail(f"{t} marker")
    if st["marker"] == "present" and st["marker_sha256"] != (
        "7f842c7761bf40994cfa22c2f830455a299939983696d2ae3eaacb1dfcd0ef04"
    ):
        fail(f"{t} marker sha")
    if r["clone_port"] != f"127.0.0.1:{re.search(r'HostPort\":\"(\d+)\"', st['ports']).group(1)}":
        fail(f"{t} port")
print("[1] comparison vs state: OK")

# 2) route-version matrix vs headers
for r in csv.DictReader(open("route-version/matrix.tsv"), delimiter="\t"):
    h = open(f"route-version/{r['token']}.ingress.headers").read()
    if h.split("\n")[0].split(" ")[1] != r["status"]:
        fail(f"route {r['token']} status")
    if re.search(r"(?im)^server:\s*(.+)$", h).group(1).strip() != r["server"]:
        fail(f"route {r['token']} server")
print("[2] route-version vs headers: OK")

# 3) marker matrix vs raw bodies
for r in csv.DictReader(open("marker-equivalence/matrix.tsv"), delimiter="\t"):
    t, v = r["token"], r["variant"]
    db = open(f"marker-equivalence/direct/{t}.{v}.body", "rb").read()
    ib = open(f"marker-equivalence/ingress/{t}.{v}.body", "rb").read()
    if r["body_equal"] != str(db == ib).lower():
        fail(f"marker {t}/{v} body flag")
    if v == "A_approved_cgibin":
        if r["verdict"] != "EQUIVALENT" or db != ib or r["direct_status"] != r["ingress_status"]:
            fail(f"marker {t}/A")
    elif not r["verdict"].startswith("DIVERGENT"):
        fail(f"marker {t}/{v}")
    if t == "5tm" and v == "A_approved_cgibin":
        if db != b"RQ-C1-LAB-MARKER\n" or ib != b"RQ-C1-LAB-MARKER\n":
            fail("5tm marker bytes")
        if b"11-65ca82cc72be8" not in open(f"marker-equivalence/direct/{t}.{v}.headers", "rb").read():
            fail("5tm ETag")
print("[3] marker-equivalence vs raw bodies: OK")

# 4) SHA256SUMS
n = 0
for line in open("SHA256SUMS").read().splitlines():
    digest, path = line.split("  ", 1)
    if hashlib.sha256(open(path, "rb").read()).hexdigest() != digest:
        fail(f"sha256 {path}")
    n += 1
print(f"[4] SHA256SUMS: {n} files OK")

print("\nRESULT:", "ALL CHECKS PASS" if ok else "PROBLEMS FOUND")
sys.exit(0 if ok else 1)
