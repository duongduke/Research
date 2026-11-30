#!/usr/bin/env python3
"""split_exchange.py — normalize each D-115 nuclei rr dump (CRLF) into
request/response head/body files, with a DB-credential redaction pass."""
from __future__ import annotations

import re
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
CASES = ["21661-w44", "21661-ctq", "2745-4ta", "2745-4ss"]

REDACTIONS = [
    (re.compile(r"(DB_NAME['\"]?\s*[,:]\s*['\"])([^'\"]+)", re.I), r"\1<redacted:D115>"),
    (re.compile(r"(DB_PASSWORD['\"]?\s*[,:]\s*['\"])([^'\"]+)", re.I), r"\1<redacted:D115>"),
    (re.compile(r"(DB_USER['\"]?\s*[,:]\s*['\"])([^'\"]+)", re.I), r"\1<redacted:D115>"),
    (re.compile(r"(DB_HOST['\"]?\s*[,:]\s*['\"])([^'\"]+)", re.I), r"\1<redacted:D115>"),
    (re.compile(r"(\b(?:AUTH|SECURE_AUTH|LOGGED_IN|NONCE)_(?:KEY|SALT)['\"]?\s*[,:]\s*['\"])([^'\"]+)", re.I),
     r"\1<redacted:D115>"),
]

for case in CASES:
    p = HERE / case / "exchange.redacted.txt"
    if not p.exists():
        print("missing", p)
        continue
    text = p.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    for pattern, repl in REDACTIONS:
        text = pattern.sub(repl, text)
    # response section
    idx = text.find("Dumped HTTP response")
    if idx < 0:
        print(case, "no response marker")
        continue
    req = text[:idx]
    req = req.split("\n", 1)[1] if "\n" in req else req  # drop the request banner
    (HERE / case / "request.redacted.txt").write_text(req.strip() + "\n")
    resp = text[idx:]
    # drop the banner line, then split headers/body at the first blank line
    rest = resp.split("\n", 1)[1] if "\n" in resp else resp
    head, _, body = rest.partition("\n\n")
    (HERE / case / "response-head.txt").write_text(head + "\n")
    (HERE / case / "response-body.redacted.txt").write_text(body)
    (HERE / case / "body-head.txt").write_text(body[:800])
    status = re.search(r"^HTTP/1\.[01] \d{3}.*$", head, re.M)
    (HERE / case / "status.txt").write_text((status.group(0) if status else "unknown") + "\n")
    # extractor lines (absent when no match)
    toks = re.findall(r"DB_NAME|DB_PASSWORD|DB_USER|uid=\d+\([^)]*\)|RQ-C1-POC-MARKER", body)
    (HERE / case / "extract-lines.txt").write_text(
        "\n".join(f"{toks.count(t)} {t}" for t in sorted(set(toks))) + ("\n" if toks else ""))
    print(case, (status.group(0) if status else "?"), "body_bytes", len(body),
          "tokens", sorted(set(toks)))
