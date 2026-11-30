#!/usr/bin/env python3
"""redact_capture.py <dir> <password> — deterministic redaction for a JSON:API
capture whose response echoes the request (Authorization + Php-Auth-Pw)."""
import base64
import hashlib
import re
import sys
from pathlib import Path

d = Path(sys.argv[1])
pw = sys.argv[2] if len(sys.argv) > 2 else ""
tok = base64.b64encode(f"admin:{pw}".encode()).decode() if pw else ""

def redact_bytes(data: bytes) -> bytes:
    text = data.decode("utf-8", errors="replace")
    text = re.sub(r"(Authorization:\s*Basic\s*)[A-Za-z0-9+/=]+", r"\1<redacted:D110>", text, flags=re.I)
    if tok:
        text = text.replace(tok, "<redacted:D110>")
    if pw:
        text = text.replace(pw, "<redacted:D110>")
    return text.encode("utf-8")

for name in ("response-body.txt", "request.txt", "response-head.txt"):
    src = d / name
    data = src.read_bytes()
    out = redact_bytes(data)
    dst = d / name.replace(".txt", ".redacted.txt")
    dst.write_bytes(out)
    raw_sha = hashlib.sha256(data).hexdigest()
    red_sha = hashlib.sha256(out).hexdigest()
    print(f"{name}: raw={raw_sha} redacted={red_sha} bytes={len(data)}->{len(out)}")

body = (d / "response-body.redacted.txt").read_text(errors="replace")
m = re.findall(r"uid=\d+\([^)]*\) gid=\d+\([^)]*\) groups=\d+\([^)]*\)", body)
print("uid_lines=", len(m), m[-1] if m else "")
print("leak_pw=", 1 if pw and pw in body else 0)
print("leak_token=", 1 if tok and tok in body else 0)
