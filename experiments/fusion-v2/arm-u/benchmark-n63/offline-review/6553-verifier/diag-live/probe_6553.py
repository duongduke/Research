#!/usr/bin/env python3
"""D-081 diagnostic probe — replay the EXACT D-080 recon request for CVE-2023-6553.

One request, one raw capture.  Nothing here is a scanner, a benchmark, a PoC or an
exploit payload: it is the benign ``probe_direct_file_reachable`` request that the
D-080 Fusion v2 live pass already sent (18 ``Content-*`` headers, empty body), sent
again over one explicitly chosen leg (backend direct / nginx ingress / tunnel).

Wire fidelity target = the D-080 client, ``runtime/transport.py::HttpTransport``
(stdlib ``urllib`` over ``http.client``).  The wire order below was captured from
that class against a local socket logger and reproduced header-for-header:

    POST <path> HTTP/1.1
    Accept-Encoding: identity
    Content-Length: 0
    Host: <host header>
    Content-Dir: ... (18 app headers in the D-080 order)
    User-Agent: fusion-v2-live/1 (read-only observation)
    Connection: close

Two things are deliberately recorded instead of "fixed":
  * the body read is NOT truncated: ``HTTPResponse.read()`` runs to completion and an
    ``http.client.IncompleteRead`` is captured as (partial bytes, declared length,
    exception text) — the same semantics as ``transport._read_body`` (Fix 2, D-070 §2b);
  * ``Content-Length`` / ``Transfer-Encoding`` / ``Content-Encoding`` are recorded
    separately from the bytes actually received, because the 6553 endpoint declares one
    and sends the other.

Usage (see README.md for the full matrix):

    python3 probe_6553.py --label amh-direct --connect 127.0.0.1:19055 \
        --host-header 127.0.0.1:19055 --out amh-direct

Exit codes: 0 = capture written (whatever the transport outcome), 2 = argument error.
"""

from __future__ import annotations

import argparse
import http.client
import json
import socket
import sys
import time
from datetime import datetime, timezone

#: D-080 target path (unchanged).
PATH = "/wp-content/plugins/backup-backup/includes/backup-heart.php"

#: The 18 ``Content-*`` app headers, in D-080 order.  ``Content-Url`` keeps the
#: literal ``http://<target>`` token exactly as D-080 sent it (D-081 scope item 1);
#: ``Content-Manifest`` is genuinely empty.
CONTENT_HEADERS = [
    ("Content-Dir", "/var/www/html/wp-content/plugins/backup-backup/"),
    ("Content-Abs", "/var/www/html"),
    ("Content-Content", "/var/www/html/wp-content/"),
    ("Content-Configdir", "/var/www/html/wp-content/backup-backup-config"),
    ("Content-Backups", "/var/www/html/wp-content/backup-backup-backups"),
    ("Content-Url", "http://<target>"),
    ("Content-Identy", "rq-c1"),
    ("Content-Manifest", ""),
    ("Content-Safelimit", "128"),
    ("Content-Rev", "1"),
    ("Content-Name", "rq-c1"),
    ("Content-Start", "0"),
    ("Content-Filessofar", "0"),
    ("Content-Total", "0"),
    ("Content-Bmitmp", "/tmp"),
    ("Content-It", "0"),
    ("Content-Dbit", "0"),
    ("Content-Dblast", "0"),
]

#: The D-080 client's user agent (``HttpTransport.__init__`` default).
USER_AGENT = "fusion-v2-live/1 (read-only observation)"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_body(resp):
    """Read the whole body; a short read is data, not an error.

    Mirrors ``runtime/transport.py::_read_body``: ``IncompleteRead`` keeps the bytes
    that did arrive and reports ``complete=False`` plus the exception text.
    """
    try:
        return resp.read(), True, None
    except http.client.IncompleteRead as exc:
        return (exc.partial or b""), False, f"IncompleteRead: {exc}"
    except http.client.HTTPException as exc:
        return b"", False, f"{type(exc).__name__}: {exc}"


def probe(connect_host: str, connect_port: int, host_header: str,
          accept_encoding: str, timeout: float) -> dict:
    started = time.perf_counter()
    conn = http.client.HTTPConnection(connect_host, connect_port, timeout=timeout)
    result = {
        "started_utc": _utc_now(),
        "connect": f"{connect_host}:{connect_port}",
        "host_header": host_header,
        "accept_encoding": accept_encoding,
        "method": "POST",
        "path": PATH,
        "request_headers": [["Accept-Encoding", accept_encoding],
                            ["Content-Length", "0"],
                            ["Host", host_header]]
                           + [list(h) for h in CONTENT_HEADERS]
                           + [["User-Agent", USER_AGENT],
                              ["Connection", "close"]],
        "body_sent_bytes": 0,
    }
    try:
        conn.connect()
        result["connected"] = True
        conn.putrequest("POST", PATH, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Accept-Encoding", accept_encoding)
        conn.putheader("Content-Length", "0")
        conn.putheader("Host", host_header)
        for name, value in CONTENT_HEADERS:
            conn.putheader(name, value)
        conn.putheader("User-Agent", USER_AGENT)
        conn.putheader("Connection", "close")
        conn.endheaders()

        resp = conn.getresponse()
        result["http_version"] = "HTTP/1.1" if resp.version == 11 else str(resp.version)
        result["status"] = int(resp.status)
        result["reason"] = str(resp.reason or "")
        result["status_line"] = f"{result['http_version']} {resp.status} {resp.reason}"
        result["raw_headers"] = [[k, v] for k, v in resp.getheaders()]
        result["content_length"] = resp.getheader("Content-Length")
        result["transfer_encoding"] = resp.getheader("Transfer-Encoding")
        result["content_encoding"] = resp.getheader("Content-Encoding")
        result["connection"] = resp.getheader("Connection")
        result["server"] = resp.getheader("Server")
        result["x_powered_by"] = resp.getheader("X-Powered-By")

        body, complete, read_error = _read_body(resp)
        result["body"] = body
        result["received_bytes"] = len(body)
        result["complete"] = complete
        result["read_exception"] = read_error
    except (http.client.HTTPException, OSError) as exc:
        # Failure *before* a usable response (connect/status line/protocol).
        result["status"] = None
        result["status_line"] = None
        result["raw_headers"] = []
        result["received_bytes"] = None
        result["complete"] = False
        result["read_exception"] = f"{type(exc).__name__}: {exc}"
        result["body"] = b""
        result["transport_error"] = True
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001 - closing must never mask a capture
            pass
    result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
    return result


def render_raw(result: dict, label: str, note: str) -> str:
    out = [
        "### D-081 diagnostic capture — CVE-2023-6553 (D-080 benign recon request replay)",
        f"### label: {label}",
        f"### note: {note}",
        f"### captured_utc: {result['started_utc']}",
        f"### connect (TCP): {result['connect']}",
        f"### Host header: {result['host_header']}",
        f"### path: {result['path']}   method: {result['method']}   body: 0 bytes",
        f"### Accept-Encoding: {result['accept_encoding']}",
        "###",
        "### === request wire (reproduced from runtime/transport.py::HttpTransport) ===",
        f"POST {result['path']} HTTP/1.1",
    ]
    for name, value in result["request_headers"]:
        if name in ("Accept-Encoding", "Content-Length", "Host"):
            continue  # already shown above
        out.append(f"{name}: {value}")
    out += [
        "###",
        "### === response ===",
    ]
    if result.get("status_line"):
        out.append(result["status_line"])
        for name, value in result["raw_headers"]:
            out.append(f"{name}: {value}")
    else:
        out.append("(no response — see transport_error below)")
    body = result.get("body") or b""
    out += [
        "###",
        "### === body read (full, never truncated) ===",
        f"### status: {result.get('status')} {result.get('reason') or ''}".rstrip(),
        f"### content_length_declared: {result.get('content_length')}",
        f"### transfer_encoding: {result.get('transfer_encoding')}",
        f"### content_encoding: {result.get('content_encoding')}",
        f"### received_bytes: {result.get('received_bytes')}",
        f"### complete_body_read: {result.get('complete')}",
        f"### read_exception: {result.get('read_exception')}",
        f"### transport_error: {result.get('transport_error', False)}",
        f"### elapsed_ms: {result.get('elapsed_ms')}",
        f"### body_repr: {body!r}",
        f"### body_hex: {body.hex()}",
        f"### body_text: {body.decode('utf-8', 'replace')!r}",
        "###",
    ]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--label", required=True, help="short label, e.g. amh-direct")
    ap.add_argument("--connect", required=True, help="TCP target HOST:PORT")
    ap.add_argument("--host-header", required=True, help="Host: header to send")
    ap.add_argument("--accept-encoding", default="identity",
                    help="Accept-Encoding to send (default identity = D-080 client)")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--out", required=True, help="output prefix (no extension)")
    ap.add_argument("--note", default="", help="free-text annotation stored in the capture")
    args = ap.parse_args(argv)

    host, _, port = args.connect.rpartition(":")
    if not host or not port.isdigit():
        print(f"bad --connect {args.connect!r}; expected HOST:PORT", file=sys.stderr)
        return 2
    result = probe(host, int(port), args.host_header, args.accept_encoding, args.timeout)

    with open(f"{args.out}-raw.txt", "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render_raw(result, args.label, args.note))
    serializable = {k: v for k, v in result.items() if k != "body"}
    serializable["label"] = args.label
    serializable["note"] = args.note
    with open(f"{args.out}-record.json", "w", encoding="utf-8") as fh:
        json.dump(serializable, fh, indent=1, ensure_ascii=False)
        fh.write("\n")

    print(json.dumps({k: serializable.get(k) for k in (
        "label", "status", "content_length", "transfer_encoding", "content_encoding",
        "received_bytes", "complete", "read_exception", "elapsed_ms")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
