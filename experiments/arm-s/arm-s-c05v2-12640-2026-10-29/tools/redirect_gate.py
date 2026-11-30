#!/usr/bin/env python3
"""Per-hop redirect gate for Arm S HTTP reads (recipe v2 §5; D-060).

Rules implemented (and *tested offline* before any lab request, §5.5):

* no auto-follow (curl is always invoked without -L);
* after a response, if it is a redirect (301/302/303/307/308 with Location):
  resolve -> normalize -> check origin **before** sending the next request;
* allowlist is the exact case origin (scheme=http, host, port), exact match only:
  no wildcard, no suffix match, no userinfo, no scheme change, no default-port
  fuzz, no `localhost`/trailing-dot aliases;
* outside origin -> stop, `ambiguous` / `redirect_outside_origin` (never False);
* max 3 redirect hops, always within the mapping request budget (20/case);
* cumulative measurement budget 10 s (mapping `timeout_seconds`); a real
  timeout/transport error -> `unavailable` (reason timeout/transport), never
  `ambiguous`;
* 3xx without Location / unresolvable Location / hop or request budget exceeded
  -> `ambiguous` with a descriptive reason;
* meta refresh / JS redirects are never followed (only HTTP Location).

The walker takes an injectable `fetch` and `clock` so the rules can be unit
tested without a network (tools/redirect_gate_test.py).
"""

import json
import os
import subprocess
import sys
import time
from urllib.parse import urljoin, urlsplit

REDIRECT_STATUS = (301, 302, 303, 307, 308)


def make_origin(url):
    s = urlsplit(url)
    if s.scheme.lower() != "http":
        raise ValueError("origin must be http")
    if s.hostname is None:
        raise ValueError("origin needs a host")
    port = s.port or 80
    return {"scheme": "http", "host": s.hostname, "port": port}


def normalize(url):
    """Lowercase scheme/host, drop default port, keep path/query/fragment."""
    s = urlsplit(url)
    scheme = s.scheme.lower()
    host = (s.hostname or "").lower()
    port = s.port
    netloc = host
    if port is not None and not (scheme == "http" and port == 80):
        netloc = "%s:%d" % (host, port)
    path = s.path or "/"
    return "%s://%s%s%s%s" % (
        scheme, netloc, path,
        ("?" + s.query) if s.query else "",
        ("#" + s.fragment) if s.fragment else "",
    )


def gate(base_url, location, origin):
    """Resolve a Location against base_url, apply the origin gate, then normalize.

    The raw resolved URL is checked *before* normalization so that a userinfo
    component can never be silently dropped by normalization.

    Returns (ok, reason, normalized_target_or_raw).
    """
    raw = urljoin(base_url, location)
    ok, why = origin_check(raw, origin)
    if not ok:
        return False, why, raw
    return True, "same_origin", normalize(raw)


def origin_check(url, origin):
    """Return (ok, reason). Strict equality on scheme+host+port, no aliases."""
    raw = urlsplit(url)
    if "@" in raw.netloc:
        return False, "userinfo_in_location"
    if raw.scheme.lower() != origin["scheme"]:
        return False, "scheme_mismatch"
    if raw.hostname is None:
        return False, "no_host"
    if raw.hostname != origin["host"]:
        return False, "host_mismatch"
    try:
        port = raw.port
    except ValueError:
        return False, "bad_port"
    if port is None:
        port = 80
    if port != origin["port"]:
        return False, "port_mismatch"
    return True, "same_origin"


def walk(fetch, origin, start_url, jar_id="", max_redirects=3, max_requests=20,
         budget_s=10.0, clock=time.monotonic):
    """Walk one measurement with per-hop origin checks.

    `fetch(url, remaining_seconds, hop_index)` must return a dict:
      {http_status:int, location:str|None, error:None|'timeout'|'transport',
       artifacts:[...]}
    """
    t0 = clock()
    hops = []
    url = start_url
    redirects = 0
    requests = 0
    result = {
        "jar_id": jar_id,
        "origin": "http://%s:%d" % (origin["host"], origin["port"]),
        "start_url": start_url,
        "redirect_hops": hops,
        "final_url": None,
        "http_status": None,
        "status": None,
        "status_reason": None,
        "redirects_followed": 0,
        "requests": 0,
        "rejected_hop": None,
        "max_redirects": max_redirects,
        "max_requests": max_requests,
        "budget_seconds": budget_s,
        "elapsed_seconds": None,
    }

    while True:
        elapsed = clock() - t0
        if elapsed >= budget_s:
            result.update(status="unavailable", status_reason="timeout",
                          elapsed_seconds=round(elapsed, 3))
            return result
        if requests >= max_requests:
            result.update(status="ambiguous",
                          status_reason="request_budget_exceeded",
                          elapsed_seconds=round(elapsed, 3))
            return result
        requests += 1
        result["requests"] = requests
        remaining = budget_s - elapsed
        r = fetch(url, remaining, len(hops))
        hop = {
            "hop": len(hops) + 1,
            "url": url,
            "http_status": r.get("http_status"),
            "location": r.get("location"),
            "error": r.get("error"),
            "artifacts": r.get("artifacts", []),
        }
        hops.append(hop)

        if r.get("error"):
            result.update(status="unavailable", status_reason=r["error"],
                          final_url=url,
                          http_status=r.get("http_status"),
                          elapsed_seconds=round(clock() - t0, 3))
            return result

        code = r.get("http_status")
        if code in REDIRECT_STATUS:
            loc = r.get("location")
            if not loc or not loc.strip():
                result.update(status="ambiguous",
                              status_reason="redirect_without_location",
                              final_url=url, http_status=code,
                              elapsed_seconds=round(clock() - t0, 3))
                return result
            ok, why, target = gate(url, loc, origin)
            if not ok:
                result.update(status="ambiguous",
                              status_reason="redirect_outside_origin",
                              final_url=url, http_status=code,
                              rejected_hop={"resolved_target": target,
                                            "reason": why,
                                            "from_url": url},
                              elapsed_seconds=round(clock() - t0, 3))
                return result
            if redirects >= max_redirects:
                result.update(status="ambiguous",
                              status_reason="redirect_hop_budget_exceeded",
                              final_url=url, http_status=code,
                              rejected_hop={"resolved_target": target,
                                            "reason": "max_redirects",
                                            "from_url": url},
                              elapsed_seconds=round(clock() - t0, 3))
                return result
            redirects += 1
            result["redirects_followed"] = redirects
            url = target
            continue

        if isinstance(code, int) and 300 <= code < 400:
            result.update(status="ambiguous", status_reason="unexpected_3xx",
                          final_url=url, http_status=code,
                          elapsed_seconds=round(clock() - t0, 3))
            return result

        result.update(status="value", status_reason="http_response_received",
                      final_url=url, http_status=code,
                      elapsed_seconds=round(clock() - t0, 3))
        return result


# --------------------------------------------------------------------------
# CLI: real curl, no auto-follow, per-hop headers/body kept on disk.
# --------------------------------------------------------------------------

def curl_fetch_factory(out_dir, jar_path, ua, extra_headers=()):
    def fetch(url, remaining, hop_index):
        base = os.path.join(out_dir, "hop%d" % (hop_index + 1))
        hdr = base + ".headers.txt"
        body = base + ".body.bin"
        argv = [
            "curl", "-sS", "--no-location",
            "--max-time", "%.2f" % max(0.1, remaining),
            "--connect-timeout", "%.2f" % min(5.0, max(0.1, remaining)),
            "-A", ua,
            "-b", jar_path, "-c", jar_path,
            "-D", hdr, "-o", body,
            "-w", "%{http_code}\\t%{content_type}\\t%{size_download}\\t%{url_effective}",
        ]
        for h in extra_headers:
            argv += ["-H", h]
        argv.append(url)
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=remaining + 5)
        arts = []
        for p in (hdr, body):
            if os.path.exists(p):
                arts.append(p)
        out = {
            "http_status": None,
            "location": None,
            "error": None,
            "artifacts": arts,
            "argv": argv,
            "rc": proc.returncode,
            "curl_stdout": proc.stdout.strip(),
            "curl_stderr": proc.stderr.strip(),
        }
        if proc.returncode != 0:
            out["error"] = "timeout" if proc.returncode == 28 else "transport"
            return out
        fields = proc.stdout.strip().split("\t")
        try:
            out["http_status"] = int(fields[0])
        except (ValueError, IndexError):
            out["error"] = "transport"
            return out
        if len(fields) > 1:
            out["content_type"] = fields[1]
        if len(fields) > 2:
            out["size_download"] = fields[2]
        if len(fields) > 3:
            out["url_effective"] = fields[3]
        # Location header(s): take the last one (libcurl reports final value).
        try:
            with open(hdr, "r", encoding="iso-8859-1") as fh:
                for line in fh:
                    if line.lower().startswith("location:"):
                        out["location"] = line.split(":", 1)[1].strip()
        except OSError:
            pass
        return out
    return fetch


def main(argv):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--origin", required=True, help="exact case origin, e.g. http://127.0.0.1:8851")
    ap.add_argument("--url", required=True, help="first request URL (must be inside origin)")
    ap.add_argument("--jar", required=True, help="cookie jar path (fresh per measurement)")
    ap.add_argument("--jar-id", default="")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--result-json", required=True)
    ap.add_argument("--ua", default="rq-c1-arm-s-collector/1.0 (lab; installer UI steps 1-2 only)")
    ap.add_argument("--max-redirects", type=int, default=3)
    ap.add_argument("--max-requests", type=int, default=20)
    ap.add_argument("--budget", type=float, default=10.0)
    a = ap.parse_args(argv)

    os.makedirs(a.out_dir, exist_ok=True)
    origin = make_origin(a.origin)
    ok, why = origin_check(normalize(a.url), origin)
    if not ok:
        print(json.dumps({"status": "ambiguous",
                          "status_reason": "start_url_outside_origin",
                          "detail": why}, indent=2))
        return 2
    if os.path.exists(a.jar):
        os.remove(a.jar)
    fetch = curl_fetch_factory(a.out_dir, a.jar, a.ua)
    res = walk(fetch, origin, normalize(a.url), jar_id=a.jar_id,
               max_redirects=a.max_redirects, max_requests=a.max_requests,
               budget_s=a.budget)
    res["jar_bytes"] = os.path.getsize(a.jar) if os.path.exists(a.jar) else None
    with open(a.result_json, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2)
        fh.write("\n")
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
