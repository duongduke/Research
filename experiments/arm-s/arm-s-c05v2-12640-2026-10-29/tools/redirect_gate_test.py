#!/usr/bin/env python3
"""Offline unit tests for tools/redirect_gate.py (recipe v2 §5.5).

No network, no lab. Must pass before any lab HTTP measurement (§5.5: "Chỉ sau
khi test này pass mới được thu rộng").

Run: python3 tools/redirect_gate_test.py   (exit 0 = all pass)
"""

import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("rg", os.path.join(HERE, "redirect_gate.py"))
rg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rg)

PASS = []
FAIL = []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append("%s %s" % (name, detail))


class FakeClock:
    def __init__(self, step=0.0):
        self.t = 0.0
        self.step = step

    def __call__(self):
        self.t += self.step
        return self.t


def fetch_seq(seq):
    """seq: list of dicts returned in order; the last one repeats."""
    state = {"i": 0}

    def fetch(url, remaining, hop):
        item = seq[min(state["i"], len(seq) - 1)]
        state["i"] += 1
        item = dict(item)
        item["seen_url"] = url
        state.setdefault("seen", []).append((url, remaining))
        return item
    fetch.state = state
    return fetch


ORIGIN = rg.make_origin("http://127.0.0.1:8851")
START = "http://127.0.0.1:8851/installer/"

# --- 1. resolver / origin-check table (§5.5) -------------------------------
cases = [
    ("./?_step=1", True, "relative same-origin"),
    ("http://127.0.0.1:8851/installer/?_step=1", True, "absolute same-origin"),
    ("http://127.0.0.1:8852/installer/?_step=1", False, "other port"),
    ("https://127.0.0.1:8851/installer/?_step=1", False, "other scheme"),
    ("http://evil.example/x", False, "other host"),
    ("//evil.example/x", False, "scheme-relative other host"),
    ("http://user:pw@127.0.0.1:8851/x", False, "userinfo"),
    ("http://127.0.0.1.:8851/x", False, "trailing-dot host"),
    ("http://localhost:8851/x", False, "localhost alias"),
    ("http://127.0.0.1:8851@evil.example/x", False, "userinfo trick"),
]
for loc, expect_ok, label in cases:
    ok, why, target = rg.gate(START, loc, ORIGIN)
    check("resolver[%s]" % label, ok == expect_ok, "(target=%s ok=%s why=%s)" % (target, ok, why))

# normalize drops default port and lowercases
check("normalize[default port]", rg.normalize("HTTP://127.0.0.1:80/Installer/") ==
      "http://127.0.0.1/Installer/", rg.normalize("HTTP://127.0.0.1:80/Installer/"))

# --- 2. local 302 -> same-origin 200 => follow once -----------------------
f = fetch_seq([
    {"http_status": 302, "location": "./?_step=1", "error": None},
    {"http_status": 200, "location": None, "error": None},
])
r = rg.walk(f, ORIGIN, START, jar_id="j1", clock=FakeClock())
check("302 same-origin followed",
      r["status"] == "value" and r["http_status"] == 200 and
      r["redirects_followed"] == 1 and
      r["final_url"] == "http://127.0.0.1:8851/installer/?_step=1",
      json_dump := str(r["final_url"]))

# --- 3. off-origin redirect: stop BEFORE next request ---------------------
f = fetch_seq([{"http_status": 302, "location": "http://evil.example/x", "error": None}])
r = rg.walk(f, ORIGIN, START, clock=FakeClock())
check("off-origin stopped",
      r["status"] == "ambiguous" and r["status_reason"] == "redirect_outside_origin"
      and r["requests"] == 1,
      "(requests=%s)" % r["requests"])

# --- 4. redirect to other port of same host = outside --------------------
f = fetch_seq([{"http_status": 302, "location": "http://127.0.0.1:8852/", "error": None}])
r = rg.walk(f, ORIGIN, START, clock=FakeClock())
check("other-port stopped",
      r["status"] == "ambiguous" and r["status_reason"] == "redirect_outside_origin" and
      r["requests"] == 1)

# --- 5. redirect without Location ---------------------------------------
f = fetch_seq([{"http_status": 302, "location": "", "error": None}])
r = rg.walk(f, ORIGIN, START, clock=FakeClock())
check("no-location ambiguous",
      r["status"] == "ambiguous" and r["status_reason"] == "redirect_without_location" and
      r["requests"] == 1)

# --- 6. four consecutive same-origin redirects => hop budget ambiguous ---
f = fetch_seq([{"http_status": 302, "location": "/installer/?_step=1", "error": None}])
r = rg.walk(f, ORIGIN, START, max_redirects=3, clock=FakeClock())
check("4-hop budget",
      r["status"] == "ambiguous" and r["status_reason"] == "redirect_hop_budget_exceeded" and
      r["requests"] == 4 and r["redirects_followed"] == 3,
      "(requests=%s redirects=%s)" % (r["requests"], r["redirects_followed"]))

# --- 7. timeout / transport => unavailable (not ambiguous) --------------
f = fetch_seq([{"http_status": None, "location": None, "error": "timeout"}])
r = rg.walk(f, ORIGIN, START, clock=FakeClock())
check("timeout unavailable", r["status"] == "unavailable" and r["status_reason"] == "timeout")
f = fetch_seq([{"http_status": None, "location": None, "error": "transport"}])
r = rg.walk(f, ORIGIN, START, clock=FakeClock())
check("transport unavailable", r["status"] == "unavailable" and r["status_reason"] == "transport")

# --- 8. cumulative budget: clock advances past 10 s -> timeout ---------
f = fetch_seq([{"http_status": 200, "location": None, "error": None}])
r = rg.walk(f, ORIGIN, START, clock=FakeClock(step=11.0))
check("cumulative budget", r["status"] == "unavailable" and r["status_reason"] == "timeout")

# --- 9. request budget respected ---------------------------------------
f = fetch_seq([{"http_status": 302, "location": "/installer/?_step=1", "error": None}])
r = rg.walk(f, ORIGIN, START, max_redirects=10, max_requests=2, clock=FakeClock())
check("request budget", r["status"] == "ambiguous" and
      r["status_reason"] == "request_budget_exceeded" and r["requests"] == 2)

# --- 10. plain 200 inside origin => value --------------------------------
f = fetch_seq([{"http_status": 200, "location": None, "error": None}])
r = rg.walk(f, ORIGIN, "http://127.0.0.1:8851/installer/?_step=2", clock=FakeClock())
check("200 value", r["status"] == "value" and r["http_status"] == 200 and r["requests"] == 1)

# --- 11. 3xx without followable code (e.g. 304) => ambiguous ------------
f = fetch_seq([{"http_status": 304, "location": None, "error": None}])
r = rg.walk(f, ORIGIN, START, clock=FakeClock())
check("304 ambiguous", r["status"] == "ambiguous" and r["status_reason"] == "unexpected_3xx")

# --- 12. origin check happens before request: seen urls contain no off-origin
f = fetch_seq([
    {"http_status": 302, "location": "/installer/?_step=1", "error": None},
    {"http_status": 302, "location": "http://evil.example/", "error": None},
])
r = rg.walk(f, ORIGIN, START, clock=FakeClock())
seen = [u for (u, _) in f.state["seen"]]
check("no off-origin request sent",
      all(u.startswith("http://127.0.0.1:8851/") for u in seen) and len(seen) == 2,
      str(seen))

print("PASS: %d" % len(PASS))
for line in PASS:
    print("  ok  " + line)
if FAIL:
    print("FAIL: %d" % len(FAIL))
    for line in FAIL:
        print("  FAIL " + line)
    sys.exit(1)
print("ALL OFFLINE REDIRECT-GATE TESTS PASSED")
