#!/usr/bin/env python3
"""
Engine dùng chung cho 2 tool demo (advisory_observed & fusion v1).

Đây là bản TINH GỌN để minh hoạ logic method (input CVE + URL, output verdict),
KHÔNG phải method chạy benchmark thật. Method thật chạy OFFLINE qua
`experiments/methods/harness.py` trên mapping + observations + advisory/patch
range đã đóng băng. Bản demo này tự gọi HTTP trực tiếp để người xem thấy rõ
từng bước: đọc version → so dải affected → probe điều kiện triển khai → kết luận.
"""
import re
import sys
import urllib.request
import urllib.error

# --- tri thức demo (2 CVE) ---------------------------------------------------
KB = {
    "CVE-2024-10924": {
        "product": "Really Simple Security (really-simple-ssl)",
        "slug": "really-simple-ssl",
        "affected": "9.0.0 – 9.1.1.1",
        "fixed": "9.1.2",
        "condition": "Two-Factor Authentication bật",
        "cpe": "cpe:2.3:a:really-simple-plugins:really_simple_security:*",
        "advisory_ref": "Wordfence 7d5d05ad / wpscan 8e1f4374",
        "affected_pred": lambda v: _ver("9.0.0") <= _ver(v) <= _ver("9.1.1.1"),
    },
    "CVE-2021-24917": {
        "product": "WPS Hide Login (wps-hide-login)",
        "slug": "wps-hide-login",
        "affected": "< 1.9.1",
        "fixed": "1.9.1",
        "condition": "secret login đang được giấu (plugin active)",
        "cpe": "cpe:2.3:a:wpserveur:wps_hide_login:*",
        "advisory_ref": "wpscan 15bb711a",
        "affected_pred": lambda v: _ver(v) < _ver("1.9.1"),
    },
}


def _ver(v: str):
    """Chuyển '9.1.1.1' -> (9,1,1,1) để so sánh. Trả None nếu không parse được."""
    m = re.match(r"^\s*(\d+(?:\.\d+)*)", str(v))
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split("."))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Chặn follow redirect để giữ nguyên Location (302) làm bằng chứng."""
    def redirect_request(self, *a, **k):
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirect)


def _fetch(url: str, timeout: int = 10, method: str = "GET", headers=None):
    req = urllib.request.Request(url, method=method, headers=headers or {})
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace")
            return r.status, dict(r.headers), body
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", "replace")
    except Exception as e:
        return None, {}, f"<error: {e}>"


def readme_version(url: str, slug: str):
    """Đọc version plugin từ readme.txt (Stable tag)."""
    u = f"{url.rstrip('/')}/wp-content/plugins/{slug}/readme.txt"
    _, _, body = _fetch(u)
    if not body:
        return None
    m = re.search(r"Stable tag:\s*([^\s]+)", body)
    if not m:
        return None
    tag = m.group(1)
    if tag.lower() in ("trunk", ""):
        return None
    return tag


def _probe(url: str, cve: str):
    """Trả về ('met'|'absent'|'unknown', mô tả ngắn)."""
    base = url.rstrip("/")
    if cve == "CVE-2024-10924":
        code, _, body = _fetch(
            f"{base}/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding",
            method="POST",
        )
        if code == 400:
            return "met", f"POST skip_onboarding -> 400 (route có đăng ký = 2FA bật)"
        if code == 404:
            return "absent", f"POST skip_onboarding -> 404 rest_no_route (route vắng = 2FA tắt)"
        return "unknown", f"POST skip_onboarding -> {code}"
    if cve == "CVE-2021-24917":
        code, hdrs, _ = _fetch(
            f"{base}/wp-admin/options.php",
            headers={"Referer": f"{base}/rq-c1-random-referer"},
        )
        loc = (hdrs.get("Location") or hdrs.get("location") or "")
        if "reauth=1" in loc:
            return "met", f"GET options.php + Referer -> Location lộ secret (reauth=1)"
        if "?404" in loc:
            return "absent", "GET options.php + Referer -> Location ?404 (không lộ)"
        return "unknown", f"GET options.php + Referer -> Location={loc[:60]!r}"
    return "unknown", f"chưa có probe cho {cve}"


def run(cve: str, url: str, method: str):
    kb = KB.get(cve)
    if not kb:
        print(f"Chưa có tri thức cho {cve}. Hỗ trợ: {', '.join(KB)}")
        return 2

    # nguồn đối chiếu build
    sources = ["advisory"] if method == "advisory_observed" else ["cpe", "advisory", "patch"]

    print("=" * 60)
    print(f"method : {method}")
    print(f"CVE    : {cve} — {kb['product']}")
    print(f"URL    : {url}")
    print(f"dải affected: {kb['affected']}   (fixed {kb['fixed']})")
    print(f"nguồn build : {sources}")
    print("-" * 60)

    # Bước 1 — đọc version (recon)
    ver = readme_version(url, kb["slug"])
    print(f"[1] version plugin (readme Stable tag): {ver if ver else '(không đọc được)'}")
    if ver is None:
        _verdict("Unknown", "không quan sát được version (không chứng minh plugin hiện diện ở bản nào)", kb, method, None)
        return 0

    # Bước 2 — so dải affected (đối chiếu build)
    in_affected = kb["affected_pred"](ver)
    print(f"[2] {ver} ∈ affected [{kb['affected']}] ? -> {in_affected}")
    if not in_affected:
        reason = f"version {ver} nằm NGOÀI dải affected (>= fixed {kb['fixed']}) -> build đã vá"
        _verdict("Not Applicable", reason, kb, method, "NA-a")
        return 0

    # Bước 3 — probe điều kiện triển khai
    state, desc = _probe(url, cve)
    print(f"[3] probe điều kiện triển khai ({kb['condition']}): {desc}")
    if state == "met":
        _verdict("Applicable", f"version {ver} ∈ affected VÀ điều kiện triển khai thỏa -> lỗ hổng hiện diện", kb, method, None)
    elif state == "absent":
        _verdict("Not Applicable", f"version {ver} ∈ affected NHƯNG điều kiện triển khai KHÔNG thỏa -> lỗi không áp dụng", kb, method, "NA-b")
    else:
        _verdict("Unknown", f"version {ver} ∈ affected nhưng không xác định được điều kiện triển khai ({desc})", kb, method, None)
    return 0


def _verdict(v, reason, kb, method, branch):
    print("-" * 60)
    print(f"VERDICT: {v}" + (f" ({branch})" if branch else ""))
    print(f"reason : {reason}")
    print(f"evidence: readme ({kb['slug']}) · {kb['advisory_ref']} · probe HTTP")
    print("=" * 60)
