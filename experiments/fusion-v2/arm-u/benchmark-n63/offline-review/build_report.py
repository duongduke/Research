#!/usr/bin/env python3
"""Build ``OFFLINE-REVIEW-tool-calls-2026-11-10.md`` from the two extracted JSON
artifacts (``tool-trace-63.json``, ``nuclei-v12-vs-fusion-v2.json``).

READ-ONLY with respect to every trace / config / frozen result: the only files
this script writes are inside ``offline-review/``.

Run:  python3 build_report.py
"""

from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
TRACE = json.loads((HERE / "tool-trace-63.json").read_text(encoding="utf-8"))
NUC = json.loads((HERE / "nuclei-v12-vs-fusion-v2.json").read_text(encoding="utf-8"))
ROWS = TRACE["rows"]
AGG = TRACE["aggregates"]
BY = {r["token"]: r for r in ROWS}

CORE_CVES = {"CVE-2015-3440", "CVE-2017-1001000", "CVE-2019-8942",
             "CVE-2021-29447", "CVE-2022-21661", "CVE-2023-2745"}
PLUGIN_CVES = {"CVE-2019-10692", "CVE-2020-25213", "CVE-2021-24917", "CVE-2023-32243",
               "CVE-2023-3460", "CVE-2023-5798", "CVE-2023-6553", "CVE-2024-10924",
               "CVE-2024-28000"}

#: compact transcription of each template's decisive matcher (from the YAML)
MATCHER_SHORT = {
    "CVE-2018-7600": "and(regex `root:.*:0:0:`, status 200)",
    "CVE-2019-10692": "and(word_all `user_login`,`user_pass`,`user_nicename`; header json; 200)",
    "CVE-2020-25213": "and(word_all `poc.txt`,`added`; header json; 200)",
    "CVE-2021-24917": "and(dsl !contains(lower(location),`wp-login.php`); word header `redirect_to=%2Fwp-admin%2Fsomething&reauth=1`)",
    "CVE-2021-41773": "or(word `CVE-2021-41773-POC`, regex `root:.*:0:0:`)",
    "CVE-2023-23752": 'and(word_all `"links":`,`"attributes":`; header json; 200)',
    "CVE-2023-28121": 'and(word_all `"registered_date":`,`"username":`,`"email":`; header json; 201)',
    "CVE-2023-6553": "readme gate (200 + `Backup Migration`) -> POST backup-heart.php: and(len(body)==0, 200, !contains `Incorrect parameters`)",
    "CVE-2024-10924": "flow: nonce from /wp-login.php -> POST skip_onboarding -> GET /wp-admin/profile.php and(word `Personal Options`; content_type `text/html`)",
    "CVE-2024-28000": "flow http(1) OR (http(2) AND http(3)) — the readme version check short-circuits",
}

MENTION_WPS = {r["token"] for r in ROWS
               if isinstance(r.get("api_mentions"), dict) and r["api_mentions"]["wpscan"] > 0}
MENTION_NUC = {r["token"] for r in ROWS
               if isinstance(r.get("api_mentions"), dict) and r["api_mentions"]["nuclei"] > 0}


def cell_trace(trace: dict, prefix_mentions: set, token: str) -> str:
    """Compact rendering of (contract, candidate, selected, dispatched)."""
    contract = "yes" if trace.get("contract_present") else "–"
    if trace.get("selected"):
        cand, sel, disp = "yes", "yes", "yes"
    elif contract == "yes":
        cand = "yes*" if token in prefix_mentions else "ntd"
        sel, disp = "–", "–"
    elif token in prefix_mentions:
        cand, sel, disp = "mention", "–", "–"
    else:
        cand, sel, disp = "–", "–", "–"
    return f"{contract} / {cand} / {sel} / {disp}"


def table_63() -> str:
    head = ("| token | case_id | GT | v2 verdict | run_status | WPScan "
            "contract / candidate / selected / dispatched | Nuclei "
            "contract / candidate / selected / dispatched |\n"
            "|---|---|---|---|---|---|---|\n")
    out = [head]
    for r in sorted(ROWS, key=lambda x: x["token"]):
        out.append("| `{t}` | `{c}` | {gt} | {p} | {s} | {w} | {n} |\n".format(
            t=r["token"], c=r["case_id"], gt=r["gt"], p=r.get("prediction"),
            s=r.get("run_status"),
            w=cell_trace(r["wpscan_trace"], MENTION_WPS, r["token"]),
            n=cell_trace(r["nuclei_trace"], MENTION_NUC, r["token"]),
        ))
    return "".join(out)


def nuclei_table() -> str:
    head = ("| # | token | case_id | template (type) | decisive matcher (transcribed from the YAML) | "
            "what the matcher proves | Fusion v2 `nuclei_*` contract | in pinned scope | "
            "v2 live verdict | v1 `fusion` |\n|---|---|---|---|---|---|---|---|---|---|\n")
    out = [head]
    for i, row in enumerate(sorted(NUC["rows"], key=lambda x: x["case_id"]), 1):
        contract = row["fusion_v2_nuclei_contract"] or "**none**"
        scope = "yes" if row["in_pinned_tool_scope"] else "no"
        out.append("| {i} | `{t}` | `{c}` | `{tid}` ({ty}) | {mb} | {m} | {ct} | {sc} | {v2} ({st}) | {v1} |\n".format(
            i=i, t=row["token"], c=row["case_id"], tid=row["template_id"],
            ty=row["template_type"], mb=MATCHER_SHORT.get(row["template_id"], "—"),
            m=row["matcher_proves"], ct=contract, sc=scope,
            v2=row["fusion_v2_live_prediction"], st=row["fusion_v2_live_run_status"],
            v1=row["v1_fusion_prediction"]))
    return "".join(out)


TEMPLATE = """# OFFLINE RÀ SOÁT — vì sao WPScan và Nuclei được gọi **0 lần** trong Fusion v2 live N=63 (D-080)

> **Trạng thái:** OFFLINE, READ-ONLY. Không VM/SSH/Docker/git; không sửa trace, config,
> frozen result hay file `context/`. Mọi artifact trong thư mục này được **sinh mới**
> (`offline-review/`). Ngày: 2026-11-10.
>
> **Nguồn dữ liệu (chỉ đọc):**
> - `../fusion-v2-live/runs/<token>/` — 63 thư mục run (`assess-report.json`, `ledger.jsonl`,
>   `ledger-summary.json`, `decisions.json`, `provenance.json`, `manifest.json`,
>   `api-attempts.jsonl`, `raw/`).
> - `../freeze-manifest-n63-2026-11-09.json` — cohort + `tool_scope` + pins.
> - `../../config/evidence-contracts-live.json` (v5 `bf2ddee0…`), `…-nuclei.json`
>   (`27029d9e…`), `…-demo.json` (`3f678384…`), `source-dependencies.json`, `benchmark-eligibility.json`.
> - `../../../runtime/assess.py`, `adapters/demo.py`, `adapters/nuclei.py`,
>   `runtime/coordinator.py`, `skills/coordinator.md`.
> - `../../../../methods/data/nuclei_scan.json` (V10) + `nuclei_scan_v12.json` (V12);
>   `../../baseline/baseline-v1-n65/metrics.json`; `../predictions-n63.json`.

## 0. Cách đọc báo cáo này

Hai artifact máy-đọc được sinh kèm (tái lập bằng 2 script trong thư mục này):

| file | nội dung | sinh bởi |
|---|---|---|
| `tool-trace-63.json` / `.tsv` | bảng 63 dòng × 2 tool × 6 trường (`runner_present`, `contract_present`, `candidate`, `selected`, `dispatched`, `returned`) + ledger task/observation/claim + mention trong `api-attempts.jsonl` | `extract_tool_trace.py` |
| `nuclei-v12-vs-fusion-v2.json` | join 11 ca Nuclei V12 TP với contract inventory + verdict Fusion v2 live | `build_nuclei_coverage.py` |

Thang giá trị dùng trong bảng (không suy diễn):

- `yes` — có bằng chứng trực tiếp trong trace.
- `yes*` — planner **nói tới** check đó trong `why_useful` của `api-attempts.jsonl`
  (tức nó nằm trong `candidate_tasks`), nhưng không được chọn.
- `ntd` (**no-trace-data**) — contract có tồn tại nhưng **danh sách candidate không được
  persist**: `provider/deepseek.py` chỉ lưu `content_redacted` (output của model) + metadata,
  **không lưu request payload**, nên không thể đọc `candidate_tasks[]` từ trace.
- `mention` — planner **nhắc tới WPScan/Nuclei bằng lời** (chính sách) nhưng **không** nêu tên
  check id và **không** có contract cho CVE đó ⇒ prose, không phải candidate task.
- `–` — không thể xảy ra về mặt cấu trúc (không có contract nào map tới CVE đó), hoặc không xảy ra.

---

## 1. Bảng tool-trace 63 ca

Ba trường `runner_present` / `contract_present` lấy từ chính `assess-report.json` của từng run:

- `runner_present` = `tools.enabled` ∧ `tools.<tool>.is_live`. **63/63 ca** có
  `tools.enabled=true`, `tools.wpscan.is_live=true` (`wpscan-subprocess`, 3.8.28),
  `tools.nuclei.is_live=true` (`nuclei-subprocess`, v3.11.1, template `CVE-2021-24917`
  sha `284256…`). Lệnh chạy: `run_all.py:190-197` (`assess … --tools on --allow-native-tools
  --provider deepseek --transport http`).
- `contract_present` = tồn tại check `wpscan_*` / `nuclei_*` **cho đúng CVE đó** trong
  overlay đã nạp. Chỉ `CVE-2021-24917` có: `wpscan_24917_version`
  (`config/evidence-contracts-demo.json:52`, `probe_additions.CVE-2021-24917`) và
  `nuclei_24917` (`config/evidence-contracts-nuclei.json:34`, `probe_additions.CVE-2021-24917`).

@@TABLE@@

### 1.1 Tổng hợp

| chỉ số | WPScan | Nuclei |
|---|---:|---:|
| runner được dựng / cấu hình (`tools.<t>.is_live`) | **@@WP_RUNNER@@/63** | **@@NUC_RUNNER@@/63** |
| `contract_present` (có check cho đúng CVE) | **@@WP_CONTRACT@@/63** | **@@NUC_CONTRACT@@/63** |
| `candidate` = `yes*` (contract có + planner nhắc tới) | **2** (`s7h`, `scm`) | **1** (`s7h`) |
| `candidate` = `mention` (planner chỉ nhắc chính sách; không có contract cho CVE đó) | **4** (`24w`, `8xm`, `amh`, `s8k`) | **0** |
| `candidate` = `ntd` (contract có, planner im lặng) | **0** | **1** (`scm`) |
| `selected` (task trong ledger) | **0/63** | **0/63** |
| `dispatched` (observation với role/tool đó) | **0/63** | **0/63** |
| `returned` (claim/observation do tool sinh) | **0/63** | **0/63** |

**Không có ô `no-trace-data` nào vì thiếu file:** 63/63 run có đủ `assess-report.json`,
`ledger.jsonl`, `decisions.json`, `api-attempts.jsonl` và `raw/` (kiểm bằng `files_present`
trong `tool-trace-63.json`). Chỗ duy nhất trace *không* trả lời được là **danh sách candidate**
(không được persist) — xem §6.1.

Bổ sung (đo được, không suy diễn):

- **100 task** trong toàn bộ ledger của 63 run, **100/100 role = `recon`**; không có task
  `specialist` hay `nuclei` nào. `tool_sequence` của mọi run chỉ chứa check recon
  (`observe_*`, `probe_*`).
- Cờ báo cáo `tools.wpscan.eligibility.eligible` = **true ở 32/63 ca** và
  `tools.wpscan.run_eligible` = **true ở 32/63 ca** — nhưng **không ca nào** dẫn tới dispatch
  (§2).
- Planner **có nhắc** WPScan trong 6 run (`24w`, `8xm`, `amh`, `s7h`, `s8k`, `scm`) và
  nuclei trong 1 run (`s7h`). Ở cả 6 lần nhắc WPScan, lý do là *chọn readme thay vì WPScan*;
  nhưng chỉ `s7h`/`scm` là nơi một `wpscan_*` candidate **có thể** tồn tại — 4 lần còn lại
  (`24w`, `8xm`, `amh`, `s8k`) là prose về chính sách. Ở `s7h`, lý do chọn
  `probe_secret_login_redirect` thay vì `nuclei_24917` được planner viết rõ (§4).
- Phân bố `stop_reason`: `enough-evidence` 17 · `no-allowed-action` 32 · `planner-stop-error` 7 ·
  `relevant-actions-exhausted` 7. `run_status`: `completed` 54 · `partial` 7 · `error` 2.

---

## 2. Vì sao "eligible 32" nhưng contract chỉ có 24917

### 2.1 "32" được sinh ra ở đâu

`cli.py:1759` gọi `runtime/assess.py::wpscan_eligibility(case_view)` và nhét kết quả vào
report; `cli.py:1779` đặt `run_eligible = tools_enabled and eligibility["eligible"]`.
Đây là **trường báo cáo tĩnh**, không phải cổng dispatch:

```python
# runtime/assess.py:100-125
def wpscan_eligibility(case_view):
    tokens = [... case_view["identity_tokens"] ...]
    wp_plugin = is_wordpress_plugin_product(case_view)
    eligible = bool(wp_plugin and tokens)          # <-- chỉ 2 điều kiện metadata
    ...
    return {"eligible": eligible, "reason": reason, "plugin_tokens": tokens,
            "target_assertion": "p_version_observed",
            "check_id": "wpscan_24917_version",    # <-- HARD-CODED cho mọi CVE
            "rule": WPSCAN_DECISION_POLICY["use_wpscan_when"]}
```

và `is_wordpress_plugin_product` (`runtime/assess.py:89-97`):

```python
if "wp plugin" in product or ("wordpress" in product and "plugin" in product):
    return True
return any("wordpress" in item or item.startswith("wpserveur:") for item in cpes)
```

Hệ quả đo được trên 63 ca: **32 ca eligible = 12 ca WordPress *core* + 20 ca WordPress *plugin*.**

| nhóm | CVE | số ca | `check_id` được báo cáo |
|---|---|---:|---|
| WordPress **core** (không phải plugin) | 3440, 1001000, 8942, 29447, 21661, 2745 | 12 | `wpscan_24917_version` |
| WordPress **plugin** | 10692, 25213, 24917, 32243, 3460, 5798, 6553, 10924, 28000 | 20 | `wpscan_24917_version` |
| **tổng** | 15 CVE | **32** | (một id duy nhất) |

12 ca core lọt vào danh sách vì `cpe_vendor_product = ['wordpress:wordpress']` khớp nhánh
`"wordpress" in item` — tức phép thử "plugin product" bao gồm cả core. Với các ca này, một
check *plugin-version* còn sai về mặt ngữ nghĩa. Và cả 32 ca cùng báo `check_id =
wpscan_24917_version`, id chỉ tồn tại cho CVE-2021-24917.

### 2.2 Cổng dispatch thật

Dispatch không đọc `eligibility`. `runtime/coordinator.py::_candidate_tasks` (dòng 375-403)
chỉ sinh task từ `_probe_contracts()`, và `_probe_contracts` chỉ merge `probe_additions` **theo
đúng `cve_id`** (`coordinator.py:222-247`):

```python
per_cve = additions.get(self.cve_id) or {}
```

Trong toàn bộ `config/` chỉ có **một** `wpscan_*` check id và **một** `nuclei_*` check id,
cả hai đều nằm dưới `probe_additions["CVE-2021-24917"]`:

| file | key | dòng |
|---|---|---|
| `config/evidence-contracts-demo.json` | `checks.wpscan_24917_version` | 13 |
| `config/evidence-contracts-demo.json` | `probe_additions.CVE-2021-24917.wpscan_24917_version` | 51-52 |
| `config/evidence-contracts-nuclei.json` | `checks.nuclei_24917` | 14 |
| `config/evidence-contracts-nuclei.json` | `probe_additions.CVE-2021-24917.nuclei_24917` | 33-34 |
| `config/source-dependencies.json` | `check_groups.wpscan_24917_version = same-readme:plugin_readme` | 21 |

(Đã grep toàn bộ `config/*.json`: `wpscan_[a-z0-9_]*` chỉ khớp `wpscan_24917_version` và
`wpscan_version`; `nuclei_[a-z0-9_]*` chỉ khớp `nuclei_24917` và `nuclei_version`.)

⇒ Với **30 ca eligible còn lại** (mọi CVE ≠ 2021-24917), **không tồn tại** một `wpscan_*`
check nào để trở thành candidate. "Eligible 32" là **metadata báo cáo**, còn "candidate" là
**hợp đồng bằng chứng**. Hai con số không cùng một không gian: 32 vs **2**.

### 2.3 Vì sao cả 2 ca 24917 cũng không gọi WPScan

Kể cả khi check tồn tại, `skills/coordinator.md:50-60` (D-075 §6) buộc **readme-first**:
chọn WPScan chỉ khi readme *blocked/404/403/truncated/ambiguous/conflict*. Ở cả `s7h` và
`scm`, readme trả `200` + `Stable tag: 1.9` / `1.9.1` ⇒ WPScan bị loại có chủ đích.
Planner nói rõ trong `api-attempts.jsonl`:

- `s7h` (attempt 1): *"per the D-075 ordering the internal readme probe is preferred over
  passive WPScan while the readme is reachable and parseable"*.
- `scm` (attempt 1): *"WPScan reads the same readme, so it is not an independent source and is
  reserved for blocked/ambiguous readme cases"*.

Điều này khớp với phát hiện D-074 first gate (WPScan passive **không** thấy `wps-hide-login`
vì plugin ẩn, không có asset front-end) và survey WPScan 2026-11-01 (gần như trùng recon).

---

## 3. Nuclei V12 vs phủ của Fusion v2

### 3.1 Số liệu gốc

- `baseline-v1-n65/metrics.json` → `nuclei_only.case_ids.TP` = **11 ca / 10 CVE**
  (precision 1.0, recall 0.3667 trên N=65).
- Lọc sang cohort N=63: **vẫn 11 ca** — hai ca bị loại (`CVE-2021-42013__vuln/__fixed`)
  không nằm trong TP. `predictions-n63.json` cho `nuclei_only` = **11 TP / 0 FP / 52 Unknown**
  (khớp `baselines-n63.md`).
- **Lưu ý về con số "~8":** 8 là số ca **chỉ Nuclei phát hiện** khi so với Fusion v2 live
  (`3 TP chung` + `8 chỉ V12` + `2 chỉ v2`), **không phải** số TP của Nuclei. Số TP thật là 11.
- Tập 8 ca chỉ-V12: `CVE-2018-7600__vuln`, `CVE-2019-10692__vuln`, `CVE-2020-25213__vuln`,
  `CVE-2021-41773__weakened_249`, `CVE-2023-28121__vuln`, `CVE-2023-6553__1_3_7_active`,
  `CVE-2023-6553__1_3_7_inactive`, `CVE-2024-28000__vuln`.
- 2 ca chỉ-v2: `CVE-2017-1001000__vuln`, `CVE-2023-3460__vuln`.

### 3.2 Từng ca TP: template, matcher chứng minh gì, contract Fusion v2 có hay không

@@NUCLEI_TABLE@@

### 3.3 Đọc bảng

- **10/11 ca TP không có bất kỳ `nuclei_*` contract nào trong Fusion v2.** Fusion v2 chỉ
  wired đúng **một** template: `nuclei_24917` (overlay `config/evidence-contracts-nuclei.json`),
  và `tool_scope` của freeze manifest N=63 cũng pin đúng `template: "CVE-2021-24917"`
  (`freeze-manifest-n63-2026-11-09.json` → `tool_scope.nuclei`). 18 template còn lại trong
  `experiments/methods/nuclei/templates/` (dùng cho baseline `nuclei_only` V12) **không được
  chuyển thành contract** — đây là gap *contract coverage*, không phải lỗi planner.
- Ca thứ 11 (`s7h`, 24917) **có** contract nhưng **không được chọn**: planner so sánh trực
  tiếp và chọn `probe_secret_login_redirect` (§4). Kể cả nếu chọn, `s7h` đã `Applicable` nên
  verdict không đổi; `scm` no-match ⇒ `Unknown` (contract one-sided) nên `NA-a` cũng không đổi.
- **Không ca nào trong 7 `planner-stop-error` là Nuclei TP.** 7 ca partial:
  `3mk`(8942, *không có template*), `dnw`+`gc9`(6340, có template, V12 **no-match** 406),
  `gqv`+`mvz`(5798, *không có template*), `kwf`(32243, có template, V12 no-match),
  `qv8`(29447, *không có template*). Vậy "7 partial" và "Nuclei coverage" là hai vấn đề rời nhau.
- Tách 11 ca TP theo trạng thái run:
  - **3 completed + Applicable** (không phải "Unknown do thiếu tool"): `s7h`, `jt4`, `8xm`.
  - **7 completed + Unknown**: `5tm`, `bpv`, `w8p`, `285`, `2sv`, `584`, `amh`.
  - **1 error**: `s8k` (`verifier_provider_error`, DeepSeek HTTP 500).
- **Bằng chứng Nuclei có thể đổi verdict không (theo luật kết luận hiện hành)?** Có, ở 6/7 ca
  completed-Unknown — với điều kiện có contract tương ứng: matcher chạm trực tiếp một điều kiện
  `precondition` trong `paths[].all_of` (`7600`→`p_user_register_ajax_wrapper`,
  `10692`→`p_markers_route_registered`, `25213`→`p_connector_reachable`+`p_upload_writable_no_block`,
  `41773`→`p_diroots_require_all_granted`+`p_file_outside_docroot`, `28121`→
  `p_woocommerce_active`+`p_known_admin_id`, `6553`→`p_plugin_files_present`). **Ngoại lệ:**
  `584` (28000) — matcher chỉ đọc `Stable tag <= 6.3.0.1`, tức **chỉ là B/version**; hai điều
  kiện của path (`p_nopriv_async_handler`, `p_crawler_config_on`) **không** được chứng minh,
  nên bằng chứng đó **không thể** làm `P_i=True`.

---

## 4. Ngữ nghĩa redirect của 24917 — recon vs nuclei

Hai tín hiệu **không** tương đương. Đặt cạnh nhau:

| | recon `probe_secret_login_redirect` (đã chạy) | nuclei `nuclei_24917` (không chạy) |
|---|---|---|
| request | `GET /wp-login.php` (header `no Referer` — note trong mapping) | `GET /wp-admin/options.php` + `Referer: something` |
| `true_when` | `config/evidence-contracts-live.json` → `(?s)HTTP/1\\.[01]\\s+30[12378]\\b.*?^Location:\\s*(?!\\S*/wp-login\\.php)\\S+` | `config/evidence-contracts-nuclei.json` → `HTTP/1.[01] 30[12378] … ^Location: (?![^\\r\\n]*wp-login\\.php)[^\\r\\n]*redirect_to=%2Fwp-admin%2Fsomething&reauth=1` |
| điều kiện thực chất | **3xx và Location KHÔNG trỏ `/wp-login.php`** — bất kỳ đích nào | 3xx, Location không trỏ `/wp-login.php` **VÀ** header chứa đúng chuỗi slug bí mật `redirect_to=%2Fwp-admin%2Fsomething&reauth=1` |
| quan sát thật (s7h, vuln) | `HTTP/1.1 301 Moved Permanently` · `Location: http://case-s7h.lab.test:18080/-/-/-/-/-/-/-/-/-/-/` (`runs/s7h/raw/*/probe_secret_login_redirect-0.txt`) | V12 (D-050, fixture khác): `Location: http://127.0.0.1:8830/?rqsecret&redirect_to=%2Fwp-admin%2Fsomething&reauth=1` |
| chứng minh được | **login mặc định đã bị ẩn** (không còn form `/wp-login.php`) | **lộ slug đăng nhập bí mật** trong `Location` |
| claim | `p_secret_login_configured = True` (accepted, `claim-0664659ce74c206f6221`) | `p_secret_login_configured` (nếu match) |

Kết luận cho §4:

1. Tín hiệu recon **chỉ** chứng minh login mặc định bị ẩn. Nó **không** độc lập chứng minh cùng
   một disclosure như template Nuclei: Location quan sát được là đích decoy `/-/-/…`, **không
   chứa** slug. Theo đúng câu chữ của contract, `true_when` recon chỉ đòi "3xx ra khỏi
   `/wp-login.php`", nên một redirect về bất kỳ đâu (kể cả `/-/-/`) đều đủ.
2. Vì vậy verdict `Applicable` của `s7h` dựa trên **một tín hiệu yếu hơn** tín hiệu mà template
   Nuclei sẽ cấp. Đây là chỗ *cần* ghi nhận khi diễn giải, không phải để sửa verdict.
3. `scm` (fixed) **không có** observation redirect nào: run chỉ chạy `observe_plugin_readme_version`
   (`tool_sequence = ['observe_plugin_readme_version']`), `B=False` từ `Stable tag: 1.9.1` ⇒
   `NA-a`. Nên ở `scm` không có "hai tín hiệu" để so — chỉ có version.
4. Nuclei ở `s7h` **không thể** cải thiện verdict (đã `Applicable`); ở `scm` no-match ⇒ `Unknown`
   (one-sided) nên **không thể** đổi `NA-a`. Tức là ngay cả khi nối đúng template 24917, tool
   không tạo ra delta nào trên cặp này.

---

## 5. Nguyên nhân gốc của "0 tool call" (3 nguyên nhân, tách bạch)

### RC-1 — Contract coverage: chỉ **1/30 CVE** của cohort có `wpscan_*`/`nuclei_*` check (nguyên nhân chính, 61/63 ca)

Overlay tool chỉ khai báo `probe_additions` cho **đúng một** CVE. `coordinator._probe_additions`
tra theo `self.cve_id`, nên 61/63 ca **không có** candidate tool nào để planner chọn — bất kể
`eligibility` báo gì.

- Bằng chứng: `config/evidence-contracts-demo.json:50-52`, `config/evidence-contracts-nuclei.json:32-34`,
  `runtime/coordinator.py:222-247`; đo được `contract_present` = **2/63** cho mỗi tool
  (`tool-trace-63.json` → `aggregates`).
- Hệ quả Nuclei: 10/11 ca V12 TP có template trong `experiments/methods/nuclei/templates/`
  nhưng **không** có contract trong Fusion v2 (§3.3).

### RC-2 — Planner choice: kể cả khi có contract, readme-first loại WPScan; recon-probe thắng nuclei (2/63 ca)

Ở đúng 2 ca có contract, planner chọn kênh recon. Với WPScan, đây là **hành vi đúng theo
luật đã chốt** (D-075 §6, `skills/coordinator.md:50-60`), không phải lỗi. Với nuclei, planner
lập luận rằng matcher nuclei **hẹp hơn** và no-match chỉ ra `Unknown`, nên recon là kênh tốt
hơn cho cùng assertion.

- Bằng chứng: `runs/s7h/api-attempts.jsonl` attempt 1 (2 plan: readme → `probe_secret_login_redirect`,
  `why_useful` nêu rõ *"The alternative (nuclei_24917) tests a narrower, CVE-specific
  redirect_to/reauth pattern whose non-match is only Unknown under a one-sided contract, so it
  is the weaker channel"*); `runs/scm/api-attempts.jsonl` attempt 1 (*"WPScan reads the same
  readme … reserved for blocked/ambiguous readme cases"*).
- Điều này khớp RC-1: nếu 24917 là CVE duy nhất được nối, thì tool không bao giờ có cơ hội
  tạo delta (verdict đã xác định bằng recon).

### RC-3 — Tool scope bị pin vào đúng 1 template (nguyên nhân thể chế, không phải kỹ thuật)

`tool_scope.nuclei.template = "CVE-2021-24917"` và `tool_scope.wpscan.mode = "passive"` được
freeze trước khi chạy (D-074/D-079/D-080). Ngay cả khi RC-1 được sửa (thêm contract), phạm vi
đã freeze vẫn chỉ cho phép template 24917 + WPScan passive, nên 18 template còn lại và mọi
hồ sơ WPScan aggressive vẫn ngoài quyền.

- Bằng chứng: `freeze-manifest-n63-2026-11-09.json` → `tool_scope.nuclei`
  (`template`, `template_sha256 284256…`, `binary_sha256 c49588…`, `flags`),
  `tool_scope.wpscan` (`mode: passive`, `flags`); D-074 "Initial tool profile after the native
  rehearsal"; D-079 §2 (skill sync, tools enabled).

### Hai nguyên nhân **không** phải nguyên nhân (đã kiểm, loại trừ)

- **Không phải tool bị tắt:** 63/63 report `tools.enabled=true`, `wpscan.is_live=true`,
  `nuclei.is_live=true`; `policy.tool_flags = ["FUSION_V2_ENABLE_NUCLEI","FUSION_V2_ENABLE_DEMO"]`.
- **Không phải lỗi API/provider:** `api-attempts.jsonl` của cả 63 run không có lỗi nào liên
  quan tool; 2 lỗi `error` (`b5n`, `s8k`) là DeepSeek HTTP 500 ở claim/verifier, không liên
  quan dispatch tool.

---

## 6. Chỗ trace **thiếu dữ liệu** để kết luận (giữ nguyên, không suy diễn)

1. **Danh sách candidate không được persist.** `provider/deepseek.py` lưu
   `content_redacted`/`response_snippet`/metadata nhưng **không** lưu request payload, nên
   `candidate_tasks[]` gửi cho coordinator **không** đọc được từ bundle. Vì vậy cột `candidate`
   chỉ đạt mức: `yes*` khi planner nhắc tên check, `ntd` khi contract có mà planner im lặng
   (duy nhất `scm` × nuclei), `–` khi không thể có contract. **Không** có cách nào từ trace
   hiện tại để chứng minh "check X đã nằm trong candidate list ở 30 ca eligible còn lại" —
   và cũng không cần: không có contract thì không thể có candidate.
2. **Không có `tools/` output của WPScan/Nuclei trong bất kỳ run nào** — đúng với việc 0 dispatch,
   nhưng nghĩa là ta không có capture "tool chạy nhưng im lặng" để đối chiếu; chỉ có capture
   standalone từ `native-24917-2026-11-06/` và V12.
3. **`assess-report.json` không liệt kê danh sách check đã nạp.** Chỉ có metadata overlay
   (`contracts.demo_overlay.n_checks=1`, `contracts.nuclei_overlay.n_checks=1`,
   `contracts.merged_n_checks=15`). Suy ra "cả 63 run đều nạp overlay" là từ metadata này +
   `tools.enabled`, không phải từ danh sách check.
4. **`stop_reason` không phân biệt được "không có candidate" với "có candidate nhưng planner
   chọn dừng".** `no-allowed-action` (32 ca) được sinh bởi
   `_stop_reason_for_exhaustion` khi có điều kiện thiếu probe; nó **không** nói gì về tool.
   Muốn tách, cần log `candidate_tasks[]` (khuyến nghị: persist request payload đã redact).
5. **Không có run nào của WPScan/Nuclei trên chính cohort N=63.** Mọi so sánh "Nuclei V12 vs
   Fusion v2 live" trong §3 là so **hai cấu hình khác nhau** (V12 = direct loopback trên
   fixture gốc; v2 live = hostname ingress trên clone), đúng như `freeze-manifest-n63`
   `access_path_detail.difference_vs_d069` đã ghi.

---

## 7. Tóm tắt một dòng

**"0 tool call" không phải vì tool bị tắt hay lỗi, mà vì (RC-1) overlay chỉ khai báo
`wpscan_24917_version` + `nuclei_24917` cho đúng một CVE — 61/63 ca không có candidate nào;
(RC-2) ở 2 ca còn lại planner chọn kênh recon theo đúng luật readme-first/D-075; (RC-3) phạm vi
tool đã freeze chỉ cho phép đúng template 24917 + WPScan passive. Cờ "eligible 32" là trường
báo cáo tĩnh (`wpscan_eligibility`, `check_id` hard-code `wpscan_24917_version`), không phải
cổng dispatch, và 12/32 ca đó thực ra là WordPress *core*.**
"""


def main():
    md = TEMPLATE
    for key, value in (
        ("@@TABLE@@", table_63()),
        ("@@NUCLEI_TABLE@@", nuclei_table()),
        ("@@WP_RUNNER@@", AGG["wpscan_runner_present"]),
        ("@@NUC_RUNNER@@", AGG["nuclei_runner_present"]),
        ("@@WP_CONTRACT@@", AGG["wpscan_contract_present"]),
        ("@@NUC_CONTRACT@@", AGG["nuclei_contract_present"]),
        ("@@WP_CAND@@", len(MENTION_WPS)),
        ("@@NUC_CAND@@", len(MENTION_NUC)),
    ):
        md = md.replace(key, str(value))
    (HERE / "OFFLINE-REVIEW-tool-calls-2026-11-10.md").write_text(md, encoding="utf-8")
    print("wrote OFFLINE-REVIEW-tool-calls-2026-11-10.md", len(md), "chars")


if __name__ == "__main__":
    main()
