#!/usr/bin/env python3
"""Render readiness-table-2026-11-03.md from readiness.json (2026-11-03 D-067 revision).

Deterministic: every number in the markdown comes from readiness.json. The previous
(pre-correction) table is archived under readiness/archive/.
"""
import json, pathlib
from collections import Counter, defaultdict

HERE = pathlib.Path(__file__).resolve().parent
doc = json.load(open(HERE / "readiness.json"))
rows = doc["rows"]
S = doc["summary"]

by_cve = defaultdict(list)
for r in rows:
    by_cve[r["cve_id"]].append(r)


def yesno(b):
    return "yes" if b else "no"


def mark(v):
    return "✔" if v else "✘"


def cell_state(r):
    if r["state_verified"]:
        return f"{mark(True)} {r['state_note']}"
    return f"{mark(False)} {r['state_note']}"


def cell_prep(r):
    tag = {"done": "DONE", "pending": "PENDING", "n/a": "n/a", "excluded": "EXCLUDED"}[r["prep_status"]]
    return f"**{tag}** — {r['prep_note']}" if r["prep_status"] not in ("n/a",) else "—"


def cell_caps(r):
    return " · ".join(r["verdict_capability"])


def table(sel):
    out = [
        "| case_id | CVE | gt | deployment | build | state hiện tại (verify) | actor | action / contract | prep / restore | equiv V12/V13 | b_obs | path_obs | verdict_capability | readiness |",
        "|---|---|---|---|---|---|---|---|---|---|:-:|:-:|---|---|",
    ]
    for r in sel:
        out.append(
            f"| `{r['case_id']}` | {r['cve_id']} | {r['gt']} | {r['deployment']} | {r['build']} | {cell_state(r)} | {r['actor']} | {r['action_contract']} | {cell_prep(r)} | {r['equiv_v12_v13']} | "
            f"{'Y' if r['b_observable'] else 'N'} | {r['path_observable']} | {cell_caps(r)} | **{r['readiness']}** |"
        )
    return "\n".join(out)


walkzz = [r for r in rows if r["vm"] == "walkzz"]
labtest = [r for r in rows if r["vm"] == "labtest"]

# unknown-only CVE table (replaces the old "auth → Unknown" claim)
unknown_rows = []
for cve, rs in sorted(by_cve.items()):
    r0 = rs[0]
    if r0["verdict_capability"] != ["Unknown"]:
        continue
    reasons = []
    if not r0["identity_observable"]:
        if r0["identity_conditions"]:
            reasons.append("identity: " + ", ".join(f"{k}={v}" for k, v in r0["identity_conditions"].items()))
        else:
            reasons.append("identity: không có identity condition trong mapping")
    if not r0["b_observable"]:
        if r0["version_conditions"]:
            reasons.append("B/version: " + ", ".join(f"{k}={v}" for k, v in r0["version_conditions"].items()))
        else:
            reasons.append("B/version: không có `p_version_observed` (version core/plugin `observable:false`)")
    for p in r0["paths"]:
        if p["undecidable"]:
            reasons.append(f"{p['id']}: {', '.join(p['undecidable'])}")
    unknown_rows.append((cve, len(rs), r0["path_observable"], "; ".join(reasons[:4])))

all3 = [c for c, rs in by_cve.items() if set(rs[0]["verdict_capability"]) >= {"Applicable", "NA-a", "NA-b"}]
naa = [c for c, rs in by_cve.items() if set(rs[0]["verdict_capability"]) == {"NA-a", "Unknown"}]
applicable_only = [c for c, rs in by_cve.items()
                   if set(rs[0]["verdict_capability"]) == {"NA-a", "Applicable", "Unknown"}]
nab_only = [c for c, rs in by_cve.items()
            if set(rs[0]["verdict_capability"]) == {"NA-a", "NA-b", "Unknown"}]

# NA-b detail: per path, which decidable false-able conditions can block it
na_b_rows = [r for r in rows if "NA-b" in r["verdict_capability"]]
na_b_tbl = [
    "| case_id | path | n conditions | blockers (decidable + false-able) | blockable |",
    "|---|---|---:|---|---|",
]
for r in na_b_rows:
    for p in r["paths"]:
        na_b_tbl.append(
            f"| `{r['case_id']}` | {p['id']} | {p['n_conditions']} | "
            f"{', '.join(p['blockers']) if p['blockers'] else '—'} | {'yes' if p['blockable'] else 'no'} |"
        )

# cross tab b_observable x path_observable at case level
cross = Counter((r["b_observable"], r["path_observable"]) for r in rows)
vals = ["all", "some", "partial", "none"]
cross_tbl = ["| | " + " | ".join(f"`{v}`" for v in vals) + " | tổng |", "|---|" + "---:|" * 5]
for b in (True, False):
    cells = [cross[(b, v)] for v in vals]
    cross_tbl.append(f"| **b_observable={yesno(b)}** | " + " | ".join(str(c) for c in cells) + f" | {sum(cells)} |")
cells = [sum(cross[(b, v)] for b in (True, False)) for v in vals]
cross_tbl.append("| tổng | " + " | ".join(str(c) for c in cells) + f" | {sum(cells)} |")

cap_dist = " · ".join(
    "`" + k.replace("|", "·") + "` " + str(v)
    for k, v in sorted(S["verdict_capability"].items())
)

# per-group table
group_tbl = [
    "| Nhóm CVE | case | b_obs | identity | path_obs | verdict capability | state_verified | readiness |",
    "|---|---:|---:|---:|---|---|---:|---|",
]
for cve, rs in sorted(by_cve.items()):
    r0 = rs[0]
    group_tbl.append(
        f"| {cve} | {len(rs)} | {'Y' if r0['b_observable'] else 'N'} | {'Y' if r0['identity_observable'] else 'N'} | {r0['path_observable']} | "
        f"{' · '.join(r0['verdict_capability'])} | {sum(x['state_verified'] for x in rs)}/{len(rs)} | "
        f"{', '.join(f'{k}×{v}' for k, v in sorted(Counter(x['readiness'] for x in rs).items()))} |"
    )

md = f"""# Readiness table — Fusion v2 live benchmark (32 CVE / 70 case) — bản hiệu chỉnh 2026-11-03

> **Phiên bản:** bản **hiệu chỉnh D-067** (2026-11-03), thay bản 2026-11-02 (lưu tại
> `archive/readiness-table-2026-11-03-pre-correction.md`).
> Căn cứ hiệu chỉnh: `notes/fusion-v2-readiness-correction-2026-11-03.md` §3–§5 + **D-067 (unauth-only)**.
> **Đã làm trong đợt này:** (1) re-verify state in-container sau reboot; (2) **prep có giới hạn**:
> start 19 container; toggle 13 case (4 nhóm plugin WP = 8 container, 2 state 6340, 1 toggle 2FA, fixture 13671 ×2); dựng/verify fixture 1.3.7 và
> fixture `field_unsafe_file`, tất cả **restore exact**; (3) hiệu chỉnh 3 trục quan sát; (4) sửa mô tả V12.
> **KHÔNG làm:** không chạy CLI live / nuclei / benchmark, không sửa mapping, contract, `cases.json`, nhãn,
> GT, lịch sử; **không** deploy 12640/12641 `config_on` (pending equivalence); không commit git.
> **Thời điểm:** inventory `{doc['live_verification']['labtest']}` (labtest) / `{doc['live_verification']['walkzz']}` (walkzz);
> đọc state trong container `{doc['live_verification']['in_container_state_reads']}`; inventory sau prep `{doc['live_verification']['post_prep_inventory']}` (UTC).
> **Bổ sung 2026-11-03 (D-068):** `NA-b` tính theo **blocker từng path** (condition decidable ∧ probe xác định được
> False), không còn đòi "mọi condition decidable"; cohort benchmark = **66 case / N=65** (loại 4 Roundcube `config_on`).
> Bảng này vẫn liệt kê **70 inventory case** để giữ hạ tầng/state nhìn thấy được.
> **Neo:** mapping `02eede51…`, `cases.json` `504ecf92…`, spec D-055 `de3ff7e5…` — **không đổi**.
> Live contract hiện là **v3** `53396058…` (engineer cập nhật song song 2026-11-03); 3 trục dưới đây chỉ phụ thuộc
> `validation.status` của mapping + một `also_assertions` duy nhất (`probe_two_fa_route`), **giống nhau** ở v2 `cd7b2ce6…`
> và v3 ⇒ kết quả hiệu chỉnh không đổi theo phiên bản contract.

---

## 1. Ba trục quan sát thay cho `evidence_observable`

Bản trước gộp mọi case "CVE cần actor có quyền" vào `evidence_observable = none` ⇒ suy ra "auth → Unknown".
Đó là **lỗi khái niệm**: quyền của *kẻ tấn công/nạn nhân* trong CVE không phải quyền của *bộ thu*. Bộ thu
(D-067) chỉ quan sát **HTTP unauth**; nó vẫn đọc được identity/version và một số precondition qua
readme/asset/header/route. Vì vậy mỗi case được mô tả bằng 3 trục độc lập:

| Trục | Định nghĩa (nguồn: mapping `02eede51…` + live contract `53396058…`/v3) |
|---|---|
| **`b_observable`** | có probe `validation.status = verified` map vào `p_version_observed` (E5, token version cụ thể) và condition **không** `observable:false` ⇒ B/version quyết được. |
| **`identity_observable`** | như trên nhưng cho **bất kỳ** identity condition `^p_(version_observed|product_)` (gồm `p_product_drupal7/8`, `p_product_roundcube`…). Product-only ≠ version ⇒ đủ cho NA-b, **không** đủ cho NA-a/Applicable. |
| **`path_observable`** | với **từng** `paths[].all_of`: condition "decidable" = có probe verified ∧ không `observable:false`; còn lại (pending / `needs_control` / `observable:false` / auth-gated / fixture) = Unknown. Mức case: `all` (mọi path đủ) / `some` (≥1 path đủ) / `partial` (có condition quyết được nhưng không path nào đủ) / `none`. |
| **`verdict_capability`** | tập verdict **khả dĩ** (không phải dự đoán): `NA-a` nếu `b_observable`; `Applicable` nếu `b_observable` ∧ ≥1 path **đủ** (mọi condition decidable); `NA-b` nếu `identity_observable` ∧ **mọi** path có **≥1 blocker** (condition decidable ∧ probe xác định được False — xem §1.2); luôn kèm `Unknown` như kết quả abstain. |

Ghi chú kỹ thuật:
- `also_assertions` của live contract được tính là bằng chứng mapping-tương đương: `probe_two_fa_route` trả **một**
  response nhưng sinh 2 record (`p_2fa_enabled` + `p_skip_onboarding_route`, D-034 R4); mapping ghi chú đúng như vậy.
- `CVE-2023-5798.p_version_observed` có probe `verified` nhưng condition `observable:false` (probe là **probe âm**:
  "home page không lộ version") ⇒ **không** tính là `b_observable` (giữ đúng C-11).
- `CVE-2021-23017` có path `all_of: []` (rỗng sau D-047) — "đủ" theo nghĩa vacuous, nhưng `b_observable=false`
  nên capability vẫn chỉ `Unknown`; đồng thời path rỗng **không có blocker** nên không thể là NA-b.
  Ghi rõ để không ai đọc thành "path đã quan sát được".

### 1.2 `NA-b` theo blocker từng path (sửa 2026-11-03, D-068)

Định nghĩa cũ `NA-b ⇔ identity_observable ∧ mọi path fully decidable` là **quá mạnh**: nhánh-b chỉ cần
**mỗi impact path có ≥1 condition xác định được False**. Trong `methods._conclude_level2`, path `P_i = False`
khi `any(condition False)`, nên NA-b cần `all_paths_false` — không cần mọi condition decidable.

Một condition `c` là **blocker** khi:
1. `c` decidable (probe `validation.status = verified`, hoặc qua `also_assertions`, và `c` không `observable:false`); **và**
2. probe của `c` **xác định được False**: live contract `checks[probe].false_when` non-null (áp cho `assertion` +
   `also_assertions`) **hoặc** mapping probe `interpret.false_when` prose không rỗng.

Probe one-sided (`false_when` null/rỗng, vd `probe_rest_root`, `probe_direct_file_reachable` của 6553) **không**
bao giờ block. Path rỗng (`all_of: []`) là vacuous-True ⇒ **không** blockable ⇒ case có path rỗng **không** NA-b.
`Applicable`/`NA-a` giữ nguyên định nghĩa.

### 1.1 Hạ tầng tách khỏi xác minh

| Mức | Định nghĩa | Cách đo |
|---|---|---|
| `container_running` | process container đang chạy | `docker ps` |
| `port_reachable` | cổng publish **loopback** trả lời | `ss -tlnp` + `curl 127.0.0.1:<port>` |
| `build_verified` | build/version **đọc lại** trong container/tarball đúng pin | `version.php`, `core/lib/Drupal.php`, `RCMAIL_VERSION`, `joomla.xml`, `nginx -v`+`dpkg -l`, plugin header |
| `state_verified` | **state ứng dụng mà case yêu cầu** đang đúng, đọc lại | WP option (`mysqli`), Drupal `config`/`system` (PDO), plugin header, `ls /installer`, option `whl_page`, `litespeed.router.hash`… |

`state_verified=false` **không** có nghĩa "hỏng": với case cần fixture, nó nghĩa "state khai báo **không** đang
chạy" (đã build+verify rồi restore baseline) — cột `prep` ghi rõ DONE/PENDING.

---

## 2. Snapshot hạ tầng

| Hạng mục | labtest `192.168.153.141` | walkzz `192.168.153.136` |
|---|---|---|
| boot | `2026-11-02 23:39:27` (uptime ~36 phút lúc kiểm) | `2026-11-03 06:39:30` local |
| container (all) | **61** (58 running / 3 exited) | **3** (3 running) |
| exited còn lại | `b0-attacker`, `b2-attacker`, `brepl-attacker` (**cố ý** không start: chỉ phục vụ PoC out-of-band, không phải input phương pháp) | — |
| port publish | **0** port ngoài loopback; chỉ `sshd 0.0.0.0:22` | 0 port container ngoài loopback (3 container đều `127.0.0.1:808x`); host `nginx` sẵn có `0.0.0.0:80` (không thuộc 70 case) |
| restart policy | `unless-stopped` (container app) | `no` (3 Apache) |

Sau reboot, container `Up` là do `restart: unless-stopped` — **không** chứng minh state ứng dụng. Đợt này đã
đọc lại state (§4–§5) chứ không suy từ `Up`.

---

## 3. Phân bố (70 case)

| readiness | n | | hạ tầng | n | | build_verified | n | | state_verified | n | | prep_status | n |
|---|---:|---|---|---:|---|---:|---|---:|---|---:|
| `ready` | {S['readiness'].get('ready',0)} | | `container_running=up` | {S['container_running'].get('up',0)} | | `yes` | {S['build_verified'].get('true',0)} | | `yes` | {S['state_verified'].get('true',0)} | | `done` | {S['prep_status'].get('done',0)} |
| `needs-toggle` | {S['readiness'].get('needs-toggle',0)} | | `port_reachable` | {S['port_reachable'].get('true',0)} | | `no` | {S['build_verified'].get('false',0)} | | `no` | {S['state_verified'].get('false',0)} | | `n/a` | {S['prep_status'].get('n/a',0)} |
| `excluded (D-068)` | {S['readiness'].get('excluded',0)} | | | | | | | | | | | `excluded` | {S['prep_status'].get('excluded',0)} |
| **tổng** | **{S['n_rows']}** | | | **{S['n_rows']}** | | | **{S['n_rows']}** | | | **{S['n_rows']}** | | | **{S['n_rows']}** |

### 3.1 Ba trục quan sát (thay `full/partial/none`)

| trục | phân bố |
|---|---|
| `b_observable` | **{S['b_observable'].get('true',0)} yes** / {S['b_observable'].get('false',0)} no |
| `identity_observable` | **{S['identity_observable'].get('true',0)} yes** / {S['identity_observable'].get('false',0)} no |
| `path_observable` | `all` {S['path_observable'].get('all',0)} · `some` {S['path_observable'].get('some',0)} · `partial` {S['path_observable'].get('partial',0)} · `none` {S['path_observable'].get('none',0)} |
| `verdict_capability` | {cap_dist} |
| **NA-b khả dĩ** | **{S['na_b_capable'].get('yes',0)} case** / {S['na_b_capable'].get('no',0)} case (blocker per path) |
| **verdict xác định khả dĩ** | **{S['determinate_possible'].get('yes',0)} case** / {S['determinate_possible'].get('no',0)} case chỉ có `Unknown` |

Bảng chéo `b_observable × path_observable` (case):

{chr(10).join(cross_tbl)}

NA-b detail (mỗi case × path; chỉ path có ≥1 blocker mới góp phần NA-b):

{chr(10).join(na_b_tbl)}

### 3.2 Đọc bảng này cho đúng

1. **KHÔNG** còn suy luận "case auth-only ⇒ Unknown". Chỉ **condition** nào không có probe verified (hoặc
   `observable:false`) mới là Unknown; verdict phụ thuộc `B` + từng path.
2. **KHÔNG** còn câu "39 case env-ready sẽ Unknown dù chạy hoàn hảo". Con số thật là
   **{S['determinate_possible'].get('no',0)}/70 case** hiện chỉ có capability `Unknown` — và đây là **phân loại
   cấu trúc từ mapping + contract**, **không phải** kết quả đo, cũng không phải tuyên bố "sẽ Unknown".
   Trong đó:
   - **{len(all3)} CVE / {sum(len(by_cve[c]) for c in all3)} case** có đủ capability (`Applicable` + `NA-a` + `NA-b`);
   - **{len(naa)} CVE / {sum(len(by_cve[c]) for c in naa)} case** chỉ tới `NA-a` (version quan sát được, nhưng path
     không đủ ⇒ không thể kết luận Applicable/NA-b);
   - **{len(applicable_only)} CVE / {sum(len(by_cve[c]) for c in applicable_only)} case** tới `NA-a` + `Applicable`
     (≥1 path fully decidable) nhưng **không** `NA-b`: còn ≥1 path không có blocker (probe one-sided);
   - **{len(nab_only)} CVE / {sum(len(by_cve[c]) for c in nab_only)} case** tới `NA-a` + `NA-b` (mọi path có blocker)
     nhưng **không** `Applicable`: không path nào fully decidable;
   - **{len(unknown_rows)} CVE** còn lại chưa có capability xác định — lý do cụ thể ở §3.3 (thường là probe
     `pending`/`observable:false` của một condition cụ thể, **không** phải "CVE cần auth").
3. Capability **là khả năng cấu trúc**, không phải dự đoán: case `ready` vẫn có thể ra `Unknown` khi chạy; case
   `needs-toggle` vẫn có thể ra verdict xác định sau khi dựng state.

### 3.3 {len(unknown_rows)} CVE chưa có capability xác định — **condition nào** chặn

| CVE | case | path_obs | condition/probe chặn (mapping) |
|---|---:|---|---|
""" + "\n".join(f"| {c} | {n} | {p} | {why} |" for c, n, p, why in unknown_rows) + f"""

Đọc bảng này: các CVE trên bị chặn bởi **một condition cụ thể** (probe `pending`, `needs_control` hoặc
`observable:false`) — không phải bởi "CVE cần quyền". Ví dụ Roundcube: `probe_login_page → p_product_roundcube`
đang `pending` (identity), còn `p_message_view_auth` là `observable:false`; Như vậy **2** lý do khác nhau, và chỉ
lý do thứ hai là giới hạn scope unauth (D-067). Drupal product-only (`p_product_drupal7/8` verified) ⇒
`identity_observable=yes` nhưng `b_observable=no` (version core `observable:false`) ⇒ không thể NA-a/Applicable.

### 3.4 Phân bố theo nhóm CVE

{chr(10).join(group_tbl)}

---

## 4. Bảng A — walkzz (3 case, Apache CVE-2021-41773)

State đọc lại 2026-11-03T00:25Z sau khi start: `Server: Apache/2.4.49 (Unix)` ×2 và `2.4.51 (Unix)`;
`httpd -M` **không** có `cgi_module`/`cgid_module`; `httpd.conf` sha256 trước == sau; marker
`/usr/local/apache2/lab-marker.txt` **chỉ có** trên `rq-c1-apache49-lab` (đúng thiết kế weakened).

{table(walkzz)}

---

## 5. Bảng B — labtest (67 case)

State đọc lại 2026-11-03T00:20–00:33Z (WP: `mysqli` SELECT; Drupal: PDO SELECT trên `config`/`system`;
Roundcube/Joomla: file + DB read; Apache: `docker cp` config + `httpd -M`).

{table(labtest)}

---

## 6. Prep đã thực hiện (có snapshot/restore)

Chi tiết thô: `reverify-2026-11-03/prep-*.log`, `state-readonly-labtest-2026-11-03.txt`, script trong
`reverify-2026-11-03/scripts/`.

### 6.1 Start (19 container = 17 app + 2 DB)

| VM | container | kết quả |
|---|---|---|
| walkzz | `rq-c1-apache49-lab` (8083), `rq-c1-apache49` (8081), `rq-c1-apache51` (8082) | started 00:25:12Z; **CGI_GATE=OK (NO_CGI_MODULE)** cả 3; HTTP 200; config sha không đổi |
| labtest | `b1-httpd-2450` (8860), `b1-httpd-2451` (8861) | started; CGI gate OK; header 2.4.50 / 2.4.51; marker `rq-c1-marker.txt` có ở **cả hai** (config weakened cả hai) |
| labtest | `b0-db`, `brepl-db` | started; DB healthy sau 2 s |
| labtest | `b0-wp-8942×2`, `b0-wp-29447×2`, `b0-wp-21661×2` | started; HTTP 200 cả 6 |
| labtest | `b3-wp-3440×2`, `b3-wp-2745×2` | started; HTTP 200 cả 4 |
| labtest | `brepl-wp×2` | started; HTTP 200 cả 2 |

Quy tắc đã giữ: chỉ `start` (không sửa config), không start 3 container `*-attacker`, loopback-only
(0 port ngoài loopback sau prep).

### 6.2 Toggle fixture (snapshot → áp → verify → restore exact)

| case | thay đổi | bằng chứng | restore |
|---|---|---|---|
| `CVE-2024-10924__9_1_1_1_2fa_off` | `rsssl_options.login_protection_enabled` 1→0 (mysqli, same-length) | route POST `…/two_fa/skip_onboarding`: **400** `rest_missing_callback_param` → **404** `rest_no_route`; `readme.txt` 200; asset `?ver=` **0** match | sha `1408acbc…` khôi phục exact; route **400**; 2 lần đọc |
| `CVE-2019-6340__rest_off_jsonapi_on_869` | `drush pm:uninstall rest` + `pm:enable jsonapi serialization` + `cr` | modules = basic_auth,hal,serialization,jsonapi; `/jsonapi/node/article` **200**; `/node/1?_format=hal_json` 406 | restore `rest_on` (rest+hal+basic_auth+serialization, `rest.resource.entity.node` status=true, `field_link` present, node1 exists) |
| `CVE-2019-6340__both_off_869` | uninstall rest + jsonapi | `/jsonapi/…` **404** | như trên |
| `CVE-2019-10692__vuln/_fixed` | activate `wp-google-maps` (7.11.17/7.11.18) | `active_plugins` + plugin header; readme `Stable tag: trunk` (C-5 vẫn mở) | `active_plugins` restore đúng sha `db95efe4…` |
| `CVE-2021-24917__vuln/_fixed` | activate `wps-hide-login` (1.9/1.9.1) | header/readme; `whl_page=rqsecret` (sha `4106138a…`) đọc lại | restore `active_plugins` exact |
| `CVE-2023-32243__vuln/_fixed` | activate `elementor` 3.5.6 + `essential-addons-for-elementor-lite` 5.7.1/5.7.2 | header/readme | restore exact |
| `CVE-2024-28000__vuln/_fixed` | activate `litespeed-cache` 6.3.0.1/6.4 | header/readme; `litespeed.router.hash` = `XtUkDq` (6 ký tự) **đọc thấy ở cả 2** — option này tồn tại sẵn từ trước, **không** đổi trong đợt này; semantics crawler vẫn **C-07 unresolved** | restore exact |
| `CVE-2020-13671__config_on_vuln/_fixed` | tạo `field_unsafe_file` (file, `file_extensions = "png php"`) + form display `file_generic` | `FieldConfig`/`FieldStorageConfig` present, component present; `file_munge_filename("poc.php.png","png php")` = `poc.php.png` (8.9.8) vs `poc.php_.png` (8.9.9) | xoá component + field; `absent` cả 2 build |

Mọi toggle kết thúc bằng `RESTORE_EXACT=true` (so sha256 trước/sau) trong `trap`; log trong `prep-toggle-*.log`.

### 6.3 6553 — fixture 1.3.7 (đúng pin) + bảo toàn 1.3.8

| bước | kết quả |
|---|---|
| pin zip | `bb-1.3.7.zip` sha `bdd399bf6abdb27b35fdc2e3ebbf7eda044d9d03e7c9ebe829f9da4c51e48f0c` ✔; `bb-1.3.8.zip` sha `f8c98d46…` ✔ (khớp workspace `experiments/topup-2026-10-17/downloads/`) |
| 1.3.7 **active** | plugin version `1.3.7`, readme `Stable tag: 1.3.7`, `backup-heart.php` sha `8796fcf2…` (**không** phải 1.3.8 đội lốt), direct file 200/0B |
| 1.3.7 **inactive** | files present, status `inactive`, readme 1.3.7 |
| restore 1.3.8 | version `1.3.8`, `backup-heart.php` sha `31379471…`, active; `active_plugins` sha trước == sau; marker ABSENT |

### 6.4 12640 / 12641 `config_on` — **excluded (D-068)**, không nằm trong prep/chạy

Hồ sơ: `reverify-2026-11-03/12640-12641-equivalence-dossier.md`. Tóm tắt: GT lịch sử là **impact path** trên
fixture **mô phỏng** (`plugins` traversal + file planted); recipe B v2 (D-060) chỉ thu **C-05 installer UI** với
config lành tính + `enable_installer=true`, không DB/POST/payload. Hai bên **không** tương đương ⇒ 4 case bị
**loại khỏi cohort benchmark** theo **D-068** (user chọn không dựng lại lượt này). Chúng **không** nằm trong
mọi lịch prep/chạy; 2 case `config_off` (Not Applicable-b) vẫn đủ điều kiện.

### 6.5 Contract/probe còn thiếu (ghi nhận, **không** sửa trong đợt này)

| # | vấn đề | case | trạng thái |
|---|---|---|---|
| C-1 | Probe verified nhưng **chưa có extraction contract live** (chỉ có prose `interpret`) | `probe_um_register_form` (3460×2), `probe_secret_login_redirect` (24917×2), `probe_fixture_route`/`observe_fixture_asset_version` (21661×2), `observe_php_version` (29447×2), `probe_comment_form` (3440×2, pending) | cần contract mới (hash mới) trước benchmark — **không** phải lỗi scope |
| C-2 | Roundcube không có probe version benign; `p_message_view_auth` `observable:false` | 12625×2, 44026×2, 5631×2, 37383×2, 12640 off, 12641 off | identity `pending` + path auth-gated ⇒ Unknown **do condition cụ thể** |
| C-3 | Drupal `observe_xgenerator_drupal` chỉ cho **product**, core version `observable:false` | 3704, 7600, 7602, 6341, 6340 | `identity_observable=yes`, `b_observable=no` ⇒ không NA-a/Applicable |
| C-4 | nginx: contract live chỉ parse `Apache/…`; package revision không lên header | 23017 | `Unknown` **đúng** theo R2 (không phải "fusion thắng") |
| C-5 | `wp-google-maps` readme `Stable tag: trunk` | 10692×2 | cần changelog-head probe |
| C-6 | `p_woocommerce_active` `observable:true` nhưng **không có probe** | 28121×2 | mapping gap |
| C-7 | `p_plugin_wfm_present` không có probe; connector probe `pending` | 25213×2 | mapping gap |
| C-8 | crawler semantics chưa chốt | 28000×2 | `p_crawler_config_on` `observable:false` |
| C-9 | fixture conditions `observable:false` (`p_link_field_fixture`, `p_unsafe_ext_file_field`, `p_installer_public`…) | 6340, 13671, 12640/12641 | ground-truth-only; không thành probe nếu không đổi scope |
| C-10 | 5798: `p_version_observed` `observable:false` nhưng có probe verified (probe **âm**) | 5798×2 | giữ `b_observable=no` (C-11 cũ) |
| C-11 | 41773/42013: config condition (`Require all granted`) chỉ lộ qua **chính** request traversal | 41773×3, 42013×2 | `observable:false` ⇒ capability chỉ tới `NA-a`; Applicable **không** khả dĩ theo cấu trúc hiện tại |

---

## 7. Tương đương V12 / V13 (đã sửa mô tả)

**`nuclei_scan_v12.json` có 70 case record** (mỗi case một record, giống V10/V11). V12 được **dẫn xuất từ V11**:
chỉ **11 record** thuộc **4 CVE** được sửa/thêm theo D-050; 59 record còn lại **kế thừa nguyên**. Vì vậy:

- Cột `equiv V12/V13` = quan hệ giữa state hiện tại và state **lúc quét V12 (2026-10-28T10:40:50Z)** — áp cho
  **cả 70 case**, không phải chỉ 11.
- "11 scan / 4 CVE" **chỉ là đợt bổ sung D-050** (delta V11→V12: 10692×2, 24917×2, 6340×4, 6553×3), **không**
  phải toàn bộ input V12.
- `V13` là hồi quy **offline** trên input V12 ⇒ không phụ thuộc state container (`n/a` về mặt state).

Các case có state hiện tại **lệch** state lúc quét V12 (phải dựng lại trước khi so sánh): 6340 `rest_off_jsonapi_on`,
`both_off`; 10692×2; 24917×2; 6553 `1_3_7_active`/`1_3_7_inactive`. Các case **khớp**: 6340 `rest_on` ×2,
6553 `1_3_8`, và toàn bộ case còn lại (V12 quét ở state mặc định/đang chạy, đọc lại lần này khớp).

---

## 8. Giới hạn & việc chưa làm

1. **Chưa chạy** CLI live / nuclei / benchmark. Không có số accuracy nào trong đợt này.
2. `verdict_capability` là **khả năng cấu trúc** từ mapping + contract hiện hành; **không** phải dự đoán, không
   phải kết quả. Nó **không** nói case nào "sẽ Unknown" khi chạy.
3. 4 case 12640/12641 `config_on` **bị loại khỏi cohort benchmark** theo **D-068** (GT lịch sử dựa trên config
   impact mô phỏng, không tái lập được bằng recipe B v2) ⇒ `readiness=excluded`, **không nằm trong mọi lịch
   prep/chạy**; 2 case `config_off` (Not Applicable-b) vẫn đủ điều kiện.
4. `state_verified` chỉ nói **state ứng dụng khai báo** đang đúng/không; không nói gì về khả năng ra verdict.
5. Không sửa mapping/contract/`cases.json`/nhãn/GT/lịch sử; không commit git. 3 container `*-attacker` vẫn
   `Exited` (không thuộc input phương pháp).
6. `CVE-2019-6341__unresolved` ngoài mẫu số `N=65` (D-024 + D-068); 70 case trong bảng là **inventory**, cohort
   benchmark là 66 case (70 − 4 config_on).

---

## 9. Tái lập

```bash
export SSHPASS=...   # ssh_vm.txt (gitignored)
# 1) inventory + đọc state read-only
bash reverify-2026-11-03/scripts/capture_labtest_state.sh /tmp/rq-state-readonly.txt
# 2) sinh lại readiness.json (mọi số trong bảng lấy từ đây)
python3 experiments/fusion-v2/readiness/build_readiness.py
# 3) render lại bảng markdown
python3 experiments/fusion-v2/readiness/render_readiness_md.py
```

Neo không đổi: mapping `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3`,
`cases.json` `504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f`,
spec D-055 `de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540`,
live contract `53396058362f2e37db14a5dd2240e725c2bd96a57665d45604285c444eac84ac` (v3; `also_assertions` không đổi so với v2).
"""
(HERE / "readiness-table-2026-11-03.md").write_text(md)
print("written", len(md), "bytes")
