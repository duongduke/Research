# Arm S — Audit "server facts" v3 (phân loại theo provenance)

> **Đính chính ưu tiên 29/10/2026 — D-058:** đối với phân loại dùng cho kế hoạch thu, áp spec D-055: 6340 `p_jsonapi_route_on` ×4 = **recapture C-02**, module-list cũ chỉ partial; 28000 `p_crawler_config_on` ×2 = **interpretation-unresolved C-07**, chưa thu cứng. Giữ nguyên các artifact provenance cũ; đính chính này không biến partial thành fact đã đạt gate. Xem `reviews/Chot_hai_ke_hoach_Arm_S_va_thu_tu_trien_khai_2026-10-29.md`.

> **TRẠNG THÁI: DRAFT — KHÔNG ĐÓNG BĂNG.** Ngày 2026-10-29. Người thực hiện: engineer (DeepSeek V4.1 Flash),
> theo yêu cầu của researcher. Đây là **bản sửa phân loại của** `notes/arm-s-facts-audit-v2-2026-10-29.md`
> (v2), sau `reviews/Ra_soat_audit_Arm_S_v2_va_chot_huong_spec_2026-10-29.md` (§2 phản ví dụ, §3 bốn khuyến nghị,
> §5 phạm vi) và triage `notes/mapping-quality-triage-13-2026-10-29.md`.
>
> **Phạm vi lần này: READ-ONLY tuyệt đối.** Không SSH / Docker / VM, không boot, không thu, không sửa
> `notes/collector-mapping-30cve.md`, `cases.json`, code/nhãn/template/snapshot; không chạy harness/benchmark/fixture.
> Mọi con số là **đếm lại trên artifact đã có**. v1 `notes/arm-s-facts-audit-2026-10-28.md` và v2 **giữ nguyên**.
>
> **Neo tham chiếu (kiểm lại trong lần đọc này):** `notes/collector-mapping-30cve.md` sha256
> `fb1d78ea18d631abb6a093296d40a71d3bf81959ef2f20b063d657be492106fb` (= D-037 như amended bởi D-042) — **khớp**;
> `experiments/methods/data/cases.json` = 70 case / 32 CVE ID. D-047 (ACCEPTED) là biên đang có hiệu lực;
> D-052/D-053/D-054 vẫn **PROPOSED** — file này không phải phê duyệt phạm vi thu, không phải lệnh sửa mapping.

---

## 0. Tóm tắt

| Hạng mục | v3 |
|---|---|
| Đơn vị đếm | **(case, fact)** — giữ nguyên thang v2 để so sánh được |
| Inventory sau projection D-047 | **183** = 70 fact `version` + 113 fact điều kiện (48 cặp) — **không đổi** |
| `machine_output` | **66** |
| `machine_derived` | **19** |
| `documented_claim` | **77** (48 pin version + 4 ghi chép version + 14 pin điều kiện + 11 ghi chép điều kiện) |
| không có artifact nào (`∅`) | **21** |
| Trạng thái xử lý | `reuse-eligible` **45** / `recapture` **64** / `needs_component_version_verification` **52** / `scenario-assumption` **14** / `interpretation-unresolved` **8** |
| **Kết luận bị bác bỏ** | ~~"chỉ 4 raw, 52 recorded là khai báo, 135 phải thu"~~ |

**Điểm sửa căn bản:** v2 lấy *hình thức lưu trữ* làm tiêu chí duy nhất và gộp sai hai câu hỏi khác nhau —
"artifact có phải đầu ra máy không" và "artifact có chứng minh được fact không". v3 tách 4 trục độc lập
(§2.1): **dạng artifact** / **instance–state** / **nội dung có hỗ trợ fact** / **đủ để kết luận predicate**.
Hệ quả trực tiếp: trong 52 mục v2 gọi là "recorded", **46 mục có đầu ra máy truy ngược được** (27 `machine_output`
+ 19 `machine_derived`); chỉ **6 mục** thật sự chỉ có ghi chép thủ công.

**Không có con số "phải thu".** Bảng trạng thái ở §3.3 là *phân loại từng fact*, không phải khối lượng thu:
một lệnh có thể trả nhiều fact, một fact có thể cần nhiều nguồn, và một số fact không cần đọc vì
affected-build đã bị loại (review §3.5, v2 §7.1).

---

## 1. Đã sửa gì so với v2

| # | v2 nói | v3 | Vì sao (bằng chứng) |
|---|---|---|---|
| 1 | 52 fact `valid_server_read` = "recorded" (giá trị được ghi lại, không có stdout) ⇒ muốn dùng phải re-capture | 27 `machine_output` + 19 `machine_derived` + **6** `documented_claim` | Script sinh giá trị **có trong workspace và đọc được**: `v12-b2.sh:54-56`, `v12-6553.sh:52-56`, `v12-6340.sh:53-57`, `40-ca-A.sh:38,40`, `90-http-checks.sh:45`; artifact kết quả đi kèm (`_state-before.txt`, `_6340-pre-before.txt`, `reproduce-ca-A.txt`). Review §2 đã nêu đúng 5 phản ví dụ này. |
| 2 | "4 raw / 52 recorded" là ranh giới "dùng được / phải thu" | `raw` không còn là tiêu chí; thay bằng **dạng × mức hỗ trợ × trạng thái** | Có output vẫn có thể sai state, thiếu type/bundle, hoặc không đủ kết luận predicate (review §2, đoạn sau bảng). Ví dụ: 3440 `p_content_column_is_text_64k` **là** `machine_output` (truy vấn SQL thật) nhưng **không** chứng minh kiểu cột. |
| 3 | `pin` (68) nằm cùng bảng lớp với bằng chứng đọc | `documented_claim (pin)` — **khai báo triển khai**, không phải phép đo; 48 version-pin → `needs_component_version_verification` | D-053 + review §1/§3.2: digest/pin không thay version thành phần; 4.2.7/4.2.8 dùng **cùng** một image sha256 (`groundtruth-23752.txt`). |
| 4 | `circular` (25) là một lớp bằng chứng | `machine_output (PoC)` + `đủ? = poc-only`; trạng thái `recapture` (trừ 2 ca interpretation-unresolved) | Đầu ra PoC **là** output máy, nhưng là output của *thao tác khác* — không phải phép đọc fact (v2 đúng về kết luận, sai về dạng). |
| 5 | `missing` (10) | 7 `∅` + 3 có capture HTTP (`p_skip_onboarding_route`) | v2 tự mâu thuẫn với chính nó: §5.1/§8 #9 ghi probe D-034 verified là HTTP, nhưng `missing` lại được đọc như "không có gì". |
| 6 | `http_only` (10) = "dùng lại được nhưng phải khai báo" | giữ nguyên kênh **HTTP** + cột `kênh` riêng: 4 fact có capture HTTP thô → `reuse-eligible`; **6** fact chỉ có `GET /installer/` nằm trong log PoC → `recapture` (ngoài nhóm này, `10924 p_skip_onboarding_route` 3 fact cũng chỉ có kênh HTTP) | Review §3.5: Arm S = HTTP hiện có + quan sát nội bộ; HTTP không phải server read, cũng không bị cấm. |
| 7 | `actor_assumption` 14 = "không thu" | 14 `scenario-assumption` + **hợp đồng kịch bản** bắt buộc (§6) | Review §3.4: phải nêu chủ thể, quyền/knowledge/session nào được cấp, và điều gì còn phải kiểm ở deployment; không auto-True cả nhóm. |
| 8 | Nhóm C (capability đọc được) bị xếp chung DEF | tách khỏi actor: 10 fact capability → `recapture` theo hợp đồng C-09 | Review §3.4 câu cuối: đọc capability của đúng actor/role **vẫn là việc của bộ thu**, tách khỏi việc actor có session. |
| 9 | Cách đọc "135 fact phải thu" (35 + 52 + 48) và "43 phải thu lại" | **bỏ**; không thay bằng con số khác | Review §5: chưa có số fact phải thu được xác nhận; 35+52+48 còn bỏ ngoài 20 điều kiện pin. |
| 10 | Bảng §6 gán một lớp duy nhất cho mỗi dòng | vài fact có **hai vế** (41773 `p_file_outside_docroot`; 6340 `p_auth_content_creation`) tách vế ngay trong ô ghi chú | D-053 E2/E3: vế deployment/capability đọc được, vế knowledge/session là kịch bản. |
| 11 | Không phân biệt thời điểm | mỗi artifact có cột **phase** (pre-scan / post-scan / standalone) | Review §3.1: 24917-vuln `_state-before.txt` được ghi **sau** scan (MANIFEST §5 residual 4) — không được viết lại thành pre-scan. |
| 12 | (không có) | thêm cột **P-id** (provenance record) để mỗi fact trỏ về đúng phép đọc, không chỉ đúng file | Review §2: provenance = chuỗi artifact–hoạt động–phép biến đổi, không cần mọi thứ trong một file. |

Không sửa: nhãn ground truth, mapping, snapshot, code, template, `cases.json`. Không có kết luận recall/precision nào.

---

## 2. Ba dạng artifact

### 2.1 Bốn trục tách rời

| Trục | Câu hỏi | Giá trị |
|---|---|---|
| **A. dạng** | artifact là gì? | `machine_output` / `machine_derived` / `documented_claim` / `∅` |
| **B. instance–state** | có đúng instance/component và đúng snapshot state không? | đạt / sai state / không xác định (ghi trong cột ghi chú của P-record) |
| **C. nội dung** | nội dung có thực sự nói về fact không? | `supports` / `partial` / `poc-only` / `documented` / `pin` |
| **D. đủ predicate** | đã đủ kết luận predicate chưa? | thể hiện bằng trạng thái xử lý (§3.3) + ghi chú |

Định nghĩa dạng:

- **`machine_output`** — artifact **là** đầu ra của lệnh đọc: `stdout` được redirect/append nguyên văn
  (`MO·d`), khối lệnh chép nguyên văn vào một note (`MO·e`), hoặc đầu ra PoC (`MO·poc`).
  Sub `MO·dd` = cùng một file chứa cả output thô lẫn một dòng đã chuẩn hoá (vd `_6340-pre-before.txt`:
  dòng version thô + dòng `enabled:` do `paste` ghép).
- **`machine_derived`** — giá trị do **pipeline máy** tạo ra rồi mới ghi (shell variable + template,
  `jq`, `grep -oE`, `paste`), có phép biến đổi **truy ngược được** tới lệnh trong script (`MD·f`).
- **`documented_claim`** — chỉ có ghi chép thủ công (README/registry/bảng markdown/nhãn "declared") mà
  **không** có văn bản đầu ra máy nào; gồm cả `DC·pin` (khai báo triển khai: compose/digest/zip-sha256/script).
- **`∅`** — không có gì trong workspace đọc fact này.

### 2.2 Provenance record (P-id)

Mỗi fact trong ma trận §7 trỏ về **một** P-id. P-id ghi: lệnh/hoạt động sinh dữ liệu, artifact, instance,
phase, và giới hạn. Nhiều fact dùng chung một P-id là bình thường (một lệnh trả nhiều fact).

| P | dạng | lệnh / hoạt động (script) | artifact | instance / state | phase | giới hạn đã biết |
|---|---|---|---|---|---|---|
| P01 | MO·d | `wp option get whl_page` → redirect (`v12-b2.sh:37`) | `scans-v12/_b2-v-whl_page-before.txt` | b2-wp-v | pre-scan (bước `up`) | một state; snapshot trước mọi scan trong ngày |
| P02 | MO·d | như P01, `v12-b2.sh:38` | `_b2-f-whl_page-before.txt` | b2-wp-f | pre-scan | như trên |
| P03 | MO·d | `wp option get active_plugins --format=json` (`:35-36,123-124`) | `_b2-{v,f}-active_plugins-{before,after}.json` | 2 container | pre + restore proof | theo container, không theo case |
| P04 | MD·f | `wp plugin get --field=version/status`, `wp option get whl_page`, `test -f readme` (`validate`, `:54-67`) | `scans-v12/<case>/_state-before.txt` | từng case b2 | pre-scan | giá trị đo và `declared` in cạnh nhau; **24917-vuln ghi sau scan** |
| P05 | MO·dd | `drush status --field=drupal-version` (thô), `drush pm:list` → `grep` → `paste` (dẫn xuất), `drush config:get` (YAML thô), `FieldConfig::loadByName` → exists/missing (`:53-57`) | `scans-v12/_6340-pre-before.txt` | 2 container Drupal | pre-run 2026-10-28T10:47:5xZ | một snapshot cho cả hai container |
| P06 | MD·f | như P05 qua `validate` (`:74-95`) | `scans-v12/CVE-2019-6340__*/_state-before.txt` | từng case 6340 | pre-scan | `STATE_VALID` là boolean, không phải fact |
| P07 | MO·d | `wp plugin list`; `sha256sum`; `ls -ld`; `test -f` marker; `grep "Stable tag"` (`v12-6553.sh:31-34`) | `_6553-plugin-before.txt`, `_6553-files-before.txt`, `_6553-owner-before.txt`, `_6553-marker-before.txt` | topup-wp (1.3.8) | pre-run | mô tả state 1.3.8; hai state 1.3.7 nằm ở P08 |
| P08 | MD·f | như P07 qua `validate` (`:52-69`) | `scans-v12/CVE-2023-6553__*/_state-before.txt` | 3 case 6553 | pre-scan | 1.3.7-inactive **không** có readme riêng (D-037 flag) |
| P09 | MD·f | `wp plugin get --field=version`; `wp option get rsssl_options --format=json` → `jq` (`40-ca-A.sh:38,40`) | `pilot-3cve/artifacts/reproduce-ca-A.txt` khối `-- ground truth --` | 3 state Ca A | trước request PoC trong cùng khối | transcript có cả kết quả PoC; chỉ khối ground-truth là phép đọc |
| P10 | MD·f | `head -4 CHANGELOG` → `grep -oE "RELEASE …"` (`90-http-checks.sh:45`) | `pilot-3cve/artifacts/http-verification.txt` | 2 Roundcube pilot | state check 2026-10-07 | giá trị nội suy vào một dòng `echo`; không có stdout thô |
| P11 | MO·d | `nginx -v`; `dpkg -l nginx` | `26cve/CVE-2021-23017/artifacts/23017-nginx-observable-vs-truth.txt` | container jammy :8190 | 2026-10-10 | file trộn một dòng Ubuntu tracker = **claim bên ngoài**, không phải phép đọc; không kiểm mount/overlay |
| P12 | MO·d | copy config từ container + `decisive-diff.txt` | `reproduce-cve-2021-41773/config/*.txt` | 3 container Apache | 2026-10-04 | mỗi state một file; "effective config" giới hạn trong các file đã copy |
| P13 | MO·e | `docker exec cat` marker, `ls -l`, `httpd -M` | `reproduce-cve-2021-41773/02-marker-and-cgi.txt` | apache49-lab | 2026-10-04 | dòng lệnh chép nguyên văn vào note viết tay; chỉ vế deployment |
| P14 | MO·d | `mysql -N -e "select … from <prefix>_schemas"`; `php -v`; `apache2 -v` | `topup-2026-10-17/cases/_stack/artifacts/groundtruth-23752.txt` | topup-jl427 / jl428 | 2026-10-17 | **khối `Joomla version constants` RỖNG** (lệnh fail) — chỉ dòng DB là thật |
| P15 | MO·d | copy `configuration.php` | `…/CVE-2023-23752/artifacts/configuration-canary-snapshot.txt` | 2 state Joomla | 2026-10-17 | nội dung fixture; "đọc được không cần auth" là tiêu chí impact, không phải phép đọc này |
| P16 | MO·d | `grep $wp_version`; `wp plugin list`; `sha256sum` | `…/_stack/artifacts/groundtruth-6553.txt` | topup-wp 1.3.8 | 2026-10-17 | state trước deviation; state từng case ở P08 |
| P17 | MO·d | `curl -i -sS` theo từng capture header | `captures-v2/**`, `captures-v4/**`, `26cve/_batch0-stack/artifacts/http-observations.txt` | từng target loopback | theo header từng file | **kênh HTTP**, không phải server read |
| P18 | DC | bảng ground-truth viết tay (giá trị khẳng định, không giữ output) | `captures-v4/_ground-truth-state-2026-10-25.txt` §1–§2 | b2 / b0 | 2026-10-25 | bảng do người vận hành soạn; phép đọc phía sau không được lưu |
| P19 | DC | khẳng định "`RCMAIL_VERSION` trong container"; JSON browser ghi rõ "from the case deployment (README manifest)" | `26cve/CVE-2023-5631/preflight/BROWSER-PAIR-2026-10-25.md` §2; `artifacts/5631-browser-ff91-*.json` | 2 Roundcube 5631 | 2026-10-25 | cặp digest↔version là khai báo README (đúng phản ví dụ D-053) |
| P20 | MO·d | truy vấn độ dài comment đã lưu | `26cve/CVE-2015-3440/artifacts/3440-db-state.txt` | 3440 vuln | sau PoC | đo **độ dài dữ liệu**, không phải kiểu cột |
| P21 | MD·f | giá trị `wp_options.litespeed.router.hash` dán vào transcript repro | `26cve/CVE-2024-28000/artifacts/28000-repro.txt` | 28000 vuln | 2026-10-10 | hash là **enabler**, không phải cấu hình crawler |
| P22 | MO·poc | transcript khai thác (request + dòng verdict) | `26cve/CVE-*/artifacts/*repro*`, `3440-repro.txt`, `7600-repro.txt`, `44026-sqli.txt`, `25213-repro.txt`, `13671-munge.txt`, `41773 04/05-*.txt` | các state repro | lúc repro | output của **thao tác khai thác**, không phải phép đọc |
| P23 | DC·pin | compose / Dockerfile / digest / sha256 tarball-zip / script cài / README | `26cve/_batch*-stack/**`, `_replacement-stack/**`, `01-containers.txt`, `topup-2026-10-17/downloads/*` | lúc build | build time | định nghĩa tái lập được; **không** phải đọc state đang chạy |
| P24 | DC | script cài **in** `user get <role> --field=roles` (output không lưu) | `_batch0-stack/scripts/10-wp-install.sh:40`; `_replacement-stack/scripts/10-install.sh:23` | lúc build | build time | lệnh tồn tại, artifact vắng |
| P25 | DC | archive `rq-c1.mo` trong workspace + script plant | `26cve/CVE-2023-2745/releases/rq-c1.mo` | 2745 | build time | có archive ≠ có file trong state được chấm |
| P26 | MO·poc | `GET /installer/` nằm trong transcript PoC | `12640-lfi.txt`, `12641-*.txt` | 12640/12641 | lúc repro | status HTTP được trích trong log PoC |
| P27 | DC | README mô tả field tạo tay + kết quả `file_munge_filename()` | `26cve/CVE-2020-13671/README.md` + `13671-munge.txt` | 13671 | 2026-10-10 | artifact duy nhất là một phép biến đổi mức PoC |
| P28 | MO·poc | sự tồn tại/quyền ghi chỉ được suy ra bằng cách upload payload | `26cve/CVE-2020-25213/artifacts/25213-repro.txt` | 25213 | lúc repro | không có `stat`/`ls`/`whoami` |
| P29 | MO·e | POST `admin-ajax.php` (không payload) → trích log Apache/PHP | `captures-v4/_ground-truth-state-2026-10-25.txt` §2 | b0 21661 | 2026-10-25 | chỉ là **trích đoạn** log, không có file log |

### 2.3 Điều KHÔNG được suy từ dạng artifact

Có `machine_output` **không** có nghĩa là fact dùng được. Ba ví dụ trong chính dữ liệu:

1. `3440 p_content_column_is_text_64k` — `machine_output` (P20) nhưng **không** chứng minh kiểu cột
   (`len=65535` là độ dài dữ liệu sau PoC).
2. `41773 p_file_outside_docroot` (default/fixed) — `machine_output` (P22, log 403/404) nhưng suy "không có
   file ngoài docroot" từ **vắng marker** là sai logic; D-053 E2 nói rõ.
3. `10692 p_markers_route_registered` — `machine_derived` (P04) nhưng `active_plugins` chỉ chứng minh
   plugin **đang tải**, không chứng minh **route đã đăng ký** (triage #4 = S).

Ngược lại, `documented_claim` không đồng nghĩa "bịa": nhiều mục là khai báo triển khai trung thực
(compose/script) — chỉ là **không phải phép đo**.

---

## 3. Đếm lại

### 3.1 Theo dạng (183)

| Dạng | Version | Điều kiện | **Tổng** | % |
|---|---:|---:|---:|---:|
| `machine_output` | 6 | 60 | **66** | 36,1 % |
| `machine_derived` | 12 | 7 | **19** | 10,4 % |
| `documented_claim` | 52 | 25 | **77** | 42,1 % |
| `∅` (không có artifact) | 0 | 21 | **21** | 11,5 % |
| **Tổng** | **70** | **113** | **183** | 100 % |

Trong 77 `documented_claim`: **48** là `DC·pin` (version) + 14 `DC·pin` (điều kiện) = 62 khai báo triển khai;
15 còn lại là ghi chép/khẳng định không có output (4 version + 11 điều kiện).

### 3.2 Đối chiếu trực tiếp với 56 `valid_server_read` của v2

| v2 | Số | v3 |
|---|---:|---|
| `valid_server_read (raw)` | 4 | **4** `machine_output` (giữ nguyên; cả 4 là `MO·d`) |
| `valid_server_read (recorded)` | 52 | **27** `machine_output` + **19** `machine_derived` + **6** `documented_claim` |
| **Tổng** | **56** | **50** có đầu ra máy truy ngược được · **6** chỉ ghi chép |

6 mục `documented_claim` còn lại (đúng là chưa đủ bằng chứng đo):

| Fact | Case | P | Vì sao |
|---|---|---|---|
| `2022-21661 version` | vuln, fixed | P18 | chỉ có bảng markdown; phép đọc `wp core version` không được lưu |
| `2022-21661 p_trigger_plugin_present` | vuln, fixed | P18 | như trên; tồn tại `?ver=3.1.3` chỉ là **HTTP** (P17), không phải read server |
| `2023-5631 version` | vuln, fixed | P19 | khẳng định `RCMAIL_VERSION`; cặp digest↔version là khai báo README |

### 3.3 Theo trạng thái xử lý (183)

| Trạng thái | Version | Điều kiện | **Tổng** |
|---|---:|---:|---:|
| `reuse-eligible` | 18 | 27 | **45** |
| `needs_component_version_verification` | 52 | 0 | **52** |
| `recapture` | 0 | 64 | **64** |
| `scenario-assumption` | 0 | 14 | **14** |
| `interpretation-unresolved` | 0 | 8 | **8** |
| **Tổng** | **70** | **113** | **183** |

Đọc bảng này cho đúng:

- `reuse-eligible` = **artifact đã có, đúng dạng, đúng state và đủ nội dung để dùng lại sau khi ghi provenance** —
  **không** phải "predicate đã True". 45 mục gồm 38 kênh server-read + **7 kênh HTTP** (1001000 2, 3460 2,
  10924 route 3). Nhóm HTTP phải khai là *bằng chứng HTTP dùng chung*, không đổi tên thành server read.
- `recapture` = chưa có phép đọc đúng fact (PoC-only 21, partial/PoC-HTTP, hoặc pin chưa xác minh thành phần
  ở mục điều kiện). Đây là **nhãn chất lượng fact**, không phải số lệnh cần chạy.
- `needs_component_version_verification` = chỉ có pin/ghi chép (§4).
- `scenario-assumption` = không thu bằng lệnh (§6).
- `interpretation-unresolved` = nghĩa chưa chốt, **không** tự cấp True (§7.1, các mục triage P/H).

### 3.4 Bảng chéo: dạng × trạng thái

| | reuse-eligible | recapture | needs_verification | scenario | unresolved |
|---|---:|---:|---:|---:|---:|
| `machine_output` (66) | 30 | 30 | 0 | 0 | 6 |
| `machine_derived` (19) | 15 | 4 | 0 | 0 | 0 |
| `documented_claim` (77) | 0 | 25 | 52 | 0 | 0 |
| `∅` (21) | 0 | 5 | 0 | 14 | 2 |

Ghi chú: 6 `machine_output` bị `interpretation-unresolved` = 41773×2 (P22) + 21661×2 (P29) + 23752×2 (P14);
2 mục `∅` = 42013×2. Chi tiết theo dòng trong §7.

---

## 4. Version-pin (48) — không gộp thành "phải thu"

48 fact version chỉ có `DC·pin` (23 CVE). Theo review §3.2 và D-054, mặc định là
**`needs_component_version_verification`**; chỉ được `inventory_eligible` khi thoả **cả bốn** điều kiện:

| # | Điều kiện | Cách kiểm |
|---|---|---|
| V-a | chuỗi **component → artifact → deployment** được chứng minh: chuỗi version lấy từ chính cây mã/binary đang phục vụ state được chấm | đọc version **trong** instance (không đọc image tag/README) |
| V-b | artifact đó thuộc **đúng instance** của case (container/port/docroot/DB prefix) | id container + port + đường dẫn docroot ghi trong meta |
| V-c | kiểm soát **mount / lớp ghi / update**: không có bind mount che thư mục component, không có cơ chế tự update ghi đè | `docker inspect` mounts + `find -newer`/mtime + cấu hình auto-update |
| V-d | phép đọc **lặp lại được** ở đúng snapshot dùng để chấm | cùng instant/phase với case, có timestamp |

**Kết quả trên hồ sơ hiện có:** **0/48** mục thoả đủ V-a…V-d. Không mục nào có phép đọc trong instance
kèm kiểm mount/update. Đây không phải "48 lệnh bắt buộc" (review §3.2) mà là 48 mục **chưa xác minh**.

| CVE | Case (số) | Pin hiện có | Vướng |
|---|---|---:|---|
| CVE-2021-41773 | 3 | image ID/digest trong `01-containers.txt` | không có `httpd -v`; cặp digest↔2.4.49/2.4.51 là khai báo README (v2 đã sửa đúng) |
| CVE-2014-3704 | 2 | tarball 7.31/7.32 + script | script đọc `VERSION` từ `core/lib/Drupal.php` nhưng **không lưu output** |
| CVE-2015-3440 | 2 | tarball 4.2.1 / develop 4.2.0 | `wp_version` in ra, không lưu; chuỗi thật `4.2-src` |
| CVE-2017-1001000 | 2 | digest 4.7.1/4.7.2 | tag chỉ nằm trong comment/README |
| CVE-2018-7600 | 2 | 8.5.0/8.5.1 (tarball) | chưa đọc version trong instance |
| CVE-2018-7602 | 2 | 7.58/7.59 (tarball) | chưa đọc version trong instance |
| CVE-2019-6341 | 1 | 8.6.12/8.6.13 | ca Unresolved, ngoài mẫu chấm |
| CVE-2019-8942 | 2 | digest 5.0.0/5.0.1 | `wp core version` in ra, không lưu |
| CVE-2020-12640 | 3 | digest b4-rc-1443/1444 | digest↔version chỉ qua comment README |
| CVE-2020-12641 | 3 | cùng cặp image với 12640 | như trên |
| CVE-2020-13671 | 3 | 8.9.8/8.9.9 | chưa đọc version trong instance |
| CVE-2020-25213 | 2 | sha256 zip 6.0 / 8.0.6 | file đã giải nén chưa được hash lại trong docroot |
| CVE-2021-29447 | 2 | tag `php8.0` + README (PHP 8.0.3/8.0.6) | `php -v` chưa lưu; PHP là **runtime**, không phải product |
| CVE-2021-42013 | 2 | digest 2.4.50/2.4.51 | như 41773 |
| CVE-2021-44026 | 2 | digest b4-rc-1411/1412 | digest↔version qua README |
| CVE-2023-2745 | 2 | digest 6.2.0/6.2.1 | như trên |
| CVE-2023-28121 | 2 | sha256 zip 5.6.1/5.6.2 | chưa `wp plugin list` |
| CVE-2023-32243 | 2 | zip 5.7.1/5.7.2 + dependency pin | chưa `wp plugin list` |
| CVE-2023-3460 | 2 | README 2.6.6/2.6.7 | **khoảng hở provenance**: zip trong workspace là 2.8.2/2.8.3; ưu tiên kiểm |
| CVE-2023-5798 | 2 | zip 1.4.3/1.4.4 + sha256 | archive ≠ cây đang chạy |
| CVE-2024-28000 | 2 | 6.3.0.1/6.4 | chưa `wp plugin list` |
| CVE-2024-37383 | 2 | digest b4-rc-156/157 | digest↔version qua README |
| CVE-2023-23752 | 1 (4.2.8) | zip 4.2.8 + `install-428.log` | 4.2.7 có dòng DB (`schemas`); 4.2.8 **không** có, và khối version-constants rỗng |

**Ứng viên `inventory_eligible` gần nhất** (không phải kết luận): các mục dùng **tarball/zip có sha256 được
giải nén vào docroot bind-mount và không có cơ chế update** (Drupal tarball: 3704/7600/7602/13671; 12640/12641).
Với các mục này, V-a/V-b gần đạt; **V-c chưa được kiểm** nên vẫn giữ `needs_component_version_verification`.
Quyết định nâng hay không thuộc researcher.

**4 mục version không phải pin nhưng cũng chưa có output máy** (`2022-21661` ×2, `2023-5631` ×2) được xếp
cùng nhóm cần xác minh — chúng không phải "pin hợp lệ", cũng không phải phép đo.

---

## 5. `http_only` (10) — kênh riêng, không gọi là server read

| Fact | Case | P | Dạng | Trạng thái |
|---|---|---:|---|---|
| `2017-1001000 p_rest_reachable` | 2 | P17 | MO·d (HTTP, capture thô 200 + JSON `routes`) | `reuse-eligible` (kênh HTTP) |
| `2023-3460 p_open_registration_form` | 2 | P17 | MO·d (HTTP, `um-form`+`user_login-7`+`_wpnonce`) | `reuse-eligible` (kênh HTTP) |
| `2020-12640 p_installer_public` | 3 | P26 | MO·poc (HTTP nằm trong log PoC) | `recapture` |
| `2020-12641 p_installer_public` | 3 | P26 | MO·poc | `recapture` |

Điểm phải giữ: (a) đây là **bằng chứng HTTP dùng chung**, cùng hợp đồng probe/G7, khớp đúng state —
không đổi tên thành server read; (b) 6 mục `p_installer_public` hiện chỉ có `GET /installer/` **trong log PoC**,
chưa phải capture theo hợp đồng collector; (c) `p_installer_public` còn mơ hồ "thư mục tồn tại" vs
"endpoint public" (triage #10 = S, hợp đồng C-05).

`2024-10924 p_skip_onboarding_route` **không** nằm trong nhóm này theo v2 (`missing`), nhưng v3 ghi nhận
nó có capture HTTP D-034 (400 `rest_missing_callback_param` / 404 `rest_no_route`) → `reuse-eligible` kênh HTTP,
theo triage #9 = I (một response hỗ trợ hai predicate không tự là lỗi). **Không** đếm là hai nguồn độc lập.

---

## 6. `actor_assumption` (14) — hợp đồng kịch bản, không thu bằng lệnh

14 fact / 7 CVE / 14 case. Không mục nào được auto-True. Mỗi mục phải có **hợp đồng kịch bản** gồm:

1. **Chủ thể** (attacker / victim / operator của kịch bản) và **cái gì được cấp**: session, credential,
   hay chỉ knowledge (biết username/admin id/đường dẫn).
2. **Căn cứ** của việc cấp (D-015 cho 6340; D-020/D-023 cho các ca liên quan) — không tự mở rộng.
3. **Điều gì còn phải kiểm ở deployment** (phần đọc được): capability của đúng role, sự tồn tại của account,
   route/form — tách khỏi việc actor *đang giữ* session.
4. **Áp dụng đối xứng**: nếu bổ sung giả định cho Arm S thì phải áp cùng hợp đồng cho các nhánh/phương pháp khác.

| CVE | Predicate | Case | Vế đọc được (không phải giả định) |
|---|---|---|---|
| 2018-7602 | `p_authenticated_session` | 2 | account tồn tại (pin) — **không** chứng minh attacker sở hữu |
| 2020-12625 | `p_message_view_auth` | 2 | webmail yêu cầu auth (deployment) — không nằm trong path |
| 2021-44026 | `p_auth_session` | 2 | account `test` do setup tạo (pin), không phải session của attacker |
| 2023-28121 | `p_known_admin_id` | 2 | uid 1 tồn tại; **knowledge** của attacker là giả định |
| 2023-32243 | `p_known_username` | 2 | username cố định; knowledge là giả định |
| 2023-5631 | `p_message_view_auth` | 2 | như 12625 |
| 2024-37383 | `p_message_view_auth` | 2 | như 12625 |

Hai predicate **gộp** phải tách vế ngay trong tài liệu (không tách trong diff tối thiểu D-047):

- **E2 — 41773 `p_file_outside_docroot`**: vế deployment = `machine_output` (P13, reuse-eligible);
  vế *attacker biết đường dẫn* = **giả định kịch bản**, phải khai báo. Collector thấy file **không** cấp
  knowledge; đường dẫn marker của collector **không** được dùng làm knowledge của attacker.
- **E3 — 6340 `p_auth_content_creation`**: vế capability = đọc được (C-09, `recapture`);
  vế session = **giả định** (D-015). Quyền của collector/admin không thay cho actor.

Nhóm **C** (10 fact capability, không phải actor-assumption) — `2019-8942 p_upload_capable_author` (2),
`2021-29447 p_author_upload` (2), `2023-5798 p_editor_role` (2), `2019-6340 p_auth_content_creation` (4) —
giữ `recapture`: script cài chỉ **khai** role, output `user get --field=roles` không được lưu (P24).

---

## 7. Ma trận 183 fact

Cột `dạng`: `MO·d` = machine_output direct · `MO·e` = embedded · `MO·dd` = direct+derived trong cùng file ·
`MO·poc` = output PoC · `MD·f` = machine_derived formatted · `DC` = documented_claim · `DC·pin` = pin ·
`∅` = không có artifact.
Cột `đủ?`: `supports` / `partial` / `poc-only` / `documented` / `pin` / `pin (gap)` / `none` — mức **nội dung
hỗ trợ fact**, không phải mức đủ kết luận predicate.
Thứ tự dòng giữ nguyên v2 (nhóm theo CVE) để đối chiếu từng dòng.

| # | case_id | fact | dạng | đủ? | trạng thái | P | ghi chú |
|---:|---|---|---|---|---|---|---|
| 1 | `CVE-2021-41773__weakened_249` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 2 | `CVE-2021-41773__weakened_249` | `p_diroots_require_all_granted` | MO·d | supports | **reuse-eligible** | P12 |  |
| 3 | `CVE-2021-41773__weakened_249` | `p_file_outside_docroot` | MO·e | partial | **reuse-eligible** | P13 | deployment conjunct only; knowledge conjunct = scenario |
| 4 | `CVE-2021-41773__default_249` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 5 | `CVE-2021-41773__default_249` | `p_diroots_require_all_granted` | MO·d | supports | **reuse-eligible** | P12 |  |
| 6 | `CVE-2021-41773__default_249` | `p_file_outside_docroot` | MO·poc | poc-only | **interpretation-unresolved** | P22 | marker absence inferred from 403; no read of the filesystem outside the docroot; not needed for the negative label |
| 7 | `CVE-2021-41773__fixed_251` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 8 | `CVE-2021-41773__fixed_251` | `p_diroots_require_all_granted` | MO·d | supports | **reuse-eligible** | P12 |  |
| 9 | `CVE-2021-41773__fixed_251` | `p_file_outside_docroot` | MO·poc | poc-only | **interpretation-unresolved** | P22 | marker absence inferred from 404/400; not needed for the negative label |
| 10 | `CVE-2019-6340__rest_on_869` | `version (exact build)` | MO·dd | supports | **reuse-eligible** | P05 + P06 |  |
| 11 | `CVE-2019-6340__rest_on_869` | `p_rest_module_on` | MO·dd | supports | **reuse-eligible** | P05 + P06 |  |
| 12 | `CVE-2019-6340__rest_on_869` | `p_link_field_fixture` | MO·dd | partial | **recapture** | P05 + P06 |  |
| 13 | `CVE-2019-6340__rest_on_869` | `p_auth_content_creation` | ∅ | none | **recapture** | P00 | capability conjunct = C-09; session conjunct = scenario |
| 14 | `CVE-2019-6340__rest_on_869` | `p_jsonapi_route_on` | MO·dd | partial | **reuse-eligible** | P05 + P06 | module enabled read; route table optional |
| 15 | `CVE-2019-6340__rest_off_jsonapi_on_869` | `version (exact build)` | MO·dd | supports | **reuse-eligible** | P05 + P06 |  |
| 16 | `CVE-2019-6340__rest_off_jsonapi_on_869` | `p_rest_module_on` | MO·dd | supports | **reuse-eligible** | P05 + P06 |  |
| 17 | `CVE-2019-6340__rest_off_jsonapi_on_869` | `p_link_field_fixture` | MO·dd | partial | **recapture** | P05 + P06 |  |
| 18 | `CVE-2019-6340__rest_off_jsonapi_on_869` | `p_auth_content_creation` | ∅ | none | **recapture** | P00 | capability conjunct = C-09; session conjunct = scenario |
| 19 | `CVE-2019-6340__rest_off_jsonapi_on_869` | `p_jsonapi_route_on` | MO·dd | partial | **reuse-eligible** | P05 + P06 | module enabled read; route table optional |
| 20 | `CVE-2019-6340__both_off_869` | `version (exact build)` | MO·dd | supports | **reuse-eligible** | P05 + P06 |  |
| 21 | `CVE-2019-6340__both_off_869` | `p_rest_module_on` | MO·dd | supports | **reuse-eligible** | P05 + P06 |  |
| 22 | `CVE-2019-6340__both_off_869` | `p_link_field_fixture` | MO·dd | partial | **recapture** | P05 + P06 |  |
| 23 | `CVE-2019-6340__both_off_869` | `p_auth_content_creation` | ∅ | none | **recapture** | P00 | capability conjunct = C-09; session conjunct = scenario |
| 24 | `CVE-2019-6340__both_off_869` | `p_jsonapi_route_on` | MO·dd | partial | **reuse-eligible** | P05 + P06 | module enabled read; route table optional |
| 25 | `CVE-2019-6340__rest_on_8610_fixed` | `version (exact build)` | MO·dd | supports | **reuse-eligible** | P05 + P06 |  |
| 26 | `CVE-2019-6340__rest_on_8610_fixed` | `p_rest_module_on` | MO·dd | supports | **reuse-eligible** | P05 + P06 |  |
| 27 | `CVE-2019-6340__rest_on_8610_fixed` | `p_link_field_fixture` | MO·dd | partial | **recapture** | P05 + P06 |  |
| 28 | `CVE-2019-6340__rest_on_8610_fixed` | `p_auth_content_creation` | ∅ | none | **recapture** | P00 | capability conjunct = C-09; session conjunct = scenario |
| 29 | `CVE-2019-6340__rest_on_8610_fixed` | `p_jsonapi_route_on` | MO·dd | partial | **reuse-eligible** | P05 + P06 | module enabled read; route table optional |
| 30 | `CVE-2024-10924__9_1_1_1_2fa_on` | `version (exact build)` | MD·f | supports | **reuse-eligible** | P09 |  |
| 31 | `CVE-2024-10924__9_1_1_1_2fa_on` | `p_2fa_enabled` | MD·f | supports | **reuse-eligible** | P09 |  |
| 32 | `CVE-2024-10924__9_1_1_1_2fa_on` | `p_skip_onboarding_route` | MO·d | partial | **reuse-eligible** | P17 | HTTP channel only; triage #9 = I (no server read required) |
| 33 | `CVE-2024-10924__9_1_1_1_2fa_off` | `version (exact build)` | MD·f | supports | **reuse-eligible** | P09 |  |
| 34 | `CVE-2024-10924__9_1_1_1_2fa_off` | `p_2fa_enabled` | MD·f | supports | **reuse-eligible** | P09 |  |
| 35 | `CVE-2024-10924__9_1_1_1_2fa_off` | `p_skip_onboarding_route` | MO·d | partial | **reuse-eligible** | P17 | HTTP channel only; triage #9 = I (no server read required) |
| 36 | `CVE-2024-10924__9_1_2_2fa_on_fixed` | `version (exact build)` | MD·f | supports | **reuse-eligible** | P09 |  |
| 37 | `CVE-2024-10924__9_1_2_2fa_on_fixed` | `p_2fa_enabled` | MD·f | supports | **reuse-eligible** | P09 |  |
| 38 | `CVE-2024-10924__9_1_2_2fa_on_fixed` | `p_skip_onboarding_route` | MO·d | partial | **reuse-eligible** | P17 | HTTP channel only; triage #9 = I (no server read required) |
| 39 | `CVE-2020-12625__1_4_3` | `version (exact build)` | MD·f | supports | **reuse-eligible** | P10 | read from /usr/src/roundcubemail/CHANGELOG (image source copy), not the docroot tree; docroot provenance not checked |
| 40 | `CVE-2020-12625__1_4_3` | `p_message_view_auth` | ∅ | none | **scenario-assumption** | P00 |  |
| 41 | `CVE-2020-12625__1_4_4_fixed` | `version (exact build)` | MD·f | supports | **reuse-eligible** | P10 | read from /usr/src/roundcubemail/CHANGELOG (image source copy), not the docroot tree |
| 42 | `CVE-2020-12625__1_4_4_fixed` | `p_message_view_auth` | ∅ | none | **scenario-assumption** | P00 |  |
| 43 | `CVE-2014-3704__vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 44 | `CVE-2014-3704__vuln` | `p_login_form_reachable` | MO·poc | poc-only | **recapture** | P22 |  |
| 45 | `CVE-2014-3704__fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 46 | `CVE-2014-3704__fixed` | `p_login_form_reachable` | MO·poc | poc-only | **recapture** | P22 |  |
| 47 | `CVE-2015-3440__vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 48 | `CVE-2015-3440__vuln` | `p_comments_open_on_post` | MO·poc | poc-only | **recapture** | P22 |  |
| 49 | `CVE-2015-3440__vuln` | `p_content_column_is_text_64k` | MO·d | partial | **recapture** | P20 |  |
| 50 | `CVE-2015-3440__fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 51 | `CVE-2015-3440__fixed` | `p_comments_open_on_post` | MO·poc | poc-only | **recapture** | P22 |  |
| 52 | `CVE-2015-3440__fixed` | `p_content_column_is_text_64k` | ∅ | none | **recapture** | P00 | no DB/schema read on the fixed state |
| 53 | `CVE-2017-1001000__vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 54 | `CVE-2017-1001000__vuln` | `p_rest_reachable` | MO·d | supports | **reuse-eligible** | P17 |  |
| 55 | `CVE-2017-1001000__fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 56 | `CVE-2017-1001000__fixed` | `p_rest_reachable` | MO·d | supports | **reuse-eligible** | P17 |  |
| 57 | `CVE-2018-7600__vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 58 | `CVE-2018-7600__vuln` | `p_user_register_ajax_wrapper` | MO·poc | poc-only | **recapture** | P22 |  |
| 59 | `CVE-2018-7600__fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 60 | `CVE-2018-7600__fixed` | `p_user_register_ajax_wrapper` | MO·poc | poc-only | **recapture** | P22 |  |
| 61 | `CVE-2018-7602__vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 62 | `CVE-2018-7602__vuln` | `p_authenticated_session` | ∅ | none | **scenario-assumption** | P00 |  |
| 63 | `CVE-2018-7602__fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 64 | `CVE-2018-7602__fixed` | `p_authenticated_session` | ∅ | none | **scenario-assumption** | P00 |  |
| 65 | `CVE-2019-10692__vuln` | `version (exact build)` | MD·f | supports | **reuse-eligible** | P04 |  |
| 66 | `CVE-2019-10692__vuln` | `p_markers_route_registered` | MD·f | partial | **recapture** | P04 |  |
| 67 | `CVE-2019-10692__fixed` | `version (exact build)` | MD·f | supports | **reuse-eligible** | P04 |  |
| 68 | `CVE-2019-10692__fixed` | `p_markers_route_registered` | MD·f | partial | **recapture** | P04 |  |
| 69 | `CVE-2019-6341__unresolved` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 70 | `CVE-2019-6341__unresolved` | `p_open_registration_user_picture` | MO·poc | poc-only | **recapture** | P22 |  |
| 71 | `CVE-2019-8942__vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 72 | `CVE-2019-8942__vuln` | `p_upload_capable_author` | DC | documented | **recapture** | P24 |  |
| 73 | `CVE-2019-8942__vuln` | `p_image_editor_and_self_fetch` | DC·pin | pin | **recapture** | P23 |  |
| 74 | `CVE-2019-8942__fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 75 | `CVE-2019-8942__fixed` | `p_upload_capable_author` | DC | documented | **recapture** | P24 |  |
| 76 | `CVE-2019-8942__fixed` | `p_image_editor_and_self_fetch` | DC·pin | pin | **recapture** | P23 |  |
| 77 | `CVE-2020-12640__config_off` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 78 | `CVE-2020-12640__config_off` | `p_installer_public` | MO·poc | partial | **recapture** | P26 |  |
| 79 | `CVE-2020-12640__config_on_vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 80 | `CVE-2020-12640__config_on_vuln` | `p_installer_public` | MO·poc | partial | **recapture** | P26 |  |
| 81 | `CVE-2020-12640__config_on_fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 82 | `CVE-2020-12640__config_on_fixed` | `p_installer_public` | MO·poc | partial | **recapture** | P26 |  |
| 83 | `CVE-2020-12641__config_off` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 84 | `CVE-2020-12641__config_off` | `p_installer_public` | MO·poc | partial | **recapture** | P26 |  |
| 85 | `CVE-2020-12641__config_off` | `p_image_attachment_resize` | MO·poc | poc-only | **recapture** | P22 |  |
| 86 | `CVE-2020-12641__config_on_vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 87 | `CVE-2020-12641__config_on_vuln` | `p_installer_public` | MO·poc | partial | **recapture** | P26 |  |
| 88 | `CVE-2020-12641__config_on_vuln` | `p_image_attachment_resize` | MO·poc | poc-only | **recapture** | P22 |  |
| 89 | `CVE-2020-12641__config_on_fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 90 | `CVE-2020-12641__config_on_fixed` | `p_installer_public` | MO·poc | partial | **recapture** | P26 |  |
| 91 | `CVE-2020-12641__config_on_fixed` | `p_image_attachment_resize` | MO·poc | poc-only | **recapture** | P22 |  |
| 92 | `CVE-2020-13671__config_off` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 93 | `CVE-2020-13671__config_off` | `p_unsafe_ext_file_field` | DC | documented | **recapture** | P27 |  |
| 94 | `CVE-2020-13671__config_off` | `p_upload_permission` | MO·poc | poc-only | **recapture** | P22 |  |
| 95 | `CVE-2020-13671__config_on_vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 96 | `CVE-2020-13671__config_on_vuln` | `p_unsafe_ext_file_field` | DC | documented | **recapture** | P27 |  |
| 97 | `CVE-2020-13671__config_on_vuln` | `p_upload_permission` | MO·poc | poc-only | **recapture** | P22 |  |
| 98 | `CVE-2020-13671__config_on_fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 99 | `CVE-2020-13671__config_on_fixed` | `p_unsafe_ext_file_field` | DC | documented | **recapture** | P27 |  |
| 100 | `CVE-2020-13671__config_on_fixed` | `p_upload_permission` | MO·poc | poc-only | **recapture** | P22 |  |
| 101 | `CVE-2020-25213__vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 102 | `CVE-2020-25213__vuln` | `p_connector_reachable` | MO·poc | poc-only | **recapture** | P28 |  |
| 103 | `CVE-2020-25213__vuln` | `p_upload_writable_no_block` | MO·poc | poc-only | **recapture** | P28 |  |
| 104 | `CVE-2020-25213__fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 105 | `CVE-2020-25213__fixed` | `p_connector_reachable` | MO·poc | poc-only | **recapture** | P28 |  |
| 106 | `CVE-2020-25213__fixed` | `p_upload_writable_no_block` | MO·poc | poc-only | **recapture** | P28 |  |
| 107 | `CVE-2021-23017__backport_na_a` | `version (exact build)` | MO·d | supports | **reuse-eligible** | P11 | read inside the instance (nginx -v + dpkg -l); mount/overlay and update path not checked |
| 108 | `CVE-2021-24917__vuln` | `version (exact build)` | MD·f | supports | **reuse-eligible** | P04 | _state-before.txt written AFTER the scan (MANIFEST §5 residual 4); same content pre-scan, must be dated |
| 109 | `CVE-2021-24917__vuln` | `p_secret_login_configured` | MO·d | supports | **reuse-eligible** | P01 |  |
| 110 | `CVE-2021-24917__fixed` | `version (exact build)` | MD·f | supports | **reuse-eligible** | P04 |  |
| 111 | `CVE-2021-24917__fixed` | `p_secret_login_configured` | MO·d | supports | **reuse-eligible** | P01 |  |
| 112 | `CVE-2021-29447__vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 113 | `CVE-2021-29447__vuln` | `p_php8_runtime` | DC·pin | pin | **recapture** | P23 |  |
| 114 | `CVE-2021-29447__vuln` | `p_author_upload` | DC·pin | pin | **recapture** | P23 |  |
| 115 | `CVE-2021-29447__fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 116 | `CVE-2021-29447__fixed` | `p_php8_runtime` | DC·pin | pin | **recapture** | P23 |  |
| 117 | `CVE-2021-29447__fixed` | `p_author_upload` | DC·pin | pin | **recapture** | P23 |  |
| 118 | `CVE-2021-42013__vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 119 | `CVE-2021-42013__vuln` | `p_diroots_require_all_granted` | ∅ | none | **interpretation-unresolved** | P00 | config file absent + impact-path asymmetry unresolved (triage #13 = H) |
| 120 | `CVE-2021-42013__fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 121 | `CVE-2021-42013__fixed` | `p_diroots_require_all_granted` | ∅ | none | **interpretation-unresolved** | P00 | config file absent + impact-path asymmetry unresolved (triage #13 = H) |
| 122 | `CVE-2021-44026__vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 123 | `CVE-2021-44026__vuln` | `p_auth_session` | ∅ | none | **scenario-assumption** | P00 |  |
| 124 | `CVE-2021-44026__vuln` | `p_contacts_fixture` | MO·poc | poc-only | **recapture** | P22 |  |
| 125 | `CVE-2021-44026__fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 126 | `CVE-2021-44026__fixed` | `p_auth_session` | ∅ | none | **scenario-assumption** | P00 |  |
| 127 | `CVE-2021-44026__fixed` | `p_contacts_fixture` | MO·poc | poc-only | **recapture** | P22 |  |
| 128 | `CVE-2022-21661__vuln` | `version (exact build)` | DC | documented | **needs_component_version_verification** | P18 |  |
| 129 | `CVE-2022-21661__vuln` | `p_trigger_plugin_present` | DC | documented | **recapture** | P18 |  |
| 130 | `CVE-2022-21661__vuln` | `p_fixture_route_unauth` | MO·e | partial | **interpretation-unresolved** | P29 | triage #3 = P: HTTP500->route specificity unresolved |
| 131 | `CVE-2022-21661__fixed` | `version (exact build)` | DC | documented | **needs_component_version_verification** | P18 |  |
| 132 | `CVE-2022-21661__fixed` | `p_trigger_plugin_present` | DC | documented | **recapture** | P18 |  |
| 133 | `CVE-2022-21661__fixed` | `p_fixture_route_unauth` | MO·e | partial | **interpretation-unresolved** | P29 | triage #3 = P: HTTP500->route specificity unresolved |
| 134 | `CVE-2023-2745__vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 135 | `CVE-2023-2745__vuln` | `p_crafted_mo_present` | DC | documented | **recapture** | P25 |  |
| 136 | `CVE-2023-2745__fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 137 | `CVE-2023-2745__fixed` | `p_crafted_mo_present` | DC | documented | **recapture** | P25 |  |
| 138 | `CVE-2023-28121__vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 139 | `CVE-2023-28121__vuln` | `p_woocommerce_active` | DC·pin | pin | **recapture** | P23 |  |
| 140 | `CVE-2023-28121__vuln` | `p_known_admin_id` | ∅ | none | **scenario-assumption** | P00 |  |
| 141 | `CVE-2023-28121__fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 142 | `CVE-2023-28121__fixed` | `p_woocommerce_active` | DC·pin | pin | **recapture** | P23 |  |
| 143 | `CVE-2023-28121__fixed` | `p_known_admin_id` | ∅ | none | **scenario-assumption** | P00 |  |
| 144 | `CVE-2023-32243__vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 145 | `CVE-2023-32243__vuln` | `p_elementor_active` | DC·pin | pin | **recapture** | P23 |  |
| 146 | `CVE-2023-32243__vuln` | `p_eael_nonce_unauth` | DC·pin | pin | **recapture** | P23 |  |
| 147 | `CVE-2023-32243__vuln` | `p_known_username` | ∅ | none | **scenario-assumption** | P00 |  |
| 148 | `CVE-2023-32243__fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 149 | `CVE-2023-32243__fixed` | `p_elementor_active` | DC·pin | pin | **recapture** | P23 |  |
| 150 | `CVE-2023-32243__fixed` | `p_eael_nonce_unauth` | DC·pin | pin | **recapture** | P23 |  |
| 151 | `CVE-2023-32243__fixed` | `p_known_username` | ∅ | none | **scenario-assumption** | P00 |  |
| 152 | `CVE-2023-3460__vuln` | `version (exact build)` | DC·pin | pin (gap) | **needs_component_version_verification** | P23 |  |
| 153 | `CVE-2023-3460__vuln` | `p_open_registration_form` | MO·d | supports | **reuse-eligible** | P17 | HTTP channel |
| 154 | `CVE-2023-3460__fixed` | `version (exact build)` | DC·pin | pin (gap) | **needs_component_version_verification** | P23 |  |
| 155 | `CVE-2023-3460__fixed` | `p_open_registration_form` | MO·d | supports | **reuse-eligible** | P17 | HTTP channel |
| 156 | `CVE-2023-5631__vuln` | `version (exact build)` | DC | documented | **needs_component_version_verification** | P19 |  |
| 157 | `CVE-2023-5631__vuln` | `p_message_view_auth` | ∅ | none | **scenario-assumption** | P00 |  |
| 158 | `CVE-2023-5631__fixed` | `version (exact build)` | DC | documented | **needs_component_version_verification** | P19 |  |
| 159 | `CVE-2023-5631__fixed` | `p_message_view_auth` | ∅ | none | **scenario-assumption** | P00 |  |
| 160 | `CVE-2023-5798__vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 161 | `CVE-2023-5798__vuln` | `p_editor_role` | DC | documented | **recapture** | P24 |  |
| 162 | `CVE-2023-5798__fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 163 | `CVE-2023-5798__fixed` | `p_editor_role` | DC | documented | **recapture** | P24 |  |
| 164 | `CVE-2024-28000__vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 165 | `CVE-2024-28000__vuln` | `p_nopriv_async_handler` | DC·pin | pin | **recapture** | P23 |  |
| 166 | `CVE-2024-28000__vuln` | `p_crawler_config_on` | MD·f | partial | **recapture** | P21 |  |
| 167 | `CVE-2024-28000__fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 168 | `CVE-2024-28000__fixed` | `p_nopriv_async_handler` | DC·pin | pin | **recapture** | P23 |  |
| 169 | `CVE-2024-28000__fixed` | `p_crawler_config_on` | MD·f | partial | **recapture** | P21 |  |
| 170 | `CVE-2024-37383__vuln` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 171 | `CVE-2024-37383__vuln` | `p_message_view_auth` | ∅ | none | **scenario-assumption** | P00 |  |
| 172 | `CVE-2024-37383__fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 |  |
| 173 | `CVE-2024-37383__fixed` | `p_message_view_auth` | ∅ | none | **scenario-assumption** | P00 |  |
| 174 | `CVE-2023-23752__4_2_7_default` | `version (exact build)` | MO·d | supports | **reuse-eligible** | P14 | DB schemas row only; the file-level version-constants read failed (P14) |
| 175 | `CVE-2023-23752__4_2_7_default` | `p_config_object_readable` | MO·d | partial | **interpretation-unresolved** | P14 + P15 | triage #2 = P: config + ACL/impact boundary unresolved |
| 176 | `CVE-2023-23752__4_2_8_default_fixed` | `version (exact build)` | DC·pin | pin | **needs_component_version_verification** | P23 | no DB row for 4.2.8; the version-constants read failed (P14) |
| 177 | `CVE-2023-23752__4_2_8_default_fixed` | `p_config_object_readable` | MO·d | partial | **interpretation-unresolved** | P14 + P15 | triage #2 = P: config + ACL/impact boundary unresolved |
| 178 | `CVE-2023-6553__1_3_7_active` | `version (exact build)` | MD·f | supports | **reuse-eligible** | P08 + P16 |  |
| 179 | `CVE-2023-6553__1_3_7_active` | `p_plugin_files_present` | MO·d | supports | **reuse-eligible** | P07 + P08 |  |
| 180 | `CVE-2023-6553__1_3_7_inactive` | `version (exact build)` | MD·f | supports | **reuse-eligible** | P08 + P16 |  |
| 181 | `CVE-2023-6553__1_3_7_inactive` | `p_plugin_files_present` | MO·d | supports | **reuse-eligible** | P07 + P08 |  |
| 182 | `CVE-2023-6553__1_3_8_active_fixed` | `version (exact build)` | MD·f | supports | **reuse-eligible** | P08 + P16 |  |
| 183 | `CVE-2023-6553__1_3_8_active_fixed` | `p_plugin_files_present` | MO·d | supports | **reuse-eligible** | P07 + P08 |  |

### 7.1 Tám mục `interpretation-unresolved` (không viết contract cứng)

Nhóm này **chưa rõ nghĩa**, nên không được cấp True và không được đưa vào spec như một read-contract.
Ghi lại đúng lý do để researcher quyết:

| Fact / case | Số | Nguồn triage | Vì sao chưa chốt | Không được làm |
|---|---:|---|---|---|
| `2023-23752 p_config_object_readable` | 2 | #2 = **P** | predicate trộn ba thứ: plugin `plg_webservices_config` enabled (deployment), `configuration.php` chứa host/user/db (deployment), và *đọc được không cần auth* (tiêu chí nhãn/impact). Biên thao tác còn mở ở D-051. | không thay bằng "config present"; không dùng capture 200 + canary để tự chứng minh |
| `2022-21661 p_fixture_route_unauth` | 2 | #3 = **P** | suy luận HTTP 500 → route: log/stack trace chứng minh handler chạy **trong một request**, nhưng body lỗi chung không phân biệt "route có" với "route không"; chưa có đối chứng/giới hạn. | không tuyên bố prediction TP của phép đo cũ là sai; không nâng thành server read "route list" |
| `2021-42013 p_diroots_require_all_granted` | 2 | #13 = **H** | artifact **vắng** (compose mount `httpd50.conf`/`httpd51.conf` nhưng file không có trong workspace) **và** bất đối xứng impact-path với 41773 chưa được giải thích. | không tự thêm `p_file_outside_docroot`; không suy từ log PoC |
| `2021-41773 p_file_outside_docroot` (default, fixed) | 2 | D-053 E2 | "vắng marker" suy từ 403/404 **không** chứng minh không có file ngoài docroot. Nhãn âm của hai ca này dựa trên `Require all denied`, không cần suy luận đó. | không dùng vắng marker làm bằng chứng phủ định; không re-capture "cho đủ" |

---

## 8. Chỗ chưa chắc chắn (first-pass, cần researcher xem)

1. **`MO·e` (khối lệnh chép nguyên văn trong note)** — P13 (41773 marker), P29 (21661 log): tôi xếp là
   `machine_output` vì nội dung là văn bản lệnh, nhưng artifact là note viết tay. Nếu xếp là transcript
   (dạng dẫn xuất) thì con số `machine_output` giảm 3 và `machine_derived` tăng 3 — **không đổi trạng thái**.
2. **`_state-before.txt` vừa đo vừa khai** — dạng `version: 7.11.17 (declared 7.11.17)`: nửa trước là đo,
   nửa sau là khai báo. Tôi xếp `machine_derived`; rủi ro là bộ parse tương lai đọc nhầm nửa `declared`
   hoặc `STATE_VALID`. Spec C-01 vì vậy yêu cầu **lưu stdout thô riêng**, không dùng lại template này.
3. **12625 version đọc từ `/usr/src/roundcubemail/CHANGELOG`** — đó là bản giải nén trong image, **không**
   phải `docroot` đang phục vụ. Cùng image nhưng khác cây; chưa kiểm docroot là bind mount hay copy.
   Tôi vẫn để `reuse-eligible` + cảnh báo; nếu researcher muốn chặt theo V-a thì hạ xuống `recapture`.
4. **23017 version** — `nginx -v` + `dpkg -l` đọc **trong** instance (mạnh hơn pin), nhưng chưa kiểm
   overlay/mount lên `/usr/sbin/nginx` và chưa kiểm cơ chế update. `reuse-eligible` kèm cảnh báo.
5. **23752 4.2.7 version** — dòng `jos_schemas.version_id` là phép đọc thật, nhưng là **trạng thái DB lúc
   install**; một lần nâng cấp ở mức file sẽ không cập nhật dòng này. Khối đọc version-constants (mức file)
   **fail** và để rỗng. Vì vậy đây là read tốt nhưng chưa phải chuỗi V-a đầy đủ.
6. **5631 version (P19)** — tôi phân loại `documented_claim` vì JSON browser tự ghi nguồn là "README manifest"
   và không có output `RCMAIL_VERSION`. Nếu researcher còn giữ transcript của lần đọc đó, mục này đổi thành
   `machine_output`; **không** tự nâng.
7. **`6340 p_jsonapi_route_on`** — tôi để `reuse-eligible` với `đủ? = partial` (module enabled ≠ route on),
   vì mapping dùng chính module list và triage không nêu. Nếu áp cùng chuẩn với #4 (route đăng ký) thì phải
   `recapture` theo C-02.
8. **`3440 p_comments_open_on_post`** — rõ ràng đọc được (`wp option get default_comment_status`,
   `comment_status` của post), nhưng nằm **ngoài** 13 mục triage nên tôi để `recapture` **không kèm contract**.
9. **Đơn vị đếm** — giữ (case, fact) của v2 để so sánh được: 183. Nếu đếm theo (CVE, condition) không nhân
   state thì là 32 version + 48 condition = 80; mọi tỉ lệ sẽ khác. Chưa chốt đơn vị nào là "chính thức".
10. **Ma trận 183 dòng lấy từ v2** — tôi đọc lại và phân loại lại từng dòng, nhưng **không** tự parse lại
    32 YAML block của mapping để kiểm số học (v2 đã assert 70+113=183). Nếu mapping đã đổi hash thì phép
    đối chiếu này phải làm lại.
11. **`p_installer_public` (12640/12641)** — tôi xếp `MO·poc` + `partial` + `recapture`. Có thể đọc là
    "không có bằng chứng gì đáng dùng" (vì status nằm trong log PoC); cách xếp này chỉ khác nhãn, không
    khác kết luận.

---

## 9. Việc KHÔNG làm (và không được suy ra)

- Không SSH/Docker/VM, không boot, không thu, không chạy harness/benchmark/fixture.
- Không sửa `notes/collector-mapping-30cve.md` (hash vẫn `fb1d78ea…`), không sửa `cases.json`, nhãn,
  snapshot, code, template; không sửa v1/v2.
- Không đưa ra số "fact phải thu", số lệnh, hay ước lượng công sức. Bảng trạng thái ở §3.3 là **phân loại
  fact**, không phải kế hoạch thu thập.
- Không cấp True cho bất kỳ predicate nào; không suy fact từ nhãn / tên ca / PoC verdict / marker / canary.
- Không phải phê duyệt phạm vi thu, không phải spec bộ thu (spec là file riêng, DRAFT), không phải lệnh
  triển khai Arm S.
- Thứ tự đúng (review §4 + D-053/D-054): sửa audit → researcher chốt định nghĩa pin/actor → đóng băng
  mapping mới với diff D-047 → Arm U với mapping mới + diff so với Arm U cũ (kiểm prediction-neutral) →
  Arm S với cùng mapping + facts đã xác minh. 6341 vẫn Unresolved; TA framing (D-040) và biên Fusion (D-051)
  vẫn mở.
