# Arm S — Audit "server facts" v2 (sửa theo review 2026-10-28 + projection D-047)

> **TRẠNG THÁI: DRAFT — KHÔNG ĐÓNG BĂNG.** Ngày 2026-10-29. Người thực hiện: engineer (DeepSeek V4.1 Flash),
> theo yêu cầu của researcher. Đây là **bản sửa của** `notes/arm-s-facts-audit-2026-10-28.md` (v1) sau
> `reviews/Ra_soat_audit_Arm_S_va_pham_vi_thu_2026-10-28.md` (D-052 addendum) và
> `reviews/Phan_loai_diff_D047_fixture_actor_2026-10-29.md` + `notes/d047-minimal-diff-2026-10-29.md` (D-053 PROPOSED).
>
> **Phạm vi lần này: READ-ONLY tuyệt đối.** Không SSH / Docker / VM, không boot container, không thu cấu hình mới,
> không sửa `notes/collector-mapping-30cve.md`, `cases.json`, code/nhãn/template/snapshot, không chạy harness/benchmark/fixture.
> Mọi con số dưới đây là **đếm lại trên artifact đã có**, không phải đo mới, không phải kết quả thí nghiệm.
> File v1 `notes/arm-s-facts-audit-2026-10-28.md` **giữ nguyên** để đối chiếu.
>
> **Neo tham chiếu (kiểm lại trong lần đọc này):** `notes/collector-mapping-30cve.md` sha256
> `fb1d78ea18d631abb6a093296d40a71d3bf81959ef2f20b063d657be492106fb` (= D-037 như amended bởi D-042) — **khớp**;
> `experiments/methods/data/cases.json` = 70 case / 32 CVE ID. D-047 (ACCEPTED, biên L1) là quyết định đang có hiệu lực;
> D-052/D-053 vẫn **PROPOSED** — file này không phải phê duyệt phạm vi thu, không phải lệnh sửa mapping.

---

## 0. Tóm tắt

| Hạng mục | v2 |
|---|---|
| Đơn vị đếm | **(case, fact)** — 70 fact `version` + fact điều kiện (union `paths[].all_of` × case) |
| Inventory **trước** projection | **195** = 70 version + 125 điều kiện (54 cặp (CVE, condition)) |
| Projection D-047 (chỉ 6 predicate nhóm A) | −6 cặp / −12 fact điều kiện → **183** = 70 + 113 (48 cặp) |
| Inventory **sau** projection | **183 mục** — **KHÔNG phải** khối lượng phải thu |
| `valid_server_read` | **56** (version 22 + điều kiện 34); trong đó chỉ **4** có raw verbatim, **52** là "recorded" |
| `deployment_definition (pin)` | **68** (version 48 + điều kiện 20) — tái lập được, **không** phải đọc trạng thái đang chạy |
| `circular` | **25** |
| `http_only` | **10** |
| `missing` | **10** — cộng `circular` = **35 fact cần thu mới** (strict server-read) |
| `actor_assumption` (nhóm D) | **14** fact / 7 CVE / 14 case — giả định kịch bản, **không thu bằng lệnh** |
| `non_server_fact` | **0** trong 183 (12 fact thuộc lớp này đã bị D-047 loại khỏi path) |

Ba điểm cần researcher chốt (không phải kết luận của file này):

1. **`pin` (68) có được tính là bằng chứng server không?** Review 10-28 §1 nói **không** dùng image digest đơn độc làm
   phiên bản app/plugin; pin chỉ hỗ trợ provenance + phát hiện lệch. Nếu theo đúng câu đó, 48 fact version `pin` cần
   **xác minh thành phần thực tế**, không phải "đã có".
2. **52/56 `valid_server_read` chỉ là "recorded"** (giá trị được ghi lại, không có stdout verbatim + argv) → muốn dùng
   làm bằng chứng đóng băng thì phải re-capture; đây là cùng chuẩn review §3.7 đòi.
3. **`http_only` (10)**: theo review §3.5, Arm S = HTTP hiện có + quan sát nội bộ bổ sung, nên HTTP không tự bị cấm —
   nhưng phải ghi rõ đó là **bằng chứng HTTP dùng chung**, không phải server read.

---

## 1. Các lỗi đã sửa so với v1

| # | Nguồn review | Lỗi trong v1 | Sửa trong v2 | Ảnh hưởng số |
|---|---|---|---|---|
| 1 | §3.1 | `CVE-2021-41773` version (3 case) gắn `SR` chỉ nhờ `docker ps`/image digest | Hạ xuống **`deployment_definition (pin)`**: file `01-containers.txt` chỉ có image ID/digest; **không** có `httpd -v`, **không** có chuỗi nối digest→version; cặp digest↔2.4.49/2.4.51 là khai báo README | version SR 18→15, DEF 45→48 |
| 2 | §3.2 | `2015-3440 p_content_column_is_text_64k` gắn `SR` (vuln) | **`circular`**: `len=145/65535 (pos=13)` là proxy **đo sau PoC**, không chứng minh schema/kiểu cột; cần `SHOW CREATE TABLE`. State fixed vẫn `missing` | SR −1, CIRC +1 |
| 3 | §3.2 | `2024-10924 p_skip_onboarding_route` gắn `SR` (3 case) | **`missing`**: khối ground-truth chỉ có version/2FA/user; đọc cấu hình 2FA **không** chứng minh route được đăng ký. Probe 400/404 là HTTP (Arm U) | SR −3, MISS +3 |
| 4 | §3.2 | "63 = 46 SR + 17 SRS" đọc như số fact đã xác minh dùng được | **Tách `valid_server_read` thành raw (4) / recorded (52)**: 17 SRS không có output gốc theo đúng định nghĩa của v1, và phần lớn "SR" cũng chỉ là ghi chép giá trị | 63 không còn được dùng làm "đã xác minh" |
| 5 | §3.2 | Tỷ lệ §2.1 ghi 23,4 % / 8,6 % | Sửa thành **46/195 = 23,6 %**, **17/195 = 8,7 %** (v1 làm tròn xuống). Sau sửa lỗi #1–#3, số SR/SRS của v1 không còn dùng làm tỷ lệ chính — xem §4.3 | — |
| 6 | §3.3 | 24 fact actor-side bị xếp lẫn vào SR/DEF/CIRC | **Tách C và D**: `actor_assumption` (D) = **14** fact; **C** (capability/role đọc được ở server) = **10** fact giữ trong path, phân loại theo bằng chứng thật | DEF 37→20, +14 ACT (trên 125 điều kiện) |
| 7 | §3.4 | "4 CVE client-side luôn Unknown ở Arm S" quá rộng | Ghi rõ: `B=False` ⇒ NotApplicable nhánh a **dù** browser Unknown; chỉ build affected mới phụ thuộc phần còn lại của path. **6341 vẫn Unresolved, ngoài 69 ca chấm** — sửa path không thay ground truth | — |
| 8 | §3.5 | "43 fact phải thu lại" trình bày như khối lượng bắt buộc | **Bỏ cách đếm 43**; tính lại theo lớp sau projection (§4, §7). Thêm ghi chú: không cần ép mọi predicate có giá trị khi affected-build đã bị loại — đó là **lựa chọn bao phủ dữ liệu**, không phải điều kiện của luật suy luận | — |
| 9 | §3.6 | 3460: "bất nhất cần kiểm" dễ đọc thành drift runtime | Sửa thành **"khoảng hở provenance"**: README khai 2.6.6/2.6.7 nhưng zip trong workspace là 2.8.2/2.8.3; HTTP readme lúc capture ghi 2.6.6/2.6.7 ⇒ **không** có bằng chứng instance chạy 2.8.x | — |
| 10 | §3.7 | Ngưỡng "verified" dựa vào hash + tên state | Đưa **gate 7 điều kiện** vào §2.2 (nguồn/lệnh trong allowlist; đúng instance/component; đúng snapshot state; lệnh chạy được + parse được; trường dữ liệu thực sự hỗ trợ fact; phạm vi cấu hình **có hiệu lực**; provenance/raw lưu được **và** không lấy PoC/nhãn). Không đạt → Unknown kèm lý do; **không** nâng trạng thái probe HTTP bằng fact nội bộ | — |
| 11 | §3.2 (tinh thần) | 4 bước bị gộp làm 1 | Tách **(i) có file raw → (ii) đúng instance/state → (iii) nội dung đủ hỗ trợ fact → (iv) đủ kết luận predicate**; mỗi lớp chỉ ra bước nào đạt (§2.1) | — |
| 12 | (phát hiện khi đếm lại) | `2017-1001000 p_rest_reachable` gắn `CIRC` ("chỉ suy từ PoC") | **`http_only`**: `experiments/methods/captures-v2/CVE-2017-1001000/` có capture thô 200 + JSON `routes` (probe D-034 verified); v1 bỏ sót | CIRC −2, HTTP +2 |

Không sửa: nhãn ground truth, mapping, snapshot, code, template. Không có kết luận recall/precision nào trong file này.

---

## 2. Định nghĩa lớp (dùng cho toàn bộ bảng)

### 2.1 Bốn bước và lớp tương ứng

| Bước | Câu hỏi | Lớp đạt bước này |
|---|---|---|
| (i) | Có file raw/ghi chép **của chính lệnh đọc** trong workspace? | `valid_server_read` (raw) nếu stdout verbatim + lệnh xác định; `valid_server_read` (recorded) nếu chỉ có giá trị được ghi lại |
| (ii) | File đó có thuộc **đúng instance/state** của case? | cả hai lớp `valid_server_read`; nếu sai state → `missing` + `state_mismatch` |
| (iii) | Nội dung có **thực sự hỗ trợ đúng fact**? | nếu chỉ suy từ kết quả PoC/nhãn → `circular` |
| (iv) | Đủ để kết luận **predicate** (không chỉ một phần)? | nếu thiếu (vd chỉ chứng minh "file tồn tại", chưa chứng minh "attacker biết đường dẫn") → giữ lớp bằng chứng nhưng ghi `chưa đủ predicate` |

`deployment_definition (pin)` **không** đạt (i): nó là *định nghĩa triển khai* (compose/Dockerfile/script/zip-tarball pin/digest),
tái lập được nhưng không phải đọc trạng thái đang chạy. `http_only` là **kênh quan sát khác** (Arm U), không phải server read.
`actor_assumption` không thuộc (i)–(iv): là **giả định kịch bản**.

### 2.2 Bảng lớp

| Mã | Lớp | Nghĩa | Dùng cho Arm S? |
|---|---|---|---|
| `VSR` | `valid_server_read` | đọc đúng thành phần/state, nội dung hỗ trợ fact; sub = `raw` / `recorded` | ✅ (recorded cần re-capture để thành raw) |
| `DEF` | `deployment_definition (pin)` | compose/Dockerfile/script/archive/digest — tái lập được, **không** chứng minh state đang chạy | ⚠️ chỉ là provenance/kiểm lệch; **không** thay version thành phần |
| `CIRC` | `circular` | chỉ suy từ log PoC / bảng nhãn / tên ca / README verdict | ❌ |
| `HTTP` | `http_only` | chỉ có quan sát HTTP (kể cả trong log repro) | ⚠️ dùng lại được như HTTP (review §3.5), **không** phải server read |
| `MISS` | `missing` | không có nguồn nào trong workspace | → phải thu |
| `ACT` | `actor_assumption` | giả định về session/credential/knowledge của actor (nhóm D), hoặc phần knowledge của E2/E3 | ❌ không thu bằng lệnh đọc server → threat model |
| `NSF` | `non_server_fact` | browser render / victim click / hành động attacker / reachability phía attacker | ❌ (D-047 loại khỏi path) |

### 2.3 Gate "verified" (review §3.7) — áp cho tương lai, chưa áp cho file này

Một fact chỉ được coi là `valid_server_read (raw)` khi: (1) nguồn/lệnh nằm trong allowlist; (2) đúng instance **và**
component; (3) trạng thái được quan sát đúng snapshot; (4) lệnh chạy thành công + parse được; (5) trường dữ liệu thực sự
hỗ trợ fact; (6) phạm vi cấu hình **có hiệu lực** được xét (option bật ≠ route reachable; thư mục tồn tại ≠ endpoint public;
một config ≠ toàn bộ effective config); (7) provenance/raw lưu được và **không** lấy PoC/nhãn. Hash khớp chỉ chứng minh
bytes không đổi — không chứng minh nội dung đúng.

---

## 3. Projection D-047 (chỉ trên bảng tính — mapping KHÔNG bị sửa)

Loại khỏi `paths[].all_of` đúng 6 predicate nhóm A (exploitation-side), theo D-053:

| CVE | Predicate | Số fact (case) | Lớp v1 | Lớp v2 |
|---|---|---:|---|---|
| CVE-2019-6341 | `p_browser_executes_stored_file` | 1 | `CLIENT` | `non_server_fact` (exploitation-side) |
| CVE-2020-12625 | `p_browser_executes` | 2 | `CLIENT` | `non_server_fact` (exploitation-side) |
| CVE-2020-12640 | `p_attacker_writes_local_php` | 3 | `DEF` | `non_server_fact` (exploitation-side) |
| CVE-2021-29447 | `p_oob_attacker_reachable` | 2 | `CIRC` | `non_server_fact` (exploitation-side) |
| CVE-2023-5631 | `p_browser_renders_use_data_uri` | 2 | `CLIENT` | `non_server_fact` (exploitation-side) |
| CVE-2024-37383 | `p_victim_click` | 2 | `CLIENT` | `non_server_fact` (exploitation-side) |
| | **Tổng** | **12** | | |

Kiểm chứng số học **trên dữ liệu thật** (không ép khớp):

- Parse 32 YAML block của mapping đóng băng → union `paths.all_of` = **54 cặp (CVE, condition)**;
  nhân theo số case của từng CVE (lấy từ `cases.json`, **không** dùng nhãn) → **125** fact điều kiện; +70 version = **195**.
- Sau khi bỏ 6 predicate: **48 cặp**, **113** fact điều kiện, **183** mục inventory. → **khớp đúng 183**, không lệch.
- Inventory gồm **cả** ca Unresolved (`CVE-2019-6341__unresolved`, 1 case, 1 version + 1 điều kiện còn lại);
  mẫu chấm vẫn là **69** case — inventory ≠ mẫu chấm.
- 12 fact bị loại đều là `non_server_fact` (4 CVE client-side 7 fact + `p_attacker_writes_local_php` 3 +
  `p_oob_attacker_reachable` 2). Không fact nào trong 12 là thứ Arm S có thể đọc.

---

## 4. Đếm lại sau projection

### 4.1 Theo lớp (183)

| Lớp | Fact điều kiện | Fact version | **Tổng (183)** | % |
|---|---:|---:|---:|---:|
| `valid_server_read` | 34 | 22 | **56** | 30.6 % |
| `deployment_definition (pin)` | 20 | 48 | **68** | 37.2 % |
| `circular` | 25 | 0 | **25** | 13.7 % |
| `http_only` | 10 | 0 | **10** | 5.5 % |
| `missing` | 10 | 0 | **10** | 5.5 % |
| `actor_assumption` | 14 | 0 | **14** | 7.7 % |
| `non_server_fact` | 0 | 0 | **0** | 0.0 % |
| **Tổng** | **113** | **70** | **183** | 100 % |

### 4.2 Trước / sau projection (cùng thang v2)

| Lớp | Trước projection (195) | Sau projection (183) |
|---|---:|---:|
| `valid_server_read` | 56 | 56 |
| `deployment_definition (pin)` | 68 | 68 |
| `circular` | 25 | 25 |
| `http_only` | 10 | 10 |
| `missing` | 10 | 10 |
| `actor_assumption` | 14 | 14 |
| `non_server_fact` | 12 | 0 |
| **Tổng** | **195** | **183** |

### 4.3 Đối chiếu thang v1 (đã sửa lỗi #1–#3, #12) → thang v2 — trên 195 fact

| Lớp v1 (đã sửa lỗi đã xác nhận) | Số fact /195 | Lớp v2 tương ứng |
|---|---:|---|
| SR (raw, v1) | 39 | `valid_server_read` raw |
| SRS (side-record, v1) | 17 | `valid_server_read` recorded |
| DEF | 85 | `deployment_definition` + (một phần) `actor_assumption` |
| CIRC | 27 | `circular` + 2 `non_server_fact` |
| HTTP | 10 | `http_only` |
| MISS | 10 | `missing` |
| CLIENT | 7 | `non_server_fact` |
| **Tổng** | **195** | |

Đọc bảng này: `DEF 85` của v1 **không** phải 85 "pin hợp lệ" — nó gồm 68 `deployment_definition`, **14** `actor_assumption`
(v1 xếp DEF vì script cài tạo account/role) và **3** `non_server_fact` (`p_attacker_writes_local_php`).
Tương tự `CIRC 27` gồm 25 `circular` + 2 `non_server_fact`.

### 4.4 Tách `valid_server_read` (56)

| Sub | Version | Điều kiện | Tổng |
|---|---:|---:|---:|
| `raw` (stdout verbatim, lệnh xác định) | 1 | 3 | **4** |
| `recorded` (giá trị được ghi lại, không có raw) | 21 | 31 | **52** |
| **Tổng** | **22** | **34** | **56** |

`raw` chỉ có: `CVE-2021-23017` (nginx `dpkg -l`) và `CVE-2021-41773 p_diroots_require_all_granted` (config copy từ container, 3 case).
Toàn bộ 52 `recorded` còn lại cần re-capture nếu muốn dùng làm bằng chứng đóng băng (review §3.7) — kể cả các giá trị
"đọc thật" như `10924` plugin version (transcript trộn PoC) hay `6340` module list.

---

## 5. Phân loại theo CVE

### 5.1 Fact `version` (70 case / 32 CVE)

| CVE | Case | Lớp | Sub | Bằng chứng | Ghi chú |
|---|---:|---|---|---|---|
| CVE-2014-3704 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_batch1-stack/compose/docker-compose.yml + scripts/05-prep-drupal.sh | Pin: tag/map 7.31/7.32 + tarball URL. Script in VERSION từ core/lib/Drupal.php nhưng output không lưu. |
| CVE-2015-3440 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_batch3-stack/scripts/05-prep-core.sh | Pin: tarball 4.2.1 / develop 4.2.0; `wp_version` được in, output không lưu; chuỗi thật `4.2-src`. |
| CVE-2017-1001000 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_batch3-stack/compose/docker-compose.yml + README | Pin: digest 4.7.1/4.7.2; tag chỉ nằm trong comment/README. |
| CVE-2018-7600 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_batch1-stack/compose + scripts/05-prep-drupal.sh | Pin: 8.5.0/8.5.1. |
| CVE-2018-7602 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_batch1-stack/compose + scripts/05-prep-drupal.sh | Pin: 7.58/7.59. |
| CVE-2019-10692 | 2 | `valid_server_read` | recorded | experiments/methods/nuclei/scans-v12/CVE-2019-10692__{vuln,fixed}/_state-before.txt | wp-cli plugin version 7.11.17/7.11.18; phải bỏ phần `(declared …)` (R2). |
| CVE-2019-6340 | 4 | `valid_server_read` | recorded | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt (khối `-- ground truth --`); experiments/methods/nuclei/scans-v12/_6340-pre-before.txt | `drush status` ghi 8.6.9/8.6.10 — đọc đúng thành phần; transcript trộn PoC ⇒ chỉ trích khối ground-truth, nên re-capture raw. |
| CVE-2019-6341 | 1 | `deployment_definition (pin)` | — | experiments/26cve/_batch1-stack (8.6.12/8.6.13) | Pin; ca Unresolved nằm ngoài 69 ca chấm. |
| CVE-2019-8942 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_batch0-stack/compose + scripts/10-wp-install.sh | Pin: digest 5.0.0/5.0.1; `wp core version` được in, không lưu. |
| CVE-2020-12625 | 2 | `valid_server_read` | recorded | experiments/pilot-3cve/artifacts/http-verification.txt dòng 49/53 | `RELEASE 1.4.3/1.4.4` đọc từ CHANGELOG trong image (đúng thành phần, không bind mount) — nhưng chỉ có ghi chép, output thô không lưu. |
| CVE-2020-12640 | 3 | `deployment_definition (pin)` | — | experiments/26cve/_batch4-stack/compose (b4-rc-1443/1444 digest) | Pin; digest↔version chỉ qua comment README. |
| CVE-2020-12641 | 3 | `deployment_definition (pin)` | — | experiments/26cve/_batch4-stack/compose (b4-rc-1443/1444 digest) | Pin (cùng cặp image với 12640). |
| CVE-2020-13671 | 3 | `deployment_definition (pin)` | — | experiments/26cve/_batch1-stack (8.9.8/8.9.9) | Pin. |
| CVE-2020-25213 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_batch2-stack/releases/README.md | Pin: sha256 zip 6.0 / latest 8.0.6. |
| CVE-2021-23017 | 1 | `valid_server_read` | raw | experiments/26cve/CVE-2021-23017/artifacts/23017-nginx-observable-vs-truth.txt | `nginx version` + `dpkg -l` → 1.18.0-6ubuntu14.21 (đúng package của instance). |
| CVE-2021-24917 | 2 | `valid_server_read` | recorded | experiments/methods/nuclei/scans-v12/CVE-2021-24917__*/_state-before.txt; experiments/methods/captures-v4/_ground-truth-state-2026-10-25.txt §1 | 1.9 / 1.9.1 — recorded. |
| CVE-2021-29447 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_batch0-stack/compose (php8.0 digest) + README | Pin PHP 8.0.3/8.0.6; `php -v` chưa lưu. |
| CVE-2021-41773 | 3 | `deployment_definition (pin)` | — | experiments/reproduce-cve-2021-41773/01-containers.txt | **Sửa v1 (SR→DEF)**: file chỉ có image ID/digest; KHÔNG có `httpd -v` và không có chuỗi nối digest→version; cặp digest↔2.4.49/2.4.51 là khai báo README. |
| CVE-2021-42013 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_batch1a-stack/compose (digest 2.4.50/2.4.51) | Pin. |
| CVE-2021-44026 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_batch4-stack/compose (b4-rc-1411/1412) | Pin. |
| CVE-2022-21661 | 2 | `valid_server_read` | recorded | experiments/methods/captures-v4/_ground-truth-state-2026-10-25.txt §2 | `$wp_version = '5.8.2'/'5.8.3'` — ghi chép giá trị, không phải raw output. |
| CVE-2023-2745 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_batch3-stack/compose (digest 6.2.0/6.2.1) | Pin. |
| CVE-2023-28121 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_batch2-stack + README sha256 zip 5.6.1/5.6.2 | Pin. |
| CVE-2023-32243 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_batch2-stack + README (5.7.1/5.7.2) | Pin. |
| CVE-2023-3460 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_batch2-stack/releases/README.md | **Khoảng hở provenance, KHÔNG phải drift runtime**: README khai 2.6.6/2.6.7 nhưng zip trong workspace là 2.8.2/2.8.3; HTTP readme lúc capture ghi 2.6.6/2.6.7. |
| CVE-2023-5631 | 2 | `valid_server_read` | recorded | experiments/26cve/CVE-2023-5631/preflight/BROWSER-PAIR-2026-10-25.md §2 | `RCMAIL_VERSION` 1.4.11/1.5.5 (đọc trong container) + digest. |
| CVE-2023-5798 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_replacement-stack/releases/assistant.1.4.{3,4}.zip + README | Pin + sha256 archive. |
| CVE-2024-10924 | 3 | `valid_server_read` | recorded | experiments/pilot-3cve/artifacts/reproduce-ca-A.txt (khối `-- ground truth --`) | `wp plugin get --field=version` → 9.1.1.1/9.1.2; transcript trộn PoC ⇒ chỉ trích khối. |
| CVE-2024-28000 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_batch2-stack + README (6.3.0.1/6.4) | Pin. |
| CVE-2024-37383 | 2 | `deployment_definition (pin)` | — | experiments/26cve/_batch4-stack/compose (b4-rc-156/157) | Pin. |
| CVE-2023-23752 | 1 (427) | `valid_server_read` | recorded | experiments/topup-2026-10-17/cases/_stack/artifacts/groundtruth-23752.txt | 427: row DB `version_id 4.2.7-2022-12-29`. (428 xem override.) |
| CVE-2023-23752 | 1 (428) | `deployment_definition (pin)` | — | experiments/topup-2026-10-17/downloads/Joomla_4.2.8-Stable-Full_Package.zip + artifacts/install-428.log | Không có row DB cho 428; block `Joomla version constants` trong ground-truth RỖNG (lệnh fail) ⇒ chỉ có pin. |
| CVE-2023-6553 | 3 | `valid_server_read` | recorded | experiments/topup-2026-10-17/cases/_stack/artifacts/groundtruth-6553.txt + experiments/methods/nuclei/scans-v12/CVE-2023-6553__*/_state-before.txt | `$wp_version` 6.7.1 + `wp plugin list` 1.3.7/1.3.8 theo từng state. |

### 5.2 Fact điều kiện (48 cặp / 113 fact)

| CVE | Predicate | Giữ/Loại | Lớp | Nhóm | Bằng chứng | Ghi chú |
|---|---|---|---|---|---|---|
| CVE-2014-3704 | `p_login_form_reachable` | giữ | `circular` | — | experiments/26cve/CVE-2014-3704/artifacts/3704-repro.txt | Chỉ suy từ PoC POST kèm `form_build_id`; không có read `/user/login`/route list. Mapping probe `probe_login_form` = pending. |
| CVE-2015-3440 | `p_comments_open_on_post` | giữ | `circular` | — | experiments/26cve/CVE-2015-3440/artifacts/3440-repro.txt | Comments mở chỉ suy từ việc post comment thành công. |
| CVE-2015-3440 | `p_content_column_is_text_64k` | giữ | `circular` | — | experiments/26cve/CVE-2015-3440/artifacts/3440-db-state.txt | **Sửa v1**: `len=145/65535 (pos=13)` là proxy đo SAU PoC (độ dài dữ liệu), KHÔNG chứng minh schema/kiểu cột; cần `SHOW CREATE TABLE`. |
| CVE-2017-1001000 | `p_rest_reachable` | giữ | `http_only` | — | experiments/methods/captures-v2/CVE-2017-1001000/8711-wp471-GET-rest-route-index-SUPPLEMENTARY.txt (+ 8711-…-GET-wp-json.txt = bẫy text/html) | **Sửa v1 (CIRC→HTTP)**: probe D-034 verified có capture thô 200 + JSON `routes`; nhưng đó là HTTP (Arm U). Chưa có read server (`permalink_structure`, route list). |
| CVE-2018-7600 | `p_user_register_ajax_wrapper` | giữ | `circular` | — | experiments/26cve/CVE-2018-7600/artifacts/7600-repro.txt | Suy từ PoC dùng `/user/register?..._wrapper_format=drupal_ajax`; không đọc `user.settings:register`. |
| CVE-2018-7602 | `p_authenticated_session` | giữ | `actor_assumption` | D | không có artifact session; scripts/install-d7.py (site-install tạo admin) | Giả định kịch bản: attacker có session. Account tồn tại (DEF) KHÔNG chứng minh attacker sở hữu. |
| CVE-2019-10692 | `p_markers_route_registered` | giữ | `valid_server_read` | — | experiments/methods/nuclei/scans-v12/CVE-2019-10692__*/_state-before.txt | `status: active` + `active_plugins` chứng minh plugin đang tải; *route được đăng ký* là suy luận từ code plugin, không đọc trực tiếp. |
| CVE-2019-6340 | `p_rest_module_on` | giữ | `valid_server_read` | — | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt (`enabled modules`); experiments/methods/nuclei/scans-v12/_6340-pre-before.txt | Đúng thành phần (Drupal core của instance). |
| CVE-2019-6340 | `p_link_field_fixture` | giữ | `valid_server_read` | — | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt (`field_link: exists`) | Chỉ chứng minh *tồn tại*; chưa chứng minh field type `link`/instance trên bundle — cần đọc `field.field.*`. |
| CVE-2019-6340 | `p_auth_content_creation` | giữ | `missing` | C | (không có) — chưa có read role/permission của account basic-auth | **E3**: phải chứng minh quyền *có hiệu lực* của đúng actor/role trong kịch bản authenticated (D-015); quyền collector/admin không thay được. |
| CVE-2019-6340 | `p_jsonapi_route_on` | giữ | `valid_server_read` | — | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt; experiments/methods/nuclei/scans-v12/_6340-pre-before.txt | `jsonapi` enabled (contrib 8.x-1.24) — đọc module list, không phải route list. |
| CVE-2019-6341 | `p_open_registration_user_picture` | giữ | `circular` | — | experiments/26cve/CVE-2019-6341/ (upload PoC qua `/user/register`); README | Upload PoC đi qua `/user/register` ⇒ suy registration mở; không đọc `user.settings:register` hay field `user_picture`. |
| CVE-2019-6341 | `p_browser_executes_stored_file` | **loại** | `non_server_fact` | — | experiments/26cve/CVE-2019-6341/ (sniffing trên Kali) | Sniffing `text/plain` vs `text/html` của browser. |
| CVE-2019-8942 | `p_upload_capable_author` | giữ | `deployment_definition (pin)` | C | experiments/26cve/_batch0-stack/scripts/10-wp-install.sh (`--role=author`) | Định nghĩa triển khai tạo author; role in ra nhưng không lưu ⇒ chưa phải read role hiệu lực. |
| CVE-2019-8942 | `p_image_editor_and_self_fetch` | giữ | `deployment_definition (pin)` | — | experiments/26cve/_batch0-stack/compose/apache/extra-port.conf (Listen 8111) | Self-fetch có định nghĩa (port nội bộ); `php -m`/GD-imagick và quyền ghi theme CHƯA read. |
| CVE-2020-12625 | `p_message_view_auth` | giữ | `actor_assumption` | D | experiments/pilot-3cve/ (account `test` do setup script tạo) | Giả định kịch bản: attacker đăng nhập được webmail và mở message. |
| CVE-2020-12625 | `p_browser_executes` | **loại** | `non_server_fact` | — | experiments/pilot-3cve/artifacts/reproduce-ca-C-browser.json (Chromium console) | JS chạy trong browser của victim — không có phía server. |
| CVE-2020-12640 | `p_installer_public` | giữ | `http_only` | — | experiments/26cve/CVE-2020-12640/artifacts/12640-lfi.txt (`GET /installer/ absent`) | Chỉ có quan sát HTTP trong log PoC; KHÔNG có `test -d`/`ls`. Tồn tại thư mục ≠ endpoint public (review §3.7). |
| CVE-2020-12640 | `p_attacker_writes_local_php` | **loại** | `non_server_fact` | — | experiments/26cve/CVE-2020-12640/ (variant config-on dựng tay) | Năng lực phía attacker (ghi file PHP local); không phải trạng thái deployment. |
| CVE-2020-12641 | `p_installer_public` | giữ | `http_only` | — | experiments/26cve/CVE-2020-12641/artifacts/12641-*.txt (`GET /installer/ absent`) | Như 12640: HTTP-only. |
| CVE-2020-12641 | `p_image_attachment_resize` | giữ | `circular` | — | experiments/26cve/CVE-2020-12641/ (marker với ảnh >240px) | Resize chỉ suy từ marker; không đọc `enable_thumbnail`/bảng attachments. |
| CVE-2020-13671 | `p_unsafe_ext_file_field` | giữ | `circular` | — | experiments/26cve/CVE-2020-13671/README.md + artifacts/13671-munge.txt | Field tạo thủ công; nguồn duy nhất là README + kết quả `file_munge_filename` (PoC-level). |
| CVE-2020-13671 | `p_upload_permission` | giữ | `circular` | — | experiments/26cve/CVE-2020-13671/ (upload PoC thành công) | Quyền upload suy từ việc upload được. |
| CVE-2020-25213 | `p_connector_reachable` | giữ | `circular` | — | experiments/26cve/CVE-2020-25213/artifacts/25213-repro.txt | Suy từ upload+execute PoC; không có `stat`/file presence. |
| CVE-2020-25213 | `p_upload_writable_no_block` | giữ | `circular` | — | experiments/26cve/CVE-2020-25213/artifacts/25213-repro.txt | Suy từ PoC; không đọc quyền ghi thư mục. |
| CVE-2021-24917 | `p_secret_login_configured` | giữ | `valid_server_read` | — | experiments/methods/nuclei/scans-v12/_b2-v-whl_page-before.txt (`rqsecret`); captures-v4/_ground-truth-state §1 (SQL read) | Option `whl_page` đọc thật; file chỉ có giá trị, provenance nằm ở MANIFEST §4. |
| CVE-2021-29447 | `p_php8_runtime` | giữ | `deployment_definition (pin)` | — | experiments/26cve/_batch0-stack/compose (tag php8.0) + README | PHP 8 chỉ có trong tag/README; `php -v` chưa lưu. |
| CVE-2021-29447 | `p_author_upload` | giữ | `deployment_definition (pin)` | C | experiments/26cve/_batch0-stack/scripts/10-wp-install.sh (`--role=author`) | Capability của author theo script cài; chưa read role/cap hiệu lực. |
| CVE-2021-29447 | `p_oob_attacker_reachable` | **loại** | `non_server_fact` | — | experiments/26cve/CVE-2021-29447/artifacts/29447-attacker-log-*.txt | Độ reachable mạng tới listener của attacker; chỉ chứng minh bằng log PoC ⇒ vòng tròn nếu dùng. |
| CVE-2021-41773 | `p_diroots_require_all_granted` | giữ | `valid_server_read` | — | experiments/reproduce-cve-2021-41773/config/{httpd.conf.apache49-lab.txt,httpd.conf.apache49-default.txt,httpd.conf.apache51-default.txt,decisive-diff.txt} | Config hiệu lực copy từ container: `Require all denied` → `Require all granted` + `Alias /lab/`. Ca weakened đọc `apache49-lab`, default đọc `apache49-default`, fixed đọc `apache51-default`. |
| CVE-2021-41773 | `p_file_outside_docroot` | giữ | `valid_server_read` | — | experiments/reproduce-cve-2021-41773/02-marker-and-cgi.txt | **E2**: phần deployment (file ngoài docroot tồn tại) có ghi chép trên ca weakened; phần *attacker biết đường dẫn* là giả định kịch bản — phải khai báo, KHÔNG auto-True. |
| CVE-2021-42013 | `p_diroots_require_all_granted` | giữ | `missing` | — | (không có) — compose mount `./httpd50.conf`/`./httpd51.conf` nhưng 2 file KHÔNG có trong workspace | Nguồn duy nhất hiện có là `42013-repro.txt` (PoC) ⇒ nếu dùng là vòng tròn. Phải copy config từ VM. |
| CVE-2021-44026 | `p_auth_session` | giữ | `actor_assumption` | D | experiments/26cve/CVE-2021-44026/ (account `test/test` theo setup) | Giả định kịch bản: attacker có session webmail. |
| CVE-2021-44026 | `p_contacts_fixture` | giữ | `circular` | — | experiments/26cve/CVE-2021-44026/artifacts/44026-sqli.txt (SLEEP(6)) | Số dòng contacts chỉ suy từ timing PoC. |
| CVE-2022-21661 | `p_trigger_plugin_present` | giữ | `valid_server_read` | — | experiments/methods/captures-v4/_ground-truth-state-2026-10-25.txt §2 (`Ele Custom Skin Version: 3.1.3`) | Đọc plugin trong instance; ghi chép giá trị. |
| CVE-2022-21661 | `p_fixture_route_unauth` | giữ | `valid_server_read` | — | experiments/methods/captures-v4/_ground-truth-state-2026-10-25.txt §2 (Apache/PHP log `wp_ajax_nopriv_ecsload`) | Log server chứng minh handler chạy trong một request HTTP; KHÔNG phải read route list ⇒ nên re-capture bằng `wp eval`/route list. |
| CVE-2023-2745 | `p_crafted_mo_present` | giữ | `deployment_definition (pin)` | — | experiments/26cve/CVE-2023-2745/releases/rq-c1.mo + script plant | **E1 conditional fixture**: archive trong workspace ≠ file có trong state; phải `ls`/hash đúng vị trí uploads. Không suy attacker upload được. |
| CVE-2023-28121 | `p_woocommerce_active` | giữ | `deployment_definition (pin)` | — | experiments/26cve/_batch2-stack/releases/woocommerce.7.5.1.zip + README | Dependency pin; chưa `wp plugin list`. |
| CVE-2023-28121 | `p_known_admin_id` | giữ | `actor_assumption` | D | suy từ `wp core install` (uid 1) | Giả định kịch bản: attacker biết admin ID; collector đọc DB KHÔNG cấp kiến thức đó. |
| CVE-2023-32243 | `p_elementor_active` | giữ | `deployment_definition (pin)` | — | experiments/26cve/_batch2-stack/releases/elementor.3.5.6.zip + README | Pin dependency. |
| CVE-2023-32243 | `p_eael_nonce_unauth` | giữ | `deployment_definition (pin)` | — | experiments/26cve/_batch2-stack + README | Nonce unauth suy từ code/version; chưa có read/observation độc lập. |
| CVE-2023-32243 | `p_known_username` | giữ | `actor_assumption` | D | suy từ install (username cố định) | Giả định kịch bản: attacker biết username. |
| CVE-2023-3460 | `p_open_registration_form` | giữ | `http_only` | — | experiments/methods/captures-v2/CVE-2023-3460/8831-um267-GET-page_id6-AS-SPECIFIED.txt (`um-form`, `user_login-7`, `_wpnonce`) | HTTP verified (Arm U); Arm S cần `wp option get um_options`/`users_can_register`. |
| CVE-2023-5631 | `p_message_view_auth` | giữ | `actor_assumption` | D | experiments/26cve/CVE-2023-5631/ (account test do setup tạo) | Giả định kịch bản: attacker đăng nhập được webmail. |
| CVE-2023-5631 | `p_browser_renders_use_data_uri` | **loại** | `non_server_fact` | — | experiments/26cve/CVE-2023-5631/preflight/BROWSER-PAIR-2026-10-25.md | Phụ thuộc client: FF91 chạy, chromium-1208 chặn. |
| CVE-2023-5798 | `p_editor_role` | giữ | `deployment_definition (pin)` | C | experiments/26cve/CVE-2023-5798/README.md (`--role=editor`) | Capability của editor theo script; chưa `wp user get … --field=roles`. |
| CVE-2024-10924 | `p_2fa_enabled` | giữ | `valid_server_read` | — | experiments/pilot-3cve/artifacts/reproduce-ca-A.txt (`login_protection_enabled = 1/0/1`); scripts/11-wp-2fa.sh | Option đọc thật; transcript trộn PoC ⇒ trích khối. |
| CVE-2024-10924 | `p_skip_onboarding_route` | giữ | `missing` | — | (không có) — khối ground-truth chỉ có version/2FA/user | **Sửa v1 (SR→MISS)**: đọc 2FA/version/user KHÔNG chứng minh route được đăng ký. Probe 400/404 là HTTP (Arm U); Arm S cần route list/source read. |
| CVE-2024-28000 | `p_nopriv_async_handler` | giữ | `deployment_definition (pin)` | — | experiments/26cve/CVE-2024-28000/ (thuộc tính code/version) | Handler nopriv quyết bởi code/version (đọc source nếu cần). |
| CVE-2024-28000 | `p_crawler_config_on` | giữ | `valid_server_read` | — | README §D-021 (đọc `wp_options litespeed.router.hash` = ground truth) | Có ghi chép *đã đọc DB*, nhưng giá trị/raw không lưu trong workspace ⇒ cần re-capture. |
| CVE-2024-37383 | `p_message_view_auth` | giữ | `actor_assumption` | D | experiments/26cve/CVE-2024-37383/ (account test do setup tạo) | Giả định kịch bản: attacker đăng nhập được webmail và mở message. |
| CVE-2024-37383 | `p_victim_click` | **loại** | `non_server_fact` | — | experiments/26cve/CVE-2024-37383/ (click thật trên payload) | Hành vi người dùng. |
| CVE-2023-23752 | `p_config_object_readable` | giữ | `valid_server_read` | — | experiments/topup-2026-10-17/cases/_stack/artifacts/groundtruth-23752.txt (`plg_webservices_config enabled=1`) + cases/CVE-2023-23752/artifacts/configuration-canary-snapshot.txt | Đọc DB + `configuration.php` (host/user/db). Lưu ý: *readable không cần auth* (impact) vẫn là tiêu chí nhãn, không phải fact. |
| CVE-2023-6553 | `p_plugin_files_present` | giữ | `valid_server_read` | — | experiments/methods/nuclei/scans-v12/CVE-2023-6553__*/_state-before.txt + _6553-files-before.txt; groundtruth-6553.txt | File sha256 + `status: active/inactive` theo từng state; 1.3.7-inactive dùng chung readme của active (D-037 flag). |

Hai predicate **và một fact version** có lớp khác nhau theo case (bảng §5.2/§5.1 ghi lớp của trạng thái đầu; §6 ghi từng case):

- `2021-41773 p_file_outside_docroot`: weakened = `valid_server_read (recorded)`; default + fixed = `circular`
  (vắng marker suy từ 403/404). Predicate này còn gộp vế *knowledge* — xem §7.5 (E2).
- `2015-3440 p_content_column_is_text_64k`: vuln = `circular` (proxy sau PoC); fixed = `missing`.
- `2023-23752` version: 427 = `valid_server_read (recorded)`; 428 = `deployment_definition (pin)` (§5.1 tách 2 dòng).

---

## 6. Ma trận fact theo case (183 mục sau projection)

Cột `loại`: `B (build/version)` = fact version của case; `P_i (precondition)` = điều kiện trong `paths.all_of`.
Cột `phân loại` = lớp ở §2 + sub (raw/recorded). Cột `nguồn` = đường dẫn tương đối từ workspace root; nhiều fact dùng chung
một file thì file chỉ được tính cho fact mà **nội dung của nó thực sự nói**.

| case_id | product | fact | loại | phân loại | nguồn | ghi chú |
|---|---|---|---|---|---|---|
| `CVE-2021-41773__weakened_249` | Apache HTTP Server 2.4.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/reproduce-cve-2021-41773/01-containers.txt | **Sửa v1 (SR→DEF)**: file chỉ có image ID/digest; KHÔNG có `httpd -v` và không có chuỗi nối digest→version; cặp digest↔2.4.49/2.4.51 là khai báo README. |
| `CVE-2021-41773__weakened_249` | Apache HTTP Server 2.4.x | `p_diroots_require_all_granted` | P_i (precondition) | valid_server_read (raw) | experiments/reproduce-cve-2021-41773/config/httpd.conf.apache49-lab.txt + decisive-diff.txt | Config hiệu lực của chính container 8083: `Require all granted` + `Alias /lab/` (khác default ở đúng 2 dòng này). |
| `CVE-2021-41773__weakened_249` | Apache HTTP Server 2.4.x | `p_file_outside_docroot` | P_i (precondition) | valid_server_read (recorded) | experiments/reproduce-cve-2021-41773/02-marker-and-cgi.txt | **E2**: phần deployment (marker ngoài docroot tồn tại, tạo bằng docker exec) có ghi chép; phần knowledge của attacker là giả định kịch bản, không auto-True. |
| `CVE-2021-41773__default_249` | Apache HTTP Server 2.4.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/reproduce-cve-2021-41773/01-containers.txt | **Sửa v1 (SR→DEF)**: file chỉ có image ID/digest; KHÔNG có `httpd -v` và không có chuỗi nối digest→version; cặp digest↔2.4.49/2.4.51 là khai báo README. |
| `CVE-2021-41773__default_249` | Apache HTTP Server 2.4.x | `p_diroots_require_all_granted` | P_i (precondition) | valid_server_read (raw) | experiments/reproduce-cve-2021-41773/config/httpd.conf.apache49-default.txt + decisive-diff.txt | Config hiệu lực của container 8081: `<Directory />` = `Require all denied`, không có `Alias /lab/`. |
| `CVE-2021-41773__default_249` | Apache HTTP Server 2.4.x | `p_file_outside_docroot` | P_i (precondition) | circular | experiments/reproduce-cve-2021-41773/04-*.txt (403) | **E2**: vắng marker suy từ 403 — KHÔNG chứng minh mọi file ngoài docroot vắng; và nhãn âm của ca này dựa trên `Require all denied`, không cần suy luận đó. |
| `CVE-2021-41773__fixed_251` | Apache HTTP Server 2.4.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/reproduce-cve-2021-41773/01-containers.txt | **Sửa v1 (SR→DEF)**: file chỉ có image ID/digest; KHÔNG có `httpd -v` và không có chuỗi nối digest→version; cặp digest↔2.4.49/2.4.51 là khai báo README. |
| `CVE-2021-41773__fixed_251` | Apache HTTP Server 2.4.x | `p_diroots_require_all_granted` | P_i (precondition) | valid_server_read (raw) | experiments/reproduce-cve-2021-41773/config/httpd.conf.apache51-default.txt + decisive-diff.txt | Config hiệu lực của container 8082 (2.4.51): `Require all denied`, không có `Alias /lab/`. |
| `CVE-2021-41773__fixed_251` | Apache HTTP Server 2.4.x | `p_file_outside_docroot` | P_i (precondition) | circular | experiments/reproduce-cve-2021-41773/05-*.txt (404/400) | Như ca default: suy từ status. |
| `CVE-2019-6340__rest_on_869` | Drupal core 8.6.x | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt (khối `-- ground truth --`); experiments/methods/nuclei/scans-v12/_6340-pre-before.txt | `drush status` ghi 8.6.9/8.6.10 — đọc đúng thành phần; transcript trộn PoC ⇒ chỉ trích khối ground-truth, nên re-capture raw. |
| `CVE-2019-6340__rest_on_869` | Drupal core 8.6.x | `p_rest_module_on` | P_i (precondition) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt (`enabled modules`); experiments/methods/nuclei/scans-v12/_6340-pre-before.txt | Đúng thành phần (Drupal core của instance). |
| `CVE-2019-6340__rest_on_869` | Drupal core 8.6.x | `p_link_field_fixture` | P_i (precondition) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt (`field_link: exists`) | Chỉ chứng minh *tồn tại*; chưa chứng minh field type `link`/instance trên bundle — cần đọc `field.field.*`. |
| `CVE-2019-6340__rest_on_869` | Drupal core 8.6.x | `p_auth_content_creation` | P_i (precondition) | missing | (không có) — chưa có read role/permission của account basic-auth | **E3**: phải chứng minh quyền *có hiệu lực* của đúng actor/role trong kịch bản authenticated (D-015); quyền collector/admin không thay được. |
| `CVE-2019-6340__rest_on_869` | Drupal core 8.6.x | `p_jsonapi_route_on` | P_i (precondition) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt; experiments/methods/nuclei/scans-v12/_6340-pre-before.txt | `jsonapi` enabled (contrib 8.x-1.24) — đọc module list, không phải route list. |
| `CVE-2019-6340__rest_off_jsonapi_on_869` | Drupal core 8.6.x | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt (khối `-- ground truth --`); experiments/methods/nuclei/scans-v12/_6340-pre-before.txt | `drush status` ghi 8.6.9/8.6.10 — đọc đúng thành phần; transcript trộn PoC ⇒ chỉ trích khối ground-truth, nên re-capture raw. |
| `CVE-2019-6340__rest_off_jsonapi_on_869` | Drupal core 8.6.x | `p_rest_module_on` | P_i (precondition) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt (`enabled modules`); experiments/methods/nuclei/scans-v12/_6340-pre-before.txt | Đúng thành phần (Drupal core của instance). |
| `CVE-2019-6340__rest_off_jsonapi_on_869` | Drupal core 8.6.x | `p_link_field_fixture` | P_i (precondition) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt (`field_link: exists`) | Chỉ chứng minh *tồn tại*; chưa chứng minh field type `link`/instance trên bundle — cần đọc `field.field.*`. |
| `CVE-2019-6340__rest_off_jsonapi_on_869` | Drupal core 8.6.x | `p_auth_content_creation` | P_i (precondition) | missing | (không có) — chưa có read role/permission của account basic-auth | **E3**: phải chứng minh quyền *có hiệu lực* của đúng actor/role trong kịch bản authenticated (D-015); quyền collector/admin không thay được. |
| `CVE-2019-6340__rest_off_jsonapi_on_869` | Drupal core 8.6.x | `p_jsonapi_route_on` | P_i (precondition) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt; experiments/methods/nuclei/scans-v12/_6340-pre-before.txt | `jsonapi` enabled (contrib 8.x-1.24) — đọc module list, không phải route list. |
| `CVE-2019-6340__both_off_869` | Drupal core 8.6.x | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt (khối `-- ground truth --`); experiments/methods/nuclei/scans-v12/_6340-pre-before.txt | `drush status` ghi 8.6.9/8.6.10 — đọc đúng thành phần; transcript trộn PoC ⇒ chỉ trích khối ground-truth, nên re-capture raw. |
| `CVE-2019-6340__both_off_869` | Drupal core 8.6.x | `p_rest_module_on` | P_i (precondition) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt (`enabled modules`); experiments/methods/nuclei/scans-v12/_6340-pre-before.txt | Đúng thành phần (Drupal core của instance). |
| `CVE-2019-6340__both_off_869` | Drupal core 8.6.x | `p_link_field_fixture` | P_i (precondition) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt (`field_link: exists`) | Chỉ chứng minh *tồn tại*; chưa chứng minh field type `link`/instance trên bundle — cần đọc `field.field.*`. |
| `CVE-2019-6340__both_off_869` | Drupal core 8.6.x | `p_auth_content_creation` | P_i (precondition) | missing | (không có) — chưa có read role/permission của account basic-auth | **E3**: phải chứng minh quyền *có hiệu lực* của đúng actor/role trong kịch bản authenticated (D-015); quyền collector/admin không thay được. |
| `CVE-2019-6340__both_off_869` | Drupal core 8.6.x | `p_jsonapi_route_on` | P_i (precondition) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt; experiments/methods/nuclei/scans-v12/_6340-pre-before.txt | `jsonapi` enabled (contrib 8.x-1.24) — đọc module list, không phải route list. |
| `CVE-2019-6340__rest_on_8610_fixed` | Drupal core 8.6.x | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt (khối `-- ground truth --`); experiments/methods/nuclei/scans-v12/_6340-pre-before.txt | `drush status` ghi 8.6.9/8.6.10 — đọc đúng thành phần; transcript trộn PoC ⇒ chỉ trích khối ground-truth, nên re-capture raw. |
| `CVE-2019-6340__rest_on_8610_fixed` | Drupal core 8.6.x | `p_rest_module_on` | P_i (precondition) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt (`enabled modules`); experiments/methods/nuclei/scans-v12/_6340-pre-before.txt | Đúng thành phần (Drupal core của instance). |
| `CVE-2019-6340__rest_on_8610_fixed` | Drupal core 8.6.x | `p_link_field_fixture` | P_i (precondition) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt (`field_link: exists`) | Chỉ chứng minh *tồn tại*; chưa chứng minh field type `link`/instance trên bundle — cần đọc `field.field.*`. |
| `CVE-2019-6340__rest_on_8610_fixed` | Drupal core 8.6.x | `p_auth_content_creation` | P_i (precondition) | missing | (không có) — chưa có read role/permission của account basic-auth | **E3**: phải chứng minh quyền *có hiệu lực* của đúng actor/role trong kịch bản authenticated (D-015); quyền collector/admin không thay được. |
| `CVE-2019-6340__rest_on_8610_fixed` | Drupal core 8.6.x | `p_jsonapi_route_on` | P_i (precondition) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-B.txt; experiments/methods/nuclei/scans-v12/_6340-pre-before.txt | `jsonapi` enabled (contrib 8.x-1.24) — đọc module list, không phải route list. |
| `CVE-2024-10924__9_1_1_1_2fa_on` | Really Simple Security (WordPress plugin) | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-A.txt (khối `-- ground truth --`) | `wp plugin get --field=version` → 9.1.1.1/9.1.2; transcript trộn PoC ⇒ chỉ trích khối. |
| `CVE-2024-10924__9_1_1_1_2fa_on` | Really Simple Security (WordPress plugin) | `p_2fa_enabled` | P_i (precondition) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-A.txt (`login_protection_enabled = 1/0/1`); scripts/11-wp-2fa.sh | Option đọc thật; transcript trộn PoC ⇒ trích khối. |
| `CVE-2024-10924__9_1_1_1_2fa_on` | Really Simple Security (WordPress plugin) | `p_skip_onboarding_route` | P_i (precondition) | missing | (không có) — khối ground-truth chỉ có version/2FA/user | **Sửa v1 (SR→MISS)**: đọc 2FA/version/user KHÔNG chứng minh route được đăng ký. Probe 400/404 là HTTP (Arm U); Arm S cần route list/source read. |
| `CVE-2024-10924__9_1_1_1_2fa_off` | Really Simple Security (WordPress plugin) | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-A.txt (khối `-- ground truth --`) | `wp plugin get --field=version` → 9.1.1.1/9.1.2; transcript trộn PoC ⇒ chỉ trích khối. |
| `CVE-2024-10924__9_1_1_1_2fa_off` | Really Simple Security (WordPress plugin) | `p_2fa_enabled` | P_i (precondition) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-A.txt (`login_protection_enabled = 1/0/1`); scripts/11-wp-2fa.sh | Option đọc thật; transcript trộn PoC ⇒ trích khối. |
| `CVE-2024-10924__9_1_1_1_2fa_off` | Really Simple Security (WordPress plugin) | `p_skip_onboarding_route` | P_i (precondition) | missing | (không có) — khối ground-truth chỉ có version/2FA/user | **Sửa v1 (SR→MISS)**: đọc 2FA/version/user KHÔNG chứng minh route được đăng ký. Probe 400/404 là HTTP (Arm U); Arm S cần route list/source read. |
| `CVE-2024-10924__9_1_2_2fa_on_fixed` | Really Simple Security (WordPress plugin) | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-A.txt (khối `-- ground truth --`) | `wp plugin get --field=version` → 9.1.1.1/9.1.2; transcript trộn PoC ⇒ chỉ trích khối. |
| `CVE-2024-10924__9_1_2_2fa_on_fixed` | Really Simple Security (WordPress plugin) | `p_2fa_enabled` | P_i (precondition) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/reproduce-ca-A.txt (`login_protection_enabled = 1/0/1`); scripts/11-wp-2fa.sh | Option đọc thật; transcript trộn PoC ⇒ trích khối. |
| `CVE-2024-10924__9_1_2_2fa_on_fixed` | Really Simple Security (WordPress plugin) | `p_skip_onboarding_route` | P_i (precondition) | missing | (không có) — khối ground-truth chỉ có version/2FA/user | **Sửa v1 (SR→MISS)**: đọc 2FA/version/user KHÔNG chứng minh route được đăng ký. Probe 400/404 là HTTP (Arm U); Arm S cần route list/source read. |
| `CVE-2020-12625__1_4_3` | Roundcube Webmail 1.4.x | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/http-verification.txt dòng 49/53 | `RELEASE 1.4.3/1.4.4` đọc từ CHANGELOG trong image (đúng thành phần, không bind mount) — nhưng chỉ có ghi chép, output thô không lưu. |
| `CVE-2020-12625__1_4_3` | Roundcube Webmail 1.4.x | `p_message_view_auth` | P_i (precondition) | actor_assumption | experiments/pilot-3cve/ (account `test` do setup script tạo) | Giả định kịch bản: attacker đăng nhập được webmail và mở message. |
| `CVE-2020-12625__1_4_4_fixed` | Roundcube Webmail 1.4.x | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/pilot-3cve/artifacts/http-verification.txt dòng 49/53 | `RELEASE 1.4.3/1.4.4` đọc từ CHANGELOG trong image (đúng thành phần, không bind mount) — nhưng chỉ có ghi chép, output thô không lưu. |
| `CVE-2020-12625__1_4_4_fixed` | Roundcube Webmail 1.4.x | `p_message_view_auth` | P_i (precondition) | actor_assumption | experiments/pilot-3cve/ (account `test` do setup script tạo) | Giả định kịch bản: attacker đăng nhập được webmail và mở message. |
| `CVE-2014-3704__vuln` | Drupal core 7.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch1-stack/compose/docker-compose.yml + scripts/05-prep-drupal.sh | Pin: tag/map 7.31/7.32 + tarball URL. Script in VERSION từ core/lib/Drupal.php nhưng output không lưu. |
| `CVE-2014-3704__vuln` | Drupal core 7.x | `p_login_form_reachable` | P_i (precondition) | circular | experiments/26cve/CVE-2014-3704/artifacts/3704-repro.txt | Chỉ suy từ PoC POST kèm `form_build_id`; không có read `/user/login`/route list. Mapping probe `probe_login_form` = pending. |
| `CVE-2014-3704__fixed` | Drupal core 7.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch1-stack/compose/docker-compose.yml + scripts/05-prep-drupal.sh | Pin: tag/map 7.31/7.32 + tarball URL. Script in VERSION từ core/lib/Drupal.php nhưng output không lưu. |
| `CVE-2014-3704__fixed` | Drupal core 7.x | `p_login_form_reachable` | P_i (precondition) | circular | experiments/26cve/CVE-2014-3704/artifacts/3704-repro.txt | Chỉ suy từ PoC POST kèm `form_build_id`; không có read `/user/login`/route list. Mapping probe `probe_login_form` = pending. |
| `CVE-2015-3440__vuln` | WordPress core | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch3-stack/scripts/05-prep-core.sh | Pin: tarball 4.2.1 / develop 4.2.0; `wp_version` được in, output không lưu; chuỗi thật `4.2-src`. |
| `CVE-2015-3440__vuln` | WordPress core | `p_comments_open_on_post` | P_i (precondition) | circular | experiments/26cve/CVE-2015-3440/artifacts/3440-repro.txt | Comments mở chỉ suy từ việc post comment thành công. |
| `CVE-2015-3440__vuln` | WordPress core | `p_content_column_is_text_64k` | P_i (precondition) | circular | experiments/26cve/CVE-2015-3440/artifacts/3440-db-state.txt | **Sửa v1**: `len=145/65535 (pos=13)` là proxy đo SAU PoC (độ dài dữ liệu), KHÔNG chứng minh schema/kiểu cột; cần `SHOW CREATE TABLE`. |
| `CVE-2015-3440__fixed` | WordPress core | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch3-stack/scripts/05-prep-core.sh | Pin: tarball 4.2.1 / develop 4.2.0; `wp_version` được in, output không lưu; chuỗi thật `4.2-src`. |
| `CVE-2015-3440__fixed` | WordPress core | `p_comments_open_on_post` | P_i (precondition) | circular | experiments/26cve/CVE-2015-3440/artifacts/3440-repro.txt | Comments mở chỉ suy từ việc post comment thành công. |
| `CVE-2015-3440__fixed` | WordPress core | `p_content_column_is_text_64k` | P_i (precondition) | missing | (không có) | State fixed không có read DB/schema nào. |
| `CVE-2017-1001000__vuln` | WordPress core | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch3-stack/compose/docker-compose.yml + README | Pin: digest 4.7.1/4.7.2; tag chỉ nằm trong comment/README. |
| `CVE-2017-1001000__vuln` | WordPress core | `p_rest_reachable` | P_i (precondition) | http_only | experiments/methods/captures-v2/CVE-2017-1001000/8711-wp471-GET-rest-route-index-SUPPLEMENTARY.txt (+ 8711-…-GET-wp-json.txt = bẫy text/html) | **Sửa v1 (CIRC→HTTP)**: probe D-034 verified có capture thô 200 + JSON `routes`; nhưng đó là HTTP (Arm U). Chưa có read server (`permalink_structure`, route list). |
| `CVE-2017-1001000__fixed` | WordPress core | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch3-stack/compose/docker-compose.yml + README | Pin: digest 4.7.1/4.7.2; tag chỉ nằm trong comment/README. |
| `CVE-2017-1001000__fixed` | WordPress core | `p_rest_reachable` | P_i (precondition) | http_only | experiments/methods/captures-v2/CVE-2017-1001000/8711-wp471-GET-rest-route-index-SUPPLEMENTARY.txt (+ 8711-…-GET-wp-json.txt = bẫy text/html) | **Sửa v1 (CIRC→HTTP)**: probe D-034 verified có capture thô 200 + JSON `routes`; nhưng đó là HTTP (Arm U). Chưa có read server (`permalink_structure`, route list). |
| `CVE-2018-7600__vuln` | Drupal core 8.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch1-stack/compose + scripts/05-prep-drupal.sh | Pin: 8.5.0/8.5.1. |
| `CVE-2018-7600__vuln` | Drupal core 8.x | `p_user_register_ajax_wrapper` | P_i (precondition) | circular | experiments/26cve/CVE-2018-7600/artifacts/7600-repro.txt | Suy từ PoC dùng `/user/register?..._wrapper_format=drupal_ajax`; không đọc `user.settings:register`. |
| `CVE-2018-7600__fixed` | Drupal core 8.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch1-stack/compose + scripts/05-prep-drupal.sh | Pin: 8.5.0/8.5.1. |
| `CVE-2018-7600__fixed` | Drupal core 8.x | `p_user_register_ajax_wrapper` | P_i (precondition) | circular | experiments/26cve/CVE-2018-7600/artifacts/7600-repro.txt | Suy từ PoC dùng `/user/register?..._wrapper_format=drupal_ajax`; không đọc `user.settings:register`. |
| `CVE-2018-7602__vuln` | Drupal core 7.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch1-stack/compose + scripts/05-prep-drupal.sh | Pin: 7.58/7.59. |
| `CVE-2018-7602__vuln` | Drupal core 7.x | `p_authenticated_session` | P_i (precondition) | actor_assumption | không có artifact session; scripts/install-d7.py (site-install tạo admin) | Giả định kịch bản: attacker có session. Account tồn tại (DEF) KHÔNG chứng minh attacker sở hữu. |
| `CVE-2018-7602__fixed` | Drupal core 7.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch1-stack/compose + scripts/05-prep-drupal.sh | Pin: 7.58/7.59. |
| `CVE-2018-7602__fixed` | Drupal core 7.x | `p_authenticated_session` | P_i (precondition) | actor_assumption | không có artifact session; scripts/install-d7.py (site-install tạo admin) | Giả định kịch bản: attacker có session. Account tồn tại (DEF) KHÔNG chứng minh attacker sở hữu. |
| `CVE-2019-10692__vuln` | WP plugin WP Google Maps (codecabin) | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/methods/nuclei/scans-v12/CVE-2019-10692__{vuln,fixed}/_state-before.txt | wp-cli plugin version 7.11.17/7.11.18; phải bỏ phần `(declared …)` (R2). |
| `CVE-2019-10692__vuln` | WP plugin WP Google Maps (codecabin) | `p_markers_route_registered` | P_i (precondition) | valid_server_read (recorded) | experiments/methods/nuclei/scans-v12/CVE-2019-10692__*/_state-before.txt | `status: active` + `active_plugins` chứng minh plugin đang tải; *route được đăng ký* là suy luận từ code plugin, không đọc trực tiếp. |
| `CVE-2019-10692__fixed` | WP plugin WP Google Maps (codecabin) | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/methods/nuclei/scans-v12/CVE-2019-10692__{vuln,fixed}/_state-before.txt | wp-cli plugin version 7.11.17/7.11.18; phải bỏ phần `(declared …)` (R2). |
| `CVE-2019-10692__fixed` | WP plugin WP Google Maps (codecabin) | `p_markers_route_registered` | P_i (precondition) | valid_server_read (recorded) | experiments/methods/nuclei/scans-v12/CVE-2019-10692__*/_state-before.txt | `status: active` + `active_plugins` chứng minh plugin đang tải; *route được đăng ký* là suy luận từ code plugin, không đọc trực tiếp. |
| `CVE-2019-6341__unresolved` | Drupal core 8.6.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch1-stack (8.6.12/8.6.13) | Pin; ca Unresolved nằm ngoài 69 ca chấm. |
| `CVE-2019-6341__unresolved` | Drupal core 8.6.x | `p_open_registration_user_picture` | P_i (precondition) | circular | experiments/26cve/CVE-2019-6341/ (upload PoC qua `/user/register`); README | Upload PoC đi qua `/user/register` ⇒ suy registration mở; không đọc `user.settings:register` hay field `user_picture`. |
| `CVE-2019-8942__vuln` | WordPress core | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch0-stack/compose + scripts/10-wp-install.sh | Pin: digest 5.0.0/5.0.1; `wp core version` được in, không lưu. |
| `CVE-2019-8942__vuln` | WordPress core | `p_upload_capable_author` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/_batch0-stack/scripts/10-wp-install.sh (`--role=author`) | Định nghĩa triển khai tạo author; role in ra nhưng không lưu ⇒ chưa phải read role hiệu lực. |
| `CVE-2019-8942__vuln` | WordPress core | `p_image_editor_and_self_fetch` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/_batch0-stack/compose/apache/extra-port.conf (Listen 8111) | Self-fetch có định nghĩa (port nội bộ); `php -m`/GD-imagick và quyền ghi theme CHƯA read. |
| `CVE-2019-8942__fixed` | WordPress core | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch0-stack/compose + scripts/10-wp-install.sh | Pin: digest 5.0.0/5.0.1; `wp core version` được in, không lưu. |
| `CVE-2019-8942__fixed` | WordPress core | `p_upload_capable_author` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/_batch0-stack/scripts/10-wp-install.sh (`--role=author`) | Định nghĩa triển khai tạo author; role in ra nhưng không lưu ⇒ chưa phải read role hiệu lực. |
| `CVE-2019-8942__fixed` | WordPress core | `p_image_editor_and_self_fetch` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/_batch0-stack/compose/apache/extra-port.conf (Listen 8111) | Self-fetch có định nghĩa (port nội bộ); `php -m`/GD-imagick và quyền ghi theme CHƯA read. |
| `CVE-2020-12640__config_off` | Roundcube Webmail 1.4.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch4-stack/compose (b4-rc-1443/1444 digest) | Pin; digest↔version chỉ qua comment README. |
| `CVE-2020-12640__config_off` | Roundcube Webmail 1.4.x | `p_installer_public` | P_i (precondition) | http_only | experiments/26cve/CVE-2020-12640/artifacts/12640-lfi.txt (`GET /installer/ absent`) | Chỉ có quan sát HTTP trong log PoC; KHÔNG có `test -d`/`ls`. Tồn tại thư mục ≠ endpoint public (review §3.7). |
| `CVE-2020-12640__config_on_vuln` | Roundcube Webmail 1.4.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch4-stack/compose (b4-rc-1443/1444 digest) | Pin; digest↔version chỉ qua comment README. |
| `CVE-2020-12640__config_on_vuln` | Roundcube Webmail 1.4.x | `p_installer_public` | P_i (precondition) | http_only | experiments/26cve/CVE-2020-12640/artifacts/12640-lfi.txt (`GET /installer/ absent`) | Chỉ có quan sát HTTP trong log PoC; KHÔNG có `test -d`/`ls`. Tồn tại thư mục ≠ endpoint public (review §3.7). |
| `CVE-2020-12640__config_on_fixed` | Roundcube Webmail 1.4.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch4-stack/compose (b4-rc-1443/1444 digest) | Pin; digest↔version chỉ qua comment README. |
| `CVE-2020-12640__config_on_fixed` | Roundcube Webmail 1.4.x | `p_installer_public` | P_i (precondition) | http_only | experiments/26cve/CVE-2020-12640/artifacts/12640-lfi.txt (`GET /installer/ absent`) | Chỉ có quan sát HTTP trong log PoC; KHÔNG có `test -d`/`ls`. Tồn tại thư mục ≠ endpoint public (review §3.7). |
| `CVE-2020-12641__config_off` | Roundcube Webmail 1.4.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch4-stack/compose (b4-rc-1443/1444 digest) | Pin (cùng cặp image với 12640). |
| `CVE-2020-12641__config_off` | Roundcube Webmail 1.4.x | `p_installer_public` | P_i (precondition) | http_only | experiments/26cve/CVE-2020-12641/artifacts/12641-*.txt (`GET /installer/ absent`) | Như 12640: HTTP-only. |
| `CVE-2020-12641__config_off` | Roundcube Webmail 1.4.x | `p_image_attachment_resize` | P_i (precondition) | circular | experiments/26cve/CVE-2020-12641/ (marker với ảnh >240px) | Resize chỉ suy từ marker; không đọc `enable_thumbnail`/bảng attachments. |
| `CVE-2020-12641__config_on_vuln` | Roundcube Webmail 1.4.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch4-stack/compose (b4-rc-1443/1444 digest) | Pin (cùng cặp image với 12640). |
| `CVE-2020-12641__config_on_vuln` | Roundcube Webmail 1.4.x | `p_installer_public` | P_i (precondition) | http_only | experiments/26cve/CVE-2020-12641/artifacts/12641-*.txt (`GET /installer/ absent`) | Như 12640: HTTP-only. |
| `CVE-2020-12641__config_on_vuln` | Roundcube Webmail 1.4.x | `p_image_attachment_resize` | P_i (precondition) | circular | experiments/26cve/CVE-2020-12641/ (marker với ảnh >240px) | Resize chỉ suy từ marker; không đọc `enable_thumbnail`/bảng attachments. |
| `CVE-2020-12641__config_on_fixed` | Roundcube Webmail 1.4.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch4-stack/compose (b4-rc-1443/1444 digest) | Pin (cùng cặp image với 12640). |
| `CVE-2020-12641__config_on_fixed` | Roundcube Webmail 1.4.x | `p_installer_public` | P_i (precondition) | http_only | experiments/26cve/CVE-2020-12641/artifacts/12641-*.txt (`GET /installer/ absent`) | Như 12640: HTTP-only. |
| `CVE-2020-12641__config_on_fixed` | Roundcube Webmail 1.4.x | `p_image_attachment_resize` | P_i (precondition) | circular | experiments/26cve/CVE-2020-12641/ (marker với ảnh >240px) | Resize chỉ suy từ marker; không đọc `enable_thumbnail`/bảng attachments. |
| `CVE-2020-13671__config_off` | Drupal core 8.9.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch1-stack (8.9.8/8.9.9) | Pin. |
| `CVE-2020-13671__config_off` | Drupal core 8.9.x | `p_unsafe_ext_file_field` | P_i (precondition) | circular | experiments/26cve/CVE-2020-13671/README.md + artifacts/13671-munge.txt | Field tạo thủ công; nguồn duy nhất là README + kết quả `file_munge_filename` (PoC-level). |
| `CVE-2020-13671__config_off` | Drupal core 8.9.x | `p_upload_permission` | P_i (precondition) | circular | experiments/26cve/CVE-2020-13671/ (upload PoC thành công) | Quyền upload suy từ việc upload được. |
| `CVE-2020-13671__config_on_vuln` | Drupal core 8.9.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch1-stack (8.9.8/8.9.9) | Pin. |
| `CVE-2020-13671__config_on_vuln` | Drupal core 8.9.x | `p_unsafe_ext_file_field` | P_i (precondition) | circular | experiments/26cve/CVE-2020-13671/README.md + artifacts/13671-munge.txt | Field tạo thủ công; nguồn duy nhất là README + kết quả `file_munge_filename` (PoC-level). |
| `CVE-2020-13671__config_on_vuln` | Drupal core 8.9.x | `p_upload_permission` | P_i (precondition) | circular | experiments/26cve/CVE-2020-13671/ (upload PoC thành công) | Quyền upload suy từ việc upload được. |
| `CVE-2020-13671__config_on_fixed` | Drupal core 8.9.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch1-stack (8.9.8/8.9.9) | Pin. |
| `CVE-2020-13671__config_on_fixed` | Drupal core 8.9.x | `p_unsafe_ext_file_field` | P_i (precondition) | circular | experiments/26cve/CVE-2020-13671/README.md + artifacts/13671-munge.txt | Field tạo thủ công; nguồn duy nhất là README + kết quả `file_munge_filename` (PoC-level). |
| `CVE-2020-13671__config_on_fixed` | Drupal core 8.9.x | `p_upload_permission` | P_i (precondition) | circular | experiments/26cve/CVE-2020-13671/ (upload PoC thành công) | Quyền upload suy từ việc upload được. |
| `CVE-2020-25213__vuln` | WP plugin File Manager (wp-file-manager) | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch2-stack/releases/README.md | Pin: sha256 zip 6.0 / latest 8.0.6. |
| `CVE-2020-25213__vuln` | WP plugin File Manager (wp-file-manager) | `p_connector_reachable` | P_i (precondition) | circular | experiments/26cve/CVE-2020-25213/artifacts/25213-repro.txt | Suy từ upload+execute PoC; không có `stat`/file presence. |
| `CVE-2020-25213__vuln` | WP plugin File Manager (wp-file-manager) | `p_upload_writable_no_block` | P_i (precondition) | circular | experiments/26cve/CVE-2020-25213/artifacts/25213-repro.txt | Suy từ PoC; không đọc quyền ghi thư mục. |
| `CVE-2020-25213__fixed` | WP plugin File Manager (wp-file-manager) | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch2-stack/releases/README.md | Pin: sha256 zip 6.0 / latest 8.0.6. |
| `CVE-2020-25213__fixed` | WP plugin File Manager (wp-file-manager) | `p_connector_reachable` | P_i (precondition) | circular | experiments/26cve/CVE-2020-25213/artifacts/25213-repro.txt | Suy từ upload+execute PoC; không có `stat`/file presence. |
| `CVE-2020-25213__fixed` | WP plugin File Manager (wp-file-manager) | `p_upload_writable_no_block` | P_i (precondition) | circular | experiments/26cve/CVE-2020-25213/artifacts/25213-repro.txt | Suy từ PoC; không đọc quyền ghi thư mục. |
| `CVE-2021-23017__backport_na_a` | nginx (Ubuntu jammy package) | `version (exact build)` | B (build/version) | valid_server_read (raw) | experiments/26cve/CVE-2021-23017/artifacts/23017-nginx-observable-vs-truth.txt | `nginx version` + `dpkg -l` → 1.18.0-6ubuntu14.21 (đúng package của instance). |
| `CVE-2021-24917__vuln` | WP plugin WPS Hide Login | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/methods/nuclei/scans-v12/CVE-2021-24917__*/_state-before.txt; experiments/methods/captures-v4/_ground-truth-state-2026-10-25.txt §1 | 1.9 / 1.9.1 — recorded. |
| `CVE-2021-24917__vuln` | WP plugin WPS Hide Login | `p_secret_login_configured` | P_i (precondition) | valid_server_read (recorded) | experiments/methods/nuclei/scans-v12/_b2-v-whl_page-before.txt (`rqsecret`); captures-v4/_ground-truth-state §1 (SQL read) | Option `whl_page` đọc thật; file chỉ có giá trị, provenance nằm ở MANIFEST §4. |
| `CVE-2021-24917__fixed` | WP plugin WPS Hide Login | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/methods/nuclei/scans-v12/CVE-2021-24917__*/_state-before.txt; experiments/methods/captures-v4/_ground-truth-state-2026-10-25.txt §1 | 1.9 / 1.9.1 — recorded. |
| `CVE-2021-24917__fixed` | WP plugin WPS Hide Login | `p_secret_login_configured` | P_i (precondition) | valid_server_read (recorded) | experiments/methods/nuclei/scans-v12/_b2-v-whl_page-before.txt (`rqsecret`); captures-v4/_ground-truth-state §1 (SQL read) | Option `whl_page` đọc thật; file chỉ có giá trị, provenance nằm ở MANIFEST §4. |
| `CVE-2021-29447__vuln` | WordPress core (PHP 8) | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch0-stack/compose (php8.0 digest) + README | Pin PHP 8.0.3/8.0.6; `php -v` chưa lưu. |
| `CVE-2021-29447__vuln` | WordPress core (PHP 8) | `p_php8_runtime` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/_batch0-stack/compose (tag php8.0) + README | PHP 8 chỉ có trong tag/README; `php -v` chưa lưu. |
| `CVE-2021-29447__vuln` | WordPress core (PHP 8) | `p_author_upload` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/_batch0-stack/scripts/10-wp-install.sh (`--role=author`) | Capability của author theo script cài; chưa read role/cap hiệu lực. |
| `CVE-2021-29447__fixed` | WordPress core (PHP 8) | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch0-stack/compose (php8.0 digest) + README | Pin PHP 8.0.3/8.0.6; `php -v` chưa lưu. |
| `CVE-2021-29447__fixed` | WordPress core (PHP 8) | `p_php8_runtime` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/_batch0-stack/compose (tag php8.0) + README | PHP 8 chỉ có trong tag/README; `php -v` chưa lưu. |
| `CVE-2021-29447__fixed` | WordPress core (PHP 8) | `p_author_upload` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/_batch0-stack/scripts/10-wp-install.sh (`--role=author`) | Capability của author theo script cài; chưa read role/cap hiệu lực. |
| `CVE-2021-42013__vuln` | Apache HTTP Server 2.4.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch1a-stack/compose (digest 2.4.50/2.4.51) | Pin. |
| `CVE-2021-42013__vuln` | Apache HTTP Server 2.4.x | `p_diroots_require_all_granted` | P_i (precondition) | missing | (không có) — compose mount `./httpd50.conf`/`./httpd51.conf` nhưng 2 file KHÔNG có trong workspace | Nguồn duy nhất hiện có là `42013-repro.txt` (PoC) ⇒ nếu dùng là vòng tròn. Phải copy config từ VM. |
| `CVE-2021-42013__fixed` | Apache HTTP Server 2.4.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch1a-stack/compose (digest 2.4.50/2.4.51) | Pin. |
| `CVE-2021-42013__fixed` | Apache HTTP Server 2.4.x | `p_diroots_require_all_granted` | P_i (precondition) | missing | (không có) — compose mount `./httpd50.conf`/`./httpd51.conf` nhưng 2 file KHÔNG có trong workspace | Nguồn duy nhất hiện có là `42013-repro.txt` (PoC) ⇒ nếu dùng là vòng tròn. Phải copy config từ VM. |
| `CVE-2021-44026__vuln` | Roundcube Webmail 1.4.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch4-stack/compose (b4-rc-1411/1412) | Pin. |
| `CVE-2021-44026__vuln` | Roundcube Webmail 1.4.x | `p_auth_session` | P_i (precondition) | actor_assumption | experiments/26cve/CVE-2021-44026/ (account `test/test` theo setup) | Giả định kịch bản: attacker có session webmail. |
| `CVE-2021-44026__vuln` | Roundcube Webmail 1.4.x | `p_contacts_fixture` | P_i (precondition) | circular | experiments/26cve/CVE-2021-44026/artifacts/44026-sqli.txt (SLEEP(6)) | Số dòng contacts chỉ suy từ timing PoC. |
| `CVE-2021-44026__fixed` | Roundcube Webmail 1.4.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch4-stack/compose (b4-rc-1411/1412) | Pin. |
| `CVE-2021-44026__fixed` | Roundcube Webmail 1.4.x | `p_auth_session` | P_i (precondition) | actor_assumption | experiments/26cve/CVE-2021-44026/ (account `test/test` theo setup) | Giả định kịch bản: attacker có session webmail. |
| `CVE-2021-44026__fixed` | Roundcube Webmail 1.4.x | `p_contacts_fixture` | P_i (precondition) | circular | experiments/26cve/CVE-2021-44026/artifacts/44026-sqli.txt (SLEEP(6)) | Số dòng contacts chỉ suy từ timing PoC. |
| `CVE-2022-21661__vuln` | WordPress core (+ fixture plugin) | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/methods/captures-v4/_ground-truth-state-2026-10-25.txt §2 | `$wp_version = '5.8.2'/'5.8.3'` — ghi chép giá trị, không phải raw output. |
| `CVE-2022-21661__vuln` | WordPress core (+ fixture plugin) | `p_trigger_plugin_present` | P_i (precondition) | valid_server_read (recorded) | experiments/methods/captures-v4/_ground-truth-state-2026-10-25.txt §2 (`Ele Custom Skin Version: 3.1.3`) | Đọc plugin trong instance; ghi chép giá trị. |
| `CVE-2022-21661__vuln` | WordPress core (+ fixture plugin) | `p_fixture_route_unauth` | P_i (precondition) | valid_server_read (recorded) | experiments/methods/captures-v4/_ground-truth-state-2026-10-25.txt §2 (Apache/PHP log `wp_ajax_nopriv_ecsload`) | Log server chứng minh handler chạy trong một request HTTP; KHÔNG phải read route list ⇒ nên re-capture bằng `wp eval`/route list. |
| `CVE-2022-21661__fixed` | WordPress core (+ fixture plugin) | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/methods/captures-v4/_ground-truth-state-2026-10-25.txt §2 | `$wp_version = '5.8.2'/'5.8.3'` — ghi chép giá trị, không phải raw output. |
| `CVE-2022-21661__fixed` | WordPress core (+ fixture plugin) | `p_trigger_plugin_present` | P_i (precondition) | valid_server_read (recorded) | experiments/methods/captures-v4/_ground-truth-state-2026-10-25.txt §2 (`Ele Custom Skin Version: 3.1.3`) | Đọc plugin trong instance; ghi chép giá trị. |
| `CVE-2022-21661__fixed` | WordPress core (+ fixture plugin) | `p_fixture_route_unauth` | P_i (precondition) | valid_server_read (recorded) | experiments/methods/captures-v4/_ground-truth-state-2026-10-25.txt §2 (Apache/PHP log `wp_ajax_nopriv_ecsload`) | Log server chứng minh handler chạy trong một request HTTP; KHÔNG phải read route list ⇒ nên re-capture bằng `wp eval`/route list. |
| `CVE-2023-2745__vuln` | WordPress core | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch3-stack/compose (digest 6.2.0/6.2.1) | Pin. |
| `CVE-2023-2745__vuln` | WordPress core | `p_crafted_mo_present` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/CVE-2023-2745/releases/rq-c1.mo + script plant | **E1 conditional fixture**: archive trong workspace ≠ file có trong state; phải `ls`/hash đúng vị trí uploads. Không suy attacker upload được. |
| `CVE-2023-2745__fixed` | WordPress core | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch3-stack/compose (digest 6.2.0/6.2.1) | Pin. |
| `CVE-2023-2745__fixed` | WordPress core | `p_crafted_mo_present` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/CVE-2023-2745/releases/rq-c1.mo + script plant | **E1 conditional fixture**: archive trong workspace ≠ file có trong state; phải `ls`/hash đúng vị trí uploads. Không suy attacker upload được. |
| `CVE-2023-28121__vuln` | WooCommerce Payments (WooPayments) | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch2-stack + README sha256 zip 5.6.1/5.6.2 | Pin. |
| `CVE-2023-28121__vuln` | WooCommerce Payments (WooPayments) | `p_woocommerce_active` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/_batch2-stack/releases/woocommerce.7.5.1.zip + README | Dependency pin; chưa `wp plugin list`. |
| `CVE-2023-28121__vuln` | WooCommerce Payments (WooPayments) | `p_known_admin_id` | P_i (precondition) | actor_assumption | suy từ `wp core install` (uid 1) | Giả định kịch bản: attacker biết admin ID; collector đọc DB KHÔNG cấp kiến thức đó. |
| `CVE-2023-28121__fixed` | WooCommerce Payments (WooPayments) | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch2-stack + README sha256 zip 5.6.1/5.6.2 | Pin. |
| `CVE-2023-28121__fixed` | WooCommerce Payments (WooPayments) | `p_woocommerce_active` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/_batch2-stack/releases/woocommerce.7.5.1.zip + README | Dependency pin; chưa `wp plugin list`. |
| `CVE-2023-28121__fixed` | WooCommerce Payments (WooPayments) | `p_known_admin_id` | P_i (precondition) | actor_assumption | suy từ `wp core install` (uid 1) | Giả định kịch bản: attacker biết admin ID; collector đọc DB KHÔNG cấp kiến thức đó. |
| `CVE-2023-32243__vuln` | WP plugin Essential Addons for Elementor | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch2-stack + README (5.7.1/5.7.2) | Pin. |
| `CVE-2023-32243__vuln` | WP plugin Essential Addons for Elementor | `p_elementor_active` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/_batch2-stack/releases/elementor.3.5.6.zip + README | Pin dependency. |
| `CVE-2023-32243__vuln` | WP plugin Essential Addons for Elementor | `p_eael_nonce_unauth` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/_batch2-stack + README | Nonce unauth suy từ code/version; chưa có read/observation độc lập. |
| `CVE-2023-32243__vuln` | WP plugin Essential Addons for Elementor | `p_known_username` | P_i (precondition) | actor_assumption | suy từ install (username cố định) | Giả định kịch bản: attacker biết username. |
| `CVE-2023-32243__fixed` | WP plugin Essential Addons for Elementor | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch2-stack + README (5.7.1/5.7.2) | Pin. |
| `CVE-2023-32243__fixed` | WP plugin Essential Addons for Elementor | `p_elementor_active` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/_batch2-stack/releases/elementor.3.5.6.zip + README | Pin dependency. |
| `CVE-2023-32243__fixed` | WP plugin Essential Addons for Elementor | `p_eael_nonce_unauth` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/_batch2-stack + README | Nonce unauth suy từ code/version; chưa có read/observation độc lập. |
| `CVE-2023-32243__fixed` | WP plugin Essential Addons for Elementor | `p_known_username` | P_i (precondition) | actor_assumption | suy từ install (username cố định) | Giả định kịch bản: attacker biết username. |
| `CVE-2023-3460__vuln` | WP plugin Ultimate Member | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch2-stack/releases/README.md | **Khoảng hở provenance, KHÔNG phải drift runtime**: README khai 2.6.6/2.6.7 nhưng zip trong workspace là 2.8.2/2.8.3; HTTP readme lúc capture ghi 2.6.6/2.6.7. |
| `CVE-2023-3460__vuln` | WP plugin Ultimate Member | `p_open_registration_form` | P_i (precondition) | http_only | experiments/methods/captures-v2/CVE-2023-3460/8831-um267-GET-page_id6-AS-SPECIFIED.txt (`um-form`, `user_login-7`, `_wpnonce`) | HTTP verified (Arm U); Arm S cần `wp option get um_options`/`users_can_register`. |
| `CVE-2023-3460__fixed` | WP plugin Ultimate Member | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch2-stack/releases/README.md | **Khoảng hở provenance, KHÔNG phải drift runtime**: README khai 2.6.6/2.6.7 nhưng zip trong workspace là 2.8.2/2.8.3; HTTP readme lúc capture ghi 2.6.6/2.6.7. |
| `CVE-2023-3460__fixed` | WP plugin Ultimate Member | `p_open_registration_form` | P_i (precondition) | http_only | experiments/methods/captures-v2/CVE-2023-3460/8831-um267-GET-page_id6-AS-SPECIFIED.txt (`um-form`, `user_login-7`, `_wpnonce`) | HTTP verified (Arm U); Arm S cần `wp option get um_options`/`users_can_register`. |
| `CVE-2023-5631__vuln` | Roundcube Webmail 1.4.x | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/26cve/CVE-2023-5631/preflight/BROWSER-PAIR-2026-10-25.md §2 | `RCMAIL_VERSION` 1.4.11/1.5.5 (đọc trong container) + digest. |
| `CVE-2023-5631__vuln` | Roundcube Webmail 1.4.x | `p_message_view_auth` | P_i (precondition) | actor_assumption | experiments/26cve/CVE-2023-5631/ (account test do setup tạo) | Giả định kịch bản: attacker đăng nhập được webmail. |
| `CVE-2023-5631__fixed` | Roundcube Webmail 1.4.x | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/26cve/CVE-2023-5631/preflight/BROWSER-PAIR-2026-10-25.md §2 | `RCMAIL_VERSION` 1.4.11/1.5.5 (đọc trong container) + digest. |
| `CVE-2023-5631__fixed` | Roundcube Webmail 1.4.x | `p_message_view_auth` | P_i (precondition) | actor_assumption | experiments/26cve/CVE-2023-5631/ (account test do setup tạo) | Giả định kịch bản: attacker đăng nhập được webmail. |
| `CVE-2023-5798__vuln` | WP plugin Assistant | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_replacement-stack/releases/assistant.1.4.{3,4}.zip + README | Pin + sha256 archive. |
| `CVE-2023-5798__vuln` | WP plugin Assistant | `p_editor_role` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/CVE-2023-5798/README.md (`--role=editor`) | Capability của editor theo script; chưa `wp user get … --field=roles`. |
| `CVE-2023-5798__fixed` | WP plugin Assistant | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_replacement-stack/releases/assistant.1.4.{3,4}.zip + README | Pin + sha256 archive. |
| `CVE-2023-5798__fixed` | WP plugin Assistant | `p_editor_role` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/CVE-2023-5798/README.md (`--role=editor`) | Capability của editor theo script; chưa `wp user get … --field=roles`. |
| `CVE-2024-28000__vuln` | WP plugin LiteSpeed Cache | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch2-stack + README (6.3.0.1/6.4) | Pin. |
| `CVE-2024-28000__vuln` | WP plugin LiteSpeed Cache | `p_nopriv_async_handler` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/CVE-2024-28000/ (thuộc tính code/version) | Handler nopriv quyết bởi code/version (đọc source nếu cần). |
| `CVE-2024-28000__vuln` | WP plugin LiteSpeed Cache | `p_crawler_config_on` | P_i (precondition) | valid_server_read (recorded) | README §D-021 (đọc `wp_options litespeed.router.hash` = ground truth) | Có ghi chép *đã đọc DB*, nhưng giá trị/raw không lưu trong workspace ⇒ cần re-capture. |
| `CVE-2024-28000__fixed` | WP plugin LiteSpeed Cache | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch2-stack + README (6.3.0.1/6.4) | Pin. |
| `CVE-2024-28000__fixed` | WP plugin LiteSpeed Cache | `p_nopriv_async_handler` | P_i (precondition) | deployment_definition (pin) | experiments/26cve/CVE-2024-28000/ (thuộc tính code/version) | Handler nopriv quyết bởi code/version (đọc source nếu cần). |
| `CVE-2024-28000__fixed` | WP plugin LiteSpeed Cache | `p_crawler_config_on` | P_i (precondition) | valid_server_read (recorded) | README §D-021 (đọc `wp_options litespeed.router.hash` = ground truth) | Có ghi chép *đã đọc DB*, nhưng giá trị/raw không lưu trong workspace ⇒ cần re-capture. |
| `CVE-2024-37383__vuln` | Roundcube Webmail 1.5.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch4-stack/compose (b4-rc-156/157) | Pin. |
| `CVE-2024-37383__vuln` | Roundcube Webmail 1.5.x | `p_message_view_auth` | P_i (precondition) | actor_assumption | experiments/26cve/CVE-2024-37383/ (account test do setup tạo) | Giả định kịch bản: attacker đăng nhập được webmail và mở message. |
| `CVE-2024-37383__fixed` | Roundcube Webmail 1.5.x | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/26cve/_batch4-stack/compose (b4-rc-156/157) | Pin. |
| `CVE-2024-37383__fixed` | Roundcube Webmail 1.5.x | `p_message_view_auth` | P_i (precondition) | actor_assumption | experiments/26cve/CVE-2024-37383/ (account test do setup tạo) | Giả định kịch bản: attacker đăng nhập được webmail và mở message. |
| `CVE-2023-23752__4_2_7_default` | Joomla! CMS (core) | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/topup-2026-10-17/cases/_stack/artifacts/groundtruth-23752.txt | 427: row DB `version_id 4.2.7-2022-12-29`. (428 xem override.) |
| `CVE-2023-23752__4_2_7_default` | Joomla! CMS (core) | `p_config_object_readable` | P_i (precondition) | valid_server_read (recorded) | experiments/topup-2026-10-17/cases/_stack/artifacts/groundtruth-23752.txt (`plg_webservices_config enabled=1`) + cases/CVE-2023-23752/artifacts/configuration-canary-snapshot.txt | Đọc DB + `configuration.php` (host/user/db). Lưu ý: *readable không cần auth* (impact) vẫn là tiêu chí nhãn, không phải fact. |
| `CVE-2023-23752__4_2_8_default_fixed` | Joomla! CMS (core) | `version (exact build)` | B (build/version) | deployment_definition (pin) | experiments/topup-2026-10-17/downloads/Joomla_4.2.8-Stable-Full_Package.zip + artifacts/install-428.log | Không có row DB cho 428; block `Joomla version constants` trong ground-truth RỖNG (lệnh fail) ⇒ chỉ có pin. |
| `CVE-2023-23752__4_2_8_default_fixed` | Joomla! CMS (core) | `p_config_object_readable` | P_i (precondition) | valid_server_read (recorded) | experiments/topup-2026-10-17/cases/_stack/artifacts/groundtruth-23752.txt (`plg_webservices_config enabled=1`) + cases/CVE-2023-23752/artifacts/configuration-canary-snapshot.txt | Đọc DB + `configuration.php` (host/user/db). Lưu ý: *readable không cần auth* (impact) vẫn là tiêu chí nhãn, không phải fact. |
| `CVE-2023-6553__1_3_7_active` | WP plugin Backup Migration (backup-backup) | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/topup-2026-10-17/cases/_stack/artifacts/groundtruth-6553.txt + experiments/methods/nuclei/scans-v12/CVE-2023-6553__*/_state-before.txt | `$wp_version` 6.7.1 + `wp plugin list` 1.3.7/1.3.8 theo từng state. |
| `CVE-2023-6553__1_3_7_active` | WP plugin Backup Migration (backup-backup) | `p_plugin_files_present` | P_i (precondition) | valid_server_read (recorded) | experiments/methods/nuclei/scans-v12/CVE-2023-6553__*/_state-before.txt + _6553-files-before.txt; groundtruth-6553.txt | File sha256 + `status: active/inactive` theo từng state; 1.3.7-inactive dùng chung readme của active (D-037 flag). |
| `CVE-2023-6553__1_3_7_inactive` | WP plugin Backup Migration (backup-backup) | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/topup-2026-10-17/cases/_stack/artifacts/groundtruth-6553.txt + experiments/methods/nuclei/scans-v12/CVE-2023-6553__*/_state-before.txt | `$wp_version` 6.7.1 + `wp plugin list` 1.3.7/1.3.8 theo từng state. |
| `CVE-2023-6553__1_3_7_inactive` | WP plugin Backup Migration (backup-backup) | `p_plugin_files_present` | P_i (precondition) | valid_server_read (recorded) | experiments/methods/nuclei/scans-v12/CVE-2023-6553__*/_state-before.txt + _6553-files-before.txt; groundtruth-6553.txt | File sha256 + `status: active/inactive` theo từng state; 1.3.7-inactive dùng chung readme của active (D-037 flag). |
| `CVE-2023-6553__1_3_8_active_fixed` | WP plugin Backup Migration (backup-backup) | `version (exact build)` | B (build/version) | valid_server_read (recorded) | experiments/topup-2026-10-17/cases/_stack/artifacts/groundtruth-6553.txt + experiments/methods/nuclei/scans-v12/CVE-2023-6553__*/_state-before.txt | `$wp_version` 6.7.1 + `wp plugin list` 1.3.7/1.3.8 theo từng state. |
| `CVE-2023-6553__1_3_8_active_fixed` | WP plugin Backup Migration (backup-backup) | `p_plugin_files_present` | P_i (precondition) | valid_server_read (recorded) | experiments/methods/nuclei/scans-v12/CVE-2023-6553__*/_state-before.txt + _6553-files-before.txt; groundtruth-6553.txt | File sha256 + `status: active/inactive` theo từng state; 1.3.7-inactive dùng chung readme của active (D-037 flag). |

---

## 7. Tách inventory / cần thu / actor-assumption

### 7.1 Ba con số khác nhau (đừng gộp)

| Nhóm | Fact | Nghĩa |
|---|---:|---|
| **Inventory sau projection** | **183** | danh mục cần *phân loại*, gồm cả ca Unresolved |
| **Dùng được ngay** (`valid_server_read`) | 56 | trong đó chỉ 4 raw; 52 recorded cần re-capture |
| **Pin** (`deployment_definition`) | 68 | không phải đọc state; 48 version **không** được dùng làm version thành phần nếu theo review §1 |
| **Cần thu mới (strict)** | **35** | = `missing` 10 + `circular` 25 (§7.2) |
| **HTTP dùng lại được** | 10 | đã có capture Arm U; hợp lệ nếu khai báo là HTTP dùng chung (§7.3) |
| **Actor-assumption** | 14 | giả định kịch bản, không thu bằng lệnh (§7.5) |
| Tổng kiểm | 56 + 68 + 35 + 10 + 14 = **183** | ✔ |

**Không** dùng "43" (7 MISS + 8 HTTP + 28 CIRC) của v1 làm khối lượng: (a) 43 trộn ba lớp có bản chất khác nhau;
(b) sau projection và sau khi sửa lỗi, số đúng là **35 strict** + 10 HTTP dùng lại được; (c) không cần ép mọi predicate
có giá trị khi affected-build đã bị loại (review §3.5) — đó là lựa chọn bao phủ dữ liệu, không phải điều kiện của luật.

### 7.2 Cần thu mới — `missing` (10) và `circular` (25)

| CVE | Điều kiện | Lớp | Case | Predicate |
|---|---|---|---|---|
| CVE-2015-3440 | `p_content_column_is_text_64k` | `missing` | 1 | CVE-2015-3440__fixed |
| CVE-2019-6340 | `p_auth_content_creation` | `missing` | 4 | CVE-2019-6340__rest_on_869<br>CVE-2019-6340__rest_off_jsonapi_on_869<br>CVE-2019-6340__both_off_869<br>CVE-2019-6340__rest_on_8610_fixed |
| CVE-2021-42013 | `p_diroots_require_all_granted` | `missing` | 2 | CVE-2021-42013__vuln<br>CVE-2021-42013__fixed |
| CVE-2024-10924 | `p_skip_onboarding_route` | `missing` | 3 | CVE-2024-10924__9_1_1_1_2fa_on<br>CVE-2024-10924__9_1_1_1_2fa_off<br>CVE-2024-10924__9_1_2_2fa_on_fixed |
| CVE-2014-3704 | `p_login_form_reachable` | `circular` | 2 | CVE-2014-3704__vuln<br>CVE-2014-3704__fixed |
| CVE-2015-3440 | `p_comments_open_on_post` | `circular` | 2 | CVE-2015-3440__vuln<br>CVE-2015-3440__fixed |
| CVE-2015-3440 | `p_content_column_is_text_64k` | `circular` | 1 | CVE-2015-3440__vuln |
| CVE-2018-7600 | `p_user_register_ajax_wrapper` | `circular` | 2 | CVE-2018-7600__vuln<br>CVE-2018-7600__fixed |
| CVE-2019-6341 | `p_open_registration_user_picture` | `circular` | 1 | CVE-2019-6341__unresolved |
| CVE-2020-12641 | `p_image_attachment_resize` | `circular` | 3 | CVE-2020-12641__config_off<br>CVE-2020-12641__config_on_vuln<br>CVE-2020-12641__config_on_fixed |
| CVE-2020-13671 | `p_unsafe_ext_file_field` | `circular` | 3 | CVE-2020-13671__config_off<br>CVE-2020-13671__config_on_vuln<br>CVE-2020-13671__config_on_fixed |
| CVE-2020-13671 | `p_upload_permission` | `circular` | 3 | CVE-2020-13671__config_off<br>CVE-2020-13671__config_on_vuln<br>CVE-2020-13671__config_on_fixed |
| CVE-2020-25213 | `p_connector_reachable` | `circular` | 2 | CVE-2020-25213__vuln<br>CVE-2020-25213__fixed |
| CVE-2020-25213 | `p_upload_writable_no_block` | `circular` | 2 | CVE-2020-25213__vuln<br>CVE-2020-25213__fixed |
| CVE-2021-41773 | `p_file_outside_docroot` | `circular` | 2 | CVE-2021-41773__default_249<br>CVE-2021-41773__fixed_251 |
| CVE-2021-44026 | `p_contacts_fixture` | `circular` | 2 | CVE-2021-44026__vuln<br>CVE-2021-44026__fixed |

Ghi chú cho từng nhóm `missing`:

- `2015-3440 p_content_column_is_text_64k` (state fixed): state fixed không có read DB/schema nào.
- `2019-6340 p_auth_content_creation` (4 case): **E3** — phải là quyền *có hiệu lực* của đúng actor/role trong kịch bản
  authenticated (D-015), không phải "tồn tại một role có quyền", không phải quyền của collector.
- `2021-42013 p_diroots_require_all_granted` (2 case): compose mount `./httpd50.conf`/`./httpd51.conf` nhưng **hai file
  không có trong workspace**; nguồn duy nhất hiện có là log PoC ⇒ nếu dùng là vòng tròn.
- `2024-10924 p_skip_onboarding_route` (3 case): cần route list/source read; probe 400/404 không thay được.

Ghi chú cho `circular` (25): phần lớn có thể chuyển thành server read rẻ (`drush config:get`, `wp option get`,
`wp plugin list`, `SHOW CREATE TABLE`, `test -d`/`ls`, `SELECT count(*)`), nhưng **hiện tại chưa có** artifact nào
đọc đúng thứ đó — chỉ có suy luận từ PoC. Ba trường hợp cần cẩn thận về ngữ nghĩa:

- `2021-41773 p_file_outside_docroot` (default, fixed): vắng marker suy từ 403/404 **không** chứng minh mọi file ngoài
  docroot vắng/không đọc được. Nhãn âm của hai ca này dựa trên `Require all denied`, không cần suy luận đó.
- `2019-6341 p_open_registration_user_picture`: cần `user.settings:register` + field `user_picture`, không phải "upload được".
- `2020-12641 p_image_attachment_resize` / `2021-44026 p_contacts_fixture`: phụ thuộc fixture hộp thư/DB; đọc phải ghi rõ
  fixture state.

### 7.3 `http_only` (10) — dùng lại được nhưng phải khai báo

10 fact: `2017-1001000 p_rest_reachable` (2), `2020-12640 p_installer_public` (3), `2020-12641 p_installer_public` (3),
`2023-3460 p_open_registration_form` (2).

Theo review §3.5, Arm S = HTTP hiện có + quan sát nội bộ được phép; HTTP không tự biến thành dữ liệu cấm. Nhưng:
(a) phải ghi rõ đây là **bằng chứng HTTP dùng chung**, không phải server read; (b) `2020-1264x p_installer_public` hiện
chỉ có `GET /installer/ absent` trong **log PoC**, chưa phải capture theo contract collector — nếu dùng lại phải re-capture;
(c) `p_installer_public` còn mơ hồ "thư mục tồn tại" vs "endpoint public" (§8 #10).

### 7.4 `pin` (68) — không phải "đã có", cũng không mặc định "phải thu"

- **48 version**: theo review §1, image digest/pin **không** thay phiên bản app/plugin (bind mount che nội dung image;
  hai container Joomla 4.2.7/4.2.8 trong workspace **dùng chung một image sha256** — phản ví dụ ngay trong dữ liệu).
  Vì vậy 48 fact này cần **xác minh thành phần thực tế** (metadata/version file/lệnh đọc trong đúng cây mã đang triển khai)
  nếu researcher không chấp nhận pin; nếu chấp nhận, phải ghi rõ chúng **không** chứng minh state đang chạy.
- **20 điều kiện**: chủ yếu là "script cài đã tạo role/dependency/port" — tái lập được, nhưng giá trị *hiệu lực* trên instance
  (role thực tế, plugin thực tế đang active, module đang bật) chưa được đọc.

### 7.5 `actor_assumption` (14) — thuộc threat model, không thuộc bộ thu

Nhóm **D** (session / credential / knowledge của attacker):

Tiêu chí tách C/D dùng ở đây: nếu **kết luận predicate** phụ thuộc việc attacker *đang giữ* session/credential hoặc *đã biết*
định danh → D; nếu kết luận là một thuộc tính quyền/capability của role đọc được ở server → C (nhưng vẫn phải là quyền
có hiệu lực của actor trong kịch bản, không phải của collector). `p_message_view_auth` xếp D vì kết luận phụ thuộc
"attacker đã đăng nhập và mở được message"; phần "webmail yêu cầu auth" là thuộc tính deployment nhưng **không** phải
điều kiện đang nằm trong path.

| CVE | Predicate | Case |
|---|---|---|
| CVE-2020-12625 | `p_message_view_auth` | `CVE-2020-12625__1_4_3`, `CVE-2020-12625__1_4_4_fixed` |
| CVE-2018-7602 | `p_authenticated_session` | `CVE-2018-7602__fixed`, `CVE-2018-7602__vuln` |
| CVE-2021-44026 | `p_auth_session` | `CVE-2021-44026__fixed`, `CVE-2021-44026__vuln` |
| CVE-2023-28121 | `p_known_admin_id` | `CVE-2023-28121__fixed`, `CVE-2023-28121__vuln` |
| CVE-2023-32243 | `p_known_username` | `CVE-2023-32243__fixed`, `CVE-2023-32243__vuln` |
| CVE-2023-5631 | `p_message_view_auth` | `CVE-2023-5631__fixed`, `CVE-2023-5631__vuln` |
| CVE-2024-37383 | `p_message_view_auth` | `CVE-2024-37383__fixed`, `CVE-2024-37383__vuln` |

Nhóm **C** (capability/role đọc được ở server — **giữ** trong path, nhưng phải là quyền *có hiệu lực của actor trong kịch bản*):

| CVE | Predicate | Case | Lớp bằng chứng hiện có |
|---|---|---|---|
| CVE-2019-6340 | `p_auth_content_creation` | `CVE-2019-6340__rest_on_869` | `missing` |
| CVE-2019-6340 | `p_auth_content_creation` | `CVE-2019-6340__rest_off_jsonapi_on_869` | `missing` |
| CVE-2019-6340 | `p_auth_content_creation` | `CVE-2019-6340__both_off_869` | `missing` |
| CVE-2019-6340 | `p_auth_content_creation` | `CVE-2019-6340__rest_on_8610_fixed` | `missing` |
| CVE-2019-8942 | `p_upload_capable_author` | `CVE-2019-8942__vuln` | `deployment_definition (pin)` |
| CVE-2019-8942 | `p_upload_capable_author` | `CVE-2019-8942__fixed` | `deployment_definition (pin)` |
| CVE-2021-29447 | `p_author_upload` | `CVE-2021-29447__vuln` | `deployment_definition (pin)` |
| CVE-2021-29447 | `p_author_upload` | `CVE-2021-29447__fixed` | `deployment_definition (pin)` |
| CVE-2023-5798 | `p_editor_role` | `CVE-2023-5798__vuln` | `deployment_definition (pin)` |
| CVE-2023-5798 | `p_editor_role` | `CVE-2023-5798__fixed` | `deployment_definition (pin)` |

Hai predicate **gộp** (không tách trong diff tối thiểu — chỉ ghi chú):

- **E2 — `2021-41773 p_file_outside_docroot`** (3 case): một vế *deployment* (tồn tại file ngoài DocumentRoot — đọc được)
  + một vế *knowledge* (attacker biết đường dẫn — **giả định kịch bản**, phải khai báo, không gọi là "giả định mềm" rồi bỏ qua).
  Đường dẫn marker chỉ là đối tượng đối chứng; **không** dùng chuỗi marker/root của collector để cấp knowledge cho attacker.
- **E3 — `2019-6340 p_auth_content_creation`** (4 case): capability (C) + session (D). Giữ kịch bản authenticated (D-015);
  "collector là admin" **không** thay cho actor.

Hệ quả đã xác nhận (không đổi): `B=False` ⇒ NotApplicable nhánh a **dù** browser/victim predicate Unknown;
6341 vẫn Unresolved và ngoài 69 ca chấm. Projection này **không** cấp giá trị True cho bất kỳ predicate nào.

---

## 8. Chỗ mapping mô tả thiếu / không phân loại chắc chắn

Các mục dưới đây **không** được tự quyết trong file này; nêu để researcher chốt khi làm spec bộ thu.

| # | Vị trí | Vấn đề |
|---|---|---|
| 1 | `41773 p_file_outside_docroot` (mapping dòng 1393–1394) | Một predicate gộp **hai** nội dung: "tồn tại file ngoài DocumentRoot" + "attacker biết đường dẫn". Không thể gán một lớp duy nhất; trong ma trận chỉ phân loại vế deployment, vế knowledge ghi ở §7.5. |
| 2 | `23752 p_config_object_readable` | Trộn ba thứ: `plg_webservices_config` enabled (deployment), `configuration.php` chứa `host/user/db` (deployment), và *readable không cần auth* (tiêu chí nhãn/impact). Mapping không nói read nào là đủ; nếu dùng capture 200 + canary để chứng minh = vòng tròn. |
| 3 | `21661 p_fixture_route_unauth` | "Route nopriv reachable" được chứng minh bằng **log server của một request HTTP**, không phải read route list. Không rõ tính là server fact hay HTTP. |
| 4 | `10692 p_markers_route_registered` | `active_plugins` chứng minh plugin đang tải; *route được đăng ký* là suy luận từ code plugin. Mapping không nói read nào đủ. |
| 5 | `6340 p_link_field_fixture` | Ground-truth chỉ ghi `field_link: exists`; không chứng minh field **type `link`** hay instance trên bundle. Mapping không định nghĩa read tối thiểu. |
| 6 | `6340 p_auth_content_creation` | Mapping không nói quyền của **ai** (actor trong kịch bản vs collector). Đây chính là điểm E3. |
| 7 | `2745 p_crafted_mo_present` | E1: mapping yêu cầu "file MO hợp lệ tại đường traversal" nhưng không nói fixture có thuộc **case identity** (như D-020) hay phải **quan sát** trong state. Archive trong workspace không chứng minh file có mặt. |
| 8 | `3440 p_content_column_is_text_64k` | Mapping không định nghĩa read schema (`SHOW CREATE TABLE` trên DB nào, prefix nào). |
| 9 | `10924 p_skip_onboarding_route` | Mapping cho **một** probe HTTP (`probe_two_fa_route`) sinh ra cả `p_2fa_enabled` và `p_skip_onboarding_route` (D-034 `also_maps_to`), nhưng không có read server nào cho route; predicate "route tồn tại" thực chất do code/version quyết. |
| 10 | `12640/12641 p_installer_public` | "Public" vs "present": thư mục tồn tại không chứng minh endpoint public (review §3.7). |
| 11 | `28000 p_crawler_config_on` | D-021 cấp hash từ DB như stand-in cho brute-force; không rõ "hash tồn tại" có phải cùng fact với "crawler bật". |
| 12 | `23017` | `paths.all_of: []` — **không có** điều kiện nào; fact duy nhất là build/backport (`p_build_patched_backport`, `kind: build`, **không** nằm trong path). Nếu Arm S phải chứng minh backport, mapping không có `condition_id` cho nó. |
| 13 | `42013` | `paths.all_of` chỉ có `p_diroots_require_all_granted`, **không** có `p_file_outside_docroot` (khác 41773). Có thể là chủ ý (đường tác động khác) nhưng mapping không giải thích; cộng thêm 2 file config không có trong workspace. |

Ngoài ra: `CVE-2021-41773` version cần `httpd -v` khi thu lại (đây là hành động của bước spec, **không** làm ở đây).

---

## 9. Giới hạn của lần sửa này

- Chỉ đọc workspace. **Không** kiểm VM/container ⇒ không biết state hiện tại của bất kỳ stack nào; mọi câu "đang chạy/Exited"
  trong v1 vẫn là trích dẫn cũ, không phải quan sát mới.
- Phân lớp dựa trên **nội dung file** + đối chiếu tên lệnh đã ghi, không chạy lại lệnh. Một `recorded` có thể hoá `raw`
  (hoặc mâu thuẫn) khi re-capture — đó chính là lý do phải re-capture trước khi đóng băng.
- Đếm theo `(case, fact)`. Nếu muốn đếm theo `(CVE, condition)` không nhân state: **32 version + 48 condition = 80** sau projection
  (trước projection: 32 + 54 = 86). Các tỉ lệ sẽ khác — phải chốt đơn vị đếm cùng với định nghĩa `pin`.
- Không có kết luận nào về recall/precision, không so sánh method, không đụng mapping/nhãn/benchmark.
- Bảng ở §5–§6 được sinh **cơ học** từ 32 YAML block của mapping + `cases.json` (chỉ dùng `case_id`/`product`), với bảng
  phân loại khai báo tay; mọi con số tổng đều được assert lại (70 + 125 = 195; 70 + 113 = 183). Sau khi sinh, chỉ sửa tay
  **phần nguồn** của 3 dòng `p_diroots_require_all_granted` (41773) cho đúng file config từng state — không đổi lớp hay số đếm.

---

## 10. Việc KHÔNG làm (và không được suy ra từ file này)

- Không sửa `notes/collector-mapping-30cve.md` (hash vẫn `fb1d78ea…`), không sửa `cases.json`, không đổi nhãn.
- Không chạy harness/benchmark/fixture; không đưa ra số "cần chạy bao nhiêu lệnh", không dự báo recall/precision.
- Không phải phê duyệt phạm vi thu, không phải spec bộ thu, không phải lệnh triển khai Arm S.
- Thứ tự đúng (theo review §4 + D-053): sửa audit → (researcher) chốt định nghĩa `pin`/actor → **đóng băng mapping mới**
  với diff D-047 → **Arm U với mapping mới** và diff so với Arm U cũ (kiểm prediction-neutral, không mặc định đã đúng) →
  **Arm S** với cùng mapping mới + facts đã xác minh. 6341 vẫn Unresolved; TA framing (D-040) và biên Fusion (D-051) vẫn mở.
