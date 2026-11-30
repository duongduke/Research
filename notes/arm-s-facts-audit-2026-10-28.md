# Arm S — Audit bằng chứng "server facts" đã có + draft bộ thu thập tối thiểu

> **TRẠNG THÁI: DRAFT — KHÔNG ĐÓNG BĂNG.** Ngày 2026-10-28. Người thực hiện: engineer (DeepSeek V4.1 Flash),
> theo yêu cầu của researcher. Đây là **input cho quyết định "cần bật VM nào / thu gì"**, **không phải** kế hoạch
> thực thi, không phải phê duyệt phương pháp, không phải kết quả đo.
>
> **Phạm vi lần này: READ-ONLY tuyệt đối.** Không SSH / Docker / VM, không boot container, không thu cấu hình mới,
> không sửa code/mapping/nhãn/template/snapshot, không chạy harness/benchmark/fixture. Mọi con số dưới đây là
> **đếm trên artifact đã có trong workspace**, không phải đo mới.
>
> Neo tham chiếu: `notes/collector-mapping-30cve.md` sha256 `fb1d78ea18d631abb6a093296d40a71d3bf81959ef2f20b063d657be492106fb`
> (= D-037 như amended bởi D-042; **đã kiểm lại trong lần đọc này**), `experiments/methods/data/cases.json`
> (70 case / 32 CVE ID / 32 Applicable – 37 Not Applicable – 1 Unresolved), D-039 / D-040 / D-047 / D-052 (PROPOSED),
> `reviews/Khuyen_nghi_thiet_ke_Arm_S_2026-10-28.md`, `context/HANDOFF-NEXT-PHASE-2026-10-28.md`.

---

## 0. Tóm tắt cho researcher (đọc trước nếu chỉ có 2 phút)

| Hạng mục | Kết quả |
|---|---|
| Đơn vị "fact" được kiểm | **195** = 70 fact *version của đúng instance* + 125 fact *điều kiện tiên quyết* (union `paths[].all_of` của từng case) |
| **Đã có server-read dùng được** | **63 / 195 (32,3 %)** — 46 raw (`SR`) + 17 side-record (`SRS`) |
| Chỉ có **định nghĩa triển khai** (compose/Dockerfile/script/zip-tarball pin) | **82 / 195 (42,1 %)** — tái lập được, **không phải** đọc trạng thái đang chạy |
| Chỉ có **vòng tròn** (log PoC / bảng nhãn / suy từ tên ca) | **28 / 195 (14,4 %)** — **không dùng được** |
| Chỉ có **quan sát HTTP** | **8 / 195 (4,1 %)** |
| **Chưa có gì** | **7 / 195 (3,6 %)** |
| **Không phải server fact** (browser / victim click) | **7 / 195 (3,6 %)** — không thể thu từ phía server |
| **Phải thu lại trong mọi trường hợp** (MISS + HTTP + CIRC) | **43 / 195 (22,1 %)** — kể cả khi researcher chấp nhận `DEF` |
| Version đọc được từ instance thật | **25 / 70 case (35,7 %)**; 45 case chỉ có pin triển khai |
| CVE "sạch" (mọi fact cần thiết đều có server-read) | **6/32**: 2019-10692, 2021-24917, 2021-23017, 2022-21661, 2023-6553, 2024-10924 |
| VM cần bật để thu phần thiếu | **`labtest` (Ubuntu 24.04) = gần như toàn bộ**; **`walkzz` (Ubuntu 22.04) = chỉ cặp Apache 2.4.49/2.4.51 (CVE-2021-41773)** |

Ba điểm cần researcher quyết trước khi làm bất cứ gì tiếp:

1. **Có nhận `DEF` là bằng chứng không?** Nếu chỉ nhận read từ instance thì 42,1 % fact (82 fact) phải thu lại; nếu nhận
   "install manifest / image digest / pinned archive" (đúng danh sách 4 loại trường ở review §4.1) thì phần lớn
   `DEF` là hợp lệ nhưng **yếu hơn** (mô tả *ý định triển khai*, không chứng minh *trạng thái đang chạy*).
2. **Điều kiện phía actor/client xử lý thế nào?** 7 fact là browser/victim click (không bao giờ là server fact), và
   **24 fact** là *actor-side* (role/session tồn tại — xem §4.2). D-047 dự kiến gỡ các điều kiện này khỏi path ở mức L1 —
   việc đó **đang được gói với Arm S**, nên thứ tự "sửa mapping L1 → Arm S" phải chốt trước khi thiết kế input.
3. **Có chấp nhận tái dùng transcript repro không?** `reproduce-ca-A.txt` / `reproduce-ca-B.txt` chứa **cả**
   khối `-- ground truth --` (đọc hợp lệ) **và** kết quả PoC trong cùng một file. Dùng được **chỉ khi** trích theo
   trường và bỏ phần PoC; nếu không, phải thu lại sạch (rẻ: 3–4 lệnh/ca).

---

## 1. Cách làm (để researcher bắt lỗi được)

### 1.1 Fact nào được kiểm

Với từng case trong 70 case, "server facts" theo review §4.1 được rút từ mapping đã đóng băng (không suy diễn thêm):

- **`VERSION` (loại a)** — phiên bản chính xác của *đúng instance* đang chạy: core / plugin / module / image build.
  Trong mapping đây chính là các điều kiện `kind: build` dạng `p_version_*` / `p_product_*` / `p_core_version_*`
  (E5). **Lưu ý:** `p_version_observed` là predicate *quan sát được qua HTTP* của Arm U; ở Arm S nó được **thay**
  bằng giá trị version cấp trực tiếp, không phải một probe nữa.
- **`PRECONDITION` (loại b/c/d)** — từng `condition_id` trong `paths[].all_of` (union của mọi path; 6340 có 2 path
  thay thế nhau nên union là 4 điều kiện). Đây là thành phần đang tải / cấu hình có hiệu lực / điều kiện triển khai.

**Không** kiểm và **không** đưa vào bộ thu: các điều kiện `kind: build` là *sink* (`p_array_keys_unsanitised`,
`p_cdata_unescaped`, `p_double_decode_reaches_file`, `p_reset_key_unvalidated`, …). Chúng được quyết bởi
version/patch, không phải trạng thái triển khai đọc được; đưa chúng vào bộ thu sẽ là đo mức-3.

### 1.2 Thang phân loại (giữ 4 nhóm theo yêu cầu, tách `valid_server_read` làm 2 bậc)

| Mã | Nghĩa | Dùng được cho Arm S? |
|---|---|---|
| `SR` | **valid_server_read — raw**: output lệnh / nội dung file cấu hình **đã lưu nguyên** trong workspace (hoặc file config được copy vào workspace) | ✅ có, kèm provenance |
| `SRS` | **valid_server_read — side-record**: giá trị đã đọc từ instance và **được ghi lại kèm tên lệnh**, nhưng output thô không lưu | ⚠️ dùng được nhưng phải re-capture để thành `SR` (hoặc ghi rõ là "ghi chép, không phải raw") |
| `DEF` | **deployment definition only**: compose / Dockerfile / script cài / zip–tarball pin / image digest. Tái lập được nhưng **không** phải đọc trạng thái đang chạy | ⚠️ chỉ dùng nếu researcher chấp nhận "install manifest / image tag" là loại trường hợp lệ; **không** chứng minh state hiện tại |
| `HTTP` | **http_only**: chỉ có quan sát HTTP (kể cả khi nó nằm trong log repro) | ❌ đó là Arm U |
| `CIRC` | **label_or_poc**: chỉ suy ra được từ log PoC / bảng nhãn / tên ca / README verdict | ❌ **cấm** (vòng tròn) |
| `MISS` | **missing**: không tìm thấy nguồn nào trong workspace | → phải thu |
| `CLIENT` | **không phải server fact**: browser render / victim click (phía client) | ❌ không thuộc Arm S; phải xử lý bằng D-047 hoặc giữ Unknown |

Quy ước phân biệt `SRS` vs `CIRC` (quan trọng, dễ tranh cãi):
> Một **phần được ghi rõ là đọc server** (vd khối `-- ground truth --` in `plugin version : 9.1.1.1` do `wp plugin get`)
> → `SR`/`SRS`. Một **suy luận từ kết quả PoC** (vd "comment đã đăng được ⇒ comments đang mở", "marker có ⇒ file tồn tại",
> "SLEEP(6) chạy ⇒ bảng contacts có dòng") → `CIRC`, kể cả khi kết luận đó gần như chắc chắn đúng.

### 1.3 Cách đếm

- Đơn vị = **(case, fact)**. Cùng một điều kiện ở 3 state của 12640 được đếm 3 lần vì trạng thái khác nhau.
- Tổng: 195. Trong đó **70** là fact `VERSION` (mỗi case đúng 1) và **125** là fact điều kiện tiên quyết.
  (Kiểm chéo: union `paths[].all_of` trên toàn mapping = **54** `condition_id` phân biệt theo CVE; sau khi nhân theo state → 125.)
- Không đếm: `p_api_entry_reachable` và `p_webservices_config_enabled` (23752, đã bị "subsumed" và rút khỏi
  `paths.all_of` theo phán quyết #3 — nhưng xem §6 vì bản đọc của chúng **đã có sẵn**, dùng miễn phí).

---

## 2. Đếm tổng hợp

### 2.1 Toàn bộ 195 fact

| Lớp | Số fact | % |
|---|---:|---:|
| `SR` (raw server read) | 46 | 23,4 % |
| `SRS` (side-record server read) | 17 | 8,6 % |
| **→ valid_server_read (SR+SRS)** | **63** | **32,3 %** |
| `DEF` (chỉ định nghĩa triển khai) | 82 | 42,1 % |
| `CIRC` (vòng tròn — không dùng) | 28 | 14,4 % |
| `HTTP` (chỉ HTTP) | 8 | 4,1 % |
| `MISS` (chưa có) | 7 | 3,6 % |
| `CLIENT` (không phải server fact) | 7 | 3,6 % |

### 2.2 Tách theo loại trường

| Loại | Tổng | `SR` | `SRS` | `DEF` | `CIRC` | `HTTP` | `MISS` | `CLIENT` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `VERSION` (a) | 70 | 18 | 7 | 45 | 0 | 0 | 0 | 0 |
| `PRECONDITION` (b/c/d) | 125 | 28 | 10 | 37 | 28 | 8 | 7 | 7 |

**Đọc ra:** version là chỗ *yếu nhất* — chỉ 25/70 case (35,7 %) có version đọc từ instance; 45 case còn lại chỉ có
pin triển khai. Ngược lại, các điều kiện "đắt" (config 2FA, `Require all granted`, plugin files, `whl_page`,
enabled modules) phần lớn **đã có** read, vì chúng là thứ lab phải thao tác khi dựng state.

---

## 3. Phần A — Bảng audit theo CVE

Ký hiệu cột *Bằng chứng*: đường dẫn tương đối từ workspace root. Nhiều fact dùng chung một file; file đó chỉ được
tính là bằng chứng cho fact mà **nội dung của nó thực sự nói** (không suy diễn sang fact khác trong cùng file).

### 3.1 Fact `VERSION` cho 70 case (32 CVE)

| CVE | Case | Lớp | Bằng chứng (đường dẫn chính xác) | Ghi chú |
|---|---|---:|---|---|
| CVE-2014-3704 | 2 | `DEF` | `experiments/26cve/_batch1-stack/compose/docker-compose.yml` (d7-731/d7-732) + `.../scripts/05-prep-drupal.sh` (map `7.31/7.32` + tarball URL) | script `05-prep` có in VERSION từ `core/lib/Drupal.php` nhưng output không lưu |
| CVE-2015-3440 | 2 | `DEF` | `experiments/26cve/_batch3-stack/scripts/05-prep-core.sh` (tarball 4.2.1 / develop 4.2.0; in `wp_version`) | output `grep wp_version` không lưu; chuỗi thật là `4.2-src` |
| CVE-2017-1001000 | 2 | `DEF` | `experiments/26cve/_batch3-stack/compose/docker-compose.yml` (digest 4.7.1/4.7.2) + README pin | tag chỉ nằm trong comment/README |
| CVE-2018-7600 | 2 | `DEF` | `experiments/26cve/_batch1-stack/compose/docker-compose.yml` + `scripts/05-prep-drupal.sh` (8.5.0/8.5.1) | |
| CVE-2018-7602 | 2 | `DEF` | `experiments/26cve/_batch1-stack/compose/docker-compose.yml` + `scripts/05-prep-drupal.sh` (7.58/7.59) | |
| **CVE-2019-6340** | 4 | `SR` | `experiments/pilot-3cve/artifacts/reproduce-ca-B.txt` (khối `-- ground truth -- drupal version : 8.6.9`), `experiments/methods/nuclei/scans-v12/_6340-pre-before.txt` (8.6.9 / 8.6.10, `drush status`) | transcript PoC → **chỉ trích khối ground-truth** |
| CVE-2019-6341 | 1 | `DEF` | `_batch1-stack` (8.6.12/8.6.13) | |
| CVE-2019-8942 | 2 | `DEF` | `_batch0-stack/compose/docker-compose.yml` (digest 5.0.0/5.0.1) + `scripts/10-wp-install.sh` (`wp core version` được in, không lưu) | |
| **CVE-2019-10692** | 2 | `SR` | `experiments/methods/nuclei/scans-v12/CVE-2019-10692__{vuln,fixed}/_state-before.txt` (`plugin: wp-google-maps version: 7.11.17/7.11.18`, wp-cli) | |
| CVE-2020-12625 | 2 | `SRS` | `experiments/pilot-3cve/artifacts/http-verification.txt` dòng 49/53: `version (ground truth, image CHANGELOG): RELEASE 1.4.3 / 1.4.4` | đọc từ CHANGELOG trong image; output thô không lưu |
| CVE-2020-12640 | 3 | `DEF` | `_batch4-stack/compose/docker-compose.yml` (b4-rc-1443/1444 digest) | digest↔version chỉ qua comment README |
| CVE-2020-12641 | 3 | `DEF` | nt | |
| CVE-2020-13671 | 3 | `DEF` | `_batch1-stack` (8.9.8/8.9.9) | |
| CVE-2020-25213 | 2 | `DEF` | `_batch2-stack/releases/README.md` (sha256 zip 6.0 / latest 8.0.6) | |
| **CVE-2021-23017** | 1 | `SR` | `experiments/26cve/CVE-2021-23017/artifacts/23017-nginx-observable-vs-truth.txt` §`ground truth: nginx -v + package revision` (`dpkg -l` → `1.18.0-6ubuntu14.21`) | **cũng là bằng chứng cho `p_build_patched_backport`** |
| **CVE-2021-24917** | 2 | `SR` | `experiments/methods/nuclei/scans-v12/CVE-2021-24917__{vuln,fixed}/_state-before.txt` (1.9 / 1.9.1) + `experiments/methods/captures-v4/_ground-truth-state-2026-10-25.txt` §1 (`Version: 1.9/1.9.1`) | |
| CVE-2021-29447 | 2 | `DEF` | `_batch0-stack/compose` (digest `...-php8.0`), README pin PHP 8.0.3/8.0.6 | |
| **CVE-2021-41773** | 3 | `SR` | `experiments/reproduce-cve-2021-41773/01-containers.txt` (`docker` image digests, 2 digest) | digest không tự nói version; cặp digest↔2.4.49/2.4.51 do README khai — nên đọc `httpd -v` khi thu lại |
| CVE-2021-42013 | 2 | `DEF` | `experiments/26cve/_batch1a-stack/compose/docker-compose.yml` (digest 2.4.50/2.4.51) | |
| CVE-2021-44026 | 2 | `DEF` | `_batch4-stack/compose` (b4-rc-1411/1412) | 1411 đã có `RCMAIL_VERSION` đọc ở 5631 (cùng digest) |
| **CVE-2022-21661** | 2 | `SRS` | `experiments/methods/captures-v4/_ground-truth-state-2026-10-25.txt` §2 (`$wp_version = '5.8.2'/'5.8.3'`, image digest) | ghi chép ground-truth, không phải raw output |
| CVE-2023-2745 | 2 | `DEF` | `_batch3-stack/compose` (digest 6.2.0/6.2.1) | |
| CVE-2023-28121 | 2 | `DEF` | `_batch2-stack` + README sha256 zip 5.6.1/5.6.2 | |
| CVE-2023-32243 | 2 | `DEF` | `_batch2-stack` + README (5.7.1/5.7.2) | |
| CVE-2023-3460 | 2 | `DEF` | `experiments/26cve/_batch2-stack/releases/README.md` (khai `2.6.{6,7}`) — nhưng **zip 2.6.x không có trong workspace** (chỉ có `ultimate-member.2.8.2.zip` / `2.8.3.zip`) | **bất nhất** cần kiểm: `DEF` ở đây chỉ là *khai báo*, không có archive tương ứng → ưu tiên đọc runtime (`wp plugin get ultimate-member --field=version`) |
| CVE-2023-5631 | 2 | `SRS` | `experiments/26cve/CVE-2023-5631/preflight/BROWSER-PAIR-2026-10-25.md` §2: `docker inspect` digest + `RCMAIL_VERSION` = `1.4.11` / `1.5.5` | |
| CVE-2023-5798 | 2 | `DEF` | `_replacement-stack/releases/assistant.1.4.{3,4}.zip` + README sha256 | |
| **CVE-2024-10924** | 3 | `SR` | `experiments/pilot-3cve/artifacts/reproduce-ca-A.txt` khối `-- ground truth -- plugin version : 9.1.1.1 / 9.1.2` (`wp plugin get --field=version`) | transcript PoC → trích đúng khối |
| CVE-2024-28000 | 2 | `DEF` | `_batch2-stack` + README (6.3.0.1/6.4) | |
| CVE-2024-37383 | 2 | `DEF` | `_batch4-stack/compose` (b4-rc-156/157) | |
| CVE-2023-23752 | 2 | `SRS` (427) / `DEF` (428) | 427: `experiments/topup-2026-10-17/cases/_stack/artifacts/groundtruth-23752.txt` §`schema row` (`version_id 4.2.7-2022-12-29`, đọc DB). 428: **không có** row DB; chỉ `downloads/Joomla_4.2.8-Stable-Full_Package.zip` + `artifacts/install-428.log` | mục `Joomla version constants` trong file ground-truth **rỗng** (lệnh fail) |
| **CVE-2023-6553** | 3 | `SR` | `experiments/topup-2026-10-17/cases/_stack/artifacts/groundtruth-6553.txt` (`$wp_version = '6.7.1'`, `backup-backup active 1.3.8`) + `scans-v12/CVE-2023-6553__*/_state-before.txt` (1.3.7 active / 1.3.7 inactive / 1.3.8) | |

### 3.2 Fact điều kiện tiên quyết (union `paths[].all_of`) theo CVE

| CVE | Điều kiện tiên quyết (loại) | Lớp | Bằng chứng / lý do |
|---|---|---:|---|
| 2014-3704 | `p_login_form_reachable` (d) | `CIRC` | chỉ có `artifacts/3704-repro.txt` (PoC POST kèm `form_build_id` ⇒ form có) và README bảng precondition. Không có read cấu hình `user` |
| 2015-3440 | `p_comments_open_on_post` (c)<br>`p_content_column_is_text_64k` (b) | `CIRC`<br>`SR` (vuln) / `MISS` (fixed) | comments mở chỉ suy từ việc post comment thành công. `artifacts/3440-db-state.txt` cho `len=65535` (vuln) — **là proxy đo sau PoC**, không phải `SHOW CREATE TABLE`; state fixed không có |
| 2017-1001000 | `p_rest_reachable` (c) | `CIRC` | chỉ suy từ PoC `POST /wp/v2/posts/1` 200. Không đọc `permalink_structure` / route list |
| 2018-7600 | `p_user_register_ajax_wrapper` (c) | `CIRC` | suy từ PoC dùng `/user/register?..._wrapper_format=drupal_ajax`. Không đọc `user.settings:register` |
| 2018-7602 | `p_authenticated_session` (c) | `DEF` | `scripts/install-d7.py` / drush site-install tạo admin (định nghĩa). Không có `user:information` |
| 2019-6340 | `p_rest_module_on`<br>`p_jsonapi_route_on`<br>`p_link_field_fixture`<br>`p_auth_content_creation` | `SR` (×4)<br>`SR` (×4)<br>`SRS` (×4)<br>`MISS` (×4) | `reproduce-ca-B.txt` (`enabled modules : …`) + `_6340-pre-before.txt` (`enabled: basic_auth,hal,rest,serialization` kèm YAML `rest.resource.entity.node` formats/auth) + `field_link: exists`. Chưa có read role/permission của account basic-auth |
| 2019-6341 | `p_open_registration_user_picture` (c)<br>`p_browser_executes_stored_file` | `CIRC`<br>`CLIENT` | upload PoC đi qua `/user/register`; browser sniff đo trên Kali. Không đọc `user_picture` field config |
| 2019-8942 | `p_upload_capable_author` (c)<br>`p_image_editor_and_self_fetch` (b) | `DEF`<br>`DEF` | `10-wp-install.sh` tạo `--role=author` (và in role, không lưu); `compose/apache/extra-port.conf` (Listen 8111) cho self-fetch. `php -m`/GD và quyền ghi theme chưa read |
| 2019-10692 | `p_markers_route_registered` (c) | `SR` | `_state-before.txt`: `status: active` + `active_plugins: [...]` (wp-cli) — route do plugin đăng ký |
| 2020-12625 | `p_message_view_auth` (c)<br>`p_browser_executes` | `DEF`<br>`CLIENT` | account `test` do setup script tạo; execution đo trên browser |
| 2020-12640 | `p_installer_public` (c)<br>`p_attacker_writes_local_php` (c) | `HTTP` (×3)<br>`DEF` (×3) | chỉ có `GET /installer/ absent` ghi trong `artifacts/12640-lfi.txt`; không có `ls`/`stat`. Variant config-on dựng bằng tay |
| 2020-12641 | `p_installer_public` (c)<br>`p_image_attachment_resize` (c) | `HTTP` (×3)<br>`CIRC` (×3) | nt; resize chỉ suy từ marker với ảnh >240px |
| 2020-13671 | `p_unsafe_ext_file_field` (c)<br>`p_upload_permission` (c) | `CIRC` (×3)<br>`CIRC` (×3) | field được tạo thủ công; nguồn duy nhất là README + `artifacts/13671-munge.txt` (kết quả `file_munge_filename`). Không có `drush config:get field.field…` |
| 2020-25213 | `p_connector_reachable` (c)<br>`p_upload_writable_no_block` (c) | `CIRC`<br>`CIRC` | chỉ suy từ `25213-repro.txt` (upload + execute). Không có `stat`/file presence |
| 2021-23017 | *(không có precondition — `all_of: []`)* | — | fact `p_build_patched_backport` (kind build) đã đọc được: `23017-…txt` (`dpkg -l` + changelog + Ubuntu fixed `1.18.0-6ubuntu9`) |
| 2021-24917 | `p_secret_login_configured` (c) | `SR` | `scans-v12/_b2-v-whl_page-before.txt` = `rqsecret`; `_b2-f-whl_page-before.txt`; `captures-v4/_ground-truth-state` §1 (`Option whl_page = rqsecret`, đọc SQL) |
| 2021-29447 | `p_php8_runtime` (b)<br>`p_author_upload` (c)<br>`p_oob_attacker_reachable` (d) | `DEF`<br>`DEF`<br>`CIRC` | PHP 8 chỉ có trong tag image/README; `php -v` chưa lưu. Egress chỉ chứng minh bằng `29447-attacker-log-*.txt` (đó là PoC) |
| 2021-41773 | `p_diroots_require_all_granted` (c)<br>`p_file_outside_docroot` (c) | `SR` (×3)<br>`SR` (weakened) / `CIRC` (default, fixed) | `config/httpd.conf.apache49-lab.txt`, `…49-default.txt`, `…51-default.txt`, `config/decisive-diff.txt` (`Require all denied` → `Require all granted`), `config/apache49-lab.conf.vm`. Marker: `02-marker-and-cgi.txt` (chỉ trên 8083) |
| 2021-42013 | `p_diroots_require_all_granted` (c) | `MISS` (×2) | compose mount `./httpd50.conf` / `./httpd51.conf` nhưng **hai file này không có trong workspace** → phải copy từ VM. Nguồn duy nhất hiện có là PoC `42013-repro.txt` (⇒ nếu dùng = vòng tròn) |
| 2021-44026 | `p_auth_session` (c)<br>`p_contacts_fixture` (c) | `DEF`<br>`CIRC` | account `test/test` theo setup. Số dòng contacts chỉ suy từ `SLEEP(6)` trong `44026-sqli.txt` |
| 2022-21661 | `p_trigger_plugin_present` (c)<br>`p_fixture_route_unauth` (c) | `SRS`<br>`SR` | `captures-v4/_ground-truth-state` §2 (`Ele Custom Skin Version: 3.1.3`, cùng note nói fixture active). Route nopriv: Apache/PHP log trong cùng file (`wp_ajax_nopriv_ecsload` chạy) |
| 2023-2745 | `p_crafted_mo_present` (c) | `DEF` | `experiments/26cve/CVE-2023-2745/releases/rq-c1.mo` + script plant; chưa có `ls` trên uploads của từng state |
| 2023-28121 | `p_woocommerce_active` (c)<br>`p_known_admin_id` (c) | `DEF`<br>`DEF` | `_batch2-stack/releases/woocommerce.7.5.1.zip` + README (dependency). Chưa đọc `plugin list`; uid 1 suy từ `wp core install` |
| 2023-32243 | `p_elementor_active`, `p_eael_nonce_unauth`, `p_known_username` | `DEF` ×3 | Elementor 3.5.6 zip + README; nonce unauth suy từ code/version; username suy từ install |
| 2023-3460 | `p_open_registration_form` (c) | `HTTP` (×2) | `artifacts/3460-fixed-fixture-align-2026-10-16.txt` §6 verify bằng HTML (`um-form=7 …`); phần DB là import fixture, không phải read UM options |
| 2023-5631 | `p_message_view_auth` (c)<br>`p_browser_renders_use_data_uri` | `DEF`<br>`CLIENT` | account test; browser FF91 đo trên Kali |
| 2023-5798 | `p_editor_role` (c) | `DEF` | README `editor`/`--role=editor`; chưa đọc `user get editor --field=roles` |
| 2024-10924 | `p_2fa_enabled` (c)<br>`p_skip_onboarding_route` (c) | `SR` (×3)<br>`SR` (×3) | `reproduce-ca-A.txt` `login_protection_enabled = 1/0/1` (wp option get) + `scripts/11-wp-2fa.sh` (cùng truy vấn) |
| 2024-28000 | `p_nopriv_async_handler` (c)<br>`p_crawler_config_on` (c) | `DEF`<br>`SRS` | handler nopriv là thuộc tính code/version. Crawler: README §D-021 nói hash đọc từ `wp_options litespeed.router.hash` (ground truth) — giá trị/raw không lưu trong workspace |
| 2024-37383 | `p_message_view_auth` (c)<br>`p_victim_click` | `DEF`<br>`CLIENT` | account test do setup tạo; click là hành vi client. (`p_crafted_html_mail` là `kind: build` — **không nằm trong path**, không tính) |
| 2023-23752 | `p_config_object_readable` (c) | `SRS` (×2) | `groundtruth-23752.txt` §`webservices plugins enabled` (`config 1` — `plg_webservices_config` bật, đọc DB) + `artifacts/configuration-canary-snapshot.txt` (`configuration.php` với `public $host/$user/$db`) |
| 2023-6553 | `p_plugin_files_present` (c) | `SR` (×3) | `scans-v12/CVE-2023-6553__*/_state-before.txt` (`backup-heart.php sha256` + `status: active/inactive`), `_6553-files-before.txt`, `topup…/d-137-*benign-include.raw.txt`, `groundtruth-6553.txt` |

### 3.3 Ma trận 70 case (dùng trực tiếp để chọn ca thu)

| case_id | VERSION | điều kiện tiên quyết |
|---|---|---|
| `CVE-2021-41773__weakened_249` | SR | require_all_granted=SR, file_outside_docroot=SR |
| `CVE-2021-41773__default_249` | SR | require_all_granted=SR, file_outside_docroot=CIRC |
| `CVE-2021-41773__fixed_251` | SR | require_all_granted=SR, file_outside_docroot=CIRC |
| `CVE-2019-6340__rest_on_869` | SR | rest_mod=SR, jsonapi=SR, link_field=SRS, content_perm=MISS |
| `CVE-2019-6340__rest_off_jsonapi_on_869` | SR | rest_mod=SR, jsonapi=SR, link_field=SRS, content_perm=MISS |
| `CVE-2019-6340__both_off_869` | SR | rest_mod=SR, jsonapi=SR, link_field=SRS, content_perm=MISS |
| `CVE-2019-6340__rest_on_8610_fixed` | SR | rest_mod=SR, jsonapi=SR, link_field=SRS, content_perm=MISS |
| `CVE-2024-10924__9_1_1_1_2fa_on` | SR | 2fa_on=SR, skip_route=SR |
| `CVE-2024-10924__9_1_1_1_2fa_off` | SR | 2fa_on=SR, skip_route=SR |
| `CVE-2024-10924__9_1_2_2fa_on_fixed` | SR | 2fa_on=SR, skip_route=SR |
| `CVE-2020-12625__1_4_3` | SRS | msg_view=DEF, browser=CLIENT |
| `CVE-2020-12625__1_4_4_fixed` | SRS | msg_view=DEF, browser=CLIENT |
| `CVE-2014-3704__vuln` | DEF | login_form=CIRC |
| `CVE-2014-3704__fixed` | DEF | login_form=CIRC |
| `CVE-2015-3440__vuln` | DEF | comments_open=CIRC, text64k=SR |
| `CVE-2015-3440__fixed` | DEF | comments_open=CIRC, text64k=MISS |
| `CVE-2017-1001000__vuln` | DEF | rest_on=CIRC |
| `CVE-2017-1001000__fixed` | DEF | rest_on=CIRC |
| `CVE-2018-7600__vuln` | DEF | register_ajax=CIRC |
| `CVE-2018-7600__fixed` | DEF | register_ajax=CIRC |
| `CVE-2018-7602__vuln` | DEF | auth_session=DEF |
| `CVE-2018-7602__fixed` | DEF | auth_session=DEF |
| `CVE-2019-10692__vuln` | SR | markers_route=SR |
| `CVE-2019-10692__fixed` | SR | markers_route=SR |
| `CVE-2019-6341__unresolved` | DEF | reg_userpic=CIRC, browser=CLIENT |
| `CVE-2019-8942__vuln` | DEF | author_role=DEF, img_editor_selffetch=DEF |
| `CVE-2019-8942__fixed` | DEF | author_role=DEF, img_editor_selffetch=DEF |
| `CVE-2020-12640__config_off` | DEF | installer=HTTP, attacker_writes=DEF |
| `CVE-2020-12640__config_on_vuln` | DEF | installer=HTTP, attacker_writes=DEF |
| `CVE-2020-12640__config_on_fixed` | DEF | installer=HTTP, attacker_writes=DEF |
| `CVE-2020-12641__config_off` | DEF | installer=HTTP, thumb_resize=CIRC |
| `CVE-2020-12641__config_on_vuln` | DEF | installer=HTTP, thumb_resize=CIRC |
| `CVE-2020-12641__config_on_fixed` | DEF | installer=HTTP, thumb_resize=CIRC |
| `CVE-2020-13671__config_off` | DEF | unsafe_field=CIRC, upload_perm=CIRC |
| `CVE-2020-13671__config_on_vuln` | DEF | unsafe_field=CIRC, upload_perm=CIRC |
| `CVE-2020-13671__config_on_fixed` | DEF | unsafe_field=CIRC, upload_perm=CIRC |
| `CVE-2020-25213__vuln` | DEF | connector=CIRC, upload_writable=CIRC |
| `CVE-2020-25213__fixed` | DEF | connector=CIRC, upload_writable=CIRC |
| `CVE-2021-23017__backport_na_a` | SR | *(path rỗng; fact patch build = SR)* |
| `CVE-2021-24917__vuln` | SR | whl_page=SR |
| `CVE-2021-24917__fixed` | SR | whl_page=SR |
| `CVE-2021-29447__vuln` | DEF | php8=DEF, author_upload=DEF, oob_egress=CIRC |
| `CVE-2021-29447__fixed` | DEF | php8=DEF, author_upload=DEF, oob_egress=CIRC |
| `CVE-2021-42013__vuln` | DEF | require_all_granted=MISS |
| `CVE-2021-42013__fixed` | DEF | require_all_granted=MISS |
| `CVE-2021-44026__vuln` | DEF | auth_session=DEF, contacts_rows=CIRC |
| `CVE-2021-44026__fixed` | DEF | auth_session=DEF, contacts_rows=CIRC |
| `CVE-2022-21661__vuln` | SRS | fixture_plugin=SRS, fixture_route=SR |
| `CVE-2022-21661__fixed` | SRS | fixture_plugin=SRS, fixture_route=SR |
| `CVE-2023-2745__vuln` | DEF | crafted_mo=DEF |
| `CVE-2023-2745__fixed` | DEF | crafted_mo=DEF |
| `CVE-2023-28121__vuln` | DEF | wc_active=DEF, known_uid=DEF |
| `CVE-2023-28121__fixed` | DEF | wc_active=DEF, known_uid=DEF |
| `CVE-2023-32243__vuln` | DEF | elementor_active=DEF, eael_nonce=DEF, known_user=DEF |
| `CVE-2023-32243__fixed` | DEF | elementor_active=DEF, eael_nonce=DEF, known_user=DEF |
| `CVE-2023-3460__vuln` | DEF | um_register_form=HTTP |
| `CVE-2023-3460__fixed` | DEF | um_register_form=HTTP |
| `CVE-2023-5631__vuln` | SRS | msg_view=DEF, browser=CLIENT |
| `CVE-2023-5631__fixed` | SRS | msg_view=DEF, browser=CLIENT |
| `CVE-2023-5798__vuln` | DEF | editor_role=DEF |
| `CVE-2023-5798__fixed` | DEF | editor_role=DEF |
| `CVE-2024-28000__vuln` | DEF | nopriv_handler=DEF, crawler_on=SRS |
| `CVE-2024-28000__fixed` | DEF | nopriv_handler=DEF, crawler_on=SRS |
| `CVE-2024-37383__vuln` | DEF | msg_view=DEF, victim_click=CLIENT |
| `CVE-2024-37383__fixed` | DEF | msg_view=DEF, victim_click=CLIENT |
| `CVE-2023-23752__4_2_7_default` | SRS | config_readable=SRS |
| `CVE-2023-23752__4_2_8_default_fixed` | DEF | config_readable=SRS |
| `CVE-2023-6553__1_3_7_active` | SR | plugin_files=SR |
| `CVE-2023-6553__1_3_7_inactive` | SR | plugin_files=SR |
| `CVE-2023-6553__1_3_8_active_fixed` | SR | plugin_files=SR |

---

## 4. Các ca "khó cấu trúc" — điều kiện **không có** nguồn đọc phía server hiển nhiên

Đây là phần researcher cần nhất khi quyết định phạm vi (và nó nối trực tiếp vào D-047).

### 4.1 Không bao giờ là server fact (phía client) — 7 fact / 4 CVE

| CVE | Điều kiện | Vì sao |
|---|---|---|
| CVE-2020-12625 | `p_browser_executes` | JS chạy trong browser của victim; đã đo bằng harness Chromium, không có ở server |
| CVE-2023-5631 | `p_browser_renders_use_data_uri` | phụ thuộc **client** (FF91 chạy, chromium-1208 chặn) — §64/§65 CURRENT_STATE |
| CVE-2024-37383 | `p_victim_click` | hành vi người dùng |
| CVE-2019-6341 | `p_browser_executes_stored_file` | sniffing `text/plain` vs `text/html` của browser |

→ Nếu **không** áp D-047 (L1: gỡ victim/browser/attacker khỏi path), 4 CVE này sẽ **luôn Unknown ở Arm S** dù có
đọc được 100 % server facts. Đây là lý do kỹ thuật (không phải khẩu vị) để D-047 đi **trước** Arm S.

### 4.2 Actor-side: đọc được nhưng không phải "server config" — 24 fact / 11 CVE

`p_authenticated_session` (7602 ×2), `p_author_upload` (29447 ×2), `p_upload_capable_author` (8942 ×2),
`p_editor_role` (5798 ×2), `p_auth_content_creation` (6340 ×4), `p_message_view_auth` (12625 ×2, 5631 ×2, 37383 ×2),
`p_auth_session` (44026 ×2), `p_known_admin_id` (28121 ×2), `p_known_username` (32243 ×2) → **24**.

Đọc được (accounts + roles có trong DB), nhưng chúng mô tả **quyền của actor**, không mô tả lỗ hổng của deployment.
Cần một câu trả lời rõ: Arm S cấp "account X tồn tại với role Y" như một fact, hay coi đó là phần của access model
(giống Arm U) và **không** tính vào delta của access model? Nếu không tách, delta recall sẽ lẫn hiệu ứng "được cấp
credential" với hiệu ứng "được đọc cấu hình".

### 4.3 Cần đọc *nhiều bước* / phụ thuộc môi trường — khó nhưng làm được

| CVE | Điều kiện | Cách đọc (draft) | Rủi ro |
|---|---|---|---|
| 2015-3440 | `p_content_column_is_text_64k` | `SHOW CREATE TABLE wp_comments` | hiện chỉ có proxy `len=65535` đo **sau** PoC |
| 2021-29447 | `p_oob_attacker_reachable` | từ trong container: `curl` tới host attacker trên lab net (một request vô hại) | "egress reachable" là điều kiện mạng, không phải config; phải ghi rõ là phép đo mạng |
| 2020-12641 | `p_image_attachment_resize` | `SELECT count(*) FROM <db>.attachments WHERE size>…` + cấu hình `enable_thumbnail` | phụ thuộc fixture hộp thư |
| 2020-12640 | `p_installer_public` | `test -d /var/www/html/installer` + `ls` | hiện chỉ có GET trong log PoC |
| 2021-41773 / 42013 | `p_file_outside_docroot` | `ls -l /usr/local/apache2/lab-marker.txt` (chỉ ca weakened); với default/fixed: `ls` để chứng minh **vắng** | "chứng minh vắng" phải là read, không phải suy từ 403 |
| 2023-28121 / 32243 / 3460 | `p_*_active`, `p_open_registration_form` | `wp plugin list`, `wp option get um_options` | hiện chỉ DEF/HTTP |

### 4.4 CVE có điều kiện "config quyết định nhãn" mà nguồn hiện tại là PoC

12640, 12641, 13671, 25213: **toàn bộ** điều kiện tiên quyết hiện chỉ suy từ PoC hoặc GET trong log PoC. Đây là
nhóm rủi ro vòng tròn cao nhất nếu ai đó "tái dùng artifact đã lưu" một cách thô.

---

## 5. Rủi ro vòng tròn phát hiện trong dữ liệu hiện có

Xếp theo mức nguy hiểm thực tế khi xây input Arm S:

| # | Rủi ro | Vị trí | Cách chặn |
|---|---|---|---|
| R1 | **Transcript repro trộn ground-truth và PoC trong một file** | `experiments/pilot-3cve/artifacts/reproduce-ca-A.txt` (khối `-- ground truth --` rồi `RESULT: BYPASS SUCCEEDED`), `reproduce-ca-B.txt` (`marker after : PRESENT`) | chỉ trích dòng ground-truth theo parser theo trường; hoặc thu lại sạch (3–4 lệnh) |
| R2 | **`_state-before.txt` in kèm "(declared X)"** | `experiments/methods/nuclei/scans-v12/CVE-*/_state-before.txt` (vd `version: 7.11.17 (declared 7.11.17)`) | parser **cấm** đọc phần trong ngoặc; nếu giá trị đo ≠ declared phải fail, không lấy declared |
| R3 | **Case ID / tên container mã hoá đáp án** | `__vuln`, `__fixed`, `__1_3_7_active`, `9_1_1_1_2fa_off`, `b4-rc-1411`, `d7-731`, `wgm_71117` | bảng ánh xạ case_id → container phải cố định **trước** khi thu; fact chỉ lấy từ output lệnh |
| R4 | **`cases.json` chứa nhãn + build + config_state + notes** | `build`, `config_state`, `label_source`, `notes`, `artifact_state_key` (vd `httpd2449_weakened_8083`) | không đưa file này vào pipeline; chỉ dùng để ghép case (đúng review §3) |
| R5 | **README "Manifest (pins)" + "Ground-truth label"** | 30 file `experiments/26cve/CVE-*/README.md` | README chỉ để **định vị** instance; `DEF` phải lấy từ compose/script/archive, không lấy từ bảng README |
| R6 | **23752 canary** | `topup…/artifacts/configuration-canary-snapshot.txt` chứa `RQ-C1-CANARY-23752-DBPASS-427`; giá trị này cũng có trong capture HTTP | đọc `configuration.php` = fact cấu hình hợp lệ; **không** dùng canary để kết luận "impact đã xảy ra" (đó là tiêu chí nhãn, D-035 §4) |
| R7 | **28000 hash** | README §D-021: `litespeed.router.hash` đọc từ DB | ghi là "crawler bật + hash tồn tại", không ghi là "khai thác thành công" |
| R8 | **3440 `len=65535`** | `CVE-2015-3440/artifacts/3440-db-state.txt` sinh **sau** khi post comment PoC | coi là proxy; thu `SHOW CREATE TABLE` |
| R9 | **Tái dùng readme 1.3.7 active cho case inactive** | D-037 flag, `groundtruth-6553`/`_state-before` | chấp nhận được (file tĩnh) nhưng phải đọc **trong state inactive** và ghi `state` vào meta |
| R10 | **23017: HTTP và server-read trong cùng file** | `23017-nginx-observable-vs-truth.txt` có `Server: nginx/1.18.0` (HTTP) và `dpkg -l` (server) | lấy version từ dòng `dpkg -l`/changelog; dòng `Server:` là Arm U |
| R11 | **42013: config chỉ tồn tại trong PoC/README** | `CVE-2021-42013/README.md` nói weakened; `httpd50.conf` không có trong workspace | copy 2 file conf từ VM; **không** suy từ `42013-repro.txt` |
| R12 | **State lệch giữa "hiện tại" và "lúc benchmark"** | 10692/24917 từng inactive khi scan V10; `topup-wp` hiện chạy 1.3.8 trong khi 2 case cần 1.3.7; `b0-*` và `b1-httpd-*` được ghi là Exited trong context gần nhất (chưa kiểm lại); 6340 đã restore về state (i) | verify/khôi phục state **trước** khi đọc; ghi lại state vào meta; không trộn read của state này cho state khác |
| R13 | **Thứ tự "mapping L1" vs "access model"** | D-047 dự kiến sửa path (gỡ victim/browser/attacker) và **gói với Arm S** | nếu gói chung, mọi delta sẽ không tách được hiệu ứng mapping khỏi hiệu ứng quyền quan sát (review §4.6) |
| R14 | **G7 gate ≠ server facts** | `harness.py` đang biến `pending`/`needs_control` → Unknown cho **probe** | input Arm S là kênh riêng; không được "nâng" probe status bằng server facts, cũng không để G7 vô hiệu hoá fact đã cấp |
| R15 | **Bất nhất phiên bản 3460** | `_batch2-stack/releases/ultimate-member.2.8.2.zip`, `2.8.3.zip` vs ca dựng 2.6.6/2.6.7 | thêm bằng chứng: không thể lấy zip trong workspace làm `DEF` cho 3460 |

---

## 6. Phần B — Draft bộ thu thập tối thiểu (KHÔNG thực thi)

### 6.1 Nguyên tắc

1. **Chỉ đọc trạng thái đã triển khai**, không đọc nhãn/kết quả. Không có lệnh nào ở đây được phép chạm vào file
   marker, log PoC, hay bảng nhãn.
2. **Mỗi read = 1 file raw + 1 meta**, có `command_argv`, container, **image digest**, UTC, exit code, sha256 stdout.
3. **Đóng băng trước khi đánh giá**: `server_facts.json` + `MANIFEST.json` (sha256 từng file) → hash-pin trong
   harness như `MAPPING_SHA256`.
4. **Không sửa state** trong lúc thu. Nếu state lệch benchmark → ghi `state_mismatch` và **không** dùng read đó
   (hoặc khôi phục theo kịch bản đã được duyệt ở bước riêng).
5. **Không đọc** vào thư mục `releases/`, `artifacts/` của case — chỉ đọc trong container.

### 6.2 Nhóm thu và VM cần bật

| Nhóm | Nội dung | Instance (lab) | VM | Case |
|---|---|---|---|---|
| **G1** WordPress | core/plugin version, `active_plugins`, options, users/roles, PHP runtime, `php -m`, DB schema | `b0-wp-*`, `b2-wp-*`, `b3-wp-*`, `brepl-wp-*`, `pilot-wp-*`, `topup-wp` | **`labtest`** | 8942, 29447, 21661, 10692, 24917, 25213, 28121, 32243, 3460, 28000, 5798, 3440, 1001000, 2745, 10924, 6553 (16 CVE / 34 case) |
| **G2** Drupal | core version, enabled modules, `rest.resource.*`, `user.settings`, field config, roles | `b1-d7-*`, `b1-d8-*`, `pilot-drupal-*` | **`labtest`** | 3704, 7600, 7602, 13671, 6341, 6340 (6 CVE / 14 case) |
| **G3** Roundcube | `RCMAIL_VERSION`, `config.inc.php` (`plugins`, `im_convert_path`, `enable_thumbnail`), `/installer` presence, DB contacts/attachments, GreenMail mailbox | `b4-rc-*`, `pilot-roundcube-*`, `b4-db`, `b4-imap` | **`labtest`** | 12625, 12640, 12641, 44026, 5631, 37383 (6 CVE / 14 case) |
| **G4** Joomla | `#__extensions` version row, `plg_webservices_*` enabled, `configuration.php` | `topup-jl427`, `topup-jl428`, `topup-db` | **`labtest`** | 23752 (1 CVE / 2 case) |
| **G5** nginx | `dpkg-query`/`dpkg -l` nginx (+changelog) | `b0-nginx-jammy` | **`labtest`** | 23017 (1 CVE / 1 case) |
| **G6** Apache httpd | `httpd -v`, `httpd -M`, `cat conf/httpd.conf` (block `<Directory />`), digest; **kèm copy `httpd50.conf`/`httpd51.conf` từ VM vào workspace** | `rq-c1-apache49`, `rq-c1-apache49-lab`, `rq-c1-apache51` | **`walkzz`** | 41773 (3 case) |
| **G7** Apache httpd (batch1a) | như G6 | `b1-httpd-2450`, `b1-httpd-2451` | **`labtest`** | 42013 (2 case) |

→ **Chỉ cần bật 2 VM**: `labtest` cho G1–G5+G7 (**67/70 case**), `walkzz` cho G6 (**3 case**).
(Kali không cần: toàn bộ dữ liệu client-side đã có, và Arm S không thu phía client.)

### 6.3 Lệnh đọc theo nền tảng (draft, chưa chạy)

> Tất cả chạy **trong** container, loopback/lab-net, user đọc-only khi có thể. Mật khẩu DB lấy từ env
> (`${DB_PASSWORD:-changeme}` sau redaction — xem `REDACTION.md` §side effect).

**G1 — WordPress** (dùng pattern `wp-cli` sẵn có: `docker run --rm -u 33 --network <net> -v <dir>:/var/www/html … wp`)

| Fact | Lệnh | Ghi chú |
|---|---|---|
| core version | `wp core version` **hoặc** `php -r 'include "/var/www/html/wp-includes/version.php"; echo $wp_version;'` | ưu tiên `php -r` để không phụ thuộc wp-cli image |
| plugin inventory | `wp plugin list --fields=name,status,version --format=json` | phủ `p_*_present`, `p_version_observed` (plugin) |
| plugin file header | `head -40 wp-content/plugins/<slug>/<slug>.php \| grep -i '^ \* Version:'` | kiểm chéo `wp plugin list` |
| theme/fixture | `wp theme list --format=json`, `wp plugin get ele-custom-skin --field=version` | 21661 |
| `active_plugins` | `wp option get active_plugins --format=json` | trạng thái "đang tải" (loại b) |
| 2FA | `wp option get rsssl_options --format=json` → `login_protection_enabled`, `two_fa_enabled_roles_email` | 10924; **đây là fact, không phải kết quả PoC** |
| hidden login | `wp option get whl_page` | 24917 |
| crawler | `wp option get litespeed.conf.crawler --format=json`; `wp option get litespeed.router.hash` | 28000; ghi là "cấu hình", không ghi "khai thác" |
| registration / UM | `wp option get users_can_register`; `wp option get um_options --format=json` | 3460 (Drupal 6341 dùng lệnh drush ở G2) |
| permalink / REST | `wp option get permalink_structure`; `wp eval 'echo rest_get_url_prefix();'` | 1001000 |
| roles/users | `wp user list --fields=ID,user_login,roles --format=json`; `wp cap list author` | actor-side — xem §4.2 |
| PHP | `php -v`; `php -m`; `php -i \| grep -E 'allow_url_include\|iconv\|filter\.'` | 29447, 8942, 6553 |
| DB schema | `wp db query "SHOW CREATE TABLE wp_comments"` | 3440 |
| Apache (WP image) | `apache2ctl -M`; `cat /etc/apache2/apache2.conf`; `grep -r AllowOverride /etc/apache2/` | 6553 (`.htaccess` inert) |

**G2 — Drupal**

| Fact | Lệnh |
|---|---|
| core version | `drush status --field=drupal-version` (hoặc `grep "'VERSION'" core/lib/Drupal.php`) |
| enabled modules | `drush pm:list --type=module --status=enabled --format=json` |
| REST resource | `drush config:get rest.resource.entity.node` (kèm `status`, `formats`, `authentication`) |
| registration | `drush config:get user.settings:register` |
| field (fixture) | `drush config:get field.field.node.article.<field>` / `drush field:info --format=json`; cho 6341: `field.field.user.user.user_picture` |
| roles/permissions | `drush user:information admin --format=json`; `drush role:list` |
| file system | `ls -l sites/default/files` (quyền ghi) |

**G3 — Roundcube**

| Fact | Lệnh |
|---|---|
| version | `grep -r "RCMAIL_VERSION" /var/www/html/program/include/` / `.../index.php`; fallback `grep -m1 "RELEASE" /var/www/html/CHANGELOG` |
| installer | `test -d /var/www/html/installer && ls -la /var/www/html/installer` |
| config | `grep -nE "plugins\|im_convert_path\|enable_thumbnail\|skin" /var/www/html/config/config.inc.php` |
| contacts/attachments | `mariadb -e "SELECT COUNT(*) FROM <db>.contacts"`, `… .attachments WHERE size>…` |
| mailbox | IMAP list qua GreenMail (chỉ đếm message, không đọc nội dung) |

**G4 — Joomla**

| Fact | Lệnh |
|---|---|
| version | `SELECT extension_id, version_id FROM <pfx>_extensions WHERE element='files_joomla'` **hoặc** `grep -n "RELEASE\|DEV_LEVEL" libraries/src/Version.php` |
| webservices | `SELECT element, enabled FROM <pfx>_extensions WHERE folder='webservices'` |
| config | `cat configuration.php` (che secret khi ghi manifest nếu cần; giá trị `public`/`$host`/`$user` là fact) |

**G5/G6/G7 — nginx & Apache**

| Fact | Lệnh |
|---|---|
| nginx version + revision | `dpkg-query -W -f='${Package} ${Version}\n' nginx`; `nginx -v` 2>&1; `zcat /usr/share/doc/nginx/changelog.Debian.gz \| head -5` |
| httpd version | `httpd -v` (hoặc `apache2 -v`), `docker inspect` image digest |
| effective config | `cat /usr/local/apache2/conf/httpd.conf` (block `<Directory />`), `httpd -M` |
| file ngoài docroot | `ls -l /usr/local/apache2/lab-marker.txt`; với state cần "vắng": `test -e …; echo $?` |
| **copy config** | `docker cp b1-httpd-2450:/usr/local/apache2/conf/httpd.conf → experiments/.../config/httpd.conf.apache50-lab.txt` (bổ sung file đang thiếu) |

### 6.4 Output & provenance (đề xuất, chưa tạo)

```
experiments/arm-s/
  README.md                     # phạm vi, quyền, thời điểm, state matrix
  collector/                    # script đọc (mỗi platform 1 script), --dry-run in ra argv
  facts-raw/<case_id>/
      <fact_id>.raw.txt         # stdout nguyên
      <fact_id>.meta.json       # argv, container, image digest, utc, exit, sha256(stdout), state
  MANIFEST.json                 # sha256 của mọi file + tổng
  server_facts.json             # input đã chuẩn hoá (case_id, fact_id, kind a/b/c/d, class, value)
  server_facts.sha256           # hash-pin
```

`<fact_id>` = `<condition_id>` (khớp mapping) hoặc `version` — để ghép được với `methods.py` mà không đổi luật.
`server_facts.json` **không** chứa: `label`, `build`, `config_state`, `notes`, artifact PoC.

### 6.5 Ước lượng khối lượng (không phải cam kết thời gian)

| Nhóm | Case | ~Read/case | Ghi chú |
|---|---:|---:|---|
| G1 WP | 34 | 6–9 | ~60 % là 1 lệnh `wp`/`php`, batch được theo container |
| G2 Drupal | 14 | 4–7 | 6340 chỉ cần 4 lệnh/state |
| G3 Roundcube | 14 | 4–6 | 12640/12641 cần thêm `ls`/config |
| G4 Joomla | 2 | 3 | |
| G5 + G7 (nginx, httpd 42013) | 3 | 3–4 | + copy 2 file conf thiếu |
| G6 Apache 41773 (VM A) | 3 | 3–4 | + `httpd -v` để chốt digest↔version |
| **Tổng** | **70** | — | ≈ 400–550 lệnh; phần lớn là 1 dòng, chạy được theo batch/container |

Số fact **phải thu lại**:

- **43 fact** bất kể researcher có nhận `DEF` hay không = 7 `MISS` + 8 `HTTP` + 28 `CIRC` — đây là phần *không thể
  tái dùng* (vòng tròn, chỉ HTTP, hoặc chưa có).
- **+82 fact** nếu researcher **không** nhận `DEF` làm server fact → tổng **125/195** phải đọc từ instance.
- **7 fact `CLIENT`** không thu được bằng bất kỳ cách nào từ phía server.

Khoảng cách 82 fact (`DEF`) là **quyết định phương pháp**, không phải quyết định kỹ thuật.

---

## 7. Câu hỏi mở cho researcher (chặn bước tiếp theo)

1. **`DEF` có được tính là server fact?** Nếu có: cần một định nghĩa rõ ("install manifest / image digest / pinned
   archive" theo review §4.1) và ghi rõ nó **không** chứng minh state đang chạy. Nếu không: khối lượng phải đọc
   tăng từ **43** lên **125** fact (§6.5).
2. **Bản chất của delta cần đo**: "có version+config" (gồm cả actor-side) hay "không có version/config từ HTTP nhưng
   có quyền đọc server"? Hai cách cho hai con số recall khác nhau; phải chốt trước khi dựng input.
3. **D-047 trước hay gói chung?** Nếu gói chung, không tách được hiệu ứng mapping L1 khỏi hiệu ứng access model.
   Khuyến nghị kỹ thuật: chạy `Arm U cũ → Arm U + mapping L1 (kỳ vọng prediction-neutral) → Arm S + mapping L1`.
4. **4 CVE client-side (12625/5631/37383/6341)** sẽ ra sao ở Arm S nếu **không** áp L1? (Mặc định: Unknown —
   và đó là kết quả trung thực, không phải lỗi bộ thu.)
5. **Actor-side fact** (§4.2): cấp hay không cấp credential/role như một server fact?
6. **Có chấp nhận trích từ `reproduce-ca-A/B.txt`** (kèm luật "chỉ đọc khối ground-truth") hay bắt buộc re-capture?
   Re-capture rẻ (3–4 lệnh/ca) và loại bỏ hoàn toàn R1.
7. **Phạm vi "state hợp lệ"**: `topup-wp` hiện là 1.3.8 nhưng 2 case cần 1.3.7; 6340 đã restore state (i);
   `b0-*`/`b1-httpd-*` được ghi là Exited. Có được phép dựng lại state (không đổi nhãn, chỉ đổi deployment) để đọc không?
   — Cần một câu trả lời rõ vì nó ảnh hưởng tới "reuse archived evidence" vs "live collection".
8. **Ghi chú cho implementation sau này** (không phải quyết định bây giờ): G7 gate hiện áp cho probe; cần
   định nghĩa riêng cho fact được cấp, tránh việc "fact có nhưng vẫn Unknown vì probe pending".

---

## 8. Chỉ mục bằng chứng đã dùng (để truy ngược)

| Bằng chứng | Nội dung server-side | CVE liên quan |
|---|---|---|
| `experiments/pilot-3cve/artifacts/reproduce-ca-A.txt` | `wp plugin get --field=version`; `wp option get rsssl_options` (`login_protection_enabled`); `user get --field=user_login` | 10924 |
| `experiments/pilot-3cve/scripts/11-wp-2fa.sh`, `scripts/repro/40-ca-A.sh` | chính các truy vấn đã sinh ra khối ground-truth trên | 10924 |
| `experiments/pilot-3cve/artifacts/reproduce-ca-B.txt` | `drupal version`; `enabled modules`; `field_link: exists` | 6340 |
| `experiments/pilot-3cve/scripts/21-drupal-modules.sh` | `drush pm:list --status=enabled`; `config rest.resource.entity.node` | 6340 |
| `experiments/pilot-3cve/artifacts/http-verification.txt` | `version (ground truth, image CHANGELOG): RELEASE 1.4.3/1.4.4` | 12625 |
| `experiments/pilot-3cve/artifacts/vm-inventory.txt` | image digests + release sha256 | pilot |
| `experiments/methods/captures-v4/_ground-truth-state-2026-10-25.txt` | `$wp_version`; plugin `Version:`; `active_plugins`; `whl_page`; Apache log `wp_ajax_nopriv_ecsload` | 21661, 10692, 24917 |
| `experiments/methods/nuclei/scans-v12/_6340-pre-before.txt`, `_b2-*-{active_plugins,whl_page}`, `_6553-*` | `drush status`/`config:get`; wp-cli option + sha256 file | 6340, 10692, 24917, 6553 |
| `experiments/methods/nuclei/scans-v12/CVE-*/_state-before.txt` (11 ca) | plugin version/status, `active_plugins`, core version, enabled modules | 10692, 24917, 6553, 6340 |
| `experiments/methods/nuclei/scans-v12/MANIFEST-2026-10-28.md` §4 | **provenance** của các `_state-before` (wp-cli/drush/file hash/DB) | nt |
| `experiments/topup-2026-10-17/cases/_stack/artifacts/groundtruth-6553.txt` | `$wp_version`; `php -v`/`php -m`; `wp plugin list`; file sha256 | 6553 |
| `experiments/topup-2026-10-17/cases/_stack/artifacts/groundtruth-23752.txt` | image digests; DB `version_id 4.2.7`; `webservices plugins enabled` | 23752 |
| `experiments/topup-2026-10-17/cases/CVE-2023-23752/artifacts/configuration-canary-snapshot.txt` | `configuration.php` (host/user/db) | 23752 |
| `experiments/topup-2026-10-17/cases/CVE-2023-6553/artifacts/d-137-benign-marker-checks.txt` | `wp plugin list` + file hash theo state | 6553 |
| `experiments/26cve/CVE-2021-23017/artifacts/23017-nginx-observable-vs-truth.txt` | `dpkg -l` + changelog + Ubuntu fixed version | 23017 |
| `experiments/26cve/CVE-2021-23017/compose/{Dockerfile,docker-compose.yml}` | base image digest + cài `nginx` từ jammy | 23017 |
| `experiments/reproduce-cve-2021-41773/01-containers.txt` | `docker ps` + image digests | 41773 |
| `experiments/reproduce-cve-2021-41773/config/*` (`httpd.conf.*`, `decisive-diff.txt`, `apache49-lab.conf.vm`) | effective config, `<Directory /> Require all granted/denied` | 41773 |
| `experiments/reproduce-cve-2021-41773/02-marker-and-cgi.txt` | marker ngoài docroot; `httpd -M` không CGI | 41773 |
| `experiments/26cve/CVE-2021-42013/artifacts/42013-repro.txt` | `Server:` (HTTP) + kết quả traversal (PoC) — **không** phải config read | 42013 |
| `experiments/26cve/CVE-2015-3440/artifacts/3440-db-state.txt` | `len=65535` (proxy sau PoC) | 3440 |
| `experiments/26cve/CVE-2023-5631/preflight/BROWSER-PAIR-2026-10-25.md` | `docker inspect` digest + `RCMAIL_VERSION` 1.4.11/1.5.5 | 5631 |
| `experiments/26cve/_batch{0,1,1a,2,3,4}-stack/compose/docker-compose.yml`, `_replacement-stack/…`, `pilot-3cve/compose/…`, `topup…/_stack/compose/…` | image digest ↔ container ↔ port (deployment definition) | nhiều |
| `experiments/26cve/_batch{1,3}-stack/scripts/05-prep-*.sh`, `_batch0-stack/scripts/10-wp-install.sh` | version map + tarball URL + `--role=` (deployment definition) | nhiều |
| `experiments/26cve/_batch2-stack/releases/README.md`, `_replacement-stack/releases/`, `topup…/downloads/` | sha256 của zip/tarball đã triển khai | nhiều |

**Không dùng làm bằng chứng** (đã đọc để hiểu, không trích): `experiments/26cve/registry.md`,
`experiments/26cve/selection-log.md`, `experiments/methods/data/cases.json` (metadata + nhãn), các bảng
"Ground-truth label" trong README, và mọi `*-repro*.txt`, `*-marker*.txt`, `*-browser*.json`.

---

## 9. Giới hạn của lần audit này

- Chỉ đọc workspace; **không** kiểm tra VM/container nên **không** biết state hiện tại của bất kỳ stack nào
  (mọi phát biểu "đang Exited/đang chạy" là trích từ context/ghi chép cũ, không phải quan sát mới).
- Việc phân lớp dựa trên **nội dung file**, không dựa trên việc chạy lại lệnh. Một `SRS` có thể hoá `SR` (hoặc
  mâu thuẫn) khi re-capture — đó chính là lý do phải re-capture trước khi đóng băng.
- Đếm theo `(case, fact)`; nếu researcher muốn đếm theo `(CVE, condition)` (không nhân theo state) thì tổng sẽ là
  **32 version + 54 condition = 86**, và các tỉ lệ sẽ khác — cần chốt đơn vị đếm cùng với định nghĩa `DEF`.
- Không có kết luận nào về recall/precision, không so sánh method, không đụng mapping/nhãn/benchmark.
