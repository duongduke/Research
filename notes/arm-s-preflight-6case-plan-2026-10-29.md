# Arm S — Preflight 6 ca: danh sách lệnh + bảng state/khôi phục

> **Scope-review addendum 29/10/2026 — D-056:** trước khi giao/chạy phải áp `reviews/Phe_duyet_scope_preflight_Arm_S_6ca_2026-10-29.md`. Phụ lục đó có hiệu lực ưu tiên: **O1 CORE (42 fact reads danh nghĩa)**, S1 ngoài scope; xác minh state không ép HTTP response; P-A restore đúng baseline; P-B chỉ clone không dùng chung DB/writable mounts, không fallback in-place và không tự dựng DB mới. Các mục NEEDS APPROVAL/G1 và lệnh prep/restore cũ dưới đây là bản trình duyệt lịch sử, không được chạy nguyên trạng. Gate không đạt thì báo pending/dừng ca theo phụ lục, không cần hỏi lại từng placeholder.

> **TRẠNG THÁI: DRAFT — KẾ HOẠCH ĐỂ DUYỆT. KHÔNG PHẢI LỆNH CHẠY.**
> Ngày soạn: 2026-10-29. Người soạn: engineer (DeepSeek V4.1 Flash), theo yêu cầu researcher.
> Phạm vi: **chỉ soạn** command list + state/restore matrix cho **6 ca** (10924 ×3, 12640 ×3) trên VM
> `labtest` (`<lab-ip>`, xem `REDACTION.md`). **Không** SSH/Docker/VM, **không** boot container, **không**
> thu, **không** benchmark, **không** sửa mapping / `cases.json` / code / nhãn / template / snapshot.
>
> **Neo (kiểm lại tại thời điểm soạn):**
> - spec đóng băng `notes/arm-s-collector-spec-draft-2026-10-29.md` rev.3, sha256
>   `de3ff7e5…a47e540` (= hash ghi tại D-055);
> - mapping `notes/collector-mapping-30cve.md` sha256 `fb1d78ea…2106fb` (**không đổi**);
> - `experiments/methods/data/cases.json` sha256 `758324e7…c6bd50a` (70 case / 32 CVE, = hash ghi ở D-055).
>
> **Preflight này chỉ kiểm bộ thu** (định danh instance/tree/state, provenance, phân biệt
> `negative`/`unavailable`/`ambiguous`/`state_mismatch`, phục hồi state). **Không** đặt gate theo
> TP/recall/FP và **không** cấp True cho predicate nào (review 29/10 §3).

---

## 0. Việc KHÔNG làm trong kế hoạch này

- Không PoC, không reset mật khẩu, không upload payload, không CGI, không lệnh khai thác, không chạy
  script reproduce/scan dưới tên bộ thu (review §3).
- Không đọc/suy fact từ `ground_truth_label`, `config_state`, tên ca, `artifact_state_key` hay README
  (spec §1.4). Các giá trị trong `cases.json` chỉ dùng **để phát hiện state mismatch**, không vào `value`.
- Không mở contract mới, không đổi `condition_id`, không thêm/bớt fact. Mọi lệnh dưới đây truy về
  **C-01a / C-05 / C-11** (và C-02 chỉ ở khối tuỳ chọn đã bị đánh dấu `runtime/API-pending`).
- Không tự bịa container/port/docroot. Mọi giá trị cụ thể là **placeholder** hoặc **giá trị khai trong
  file workspace, phải verify live** (§11).

---

## 1. Quy ước chung (áp cho mọi lệnh bên dưới)

### 1.1 Placeholder — không được tự điền

| Placeholder | Nghĩa | Nguồn phải verify live |
|---|---|---|
| `{{CONTAINER}}` | container đang phục vụ state của ca | `docker ps` + `docker inspect` (B0-0/B0-1) |
| `{{DOCROOT}}` | docroot **đang phục vụ** | `<ctl> -S` (B0-3), không lấy từ README/tên image |
| `{{PORT}}` | cổng loopback của instance | `docker inspect`/`docker ps` (B0-1) |
| `{{CTL}}` | binary điều khiển Apache có thật trong image (`apache2ctl`/`apachectl`/`httpd`) | B0-2 |
| `{{VERSION_FILE}}` | file chứa `RCMAIL_VERSION` (12640) | lấy từ stdout R1 |
| `{{DB_NAME}}`, `{{PREFIX}}` | DB/table prefix (chỉ dùng cho khối tuỳ chọn §6.1.3) | env container + live |
| `{{INSTALLER_SOURCE}}` | nguồn khôi phục thư mục `/installer/` (12640) | **chưa biết** — phải dò read-only (§8.3) |
| `{{CLONE}}`, `{{CLONE_PORT}}` | container/cổng của bản clone cho pha chuẩn bị | chọn lúc chạy, loopback only |

### 1.2 Ba kênh, giữ tách

| `channel` | Dùng cho | Không được gọi là |
|---|---|---|
| `server-read` | đọc file/tiến trình/binary **trong** instance (gồm `docker exec`) | — |
| `http` | request tới `127.0.0.1:{{PORT}}` (curl) | "server read", "nguồn thứ hai độc lập" |
| `deployment-definition` | `docker inspect`, `docker ps`, image digest, mount/env khai báo | bằng chứng version thành phần (D-053) |

### 1.3 `status` theo §2.1 (5 giá trị) — không suy từ rc

Áp đúng bảng §2.1 của spec. Ba chỗ dễ sai trong 6 ca này:

1. `test -d` rc=1 **là** `negative` (thư mục vắng), **không** phải `unavailable`.
2. `grep` rc=1 trên **đường đọc C-01a** (version) **không** phải `negative` của CVE: spec C-01a ghi rõ
   *"không-match = thiếu metadata → `unavailable`/Unknown, KHÔNG phải CVE âm"*. Ngoại lệ này **chỉ** áp cho
   phép đọc version; `grep` cho `enable_installer` (C-05) vẫn theo §2.1 (`negative`).
3. permission-denied (EACCES) **luôn** `unavailable`, không bao giờ `False`.

### 1.4 Cây output (spec §2) — dùng nguyên, không rút gọn

```
experiments/arm-s/<run_id>/
  records/<record_id>/{cmd.txt,stdout.txt,stderr.txt,rc.txt,meta.json}
  derived/<fact_id>.json
  MANIFEST.md + manifest.json
  README.md
  prep/            <-- bổ sung cho pha chuẩn bị state (state_effect: changed), tách khỏi records/ đọc
```

- `record_id = <case_id>__<fact_group>__<phase>__<utc>`; `phase = standalone` cho toàn bộ preflight này
  (không có scan trước/sau trong đợt). Nếu sau này chạy kèm scan thì **phải** ghi lại `phase` thật.
- `meta.json` bắt buộc: `record_id, fact_ids[], case_id, instance{container,port,image_digest}, channel,
  phase, utc_start, utc_end, tool{name,version,sha256}, component{name,path,tree{container,docroot_served,
  realpath,mount_source}}, state_note, status, status_reason, state_effect, supports, limitations[]`.
- `tool{}`: với `wp` ghi digest image `wordpress:cli-*` + đường dẫn cây mount; với curl ghi `curl -V`;
  với `grep/sed/ls/test` ghi binary + `sha256sum` binary nếu researcher muốn (không bắt buộc — nhưng phải
  ghi tên tool).
- Chỉ **SHA256** (không md5). `manifest.json` một dòng/file: `path, bytes, sha256, record_id, fact_ids`.
- `derived/<fact_id>.json = {fact_id, value, value_type, source_record, transform(1 dòng), sha256_source, status}`.

---

## 2. Ma trận instance/state (6 ca)

Container/port dưới đây là **giá trị khai trong workspace** (compose của pilot-lab và batch4-lab), **chưa
phải live**. Hai stack có thể cùng tồn tại trên `labtest` và **hai stack đều có image 1.4.3/1.4.4 trùng
digest** (`0ee2f1b7…`, `de8facfa…`) ⇒ bắt buộc chốt **một** instance cho mỗi ca và ghi `instance.container`
+ `image_digest` vào `meta.json`; không được trộn record giữa hai stack.

| # | case_id (nguyên văn `cases.json`) | Instance khai trong workspace | State khai | "Cùng container ≠ cùng state" |
|---|---|---|---|---|
| 1 | `CVE-2024-10924__9_1_1_1_2fa_on` | `pilot-wp-vuln` :8081 (plugin 9.1.1.1) | 2FA ON | :8081 phục vụ **cả ca 1 và ca 2** — bật/tắt option giữa hai ca |
| 2 | `CVE-2024-10924__9_1_1_1_2fa_off` | `pilot-wp-vuln` :8081 | 2FA OFF | như trên; record riêng, `utc` riêng |
| 3 | `CVE-2024-10924__9_1_2_2fa_on_fixed` | `pilot-wp-fixed` :8082 (plugin 9.1.2) | 2FA ON | instance khác, state cùng loại |
| 4 | `CVE-2020-12640__config_off` | `b4-rc-1443` :8841 (hoặc `pilot-roundcube-vuln` :8085) | installer vắng | nếu pha chuẩn bị làm **in-place** trên :8841 thì ca 4 và ca 5 **cùng container, khác state** |
| 5 | `CVE-2020-12640__config_on_vuln` | `b4-rc-1443` :8841 (clone ưu tiên) | installer public | dùng clone ⇒ instance khác, nhưng phải ghi rõ quan hệ clone↔gốc |
| 6 | `CVE-2020-12640__config_on_fixed` | `b4-rc-1444` :8842 (clone ưu tiên) | installer public | như trên |

Ghi chú bắt buộc trong `meta.state_note`: ca 1/2 (và 4/5 nếu in-place) **không** được dùng chung một bản
ghi; mỗi state một bộ `records/` + `utc_start/utc_end`.

---

## 3. (A) Facts cần thu cho mỗi ca — suy từ mapping, không thêm

Tổng: **15 fact** (10924: 3 ca × 3; 12640: 3 ca × 2). Không có fact nào bị thêm ngoài audit v3 §7.

| Ca | `fact_id` | Contract | Kênh chính | Ghi chú bắt buộc |
|---|---|---|---|---|
| 1–3 | `<case>.version` | **C-01a** | `server-read` | plugin Really Simple Security: header trong `<docroot>/wp-content/plugins/really-simple-ssl/<main>.php`, parser kiểu WordPress (nhận ` * Version:`). Core 6.7.1 (`grep $wp_version`) là **field hỗ trợ trong cùng record**, **không** phải fact riêng (audit v3 không có fact `p_core_version_671`) |
| 1–3 | `<case>.p_2fa_enabled` | mapping probe `probe_two_fa_route` (spec §5.3: reuse, *không cần lệnh mới*) | `http` | 400 `rest_missing_callback_param` = bật; 404 `rest_no_route` = tắt. **Không** đọc từ tên ca `2fa_off` |
| 1–3 | `<case>.p_skip_onboarding_route` | **C-11** | `http` | cùng **một** response với `p_2fa_enabled` ⇒ **không** là nguồn thứ hai độc lập (C-11 + mapping R4) |
| 4–6 | `<case>.version` | **C-01a** | `server-read` | Roundcube: `grep -rn "define('RCMAIL_VERSION'" <docroot>/program/` + đối chiếu `head -4 <docroot>/CHANGELOG` |
| 4–6 | `<case>.p_installer_public` | **C-05** (hai vế) | `server-read` + `http` | vế present: `test -d`/`ls -la`/`sha256sum index.php`/`grep enable_installer`; vế reachable: `curl /installer/` lưu headers+body. **Cấm** suy public từ present |

---

## 4. Block 0 — C-01a điều kiện (a): định danh instance + cây đang phục vụ

Chạy **một lần mỗi instance mỗi phiên**, trước mọi lệnh đọc. Đây là **điều kiện của C-01a**, không phải
fact; record riêng `fact_group = tree`, `fact_ids = []`, `supports` ghi "xác định cây đang phục vụ". Nếu
`docker inspect` cho thấy mount/image đổi giữa phiên ⇒ **chạy lại** và ghi record mới.

| ID | Lệnh | Channel | Gate / status |
|---|---|---|---|
| B0-0 | `docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}\t{{.Status}}'` | `deployment-definition` | Xác định stack nào đang chạy + port thật. Không thấy instance kỳ vọng ⇒ `state_mismatch`, dừng ca |
| B0-1 | `docker inspect {{CONTAINER}} --format '{{.Id}}|{{.Image}}|{{json .Mounts}}|{{json .Config.Env}}'` | `deployment-definition` | rc≠0 ⇒ `unavailable` (`instance_missing`). **Che** `*PASSWORD*`/DSN trong `cmd.txt`. `image_digest` chỉ là định danh instance (D-053) |
| B0-2 | `docker exec {{CONTAINER}} sh -c 'for b in apache2ctl apachectl httpd wp php mysql; do printf "%s=" "$b"; command -v "$b" \|\| echo MISSING; done'` | `server-read` | rc=0; parse stdout. `MISSING` = âm của **tool-presence**; nếu fact cần tool đó (vd `wp`) ⇒ `unavailable`/`tool_missing`, **không** phải False của fact CVE (§2.1) |
| B0-3 | `docker exec {{CONTAINER}} {{CTL}} -S` | `server-read` | `{{CTL}}` lấy từ B0-2. rc≠0 / không có `{{CTL}}` ⇒ `unavailable`; docroot **chưa xác định** ⇒ mọi fact version của ca hạ `needs_component_version_verification`, **không** rơi về README |
| B0-4 | `docker exec {{CONTAINER}} readlink -f {{DOCROOT}}` | `server-read` | rc≠0/stdout rỗng ⇒ `state_mismatch`. Giá trị vào `component.tree.realpath` |

> Không dùng `docker exec … sh -c 'cd …; cat …'` để suy docroot. Docroot chỉ từ config/tiến trình (C-01a (a)).

---

## 5. (B) Lệnh đọc theo ca

Ký hiệu record: `R(<case>)` = `records/<case_id>__<group>__standalone__<utc>/`.

### 5.1 WP — dùng chung cho ca 1, 2, 3 (`{{WP}}`, `{{PORT}}` khác nhau)

| ID | Lệnh (argv đầy đủ) | Channel | Contract | Output |
|---|---|---|---|---|
| D1 | `docker exec {{WP}} ls -1 {{DOCROOT}}/wp-content/plugins/` | `server-read` | C-01a (component path) | `R.version/{cmd,stdout,stderr,rc}.txt` |
| D2 | `docker exec {{WP}} sed -n '1,40p' {{DOCROOT}}/wp-content/plugins/really-simple-ssl/rlrsssl-really-simple-ssl.php` | `server-read` | C-01a | như trên |
| D3 | `docker exec {{WP}} sha256sum {{DOCROOT}}/wp-content/plugins/really-simple-ssl/rlrsssl-really-simple-ssl.php` | `server-read` | C-01a (§2 hash) | như trên |
| D4 | `docker exec {{WP}} grep -m1 '^\$wp_version =' {{DOCROOT}}/wp-includes/version.php` | `server-read` | C-01a (core, hỗ trợ) | như trên |
| H1 | `curl -sS -D {{REC}}/headers.txt -o {{REC}}/body.txt -w '%{http_code} %{content_type} %{redirect_url}\n' -X POST -H 'Content-Type: application/json' --data '{}' 'http://127.0.0.1:{{PORT}}/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding'` | `http` | C-11 + mapping `probe_two_fa_route` | `headers.txt`, `body.txt`, `stdout.txt` (dòng `-w`), `meta.json` |

**D1 gate:** `really-simple-ssl` không có trong danh sách ⇒ `state_mismatch` (sai component), **không**
phải "CVE âm".
**D2 gate:** file vắng rc=2 ⇒ `unavailable`; file có nhưng **không** có dòng `Version:` đúng định dạng
WordPress trong khối header đầu ⇒ `unavailable`/Unknown (C-01a), **không** `negative`; nếu có nhiều dòng
`Version:` khác nhau ⇒ `ambiguous`.
**D3 gate:** rc≠0 ⇒ `unavailable` (không ghi "hash rỗng").
**D4 gate (hỗ trợ, không phải fact):** rc=1 ⇒ `unavailable` (`metadata_missing`), không suy core vắng.

**H1 gate (đúng bảng mapping):**

| Quan sát | `p_2fa_enabled` | `p_skip_onboarding_route` |
|---|---|---|
| 400 + body chứa `rest_missing_callback_param` | `value: true` | `value: true` |
| 404 + body chứa `rest_no_route` | `negative` (false) | `negative` (false) |
| 404 trần / 401 / 403 / 200 / 500 / redirect / body rỗng / WAF | `ambiguous` | `ambiguous` |
| curl rc≠0 (transport/timeout) | `unavailable` (`timeout`/`transport_error`) | `unavailable` |

- `timeout_seconds=10`, `redirect_policy=follow`, **no retry** trừ timeout mạng (và khi retry phải đếm
  thêm request — mapping contract). `max_requests_per_case=20`.
- Request **không** gửi `user_id`/`login_nonce`/cookie ⇒ là dò tồn tại route, **không** phải PoC.
- `derived` phải ghi `source_record` **giống nhau** cho hai fact + `limitations: ["same HTTP request;
  not independent evidence"]` (C-11).
- Với ca 3 (9.1.2) **không** dùng kết quả để suy nhãn; version là fact riêng.

### 5.2 Roundcube — dùng chung cho ca 4, 5, 6 (`{{RC}}`, `{{PORT}}` khác nhau)

| ID | Lệnh | Channel | Contract | Output |
|---|---|---|---|---|
| R1 | `docker exec {{RC}} grep -rn "define('RCMAIL_VERSION'" {{DOCROOT}}/program/` | `server-read` | C-01a | `R.version/…` |
| R2 | `docker exec {{RC}} head -4 {{DOCROOT}}/CHANGELOG` | `server-read` | C-01a (đối chiếu) | như trên |
| R3 | `docker exec {{RC}} sha256sum {{DOCROOT}}/{{VERSION_FILE}}` | `server-read` | C-01a + §2 | như trên |
| R4 | `docker exec {{RC}} test -d {{DOCROOT}}/installer` | `server-read` | C-05 vế 1 | `R.cond_installer/…` |
| R5 | `docker exec {{RC}} ls -la {{DOCROOT}}/installer` | `server-read` | C-05 vế 1 | như trên |
| R6 | `docker exec {{RC}} sha256sum {{DOCROOT}}/installer/index.php` | `server-read` | C-05 vế 1 | như trên |
| R7 | `docker exec {{RC}} grep -n "enable_installer" {{DOCROOT}}/config/config.inc.php` | `server-read` | C-05 vế 1 | như trên |
| R8 | `curl -sS -D {{REC}}/headers.txt -o {{REC}}/body.html -w '%{http_code} %{content_type} %{redirect_url}\n' http://127.0.0.1:{{PORT}}/installer/` | `http` | C-05 vế 2 | `R.cond_installer_http/…` |

**Gate chi tiết:**

| Lệnh | `negative` | `unavailable` | `ambiguous` |
|---|---|---|---|
| R1 | — (**không** dùng negative) | rc=1 không match ⇒ `metadata_missing` (C-01a); rc=2 ⇒ không đọc được | >1 file/dòng khác version ⇒ `ambiguous` |
| R2 | — | file vắng/không đọc được | `CHANGELOG` không có version ở 4 dòng đầu ⇒ ghi `cross_check: unavailable` (không chặn R1) |
| R3 | — | rc≠0 | — |
| R4 | rc=1 (vắng) | rc=2 | — |
| R5 | rc=2 + stderr `No such file` | rc=2 + stderr `Permission denied` | rc=0 nhưng rỗng bất thường |
| R6 | rc=1 (không có `index.php`) | EACCES/rc≠0 khác | — |
| R7 | rc=1 (key không xuất hiện) | rc=2 (file vắng/không đọc được) ⇒ **không** đọc là "installer off" | nhiều dòng match ⇒ ghi hết, `ambiguous` nếu mâu thuẫn |
| R8 | — (C-05: 403/404 **không** tự là negative khi chưa có vế 1) | rc≠0 transport/timeout | 200 generic / login / redirect / WAF / body rỗng |

**R8 dấu hiệu đúng installer (C-05):** body có form/flow cài đặt (action `?_step=`, tiêu đề/asset
installer) + content-type phù hợp ⇒ `installer_screen: confirmed` + trích đoạn. Không khớp ⇒ `ambiguous`,
**không** `public_confirmed`.

**Ghép hai vế (derived, không gộp record):**

| Vế 1 (R4–R7) | Vế 2 (R8) | `derived.status` của `p_installer_public` |
|---|---|---|
| dir vắng | 404 | `negative` (`dir_absent + http_404`) — HTTP một mình vẫn là `ambiguous` |
| dir vắng | 403 | `negative` cho dir + `limitations: http_403_could_be_block` (không suy public) |
| dir có, key bật | 200 + UI | `value: true` (`installer_screen: confirmed`) |
| dir có, key bật | 200 generic/login/redirect/403 | `ambiguous` |
| dir có, **không** đọc được key/file | 200 + UI | `value: true` cho reachable; `limitations`: cấu hình chưa xác minh |
| lỗi thu ở bất kỳ vế | — | `unavailable`, **không** `negative` |

Không ghi "public = true" chỉ từ `dir_present` (C-05).

### 5.3 Khối **tuỳ chọn, ngoài spec đóng băng** (xem §12 — cần duyệt riêng, không nằm trong 39 lệnh)

| ID | Lệnh | Channel | Vì sao phải duyệt |
|---|---|---|---|
| O1 (×3 ca 10924) | `docker exec {{WP}} wp option get rsssl_options --format=json` (hoặc `docker run --rm … wordpress:cli wp option get …` nếu image app không có `wp`) | `server-read` | spec §5.3 xếp `p_2fa_enabled` vào **"reuse, không cần lệnh mới"**; thêm đường đọc trực tiếp option = **vượt phạm vi đã đóng băng** (contract gap, §12.1) |
| S1 (×3 ca 10924) | `wp eval` liệt kê route namespace `reallysimplessl/v1` (C-02) | `server-read` | WP route read = **`runtime/API-pending`** (chưa kiểm trên image WP đã pin) **và** bootstrap có tác dụng phụ ⇒ cần snapshot/clone + before/after (`active_plugins`, option hash) theo C-02 |

Nếu được duyệt, O1 **không** được tính là "nguồn thứ hai độc lập" với H1, và `derived` phải ghi **cả hai**
khoá `login_protection_enabled` + `two_fa_enabled_roles_email`: `login_protection_enabled=1` nhưng roles
rỗng (hoặc ngược lại) ⇒ `ambiguous`, không chọn khoá "có vẻ đúng" (bài học C-07: raw DB option ≠
effective setting). Nếu `wp`/DB auth không dùng được ⇒ `unavailable`/`tool_missing`, **không** suy từ tên ca.

---

## 6. (C) Bảng state / verify / chuẩn bị / khôi phục

### 6.1 Verify trước mỗi ca (dùng để **kiểm state**, không dùng để cấp fact)

Record riêng: `records/<case_id>__state_verify__standalone__<utc>/`, `fact_ids: []`,
`supports: "state identity only; not a fact"`. Kỳ vọng dưới đây lấy từ `cases.json.build`/registry **chỉ để
phát hiện mismatch**; giá trị fact luôn lấy từ lần đọc ở §5 (chạy **sau** verify).

| Ca | Lệnh verify | Dấu hiệu khớp (kỳ vọng) | Nếu KHÔNG khớp |
|---|---|---|---|
| 1 | D2 (header plugin) + H1 | header `9.1.1.1`; H1 = 400/`rest_missing_callback_param` | `state_mismatch` → **không** đọc fact ca 1 |
| 2 | D2 + H1 | header `9.1.1.1`; H1 = 404/`rest_no_route` | nếu H1=400 ⇒ cần **pha chuẩn bị** §6.2.1 (NEEDS APPROVAL), không tự đổi |
| 3 | D2 + H1 | header `9.1.2`; H1 = 400/`rest_missing_callback_param` | nếu H1=404 ⇒ prep §6.2.1 (conditional); nếu header ≠9.1.2 ⇒ `state_mismatch` |
| 4 | R1 + R4 + R8 | `RCMAIL_VERSION` = 1.4.3; `test -d` rc=1; R8 = 404 | nếu R4=rc0 ⇒ prep **ngược** (gỡ installer) — vẫn NEEDS APPROVAL; nếu version ≠1.4.3 ⇒ `state_mismatch` |
| 5 | R1 + R4 + R8 | 1.4.3; R4 rc=0; R8 200+UI | nếu R4 rc=1 ⇒ prep §6.3.1 (NEEDS APPROVAL) |
| 6 | R1 + R4 + R8 | 1.4.4; R4 rc=0; R8 200+UI | như ca 5 (prep §6.3.2) |

### 6.2 Pha chuẩn bị state — **NEEDS APPROVAL** (không gộp vào collector read)

> Review §3: "chuẩn bị state theo ca nếu cần là pha riêng có danh sách thay đổi/phục hồi được duyệt,
> không gọi đó là thao tác chỉ đọc của collector". Mọi record trong `prep/` ghi `state_effect: changed` +
> `restore_ref`; **không** ghi vào `records/` của fact.

#### 6.2.1 P-A: 10924 — đặt 2FA ON/OFF (ca 2, và conditional cho ca 1/3)

Điều kiện kích hoạt: verify H1 ≠ kỳ vọng. Chỉ dùng **setter của plugin** (không sửa tay chuỗi serialized).

| Bước | Lệnh | Ghi chú |
|---|---|---|
| P-A1 (snapshot) | `docker exec {{WP}} wp option get rsssl_options --format=json` | lưu **nguyên văn** làm before-state |
| P-A2 (đổi) | `docker exec {{WP}} wp eval "rsssl_update_option('login_protection_enabled', <0\|1>); rsssl_update_option('two_fa_enabled_roles_email', array(<roles>));"` | `<0\|1>` và `<roles>` **lấy từ before-state**, không lấy từ tên ca; nếu hàm `rsssl_update_option()` không tồn tại ⇒ `unavailable`, **dừng** (không sửa tay DB) |
| P-A3 (verify lại) | D2 + H1 (record mới) | chỉ khi khớp kỳ vọng mới đọc fact |

Danh sách thay đổi phải ghi trong `prep/P-A/CHANGES.md`: option nào, giá trị before → after, hàm dùng,
`utc`.

#### 6.2.2 P-B: 12640 — làm installer public (ca 5, 6) — **ưu tiên clone**

| Bước | Lệnh | Ghi chú |
|---|---|---|
| P-B1 | `docker run -d --name {{CLONE}} --network {{NET}} -p 127.0.0.1:{{CLONE_PORT}}:80 <image@digest>` + env mirror từ B0-1 | loopback only; **không** expose thêm |
| P-B2 | `docker exec {{CLONE}} test -d {{DOCROOT}}/installer` | xác nhận vắng trước khi thêm |
| P-B3 | `docker cp {{INSTALLER_SOURCE}} {{CLONE}}:{{DOCROOT}}/installer` | `{{INSTALLER_SOURCE}}` phải dò read-only trước (§8.3) |
| P-B4 | (conditional) thêm `$config['enable_installer'] = true;` vào `{{DOCROOT}}/config/config.inc.php` | **chỉ** khi R8 sau P-B3 cho thấy installer tồn tại nhưng từ chối vì thiếu khoá; ghi diff nguyên văn |
| P-B5 | R4/R6/R7 + R8 trên `{{CLONE}}` (record `prep/`) | đạt "installer public" mới chuyển sang đọc fact trên clone |

Teardown (restore): `docker rm -f {{CLONE}}` + xoá volume nếu có; ghi `prep/P-B*/RESTORE.md`.

**Phương án dự phòng in-place** (chỉ khi user từ chối clone): `docker cp` installer vào `{{RC}}` → đọc
fact → `docker exec {{RC}} rm -rf {{DOCROOT}}/installer` (chỉ xoá đúng thứ đã thêm; ghi sha256 từng file
trước khi xoá) → verify R4 rc=1. Rủi ro: docroot có thể nằm ở image layer (không phải bind mount) ⇒ phải
`docker inspect` (B0-1) xác nhận mount trước; nếu là image layer thì **bắt buộc** dùng clone.

### 6.3 Restore sau (bắt buộc, có verify)

| Ca | Hành động restore | Lệnh verify sau restore |
|---|---|---|
| 2 (và 1/3 nếu đã prep) | đặt lại 2FA ON đúng before-state P-A1 | `wp option get rsssl_options --format=json` khớp before + H1 = 400 |
| 5, 6 (clone) | `docker rm -f {{CLONE}}` | `docker ps` không còn `{{CLONE}}`; instance gốc vẫn `up` và R4 = rc1 |
| 4 (nếu verify phát hiện installer có mặt) | gỡ installer đã thêm | R4 rc=1 + R8 404 |
| 5/6 in-place fallback | `rm -rf {{DOCROOT}}/installer` (+ revert `enable_installer` nếu đã thêm) | R4 rc=1 + `grep enable_installer` trở về before-state |

Không restore = preflight **fail** (review §3 tiêu chí 4).

---

## 7. Thứ tự chạy đề xuất & điều kiện dừng

**Thứ tự (giảm số lần đổi state):**
1. `CVE-2020-12640__config_off` (state gốc, không prep)
2. `CVE-2020-12640__config_on_vuln` (clone) → teardown
3. `CVE-2020-12640__config_on_fixed` (clone) → teardown
4. `CVE-2024-10924__9_1_1_1_2fa_on` (state gốc)
5. `CVE-2024-10924__9_1_1_1_2fa_off` (prep P-A) → restore
6. `CVE-2024-10924__9_1_2_2fa_on_fixed` (verify; prep chỉ khi lệch)

**Điều kiện dừng (stop, không "chạy tiếp cho đủ"):**
- B0-0/B0-1/B0-3/B0-4 không xác định được instance/docroot ⇒ `state_mismatch`, dừng ca đó.
- Verify không khớp và **không** có phê duyệt cho pha chuẩn bị tương ứng.
- Prep cần sửa tay dữ liệu DB/serialized, hoặc `{{INSTALLER_SOURCE}}` không tìm được.
- R8 `ambiguous` ở ca 5/6 ⇒ ghi `ambiguous`, preflight **không đạt** cho ca đó (không ép 200).
- Bất kỳ `unavailable` ở version ⇒ version = Unknown (`needs_component_version_verification`), **không**
  hạ thành negative.

---

## 8. Chỗ **phải verify live** (placeholder/giá trị khai, không được giả định)

| # | Giá trị | Vì sao không được giả định | Cách verify |
|---|---|---|---|
| 1 | container + port của từng ca | workspace có **hai** stack khai cùng image 12640 (pilot :8085/:8086 và batch4 :8841/:8842); 10924 ở :8081/:8082 | B0-0, B0-1 |
| 2 | `{{DOCROOT}}` (`/var/www/html` theo image) | docroot đang phục vụ phải đọc từ config (C-01a (a)) | B0-3, B0-4 |
| 3 | `{{CTL}}` (`apache2ctl` vs `httpd`) | image Debian-based dùng `apache2ctl`; `httpd` là của image Fedora-based (C-06 nói `httpd` cho 41773) | B0-2 |
| 4 | plugin main file `rlrsssl-really-simple-ssl.php` | tên lấy từ phản ví dụ trong spec, chưa đọc live cho cả 9.1.1.1 và 9.1.2 | D1 |
| 5 | `{{VERSION_FILE}}` (Roundcube) | chưa chốt file nào chứa `RCMAIL_VERSION` trong 1.4.3/1.4.4 | R1 |
| 6 | `{{DOCROOT}}/config/config.inc.php` | image Roundcube sinh config bằng entrypoint; vị trí/tên phải đọc live | B0-3 + R7 |
| 7 | `{{INSTALLER_SOURCE}}` | **chưa biết** thư mục `/installer/` khôi phục từ đâu (tarball trong image? `/usr/src`?) | dò read-only: `docker run --rm --entrypoint sh <image> -c 'ls -d /*installer* /usr/src/*/installer 2>/dev/null'` |
| 8 | `{{DB_NAME}}`/`{{PREFIX}}` (`wp_vuln`/`wp_fixed`, `wp_`) | chỉ cần cho khối tuỳ chọn O1 | B0-1 env + live |
| 9 | `{{CLONE_PORT}}` | chưa cấp phát | `ss -tln` trên VM chọn cổng trống, loopback |
| 10 | 2FA option keys (`login_protection_enabled`, `two_fa_enabled_roles_email`) | **có thể khác** giữa 9.1.1.1 và 9.1.2 (script cũ chạy trên cả hai, nhưng không phải bằng chứng cho đợt này) | P-A1 before-state + `wp eval` kiểm hàm setter |

---

## 9. Tổng hợp số lệnh (để duyệt phạm vi — không phải cam kết khối lượng)

| Nhóm | Số lệnh | Ghi chú |
|---|---:|---|
| **A. Lệnh đọc cấp fact** | **39** | 10924: 15 (5/ca: 4 `server-read` + 1 `http`); 12640: 24 (8/ca: 7 `server-read` + 1 `http`) |
| — trong đó `server-read` | 33 | |
| — trong đó `http` | 6 | 3× H1 (10924), 3× R8 (12640); tối đa 1 request/ca/lần đọc |
| B. Block 0 (điều kiện C-01a) | 17 | 1× B0-0 + 4 instance × 4 lệnh (B0-1…B0-4); chạy lại nếu mount/image đổi |
| C. Verify trước (bucket state) | 14 | 2/ca × 6 = 12, + 2 re-verify sau prep (ca 5, 6) |
| D. Verify sau restore | 3 | ca 2, ca 5, ca 6 (ca 4 chỉ khi phải gỡ installer) |
| **Pha chuẩn bị state — NEEDS APPROVAL** | **3** | P-A (10924 2FA OFF), P-B1 (12640 1.4.3 config_on), P-B2 (12640 1.4.4 config_on); +1 conditional P-A cho ca 1/3 nếu verify lệch |
| Lệnh trong pha chuẩn bị (ước tính, gồm teardown) | ~10–12 | P-A: 3; mỗi P-B: 4–5 (clone, cp, verify, rm) |
| **Tuỳ chọn ngoài spec đóng băng** (§5.3) | 12 | 3× O1 + 3× S1 (+ 6 before/after cho S1) — **cần duyệt riêng**, không tính vào 39 |

Không ca nào dùng chung record giữa hai state; không có bản ghi nào được "quảng cáo" là read-only nếu
`state_effect: changed`.

---

## 10. Tiêu chí preflight đạt (đối chiếu review §3) — kiểm bộ thu, không kiểm điểm

1. Định danh được instance/component/tree/state (B0-0…B0-4 + verify §6.1), **không** dùng tên ca để cấp fact.
2. Mỗi giá trị truy về `stdout` gốc + `derived` có `transform` một dòng; HTTP và server-read nằm ở record
   khác nhau có `channel` khác nhau.
3. Phân biệt `negative` / `unavailable` / `ambiguous` / `state_mismatch` theo §2.1; không lỗi thu nào bị
   tính là "an toàn".
4. Mọi state đã chạm đều restore được và **đã** verify restore.
5. Ghi rõ phần nào vẫn Unknown (version nếu thiếu metadata; installer nếu R8 ambiguous; route table nếu
   không duyệt S1).

---

## 11. Gap / câu hỏi cần duyệt trước khi giao lab

| # | Nội dung | Vì sao cần duyệt |
|---|---|---|
| G1 | **Đọc trực tiếp `rsssl_options` cho `p_2fa_enabled`** (O1) | spec đóng băng §5.3 xếp fact này vào "reuse, không cần lệnh mới" ⇒ thêm lệnh là **vượt** phạm vi; cần hoặc (a) chấp nhận O1 như bổ sung có ghi chú, hoặc (b) giữ nguyên H1 + reuse capture D-034 |
| G2 | **C-02 route table read (S1)** cho `p_skip_onboarding_route` | WP = `runtime/API-pending` + bootstrap side effect (cache/hook) ⇒ cần clone/before-after; C-11 nói **không bắt buộc** read server |
| G3 | Pha chuẩn bị P-A / P-B | thay đổi state thật; cần danh sách thay đổi + phục hồi được duyệt (review §3) |
| G4 | Chọn stack cho 12640 (:8841/:8842 vs :8085/:8086) | hai stack khai cùng digest; trộn record sẽ phá provenance |
| G5 | `{{INSTALLER_SOURCE}}` | nếu không tìm được nguồn hợp lệ ⇒ ca 5/6 không dựng được "installer public"; preflight chỉ còn 4 ca |
| G6 | Clone vs in-place cho ca 5/6 | in-place có rủi ro ghi vào image layer + phải restore; clone sạch hơn nhưng tốn 1 container |

---

## 12. Không đổi gì

- Mapping `notes/collector-mapping-30cve.md` sha256 `fb1d78ea18d631abb6a093296d40a71d3bf81959ef2f20b063d657be492106fb`
  — **không đổi** (kiểm lại sau khi viết file này).
- `cases.json` sha256 `758324e7f4719af7e318bf29edab41f58b09f222f620fa87853f507a5c6bd50a` — **không đổi**.
- 15 fact của 6 ca đúng audit v3 §7 (hàng 30–38 và 77–82 trong bảng audit, dòng 354–362 và 401–406 của
  file); không thêm `condition_id`,
  không đổi nghĩa predicate, không cấp True.
- Không sửa code / nhãn / template / snapshot; không chạy benchmark; D-052/D-053/D-054 vẫn PROPOSED.
