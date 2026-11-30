# Arm S — đợt thu 1 (`arm-s-collect-1-2026-10-29`)

- **run_id:** `arm-s-collect-1-2026-10-29`
- **Ngày (UTC):** 2026-10-29, 15:53Z–16:06Z (ST window 15:58Z)
- **Host:** `labtest@192.168.153.141` (Ubuntu 24.04, Docker 29.8.2) và `walkzz@192.168.153.136` (Ubuntu 22.04) cho 3 container Apache pilot 41773.
- **Quyền hạn:** D-061 + `reviews/Phe_duyet_thu_Arm_S_dot_1_va_chot_Vc_2026-10-29.md` (phụ lục authoritative);
  schema/contract theo D-055; biên phương pháp D-047/D-059.
- **Mục đích:** thu bằng chứng Arm S có gate cho 106 hàng của `notes/arm-s-execution-matrix-2026-10-29.md`
  (matrix trừ C14/C15). **Không** benchmark, **không** đổi mapping/cases/labels/rules/metrics/templates/snapshot.

## Neo (kiểm bằng `sha256sum` trước và sau run)

| Artifact | sha256 |
|---|---|
| `notes/collector-mapping-30cve.md` | `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3` |
| `experiments/methods/data/cases.json` | `504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f` |
| `notes/arm-s-collector-spec-draft-2026-10-29.md` (D-055) | `de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540` |

Không file nào trong ba neo bị sửa trong run này.

## Kết quả theo hàng (106 hàng)

| lớp | hàng | `value` | `negative` | `unavailable` | `state_mismatch` |
|---|---:|---:|---:|---:|---:|
| reuse (kiểm lại) | 32 | 26 | 0 | 0 | 6 |
| version-verify (C-01a) | 49 | 47 | 0 | 2 | 0 |
| recapture (contract) | 25 | 8 | 3 | 6 | 8 |
| **tổng** | **106** | **81** | **3** | **8** | **14** |

Đây là **số hàng đã xử lý**, không phải số fact được nhận (D-061). Chi tiết từng hàng:
`ROWS-LEDGER.json`; giá trị từng fact: `derived/<case>.<fact>.json`.

### 14 hàng `state_mismatch` (state được chấm không tồn tại trong lab hiện tại — không sửa state cho khớp)

- **6340 (10 hàng):** chỉ có **một** state Drupal được deploy trên mỗi instance; hiện tại `rest_on_869` và
  `rest_on_8610_fixed` (rest+hal, không jsonapi). `rest_off_jsonapi_on_869`, `both_off_869` không tồn tại
  ⇒ A6, A7, C4, C5, C8, C9, C17, C18 = `state_mismatch`; A19, A20 (version reuse) vẫn `value` vì fact
  version độc lập state ở mức cây, đã ghi limitation.
- **6553 (4 hàng):** cây hiện giữ `backup-backup` **1.3.8** (sha `31379471…`), state 1.3.7 active/inactive
  không còn ⇒ A15, A16, A30, A31 = `state_mismatch`. Không re-deploy 1.3.7 (không đổi state trong run này).
- **10692 (C1, C2):** `wp-google-maps` **không** nằm trong `active_plugins` hiện tại (state yêu cầu plugin
  đang tải) **và** `wp` vắng trong image ⇒ ghi `state_mismatch` + nêu gate tool. Không đọc route.

### 8 hàng `unavailable`

- **B18, B19** (`12641 config_on_vuln/fixed` version): state `rc143_config_on` / `rc144_config_on` không tồn
  tại (clone C-05 v2 đã dọn). Không start/recreate; C14/C15 ngoài scope.
- **C20–C25** (C-09 capability WP: 8942, 29447, 5798): container app **đang stopped**, image app **không có
  `wp`**, DB batch tương ứng cũng stopped. Không cài package, không start container ngoài scope ST.

### 3 hàng `negative` (có lý do, không phải "không đọc được")

- **C3, C6** (`p_jsonapi_route_on`): liệt kê route bằng `getRoutesCount()`+`getAllRoutes()` **hoàn tất**
  (370 route) và **không** có route `jsonapi.*`; module `jsonapi` không bật trong `core.extension`.
  Không dùng "mảng rỗng" làm bằng chứng vắng (D-055 C-02): bảng route không rỗng, phép đếm thành công.
- **C13** (`12641 config_off p_installer_public`): **shared artifact** của preflight
  `12640__config_off` (cùng `rc143_default_config_off`, cùng endpoint `/installer/`, cùng actor unauth),
  sau kiểm lineage. Không tạo raw giả; **không** đếm là nguồn độc lập.

## G — guard bootstrap (12 app-state / 20 hàng)

- **Thực thi được 6 hàng** trên 2 state Drupal đang deploy: C3, C6 (route), C7, C10 (field), C16, C19 (capability).
- **Guard** (`GUARD.md`): dump DB nhất quán trước khi đọc (`prep/db/drupal_{vuln,fixed}.sql`, sha256 ghi trong
  manifest), hash `sites/default` trước/sau, hash nội dung bảng `config` trước/sau.
- **Tác dụng phụ đo được:** chỉ `cache_config` +2 dòng mỗi instance; `config` 181/181 dòng **giống hệt**
  (canonical sha256 trước = sau), file `sites/default` không đổi. `state_effect: observed` ghi trên record drush.
- **Không dùng `--skip-plugins`** để kết luận vắng. Không route rebuild.
- C1/C2, C20–C25 không bootstrap (xem trên). Không state nào bị đổi để "cho khớp".

## ST — 9 hàng / 5 container Apache

| host | container | trước | start (run-owned) | đọc | sau |
|---|---|---|---|---|---|
| walkzz | `rq-c1-apache49-lab` | exited | có | `httpd -v/-V/-t/-M`, `httpd.conf`, `<Directory />`, file ngoài docroot | **exited** |
| walkzz | `rq-c1-apache49` | exited | có | như trên | **exited** |
| walkzz | `rq-c1-apache51` | exited | có | như trên | **exited** |
| labtest | `b1-httpd-2450` | exited | có | như trên | **exited** |
| labtest | `b1-httpd-2451` | exited | có | như trên | **exited** |

- **CGI gate trước khi start:** đọc `httpd.conf` của container đang stopped (`docker cp`) → **không** có
  directive/`LoadModule` CGI; sau start `httpd -M | grep -i cgi` → `NO_CGI_MODULE` trên cả 5.
- Không đổi config/port/version; không recreate/rebuild. Container vốn đang chạy **không** bị stop.
- `finally` stop đúng 5 ID do run start (kể cả khi collector fail); trạng thái cuối ghi trong
  `ST_after_stop__states`.

## Loopback

- `ss -tlnp` trước/sau mọi phase. **Mọi port container publish đều `127.0.0.1`** (labtest: 8711/8712/8830/8831/…/13313, 8190, 3025/3026, 3143/3144; walkzz: 8081/8082/8083).
- Ngoài loopback chỉ có dịch vụ **có sẵn của host**: `sshd 0.0.0.0:22` (cả hai), host nginx `0.0.0.0:80` và
  CUPS `[::1]:631` trên walkzz. Không có container nào lộ ra ngoài loopback.
- Không HTTP mới ra ngoài origin; run này **không** gửi request HTTP mới (các hàng HTTP dùng lại capture đã lưu,
  `channel: http` khai đúng).

## Artifact

- `records/`, `records-walkzz/`: 266 record, mỗi record `cmd/stdout/stderr/rc/utc_start/utc_end/meta.json`.
- `derived/`: 1 file / fact (106 hàng) — `{value, status, source_record(s), sha256_source, transform, limitations}`.
- `prep/`: guard (DB dump + hash trước/sau), log ST.
- `discovery/`: inventory/đọc thăm dò ban đầu + `record-status.json`.
- `manifest.json` / `MANIFEST.md`: SHA256 từng file.
- `RECORDS.md`: bảng record theo case; `GUARD.md`: guard Drupal; `ROWS-LEDGER.json`: 106 hàng.

## Deviations (ghi rõ, không che)

1. **`wp-cli` vắng trong mọi image app WordPress** (`wp=MISSING` trong `tree_tools`). Không cài package, không
   chạy helper container ⇒ các fact cần wp-cli thành `unavailable`/`state_mismatch` (C1/C2, C20–C25). Cell
   `p_upload_capable_author`/`p_author_upload`/`p_editor_role` **không** được suy từ nhãn hay từ PoC.
2. **Đọc option WordPress qua DB container** (`wp_options` → `whl_page`, `active_plugins`, page 6) khi đường
   `wp option get` không dùng được. Đây là cùng kho dữ liệu `wp-cli` đọc, nhưng **không phải** đường đã đóng
   băng trong spec ⇒ ghi limitation trên từng derived (A11/A12 và gate A13/A14). Không sửa spec.
3. **Bốn state 6340 không cùng tồn tại** (mỗi container chỉ một config state). 10 hàng `state_mismatch`;
   không bật/tắt module để "đủ state".
4. **State 1.3.7 của 6553 không còn** (cây đang 1.3.8) ⇒ 4 hàng `state_mismatch`; ngoài ra
   `_6553-files-before.txt` (nguồn reuse được matrix dẫn) ghi `Stable tag: 1.3.8` — **provenance không khớp**
   với state 1.3.7 mà nó được dẫn cho; đã ghi trong derived A15.
5. **Record-id case collision:** workspace mount case-insensitive (`httpd_v` vs `httpd_V`) làm mất bản `httpd -v`
   khi rsync. Đã đổi tên cơ học record `ST_read__httpd_v__*` → `ST_read__apache_version_lower_v__*`
   (nội dung/hash không đổi; cùng nội dung với bản trên VM). Ghi ở đây thay vì sửa raw.
6. **Phase `stopped/filesystem_snapshot`** trong `record_id` được viết gọn `stoppedfs` (timestamp vẫn ở
   `utc_start/utc_end` + hậu tố record). Nội dung không đổi.
7. **Local reuse-gate records** (A9/A10/A13/A14/A15/A16/A22-nguồn/C13-index) chạy trên **workspace host**,
   `meta.executed_on = workspace`, không phải VM; chúng chỉ hash/đọc artifact đã lưu.
8. **C-08 (23017):** chưa lấy apt-source/repo lineage (tuỳ chọn theo C-08); `dpkg -S` trả `nginx-core` (không
   phải package `nginx`) — ghi nguyên văn, không suy "đã vá CVE".
9. **C-10 (2745):** `msgunfmt` vắng trên host và trong image ⇒ bước xác nhận `msgunfmt` là `tool_missing`;
   parse chứng minh bằng magic + `file` (2 messages). Không cài gettext.
10. **C13** chỉ là derived tham chiếu preflight; bundle preflight (69 record/396 file/0 mismatch) giữ nguyên,
    caveat isolation (c144 không probe, c143 timeout/getent, rc wrapper bị che) **giữ nguyên**, không nâng
    thành "isolation pass".

## Không làm

- Không benchmark/harness/fixture; không freeze input Arm S; không mở PB/C14/C15, 36 backlog, 10 unresolved,
  14 scenario, 13 triage; không đổi C-07/21661/23752/42013/41773-default-fixed.
- Không cấp `True` cho predicate nào; `p_file_outside_docroot` chỉ ghi **vế deployment** (file + sha256);
  vế knowledge vẫn là `scenario-assumption`.
- Không dự báo điểm/số fact; không coi 81 hàng `value` là 81 fact "đã xác minh" theo nghĩa evaluation.
