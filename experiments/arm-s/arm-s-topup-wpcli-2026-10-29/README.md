# Arm S — WP-CLI top-up (8 hàng WP: C1/C2, C20–C25)

- **run_id:** `arm-s-topup-wpcli-2026-10-29`
- **Ngày (UTC):** 2026-10-29, 16:30Z–16:50Z. Host: `labtest@192.168.153.141` (Ubuntu 24.04, Docker 29.8.2).
- **Quyền hạn:** D-062 (`reviews/Chot_helper_WP_va_ra_soat_dot_thu_1_2026-10-29.md` §24–33 scope helper, §44–49 acceptance),
  schema/contract D-055 (`notes/arm-s-collector-spec-draft-2026-10-29.md` §2, §2.1, C-02, C-09),
  ma trận `notes/arm-s-execution-matrix-2026-10-29.md` hàng C1/C2/C20–C25.
- **Mục đích:** gỡ **thiếu công cụ** (wp-cli) cho 8 hàng đang `unavailable`/`state_mismatch` trong run 1
  (`experiments/arm-s/arm-s-collect-1-2026-10-29/`). **Không** benchmark, không freeze input, không đổi
  mapping/cases/nhãn/rule/template/snapshot, không activate plugin 10692, không cấp True cho actor-contract.

## Neo (kiểm bằng `sha256sum` trước và sau run — không đổi)

| Artifact | sha256 |
|---|---|
| `notes/collector-mapping-30cve.md` | `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3` |
| `experiments/methods/data/cases.json` | `504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f` |
| `notes/arm-s-collector-spec-draft-2026-10-29.md` (D-055) | `de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540` |

## Công cụ được pin

| | |
|---|---|
| tool | **WP-CLI 2.7.1** (`tools/wp-cli-2.7.1.phar` trong workspace) |
| nguồn | `https://github.com/wp-cli/wp-cli/releases/download/v2.7.1/wp-cli-2.7.1.phar` |
| bytes / sha256 | `6,729,511` / `bbf096bccc6b1f3f1437e75e3254f0dcda879e924bbea403dff3cfb251d4e468` |
| kiểm chứng | khớp `wp-cli-2.7.1.phar.sha512` chính thức (sha512 OK) trước khi dùng; không dùng `latest` |
| runtime | **đúng app-image digest của từng ca**, entrypoint `php` (không cài gì vào app/image, không copy vào docroot) |

Một release cho cả 6 runtime đã kiểm `wp --info` + `php -v` ngay trong helper trước khi đọc:

| Ca | PHP runtime (ảnh app) | `wp --info` |
|---|---|---|
| C20/C21 (8942) | 7.2.13 | OK, WP-CLI 2.7.1 |
| C22 (29447 vuln) | 8.0.3 | OK |
| C23 (29447 fixed) | 8.0.6 | OK |
| C24/C25 (5798) | 8.2.27 | OK |
| C1/C2 (10692) | 7.4.33 | OK |

**Quan sát lệch với tiền đề D-062 (chỉ là probe, không phải nguồn pin):** phát biểu "PHAR mới cần PHP ≥ 7.2.24
nên không chạy trên 7.2.13" **không tái hiện** trên ảnh 8942: `--info` và `core version` chạy rc=0 cho
**2.10.0** (`sha256 4c6a93ce…`), **2.11.0** (`a39021ac…`), **2.12.0** (`ce34ddd8…`) trên PHP 7.2.13
(record `topup__tool_probe_*`). Chưa test lệnh cần DB với các PHAR đó. Pin 2.7.1 vẫn giữ nguyên (release cùng
thời kỳ, đã kiểm); đây chỉ là dữ kiện để researcher sửa/neo lại câu chữ tiền đề, **không** phải kết luận D-062 sai.

## Cách chạy (helper)

```
docker run --rm --name rq-topup-<row>-<group> \
  --network <batch0-net|brepl-net|b2-net> --user 33 -w /var/www/html \
  --entrypoint php \
  -v <tree>:/var/www/html:ro \
  -v /tmp/opencode/topup-wpcli/wp-cli-2.7.1.phar:/opt/wp-cli.phar:ro \
  [--env-file /tmp/opencode/topup-wpcli/env-<case>.env] \
  <app-image-digest> /opt/wp-cli.phar <cmd> --allow-root
```

- **Không** publish port, **không** `--privileged`, **không** mount docker socket, **không** CGI, **không** payload.
- Tree app mount **`:ro`**; helper chạy một cái tại một thời điểm; `--rm` → cuối run `docker ps -a --filter name=rq-topup-`
  = **0**.
- `wp-config.php` của 8942 có DB creds hardcode (không cần env). 29447/5798/10692 dùng `getenv_docker` nên helper
  nhận `--env-file` **dựng từ chính env của container đích** (`docker inspect`), mode 600, **đã xoá** cuối run;
  giá trị credential **không** vào argv/`cmd.txt`/`stdout` của bất kỳ record nào (đã quét chuỗi mật khẩu DB
  của lab trên toàn bộ thư mục run: 0 hit ngoài chính câu mô tả này).
- `wp` chạy dưới uid 33 (www-data) trong helper, không dùng `--skip-plugins` cho bất kỳ kết luận route/capability nào.

## Guard DB (D-062 §5–6)

App containers của 6 ca capability **giữ nguyên trạng thái stopped** (không start). Chỉ **DB hiện có** được start:

| DB | trước | start (run-owned) | đọc | restore | sau |
|---|---|---|---|---|---|
| `b0-db` (8942 + 29447) | exited | có | C20–C23 | nạp lại 4 dump pre-read, checksum **khớp pre** | **exited** |
| `brepl-db` (5798) | exited | có | C24/C25 | nạp lại 2 dump pre-read, checksum **khớp pre** | **exited** |
| `b2-db` (10692) | running | **không** | C1/C2 | chỉ restore **bảng `wp_options`** từ block pre-read, checksum **khớp pre** | **running** (không đổi) |

- Dump phục hồi (`--single-transaction --routines --triggers`) lấy **trước** mọi lệnh bootstrap:
  `prep/db/<db>.sql` (sha256 trong `MANIFEST.md`). Không tạo DB mới, không reset/migrate schema, không trigger
  media/upload/PoC.
- **Tác dụng phụ đo được** (`derived/db-diff/*.json`): bootstrap WP **có ghi DB** dù tree mount read-only.
  - `wp_8942_vuln`: thêm `_transient_doing_cron`; `wp_8942_fixed`, `wp_29447_vuln/fixed`: cập nhật `_transient_doing_cron`.
  - `wp_assist_vuln/fixed`: `_transient_doing_cron` + dựng lại cặp `_site_transient_*wp_theme_files_patterns-…`.
  - `wp_b2_v/wp_b2_f`: **+25 option** và 1 sửa (plugin init thật sự ghi): `action_scheduler_lock_async-request-runner`,
    `um_cache_userdata_7`, `_site_transient_update_plugins`, transient Elementor/UM, `wc_blocks_db_schema_version`,
    `litespeed.data.upgrading`, `litespeed.conf._version`, `fm_key`, `_transient_global_styles_*`.
  - `wp_users` checksum **không đổi** ở cả 8 DB.
- Sau restore: `wp_options`/`wp_users` checksum **bằng đúng pre** ở cả 8 DB (`db-guard-*.json`: `restore_exact: true`).

## Kết quả 8 hàng

| Hàng | fact | actor / uid | capability | kết quả | status |
|---|---|---|---|---|---|
| C20 | `CVE-2019-8942__vuln.p_upload_capable_author` | `author` / 2 | `upload_files`, `edit_posts` | cả hai **granted=true** | **value** (`granted: true`) |
| C21 | `CVE-2019-8942__fixed.p_upload_capable_author` | `author` / 2 | `upload_files`, `edit_posts` | cả hai **granted=true** | **value** |
| C22 | `CVE-2021-29447__vuln.p_author_upload` | `author` / 2 | `upload_files` | **granted=true** | **value** |
| C23 | `CVE-2021-29447__fixed.p_author_upload` | `author` / 2 | `upload_files` | **granted=true** | **value** |
| C24 | `CVE-2023-5798__vuln.p_editor_role` | `editor` / 2 | `edit_others_posts` | **granted=true** | **value** |
| C25 | `CVE-2023-5798__fixed.p_editor_role` | `editor` / 2 | `edit_others_posts` | **granted=true** | **value** |
| C1 | `CVE-2019-10692__vuln.p_markers_route_registered` | – (unauth) | route `wpgmza/v1/*` | route table **590** route, **0** route `wpgmza`; plugin **7.11.17 inactive** | **state_mismatch** |
| C2 | `CVE-2019-10692__fixed.p_markers_route_registered` | – | route `wpgmza/v1/*` | route table **590** route, **0** route `wpgmza`; plugin **7.11.18 inactive** | **state_mismatch** |

- **Capability (C20–C25):** actor = user thật trong DB của state (`author` uid 2 / `editor` uid 2), capability đọc
  bằng `user_can(uid, cap)` sau bootstrap đầy đủ (không skip plugin); `wp cap list <role>` chỉ là **cấu hình**,
  không thay kết quả actor. Không suy từ PoC/nhãn. `edit_posts` được đọc thêm cho C20/C21 vì mô tả predicate trong
  mapping là "role author (upload_files + edit posts)".
- **C1/C2:** công cụ đã gỡ (route table đọc được, không phải mảng rỗng), nhưng **plugin không active** ⇒ đây là
  quan sát trên **state không phải state của ca**. Không auto-activate (D-062 §4). **Không** được dùng làm `False`
  cho ca; trạng thái giữ `state_mismatch`.
- State của ca 5798 (`asst_143`/`asst_144`) có `assistant` **active** (stored `active_plugins` trong dump pre-read,
  `derived/supporting/db-guard-*.json`); 8942/29447 có `active_plugins = a:0:{}` (chỉ core).

## State trước/sau

| | trước run | sau run |
|---|---|---|
| `b0-wp-8942-vuln/fixed`, `b0-wp-29447-vuln/fixed`, `brepl-wp-vuln/fixed` | exited | **exited** (không start) |
| `b0-db`, `brepl-db` | exited | **exited** (start + restore + stop) |
| `b2-wp-v`, `b2-wp-f`, `b2-db` | running | **running** (không stop) |
| helper containers | – | **0** còn lại (`topup__final_state*`) |
| listener `127.0.0.1` | 44 cổng (run 1 discovery) | **cùng tập 44 cổng**, không cổng mới |
| anonymous volume | – | **0 dangling**; 8 named volume `*_mariadb-data` giữ nguyên, không prune (`topup__cleanup_volumes_check…`) |

## Hàng còn chặn độc lập (sau helper)

1. **C1/C2 (10692):** chặn còn lại **không phải công cụ** mà là **state plugin** — `wp-google-maps` 7.11.17/7.11.18
   có trong cây nhưng **inactive**; route `wpgmza/v1/markers` không đăng ký ở state này. Cần gói activation riêng
   (exact version/main file + diff hooks + guard/restore) trước khi hàng này có thể thành `value/negative`.
2. **C20–C25:** **đã đọc được** — không còn chặn công cụ hay DB. Giới hạn còn lại: (a) `user_can` chịu ảnh hưởng
   filter của plugin đang active trong state; 8942/29447 không có plugin nào active, 5798 có `assistant` active —
   đã ghi trong `derived`; (b) session/credential của actor vẫn là `scenario-assumption`, **không** nằm trong record.

## Ghi chú quy trình (minh bạch)

- Record `topup__tree_identity__…` **được làm lại**: bản đầu dùng regex header chỉ chấp nhận prefix `*`, bỏ sót
  header kiểu `Plugin Name:` không prefix (akismet, wp-google-maps) — đúng cảnh báo C-01a. Bản đầu bị **xoá** và
  thay bằng bản sửa (chỉ depth-1 `*.php`, prefix `*` / `//` / `#` / không prefix). Không có kết luận nào dựa trên bản đầu.
- Record C24/C25 trong cluster `b0` được phát **trước khi** `brepl-db` được start (rc=1, tool error), rồi **được phát
  lại** trong cluster `brepl` với **cùng record_id** — bản lỗi bị ghi đè. Đây là lỗi thứ tự của người chạy, không phải
  âm của ca; kết quả hợp lệ là bản trong cluster `brepl` (utc 16:33:58–16:35:07).
- Không có record nào bị sửa nội dung sau khi chạy; `record_id` cuối = `<case>__<group>__<phase>__<utc_start>`.

## Bản đồ file

```
records/<record_id>/{cmd,stdout,stderr,rc,utc_start,utc_end}.txt + record.json + meta.json
derived/<fact_id>.json                     giá trị fact (8)
derived/supporting/{tool-and-runtime,db-guard-*}.json
derived/db-diff/<db>.options-diff.json     tác dụng phụ đo được
prep/db/<db>.sql                           dump phục hồi pre-read  (+ .options.post.sql, .options.pre.sql)
scripts/                                   runner + generator + postprocess (+ rows-*.json đã chạy)
tools/wp-cli-2.7.1.phar(+.sha256.txt)      tool pin trong workspace
manifest.json / MANIFEST.md                bytes + sha256 từng file
ROWS-LEDGER.json                           8 hàng: status, value, provenance, tool/PHP
```
