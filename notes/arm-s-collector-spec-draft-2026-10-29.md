# Arm S — Draft spec bộ thu read-contract (chỉ fact đã rõ nghĩa)

> **TRẠNG THÁI: DRAFT — nhưng §7 (Freeze đợt 1) ĐÃ ĐÓNG BĂNG (D-055).** Ngày 2026-10-29,
> **bản sửa lần 3 (rev.3)** — vẫn DRAFT. Người soạn: engineer (DeepSeek V4.1 Flash), theo yêu cầu researcher.
> Đi kèm `notes/arm-s-facts-audit-v3-2026-10-29.md` (phân loại 183 fact theo provenance), triage
> `notes/mapping-quality-triage-13-2026-10-29.md`, review chốt hướng
> `reviews/Chot_huong_spec_Arm_S_va_dieu_tra_offline_2026-10-29.md`, và review
> `reviews/Ra_soat_spec_Arm_S_rev2_va_verify_API_Drupal_2026-10-29.md` (§1 kết quả API, §3 bốn sửa giới hạn,
> §4 cách kết thúc draft).
>
> **Rev.3 áp 4 sửa giới hạn của review 29/10 (§3):** C-02 (API Drupal đã xác minh source), C-01 (parser header
> WordPress), C-10 (MO hai thứ tự byte), gate tool-presence (`command -v`). Đồng thời thêm **§7 Freeze đợt 1**
> — danh sách **chuẩn bị** đóng băng, **chưa** đóng băng. Rev.2 (10 lựa chọn đã chốt + 7 sửa lỗi lệnh/gate)
> giữ nguyên; thay đổi rev.2 ở `## Revision log 2026-10-29 (rev.2)`, thay đổi rev.3 ở
> `## Revision log 2026-10-29 (rev.3)` (cuối file).
> §7.1 (schema + contract C-01…C-11 + status labels) **ĐÃ** đóng băng đợt 1 (D-055); C-07, 21661, 23752, 42013,
> 36 fact backlog, 17 reuse chưa kiểm cây vẫn để mở (§7.2).
>
> **Phạm vi: tài liệu thiết kế. READ-ONLY tuyệt đối.** Không SSH/Docker/VM, không boot, không thu, không chạy
> gì trên lab, không sửa mapping / `cases.json` / code / nhãn / template / snapshot. Không dự báo số lệnh,
> số giờ hay số fact "phải thu".
>
> **Neo:** mapping đóng băng `notes/collector-mapping-30cve.md` sha256
> `fb1d78ea18d631abb6a093296d40a71d3bf81959ef2f20b063d657be492106fb`; `cases.json` 70 case / 32 CVE ID
> (sha256 `758324e7f4719af7e318bf29edab41f58b09f222f620fa87853f507a5c6bd50a` khi soạn rev.2);
> D-047 (ACCEPTED) là biên; D-052/D-053/D-054 **PROPOSED**. Spec này **không** thay đổi nghĩa predicate nào
> và **không** cấp True cho bất kỳ predicate nào.

---

## 1. Nguyên tắc (áp cho mọi contract)

1. **fact_id** = `<case_id>.<fact>` với `case_id` **nguyên văn từ `cases.json`** (không tạo namespace mới);
   fact version dùng hậu tố `.version`, fact điều kiện dùng đúng `condition_id` của mapping.
2. **Một bản ghi = một (instance, state, nhóm fact)**. Không dùng chung một capture cho nhiều state — kể cả
   khi "chắc là giống" (review §3.1). Cùng một container ≠ cùng một state.
3. **Ghi thời điểm**: mỗi bản ghi có `phase` = `pre-scan` / `post-scan` / `standalone` và `utc_start`/`utc_end`.
   Nếu tên file nói "before" mà thực tế được ghi sau thao tác, phải ghi đúng trong `meta.json` (tiền lệ:
   24917-vuln, MANIFEST V12 §5 residual 4).
4. **Không suy fact từ** nhãn ground truth, tên case, PoC verdict, marker, canary value, hay "declared".
   Giá trị `declared`/expected trong script **không** vào trường `value`.
5. **Lưu thô trước, chuẩn hoá sau**: `stdout.txt`/`stderr.txt`/`rc.txt` là bản gốc; nếu cần giá trị đã
   trích xuất thì ghi thêm `derived/<fact_id>.json` có `transform` một dòng **truy ngược được** và
   `source_record`.
6. **Kết quả âm hợp lệ ≠ lỗi thu.** Phân biệt ba lớp: `negative` (lệnh chạy đúng và ngữ nghĩa của nó là
   "không có/không đúng" — rc có thể khác 0), `unavailable` (không đọc được vì lỗi thu: permission denied,
   sai lệnh/cờ, timeout, DB auth fail — **không** phải âm hợp lệ), `ambiguous` (đọc được nhưng không phân
   định). Không biến permission-denied hay lệnh sai thành `False`. Quy ước cụ thể: §2.1.
7. **Kênh phải khai**: `channel` = `server-read` / `http` / `deployment-definition`. HTTP dùng chung với
   Arm U phải ghi `channel: http`, không đổi tên thành server read; predicate/rule không đổi.
8. **Hash chỉ chứng minh bytes không đổi**, không chứng minh nội dung đúng/đủ (review §3.7). Mọi bản ghi có
   sha256 **và** một dòng `supports` nói rõ nó chứng minh phần nào của predicate.
9. **Collector privilege ≠ capability của actor.** Collector **được** dùng quyền quản trị để **đọc** ACL/
   capability của đúng user/role trong kịch bản — đó là phép đọc, không phải bằng chứng. **Cấm** lấy quyền
   của collector làm câu trả lời cho "actor làm được X", và cấm suy capability từ việc PoC thành công.
   Session/credential của actor vẫn là giả định riêng (file `actor-contract.json`, không nằm trong record đọc).
10. **API/lệnh của framework phải kiểm theo đúng phiên bản đã pin trước khi đóng băng contract.** Không viết
    một hàm/tham số vào contract chỉ vì nó tồn tại ở phiên bản khác, ở master, hoặc theo trí nhớ.
    - **Đã xác minh source (C-02):** core Drupal **8.6.9 = 8.6.10** byte-identical (`RouteProvider.php`,
      sha256 `85adb00e…`); các chữ ký/đường đọc ghi ở C-02. `getRouteNames()` **không tồn tại** trong
      implementation/interface core đã kiểm ⇒ **bỏ** khỏi spec như lệnh đã xác minh. Trạng thái C-02 =
      `source-verified / runtime-pending` (xác minh source **không** chứng minh route của lab hiện hữu).
    - **Còn `runtime/API-pending` (chưa kiểm):** `getFieldDefinitions()` + cấu trúc key config trên Drupal
      8.6.x (C-03); `hasPermission()` trên Drupal 8.6 và `wp cap list`/`user_can` trên image WP đã pin (C-09).
      Các mục này **không** nằm trong danh sách lệnh "đã xác minh": chỉ dùng sau khi kiểm đúng phiên bản,
      hoặc dùng đường đọc đã xác minh phù hợp; nếu không kiểm được → `unavailable`/Unknown, không suy âm.

---

## 2. Định dạng output + hash + provenance

```
experiments/arm-s/<run_id>/
  records/<record_id>/
      cmd.txt            argv đầy đủ + container + cwd + user (mật khẩu/DSN đã che)
      stdout.txt         bản gốc, không chỉnh
      stderr.txt
      rc.txt             exit code thô
      meta.json          {record_id, fact_ids[], case_id, instance{container,port,image_digest},
                          channel, phase, utc_start, utc_end, tool{name,version,sha256},
                          component{name,path,tree{container,docroot_served,realpath,mount_source}},
                          state_note, status, status_reason, state_effect,
                          supports, limitations[]}
  derived/<fact_id>.json {fact_id, value, value_type, source_record, transform, sha256_source, status}
  MANIFEST.md + manifest.json   mỗi file một dòng: path, bytes, sha256, record_id, fact_ids
  README.md             run_id, phạm vi, ngày, người chạy, mapping hash, snapshot manifest ref
```

Quy ước bắt buộc:

- `record_id` = `<case_id>__<fact_group>__<phase>__<utc>` — **không** dùng lại record_id cho state khác.
- `sha256` tính trên **bytes của từng file**, ghi trong `manifest.json`; `MANIFEST.md` là bản người đọc được.
  **Chỉ dùng SHA256** trong spec này (không trộn md5 — xem C-08).
- `tool.sha256`: `wp-cli` image digest, `drush` version, hash binary `httpd`/`nginx`/`php` nếu dùng.
- `instance.image_digest` **không** thay cho version thành phần (D-053); nó chỉ là định danh instance.
- `component.tree` bắt buộc khi đọc version/tree (C-01): docroot **đang phục vụ**, `realpath`, và
  `mount_source` nếu đường dẫn đó nằm trên bind mount.
- Mọi bản ghi tham chiếu `mapping_sha256` và (nếu có) `snapshot_manifest` của lần chạy.
- Record có `state_effect: observed` (bootstrap/lệnh làm đổi state) **không** được quảng cáo là read-only;
  phải ghi phần đã đổi và cách khôi phục.

### 2.1 Quy ước `status` + exit code (áp cho mọi contract)

`status` ∈ {`value`, `negative`, `unavailable`, `ambiguous`, `state_mismatch`}. `rc.txt` là số nguyên thô;
**không** suy status chỉ từ rc, và **không** đổi `unavailable` thành `False`.

| Tình huống | `status` | Không được làm |
|---|---|---|
| rc=0 và parse ra giá trị | `value` | — |
| rc≠0 do **ngữ nghĩa "không có"** của chính lệnh (`test -d/-f` = 1, `grep` không match = 1, `command -v` = 1, `dpkg -S` không tìm thấy = 1) | `negative` + `status_reason` nêu đúng predicate bị phủ định | không gọi là `unavailable`; không coi là "không đọc được". **Riêng `command -v`: chỉ là âm của *tool-presence*** — xem hàng gate tool-presence dưới |
| rc≠0 do permission denied / EACCES | `unavailable`, reason `permission_denied` | không suy "không tồn tại"/`False`; không bỏ qua rồi lấy mặc định |
| rc≠0 do command not found / sai cờ / sai cú pháp / DB auth fail | `unavailable`, reason `tool_error`; record **bị loại** (thiếu binary của **công cụ cần cho fact** → `tool_missing`, xem hàng `command -v` dưới) | không parse stderr thành giá trị; không tính là âm hợp lệ |
| timeout / mất kết nối | `unavailable`, reason `timeout` | — |
| rc=0 nhưng output không phân định (nhiều dòng khả dĩ, 200 generic, trang login, body rỗng) | `ambiguous` | không chọn dòng "có vẻ đúng"; không lấy hàng cuối |
| đọc được nhưng instance/version không khớp state khai báo | `state_mismatch` | không dùng cho case đó; không sửa state trong lúc đọc |

Quy ước riêng cho các phép đọc hay dùng:

| Phép đọc | Âm hợp lệ | Ghi chú |
|---|---|---|
| `test -d <path>` | rc 1 = thư mục vắng → `negative` | `test -d` trả 1 vì vắng **không** phải `unavailable` |
| `test -f <path>` | rc 1 = file vắng → `negative` | rc 2 = lỗi cú pháp → `unavailable` |
| `grep -q <pat> <file>` | rc 1 = không match → `negative` | rc 2 = không đọc được file → `unavailable` |
| `grep -c <pat> <file>` | rc 1 khi 0 match, stdout vẫn là `0` | parse **stdout**, không parse rc |
| `command -v <bin>` | rc 1 = không có binary → **âm của *tool-presence*** (`negative` cho predicate "binary có mặt") | **Gate tool-presence:** nếu **fact CVE đang cần** chính công cụ đó để đọc (vd `msgunfmt` cho C-10, `php` cho runtime 29447, `wp`/`drush` cho C-02/C-09) thì thiếu tool = **`unavailable`** (reason `tool_missing`), **KHÔNG** phải `False` của fact CVE. Giữ tách lỗi permission/parse khỏi âm thực sự (§1.6) |
| `dpkg -S <path>` | rc 1 = không package nào nhận path | **không** kết luận file không tồn tại |
| `sha256sum <path>` | rc 1 = không đọc được file → `unavailable` | không ghi "hash rỗng" |
| `curl ...` | rc 0 với 4xx/5xx (status nằm ở stdout/`-w`) | rc≠0 = lỗi transport; không ghi `000` thành HTTP status |
| `mysql -N -e '<select>'` | rc 0 + stdout rỗng = không có hàng (`negative`) | rc≠0 = lỗi truy vấn/auth → `unavailable` |
| `msgunfmt <path>` (C-10) | rc=0 và đọc được msgid → `value`; rc≠0 do **nội dung file** không parse được → `negative` cho "MO parse được" (ghi stderr nguyên văn) | rc≠0 do thiếu tool → `unavailable` (`tool_missing`). MO **big-endian là hợp lệ** (§C-10): parser/`msgunfmt` phải hỗ trợ **cả hai** thứ tự byte; không gán "malformed" chỉ từ phép so một magic |

---

## 3. Bảng read-contract

Cột **trạng thái** dùng đúng 4 nhãn của review §5: `reuse-eligible` / `recapture` /
`interpretation-unresolved` / `scenario-assumption`, cộng `needs_component_version_verification` cho
nhóm version-pin. Trạng thái ở đây là **của contract**, không phải của từng fact (bảng §4 ghi từng fact).

### C-01 — `component_version`: hai đường đọc, hai mức chứng minh

Rev.2 tách contract này theo lựa chọn #1: **đọc trực tiếp trong cây đang phục vụ** khác với **suy từ
inventory/image/archive**. Hai đường chứng minh được những gì khác nhau và không được trộn.

| | |
|---|---|
| **fact_id** | `<case>.version` — 69 fact (tất cả trừ `CVE-2021-23017__backport_na_a.version`, xem C-08) |
| **predicate** | giá trị version của component **đang phục vụ** state được chấm (app / plugin / core / runtime) |
| **C-01a — đọc trực tiếp** (`channel: server-read`) | **WordPress**: đọc **header** của component trong docroot bằng **parser header tương thích định dạng WordPress** — chấp nhận comment prefix `*`, `//`, `#` và khoảng trắng trước `Version:` (header hợp lệ có thể là ` * Version: 9.1.1.1`, không chỉ `Version:` ở đầu dòng); chỉ đọc **khối header ở đầu file**, không quét toàn file. Plugin: header trong `<docroot>/wp-content/plugins/<slug>/<main>.php`; theme: `<docroot>/wp-content/themes/<slug>/style.css`; core: `grep -m1 '$wp_version =' <docroot>/wp-includes/version.php` (biến, không phải comment header). **Không-match = thiếu metadata → `unavailable`/Unknown, KHÔNG phải CVE âm** (không suy "plugin vắng"/"không ảnh hưởng"). Phản ví dụ: `really-simple-ssl.9.1.1.1.zip` → `really-simple-ssl/rlrsssl-really-simple-ssl.php:6` = ` * Version: 9.1.1.1`; regex `^[[:space:]]*Version:` **bỏ sót** header này nên **không dùng** làm đường đọc. **Drupal**: D8 `grep -m1 "const VERSION" <docroot>/core/lib/Drupal.php`; D7 `grep -m1 "define('VERSION'" <docroot>/includes/bootstrap.inc`; module contrib `grep -m1 "^version:" <docroot>/modules/contrib/<name>/<name>.info.yml` (module core dùng version core). **Roundcube**: `grep -rn "define('RCMAIL_VERSION'" <docroot>/program/` (ghi file + dòng), đối chiếu `head -4 <docroot>/CHANGELOG`. **Joomla**: `grep -m1 "<version>" <docroot>/administrator/manifests/files/joomla.xml` **và/hoặc** `grep -e "const RELEASE" -e "const DEV_LEVEL" -e "const DEV_STATUS" <docroot>/libraries/src/Version.php` (4.x). **Apache**: `httpd -v` + `httpd -V` (SERVER_CONFIG_FILE) + `readlink -f /proc/<master-pid>/exe`. **PHP runtime (29447)**: `php -v` **và** xác định SAPI mà app dùng (CLI khác FPM; ghi rõ đọc runtime nào). |
| **C-01a — điều kiện tối thiểu** | (a) docroot/binary **đang phục vụ** được xác định từ cấu hình server/tiến trình, không từ README/tên image; (b) đường dẫn đọc nằm trong đúng cây đó — ghi `realpath`; (c) ghi state kèm thời điểm; (d) **mount/lớp ghi ảnh hưởng đường dẫn đó phải được liệt kê và kiểm soát**: nếu component nằm trên bind mount, đọc đúng lớp đang phục vụ và ghi cặp host↔container. Đường này **không** bắt chứng minh toàn bộ lịch sử "không update" — đó là yêu cầu của C-01b. |
| **C-01b — suy từ inventory/image/archive** (`channel: deployment-definition`) | Phải kiểm **chuỗi component ↔ artifact ↔ cây đang phục vụ** và **mount / lớp ghi / cơ chế update** có thể làm lệch. `mtime` đơn lẻ **không đủ**; "không thấy mount" đơn lẻ **cũng không đủ** (D-054). Đây **không** phải lệnh cấm bind mount: mount phải được kiểm soát, không được bỏ qua. Không nối được chuỗi → giữ `needs_component_version_verification`, không nâng thành version. |
| **instance/state** | đúng container/port/docroot/DB-prefix của `case_id`; chạy trong cùng state sẽ được chấm; ghi `utc_start` ngay trước/sau thao tác state cuối cùng |
| **output + hash + provenance** | `records/<record_id>/{cmd,stdout,stderr,rc}.txt` + `meta.json` (gồm `component.tree`) + dòng `manifest.json`; `derived/<case>.version.json` = `{value, source_record, transform, status}` |
| **trạng thái** | 17 fact đã có đọc máy → **reuse-eligible**, **có điều kiện kiểm cây**: `CVE-2020-12625` ×2 đọc từ `/usr/src/roundcubemail/CHANGELOG` (không phải docroot) và `CVE-2023-23752__4_2_7_default` chỉ có hàng DB `_schemas` ⇒ nếu không đạt C-01a/C-01b thì hạ `needs_component_version_verification`. 52 fact pin/ghi chép → `needs_component_version_verification` (đường C-01b). |

Ghi chú: phải nêu rõ **component path** đã đọc (vd `wp-content/plugins/backup-backup/backup-backup.php`)
để kiểm V-a/V-b của audit v3 §4. Nếu docroot là bind mount từ workspace, ghi đường dẫn host ↔ container
**và** đọc trong lớp container thực sự phục vụ.

**Joomla — nguồn DB (tuỳ chọn, chỉ là phụ):** **không** lấy hàng cuối `_schemas` theo `extension_id` (có thể
là extension khác). Nếu dùng, phải join `#__schemas` với `#__extensions` và lọc đúng **extension core**
(`type='file'`, `element='joomla'`; xác minh id theo phiên bản đã pin), ghi nguyên hàng trả về; 0 hoặc >1
hàng → `ambiguous`, không chọn bừa. Dòng `version_id` là **schema lúc install**; một lần nâng cấp ở mức file
có thể không cập nhật nó ⇒ DB không được làm nguồn chính (audit v3 §8.5).

Lý do tách: một `image digest`/`zip sha256` chỉ là **định nghĩa triển khai**; nó không chứng minh bytes
đang phục vụ (D-053, `groundtruth-23752.txt`: 4.2.7 và 4.2.8 dùng **cùng** một image sha256).

### C-02 — `framework_route_table` (route **đã đăng ký**, không phải plugin active)

| | |
|---|---|
| **fact_id** | `CVE-2019-10692__*.p_markers_route_registered` (2). Áp cho `CVE-2019-6340__*.p_jsonapi_route_on` (4) — route read là **yêu cầu** (quyết định #3), không còn là "tuỳ chọn" |
| **predicate** | route cụ thể (`wpgmza/v1/markers`; tương ứng `jsonapi.*`) có trong **bảng route** của framework tại state đó. Không phải "module/plugin bật"; không phải "actor truy cập được". |
| **cần đọc gì** | **WP**: liệt kê route đã đăng ký sau bootstrap (`rest_get_server()->get_routes()` lọc namespace) + `wp option get permalink_structure` + `wp option get active_plugins --format=json` — nhưng `active_plugins` chỉ là **bằng chứng thành phần**, không phải route. Phần WP này là **`runtime/API-pending`**: WP-CLI/`wp eval` trên image WP đã pin của 10692 **chưa kiểm** ⇒ kiểm trước khi dùng, không kiểm được → `unavailable`/Unknown. **Drupal**: liệt kê route của `router.route_provider` **theo đúng endpoint/resource** bằng đường đọc đã xác minh ở hàng dưới + `drush config:get jsonapi.settings` (chỉ là thành phần). Route id, resource và methods phải ghi cụ thể. |
| **API — đã xác minh source** (Drupal core **8.6.9 = 8.6.10**, hai implementation byte-identical; review 29/10 §1) | `getRoutesByNames($names)` — `RouteProvider.php:241`, trả array keyed theo route name. `getAllRoutes()` — `:396`, trả `PagedRouteCollection`. `getRoutesPaged($offset, $length = NULL)` — `:420`, đọc bảng và trả route objects keyed theo tên. `getRoutesCount()` — `:441`. **`getRouteNames()` KHÔNG tồn tại** trong implementation/interface core đã kiểm ⇒ **bỏ** khỏi spec, không giữ như lệnh đã xác minh. **Đường đọc C-02:** duyệt `getAllRoutes()` **hoặc** `getRoutesPaged()` + `getRoutesCount()`, lọc đúng route/resource rồi ghi `name/path/methods/requirements/options`. **Không** gọi route rebuild để tạo ra trạng thái mong muốn. Trạng thái: `source-verified / runtime-pending` — xác minh source **không** chứng minh route của lab hiện hữu. |
| **gate bắt buộc: cache write + exception bị nuốt** | `getRoutesByNames()` gọi `preLoadRoutes()` → `cache->set()` khi cache miss (`:227`) và exception bị bắt rồi đổi thành **mảng rỗng** (`:229`). ⇒ **mảng rỗng KHÔNG tự chứng minh route vắng.** Nếu không xác minh được provider/state (bootstrap, service decoration, cache) hoặc kết quả duyệt chưa hết → **`ambiguous`/Unknown**, không kết luận vắng. |
| **riêng 6340 (contrib `drupal/jsonapi` 8.x-1.24 đã pin)** | Route sinh **động** theo resource types, tên dạng `jsonapi.<resource_type_name>.<route_type>` (`src/Routing/Routes.php:255–256`); internal resources bị loại (`:127–140`); individual có GET/PATCH/DELETE (`:169–184`). Phải ghi **tên resource + route_type + methods + requirements/options** thực tế của endpoint đang xét. Module-enabled, `jsonapi.settings`, hay **một** route JSON:API bất kỳ **không** chứng minh resource/endpoint đang xét; route tồn tại cũng **chưa** chứng minh quyền truy cập của actor. |
| **tác dụng phụ của bootstrap** | `wp eval`/`drush php:eval` khởi động ứng dụng và **có thể chạy hook** (cron, kiểm tra update, transient, plugin init). Nhãn `get`/`eval` **không** bảo đảm không đổi state. Phải chạy trên snapshot/clone, **hoặc** ghi before/after (`active_plugins`, option hash, cron array) + khôi phục; record có đổi state ghi `state_effect: observed`. |
| **`--skip-plugins`** | **Không** dùng `--skip-plugins` rồi kết luận route của plugin vắng: tắt plugin đổi chính bảng route. Nếu buộc dùng để tránh side effect, chỉ dùng cho fact không phụ thuộc plugin và ghi rõ. |
| **instance/state** | từng state riêng (vuln/fixed; REST on/off; jsonapi on/off) — **không** dùng chung bản ghi giữa các state |
| **output + hash + provenance** | như §2; `derived/<fact_id>.json` = `{route_present: bool, route_id, methods, source_record, status}`; danh sách route đầy đủ lưu nguyên văn |
| **trạng thái** | **recapture** cho 10692 (triage #4 = S) + `runtime/API-pending` (WP). 6340 `p_jsonapi_route_on`: **route-table read là yêu cầu** — quyết định #3 (§6.1) đã chốt route cụ thể; câu "route-table tuỳ chọn / chờ researcher chọn" **bị bỏ**, không còn là câu hỏi mở. Phần module-list (`active_plugins`/`jsonapi.settings`) chỉ còn là **bằng chứng thành phần (`partial`)**, **không** quyết route predicate; bản thân route read chưa có bằng chứng ⇒ `recapture`, API `source-verified / runtime-pending`. |

Lý do: `active_plugins` chỉ chứng minh plugin **đang tải**; "route được đăng ký" là kết luận về **bảng route**.
Route đăng ký **không** chứng minh actor truy cập được — HTTP/authorization/config vẫn là các dữ kiện riêng.

### C-03 — `drupal_field_definition` (field type + bundle, không chỉ "tồn tại")

| | |
|---|---|
| **fact_id** | `CVE-2019-6340__*.p_link_field_fixture` (4) |
| **predicate** | field `field_link` có **type `link`** và là **instance trên bundle `article`** của entity `node` |
| **cần đọc gì** | `drush config:get field.storage.node.field_link` (thuộc tính `type`); `drush config:get field.field.node.article.field_link` (instance + `bundle`); `drush php:eval 'foreach (\Drupal::service("entity_field.manager")->getFieldDefinitions("node","article") as $n => $d) echo $n, " ", $d->getType(), PHP_EOL;'` |
| **API — `runtime/API-pending`** | `getFieldDefinitions()` và cấu trúc key config **chưa được kiểm** trên Drupal 8.6.x đã pin ⇒ **không** nằm trong danh sách lệnh "đã xác minh" (khác C-02, đã source-verified). Đường đọc ưu tiên là **config entity**: `drush config:get field.storage.node.field_link` + `drush config:get field.field.node.article.field_link` (khai báo `type` + `bundle`); nếu cần đọc runtime thì kiểm chữ ký `getFieldDefinitions()` trên đúng 8.6.x trước — không kiểm được → `unavailable`/Unknown, không suy "field vắng". |
| **instance/state** | từng state 6340 (4 state), mỗi state một bản ghi |
| **output + hash + provenance** | YAML config lưu nguyên văn + `derived` chứa `{field_name, field_type, bundle}` |
| **trạng thái** | **recapture** (triage #5 = S) |

Ghi chú: sự xuất hiện của `field_link` trong response HAL/JSON:API là **kênh HTTP** (dùng cho impact path),
không thay cho phép đọc định nghĩa field.

### C-04 — `db_column_type` (schema, không phải độ dài dữ liệu sau PoC)

| | |
|---|---|
| **fact_id** | `CVE-2015-3440__vuln.p_content_column_is_text_64k`, `CVE-2015-3440__fixed.p_content_column_is_text_64k` (2) |
| **predicate** | kiểu cột thực tế của cột lưu nội dung (`comment_content`) trong DB của **đúng state** |
| **cần đọc gì** | `SHOW CREATE TABLE <db>.<prefix>comments` **hoặc** `select DATA_TYPE, CHARACTER_MAXIMUM_LENGTH from information_schema.COLUMNS where TABLE_SCHEMA='<db>' and TABLE_NAME='<prefix>comments' and COLUMN_NAME='comment_content'` — ghi cả tên DB, prefix, và câu lệnh |
| **instance/state** | vuln và fixed **riêng** (v2: fixed không có read nào) |
| **output + hash + provenance** | `stdout.txt` (kết quả truy vấn) + `derived` `{data_type, char_max_len}`; ghi rõ đây là **schema**, không suy từ `LENGTH()` sau PoC |
| **trạng thái** | **recapture** (triage #8 = S) |

### C-05 — `installer_present` và `installer_public` (hai vế, không suy nhau)

| | |
|---|---|
| **fact_id** | `CVE-2020-12640__*.p_installer_public` (3), `CVE-2020-12641__*.p_installer_public` (3) |
| **predicate** | (vế 1) installer **có mặt** trong docroot của instance; (vế 2) installer còn **bật** **và** **tới được theo vị trí/quyền của actor trong kịch bản**, xác minh đúng **giao diện/flow installer** |
| **vế 1 (`server-read`)** | `docker exec <c> test -d <docroot>/installer`; `docker exec <c> ls -la <docroot>/installer`; `docker exec <c> sha256sum <docroot>/installer/index.php`; cấu hình có hiệu lực: `grep -n "enable_installer" <docroot>/config/config.inc.php`. **Chạy tách từng lệnh, không gộp `&&`/`;`** — nếu gộp, rc của lệnh cuối sẽ che rc của `test -d`. `test -d` rc 1 = vắng → `negative` (§2.1), không phải `unavailable` |
| **vế 2 (`http`)** | `curl -sS -D headers.txt -o body.html -w '%{http_code} %{content_type} %{redirect_url}\n' http://127.0.0.1:<port>/installer/` — **lưu cả headers và body**; ghi request line, Host, UA, cookie nếu actor có. Không dựng lại body từ status |
| **dấu hiệu đúng installer** | body chứa **giao diện/flow cài đặt** (form của bước installer, action dạng `?_step=`, tiêu đề/asset installer) và content-type phù hợp; ghi `installer_screen: confirmed` + đoạn trích làm bằng chứng. Nếu không khớp dấu hiệu nào → `ambiguous`, **không** `public_confirmed` |
| **trạng thái chưa đủ/ambiguous** | `generic_200` (200 nhưng không có UI installer), `login`, `redirect` (kể cả về login/HTTPS), `waf_challenge`, `403/404` (không phân biệt được vắng-vs-chặn), body rỗng, HTML lỗi chung ⇒ `ambiguous` hoặc `negative` tuỳ bằng chứng, **không** `public_confirmed`. `dir_present` một mình, `enable_installer=true` một mình, hay status 200 một mình đều **không** đủ |
| **instance/state** | mỗi state (config_off / config_on_vuln / config_on_fixed) một cặp bản ghi; hai kênh phải cùng một **state hợp lệ**; nếu state đổi giữa hai lần đọc thì đọc lại, không ghép. Không bắt hai kênh trùng một instant tuyệt đối |
| **output + hash + provenance** | hai bản ghi **tách kênh**; `derived` `{dir_present, dir_mode, index_sha256, http_status, content_type, installer_screen, final_url, status}`; cấm ghi "public = true" chỉ từ `dir_present` |
| **trạng thái** | **recapture** (triage #10 = S) |

### C-06 — Apache effective config (41773 / 42013)

| | |
|---|---|
| **fact_id** | `CVE-2021-41773__*.p_diroots_require_all_granted` (3), `CVE-2021-41773__weakened_249.p_file_outside_docroot` — **vế deployment** (1). `CVE-2021-42013__*.p_diroots_require_all_granted` (2) **chưa** thuộc contract này (triage #13 = H, §5) |
| **predicate** | cấu hình **có hiệu lực** của `<Directory />` (granted/denied), `DocumentRoot`, `Alias`/`ScriptAlias` của đúng container |
| **cần đọc gì** | `httpd -t` (hợp lệ), `httpd -V` (SERVER_CONFIG_FILE — xác định **đúng** file config đang nạp), `httpd -M` (module), `httpd -S` (vhost mapping), rồi copy nguyên văn: `conf/httpd.conf` + `conf/extra/*` + `conf.d/*` theo đúng `Include` graph; file ngoài docroot: `ls -l <path>` + `sha256sum` |
| **mount** | nếu config/docroot nằm trên bind mount, copy **cả** host path và container path; ghi `mount_source`. Không cấm bind mount — nhưng phải đọc lớp đang phục vụ |
| **instance/state** | mỗi container một bộ file (đã có tiền lệ `experiments/reproduce-cve-2021-41773/config/`) |
| **output + hash + provenance** | mỗi file config một sha256; `decisive-diff.txt` là **derived** (ghi rõ nó so sánh file nào); `derived` chứa `{directory_root_require, aliases[]}` |
| **trạng thái** | **reuse-eligible** cho 3 fact `p_diroots_require_all_granted` (P12 đã đủ); `p_file_outside_docroot` **vế deployment** = reuse-eligible, **vế knowledge** = `scenario-assumption` (không đọc được — xem §5) |

Cấm: dùng đường dẫn marker của collector làm knowledge của attacker; suy "không có file ngoài docroot" từ
việc marker vắng mặt (D-053 E2).

### C-07 — LiteSpeed crawler config (**hash ≠ crawler bật**; `true_when` CHƯA chốt)

Rev.2: vẫn `interpretation-unresolved` sau khi đọc source chính thức **tag v6.3.0.1** (không dùng master).
Điều tra offline này là **đọc source tĩnh**, chưa phải runtime và chưa chứng minh toàn bộ hook/callsite.
Tên WP option đầy đủ của crawler/roles **chưa** được xác minh từ Root đúng tag; chưa hoàn tất so sánh 6.4.

| | |
|---|---|
| **fact_id** | `CVE-2024-28000__*.p_crawler_config_on` (2) |
| **predicate** | **chưa chốt** — phải phân xử trước khi freeze: (P-A) **crawler theo lịch** đang bật/đã đăng ký chạy; (P-B) **quyền phía server** cho phép crawler (`can_crawl()`); (P-C) **đường role-simulation** khả dụng. Ba thứ này có **gate khác nhau** và không thay thế nhau |
| **khác biệt gate (đọc source, tag v6.3.0.1)** | `Task::init` (`src/task.cls.php` L43) kiểm crawler setting **và** `Router::can_crawl()` trước khi đăng ký cron → gate của **crawler theo lịch**. `Task` async dispatch (L73) và `Crawler::async_handler/start` (`src/crawler.cls.php` L226) là đường khác; gate nhìn thấy ở `start` là `can_crawl()`, **không** phải cùng phép kiểm boolean của cron. `Router::is_role_simulation` (`src/router.cls.php` L224) kiểm ngữ cảnh admin + cookie + hash đã lưu rồi đặt current user — **trong hàm này không kiểm boolean crawler**; `get_hash()` có thể tái dùng hoặc tạo hash 6 ký tự. ⇒ **hash tồn tại không chứng minh crawler bật/chạy**. `Conf::load_options` (`src/conf.cls.php` L153) ép kiểu và có cơ chế config/override; **raw DB option không tự là effective setting**. |
| **cần ghi nếu sau này có predicate** | option thô theo đúng prefix đã xác minh (whitelist), **tách** `litespeed.router.hash` như **enabler riêng**; provenance khoá: file + dòng + tag version; nếu predicate = crawler theo lịch thì thêm trạng thái cron (`wp cron event list`) — nhưng đó vẫn là "đã đăng ký", chưa phải "đã chạy" |
| **instance/state** | vuln và fixed riêng |
| **output + hash + provenance** | option JSON thô + `derived {key, value, key_source_file, key_source_line, status}`; nếu chưa xác định được khoá → `status: interpretation-unresolved`, **không đoán** |
| **trạng thái** | **interpretation-unresolved** — không đóng băng `true_when` từ một boolean, một hash, hay tên option suy đoán. Không cấp True |

Cấm: dùng `litespeed.router.hash` (hoặc "role-simulation dùng được") làm đại diện cho "crawler bật";
không đổi mapping/nhãn hiện tại.

### C-08 — `distro_package_revision` + linkage (backport, thuộc B/E4)

| | |
|---|---|
| **fact_id** | `CVE-2021-23017__backport_na_a.version` (1). Đây là **B/E4**, **không** phải predicate trong `paths.all_of` |
| **predicate** | package revision của nginx (distro) **và** việc binary/package đó là cái **đang phục vụ** instance |
| **cần đọc gì** | `nginx -v`; `dpkg-query -W -f='${Package} ${Version} ${Architecture}\n' nginx`; `apt-cache policy nginx`; nguồn: `grep -rh "^deb" /etc/apt/sources.list /etc/apt/sources.list.d/` **và** file deb822 (`/etc/apt/sources.list.d/*.sources`); linkage: xác định **master pid** đang chạy (`ps`) → `readlink -f /proc/<pid>/exe`; `sha256sum <binary>`; `dpkg -S <binary-path>`; `dpkg --verify nginx` (tuỳ chọn); `docker inspect <c> --format '{{.Image}}'` (chỉ định danh) |
| **thống nhất hash** | **chỉ SHA256**. Không dùng `md5sum`; trường `binary_sha256` phải khớp thuật toán với lệnh đã chạy. Nếu dùng `dpkg --verify` (dựa trên md5 trong package DB) thì ghi **riêng** là `package_verify_md5`, không gộp vào `binary_sha256` |
| **linkage chứng minh đúng phần nào** | **được**: binary tại path P do tiến trình đang phục vụ thực thi có sha256 X; package `nginx` phiên bản V (arch A) từ repo R nhận ownership path P. **KHÔNG được**: "package DB nhận ownership" ⇒ "bytes chưa bị thay" (package DB không chứng minh điều đó), và "distro build V" ⇒ "đã vá đúng CVE" (đó là kết luận rule-level từ advisory/tracker, không phải phép đọc này) |
| **instance/state** | container jammy :8190 (và mọi instance nginx sau này) |
| **output + hash + provenance** | `stdout` thô từng lệnh + `derived` `{pkg_version, arch, binary_path, binary_sha256, pkg_owns_binary, package_verify_md5, image_digest, repo_line, status}` |
| **trạng thái** | **reuse-eligible** cho phần đã có (P11: `nginx -v` + `dpkg -l`); **bổ sung** apt-source + linkage nếu researcher muốn chứng minh backport |

Không thêm `condition_id` vào path; empty conjunction của 23017 là chủ đích (triage #12 = I).

### C-09 — `effective_capability` của **actor trong kịch bản**

| | |
|---|---|
| **fact_id** | `CVE-2019-6340__*.p_auth_content_creation` (4 — vế capability), `CVE-2019-8942__*.p_upload_capable_author` (2), `CVE-2021-29447__*.p_author_upload` (2), `CVE-2023-5798__*.p_editor_role` (2) |
| **predicate** | **quyền có hiệu lực** của đúng user/role mà hợp đồng kịch bản chỉ định, tại state được chấm |
| **actor identity** | lấy từ **bảng allowlist giới hạn trường** (username, uid, role) trích từ **setup/contract** của case (mục setup trong registry/README). Không đưa nhãn/verdict/toàn văn README vào bộ suy luận. **Không** suy "actor có session" từ "account tồn tại" |
| **collector privilege** | Collector **được** dùng quyền quản trị để **đọc** ACL/capability của đúng actor; record ghi `read_as: admin-collector` + `subject: <actor>`. **Cấm** lấy quyền của collector làm đáp án cho capability của actor |
| **cần đọc gì** | **WP**: `wp user get <login> --field=roles`, `--field=ID`; `wp cap list <role>`; `wp eval 'var_dump(user_can(<id>, "<cap>"));'` (ghi rõ meta-cap/filter nếu dùng `user_can`). **Drupal**: `drush config:get user.role.<role>` (permission list), `select entity_id, roles_target_id from user__roles where entity_id=<uid>`, `drush role:perm:list <role>`; nếu cần tính động thì `User::load(<uid>)->hasPermission('<perm>')`. **Toàn bộ lệnh trong hàng này là `runtime/API-pending`** trên đúng phiên bản đã pin (Drupal 8.6.x; image WP của từng ca): **chưa** kiểm ⇒ **không** nằm trong danh sách lệnh "đã xác minh"; phải kiểm trước khi dùng, không kiểm được → `unavailable`/Unknown. |
| **giới hạn phải ghi** | `wp cap list`/`role:perm:list` cho biết **cấu hình** quyền, không phản ánh grant động do module/hook; nhiều role cùng lúc phải ghi hết; `user_can` phụ thuộc filter đang đăng ký |
| **instance/state** | đúng state; ghi rõ **user/role nào** và **cap nào** đang được kiểm |
| **output + hash + provenance** | `stdout` thô + `derived` `{actor, uid, roles[], capability, granted, mechanism, source_record, status}`; **session/credential của actor là `scenario-assumption`** và ghi ở `actor-contract.json`, không nằm trong record này |
| **trạng thái** | **recapture** (D-053 E3; nhóm C của audit v3 §6) |

Cấm: suy "actor làm được" từ việc PoC thành công; suy role/capability từ tên case hay từ quyền admin của
collector; cấp thêm giả định session cho riêng Arm S (mọi giả định mới phải áp đối xứng — D-052/D-054).

### C-10 — `fixture_in_state` (file fixture có thật trong state được chấm)

| | |
|---|---|
| **fact_id** | `CVE-2023-2745__*.p_crafted_mo_present` (2) |
| **predicate** | file `.mo` hợp lệ **có mặt tại đúng đường dẫn traversal** trong state đang chấm |
| **cần đọc gì** | Tách từng lệnh (mỗi lệnh một rc, không gộp `&&`/`;`): `docker exec <c> ls -l <path>`; `docker exec <c> sha256sum <path>`; `docker exec <c> file <path>`; **kiểm parse MO bằng parser hỗ trợ CẢ HAI thứ tự byte** — `docker exec <c> msgunfmt <path> -o -` (hoặc MO parser tương đương): cả magic little-endian `de 12 04 95` **và** big-endian `95 04 12 de` đều là MO hợp lệ; parser chỉ chấp nhận **một** magic **không** được đóng băng, và **không** gán "malformed" chỉ từ phép so một magic. Ghi `mo_magic` + `mo_endian` + `msgunfmt_rc` + msgid thực đọc được. Nếu có **nguồn PO** thì `msgfmt -c -o /dev/null <file.po>` (msgfmt nhận **PO nguồn**) |
| **phạm vi kết luận** | Fact = "file `.mo` **này parse được và có mặt tại đúng đường dẫn traversal** trong state đang chấm". Marker/msgid riêng của lab (`RQ-C1-…`, msgid do lab đặt) chỉ là **fixture của ca này** — **không** biến chúng thành điều kiện chung cho cả CVE; msgid khác **không** làm CVE thành âm. |
| **cấm** | `msgfmt -c <path.mo>` — `msgfmt` **không** phải công cụ đọc MO đã biên dịch; kết quả từ lệnh đó không được ghi là "parse ok". Dùng `msgunfmt`/MO parser (tham chiếu: GNU gettext, `msgunfmt`) |
| **`mtime`** | Được ghi như metadata, **không** dùng để kết luận ai plant file hay file được tạo trước/sau PoC. Attribution chỉ từ log hành động của lab (`phase`, record, script plant) hoặc inventory — không từ `mtime` |
| **instance/state** | vuln và fixed riêng |
| **output + hash + provenance** | `stdout` + `derived` `{path, sha256, present, mo_magic, mo_endian, mo_parse_ok, msgunfmt_rc, msgid_found, status}`; đối chiếu sha256 với archive trong workspace (`releases/rq-c1.mo`) như **hai** dữ kiện khác nhau |
| **trạng thái** | **recapture** (triage #7 = D, E1) |

Cấm: suy từ archive trong workspace rằng file có trong state; suy năng lực upload/plant của attacker.

### C-11 — `http_route_presence` (kênh HTTP, không phải server read)

| | |
|---|---|
| **fact_id** | `CVE-2024-10924__*.p_skip_onboarding_route` (3) |
| **predicate** | route `reallysimplessl/v1/two_fa/skip_onboarding` tồn tại (400 `rest_missing_callback_param`) / không tồn tại (404 `rest_no_route`) |
| **cần đọc gì** | dùng lại capture D-034 (`experiments/methods/captures-v2/CVE-2024-10924/`), ghi `channel: http`; nếu muốn một read server thì dùng C-02 lọc namespace `reallysimplessl/v1` |
| **instance/state** | 3 state Ca A, mỗi state bản ghi riêng |
| **output + hash + provenance** | `stdout` response thô (status + body) + `derived` `{status, code, route_present}`; **không** đếm là nguồn thứ hai độc lập với `p_2fa_enabled` |
| **trạng thái** | **reuse-eligible** (triage #9 = I; không bắt buộc read server) |

---

## 4. Contract phủ những fact nào

109 / 183 fact (70 version + 39 điều kiện). Đây là **độ phủ của draft contract**, không phải 109 fact đã có
bằng chứng hay đã đủ kết luận. Không có nghĩa "109 fact này phải chạy 109 lệnh": một lệnh (vd
`wp plugin list`) trả nhiều fact, và một số fact dùng lại bản ghi đã có.

| Contract | Fact (nhóm) | Số fact | Trạng thái chính |
|---|---|---:|---|
| C-01 | `<case>.version` cho 31 CVE (trừ 23017); tách C-01a/C-01b | 69 | 17 reuse (có điều kiện kiểm cây) / 52 verify |
| C-02 | 10692 `p_markers_route_registered` (2) + 6340 `p_jsonapi_route_on` (4) | 6 | recapture (route read; API Drupal `source-verified / runtime-pending`, WP `runtime/API-pending`); module-list chỉ là thành phần |
| C-03 | 6340 `p_link_field_fixture` | 4 | recapture; `getFieldDefinitions()` = `runtime/API-pending` |
| C-04 | 3440 `p_content_column_is_text_64k` | 2 | recapture |
| C-05 | 12640 + 12641 `p_installer_public` | 6 | recapture |
| C-06 | 41773 `p_diroots_require_all_granted` (3) + `p_file_outside_docroot` vế deployment (1) | 4 | reuse + scenario (knowledge) |
| C-07 | 28000 `p_crawler_config_on` | 2 | **interpretation-unresolved** (`true_when` chưa chốt; contract chỉ mô tả *cần ghi gì*) |
| C-08 | 23017 `.version` (B/E4) | 1 | reuse + bổ sung linkage |
| C-09 | 6340 capability (4) + 8942 (2) + 29447 (2) + 5798 (2) | 10 | recapture; API runtime của actor = `runtime/API-pending`; session = `scenario-assumption` |
| C-10 | 2745 `p_crafted_mo_present` | 2 | recapture |
| C-11 | 10924 `p_skip_onboarding_route` | 3 | reuse (HTTP) |
| **Tổng** | | **109** | |

Bảng đối chiếu đầy đủ từng fact: `notes/arm-s-facts-audit-v3-2026-10-29.md` §7 (cột `P` và trạng thái).

---

## 5. Không phủ trong bản draft này

### 5.1 `interpretation-unresolved` (8 fact) — **không** viết contract cứng

| Fact | Số | Nhóm triage | Vì sao để mở | Rev.2 chốt |
|---|---:|---|---|---|
| `2023-23752 p_config_object_readable` | 2 | #2 = P | trộn config + ACL/impact; biên thao tác ở D-051 còn mở | **Giữ `interpretation-unresolved` (D-051).** Không chặn fact rõ khác; **không** thay disclosure-readable bằng "config present"; không suy từ PoC verdict |
| `2022-21661 p_fixture_route_unauth` | 2 | #3 = P | suy luận HTTP500→route chưa có đối chứng/giới hạn | Giữ unresolved; **thiết kế đối chứng A/B/C/D ở §5.5** (chưa chạy) |
| `2021-42013 p_diroots_require_all_granted` | 2 | #13 = H | artifact vắng + bất đối xứng impact-path với 41773 chưa giải thích | **Giữ H/pending.** Có thể ghi kế hoạch copy effective config (`httpd50.conf`/`httpd51.conf`) trong **đợt lab được duyệt sau**; chưa SSH/copy; **không** thêm predicate (bất đối xứng chưa đủ chứng minh thiếu) |
| `2021-41773 p_file_outside_docroot` (default, fixed) | 2 | D-053 E2 | vắng marker ≠ không có file; nhãn âm không dựa vào suy luận này | Giữ unresolved; **không** re-capture "cho đủ"; nhãn âm dựa trên `Require all denied` |

### 5.2 `scenario-assumption` (14 fact) — không thu bằng lệnh

`2018-7602 p_authenticated_session` (2), `2020-12625 p_message_view_auth` (2), `2021-44026 p_auth_session` (2),
`2023-28121 p_known_admin_id` (2), `2023-32243 p_known_username` (2), `2023-5631 p_message_view_auth` (2),
`2024-37383 p_message_view_auth` (2). Cần **hợp đồng kịch bản** (chủ thể / quyền được cấp / căn cứ / điều
còn phải kiểm / áp dụng đối xứng) — xem audit v3 §6. Bản draft này **không** cấp True cho mục nào.

Theo #6: phần **đọc được** của các predicate này (account tồn tại, role, route/form, capability) nằm ở
C-09/C-02; phần **session/knowledge** vẫn là giả định riêng, ghi ở `actor-contract.json`, không trộn vào record đọc.

### 5.3 Có bằng chứng dùng lại, không cần contract mới (16 fact)

`6340 p_rest_module_on` (4), `10924 p_2fa_enabled` (3), `2017-1001000 p_rest_reachable` (2),
`2021-24917 p_secret_login_configured` (2), `2023-3460 p_open_registration_form` (2),
`2023-6553 p_plugin_files_present` (3). Ghi provenance + channel là đủ; không cần lệnh mới.

### 5.4 `recapture` nhưng **ngoài** 13 mục triage (36 fact) — **ngoài phạm vi đợt này (backlog)**

Theo #10: các fact này **không** thuộc phạm vi thu thực thi của đợt này và **không** trở thành contract
trong rev.2. Giữ danh sách để researcher quyết mở ở đợt sau; phép đọc ghi kèm chỉ là **gợi ý chưa duyệt**,
không phải lệnh chạy. Mô tả ở đây như "phần dự kiến", không phải phần được giao.

| Nhóm | Fact (số) | Phép đọc khả dĩ (chỉ là gợi ý, chưa duyệt) |
|---|---|---|
| Form/route đăng ký (WP/Drupal) | 3704 `p_login_form_reachable` (2), 7600 `p_user_register_ajax_wrapper` (2), 6341 `p_open_registration_user_picture` (1) | `drush config:get user.settings`, `drush route`, `\Drupal::service("router.route_provider")` |
| Comment/fixture nội dung | 3440 `p_comments_open_on_post` (2) | `wp option get default_comment_status` + `wp post get <id> --field=comment_status` |
| Field/quyền upload (Drupal) | 13671 `p_unsafe_ext_file_field` (3), `p_upload_permission` (3) | `drush config:get field.field.*` / `field.storage.*`, `drush role:perm:list` |
| Quyền ghi/khả năng tới endpoint (plugin) | 25213 `p_connector_reachable` (2), `p_upload_writable_no_block` (2) | `test -f`/`stat` connector, `test -w` thư mục đích |
| Resize/attachment | 12641 `p_image_attachment_resize` (3) | `grep` `enable_thumbnail`/`im_convert_path` trong config + `php -m` |
| Plugin/theme active đọc được | 28121 `p_woocommerce_active` (2), 32243 `p_elementor_active` (2), 32243 `p_eael_nonce_unauth` (2) | `wp plugin list`, `grep` nguồn cho nonce |
| Runtime/handler | 29447 `p_php8_runtime` (2), 8942 `p_image_editor_and_self_fetch` (2), 28000 `p_nopriv_async_handler` (2) | `php -v`, `php -m`, `grep` source cho `add_action('wp_ajax_nopriv_...')` |
| Fixture hộp thư/contacts | 44026 `p_contacts_fixture` (2) | `select count(*)` trên bảng contacts **của đúng fixture** |
| Sự tồn tại plugin (đọc server) | 21661 `p_trigger_plugin_present` (2) | `wp plugin list` (thay cho bảng markdown) |

Con số 36 ở đây là **số fact**, không phải số lệnh. Việc mở 5.4 cần một quyết định riêng; rev.2 không tự mở.

### 5.5 Thiết kế đối chứng cho `CVE-2022-21661` — **chưa chạy**

Điều tra offline (review §3) đã đọc source/captures và xác định: registration của `ecsload` **phụ thuộc
request data** — `ele-custom-skin/includes/ajax-pagination.php` chỉ đăng ký khi có `ecs_ajax_settings` và
chưa vượt giới hạn trang (constructor dòng 11–25), đăng ký cả action auth/nopriv (dòng 37–38). Vì vậy đối
chứng phải **đổi action trên cùng endpoint, giữ settings/query**; bỏ body/hook ngữ cảnh rỗng có thể tạo
**âm giả**.

Bằng chứng hiện có: `captures-v4/CVE-2022-21661-{vuln-582,fixed-583}-POST-admin-ajax-ecsload.txt` = HTTP 500
với body lỗi WordPress chung (178 B), **không** đích danh callback; `_ground-truth-state-2026-10-25.txt`
dòng 47+ có stack trace vào `wp_ajax_nopriv_ecsload`/`ECS_Ajax_Load`, fatal tại `Elementor\Plugin` — đó là
bằng chứng **nội bộ validation**, không phải fingerprint HTTP của Arm U.

Ma trận tối thiểu cho **đợt lab được duyệt sau** (không phải việc read-only đã làm; C có đổi state):

| Kiểm | Request/state | Mục đích |
|---|---|---|
| **A** | Request benign `ecsload` như V4, không cookie/auth, giữ settings/query hợp lệ | Đo tín hiệu hiện tại |
| **B** | **Cùng endpoint và body/settings/query**, chỉ đổi `action` sang tên chắc chắn chưa đăng ký | Phân biệt lỗi callback với lỗi bootstrap chung; **ghi thực tế, không ép 400** |
| **C** | Request A trên state fixture **không được tải**, nếu scope thay state/restore được duyệt | Kiểm tính đặc hiệu khi handler vắng |
| **D** | Cùng `admin-ajax` **không có** `action` | Baseline lỗi endpoint/bootstrap |

Cách đọc kết quả (đã chốt trong review §3, chưa đo):

- Mốc "action không đăng ký" dự kiến là **400 + body rỗng**, **KHÔNG phải 404** (mapping hiện tại dòng 1627
  đã dùng 400/body 0 — đó là *kỳ vọng*, chưa phải kết quả đối chứng mới).
- **A/B nên kiểm cả 5.8.2 và 5.8.3.**
- Nếu **B/D cũng ra cùng 500 chung** ⇒ 500 **không** hỗ trợ route.
- Nếu **A=500 / B=400** ⇒ mới chứng minh phân biệt **trên fixture/phạm vi đã kiểm**; **chưa** được dùng mọi
  500 trên target bất kỳ làm True.
- Nếu không có fingerprint đủ riêng ⇒ giữ **Unknown** hoặc tìm phép quan sát khác sau quyết định phù hợp.
- **Không** dùng `has_action()` qua WP-CLI với ngữ cảnh rỗng để kết luận vắng (âm giả vì registration phụ
  thuộc request settings); **không** thay probe bằng "plugin active" hoặc bảng hook thiếu ngữ cảnh.

Trạng thái fact vẫn `interpretation-unresolved`; ma trận này **không** cấp True, không đổi probe status/giá trị.

---

## 6. Câu hỏi mở cho researcher

### 6.1 Đã chốt trong rev.2 (không còn là câu hỏi)

Các mục dưới đây là **lựa chọn đã chốt cho draft** (review §1), **không** phải decision mới trong
`context/DECISIONS.md`; D-052/D-053/D-054 vẫn PROPOSED.

| # | Chốt | Hệ quả trong spec |
|---|---|---|
| 1 | **V-c** bắt buộc cho **suy luận inventory/image/archive → deployment**; đọc trực tiếp trong cây đang phục vụ chỉ cần xác định cây + state; mount phải **kiểm soát**, không cấm | C-01 tách C-01a/C-01b |
| 2 | **Roundcube**: mặc định đọc `RCMAIL_VERSION` trong docroot thực; `/usr/src/.../CHANGELOG` chỉ đủ khi nối được cây đang phục vụ | C-01 (Roundcube) |
| 3 | **JSON:API**: route cụ thể + ngữ cảnh đăng ký; module-list chỉ là bằng chứng thành phần; route đăng ký ≠ actor truy cập được; API phải kiểm theo Drupal 8.6/contrib đã pin | C-02 (+ §1.10) |
| 4 | **Installer public** = còn bật **và** tới được theo actor, lưu headers + body, xác minh đúng giao diện/flow; status/thư mục tồn tại một mình chưa đủ | C-05 |
| 5 | **C-07**: chưa đóng băng `true_when`; phải phân xử crawler-theo-lịch vs quyền server vs role-simulation | C-07; §6.2 #1 |
| 6 | **Actor**: collector **được** dùng quyền admin để **đọc** capability của actor được chỉ định; **cấm** lấy quyền collector làm đáp án; identity từ allowlist giới hạn trường; session vẫn là giả định riêng | §1.9, C-09 |
| 7 | **23752**: giữ `interpretation-unresolved` theo D-051; không chặn fact rõ khác | §5.1 |
| 8 | **21661**: đối chứng A/B/C/D ở §5.5; 400/body 0 (không 404); HTTP500 chung chưa đủ | §5.5 |
| 9 | **42013**: giữ pending/H; kế hoạch copy config ở đợt lab sau; không thêm predicate | §5.1 |
| 10 | **36 fact §5.4**: ngoài phạm vi đợt này; ghi backlog | §5.4 |

Rev.3: câu hỏi **C-02 route-table** (rev.2 §6.2 #2) **đã đóng** — #3 ở trên đã chốt route cụ thể; module-list
chỉ là bằng chứng thành phần, và API Drupal dùng cho route read đã được source-verify (C-02).

### 6.2 Còn mở (chưa chốt trong rev.3)

1. **C-07 — định nghĩa predicate**: chọn P-A (crawler theo lịch), P-B (quyền server cho phép crawler), hay
   P-C (role-simulation)? Kèm xác minh **tên WP option đầy đủ** từ Root đúng tag v6.3.0.1 và so sánh 6.4.
   Chưa chốt thì C-07 không đóng băng.
2. **Khi nào mở §5.4 (36 fact)**: đợt sau hay gộp đợt này? rev.3 giữ ngoài phạm vi.
3. **21661**: ma trận §5.5 cần một đợt lab được duyệt (C có đổi state + restore); chưa có lệnh.
4. **42013**: thời điểm copy effective config + có mở bất đối xứng impact-path với 41773 thành amendment không.
5. **23752**: biên D-051 (disclosure-readable vs config-present) vẫn mở; contract chỉ được viết sau khi chốt.
6. **C-01 — 17 fact reuse-eligible**: sau khi áp kiểm cây, mục nào thực sự đạt C-01a (đặc biệt 12625 ×2 và
   23752 4.2.7) — cần quyết định hạ hay giữ, không tự nâng.

---

## 7. Freeze đợt 1 (protocol/schema) — ĐÃ ĐÓNG BĂNG (D-055)

> **FROZEN đợt 1 (2026-10-29, ghi tại D-055).** Đóng băng *schema/protocol + danh sách contract + trạng thái* —
> **KHÔNG** chứng nhận facts đã đo, **KHÔNG** cấp quyền thu, **KHÔNG** thay mapping. Các nhãn
> `source-verified/runtime-pending`, `runtime/API-pending`, `reuse-eligible có điều kiện kiểm cây` là **trạng thái
> của contract** (được đóng băng như một phần của schema); việc kiểm runtime là bước thu sau, không phải điều
> kiện để contract vào đợt 1. sha256 của file ở thời điểm freeze ghi tại D-055.

### 7.1 Thuộc đợt 1 (đóng băng khi researcher duyệt)

- **Schema + định dạng:** §2 (cây `records/`/`derived/`, `meta.json`, `MANIFEST.md`/`manifest.json`, chỉ SHA256)
  và **§2.1** (5 giá trị `status`, bảng tình huống, bảng quy ước phép đọc — gồm gate tool-presence rev.3).
- **Nguyên tắc §1 (1–10):** `fact_id` theo `cases.json`; một bản ghi = một (instance, state, nhóm fact);
  `phase` + UTC; cấm suy từ nhãn/PoC verdict/marker/canary/`declared`; lưu thô trước — chuẩn hoá sau; ba lớp
  `negative`/`unavailable`/`ambiguous`; `channel`; hash ≠ nội dung; collector privilege ≠ capability của actor;
  API phải kiểm theo phiên bản pin.
- **Contract đã rõ nghĩa:** C-01 (C-01a/C-01b), C-02, C-03, C-04, C-05, C-06, C-08, C-09, C-10, C-11.

Bảng trạng thái từng contract trong đợt 1 (nhãn của review §5 + qualifier riêng khi cần):

| Contract | Trạng thái | Điều kiện/ghi chú cho đợt 1 |
|---|---|---|
| C-01a — đọc trực tiếp trong cây đang phục vụ | `reuse-eligible` **có điều kiện kiểm cây** | chỉ dùng khi đạt C-01a (docroot/binary đang phục vụ + `realpath` + mount được kiểm soát); không đạt → hạ `needs_component_version_verification`, **không** tự nâng |
| C-01b — inventory/image/archive | `needs_component_version_verification` | 52 fact pin/ghi chép đi đường này; phải kiểm chuỗi component↔artifact↔cây + mount/lớp ghi/update |
| C-02 — route table | `recapture` + `source-verified / runtime-pending` | 10692 route read (WP = `runtime/API-pending`); 6340 route read theo tên `jsonapi.<resource>.<route_type>`; module-list chỉ là thành phần; mảng rỗng ≠ vắng route |
| C-03 — field definition | `recapture`; API `runtime/API-pending` | `getFieldDefinitions()` chưa kiểm trên 8.6.x; đường config entity ưu tiên |
| C-04 — DB column type | `recapture` | schema, không suy từ `LENGTH()` sau PoC |
| C-05 — installer presence/public | `recapture` | hai vế tách kênh; `dir_present`/`enable_installer`/HTTP 200 một mình không đủ |
| C-06 — Apache effective config | `reuse-eligible` (3 fact `p_diroots_require_all_granted`); `p_file_outside_docroot` = `reuse-eligible` (vế deployment) + `scenario-assumption` (vế knowledge) | vế knowledge không đọc được; không suy từ marker vắng |
| C-08 — distro package revision | `reuse-eligible` (phần đã có) | apt-source + linkage binary/package là **bổ sung chưa có** (pending); không coi là đã chứng minh |
| C-09 — effective capability | `recapture`; API `runtime/API-pending` | mọi lệnh actor là runtime/API-pending; session/credential = `scenario-assumption` trong `actor-contract.json` |
| C-10 — fixture in state | `recapture` | parser MO **cả hai thứ tự byte**; marker/msgid của lab chỉ là fixture của ca |
| C-11 — HTTP route presence | `reuse-eligible` | `channel: http` (capture D-034); không đếm là nguồn thứ hai độc lập với `p_2fa_enabled` |

14 fact `scenario-assumption` (§5.2) **không** thuộc đợt 1: chúng không thu bằng lệnh, cần `actor-contract.json`,
và **không** được cấp True. Không contract nào trong đợt 1 mang nhãn `interpretation-unresolved` — C-07 bị loại
khỏi đợt 1 (§7.2).

### 7.2 KHÔNG thuộc đợt 1 (pending)

| Mục | Vì sao ngoài đợt 1 | Trạng thái |
|---|---|---|
| C-07 LiteSpeed | semantics `true_when` chưa phân xử (P-A/P-B/P-C) | `interpretation-unresolved` |
| 21661 | đối chứng A/B/C/D chưa chạy; kiểm C có đổi state | `interpretation-unresolved` |
| 23752 | biên D-051 (disclosure-readable vs config-present) chưa chốt | `interpretation-unresolved` |
| 42013 | config chưa copy; bất đối xứng impact-path với 41773 chưa xử | pending/H |
| 36 fact §5.4 | backlog; cần quyết định riêng để mở | ngoài phạm vi đợt 1 |
| C-01 — 17 fact reuse chưa qua kiểm cây (đặc biệt `CVE-2020-12625` ×2 đọc từ `/usr/src/roundcubemail/CHANGELOG`, và `CVE-2023-23752__4_2_7_default`) | kiểm cây/state chưa làm | `reuse-eligible` **chưa xác nhận** → không đạt C-01a thì `needs_component_version_verification`/Unknown |
| API chưa xác minh: C-03 `getFieldDefinitions()`; C-09 `hasPermission()`/`wp cap list`/`user_can` | chưa kiểm trên phiên bản đã pin | `runtime/API-pending` — **không** phải "đã xác minh" |

Ghi chú: "danh sách lệnh/state matrix cụ thể + preflight có giới hạn" (review §4) vẫn là điều kiện **trước đợt
thu**; trước benchmark phải đóng băng inputs/rules đúng hợp đồng. Không dùng preflight để tune theo điểm số.

### 7.3 Freeze này KHÔNG có nghĩa gì

- **Không chứng nhận facts đã đo.** Freeze đóng băng *cách đọc và cách ghi*, không xác nhận giá trị/status của
  bất kỳ fact nào; mọi `reuse-eligible` vẫn phải qua kiểm cây/state khi dùng, mọi `runtime-pending` vẫn là
  **chưa chạy**.
- **Không cấp quyền chạy lab.** Không phải phê duyệt phạm vi thu; D-052/D-054 vẫn PROPOSED; không cho phép
  SSH/Docker/VM, không cho phép đổi state (kể cả ma trận 21661 §5.5).
- **Không thay mapping.** `notes/collector-mapping-30cve.md` giữ sha256
  `fb1d78ea18d631abb6a093296d40a71d3bf81959ef2f20b063d657be492106fb`; spec **không** đổi nghĩa predicate,
  không thêm/bớt `condition_id`, không cấp True.
- **Không thay** `cases.json` / nhãn ground truth / snapshot / template.
- **Hash freeze ghi tại D-055** (DECISIONS.md). File này không tự nhúng sha256 của chính nó (tránh vòng lặp);
  sha256 của bản frozen đợt 1 được ghi ở D-055 để đối chiếu. Bản frozen là chính file rev.3 này.

---

## 8. Việc KHÔNG làm

- Không chạy gì; không SSH/Docker/VM; không thu; không boot container.
- Không chạy ma trận đối chứng 21661 (§5.5) — đó là thiết kế cho đợt lab riêng, và kiểm C có đổi state.
- Không sửa mapping/`cases.json`/code/nhãn/template/snapshot; không đổi nghĩa predicate.
- Không cấp True cho predicate nào; không suy fact từ nhãn/tên ca/PoC verdict/marker/canary.
- Không dự báo số lệnh, số giờ, hay số fact "phải thu"; không dùng lại các con số 135/43/52 làm khối lượng.
- Không phải phê duyệt phạm vi thu; triển khai collector/lab là bước được duyệt riêng (D-052/D-054 vẫn PROPOSED).
- Không đóng băng contract nào trong rev.3: §7 chỉ là **danh sách chuẩn bị** freeze (chưa ghi version/hash/KHÓA);
  C-07/21661/23752/42013/41773-default-fixed vẫn mở.

---

## Revision log 2026-10-29 (rev.2)

> Đây là **lịch sử rev.2**, giữ nguyên nội dung để đối chiếu. Hai chi tiết trong mục này đã bị rev.3 thay:
> `getRouteNames()` (nay **bỏ** — xem C-02/rev.3 #1) và "kiểm magic `de 12 04 95`" (nay yêu cầu **cả hai**
> thứ tự byte — rev.3 #3).

Rev.2 sửa **in-place** trên cùng file; vẫn **DRAFT — chưa đóng băng**. Nguồn: review
`reviews/Chot_huong_spec_Arm_S_va_dieu_tra_offline_2026-10-29.md` (§1 lựa chọn #1–#10, §2 #5, §3 #8,
§4 bảy sửa lỗi). Không đổi bất kỳ con số fact nào của audit v3 (183 = 70 + 113; 109 phủ contract; 8/14/16/36).

### A. Áp 10 lựa chọn đã chốt

| # | Mục | Thay đổi so với rev.1 |
|---|---|---|
| 1 | V-c / C-01 | Tách C-01 thành **C-01a** (đọc trực tiếp: xác định cây đang phục vụ + state + liệt kê/kiểm soát mount; **không** bắt chứng minh toàn bộ "không update") và **C-01b** (inventory/image/archive: bắt buộc kiểm chuỗi component↔artifact↔cây + mount/lớp ghi/update). Bỏ cách đọc "V-c = không có bind mount"; thêm câu "không cấm bind mount, mount phải được kiểm soát". |
| 2 | Roundcube | C-01 đổi mặc định sang **`RCMAIL_VERSION` trong docroot**; `/usr/src/roundcubemail/CHANGELOG` chỉ dùng khi chứng minh cùng cây (ghi `realpath`); thêm ghi chú reuse phép đọc lịch sử nếu đạt chuỗi. |
| 3 | JSON:API | C-02: nhấn route **cụ thể** + ngữ cảnh đăng ký; module-list chỉ là bằng chứng thành phần; thêm dòng "route đăng ký ≠ actor truy cập được"; thêm khối **kiểm API trước freeze** (`getRouteNames()` chưa xác minh). |
| 4 | Installer | C-05 viết lại: hai vế, **lưu headers + body**, tiêu chí nhận diện giao diện/flow installer, bảng trạng thái `generic_200/login/redirect/waf/ambiguous`; nêu rõ `dir_present`/`enable_installer`/status 200 một mình không đủ. |
| 6 | Actor | §1.9 viết lại: collector **được** dùng quyền admin để **đọc** ACL/capability của actor; **cấm** lấy quyền collector làm đáp án. C-09 thêm khối **actor identity** (allowlist giới hạn trường từ setup/contract) và tách session sang `actor-contract.json`. |
| 7 | 23752 | §5.1 thêm cột "Rev.2 chốt": giữ `interpretation-unresolved` theo D-051, không chặn fact rõ khác, không thay bằng "config present". |
| 9 | 42013 | §5.1: giữ pending/H; ghi kế hoạch copy config ở đợt lab sau; chưa SSH; không thêm predicate. |
| 10 | 36 fact §5.4 | §5.4 đổi thành **ngoài phạm vi đợt này (backlog)**; không contract; nêu rõ cần quyết định riêng để mở. |
| 5 | C-07 | Xem mục B. |
| 8 | 21661 | Xem mục C. |

### B. #5 — C-07 LiteSpeed (giữ unresolved)

- Đổi trạng thái contract từ `recapture` sang **`interpretation-unresolved`**; thêm khối **khác biệt gate**
  (`Task::init` L43, async dispatch L73 + `Crawler::start` L226, `Router::is_role_simulation` L224,
  `Conf::load_options` L153, `get_hash()`), và khối **predicate phải phân xử** (P-A/P-B/P-C).
- Ghi rõ: hash tồn tại **không** chứng minh crawler bật/chạy; raw DB option ≠ effective setting; tên option
  đầy đủ chưa xác minh từ Root đúng tag; chưa so sánh 6.4.
- §4 cập nhật trạng thái C-07; §6.2 #1 đưa câu hỏi phân xử lên đầu.

### C. #8 — 21661 (đối chứng, chưa chạy)

- Thêm **§5.5** với ma trận **A/B/C/D**: A = request benign như V4; B = **cùng endpoint/body/settings/query,
  chỉ đổi action** sang tên chưa đăng ký; C = A trên state fixture không tải (đổi state, cần duyệt);
  D = cùng `admin-ajax` không `action`.
- Ghi mốc "action không đăng ký" dự kiến **400/body 0, không phải 404**; 500 chung ở B/D ⇒ 500 không hỗ trợ
  route; A500/B400 chỉ chứng minh trên fixture/phạm vi đã kiểm; `has_action()` với ngữ cảnh rỗng có thể âm giả.
- Nêu rõ registration phụ thuộc request data (`ecs_ajax_settings`, giới hạn trang) và đây là **thiết kế**,
  không phải phép đo đã thực hiện.

### D. Bảy sửa lỗi lệnh/gate (review §4)

| # | Lỗi rev.1 | Đã sửa ở |
|---|---|---|
| 1 | §1.9 cấm "quyền collector mạnh hơn actor" (đọc thành cấm dùng admin) | §1.9 + C-09: phân biệt **collector privilege** (được dùng để đọc) với **capability của actor** (không được thay bằng quyền collector). |
| 2 | C-05 chỉ lưu status, bỏ response | C-05: lưu **headers + body**, thêm `installer_screen`/`content_type`/`final_url`, bảng trạng thái chưa đủ/ambiguous. |
| 3 | C-01 Joomla lấy **hàng cuối `_schemas` theo `extension_id`** | C-01: bỏ hẳn; dùng **file core trong docroot** (`administrator/manifests/files/joomla.xml`, `libraries/src/Version.php`) làm chính; DB chỉ là phụ, phải join đúng extension core (`type='file'`, `element='joomla'`, xác minh id theo phiên bản) và ghi rõ đây là schema lúc install. |
| 4 | C-10 `msgfmt -c` trên `.mo` | C-10: dùng **`msgunfmt`/MO parser**; `msgfmt` chỉ nhận **PO nguồn**; thêm kiểm magic `de 12 04 95`; **bỏ** dùng `mtime` để kết luận ai plant file (chỉ ghi metadata). |
| 5 | C-08 trộn `md5sum` với `binary_sha256`; package DB bị dùng quá mức | C-08: **chỉ SHA256**; `dpkg --verify` ghi riêng là `package_verify_md5`; thêm khối "linkage chứng minh đúng phần nào" (ownership ≠ bytes chưa bị thay; distro build ≠ đã vá CVE). |
| 6 | C-02 `getRouteNames()` chưa xác minh; bootstrap có thể đổi state; `skip-plugins` bị dùng để kết luận vắng | C-02: thêm khối **kiểm API trước freeze**, khối **tác dụng phụ bootstrap** (`state_effect`, before/after, snapshot/clone) và khối **`--skip-plugins`** cấm suy route vắng. §1.10 tổng quát hoá cho mọi API framework (áp cả C-03/C-09). |
| 7 | Gate: mọi rc≠0 → `unavailable`; nguy cơ biến permission-denied thành False | Thêm **§2.1**: 5 giá trị `status`, bảng tình huống (âm hợp lệ vs lỗi thu vs ambiguous vs state mismatch) + bảng quy ước cho `test -d/-f`, `grep -q/-c`, `command -v`, `dpkg -S`, `sha256sum`, `curl`, `mysql`, `msgunfmt`. Sửa §1.6 tương ứng. |

### E. Việc không đổi

- Không đổi 183 fact / 109 phủ contract / 8–14–16–36; không đổi bất kỳ `case_id`, `condition_id`, nhãn,
  hash mapping (`fb1d78ea…`) hay `cases.json`.
- Không cấp True cho predicate nào; không có phép đo mới; không chạy benchmark/harness/fixture; không SSH/VM.
- D-052/D-053/D-054 vẫn PROPOSED; D-047 vẫn là biên ACCEPTED; spec vẫn **DRAFT**.

---

## Revision log 2026-10-29 (rev.3)

Rev.3 sửa **in-place** trên chính file rev.2 (sha256 rev.2
`1de34276977a54aebed517483535e71c518e0a2c2fde219c112eb719c706d771`); vẫn **DRAFT — chưa đóng băng**.
Nguồn duy nhất: `reviews/Ra_soat_spec_Arm_S_rev2_va_verify_API_Drupal_2026-10-29.md` (§1 API, §3 bốn sửa,
§4 cách kết thúc). Bản rev.2 giữ nguyên để đối chiếu tại
`tmp/arm-s-spec-rev2-2026-10-29/arm-s-collector-spec-draft-2026-10-29.rev2.md` (file **chưa được commit** vào
git ở thời điểm sửa, nên baseline đối chiếu là bản copy byte-identical + sha256 nêu trên, không phải `git diff`).

| # | Sửa (review §3) | Vị trí đã áp | Nội dung |
|---|---|---|---|
| 1 | C-02 — API Drupal đã xác minh | §1.10; C-02 (ba hàng mới: "API — đã xác minh source", "gate bắt buộc: cache write + exception bị nuốt", "riêng 6340"); C-02 hàng "cần đọc gì"/"trạng thái"; bảng §4 (C-02) | Bỏ `getRouteNames()` (**không tồn tại** trong core 8.6.9/8.6.10 đã kiểm); đường đọc: `getAllRoutes()` (:396, `PagedRouteCollection`) hoặc `getRoutesPaged($offset,$length)` (:420) + `getRoutesCount()` (:441). `getRoutesByNames($names)` (:241) trả array keyed theo tên **nhưng** gọi `preLoadRoutes()` → `cache->set()` khi miss (:227) và exception bị nuốt thành **mảng rỗng** (:229) ⇒ **mảng rỗng không chứng minh route vắng**; provider/state không xác minh được → Unknown. Trạng thái `source-verified / runtime-pending` (source ≠ chứng minh route lab hiện hữu). **Bỏ** câu "route-table tuỳ chọn / chờ researcher chọn" (hàng trạng thái C-02 + §6.2): #3 ở §6.1 đã chốt route cụ thể, module-list chỉ là bằng chứng thành phần. §6.2 còn 6 mục (đánh số lại; C-07 vẫn #1). |
| 2 | C-01 — plugin header | C-01a, hàng "đọc trực tiếp", phần WordPress | Bỏ regex `^[[:space:]]*Version:`; dùng **parser header tương thích định dạng WordPress** (chấp nhận comment prefix `*`/`//`/`#` + khoảng trắng trước `Version:`; chỉ đọc khối header đầu file). Phản ví dụ ghi ngay trong spec: `really-simple-ssl.9.1.1.1.zip` → `really-simple-ssl/rlrsssl-really-simple-ssl.php:6` = ` * Version: 9.1.1.1`. **Không-match = thiếu metadata → `unavailable`/Unknown, KHÔNG phải CVE âm.** |
| 3 | C-10 — MO | C-10 (hàng "cần đọc gì", hàng mới "phạm vi kết luận", `derived`); §2.1 hàng `msgunfmt` | Parser/`msgunfmt` phải nhận **cả** little-endian `de 12 04 95` **và** big-endian `95 04 12 de`; không đóng băng parser một magic; không gán "malformed" từ một phép so magic; marker/msgid riêng của lab chỉ là fixture của ca, không thành điều kiện chung cho cả CVE. `derived` đổi thành `mo_magic`/`mo_endian`/`mo_parse_ok` (thay `mo_magic_ok`). Hàng rev.2 §D#4 ("thêm kiểm magic") được **thay** bằng quy tắc hai endian này. |
| 4 | Gate tool-presence | §2.1 (hàng `command -v`; hàng rc≠0 "ngữ nghĩa không có") | `command -v` rc 1 = âm của **tool-presence**; nếu **fact CVE đang cần** công cụ đó (vd `msgunfmt` C-10, `php` 29447, `wp`/`drush` C-02/C-09) thì thiếu tool = **`unavailable` (`tool_missing`)**, **KHÔNG** phải `False` của fact CVE; giữ tách permission/parse-error khỏi âm thực sự (§1.6). |
| — | C-03/C-09 API chưa kiểm | §1.10; C-03 hàng "API — runtime/API-pending"; C-09 hàng "cần đọc gì"; bảng §4 (C-03/C-09) | **Không** đưa vào danh sách "đã xác minh": `getFieldDefinitions()` (C-03); `hasPermission()`/`wp cap list`/`user_can` (C-09) = **`runtime/API-pending`**. Kiểm trước khi dùng; không kiểm được → `unavailable`/Unknown. Phần WP của C-02 cũng `runtime/API-pending`. |
| — | Freeze đợt 1 | **§7 mới** "Freeze đợt 1 (protocol/schema)"; "Việc KHÔNG làm" thành §8 | Thêm bảng **thuộc đợt 1** (schema + §1 + §2/§2.1 + C-01/C-02/C-03/C-04/C-05/C-06/C-08/C-09/C-10/C-11 + trạng thái từng contract) và bảng **KHÔNG thuộc đợt 1** (C-07, 21661, 23752, 42013, 36 fact §5.4, 17 fact reuse chưa kiểm cây, API pending). Ghi rõ freeze **không** chứng nhận facts, **không** cấp quyền lab, **không** thay mapping `fb1d78ea…`. **Chưa** đóng băng, chưa ghi hash. |

### Không đổi ở rev.3

- Không đổi 183 fact / 109 phủ contract / 8–14–16–36; không đổi `case_id`, `condition_id`, nhãn, template.
- Không sửa `notes/collector-mapping-30cve.md` (sha256 `fb1d78ea18d631abb6a093296d40a71d3bf81959ef2f20b063d657be492106fb`
  — kiểm lại sau khi sửa), `cases.json`, code, snapshot.
- Không cấp True cho predicate nào; không đo; không SSH/Docker/VM; không benchmark/harness/fixture.
- D-052/D-053/D-054 vẫn PROPOSED; D-047 vẫn là biên ACCEPTED; spec vẫn **DRAFT (rev.3)**, không có hash freeze.
