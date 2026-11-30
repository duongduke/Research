# Recipe installer 12640 — bản **B** khả thi (v2, DRAFT chờ duyệt)

> **Trạng thái: DRAFT v2 — tài liệu chuẩn bị, CHỜ DUYỆT. KHÔNG phải lệnh chạy, KHÔNG phải phê duyệt thực thi.**
> Ngày: 29/10/2026. Người lập: engineer (Flash). Thay thế DRAFT v1 cùng ngày
> (sha256 v1 lúc thay: `0f40ed6fb60a32e29f7b2b67ee8ecc7ae1ef98934d396875999ce889b36410a2`).
> Căn cứ: **D-058** (ACCEPTED — disposition thiết kế) và
> `reviews/Chot_hai_ke_hoach_Arm_S_va_thu_tu_trien_khai_2026-10-29.md` §1 điểm 1, §5 (sửa recipe), §21–27 (giới hạn).
>
> Lượt này **chỉ sửa tài liệu**. Không SSH, không Docker/VM, không tải gì, không chạy HTTP lab, không
> collector/benchmark, không sửa mapping / `cases.json` / code / nhãn / template / spec D-055. Không chép
> file nguồn vào workspace. Mọi lệnh dưới đây là **lệnh dự kiến**, chỉ chạy sau khi được duyệt riêng.

---

> **Phê duyệt có giới hạn 29/10/2026 — D-060:** trước khi giao lab áp `reviews/Phe_duyet_C05_v2_va_uu_tien_ma_tran_thu_Arm_S_2026-10-29.md`. Duyệt hai fixture C-05 B v2, source fetch/reverify và prep riêng; không benchmark/GT transfer. Phụ lục chốt B0 installer-only, phân loại lỗi tool, hash config, anonymous-volume cleanup và neo D-059. Các mục chờ duyệt nguồn/state thường lệ dưới đây được giải quyết trong đúng phạm vi phụ lục; không chạy nguyên ví dụ cũ khi mâu thuẫn.

## R. Revision log v1 → v2 (theo review §5)

| # | Nhóm sửa (review §5) | v1 (DRAFT) | v2 (bản B khả thi) | Nơi áp |
|---|---|---|---|---|
| R1 | **State (review §1 điểm 1)** | Ba phương án A/B/C còn mở; B chỉ là "đề xuất"; cấu hình còn `plugins` traversal như fixture lịch sử | **Chốt B**: config lành tính có sẵn + `enable_installer=true`; khai báo fixture **v2**; bỏ `plugins` traversal và mọi file/marker/PoC khỏi cấu hình; chỉ GET UI bước 1–2; **không** DB/step3/POST, **không** thêm A/C | §3.3, §4.1–4.2 |
| R2 | **Network (bullet 1)** | `--network <none|default>` chưa chọn; `none` dùng chung cho cả app phục vụ host port | Bỏ hoàn toàn `<none|default>`. **Bridge riêng theo run** cho app + publish host loopback, có kiểm đường HTTP. `none` **chỉ** cho helper copy-tree (loopback trong container, không publish). Kiểm không truy cập DB/mạng gốc | §3.2, §3.5 |
| R3 | **Khởi động (bullet 2)** | App dựa vào entrypoint "sẽ bỏ qua" vì đã có `index.php` + config; helper không nêu override entrypoint | Helper: `--entrypoint` override tường minh, `--network none`, chỉ ghi vào bind mount đích. App: `--entrypoint apache2-foreground` (delta khai báo) + kiểm **không** tự sinh config / datastore / init DB / chạy `initdb.sh` | §3.2, §3.4, §3.5 |
| R4 | **Cleanup (bullet 3)** | `rm -rf /tmp/rc12640*` (wildcard) + "số container trở lại như cũ" | Bỏ wildcard. `RUN_ROOT` tuyệt đối theo `run_id`, tên container/network theo `run_id`, **label ownership**, kiểm ownership trước khi xoá, `rmdir` chỉ khi rỗng. "Số container như cũ" chỉ là kiểm phụ, không thay kiểm đúng resource gốc | §3.8 |
| R5 | **Version read CORE (bullet 4)** | Version lấy theo preflight/`RCMAIL_VERSION` chung chung; pin image được coi là đủ ngữ cảnh | Đọc version **trong cây đang phục vụ** (`/var/www/html`) cho **cả hai** clone; pin image **không** thay version read; đối chiếu CHANGELOG cùng cây; xác thực lại archive bytes/hash/chữ ký **khi tải** và lưu output gốc | §1.5, §3.6, §3.7 |
| R6 | **Transport (bullet 5)** | Ghi chú "tự resolve Location" nhưng chưa có luật hop/timeout/budget; bước 3 còn "(tuỳ chọn)" | Luật per-hop: kiểm Location/origin **trước** request kế; timeout + request budget lấy từ contract; kiểm offline URL/origin trước thu rộng. **Đóng** `_getconfig`/`_mergeconfig`/step3/UI submit | §3.7, §5 |
| R7 | **Redirect (D-058 điểm 3)** | Chưa có luật; spec §2.1 không có hàng tương ứng | Ghi yêu cầu: 3xx hợp lệ + Location ngoài origin → **dừng**, `ambiguous` + `status_reason=redirect_outside_origin`, **không** False; lỗi tool/kết nối/timeout vẫn `unavailable`; dùng status có sẵn, **không thêm enum** | §5 |
| R8 | **Giới hạn GT (review §21–27)** | Chỉ nói chung "chưa phải phép thử runtime" | Ghi rõ: clone không-DB chỉ đủ kiểm C-05 UI theo source; **chưa** chứng minh app/login/đường tác động lịch sử; **không kế thừa GT** chỉ vì build + predicate khớp B∧P; fixture/state v2 liên kết ca lịch sử nhưng dữ liệu mới **không** tự điền input ca cũ | §4.3, §4.4 |

Không có thay đổi nào ngoài note này. Biến đổi bất biến: xem §8.

---

## 0. Kết luận ngắn (v2)

1. **Nguồn installer đúng release tồn tại và xác thực được** (đọc source + hash/signature đã làm ở v1):
   `roundcubemail-1.4.3-complete.tar.gz` / `-1.4.4-complete.tar.gz`, SHA256 + GPG **Good signature**,
   `installer/*` khớp **git blob SHA-1** với cây tag `1.4.3`/`1.4.4`. **Nhưng** lần xác thực đó chạy trong
   `/tmp/opencode/rc-verify/` ngoài workspace ⇒ **không** được dùng làm bằng chứng của đợt thực thi;
   phải tải lại và lưu output gốc trong `RUN_ROOT` (§1.5, §3.3).
2. **Workspace không có archive Roundcube nào** (chỉ WordPress/Drupal/Joomla/bb/OpenSSL-OpenSSH; VM cũng
   không theo `prep/P-B/BLOCKER.md`). ⇒ Nếu duyệt, tải mới đúng hai complete tarball trong đợt thực thi.
3. **Installer không cần DB để hiện UI bước 1–2** (kết luận **đọc source**; phép thử runtime tương ứng là
   GET có kiểm soát ở §3.7). DB chỉ xuất hiện ở bước 3 (`test.php`) — **ngoài phạm vi v2**.
4. **Bẫy "200 ≠ installer public"**: `rcmail_install::create_config()` **luôn** ghi
   `enable_installer = false`; `config/defaults.inc.php` mặc định `false`. Trạng thái hậu-ghi trả 200 với
   *"The installer is disabled!"* ⇒ **ambiguous/negative**, không phải public. Vì thế v2 dùng **B**:
   config có sẵn + `enable_installer=true` **khai báo là deployment delta**, không giả vờ installer sinh ra.
5. **Bằng chứng 12640 cũ là mô phỏng** ⇒ thêm installer thật = **deployment khác**. Fixture/state v2 phải
   liên kết ca lịch sử nhưng **không** kế thừa GT (§4.3).
6. Bất biến đã kiểm lại **trong lượt sửa này**: mapping `fb1d78ea…`, `cases.json` `758324e7…`, spec D-055
   `de3ff7e5…` — **không đổi** (§8).

---

## 1. Nguồn installer đúng release (A) — giữ nguyên, bổ sung yêu cầu tái xác thực

### 1.1. Ứng viên nguồn và cách xác thực

| # | Artifact | URL | Bytes | SHA256 |
|---|---|---|---|---:|---|
| S1 | Roundcube **1.4.3** complete | `https://github.com/roundcube/roundcubemail/releases/download/1.4.3/roundcubemail-1.4.3-complete.tar.gz` | 7 028 284 | `24f250289f961813a222d0cb8e1449dc95b0605334b2fd4d4468ecd96e4e54bf` |
| S2 | chữ ký của S1 | `…/1.4.3/roundcubemail-1.4.3-complete.tar.gz.asc` | 862 | (ASCII-armored) |
| S3 | Roundcube **1.4.3** (không vendor) | `…/1.4.3/roundcubemail-1.4.3.tar.gz` | 4 359 191 | `e04cc592025d90c4312deb0587c204a8aec13ac3f852ac8689d771655f78a1fe` |
| S4 | Roundcube **1.4.4** complete | `…/1.4.4/roundcubemail-1.4.4-complete.tar.gz` | 7 029 864 | `2b8923836a0f83f9806fffc6dfa245705968a0005deab66c1056570eae11c7d7` |
| S5 | chữ ký của S4 | `…/1.4.4/roundcubemail-1.4.4-complete.tar.gz.asc` | 862 | (ASCII-armored) |
| S6 | Roundcube **1.4.4** (không vendor) | `…/1.4.4/roundcubemail-1.4.4.tar.gz` | 4 361 607 | `c2f16ed6d76313551858c78a7e3e6df27801415b72810239f2bbd24a1a75908f` |

Chuỗi xác thực đã làm ở v1 (read-only, ngoài workspace — **chỉ là tham chiếu kỹ thuật, chưa phải
provenance của đợt thực thi**):

1. **SHA256** tính từ byte tải về. GitHub Releases **không** cung cấp digest trong API asset cho hai
   release này (`digest = null`) ⇒ SHA256 trên là *hash của lần tải 29/10/2026*, **không** phải hash do
   upstream công bố. Không được trích dẫn như "hash chính thức".
2. **GPG**: khoá `F3E4 C04B B3DB 5D42 15C4 5F7F 5AB2 BAA1 41C4 F7D5`, uid
   `Roundcube Developers <devs@roundcube.net>`; `gpg --verify` **Good signature** trên S1 và S4, subkey
   `8970E37A698AF775D87D590DC2946A9609CD56B4`, ngày ký 2020-02-20 (1.4.3) / 2020-04-30 (1.4.4).
   *Đây là xác thực chữ ký, không phải xác thực danh tính người ký ngoài luồng (uid chưa được chứng thực
   trong keyring tạm).* Giới hạn này phải giữ nguyên trong record.
3. **Khớp cây tag GitHub**: `git blob SHA-1` từng file `installer/*` trong tarball = `sha` của GitHub
   Contents API tại `ref=1.4.3`/`ref=1.4.4` — khớp 6/6 file.
4. File `installer/*` giống nhau giữa complete và không-vendor (cùng sha256); khác biệt chỉ ở `vendor/`,
   `composer.lock`, `UPGRADING`, `jsdeps.json`.

### 1.2. Inventory `installer/` (12 file, 80 643 byte)

| File | Bytes | SHA256 1.4.3 | SHA256 1.4.4 |
|---|---:|---|---|
| `installer/index.php` | 6 686 | `bae6022b887601f777e1afe7c0a6e6e4efcd355ad4efeab768683a57a436cf6c` | `92eab099bdac0f6820da85f1e2f6352a34456cd69ad909cda357e256d1a245bc` |
| `installer/check.php` | 9 122 | `5f774ad70614be9f26ce742bb0391b6772b81532d124feea1954335bdf8b5e75` | *(giống 1.4.3)* |
| `installer/config.php` | 23 585 | `48953f4105684fa1c168f2bd625092185da15254684d9fb2d1b71f511a218392` | *(giống 1.4.3)* |
| `installer/test.php` | 14 954 / 15 054 | `4b896c9df1c2613b742a19686c4384b59db37243c519968c2187b5ecb5bd245b` | `d803deb827f5364eee93bb724c94835d2dcb93d2846d37cdb1dcae81f530f1aa` |
| `installer/client.js` | 1 655 | `ca9d8f2365a061b6ef4428ab8f8832cf11b87b112e49a5e5a30b7f5752085454` | *(giống)* |
| `installer/styles.css` | 3 348 | `4d90c3977ca0ba6806940f3e14d567a8eb07845b320e7c0535704cea9e2b6700` | *(giống)* |
| `installer/images/add.png` | — | `7fae2cbe825c70319e0a65eb74e1207fb52f84b5fc71ae481ee4979b3c5df3b3` | *(giống)* |
| `installer/images/banner_gradient.gif` | — | `c8ddf74f76b76a69d8926dc6435e6f3220eefd921e78ecc987587fe60c387f5b` | *(giống)* |
| `installer/images/banner_schraffur.gif` | — | `92fc97ceb6d564e0f11435b7103469a80e8d9802f43cb0c784fecc9773b5f016` | *(giống)* |
| `installer/images/delete.png` | — | `c9afd2dc178fd043189d10dff8d7cbaba0a212ca1e344ce21fbfd31f7f9b928c` | *(giống)* |
| `installer/images/error.png` | — | `6d781a8d346a2886a8a551736b7728526fe76138613a34dce4c237ffe8406a70` | *(giống)* |
| `installer/images/roundcube_logo.png` | — | `ef542b38fd5786b11c24d045ece5e309a2080504e9962981d573cd38a388c6cd` | *(giống)* |

**Tree-hash** (`find . -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum` trong `installer/`):

| Release | tree-hash |
|---|---|
| 1.4.3 | `08d79bf3d919c1ed194e5a2b0209304d85255b264da9287e877a9cade0cfa1e7` |
| 1.4.4 | `68096863f4b39e3965991a4408a1f65adc7dd90bebbdcd06d511e6e4a082ca9f` |

Khác 1.4.3 → 1.4.4 (đã `diff`): `index.php` chỉ đổi banner version; `test.php` chỉ đổi transaction
SQLite. **Không** đổi `check.php`, `config.php`, `client.js`, `styles.css`, `images/`. CVE nằm ở
`program/lib/Roundcube/rcube_plugin_api.php`, **không** ở `installer/`.

### 1.3. Archive có sẵn trong workspace?

**Không.** `find` chỉ thấy `experiments/pilot-3cve/scripts/30-roundcube-verify.sh`; 20 archive còn lại
là WordPress/Drupal/Joomla/bb/OpenSSL-OpenSSH; `prep/P-B/BLOCKER.md` ghi VM cũng không có (depth 5 + image).

### 1.4. Đối chiếu image `b4-rc-1443` / `b4-rc-1444`

Từ `roundcube/roundcubemail-docker` tag `1.4.3`/`1.4.4`, `apache/Dockerfile`:

- image tải đúng complete tarball từ GitHub Releases, `gpg --verify`, giải nén `/usr/src/`, `mv` thành
  `/usr/src/roundcubemail`;
- sau đó **`rm -rf /usr/src/roundcubemail/installer`** ⇒ nguyên nhân gốc của việc preflight không thấy
  `installer` (không phải lỗi ca);
- `docker-entrypoint.sh` copy cây sang `$PWD` (`/var/www/html`, một `VOLUME`) **chỉ khi** thiếu
  `index.php`/`bin/installto.sh`, rồi **tự sinh** `config/config.inc.php` (`db_dsnw`, `default_host`,
  `smtp_*`, `des_key`, `temp_dir`, **`plugins`**, `log_driver`, `skin`) và chạy `bin/initdb.sh` nếu DSN
  không phải sqlite.

Digest Docker Hub (29/10/2026): `1.4.3-apache` → `sha256:0ee2f1b7a008b719…78628c`;
`1.4.4-apache` → `sha256:de8facfa45587614…357cc` — trùng digest preflight đã ghi.

| Câu hỏi | Trả lời | Căn cứ |
|---|---|---|
| Installer có trong image? | **Không**, do build xoá | `apache/Dockerfile`, `rm -rf /usr/src/roundcube/installer` |
| Dist trong image có phải "release khác"? | **Không** — cùng complete tarball, chỉ mất `installer/` | Dockerfile + `RCMAIL_VERSION` preflight |
| Cần bản "latest"/fixture UI? | **Không** — cấm; dùng đúng S1/S4 | review §5 |
| `.htaccess` chặn `installer/`? | Không; rewrite **loại trừ** `installer` (`^(?!installer|…)`) | `.htaccess` dòng 10–11 (1.4.3) |

### 1.5. Yêu cầu **tái xác thực khi tải** (mới — bullet 4)

Lần xác thực v1 chạy ở thư mục tạm **ngoài workspace** ⇒ không đủ làm provenance. Trong đợt thực thi
(§3.3) **bắt buộc**:

1. Tải S1/S2/S4/S5 vào `RUN_ROOT/src/` (đường dẫn tuyệt đối theo `run_id`), **không** vào workspace.
2. Chạy lại `sha256sum` và so **đúng** bảng §1.1; lưu **output gốc** (`sha256sum.txt`) + kích thước byte.
3. `gpg --verify` với **đúng fingerprint** `F3E4C04BB3DB5D4215C45F7F5AB2BAA141C4F7D5`; lưu **stderr gốc**
   của `gpg --verify` (gồm cả uid và tính "Good signature") + fingerprint thực tế của khoá đã import.
4. Ghi rõ trong record: SHA256 là hash lần tải, **không** phải digest upstream công bố; uid chưa được
   chứng thực ngoài luồng.
5. Lệch hash/chữ ký ⇒ **dừng**, `deployment-definition` = `state_mismatch`, không tiếp tục dựng cây.

---

## 2. Installer làm gì — có cần DB không (đọc source)

### 2.1. Luồng 3 bước

`installer/index.php` (1.4.3:43) `require INSTALL_PATH . 'program/include/iniset.php'` ⇒ cần **toàn bộ cây
app** (không thể chỉ copy `installer/` lên docroot trống). Sau đó:

- (1.4.3:49) `$RCI->load_config()` đọc **file** `config/defaults.inc.php`, `config/config.inc.php`
  qua `rcmail_install::load_config()` (`program/include/rcmail_install.php:96–123`); `configured = !empty($config)`.
- (1.4.3:117) cổng hiển thị: `if ($RCI->configured && !$RCI->getprop('enable_installer') && !$_SESSION['allowinstaller'])`
  → in `<h2 class="error">The installer is disabled!</h2>` (1.4.3:126) và `exit` (1.4.3:130). **Không**
  đổi status code (`header('HTTP/1.0 404 Not Found')` bị comment).
- (1.4.3:135–159) nếu không bị chặn: in `<h1>Roundcube Webmail Installer</h1>`, `<ol id="progress">` với
  3 mục `Check environment / Create config / Test config`, rồi `include $include_steps[$RCI->step]` →
  `./check.php|config.php|test.php` theo `?_step=1|2|3` (mặc định 1).
- Nếu `configured` và không có `_step` → `header("Location: ./?_step=1")` (1.4.3:84–86): **có 302** ở
  state đã-có-config. Đây chính là hop đầu của state **B**.

### 2.2. Bước nào chạm DB

| Bước | File | DB? | Bằng chứng (1.4.3) |
|---|---|---|---|
| 1 `?_step=1` — Check environment | `installer/check.php` | **Không** | `:25–38` danh sách extension; `:49–54` PEAR libs qua `vendor/`; `:114–117` `version_compare(PHP_VERSION, …)`; `:160–178` chỉ `extension_loaded($ext)` cho driver DB (**không mở kết nối**) |
| 2 `?_step=2` — Create config | `installer/config.php` | **Không** | form tĩnh; `:277–296` DSN được `rcube_db::parse_dsn($RCI->getprop('db_dsnw'))` để **điền form** (parse chuỗi, không connect); khi POST mới `create_config()`/`save_configfile()` |
| 3 `?_step=3` — Test config | `installer/test.php` | **Có** (nếu có DSN) | `:127–129` rồi `if ($RCI->configured)` → `rcube_db::factory(...)->db_connect('w')`; `init_db()`, `update_db()`, test IMAP/SMTP |

⇒ Để **hiện và quan sát UI bước 1–2** (đúng phần C-05 cần) **không cần DB**. Đây vẫn là **kết luận đọc
source**, chưa phải runtime; runtime tương ứng là GET có kiểm soát ở §3.7. **Bước 3 đóng** (§6).

### 2.3. "200 ≠ installer public" và ảnh hưởng session

- `config/defaults.inc.php:378` → `$config['enable_installer'] = false;`
- `rcmail_install::create_config()` (`rcmail_install.php:194–205`) → `if ($prop == 'enable_installer') { $value = false; }`
  — comment trong source: *"always disable installer"*.

⇒ Installer **tự tắt chính nó** sau khi ghi config. Trạng thái hậu-ghi: `installer/` vẫn tồn tại,
`GET /installer/` trả **200** nhưng body *"The installer is disabled!"* → `ambiguous`/`negative`, **không**
`public_confirmed`. Đây là false-positive nguy hiểm nhất của ca này; phải nằm trong `interpret.true_when`
của derived record.

Thêm chi tiết actor: `installer/config.php` đặt `$_SESSION['allowinstaller'] = true;` ngay khi vào bước 2, và
điều kiện `!$_SESSION['allowinstaller']` ở `index.php:117` chấp nhận cờ đó. Hệ quả vận hành:

- Mỗi lần đo unauth phải dùng **cookie jar mới**, không tái dùng session (§3.7).
- **Không** đo step 2 trước rồi đo lại `/installer/` bằng cùng jar: session đó có `allowinstaller=true` và
  có thể "mở" installer ở state mà lẽ ra phải disabled (false positive). Thứ tự đo không quan trọng miễn
  mỗi measurement có jar riêng; ghi rõ điều này trong `meta.json`.

---

## 3. Recipe **B** v2

Nguyên tắc: **2 app clone** (1.4.3, 1.4.4), **không DB**, không chạm `b4-*`, không POST, không PoC/CGI/planted
PHP/marker, **không** copy config gốc (chứa credential), **không** `plugins` traversal, thư mục ghi riêng,
publish loopback, bridge riêng theo run.

### 3.1. Gate

| Gate | Nội dung | Trạng thái |
|---|---|---|
| **G1 — source** | Tải mới S1/S2/S4/S5 trong đợt thực thi; tái xác thực SHA256 + GPG + so cây (§1.5); lưu output gốc | **cần duyệt** (tải) |
| **G2 — định nghĩa state** | **ĐÃ CHỐT B** (D-058): config lành tính có sẵn + `enable_installer=true`, fixture **v2** | **đã giải quyết** — không còn A/C trong lượt này |
| **G3 — DB** | Không DB cho bước 1–2 (đọc source §2.2); bước 3/POST **đóng** | **đã giải quyết trong phạm vi v2** |
| **G4 — hạ tầng** | port `127.0.0.1:8851` (1.4.3) / `8852` (1.4.4) trống; chỉ bind loopback; bridge riêng `rc12640-v2-<run_id>-app` | kiểm ở B0 |
| **G5 — phạm vi** | tối đa 2 container app + 1 helper `--rm`; không named volume; `RUN_ROOT` tuyệt đối theo `run_id` | theo D-058 |
| **G6 — transport** | Luật per-hop §5 đã cài **và** test offline trước; budget/timeout lấy từ contract mapping | **cần duyệt** trước thu |

### 3.2. Chuẩn bị cây (không mạng, không DB)

`RUN_ROOT=/tmp/rc12640-v2/<run_id>` — **không** dùng `/tmp/rc12640*`, không wildcard.

1. **Tải + xác thực** (§1.5) vào `$RUN_ROOT/src/`.
2. **Giải nén tham chiếu trên host**: kiểm danh sách/prefix archive trước, rồi `tar xf S1 --strip-components=1 -C "$RUN_ROOT/ref143"` (và S4 → `ref144`). Đây là cây chuẩn
   để đối chiếu, **không** phục vụ HTTP.
3. **Helper copy-tree (network `none`, entrypoint override tường minh)** — chỉ chạy một lần/ảnh, `--rm`:

```
docker run --rm --network none \
  --entrypoint /bin/sh \
  -v "$RUN_ROOT/tree143:/dst" \
  <image_digest_1.4.3> \
  -c 'tar cf - --one-file-system -C /usr/src/roundcubemail . | tar xf - -C /dst'
```

   - `--entrypoint /bin/sh` là **bắt buộc** (không để `docker-entrypoint.sh` chạy): nếu entrypoint chạy,
     nó có thể tự copy cây và **tự sinh config + initdb** (§1.4) — ngoài phạm vi.
   - `--network none` **chỉ** dùng ở đây: helper chỉ cần loopback trong container, **không** publish port.
     Không dùng `none` cho container app phục vụ host port (§3.5).
   - Record `docker image inspect --format '{{.Config.Entrypoint}} {{.Config.Cmd}}'` của ảnh (để chứng minh
     đã override cái gì), `--network none` và lệnh tar nguyên văn.
4. **Kiểm helper không tạo datastore/config**: sau khi helper xong, trên host:

```
test ! -e "$RUN_ROOT/tree143/config/config.inc.php"      # không có config tự sinh
find "$RUN_ROOT/tree143" -name '*.sqlite' -o -name '*.db' # rỗng
diff -r --exclude=installer "$RUN_ROOT/ref143" "$RUN_ROOT/tree143"   # phải rỗng
```

   `diff` khác ⇒ **dừng**, `state_mismatch` (image không cùng cây với release), không "sửa cho khớp".
   Lưu output `diff` gốc kể cả khi rỗng (`diff.txt` + rc).
5. **Thêm installer**: `cp -a "$RUN_ROOT/ref143/installer" "$RUN_ROOT/tree143/installer"`, rồi tính lại
   tree-hash và so §1.2. Ghi `state_effect: changed` (file list + hash từng file).
6. **Đặt fixture config B** (§3.3) vào `$RUN_ROOT/tree143/config/config.inc.php`. Ghi `state_effect: changed`
   + sha256 file. **Cấm** dùng lại `config.inc.php` của `b4-rc-1443`/`b4-rc-1444` (DSN thật).

### 3.3. Fixture config **B** (lành tính, khai báo delta)

Nguyên tắc: đủ để `configured = true` và installer **mở**, nhưng **không** chứa credential thật, **không**
trỏ tới DB nào, **không** có `plugins` traversal, **không** marker/PoC:

| Key | Giá trị v2 | Ghi chú |
|---|---|---|
| `enable_installer` | `true` | **delta khai báo** — installer không tự sinh giá trị này (§2.3) |
| `db_dsnw` | `mysql://rc_nodb:invalid@127.0.0.1:1/rc_nodb` | DSN **giả**, port đóng; bước 1–2 không connect. Ghi rõ "DSN giả, không trỏ DB nào" |
| `db_dsnr` | *(không đặt)* | tránh cấu hình đọc dư thừa |
| `default_host` | `localhost` | giá trị vô hại |
| `smtp_server` / `smtp_port` | `localhost` / `25` | không dùng ở bước 1–2 |
| `des_key` | chuỗi ngẫu nhiên **sinh theo run** | không phải credential hệ thống; ghi hash, không ghi giá trị vào báo cáo |
| `temp_dir` | `/tmp/rc-temp` (trong container) | tách khỏi docroot để cây không đổi |
| `log_dir` | `/tmp/rc-logs` (trong container) | tách khỏi docroot |
| `log_driver` | `file` | ghi vào `log_dir` ở trên |
| `skin` | `elastic` | mặc định của release |
| `plugins` | `array()` — **rỗng, khai báo tường minh** | **bỏ** mọi giá trị traversal/PoC cũ; không có plugin nào được nạp |
| `product_name` | *(mặc định)* | không đổi |

Quyền file để web process đọc được config; **không** xem permission này là bằng chứng không thể ghi. Kiểm hash config trước/sau và giữ giới hạn không POST:
`chown 33:33 config/config.inc.php`, `chmod 640`; tạo `/tmp/rc-temp`, `/tmp/rc-logs` owner 33 trong
container qua `--tmpfs` hoặc mount tmpfs (không named volume).

**Không** đặt bất kỳ file nào khác vào docroot ngoài `installer/` (từ tarball) và `config/config.inc.php`
(fixture). Đặc biệt: không `*.php` tự tạo, không marker, không file log/DB trong docroot.

### 3.4. Khởi động app (bridge riêng theo run, loopback publish)

```
docker network create --label rc12640.run=<run_id> rc12640-v2-<run_id>-app
docker run -d --name rc12640-v2-<run_id>-c143 \
  --label rc12640.run=<run_id> \
  --network rc12640-v2-<run_id>-app \
  -p 127.0.0.1:8851:80 \
  --entrypoint apache2-foreground \
  -v "$RUN_ROOT/tree143:/var/www/html" \
  <image_digest_1.4.3>
# tương tự: -c144, 8852, 1.4.4
```

- **Bridge riêng** (không `<none|default>`, không `--network host`): đúng yêu cầu review §5 bullet 1 —
  bridge hỗ trợ port publishing; `none` không phù hợp cho app phục vụ host port.
- `--entrypoint apache2-foreground`: bỏ qua `docker-entrypoint.sh` ⇒ **không** tự copy cây, **không** tự
  sinh `config.inc.php`, **không** `initdb.sh`, không cần `ROUNDCUBEMAIL_DB_*`, không `wait-for-it`.
  Đây là **deployment delta** khai báo, không phải entrypoint chuẩn của image.
- Chỉ **một** network/container; không `--cap-add`, không mount docker socket, không mount đường dẫn `b4-*`,
  không named volume.
- **Kiểm đường HTTP** (B0): từ host `curl -sS --max-time 10 -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8851/installer/?_step=1'` (không auto-follow, ghi vào budget)
  phải trả mã HTTP (kể cả 302/200), **không** connection refused; `ss -tlnp` phải thấy
  `127.0.0.1:8851`, **không** thấy `0.0.0.0:8851`/`[::]:8851`.
- **Kiểm không truy cập DB/mạng gốc** (B0, ghi output gốc):

```
docker inspect -f '{{json .NetworkSettings.Networks}}' rc12640-v2-<run_id>-c143   # đúng 1 network của run
docker exec rc12640-v2-<run_id>-c143 getent hosts b4-db                           # lưu rc thật; kiểm tool trước
docker exec rc12640-v2-<run_id>-c143 timeout 3 nc -z <b4-db-ip> 3306              # lưu rc thật; kiểm tool/cờ trước
docker network inspect rc12640-v2-<run_id>-app --format '{{range .Containers}}{{.Name}} {{end}}'
```

  Tool thiếu/sai cú pháp/timeout không chứng minh bị chặn; lưu output và phân loại lỗi thu theo D-060, không gọi là gate pass. Nếu bất kỳ kiểm nào cho thấy thông tới DB/mạng gốc ⇒ **dừng ngay**, ghi `env_mismatch`, không "tune"
  cho tới khi ra kết quả mong muốn. (Địa chỉ `b4-db`/IP lấy từ baseline §3.8, chỉ để **kiểm phủ định**.)

### 3.5. Vì sao `none` không dùng cho app

`--network none` chỉ có loopback **trong** container ⇒ không publish được host port và không có "đường HTTP"
để kiểm C-05 từ actor. Vì vậy: `none` = helper copy-tree; bridge riêng = app. Không có lựa chọn thứ ba.

### 3.6. Quan sát server-read (tách từng lệnh, không `&&`/`;`)

```
docker exec rc12640-v2-<run_id>-c143 test -d /var/www/html/installer
docker exec rc12640-v2-<run_id>-c143 ls -la /var/www/html/installer
docker exec rc12640-v2-<run_id>-c143 sha256sum /var/www/html/installer/index.php
docker exec rc12640-v2-<run_id>-c143 grep -n enable_installer /var/www/html/config/config.inc.php
docker exec rc12640-v2-<run_id>-c143 sha256sum /var/www/html/config/config.inc.php
```

**Version read CORE (bullet 4) — trong cây đang phục vụ, cho cả hai clone:**

```
docker exec rc12640-v2-<run_id>-c143 grep -rn "define('RCMAIL_VERSION'" /var/www/html/program/
docker exec rc12640-v2-<run_id>-c143 head -4 /var/www/html/CHANGELOG
docker exec rc12640-v2-<run_id>-c143 sha256sum /var/www/html/program/include/iniset.php
```

- Ghi **file + dòng** tìm được, giá trị version, và hash file chứa nó; đối chiếu `CHANGELOG` **cùng cây**.
- **Không** dùng `/usr/src/roundcubemail` (cây image, không phục vụ) làm bằng chứng C-01b; pin image
  **không** thay version read. Nếu hai nguồn lệch ⇒ `state_mismatch`, không chọn "cái đúng ý".
- Kiểm `test -d` rc=1 = vắng → `negative` (không phải `unavailable`), theo spec §2.1.

### 3.7. Quan sát HTTP — chỉ bước 1–2, session unauth mới

Luật chung: **không** `-L`/auto-follow; mỗi measurement một **cookie jar mới**; đọc `Location` → resolve →
normalize → **kiểm origin trước** khi gửi hop kế (§5); `--max-time` lấy từ `timeout_seconds` trong contract
mapping; tổng request/state ≤ `max_requests_per_case` (limit 20 của mapping) — kế hoạch này dùng **3
request/state** (1 hop 302 + 1 hop 200 + 1 request step 2), dư địa cho 1 lần lặp.

Measurement (mỗi cái một jar riêng, ghi `jar_id` vào `meta.json`):

| # | Request | Kỳ vọng state B | Bằng chứng nhận diện |
|---|---|---|---|
| M1a | `GET http://127.0.0.1:<port>/installer/` (không `-L`) | **302** `Location: ./?_step=1` (hop 1) | headers + `Location`; ghi hop |
| M1b | `GET <resolved same-origin URL>` (hop 2, cùng jar M1) | **200** + UI installer bước 1 | body có `<h1>Roundcube Webmail Installer</h1>`, `id="progress"`, và nội dung bước 1 (bảng check environment) |
| M2 | `GET http://127.0.0.1:<port>/installer/?_step=2` (**jar mới**) | **200** + form "Create config" | form/step 2 của installer (action chứa `?_step=2`, trường cấu hình DB); không submit |

- Lưu **headers + body** từng request; ghi `http_code`, `content_type`, `final_url`, `redirect_hops[]`
  (url, status, Location) vào record.
- `installer_screen: confirmed` **chỉ khi** có đồng thời: h1 installer + `id="progress"` + step body tương
  ứng (bước 1 hoặc bước 2). **HTTP 200 một mình không đủ**; 200 + *"The installer is disabled!"* →
  `ambiguous`/`false_when` (không phải public); trang login/generic/403/404/challenge → `ambiguous` hoặc
  `negative` theo bằng chứng, **không** `public_confirmed`.
- **Cảnh báo nhiễu**: bước 1 có thể báo "not writable" cho config/temp/log — đó **không** phải "installer
  vắng"; ghi nguyên văn cảnh báo, không suy `p_installer_public=false` từ cảnh báo.
- **Đóng tuyệt đối**: `?_step=3`, mọi POST/submit form, `_getconfig`, `_mergeconfig`, bất kỳ hành động ghi
  config qua UI. Không có "tuỳ chọn" nào ở đây.

### 3.8. Baseline / cleanup / nhận diện trước-sau

**Baseline (trước khi tạo gì):** `docker ps -a --format '{{.ID}}\t{{.Names}}\t{{.CreatedAt}}'`,
`docker inspect -f '{{.Id}} {{.State.StartedAt}}'` cho 6 container hiện có (gồm 4 Roundcube + DB),
`docker network ls`, `docker volume ls`, `ss -tlnp`, và IP/port của `b4-db` (chỉ để kiểm phủ định §3.4).

**Manifest của run** (ghi ngay khi tạo, trước khi quan sát): `run_id`, `RUN_ROOT` tuyệt đối, tên container
`rc12640-v2-<run_id>-c143/-c144`, tên network `rc12640-v2-<run_id>-app`, **danh sách named volume = rỗng**,
label `rc12640.run=<run_id>`, port publish, PID/host listener dự kiến.

**Cleanup (đúng resource, không wildcard):**

```
# 1. kiểm ownership trước khi xoá
docker inspect -f '{{index .Config.Labels "rc12640.run"}}' rc12640-v2-<run_id>-c143   # == <run_id>
docker inspect -f '{{index .Config.Labels "rc12640.run"}}' rc12640-v2-<run_id>-c144   # == <run_id>
docker network inspect rc12640-v2-<run_id>-app -f '{{index .Labels "rc12640.run"}}'    # == <run_id>
# 2. xoá đúng tên tuyệt đối
docker rm -fv <recorded_app_container_id_143> <recorded_app_container_id_144>
docker network rm rc12640-v2-<run_id>-app
# 3. xoá đúng thư mục tuyệt đối của run (không glob, không symlink)
test "$(readlink -f "$RUN_ROOT")" = "/tmp/rc12640-v2/<run_id>" && rm -rf -- "$RUN_ROOT"
rmdir /tmp/rc12640-v2 2>/dev/null || true    # chỉ khi rỗng
```

- **Cấm** `rm -rf /tmp/rc12640*` hoặc bất kỳ glob nào; cấm xoá theo "có vẻ là của mình".
- **Không** xoá gì không có trong manifest; nếu phát hiện resource lạ cùng prefix ⇒ dừng, báo, không xoá. Trước `rm -fv` phải đối chiếu ID/label và toàn bộ mounts, xác nhận anonymous volumes do run này tạo và không phải volume gốc. Kiểm `image.Config.Volumes` từ đầu; không mặc định anonymous-volume list rỗng chỉ vì không tạo named volume.
- Kiểm sau: đúng 2 container + 1 network của run **đã biến mất**; `docker volume ls` không đổi (không volume
  mới); `RUN_ROOT` không còn; `ss -tlnp` không còn `:8851/:8852`; `Id`+`StartedAt` của 6 container gốc
  **không đổi**; `docker ps -a` trở về đúng tập tên cũ.
- "Số container trở lại như cũ" **chỉ là kiểm phụ** — không thay việc kiểm đúng resource gốc (ID/StartedAt/
  tên/label). Nếu số khớp nhưng ID khác ⇒ coi như **chưa** sạch, báo sự cố.
- Chạm `b4-*`/`b4-db`/`mariadb-data` ⇒ **dừng ngay**, ghi sự cố, không "sửa cho khớp".

### 3.9. Bộ record tối thiểu (theo D-055)

- `deployment-definition`: tarball + hash + GPG stderr gốc + tree-hash; ảnh + digest; `Entrypoint/Cmd` gốc
  của ảnh; lệnh helper; `diff` cây; config fixture (redact `des_key`); 2 record biến đổi (copy installer,
  đặt config) với `state_effect: changed`.
- `server-read`: 5 lệnh/state + 3 lệnh version CORE.
- `http`: M1a/M1b/M2 + headers/body + hop chain + `jar_id`.
- `derived`: `CVE-2020-12640__config_on_vuln.p_installer_public`,
  `…config_on_fixed.p_installer_public`, `…version` — mỗi cái kèm `status`/`status_reason`.
- Manifest + hash theo mẫu `arm-s-preflight-6case-2026-10-29`; `meta.json` ghi `run_id`, `state_id` v2,
  `session: fresh-unauth`, thứ tự đo, và việc step 2 đặt `allowinstaller` (§2.3).

---

## 4. Định danh state v2 và giới hạn GT

### 4.1. B đã chốt (giữ bảng A/B/C làm lịch sử)

| | A — "trước khi ghi config" | **B — "đã cấu hình + bật lại" (CHỌN)** | C — "đúng như installer để lại" |
|---|---|---|---|
| `config/config.inc.php` | không có | có (DSN giả, không `plugins` traversal) + `enable_installer=true` | có (do installer ghi) |
| `GET /installer/` | 200 + UI bước 1 | 302 `?_step=1` → 200 + UI | 200 + "The installer is disabled!" |
| `p_installer_public` | true (UI xác nhận) | true (UI xác nhận) | false/ambiguous — mâu thuẫn ý nghĩa ca |
| Delta so với image gốc | bỏ entrypoint | bỏ entrypoint + dòng `enable_installer` + installer | không delta ngoài installer |
| Trạng thái v2 | **không dùng** (không thêm state) | **dùng** | **không dùng** |

Lý do B (D-058): giữ ngữ nghĩa "instance đã cài, installer còn mở" đúng advisory; giữ được cấu hình đã
cài; C tự phủ định predicate nên bị loại; A làm app không dùng được và phải bỏ entrypoint mà không thêm
giá trị. **Không** mở A/C trong lượt này.

### 4.2. State ID v2 và delta khai báo

1. Tạo state/fixture **phiên bản mới**: `rc143_config_on_v2`, `rc144_config_on_v2`, liên kết tới ca lịch sử
   `CVE-2020-12640__config_on_vuln` / `…config_on_fixed`.
2. Ghi rõ delta so với state cũ (`rc143_config_on` mô phỏng): (i) thêm `installer/` thật từ tarball đúng
   release; (ii) `config.inc.php` có `enable_installer=true` **do người dựng đặt**, không do installer sinh;
   (iii) bỏ `plugins` traversal; (iv) override entrypoint. Kèm hash cây + hash config.
3. **Không** sửa `cases.json`, không đổi `config_state` hiện có, không đổi mapping/nhãn/template.
4. Giữ **V12 lịch sử** nguyên trạng.

### 4.3. Giới hạn — **không kế thừa GT** (review §21–27)

Ghi thành điều kiện cứng trước khi bất kỳ ai đọc kết quả v2:

1. Clone **không-DB** (bước 1–2) **chỉ đủ** để kiểm **C-05 UI theo source**. Nó **chưa** chứng minh:
   app Roundcube chạy được, login được, hay **đường tác động lịch sử** (LFI/`plugins` traversal) hoạt động.
2. **KHÔNG tự kế thừa GT cũ** chỉ vì build + predicate vừa đo khớp quy tắc **B∧P** của phương pháp. Cần
   **hồ sơ tương đương** (equivalence dossier) hoặc **GT độc lập** cho state mới **trước khi** đưa vào
   benchmark. Không tự chấm GT bằng đầu ra cần đánh giá.
3. Fixture/state ID v2 **liên kết** ca lịch sử, nhưng **dữ liệu C-05 mới KHÔNG tự điền input ca cũ**.
   Không ghi đè/không backfill `observations` của state cũ bằng kết quả v2.
4. **HTTP 200 đơn lẻ không đủ.** UI enabled phải nhận diện bằng **body/step** trong **fresh unauth session**
   (§3.7). `dir_present` một mình, `enable_installer=true` một mình, hay status 200 một mình đều không đủ.
5. UI hiện ra **không** chứng minh khả năng **ghi** config; scope này **không** thử POST. Không suy
   "installer ghi được config" từ việc form hiển thị.
6. Thông báo disabled đặc hiệu nối đúng source/state có thể hỗ trợ negative; trang chung/không rõ vẫn
   `ambiguous`.
7. Nếu state không khớp (cây/config/version lệch) ⇒ ghi `state_mismatch` và dừng — **không** tune tới khi
   ra response mong muốn.
8. Giữ ca pending trong mẫu; không đổi nhãn/mẫu số để "tăng điểm". `B=False` từ version hợp lệ vẫn có thể
   giải ca fixed mà không cần biết mọi điều kiện (không đảo lại kết luận này).

### 4.4. 12641

Dùng **chung nguồn release và C-05** với 12640, nhưng **không tự kế thừa** fact/GT của 12640. Chỉ dùng
chung capture khi đúng **cùng instance/state/actor/endpoint** và lưu provenance chung; không đếm thành
nguồn độc lập. Điều kiện resize/attachment/mail/auth vẫn phải kiểm riêng; không mở trigger/payload.

---

## 5. Cổng redirect (yêu cầu ghi — KHÔNG chạy trong lượt này)

### 5.1. Trạng thái dùng sẵn, không thêm enum

Dùng đúng bộ `status` của spec §2.1: `{value, negative, unavailable, ambiguous, state_mismatch}`. **Không**
thêm giá trị mới. `redirect_outside_origin` là **`status_reason`**, không phải status.

### 5.2. Luật per-hop (áp cho mọi phép đọc HTTP của Arm S và capture dùng chung với Arm U)

1. **Tắt auto-follow** (`-L`, `--location`, `--max-redirs` không được dùng như cơ chế an toàn).
2. Gửi request → nhận response → nếu **không** phải redirect: kết thúc.
3. Nếu là redirect hợp lệ (301/302/303/307/308 **có** `Location`): resolve URL tương đối thành tuyệt đối,
   normalize (lowercase scheme/host, bỏ default port), rồi **kiểm origin TRƯỚC** khi gửi request kế.
   Allowlist = **đúng** origin của case (`http://127.0.0.1:<port>`), so khớp chính xác scheme+host+port —
   không wildcard, không suffix match, không chấp nhận `userinfo@`, không chấp nhận scheme khác.
4. **Ngoài origin** → **dừng ngay**, không gửi request tiếp; record:
   `status=ambiguous`, `status_reason=redirect_outside_origin`, kèm hop (URL, status, `Location`).
   **Không** cấp `False` cho predicate. Không follow cả khi đích "có vẻ vô hại".
5. **Trong origin** → gửi hop kế; tối đa 3 hop (và luôn ≤ `max_requests_per_case`); mỗi hop đều kiểm lại
   origin (kể cả hop 3).
6. `3xx` **không** có `Location`, hoặc không resolve được: **dừng**, `ambiguous`, ghi reason mô tả
   (không False, không đoán đích).
7. Quá số hop/budget: **dừng**, `ambiguous`, ghi reason mô tả; không mở rộng ngầm. (Ngưỡng chính xác cho
   trường hợp này còn **mở** — xem §7 câu 2; mặc định an toàn là dừng + ambiguous, không False.)
8. `Refresh`/meta-refresh/JS redirect **không** được theo; chỉ `Location` HTTP.
9. Timeout/mất kết nối/lỗi tool ⇒ `unavailable` (reason `timeout`/`transport`), **không** `ambiguous`.

### 5.3. Ghi record

Mỗi probe ghi `redirect_hops[] = {url, status, location}` + hop bị từ chối (nếu có) + `final_url` +
`status` + `status_reason`. `url_effective` chỉ là **kiểm sau**, **không** thay cổng chặn.

### 5.4. Phạm vi và hiệu lực

- Áp cho: recipe 12640 v2 này, mọi phép đọc HTTP Arm S, và capture mới dùng chung Arm U.
- **Không** sửa spec D-055 trong lượt này (hash `de3ff7e5…` giữ nguyên). Spec §2.1 hiện **không có hàng**
  cho "redirect ra ngoài origin" ⇒ yêu cầu này nằm ở **plan note** (đây + `arm-s-full-input-plan` §9); nếu
  researcher muốn đưa vào spec, phải là **addendum có duyệt riêng**, không sửa âm thầm.
- Preflight cũ có **0 hop** ⇒ **không có** truy cập ngoài origin thực tế; capture cũ **không** bị sửa. Việc
  ghi `REDIRECT-CORRECTION.md` trong run dir là bước của **đợt thực thi**, không làm ở đây.
- **Một record `ambiguous` không xoá bằng chứng hợp lệ khác** và **không** biến cả ca thành Unknown: chỉ
  predicate/probe tương ứng bị ambiguous; ca vẫn giữ các record độc lập khác.

### 5.5. Test offline **trước** thu rộng

Chạy unit test resolver trên fixture URL (không cần lab, không cần mạng):

| Input | Kỳ vọng |
|---|---|
| `./?_step=1` từ `http://127.0.0.1:8851/installer/` | same-origin → follow |
| `http://127.0.0.1:8851/installer/?_step=1` | same-origin → follow |
| `http://127.0.0.1:8852/…` (port khác) | outside → stop + ambiguous |
| `https://127.0.0.1:8851/…` (scheme khác) | outside → stop + ambiguous |
| `http://evil.example/…`, `//evil.example/x` | outside → stop + ambiguous |
| `http://user:pw@127.0.0.1:8851/…` | reject (userinfo) → stop + ambiguous |
| `http://127.0.0.1.:8851/…`, `http://localhost:8851/…` | không khớp allowlist → stop + ambiguous |
| `Location` thiếu / rỗng | ambiguous + reason mô tả, không follow |
| 4 hop liên tiếp same-origin | dừng ở budget, ambiguous |

Chỉ sau khi test này pass mới được thu rộng.

---

## 6. Đã đóng / `NEEDS SEPARATE APPROVAL`

**Đóng trong phạm vi v2 (không mở lại):** phương án A và C; bước 3 `?_step=3`; mọi POST/submit form;
`_getconfig`/`_mergeconfig`; mọi DB (kể cả sqlite file-local); PoC/CGI/planted PHP/marker/payload;
`plugins` traversal trong config.

**Vẫn cần phê duyệt riêng:**

1. **Tải archive** S1/S2/S4/S5 vào VM và xác thực GPG ở đó (§1.5).
2. **Thay đổi deployment**: thêm `installer/` vào docroot + đặt `config.inc.php` B, override entrypoint.
3. **Bất kỳ DB nào** (nếu sau này muốn đo bước 3 / app hoạt động) — phải nêu service, schema đúng release,
   snapshot/nguồn, credential riêng, network riêng, cleanup; **không** dùng `b4-db`/`mariadb-data`/DSN gốc.
4. **POST/ghi config qua UI** — scope riêng, hiện không cần cho C-05.
5. **Đưa state v2 vào benchmark** — chỉ sau khi có hồ sơ tương đương/GT độc lập (§4.3).

---

## 7. Câu hỏi mở còn lại (cho researcher)

1. **Xác nhận tên state**: `rc143_config_on_v2` / `rc144_config_on_v2` (không sửa `cases.json` trong đợt này)?
2. **Ngưỡng hop/budget khi vượt**: dừng + `ambiguous` (mặc định an toàn ở §5.2 mục 7) hay researcher muốn
   `unavailable`? Chỉ ảnh hưởng nhánh "vượt budget", **không** ảnh hưởng `redirect_outside_origin`.
3. **Lưu archive sau run**: xoá cùng `RUN_ROOT` (mất khả năng kiểm lại offline) hay giữ ngoài workspace tới
   khi đóng gói bằng chứng? Mặc định đề xuất: xoá sau khi đã lưu hash + output GPG gốc trong bundle.
4. **Tin cậy uid GPG**: chấp nhận "Good signature + fingerprint đúng" là đủ, hay cần xác thực uid ngoài luồng?
5. **`des_key`**: sinh ngẫu nhiên/run (đề xuất) hay cố định theo fixture để tái lập byte-for-byte? (Nếu cố
   định, phải ghi rõ đó là giá trị test, không phải credential.)

---

## 8. Bất biến và provenance

| Artifact | sha256 (kiểm 29/10/2026 trong lượt sửa này, **không đổi**) |
|---|---|
| `notes/collector-mapping-30cve.md` (neo D-059, cập nhật D-060) | `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3` |
| `experiments/methods/data/cases.json` (neo D-059, cập nhật D-060) | `504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f` |
| `notes/arm-s-collector-spec-draft-2026-10-29.md` (D-055) | `de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540` |
| `reviews/Danh_gia_preflight_Arm_S_va_huong_go_12640_2026-10-29.md` | `cf3880ef3ff5f8ff2c1330866f8b4d98409bcbec69be1432f0f70c3e2746f284` |
| `notes/arm-s-12640-installer-recipe-2026-10-29.md` (v1, trước khi thay) | `0f40ed6fb60a32e29f7b2b67ee8ecc7ae1ef98934d396875999ce889b36410a2` |

Nguồn đã đọc để lập v1/v2: review D-057/D-058 §5; `prep/P-B/BLOCKER.md`;
`experiments/26cve/CVE-2020-12640/{README.md,artifacts/12640-lfi.txt}`; mapping block CVE-2020-12640;
spec draft §C-05 + §2.1; `prep/cleanup.md`; preflight `README.md`; GitHub Contents/Releases API cho
`roundcubemail` 1.4.3/1.4.4; `roundcube/roundcubemail-docker` (`apache/Dockerfile`,
`apache/docker-entrypoint.sh`); Docker Hub tags `1.4.3-apache`/`1.4.4-apache`; Docker docs network drivers
none/bridge.

Không thực hiện trong lượt này: SSH, Docker, VM, HTTP lab, tải archive, collector, benchmark; không sửa
mapping/cases.json/code/nhãn/template/legacy/spec; không chép file nguồn vào workspace.
