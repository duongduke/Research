# diag-live — D-081: một lượt chẩn đoán HTTP cho CVE-2023-6553 (loopback)

> **Evaluator-side.** Chứa hostname ↔ clone. Không đưa cho scanner.
> Ngày chạy: **2026-11-10 14:04:21 UTC** trên `labtest` (VM), loopback only.
> Căn cứ thực thi: **D-081** (`context/DECISIONS.md`) — *one* diagnostic HTTP round,
> replay đúng request benign của D-080. **Không** Nuclei, **không** WPScan, **không**
> benchmark, **không** CGI/RCE/exploit, **không** filter-chain/PHP wrapper, **không**
> marker. Không sửa GT / mapping / contract / template / manifest / freeze.

## 0. TL;DR

1. **63 byte đó là gì:** **không có body nào được truyền.** `63` là *Content-Length
   khai báo* cho đúng chuỗi 63 ký tự của chính plugin —
   `This is server side script, you will not get any response here.` (đo được: **63 byte**).
   `includes/backup-heart.php` `ob_start()` → `echo` chuỗi đó → `header('Content-Length: '
   . ob_get_length())` → `ob_end_clean()` (**xoá buffer**) → `flush()`. Vậy header nói 63,
   body bị chủ động bỏ ⇒ client đọc `0/63`.
2. **Khác ở chặng nào:** **không chặng nào.** Cả 3 ca × 2 đường (backend trực tiếp,
   nginx ingress) cho **cùng một chữ ký**: `200` + `Content-Length: 63` + `0 byte` +
   `IncompleteRead(0 of 63)`. Apache (`%O`) log **216 byte** (≈ khối header, body 0);
   nginx access log ghi **200 0**. Tunnel không cần đo riêng — capture D-080 đã lưu
   (`Content-Length: 63`, `IncompleteRead 0/63`) **chính là** quan sát qua tunnel, và
   access log nginx lúc 10:02:38/10:03:10 (D-080) cũng ghi `200 0`.
3. **Vì sao 2026-10-17 "direct = 200 + 0 byte" trông khác:** khác **client**, không khác
   backend. Helper 2026-10-17 đi qua curl ⇒ `Accept-Encoding: gzip` ⇒ mod_deflate **bỏ**
   `Content-Length`, chuyển `chunked`+`gzip` ⇒ body (gzip của rỗng, **25 byte**) đọc
   **hoàn tất** và giải nén ra `b''`. Client D-080 (`transport.py`, `Accept-Encoding:
   identity`) ⇒ `Content-Length: 63` được giữ nguyên ⇒ short read. Đã tái lập **có
   kiểm soát** bằng biến thể AC-2 (cùng request, chỉ đổi `Accept-Encoding: gzip`):
   cùng kết quả `chunked`+`gzip`+25 byte+complete ở **cả hai** đường.

⇒ Chữ ký 63-byte là **hành vi cố định của endpoint**, không phải nhiễu ingress/tunnel và
**không phụ thuộc build hay state** (1.3.7 active, 1.3.7 inactive, 1.3.8 fixed đều giống).

## 1. Bảng kết quả (3 ca × 2 đường + 2 biến thể kiểm soát)

`Content-Length` / `Transfer-Encoding` / `Content-Encoding` lấy từ header nhận được;
"số byte" = `len(body)` thực nhận sau `resp.read()` đầy đủ.

| capture | status | Content-Length | Transfer-Encoding | Content-Encoding | bytes nhận | đọc body | lỗi đọc body |
|---|---|---|---|---|---|---|---|
| `amh-direct` (1.3.7 active) | 200 | 63 | — | — | 0 | **incomplete** | `IncompleteRead(0 bytes read, 63 more expected)` |
| `amh-ingress` (1.3.7 active) | 200 | 63 | — | — | 0 | **incomplete** | idem |
| `s8k-direct` (1.3.7 inactive) | 200 | 63 | — | — | 0 | **incomplete** | idem |
| `s8k-ingress` (1.3.7 inactive) | 200 | 63 | — | — | 0 | **incomplete** | idem |
| `24w-direct` (1.3.8 fixed) | 200 | 63 | — | — | 0 | **incomplete** | idem |
| `24w-ingress` (1.3.8 fixed) | 200 | 63 | — | — | 0 | **incomplete** | idem |
| `amh-direct-gzip` — **AC-2 control, KHÔNG phải request D-080** | 200 | — | chunked | gzip | 25 | complete | không |
| `amh-ingress-gzip` — **AC-2 control** | 200 | — | chunked | gzip | 25 | complete | không |

- **6/6 ô ma trận giống hệt nhau** ⇒ direct == ingress (và == tunnel, theo capture D-080).
- 25 byte của AC-2 giải nén ra **`b''`** (gzip stream của payload rỗng:
  `1f8b08…03000000000000000000`, CRC32=0, ISIZE=0) ⇒ body PHP vẫn là **0 byte**; chỉ
  *cách* truyền khác (deflate ⇒ chunked, mất Content-Length).
- Header set **giống nhau** giữa hai đường (cùng `Server: Apache/2.4.62 (Debian)`,
  `X-Powered-By: PHP/8.2.27`, `Vary: Accept-Encoding`, `Connection: close`,
  `Content-Type: text/html; charset=UTF-8`); nginx chỉ **đổi thứ tự** header (nó đặt
  `Content-Type`/`Content-Length` lên trước) — không đổi giá trị nào.

### 1.1 Đối chiếu với capture D-080 đã lưu (cùng chữ ký, qua tunnel)

| nguồn | status | Content-Length | bytes | lỗi |
|---|---|---|---|---|
| `runs/amh/raw/asm-c5ee…/probe_direct_file_reachable-0.txt` (D-080, 10:02:38, **qua tunnel**) | 200 | 63 | 0 (body không đọc được) | `IncompleteRead 0/63` |
| `diag-live/amh-ingress-raw.txt` (lượt này, 14:04:21) | 200 | 63 | 0 | `IncompleteRead(0 of 63)` |

Hai capture **trùng khớp từng header, kể cả thứ tự** (`Date, Content-Type, Content-Length:
63, Connection, Server: Apache/2.4.62 (Debian), X-Powered-By: PHP/8.2.27, Vary: Accept-Encoding`)
— tức chặng tunnel (walkzz `18080` → nginx `80`) cũng không đổi gì. Vì vậy không mở thêm
đường tunnel (D-081 §1 chỉ yêu cầu khi hai đường khác nhau; chúng không khác).

## 2. Vì sao 63 byte — bằng chứng code (đọc-only)

`docker exec armu-amh cat -n .../includes/backup-heart.php` (1.3.7, sha `8796fcf2…`) dòng
88–109; **khối này giống nguyên văn trong 1.3.8** (`31379471…`, dòng 112–129):

```php
if (!($fields['content-browser'] === 'true' || $fields['content-browser'] === true)) {
    // Also return something, so it can close the connection
    ob_start();
    echo 'This is server side script, you will not get any response here.';   // 63 chars
    if (isFunctionEnabled('session_write_close')) { @session_write_close(); }
    header('Content-Length: ' . ob_get_length());   // == 63
    header('Connection: close');
    ob_end_clean();                                  // buffer DISCARDED
    flush();                                         // sends headers only
}
```

- `len('This is server side script, you will not get any response here.') = 63` (đo bằng Python, xem §7).
- `ob_end_clean()` xoá buffer **sau khi** `Content-Length` đã đặt ⇒ server khai 63, gửi 0.
  Đây là chủ ý của plugin ("*Also return something, so it can close the connection*") —
  nó chỉ muốn đóng connection sớm, không muốn trả body.
- Bản 1.3.8 sửa **chỗ khác**: `filterChainFix()` áp lên `Content-Dir` (`die("Incorrect parameters.")`
  nếu chứa `php:`/`|`). `Content-Dir` benign của D-080 **không** chứa filter-chain ⇒
  1.3.8 đi tiếp vào đúng khối trên ⇒ **cũng** 63/0. Điều này giải thích vì sao ca fixed
  không tách được bằng probe này (khác với filter-chain PoC 2026-10-17, nơi 1.3.8 trả
  `Incorrect parameters.` 21 B).
- `Content-Length` không phụ thuộc build/plugin-active vì file này **không** bootstrap
  WordPress: nó chỉ `require_once BMI_INCLUDES . '/bypasser.php'`. Vì vậy `s8k`
  (plugin inactive, files present) cho kết quả y hệt `amh`.

## 3. Log từng chặng (đã lọc)

**Apache backend** (`backend-logs-filtered.txt`, `%O` = tổng byte gửi, gồm header):

```
127.0.0.1 - - [10/Nov/2026:10:02:38 +0000] "POST …/backup-heart.php HTTP/1.1" 200 216 "-" "fusion-v2-live/1 (…)"   # D-080
172.30.0.1 - - [10/Nov/2026:14:04:21 +0000] "POST …/backup-heart.php HTTP/1.1" 200 216 "-" "fusion-v2-live/1 (…)"
127.0.0.1  - - [10/Nov/2026:14:04:21 +0000] "POST …/backup-heart.php HTTP/1.1" 200 216 "-" "fusion-v2-live/1 (…)"
172.30.0.1 - - [10/Nov/2026:14:04:21 +0000] "POST …/backup-heart.php HTTP/1.1" 200 288 "-" "fusion-v2-live/1 (…)"   # gzip
127.0.0.1  - - [10/Nov/2026:14:04:21 +0000] "POST …/backup-heart.php HTTP/1.1" 200 288 "-" "fusion-v2-live/1 (…)"   # gzip
```

`216` ≈ kích thước **khối header** của response (đo lại: 214 byte status line + headers);
body = **0**. Biến thể gzip: `288` = header + 25 byte gzip + khung chunked. Không có dòng
PHP Fatal/Warning/Notice nào cho `backup-heart.php` (plugin bắt `\Exception`/`\Throwable` và
ghi vào `background-errors.log` của config dir, không ra stderr). Kiểm tra thêm
(`plugin-errorlog-check.txt`): thư mục `wp-content/backup-backup-config/` **không tồn tại**
trên cả 3 clone ⇒ `@ini_set('error_log', …)` fail âm thầm, nên nếu có lỗi PHP nó sẽ ra
Apache error log — và ở đó **không có** dòng nào.

**nginx ingress** (`nginx-logs-filtered.txt`):

```
2026/11/10 14:04:21 [error] … *1 upstream prematurely closed connection while reading upstream,
    client: 127.0.0.1, server: case-amh.lab.test, request: "POST …/backup-heart.php HTTP/1.1",
    upstream: "http://127.0.0.1:19055/…", host: "case-amh.lab.test:18080"
127.0.0.1 - - [10/Nov/2026:14:04:21 +0000] "POST …/backup-heart.php HTTP/1.1" 200 0 "-" "fusion-v2-live/1 (…)"
… (s8k → 19056, 24w → 19057, cùng dạng; biến thể gzip: "200 40", KHÔNG có dòng error)
```

Đọc được: nginx **nhận đủ header + 0 byte body** từ upstream rồi đóng xuống client, và nó
**giữ nguyên** `Content-Length: 63` khi proxy (`proxy_pass_header`/proxy mặc định truyền
status + header verbatim, D-076.3) ⇒ client thấy đúng short read như khi nói trực tiếp
với Apache. Với gzip, upstream gửi **đủ** stream nên không có lỗi `prematurely closed`.

> **Ghi chú vận hành (không phải kết quả khoa học):** `docker logs` của container
> `armu-ingress` (json-file, log kéo dài qua lần stop/start) trả **cửa sổ không ổn định**:
> `--tail ≤ 40` cho các dòng 10/Nov, `--tail ≥ 50` nhảy về file cũ 09/Nov, `--since
> 2026-11-10T00:00:00` trả rỗng. Vì vậy log được thu bằng `docker logs -t --tail 40`
> (cửa sổ chứa đủ 4 request ingress của lượt này **và** 2 request D-080 10:02:38/10:03:10),
> và tính đầy đủ được kiểm bằng cách đếm dòng (`nginx-logs-raw.txt`).

## 4. Build + state TRƯỚC/SAU (không đổi)

`state-before.txt` / `state-after.txt` (diff: chỉ khác nhãn before/after + timestamp):

| token | container | backend | readme `Stable tag` | sha256 `backup-heart.php` | `wp_options.active_plugins` |
|---|---|---|---|---|---|
| `amh` | `armu-amh` | 127.0.0.1:19055 | **1.3.7** | `8796fcf29979b8c714b03359e088e8e16dc0df99d3067d32472cfed88e74327f` | `a:1:{i:0;s:31:"backup-backup/backup-backup.php";}` (active) |
| `s8k` | `armu-s8k` | 127.0.0.1:19056 | **1.3.7** | `8796fcf2…` (idem) | `a:0:{}` (inactive, files present) |
| `24w` | `armu-24w` | 127.0.0.1:19057 | **1.3.8** | `31379471e1fcf3d83c89e8f502aa6aafecfa863ebee7d839946e8dbddec70ae3` | `a:1:{…}` (active) |

`siteurl`/`home` cả 3 = `http://case-<token>.lab.test:18080` trước và sau. `armu-db`
(127.0.0.1:13340), `armu-ingress` (127.0.0.1:80) chạy suốt lượt. Không container nào
restart trong lượt (`diff` chỉ khác timestamp). ⇒ POST không đổi state.

## 5. Lệnh đã chạy (tái lập)

Từ workspace (WSL, user `walkzz`) — VM `labtest`, password auth:

```bash
# 0) chép script lên VM (thư mục tạm, không phải source fixture)
scp probe_6553.py run-matrix.sh labtest@<lab-ip>:~/diag-6553/
ssh labtest@<lab-ip> 'mkdir -p ~/diag-6553/out'

# 1) toàn bộ ma trận (state before → 8 request → state after → log)
ssh labtest@<lab-ip> 'bash ~/diag-6553/run-matrix.sh ~/diag-6553/out'

# 2) kéo evidence về (workspace = source of truth)
scp -r labtest@<lab-ip>:'~/diag-6553/out/*' .

# 3) (chỉ khi cần) log ingress — cửa sổ đọc được của json-file log
ssh labtest@<lab-ip> 'docker logs -t --tail 40 armu-ingress' > nginx-logs-raw.txt

# 4) dọn thư mục tạm trên VM (script là thứ duy nhất nằm ngoài workspace)
ssh labtest@<lab-ip> 'rm -rf ~/diag-6553'
```

Một request đơn lẻ:

```bash
python3 probe_6553.py --label amh-direct --connect 127.0.0.1:19055 \
    --host-header 127.0.0.1:19055 --out amh-direct
python3 probe_6553.py --label amh-ingress --connect 127.0.0.1:80 \
    --host-header case-amh.lab.test:18080 --out amh-ingress
```

Script gửi **đúng** wire format của `runtime/transport.py::HttpTransport` (đã đối chiếu
bằng socket logger: `POST <path> HTTP/1.1` → `Accept-Encoding: identity` →
`Content-Length: 0` → `Host` → 18 header `Content-*` → `User-Agent: fusion-v2-live/1
(read-only observation)` → `Connection: close`), và đọc body **đầy đủ** trong
`try/except http.client.IncompleteRead`.

**Khác biệt bị buộc phải có (D-081 §1):** đường direct không thể mang `Host:
case-<token>.lab.test:18080` (= origin D-080) vì nó nói trực tiếp với backend port; nó
dùng `Host: 127.0.0.1:<port>`. `Content-Url: http://<target>` giữ **literal** ở cả hai
đường, `Content-Manifest:` rỗng. Đường ingress giữ `Host: case-<token>.lab.test:18080`
đúng như D-080 (nginx route theo `server_name`, port không ảnh hưởng).

## 6. Hệ quả cho verifier (KHÔNG sửa gì ở đây)

- `probe_direct_file_reachable.true_when` (200 + body rỗng **thật**, D-037 ruling #5) hiện
  **không thể** đạt với client `Accept-Encoding: identity`: F1 gate thấy
  `received_bytes=0 ∧ response_complete=false` ⇒ `Unknown` (đúng như D-080). Body rỗng
  "hoàn tất" chỉ đạt khi transport **hoàn tất** read — tức khi thương lượng gzip/chunked
  (AC-2) hoặc khi server không khai Content-Length.
- Đây là hành vi **cố định** của endpoint, không phải lỗi ingress ⇒ nếu muốn dùng tín hiệu
  này thì phải quyết định ở tầng **verifier/contract** (D-081 §3 — việc offline riêng),
  không phải mở scope tool hay sửa mapping.
- Vì 1.3.7 và 1.3.8 cho **cùng** chữ ký 63/0 với request benign này, probe **không**
  phân biệt được bản vá; nó chỉ chứng minh endpoint + file có mặt và chạy.

## 7. Kiểm chứng 63 byte + gzip rỗng (offline, tái lập được)

```python
len(b'This is server side script, you will not get any response here.')   # -> 63
gzip.decompress(bytes.fromhex(
  "1f8b0800000000000003000000ffff03000000000000000000"))               # -> b''
```

## 8. Danh mục file

| file | nội dung |
|---|---|
| `probe_6553.py` | probe `http.client` (HTTP/1.1), 1 request/lần, đọc body đầy đủ, ghi raw + JSON |
| `run-matrix.sh` | chạy trên VM: state-before → 6 ô ma trận + 2 control → state-after → log |
| `{amh,s8k,24w}-{direct,ingress}-raw.txt` / `-record.json` | 6 capture của request D-080 (raw + record máy đọc) |
| `amh-{direct,ingress}-gzip-raw.txt` / `-record.json` | 2 biến thể AC-2 (kiểm soát `Accept-Encoding`; **không** phải request D-080) |
| `state-before.txt`, `state-after.txt` | build/sha/active_plugins/siteurl trước & sau |
| `backend-logs-raw.txt`, `backend-logs-filtered.txt` | `docker logs --tail 200 armu-{amh,s8k,24w}` + lọc |
| `nginx-logs-raw.txt`, `nginx-logs-filtered.txt` | `docker logs -t --tail 40 armu-ingress` + lọc (`backup-heart`/`prematurely closed`) |
| `plugin-errorlog-check.txt` | kiểm (read-only) thư mục error-log của plugin trên 3 clone |
| `SHA256SUMS` | sha256 mọi file trong thư mục này |

## 9. Giới hạn / blocker

- **Không blocker.** Cả 3 clone `ready`, đúng build (1.3.7/1.3.7/1.3.8), đúng state
  (active/inactive/active), file có mặt (sha khớp D-037/lab note), state không đổi sau lượt.
- **Không** mở đường tunnel riêng (không cần: hai đường trùng nhau; capture D-080 đã là
  quan sát qua tunnel với cùng chữ ký).
- **Không** chạy Nuclei/WPScan/benchmark; **không** filter-chain, **không** marker,
  **không** ghi file nào trên clone; chỉ `docker exec/start/stop/logs` + HTTP read-only.
- **Không** kết luận gì về nhãn GT của `amh`/`s8k`/`24w`; verdict trong pipeline vẫn là
  `Unknown` cho `amh`/`s8k` như D-080 đã ghi (do F1 gate), và điều đó **không** thay đổi
  bởi lượt này.
- Log backend: source-IP của 4 request trong lượt là `172.30.0.1` (qua docker-proxy) và
  `127.0.0.1`; log **không** phân biệt tuyệt đối đường nào là đường nào (cả hai đều đi qua
  publish port của Docker). Việc quy đường dựa vào **thứ tự + nginx access/error log**, và
  kết luận không phụ thuộc việc quy đường vì **mọi ô đều giống nhau**.
