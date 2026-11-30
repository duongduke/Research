# D-115 B3-lite — chạy 2 derived template (fix do LLM đề xuất) trên lab — 2026-11-27

**Phạm vi:** pilot *"fix của LLM có chạy được không"* — chạy trực tiếp hai template do
deepseek-flash đề xuất (D-115 B1) trên cặp affected/fixed của benchmark N=63, đo xem có
thu hồi TP không. **KHÔNG** admit vào Fusion v2, **KHÔNG** benchmark, **KHÔNG** sửa
catalog/contract/mapping/nhãn. Không commit.

- Templates (đã kiểm sha):
  - `experiments/methods/nuclei/templates/derived/CVE-2022-21661-fix.yaml`
    **`34c3dd2c22fadf4448c6c472c3cb164e197467404abc446b618316d77ff73592`**
  - `experiments/methods/nuclei/templates/derived/CVE-2023-2745-fix.yaml`
    **`6a8164c611db132c23c3c7494454b75d7327b4c05834f502a700c08d9c7cd5ba`**
- Lab `labtest@192.168.153.141`; nuclei **v3.11.1**, binary
  `c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251` (same pin as the
  campaign); scan loopback trực tiếp trên container port, `-ni -nh -duc -sresp`.
- Gates: `w44/ctq/4ta/4ss` đều **PASS 6/0, restore rc 0** trước khi quét.
- Run window: **2026-11-27T16:11:48–16:11:50Z** (4 scans); GT re-check ngay sau đó.

---

## 1. Kết quả chạy template

| case | template | HTTP | kết quả nuclei | extractor lines | body head (rút gọn) |
|---|---|---|---|---|---|
| `w44` (21661 vuln, 5.8.2) | 21661-fix | **500** | **no-match** (0 result) | — (không có `WordPress database error:` / `error in your SQL syntax`) | `<p>There has been a critical error on this website.</p>…` |
| `ctq` (21661 fixed, 5.8.3) | 21661-fix | **500** | **no-match** | — | same generic critical-error page |
| `4ta` (2745 vuln, 6.2.0) | 2745-fix | **200** | **no-match** | — (không có `DB_NAME`/`DB_PASSWORD`) | login page; `<html lang="../../../../../../../wp-config.php">` |
| `4ss` (2745 fixed, 6.2.1) | 2745-fix | **200** | **no-match** | — | login page; `<html lang="wp-configphp">` (sanitized) |

Không case nào có result JSONL; không có extractor line nào. Request/response verbatim
(redacted) nằm ở `21661-w44/`, `21661-ctq/`, `2745-4ta/`, `2745-4ss/`.

**Control pair "affected match + fixed no-match" KHÔNG đạt**: affected cũng no-match ở cả
hai CVE.

---

## 2. GT re-check (read-only, để phân loại no-match — không phải template)

Hai template không match; cần trả lời: target có thật sự lỗi thời không, hay fix làm mất
tín hiệu? Đo lại đúng tín hiệu GT đã chốt trong `experiments/26cve/*/README.md`:

**CVE-2022-21661** — payload timing `SLEEP(3)` đã tài liệu hoá (read-only, 1 POST/state):
```
w44 http=500 time=3.055615s body_critical_error=1
ctq http=500 time=0.045803s body_critical_error=1
```
⇒ 5.8.2 thực thi `SLEEP(3)`, 5.8.3 đã vá. Tín hiệu GT là **thời gian + MariaDB log**,
không phải một trang lỗi SQL trong HTTP body.

**CVE-2023-2745** — planted `rq-c1.mo` + `wp_lang=../uploads/rq-c1` (read-only, 1 GET/state):
```
4ta status=200 marker_count=2 lang_attr=lang="../uploads/rq-c1" mo_present=yes
4ss status=200 marker_count=0 lang_attr=lang="uploadsrq-c1"  mo_present=yes
```
⇒ 6.2.0 load file translation ngoài thư mục languages (marker xuất hiện 2×), 6.2.1 sanitize
locale. Tín hiệu GT là **marker translation + reflection `lang`**, không phải nội dung
`wp-config.php`.

---

## 3. Kết luận — fix LLM có thu hồi TP không?

**KHÔNG. 0/2 TP được thu hồi** (21661 +0, 2745 +0), và control pair không phân biệt được
affected/fixed vì cả hai đều no-match.

Nguyên nhân đo được, tách theo từng lớp:

1. **21661 — diagnosis đúng, fix không đủ (và tự mâu thuẫn).** LLM chẩn đoán đúng
   `request_mismatch` và đổi `terms:[""] → ["1"]`, nhưng:
   - giữ nguyên matcher stock gồm **`status_code == 200`**, trong khi response quan sát
     được của chính nó (và của affected) là **500**;
   - giữ matcher `WordPress database error:` + `error in your SQL syntax`, trong khi GT
     của case này là **timing/DB log** và cả hai state đều trả 500 generic. Vì vậy dù
     request đã chạy đúng đường (`terms:["1"]`), template không thể match — kể cả trên
     affected.
2. **2745 — flow fix chạy, matcher sai file.** LLM chẩn đoán đúng `flow_gate` và bỏ flow
   `http(1) && http(2)`; block 2 **đã được gửi** (request line có mặt trong exchange).
   Nhưng traversal `wp_lang=…/wp-config.php` chỉ **reflect path vào `<html lang>`** (thấy
   rõ ở 4ta), không in nội dung file; matcher `DB_NAME`+`DB_PASSWORD` không bao giờ có
   trong body. GT của case là **planted `.mo` + marker** (một file translation, không phải
   wp-config), nên fix không chạm đúng tín hiệu.
3. **Hệ quả cho D-115:** năng lực *diagnose* (mode) đúng, nhưng năng lực *fix* chưa đủ để
   tạo control pair: LLM sửa request/flow mà không sửa **matcher/status** theo đúng tín
   hiệu đo được. Đây là bằng chứng định lượng cho khoảng cách "text-level fix accuracy"
   (B1 đã grade đúng) ≠ "behavioural recovery" (B3-lite: 0/2). Không có cơ sở để admit
   hai template này vào Fusion v2.

**Không** kết luận hai target "safe": GT re-check chứng minh cả hai deployment **vẫn lỗi
thời** (21661 3.06s vs 0.05s; 2745 marker 2 vs 0). Đây là **template-fix failure**, không
phải negative label.

---

## 4. Redaction / leak check — 0 credential

- 2745 là LFI đọc `wp-config.php`; **response thực tế không chứa** `DB_NAME`/`DB_PASSWORD`/
  `DB_USER` (chỉ reflect path trong `lang`). Dù vậy toàn bộ capture đã qua redaction pass
  (`scripts/extract-d115.sh`, `scripts/split_exchange.py`).
- Kiểm tra artifact (workspace):
  - giá trị `DB_PASSWORD` thật của cả 4 container (đọc `wp-config.php` trên VM, so bằng
    `grep -F`): **0 hit** mỗi container;
  - `labpass`: **0**; `DB_*` chỉ xuất hiện trong **script redaction/template matcher**
    (không phải value); `RQ-C1-POC-MARKER` chỉ trong script token list (không phải body);
  - raw unredacted chỉ nằm trên VM (`~/d115-b3lite/scans/`), không copy vào workspace.
- Không có credential nào trong workspace; `SHA256SUMS` phủ toàn bộ capture.

---

## 5. State / safety

- Chỉ **read-only**: 21661 là SQLi `SLEEP(3)` (SELECT, không ghi), 2745 là file-read
  translation; không shell/CGI/webshell/file-write.
- Sau đo: `wp_users`/`wp_posts` giữ nguyên (2/3, 2/3, 1/4, 2/3); `find wp-content -newermt
  2026-11-27T16:00Z` = **0 file mới** trên cả 4 container; không marker file.
- Loopback only (container ports `127.0.0.1:19039/19040/19043/19044`); không mở port mới.

---

## 6. Artifact index

```
offline-review/d115-b3lite-2026-11-27/
├── TARGETED-D115-B3LITE-2026-11-27.md (this report)
├── templates/{CVE-2022-21661-fix.yaml, CVE-2023-2745-fix.yaml}
├── scripts/{extract-d115.sh, split_exchange.py}
├── 21661-w44/{request.redacted.txt, response-head.txt, response-body.redacted.txt,
│              body-head.txt, status.txt, extract-lines.txt, results.jsonl, stdout.txt, exchange.redacted.txt}
├── 21661-ctq/…, 2745-4ta/…, 2745-4ss/… (same)
├── gt-21661-timing.txt
├── gt-2745-marker.txt
└── SHA256SUMS
```

Template pins as at the top; nuclei binary `c4958814…`; scan window
`2026-11-27T16:11:48–16:11:50Z`.
