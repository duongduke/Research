# HANDOVER D-081 (final) — chẩn đoán 6553 + verifier gate + danh sách ứng viên

Ngày 2026-11-10. Tổng hợp 3 mảng: **lab chẩn đoán** (diag-live), **verifier gate** (offline), **rà template**.
Mọi neo nguyên vẹn (mapping `02eede51…` / live v5 `bf2ddee0…` / replay `d4f691c4…` / nuclei overlay `27029d9e…` /
freeze D-080 `0728dc9e…` / template pin). Không Nuclei/WPScan/benchmark, loopback only, không đổi verdict/nhãn.

## 1. Bảng direct/ingress (lab, D-081) — root cause là PLUGIN, không phải ingress

| capture | status | Content-Length | Transfer-Encoding | bytes nhận | đọc body |
|---|---|---|---|---|---|
| `amh` direct (1.3.7 active) | 200 | **63** | — | 0 | incomplete (`IncompleteRead 0 of 63`) |
| `amh` ingress | 200 | 63 | — | 0 | incomplete |
| `s8k` direct (1.3.7 inactive) | 200 | 63 | — | 0 | incomplete |
| `s8k` ingress | 200 | 63 | — | 0 | incomplete |
| `24w` direct (1.3.8 fixed) | 200 | 63 | — | 0 | incomplete |
| `24w` ingress | 200 | 63 | — | 0 | incomplete |

**6/6 ô giống hệt nhau trên mọi field** ⇒ không chặng nào (backend/nginx/tunnel) khác nhau.

**Root cause (FACT, đọc mã plugin + log):** `backup-heart.php` làm `ob_start()` → `echo` chuỗi
*"This is server side script, you will not get any response here."* (= 63 byte) → `header('Content-Length: 63')` →
**`ob_end_clean()` xoá buffer** → `flush()`. Tức khai báo 63 byte nhưng gửi **0 byte body**; khối này **giống nguyên văn
1.3.7 và 1.3.8** (bản vá `filterChainFix` nằm ở `Content-Dir`, không liên quan). Apache `%O` = 216 B (chỉ header);
nginx `200 0` + `upstream prematurely closed connection`.

**Vì sao 2026-10-17 khác ("200 + 0 byte sạch"):** khác **client**, không khác backend — curl gửi
`Accept-Encoding: gzip` ⇒ mod_deflate bỏ `Content-Length`, chuyển `chunked`+`gzip` ⇒ đọc hoàn tất ⇒ giải nén `b''`.
Đã tái lập có kiểm soát (AC-2, cả 2 đường). Với encoding **identity** (client D-080) thì luôn short-read 0/63.

**Hệ quả:** probe `probe_direct_file_reachable` ("200 + body rỗng thật") **không thể đạt** với client D-080; probe này
cũng **không phân biệt 1.3.7 vs 1.3.8**. ⇒ `amh`/`s8k`/`24w` luôn `Unknown` qua probe này, bất kể tool hay đường vào.
Đính chính kết luận đợt offline trước: Unknown **không** do transport/ingress mà do **hành vi plugin** (Content-Length
khai báo sai lệch so với body thực).

## 2. Kết quả verifier gate (offline, qua `verify()` thật)

Gate H `empty_body_required` (cờ per-check, **mặc định False** ⇒ v5/mọi check khác không đổi). `True` chỉ khi đồng thời:
status 200 ∧ `response_complete is True` ∧ `received_bytes == 0` (trước excerpt) ∧ không redirect chéo endpoint.
Thiếu căn cứ ⇒ Unknown (partial), không bao giờ False.

| # | ca | vi phạm | kết quả |
|---|---|---|---|
| 1 | body rỗng hợp lệ (200, complete, 0 byte, đúng path) | — | **accepted True** (duy nhất) |
| 2 | chunked chỉ whitespace (`received_bytes=2`) | "0 byte trước excerpt" | Unknown |
| 3 | metadata thiếu | complete/status thiếu | Unknown |
| 4 | rewrite 200 (49717 byte) | body ≠ 0 | Unknown |
| 5 | 0/63 (declared 63, received 0, complete=false) | F1 completeness | Unknown |
| 6 | redirect sang endpoint khác | endpoint | Unknown |

`pytest`: **471 passed** (441 cũ + 16 phase18 + 14 phase19). **Giới hạn trung thực:** record live không mang request path
và để `redirect_followed=None` kể cả khi đã follow ⇒ redirect chéo endpoint không phát hiện từ metadata live (ca 6 dùng
metadata tổng hợp); gate chưa nạp vào runtime (nạp = việc D-081).

## 3. Danh sách ứng viên tool-benefit (rà 19 template) — **không có**

Điều kiện (i) tín hiệu mới ∧ (ii) read-only (D-008) ∧ (iii) map vào precondition `paths.all_of`:
- **24917** — map `p_secret_login_configured` (đúng), nhưng **đã wire và không delta** (s7h đã Applicable, scm no-match).
- **23752** — trùng bề mặt recon `probe_config_application_public` ⇒ ✗(i).
- **6553** — map `p_sink_unsanitised_include` **ngoài path** ⇒ ✗(iii).
- **28000** — chỉ đọc version = B ⇒ ✗(iii).
- 13 template còn lại = payload/exploit (SQLi/RCE/LFI/upload/privesc/CGI/auth-bypass) ⇒ ✗(ii), ngoài D-008.

**Bằng chứng còn thiếu:** cần một template **read-only mới (dẫn xuất)** có signal không trùng recon + map vào một
precondition mà recon đang Unknown. Không có trong bộ 19 đã pin. Chi tiết: `offline-review/TEMPLATE-CANDIDATE-REVIEW-2026-11-10.md`.

## 4. Hệ quả cho bước tiếp theo (CHỜ quyết định)

1. **6553 đóng băng như ca chẩn đoán** — không dùng làm ca tool-benefit; signal reachability của nó vô hiệu với encoding
   identity (hành vi plugin), và probe không phân biệt version. `amh`/`s8k`/`24w` Unknown là đúng và khép lại.
2. **Verifier gate H** đã sẵn (offline); nạp vào runtime cần quyết định riêng + sửa `cli.py`/`runtime` (merge overlay như
   `evidence-contracts-nuclei.json`).
3. **"Tool-benefit" cần hướng mới** (ngoài D-081): (a) template dẫn xuất read-only mới, hoặc (b) sửa mapping để một sink
   thành `observable` (methodology), hoặc (c) chấp nhận demo qua payload/exploit (mâu thuẫn D-008 — không khả thi).
4. **Redaction/stale docs/recompute D-069** (các việc mở cũ từ handoff) vẫn còn nguyên, chưa đụng đợt này.

Evidence: `offline-review/6553-verifier/diag-live/` (26 file, SHA256SUMS OK) · `tests/test_phase19_6553_gate.py` ·
`offline-review/6553-verifier/{NOTE-gate-H-2026-11-10.md, evidence-contracts-6553-trial.json}` ·
`offline-review/TEMPLATE-CANDIDATE-REVIEW-2026-11-10.md`.

## 5. Đính chính (2026-11-10, ghi khi khép D-081)

1. **Verdict D-080 của `24w` là `Not Applicable` theo NA-a (version), KHÔNG phải Unknown.** Trong D-080, `24w`
   (1.3.8 fixed) nhận `Stable tag: 1.3.8` → `B=False` (dải affected ≤1.3.7) → **NA-a**, `p_plugin_files_present`
   **chưa từng dispatch** (path không cần đánh giá). Chữ ký `0/63` của `24w` ở bảng §1 là quan sát **hành vi probe trên
   1.3.8** (khối `ob_end_clean` giống nguyên văn 1.3.7), KHÔNG phải một verdict Unknown — bảng §1 chỉ ghi nhận response
   shape, không ghi verdict. Tránh đọc nhầm "24w cũng Unknown".
2. **Gate H cần xác minh endpoint thực tế TRƯỚC khi bật (runtime).** Gate H hiện kiểm endpoint từ field record, nhưng
   record live **không mang request path** và để `redirect_followed=None` kể cả khi đã follow ⇒ chưa thể xác minh endpoint
   thực tế từ metadata live. Điều kiện (4) "đúng endpoint" của gate chỉ pin ở mức contract, chưa re-verify được. ⇒ Trước
   khi nạp gate H vào runtime cần sửa adapter để ghi `request_path`/`redirect_followed`/`redirect_target` thật. **Gate H
   được theo dõi thành việc riêng** (TODO), KHÔNG gộp vào lượt này.
