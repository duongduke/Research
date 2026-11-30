# Cấu hình đo N=63 (proposal v2, CHƯA chạy) — sau review D-082

Ngày 2026-11-11. Sửa theo `reviews/Ra_soat_D082_va_cau_hinh_do_2026-11-11.md`. KHÔNG tự chạy. D-080 là mốc lịch sử.

## 1. Catalog + profile (đóng băng trước khi đo)

- **Catalog**: đóng `frozen=true` cho `config/nuclei-template-catalog.json` (32 CVE: 1 approved / 18 out_of_scope /
  13 missing). **Hash phải tính MỚI sau khi đổi bytes** — không giữ `394a2b9c…` cho bản đã đổi; pin hash mới vào freeze
  manifest.
- **Template/binary pin**: nuclei `CVE-2021-24917` `284256028761e20c…`, binary `c49588140f357cbd…` v3.11.1, WPScan
  `3.8.28` passive. Candidate model-sinh chỉ chạy binary khi **admitted** (đủ gate F1/F2/F3 + scope profile D-083),
  không phải do cờ `live_scope_approved` bị flip.
- **Gate H**: việc riêng, không nạp lượt này. **Redaction trước commit**: việc riêng.

## 2. Cohort

- **N=63** = D-080 (`freeze-manifest-n63-2026-11-09.json` sha `0728dc9e…`): 29 Applicable / 34 NA / 30 CVE, loại 42013
  pending-equivalence. Giữ nguyên nhãn + GT + mapping `02eede51…`.

## 3. Tool on/off (cùng bản + cùng profile)

| id | cấu hình | nghĩa |
|---|---|---|
| `v2-off` | `assess --tools off` | Fusion v2 recon-only (không nuclei/WPScan) |
| `v2-on` | `assess --tools on --allow-native-tools` | Fusion v2 + nuclei (approved/admitted) + WPScan passive (chỉ khi contract nối) |
| `v2-on-nogen` | `v2-on` + **tắt nhánh generation** | ablation: tách "đóng góp generation" khỏi "đóng góp tool có sẵn" |
| `nuclei-only` | nuclei pin trực tiếp | baseline nuclei qua ingress (xem §4) |

- `v2-off`/`v2-on` phải chạy **cùng phiên bản code + cùng profile** (nếu muốn quy tác dụng tool về profile đó).
- Nếu đo **đóng góp generation riêng**, dùng `v2-on-nogen` (tắt generation) đối chiếu `v2-on` — không gộp nhầm.
- Ghi `nuclei_called`/`wpscan_called` từng run (scheduled vs thực sự gọi binary).

## 4. Thu lại 6 baseline qua cùng ingress

- **`nuclei_only` (V12)**: re-scan 63 URL ingress qua tunnel bằng binary + 19 template pin. **D-074 KHÔNG tự mở toàn bộ
  19 template** — trước khi đo phải lập bảng **template × case × request × phạm vi được phép × restore**; phần vượt phạm
  vi D-049/D-050 giữ `pending`, không chạy. (19-template V12 ≠ Fusion v2 1-template là hai phạm vi khác nhau, không so ngang.)
- **`cpe/advisory/patch` (level-1) + `advisory_observed`/`fusion` (level-2)**: diễn giải bằng **chính luật của baseline**
  (so version với nguồn công khai; fusion theo rule đã đóng băng) — **KHÔNG dùng claim LLM v2 làm predicate baseline**.
  HTTP target chỉ cung cấp identity/version mà phương pháp cần (qua ingress).
- **Raw D-080 dùng làm baseline = phép so REPLAY** (phụ thuộc trace acquisition của D-080), phải ghi rõ là replay theo
  trace D-080, không gọi là "chạy lại toàn bộ phương pháp". Nếu đo acquisition **hiện tại**, thu corpus theo **recipe
  baseline định trước** trên ingress, không tái dùng raw D-080.
- Ghi access path (ingress vs direct-loopback) cho từng baseline trong manifest kết quả.

## 5. Điều kiện còn thiếu trước khi mở

1. **No-match scm đã khép bằng replay D-082** — KHÔNG cần chế độ ép lịch, KHÔNG hỏi lại (đã chấp nhận mức bằng chứng này).
2. F1/F2/F3 sửa + offline check pass → chạy **smoke D-083** (model thật → draft → gate/admission → binary → verifier trên
   cặp fixture read-only trong scope). Sau smoke mới chốt manifest đo.
3. Freeze catalog (hash mới) + freeze manifest mới.
4. Gate H nạp runtime (việc riêng) — không block.
5. Redaction lab IP/user; dọn stale docs; recompute D-069 trên 63 (đối chiếu đường truy cập).

## 6. Không làm ở lượt này

- KHÔNG chạy benchmark N=63, KHÔNG đo recall/precision trước khi duyệt cấu hình + smoke pass.
- KHÔNG mở payload/CGI/RCE; KHÔNG sửa mapping để tạo delta; KHÔNG tuyên bố concurrency đã hoàn tất (dispatch vẫn tuần tự,
  ghi đúng là tuần tự).
