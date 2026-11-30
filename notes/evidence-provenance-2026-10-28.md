# Evidence provenance & đối chứng tin cậy — 2026-10-28

> **Nguyên tắc đồ án (do người dùng chốt):** vì đây là đồ án nghiên cứu, mọi con số, mọi khẳng
> định, mọi artifact đều phải **truy ngược được** tới nguồn (file artifact + URL nguồn + hash).
> Không có khẳng định nào "tự khai tự chịu" mà không kiểm chứng được. Phân biệt rõ
> **fact** (đã đo/đã đọc từ file) vs **interpretation** (suy luận) vs **assumption**.

## 1. Chuỗi nguồn gốc của từng loại dữ liệu (bảng đối chứng)

| Dữ liệu | File nguồn | Nguồn gốc | Cách đối chứng |
|---|---|---|---|
| NVD / CPE | `data/public-snapshot*/CVE-*/{nvd,cpe}.json` | NVD 2.0 API `services.nvd.nist.gov/rest/json/cves/2.0` (NIST) | `manifest.json` ghi URL + timestamp UTC + HTTP status + sha256; fetch lại cùng URL để so |
| Advisory | `advisory.<ext>` + `advisory_ranges.json` | trang vendor / security-vendor (Drupal/Apache/Roundcube/Joomla; Patchstack/Wordfence/WPScan cho WP plugin) | manifest URL + `quotes` (trích nguyên văn câu trong advisory) |
| Patch | `data/patch_ranges.json` + `experiments/patch/patch_traces.json` | repo git/SVN **chính thức** (git.drupalcode.org, WordPress SVN, github.com/roundcube, apache.org…) | `fix_commit` (hash) + `fix_commit_source` (URL) + `trace_method` (lệnh git/SVN) |
| Nuclei | `data/nuclei_scan*.json` + `experiments/methods/nuclei/` | template + binary ProjectDiscovery (công khai) | pin version binary (v3.11.1, sha256) + template commit (`ecfecad2…`) + raw scan artifacts |
| GT label | `cases.json` + `experiments/26cve/registry.md` + per-case README | **tái hiện sandbox** (D-011, single-researcher) | raw reproduce artifacts (captures, markers, logs) |

## 2. Kết quả audit (2026-10-28, đọc trực tiếp từ file)

- **92/92 artifact** (nvd/cpe/advisory/fallback + 2 error body) khớp sha256 với `manifest.json`.
- 2 fetch fail ghi trung thực: `CVE-2020-25213` (Trac 403) + `CVE-2024-10924` (Wordfence 202) → `advisory-primary.error.txt` + vendor fallback.
- `patch_ranges.json`: **32/32 resolved** (18 `advisory_named` + 14 `release_diff_located`).
- `nuclei/template_coverage.json`: **19/32 CVE có template** (0 version-matcher / 19 payload), **7 runnable / 12 exploit-shaped**.

## 3. Ba tầng "đáng tin" (phải nói đúng, không thổi phồng)

1. **Xác minh ngay (đã làm):** file đang đọc = đúng cái manifest ghi (sha256 khớp 92/92). Không ai sửa file sau khi lưu.
2. **Ghi nhận + ai cũng đối chứng được:** nguồn **công khai + bên thứ ba** + URL + timestamp → một reviewer bất kỳ fetch lại cùng URL là so được. Đây là bảo đảm chống bịa mạnh nhất.
3. **KHÔNG chứng minh được offline (giới hạn trung thực):** sha256 do *script fetch của mình* ghi, không phải chữ ký điện tử của NVD. Nên chỉ chứng minh "tái lập được + truy nguồn được + công khai để đối chiếu", không chứng minh "toán học" rằng NVD đã serve đúng byte.

## 4. Quy ước khi viết luận (áp dụng cho mọi kết quả)

Mọi con số/kết quả đưa vào luận phải kèm: **(artifact file) + (source URL / decision code) + (fact/interpretation)**.
Ví dụ: *"fusion recall 0.25 (8/32) — `output/benchmark-v11/metrics.json`; GT từ `cases.json` (lab reproduce, D-011)."*

## 5. Giới hạn đã ghi nhận (không giấu)

- GT label = **lab reproduction** (D-011 KHÓA), không phải tài liệu thứ ba. "Chính thống" của nó là **phương pháp reproduce**, không phải nguồn ngoài.
- 2 fetch fail + 14 CVE patch "release_diff_located" (cận-trên từ advisory) + 12 nuclei template exploit-shaped (không chạy ở V10) — đều ghi rõ, không vá bằng dữ liệu bịa.
