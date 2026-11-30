# Seminar lab RQ-C1 — 07/11/2026

**Deck:** `rq-c1-seminar-2026-11-07.pptx` · 10 slide · 16:9 · PDF kèm theo
**Chủ đề:** *Đánh giá khả năng áp dụng CVE cho website — từ so khớp phiên bản đến bằng chứng HTTP*
**Khán giả:** sinh viên năm dưới (chưa biết CVE / CPE / Nuclei) · 15–18 phút · demo ~3 phút · thảo luận kết quả.

| Tệp | Vai trò |
|---|---|
| `rq-c1-seminar-2026-11-07.pptx` | Deck chính (10 slide, speaker notes tiếng Việt) |
| `rq-c1-seminar-2026-11-07.pdf` | Bản chiếu dự phòng |
| `build-deck.js` | Generator (pptxgenjs 4.0.1) — sửa nội dung ở đây rồi build lại |
| `outline.md` | Dàn ý + nhịp thời gian + hai câu chuyển ý |
| `traceability-map.md` | Từng câu/ số trên slide → file nguồn |
| `slide-01.jpg … slide-10.jpg` | Ảnh QA (110 dpi) |

---

## 1. Demo (replay trên capture đã lưu — KHÔNG tấn công live)

Chạy tại thư mục gốc workspace:

```bash
python3 experiments/methods/harness.py load
```

Lệnh này chỉ **kiểm hash input đóng băng** (mapping, snapshot, derived inputs) rồi thoát —
không chạy benchmark, không gửi request, không cần lab. Kết quả mong đợi: `rc=0`,
`32 CVE / 70 cases`, mapping `02eede51…`, snapshot 92 + 7 artifact OK.

Sau đó mở:

```bash
less experiments/fusion-v2/baseline/baseline-v1-n65/predictions.json
```

Tìm khóa `CVE-2024-10924__9_1_1_1_2fa_off` trong `methods` — 6 dự đoán:

| method | prediction |
|---|---|
| `cpe_only` | Applicable |
| `advisory_only` | Applicable |
| `patch_only` | Applicable |
| `advisory_observed` | Not Applicable |
| `fusion` | Not Applicable |
| `nuclei_only` | Unknown |

Hai mẩu capture để chiếu kèm:

- Version: `experiments/fusion-v2/arm-u/verify-phase2/wp_plugin/8xm/plugin-readme.txt`
  → dòng 9: `Stable tag: 9.1.1.1` (readme plugin, độc lập với trạng thái 2FA).
- Route: `experiments/methods/captures-v2/CVE-2024-10924/8081-2fa-off-POST-skip_onboarding.txt`
  → `HTTP/1.1 404 Not Found` + `{"code":"rest_no_route", …}`; header file ghi rõ
  ground truth `login_protection_enabled=0` (wp-cli, **không phải** input của scanner).

Bản chốt diễn giải: `notes/ra-offline-10924-2fa-2026-11-06.md`.

### Backup tĩnh (chiếu ngay nếu không chạy được lệnh)

CVE-2024-10924 · Really Simple Security **9.1.1.1** · 2FA tắt · GT = **Not Applicable (nhánh b)**

| Phương pháp | Kết quả | Đối chiếu GT | Vì sao |
|---|---|---|---|
| CPE | Applicable | **sai** | 9.1.1.1 nằm trong dải CPE affected |
| Advisory | Applicable | **sai** | bản tin nêu 9.1.1.1 là bản bị ảnh hưởng |
| Patch | Applicable | **sai** | chưa có bản vá trong dải |
| Advisory + quan sát | Not Applicable | đúng | route bắt buộc không khả dụng |
| Fusion v1 | Not Applicable | đúng | build affected + path bị chặn |
| Nuclei V12 | Unknown | — | template không match |

Nguồn số: `experiments/fusion-v2/baseline/baseline-v1-n65/predictions.json` (khớp
`metrics.json` cùng thư mục). Không sửa số khi trình bày.

---

## 2. Bảng kết quả trên slide 7 (đã xác minh)

N = **65 ca chấm điểm** (30 Applicable / 35 Not Applicable), **32 CVE**, đóng băng
`af6beef6…`; `Unknown` = `U_A + U_N`.

| Phương pháp | Phát hiện đúng dương | Báo nhầm | Unknown |
|---|---|---|---|
| CPE | 14 | 3 | 36 |
| Advisory | 13 | 2 | 38 |
| Patch | 14 | 2 | 37 |
| Advisory + quan sát | 8 | 0 | 44 |
| Fusion v1 | 8 | 0 | 43 |
| Nuclei V12 | 11 | 0 | 54 |

Nguồn duy nhất: `experiments/fusion-v2/baseline/baseline-v1-n65/metrics.json`
(`n_cases: 66`, `n_labels: 30/35/1`, N = 65 sau khi loại 1 ca Unresolved).
Fusion v1 vs advisory + quan sát: TN **14 vs 13**, TP **8 = 8**, Unknown **43 vs 44**
→ loại trừ đúng thêm **1 ca**.

---

## 3. Nguồn dẫn trên slide 4

| Nguồn | Liên kết | Ghi chú |
|---|---|---|
| NVD — CPE / CVE | https://nvd.nist.gov/vuln/detail/CVE-2024-10924 | Nguồn CPE + dải affected |
| Wordfence — CVE-2024-10924 | https://www.wordfence.com/blog/2024/11/really-simple-security-vulnerability/ | Bản gốc trả **HTTP 202** (Cloudflare) khi lấy snapshot 2026-10-11; workspace lưu fallback có nhãn — xem `data/public-snapshot/manifest.md` |
| ProjectDiscovery — Nuclei | https://docs.projectdiscovery.io/opensource/nuclei/overview | Tổng quan tool |
| ProjectDiscovery — matchers | https://docs.projectdiscovery.io/templates/reference/matchers | Cơ sở phân biệt nhánh version / feature / impact |

---

## 4. Bản đồ bằng chứng (tóm tắt — chi tiết ở `traceability-map.md`)

| Slide | Nội dung | Nguồn chính |
|---|---|---|
| 1 | Bài toán, chỉ có URL + CVE | `context/PROJECT.md` §2–§3; D-003 |
| 2 | Hai câu hỏi; 3 kết quả; Unknown ≠ an toàn | `context/PROJECT.md` §7; `notes/ket-luan-2-muc-2026-11-04.md`; D-072 |
| 3 | 1 CVE → nhiều ca; scanner HTTP / GT riêng | `notes/ground-truth-protocol.md`; `context/CURRENT_STATE.md` §156 |
| 4 | 5 baseline | D-016; `experiments/methods/methods.py`; NVD / Wordfence / ProjectDiscovery |
| 5 | Fusion v1 = B + P | `notes/fusion-design-2026-10-10.md`; D-019; `experiments/methods/methods.py` |
| 6 | Demo 1 ca × 6 phương pháp | `notes/ra-offline-10924-2fa-2026-11-06.md`; `.../captures-v2/CVE-2024-10924/...`; `.../predictions.json` |
| 7 | Bảng N = 65 | `experiments/fusion-v2/baseline/baseline-v1-n65/metrics.json` |
| 8 | Ưu / giới hạn | cùng `metrics.json`; `reviews/Phan_loai_Nuclei_theo_muc_bang_chung_2026-10-28.md` |
| 9 | Fusion v2 (đề xuất) | `methodology/fusion-v2-agentic-flow-2026-11-06.md`; D-075 |
| 10 | Chốt + RQ v2 | `context/HANDOFF-NEXT-PHASE-2026-11-07.md` §0–§3; `metrics.json` |

---

## 5. Giới hạn phải nói khi trình bày (không giấu)

1. **65 ca chấm điểm ≠ 70 ca lab.** 70 ca / 32 CVE là bộ lab; 4 ca `12640/12641__config_on`
   bị loại theo D-068 và 1 ca `CVE-2019-6341` là Unresolved (D-024) → 65 ca vào mẫu số.
2. **Số ở slide 7 là bộ số lịch sử** (D-068/D-069, đóng băng `af6beef6…`), **giữ riêng**
   khỏi lượt benchmark qua ingress đang chuẩn bị (D-076/D-077). Không trộn hai bộ.
3. **Fusion v2 (slide 9) là HƯỚNG ĐỀ XUẤT** (D-075 PROPOSED), chưa có benchmark đầy đủ.
   Demo chính của buổi là slide 6 (Fusion v1, đã đo).
4. **Nuclei V12** là baseline lịch sử, chạy ngoài vòng LLM; “Unknown” khi template không match
   không có nghĩa là an toàn.
5. **Fusion v1 chỉ hơn advisory + quan sát đúng 1 ca loại trừ** — nói đúng mức này, không thổi phồng.
6. **Đánh giá chưa hoàn toàn held-out**; hai ca XSS vẫn Unresolved; một số ca có điều kiện
   fixture mô phỏng (Roundcube 12640/12641, LiteSpeed hash) — xem `notes/bao-cao-tien-do-2026-10-19.md` Appendix A.

---

## 6. Build / kiểm tra lại

```bash
# từ thư mục gốc workspace
node outputs/slides/2026-11-07-seminar-lab/build-deck.js

python3 .opencode/skills/pptx/scripts/office/validate.py \
  outputs/slides/2026-11-07-seminar-lab/rq-c1-seminar-2026-11-07.pptx

cd outputs/slides/2026-11-07-seminar-lab
python3 ../../../.opencode/skills/pptx/scripts/office/soffice.py --headless \
  --convert-to pdf rq-c1-seminar-2026-11-07.pptx
pdftoppm -jpeg -r 110 rq-c1-seminar-2026-11-07.pdf slide
```

- Font: **Cambria** (tiêu đề) + **Calibri** (thân) — cả hai trong safe-list, có bản thay thế
  metric-compatible (Caladea/Carlito) nên QA overflow đáng tin.
- Màu: ink `0E1F33`, navy `1C3A5E`, accent `B45309`; đỏ `A32A22` / xanh `1E6B50` / xám `7B8592`
  chỉ dùng cho nghĩa Applicable / Not Applicable / Unknown.
- Mỗi paragraph một run (tránh lỗi pptxgenjs 4.0.1 sinh `<a:pPr>` thứ hai).

## 7. Việc cần làm trước khi trình

- [ ] Điền tên người trình bày nếu muốn (hiện slide 1 không có tên — deck cố ý mở bằng câu hỏi).
- [ ] Chạy thử `harness.py load` trên máy chiếu; nếu lỗi, dùng bảng backup ở §1.
- [ ] Mở `predictions.json` sẵn ở tab thứ hai để không phải gõ lệnh khi đang nói.
- [ ] Kiểm tra âm lượng phòng: slide 1 và 10 nền tối, còn lại nền trắng.
