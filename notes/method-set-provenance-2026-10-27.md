# Method set (final 6) + evidence provenance + scope limits — 2026-10-27

> Ghi chú tổng hợp phiên 2026-10-27. Dùng cho phần **Phương pháp** + **Giới hạn** của luận.
> Kỷ luật: phân biệt **fact** (đã đo/đã ghi trong workspace) vs **projection** (dự kiến, chưa đo).
> Neo liên quan: D-043 → D-044 → D-045 (fold) → **D-046** (bộ 6 method). Plan: `plan/PLAN-2026-10-27.md`.

## 1. Bộ method cuối — 6 method (D-046, sửa D-044)

| Method | Level | Nguồn dải (B) | Điều kiện P_i (E6) |
|---|---|---|---|
| `cpe_only` | 1 (so version) | CPE | — |
| `advisory_only` | 1 (so version) | advisory (fold `affected[]`) | — |
| `patch_only` | 1 (so version) | fix-commit → release | — |
| `advisory_observed` | 2 (version + điều kiện) | advisory (fold) | ✅ |
| `fusion` | 2 (version + điều kiện) | advisory + CPE + patch | ✅ |
| `nuclei_only` | scanner theo template; mức bằng chứng hỗn hợp | template + request/matcher | matched→Applicable / else→Unknown |

Hai câu hỏi trả lời sạch (trục đánh giá):
- **Q1 (core RQ):** level-1 vs level-2 = *"chỉ so version"* vs *"so version + kết hợp điều kiện config"*
  = `{cpe, advisory, patch}` vs `{advisory_observed, fusion}`.
- **Q2 (source multiplicity):** *"đọc 1 nguồn + E6"* vs *"đọc nhiều nguồn + E6"*
  = `advisory_observed` vs `fusion`.

Cấu trúc hiểu là **thang ablation trên trục E6**:
- `cpe_only` = không E3, không E6 (level-1).
- `advisory_only` = có E3 (biết *tên* điều kiện), không E6 → level-1 (so dải, đối xứng cpe).
- `advisory_observed` = có E3 + E6 → level-2 (= fusion trừ CPE trừ patch).
- `fusion` = có E3 + E6 + đa nguồn dải → level-2.

## 2. Nguồn gốc 4 kênh bằng chứng (provenance — đều đóng băng + sha256)

| Kênh | Nguồn | Đóng băng ở đâu | Ghi chú trung thực |
|---|---|---|---|
| **CPE** | NVD 2.0 API (`configurations.cpeMatch`), NIST duy trì | `data/public-snapshot/CVE-*/cpe.json` (2026-10-11 + top-up 10-17) | dữ liệu máy; hay sai off-by-one (32243) / liệt sai version (1001000) — là đặc tính nguồn, không phải bug của mình |
| **Advisory** | trang công bố công khai của CVE (vendor **hoặc** security vendor bên thứ ba) | `data/public-snapshot/CVE-*/advisory.<ext>` + `advisory_ranges.json` (extraction kèm `quotes`) | vendor tự công bố (Drupal/Apache/Roundcube/Joomla); **bên thứ ba** Patchstack/Wordfence/WPScan cho nhiều WP plugin. 2/32 fetch-fail ghi rõ (25213 Trac 403, 10924 Wordfence 202 → vendor fallback). 5/32 advisory-range null (không máy-đọc) → fold sang NVD `affected[]` (D-045) |
| **Patch** | kho mã nguồn **chính thức** của sản phẩm (git/SVN công khai) | thiết kế (chưa build) | wordpress.org SVN, git.drupalcode.org, github.com/roundcube (official), apache.org SVN. **D-003 sạch**: không diff zip lab, không dùng kết quả reproduce. Giới hạn: độc lập ở mức *dải*, không độc lập ở mức *tìm fix* (hash commit từ advisory); pin cận trên, không pin cận dưới |
| **Nuclei** | template + binary ProjectDiscovery (public) | `data/nuclei_scan_v12.json` + `experiments/methods/nuclei/` (v3.11.1, templates `ecfecad2…`) | V12 là baseline chính theo D-051: trạng thái đã sửa, 11 match/TP, mức bằng chứng hỗn hợp. V10 (7 template được phép, 1 match) và V11 giữ lịch sử. Phân nhóm thao tác template không gán mức cố định cho engine hay mọi match. |

**Cốt lõi phòng thủ "có đáng tin không":** không khẳng định nguồn nào hoàn hảo. Khẳng định: (a) đúng nguồn công khai mà analyst thật dùng; (b) đóng băng + manifest + sha256 (tái lập được); (c) provenance ghi URL + `quotes`/`extraction_kind`/`scope_note`; (d) **thiếu → Unknown, không bịa**; (e) **không tin một nguồn — đối chiếu nhiều nguồn để lộ false-mapping** (đây chính là novelty).

## 3. Kết quả cấu trúc đã có (fact/insight để viết luận) — theo V12

- **Level-1 vs level-2 (core RQ Q1):** so version (`cpe`/`advisory`) recall ~0.41–0.44, precision ~0.82–0.87; so version + điều kiện (`advisory_observed`/`fusion`) precision **1.0**, recall **0.25**. ⇒ thêm quan sát điều kiện (E6) = **đổi recall lấy precision**. *(fact V7.)*
- **Level-1 vs level-1 (chất lượng dải):** `advisory` (P .8667) nhỉnh `cpe` (P .8235) vì né FP false-mapping `1001000__fixed`; nhưng recall thấp hơn (4 advisory-null → Unknown). *(fact V7.)*
  - **Caveat trung thực:** chênh lệch này đo trên **n=1** — đúng ca `1001000` mà selection ngẫu nhiên trúng. Tỷ lệ "CPE kém advisory" thực tế **chưa rõ**, chỉ tính được khi mở rộng dữ liệu (60→90→100). Trúng ca này là **tốt**: chứng tỏ **không cherry-pick** để đẹp số, và phản ánh đúng "CPE kém advisory nhưng kém ít".
- **Source multiplicity (Q2):** `advisory_observed` ≈ `fusion`, lệch đúng 1 ô `8942__fixed` (fusion TN nhờ CPE fallback) → chỉ động vào **coverage** (+1), không động precision/recall/F1. ⇒ đa nguồn dải mua được vài **âm-đúng**, không mua được **dương**. *(fact V7.)*
- **False-mapping 5.7.1 (32243):** advisory range `≤5.7.1` đúng vs CPE `endExcluding=5.7.1` sai off-by-one — nhưng **không thành ô** trong V7 vì 32243 version không quan sát được; là đặc tính dải, sẽ hiện hình ở **Arm S**. *(fact blast-radius + V7.)*
- **Bottleneck recall = P_i (E6), không phải B:** fusion `U_A=24` chủ yếu do điều kiện không quan sát được (20 structural) + version-ẩn. *(fact V6/V7.)*
- **Scanner thật (`nuclei_only`, baseline = V12, D-051):** snapshot template `ecfecad2…`; 19/32 ID CVE có template (0 version-matcher / 19 payload), WP **9/10** (thiếu 5798). Sau D-050 (sửa state + bổ sung ca thiếu) → **11 TP / 0 FP, recall .34375, F1 .5116** *(fact V12, chốt D-051)*.
  - **11 TP ∈ 10 CVE, mức bằng chứng hỗn hợp** (KHÔNG gán đồng nhất "mức 3"): 28000 chỉ so readme version; 6553 khớp body rỗng (include fail, không chứng minh thực thi mã); 41773 = LFI (không phải RCE); 25213 = upload (không chứng minh code exec).
  - **4 TP mới (V11→V12) đều từ nhóm template vốn được phép ở V10** ⇒ tăng do **sửa trạng thái triển khai**, KHÔNG phải do cấp quyền khai thác. Đếm phụ (7 template nhóm V10-allowed trên V12) = **5 TP/32 = .15625** — phân nhóm, không phải benchmark mới / nhánh "không khai thác" tuyệt đối.
  - **6340**: 406 ở cả 4 trạng thái; probe (không credential) gợi ý bất tương thích format/route, nhưng **chưa loại trừ vai trò auth** (thiếu đối chứng auth+/auth−).
  - **nuclei V12 recall .34 > fusion .25** (quan sát) — KHÔNG kết luận "phải khai thác mới đạt .34" hay "fusion là phương pháp level-2 duy nhất". Tập TP giao nhau **5 ca**.
- **Biên "không khai thác" của fusion cần nhất quán (open, chưa đổi):** đầu dò `23752` (Joomla config) của fusion trùng request với nuclei (đọc config không xác thực; mapping ghi nhận disclosure). Nên mô tả **thao tác được phép** thay vì khẳng định "toàn bộ fusion không khai thác".
- **Đính chính cách gọi 29/10/2026:** Nuclei là bộ máy kiểm tra theo template, không mặc định là tool mức 3. Xếp mức theo request/nhánh matcher và tác động quan sát được; gửi payload hoặc tên template RCE không đủ. Nhánh version trong template hybrid vẫn có thể khớp ở mức 1. Trong harness hiện tại nuclei_only không dùng server facts, nhưng đó không phải giới hạn chung của engine. Xem `reviews/Ra_soat_lai_vai_tro_Nuclei_2026-10-29.md`.
- **Bộ 6 method (D-046) = 3 so-version + 2 suy-luận-điều-kiện + 1 scanner template.** `advisory_observed` **CŨNG là level-2** (B∧P_i + E6, 8 TP/0 FP/13 TN, recall .25, bằng fusion) ⇒ **fusion KHÔNG phải phương pháp level-2 duy nhất**; lợi ích đa nguồn đo được = **+1 TN** (`8942__fixed`), không phải recall/F1.

## 4. Giới hạn: open vs closed source (phải ghi vào luận)

| Kênh | Mã nguồn đóng (vd Shopify) |
|---|---|
| CPE | ✅ NVD/CPE phủ sản phẩm đóng |
| Advisory | ✅ vendor đóng vẫn công bố advisory/changelog |
| HTTP E6 | ✅ vẫn quan sát target qua HTTP |
| Nuclei | ⚠️ tuỳ — template cho sản phẩm đóng thưa hơn |
| **Patch** | ❌ không (không repo công khai) |

- Với mã đóng, bộ method degrade còn `{cpe, advisory, fusion-không-patch, nuclei}`; fusion vẫn chạy.
- Đóng góp cốt lõi (E6 + đối chiếu đa nguồn) **độc lập với mã nguồn**.
- Đề gốc là *"detected product+version trên deployment"* → bản chất **self-hosted** (vùng CMS/framework self-hosted áp đảo open-source, D-009). SaaS đóng = bài toán khác (tenant applicability), **ngoài phạm vi**.
- Tương tự một phần cho mã đóng: **binary diffing** = "binary evidence" trong đề gốc, nhưng ngoài phạm vi (cần 2 binary + reverse-engineering) → future work.
