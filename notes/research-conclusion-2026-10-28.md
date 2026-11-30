# Research conclusion — RQ-C1 (khung chương Kết luận)

> Ngày: 2026-10-28. Đây là **khung narrative kết luận** của đồ án, tổng hợp từ phiên thảo luận.
> Trạng thái: **draft framework** — phần Arm U là **fact đã đo** (V12), phần Arm S là **projection
> (chưa chạy, D-040 pending)**. Phân biệt rõ **fact / projection / assumption**. Chưa phải văn bản
> chính thức của luận; dùng làm nền để viết chương Kết luận sau khi Arm S + mọi việc hoàn tất.

> **Đính chính diễn giải 29/10/2026:** Nuclei là scanner theo template, không có mức bằng chứng cố định. Bỏ cách xếp nguyên V12 thành “nấc 3 / khai thác”, và bỏ đối lập “Nuclei trả lời exploitation, Fusion trả lời applicability”. Sửa theo D-051 và `reviews/Ra_soat_lai_vai_tro_Nuclei_2026-10-29.md`; số liệu V12 không đổi.

---

## 1. Câu hỏi nghiên cứu (gốc)

*"Một CVE có **thực sự áp dụng** cho một triển khai web cụ thể không — đánh giá ở mức 2
(affected version + điều kiện tiên quyết thỏa), trong phạm vi thao tác thu thập được công bố?"*

Mục tiêu là suy luận applicability, không mặc định xác nhận khai thác thành công. Biên thao tác cụ thể còn phải diễn đạt nhất quán, nhất là đầu dò disclosure 23752 của Fusion theo D-051; chưa được khẳng định toàn bộ Fusion không bao giờ kích hoạt tác động lỗ hổng.

Phân biệt 3 mức (phải giữ rõ suốt luận): **Affected version** (version ∈ dải) ≠ **Applicable**
(affected + điều kiện thỏa) ≠ **Exploitable** (đã khai thác thành công).

## 2. Khung 2 chiều

Phân biệt **mô hình truy cập** với **cơ chế đánh giá**. Mức 1–3 mô tả bằng chứng của từng kiểm tra/kết quả, không phải nhãn cố định của tên công cụ.

- **Truy cập:** Arm U quan sát HTTP; Arm S dự kiến bổ sung quan sát nội bộ được phép, có nguồn và đúng state. Protocol đợt 1 đã đóng băng theo D-055, dữ liệu/kết quả Arm S chưa được đo. Không đồng nhất quan sát nội bộ với chép định nghĩa ca từ registry.
- **Cơ chế:** đối chiếu phiên bản, suy luận điều kiện, hoặc thực thi kiểm tra theo template. Một template có thể dùng bất kỳ loại bằng chứng nào trong ba mức, tùy request và nhánh matcher thực tế.

| Cơ chế đánh giá | Arm U | Arm S |
|---|---|---|
| Đối chiếu phiên bản (cpe/advisory/patch) | Đã đo | Dự kiến cùng luật, thêm phiên bản nội bộ được xác minh |
| Suy luận điều kiện (advisory_observed/fusion) | Đã đo | Dự kiến cùng luật, thêm facts triển khai được xác minh |
| Scanner theo template (Nuclei V12) | Đã đo, bằng chứng hỗn hợp | Harness hiện giữ kết quả quét đã lưu làm tham chiếu HTTP; chưa đo scanner được cấp quan sát nội bộ |

Không có một nhánh benchmark mức 3 thuần nhất chỉ vì V12 cho phép một nhóm template có thao tác khai thác. Quyền được chạy, request thực sự đã gửi, điều kiện match và mức tác động đã xác minh phải ghi riêng.

## 3. Kết quả đo được (Arm U, V12) — sáu phương pháp

| Phương pháp | TP | FP | TN | Recall | Precision | Coverage |
|---|---:|---:|---:|---:|---:|---:|
| cpe_only | 14 | 3 | 12 | .43750 | .82353 | .42029 |
| advisory_only | 13 | 2 | 12 | .40625 | .86667 | .39130 |
| patch_only | 14 | 2 | 12 | .43750 | .87500 | .40580 |
| advisory_observed | 8 | 0 | 13 | .25000 | 1.00000 | .30435 |
| fusion | 8 | 0 | 14 | .25000 | 1.00000 | .31884 |
| nuclei_only (V12, template) | 11 | 0 | 0 | .34375 | 1.00000 | .15942 |

Nguồn: `experiments/methods/output/benchmark-v12/metrics.json`; 69 ca chấm, 32 ca Applicable. Precision 1.0 là quan sát trên mẫu, không phải bảo đảm. Recall giữ Unknown trên ca dương trong mẫu số.

- **FP của nhóm so phiên bản** = 2 config-blocked (`41773__default`, `10924__2fa_off`) + 1 false-mapping
  (`1001000__fixed` — CPE liệt 4.7.2 sai); advisory/patch né được false-mapping, còn 2 config-blocked.
- **Nuclei recall .34375 > Fusion .25** trong cấu hình đã đo. Không giải thích chênh lệch bằng “Nuclei phải khai thác”. Nuclei TN=0 vì hợp đồng matched→Applicable, còn lại→Unknown; không-match không được diễn giải là an toàn.
- 11 TP thuộc 10 CVE ID, bằng chứng hỗn hợp: 28000 khớp nhánh readme/version; 6553 khớp body rỗng, không chứng minh RCE; 41773 khớp LFI; 25213 khớp phản hồi chấp nhận upload, chưa chứng minh thực thi mã. TP theo nhãn benchmark không tự xác nhận mức bằng chứng của matcher.

## 4. Dự kiến (Arm S — projection, chưa chạy)

Arm S có thể bổ sung phiên bản và cấu hình chưa thấy qua HTTP. Chưa có phép đo để hứa recall tăng tới một cận trên hoặc giữ precision 1.0. Các baseline phiên bản cũng phải được cấp cùng thông tin phiên bản nội bộ; capability và giả định actor vẫn phải phân biệt.

Muốn quy delta cho quyền quan sát, cần tách D-047 mapping amendment và mọi thay đổi giả định actor khỏi thay đổi dữ liệu truy cập. Giữ Arm U cũ, kiểm Arm U với cùng mapping dùng cho S rồi mới so sánh. Nuclei V12 giữ làm tham chiếu HTTP đã đo trong harness hiện tại; điều đó không chứng minh engine Nuclei không thể sử dụng thông tin nội bộ trong một cấu hình khác.

## 5. Ba insight cốt lõi

1. **False-mapping là bài toán hạng nhất, đo được.** Dữ liệu dải máy sinh (CPE) sai off-by-one
   (32243) / wrong-CPE (1001000); vendor statement (advisory) + code (patch) sạch hơn. ⇒ *chất lượng
   nguồn dữ liệu là giới hạn thật, không phải bug để vá.*
2. **Đa nguồn không phải điểm mấu chốt — quan sát (E6) mới là.** Fusion hơn advisory_observed đúng
   **+1 TN**; 3 nguồn dải (CPE/advisory/patch) cho recall ~nhau (0.44/0.41/0.44). ⇒ *giá trị fusion
   nằm ở quan sát điều kiện, không phải gộp nhiều nguồn.*
3. **Cơ chế và phạm vi cấu hình phải ghi rõ.** Nuclei V12 là baseline theo template cố định; Fusion là luật suy luận trên các nguồn/facts theo mapping. Sự khác nhau trong benchmark không chứng minh Nuclei chỉ trả lời exploitation hoặc không thể kiểm điều kiện triển khai. Template cũng chứa logic kiểm tra; đóng góp phải được đánh giá ở mô hình điều kiện, nguồn bằng chứng, Unknown và kết quả đối chứng, không ở tên engine.

## 6. Đóng góp (trung thực, không thổi)

1. **Benchmark có artifact tái lập**: 32 CVE / 70 case, hiện đã đo Arm U; GT từ single-researcher sandbox reproduction theo D-011, có snapshot/manifest/hash. Arm S là phần đánh giá đang chuẩn bị, chưa tính như kết quả hoàn tất.
2. **Đối chứng sáu phương pháp** trên cùng nhãn, với cơ chế và phạm vi bằng chứng được mô tả rõ.
3. **Quan sát trên mẫu hiện tại** về sai khác nguồn dải, Unknown và điều kiện triển khai; chưa chứng minh hai nguyên nhân là giới hạn trội của mọi phương pháp/triển khai.
4. **Fusion** suy luận applicability mức 2, đạt **0 FP, recall .25, 14 ca âm đúng** trên V12. Mô tả phạm vi thao tác cụ thể; biên 23752 còn mở, chưa gọi toàn bộ Fusion tuyệt đối không khai thác.

## 7. Giới hạn (viết thẳng)

- 32 CVE → n=1 cho vài divergence (1001000); tỷ lệ lệch thật chưa rõ tới khi mở rộng 60→90→100.
- Arm S là projection tới khi chạy + TA confirm framing.
- Nuclei chưa đạt trần engine (template pin + deployment lab); không gọi "trần năng lực".
- Nuclei theo template không tự thuộc mức 3; một match cũng không tự xác nhận toàn bộ tác động được nêu trong tên CVE. Cùng request phải được phân loại thao tác nhất quán giữa Nuclei và Fusion.
- Nhãn GT = single-researcher lab reproduction (không 2-labeler) — limitation đã ghi D-011.

## 8. Kết luận (một đoạn)

> Kết quả Arm U cho thấy các phương pháp khác nhau về recall, precision, coverage và khả năng đưa ra kết luận Not Applicable có căn cứ. Nuclei V12 là scanner theo template với mức bằng chứng hỗn hợp, không phải một nấc khai thác mức 3 thuần nhất. Fusion và advisory_observed suy luận điều kiện triển khai; lợi ích đa nguồn riêng của Fusion trên mẫu hiện tại chỉ là một TN. Phần Arm S sẽ kiểm tra ảnh hưởng của quan sát nội bộ theo cùng phạm vi so sánh, chưa có kết quả để khẳng định mức tăng hay ưu thế. Kết luận phải dựa trên bằng chứng thực tế và giới hạn của từng cấu hình, thay vì gán một mức cố định cho tên công cụ.
