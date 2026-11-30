# Rà soát kết quả và diễn giải d095b — 2026-11-18

## Kết luận

Các số đo và phân rã TP được xác nhận từ artifact. Không có cơ sở kết luận v2 kém hơn
toàn diện, cũng chưa có cơ sở kết luận v2 tốt hơn toàn diện. **Nuclei có recall/F1 dương
cao hơn; v2 đưa ra nhiều kết luận xác định hơn, gồm 13 TN.** Hai tập TP không bao hàm nhau.

Phải sửa luận điểm “recall không so trực tiếp được / abstain giúp baseline thắng recall”.
D-026 và metrics.py đã giữ Unknown-on-positive trong mẫu số: recall vẫn so được trên cùng
29 ca Applicable. Chất lượng witness là một câu hỏi khác với sự trùng nhãn của dự đoán.

Review chỉ đọc artifact, tính lại offline, kiểm hash; không lab/SSH/API/scan/benchmark mới.
Không đổi accepted decision, metric, GT, manifest hoặc raw run artifacts. Không tái chạy pytest;
867 pass là báo cáo lịch sử của d095b, không phải kết quả review này.

## 1. Kiểm chứng số liệu và custody

- Manifest `9a3b8203475d534eb71e7fe0680ed01aab79e5f909af89ec6a37de5c8aff84e5`;
  RUN-REPORT `a68245340ad332c5b2e5a18a93e60a4c14a215ac5f0b575e9130e2f05d65a893`;
  SHA256SUMS `e74abdcd22d15c1e2ac82aba2c09a6df76246502e1781d4f5633676cb3a2004b`;
  Phase1 results `7b35bf64d6ce5234e9517193efe89acb653ab0436421b4a3412c88a699f51cb0` khớp.
- 66/66 code pins local khớp. **3,275 entry SHA256SUMS được kiểm qua WSL
  `sha256sum --quiet --check SHA256SUMS`, rc0**. Lỗi ban đầu khi đọc tên file có dấu `:` bằng
  Win32 là giới hạn truy cập đường dẫn, không phải bằng chứng thiếu/mất file.
- Tính lại bằng `experiments/methods/metrics.py` thật, GT frozen và dự đoán Phase1/result file
  mỗi profile (error/partial→Unknown theo scorer): confusion và scores khớp cả ba method.
- D095b đã sửa các lỗi runner chính của review 17/11. Nhận định “chưa đủ điều kiện chạy runner
  d095 cũ” không được dùng như trạng thái hiện tại của bản d095b đã sửa/chạy.

| Method | TP | TN | U_A | U_N | Recall | F1 | Coverage |
|---|---:|---:|---:|---:|---:|---:|---:|
| nuclei_only | 10 | 0 | 19 | 34 | .3448 | .5128 | .1587 |
| v2-on-nogen | 8 | 12 | 21 | 22 | .2759 | .4324 | .3175 |
| v2-on | 8 | 13 | 21 | 21 | .2759 | .4324 | .3333 |

Cả ba FP=FN_def=0 trên lượt này. Đây là số quan sát trên cohort, không chứng minh precision=1
ở population khác. Coverage v2-on bằng 2.1 lần baseline, không đồng nghĩa mọi loại kết luận đều
tốt hơn: nó có thêm TN nhưng bỏ lỡ thêm hai ca dương tính theo nhãn đánh giá.

## 2. Recall so được; abstain không mang lợi thế recall

`experiments/methods/metrics.py:17–22,62–74` và D-026:

```
recall = TP / (TP + FN_def + U_A)
nuclei = 10/(10+0+19) = 10/29
v2-on  =  8/( 8+0+21) =  8/29
```

Baseline cao hơn **2/29 = 6.90 điểm phần trăm recall**, thật theo protocol hiện hành.
Unknown trên ca dương làm giảm recall; không thể thắng recall chỉ nhờ trả lời ít.
Abstention có thể làm precision trên các câu trả lời dương chọn lọc khó diễn giải nếu đứng một mình,
nhưng phải trình kèm recall/coverage. Không dùng nhận xét đó để phủ nhận chênh recall đã đo.

F1 đúng là biến đổi đơn điệu của recall khi precision=1 (`F1=2R/(1+R)`). Điều này không vô hiệu
F1; nó cho biết F1 không phản ánh thêm lợi ích TN. Cần đọc cả bộ metric frozen và bảng per-case,
không chọn một metric để tuyên bố thứ hạng toàn diện.

## 3. Phân rã đúng: 10 − 4 + 2 = 8

Hai phương pháp có 6 TP chung. Baseline-only: 25213-vuln, 6553-active, 6553-inactive, 28000-vuln.
V2-only: 1001000-vuln, 3460-vuln. Cả hai profile v2 có cùng tám TP.

### 25213: đúng khi v2 giữ Unknown; điểm baseline vẫn là TP theo nhãn

Failed-upload `added:[]` + `errPerm` không xác minh impact upload, đúng D-094. Unknown của v2 là
phù hợp contract/G7. Tuy nhiên GT của ca vẫn Applicable và baseline stock đã khóa rule
matched→Applicable: dự đoán đó **vẫn là TP trong metric hiện hành**. Có thể gọi đây là
“label agreement không kèm upload-success witness”, không tự đổi thành FP hoặc xoá nó khỏi recall.

Không suy “GT sai” từ một request thất bại; cũng không suy “baseline recall phồng” chỉ từ việc
baseline dùng tín hiệu version/reachability. D-091/D-092 vốn cho baseline giữ luật riêng và phân loại
bằng chứng hỗn hợp. Muốn kiểm định tính phân biệt của tín hiệu cần control độc lập, không đổi nhãn
hoặc mẫu số hậu nghiệm để ưu ái v2.

### 6553: có lý do abstain, nhưng chưa chứng minh toàn bộ là trần quan sát

- `amh` có `verifier_provider_error`/timeout; sửa lỗi này không tự chứng minh ca sẽ thành TP.
- Cả `amh`/`s8k` Nuclei đã chạy/match/parse, nhưng claim gặp `response_complete=None`.
  Native dump là response chunked, không response Content-Length; bản dump body rỗng không chứng minh
  đã nhận terminating chunk. Không được nới completeness gate để chấp nhận empty body.
- Recon là request riêng có dữ liệu incomplete 0/63, nên Unknown của nhánh đó có căn cứ.
  Không nhập native thiếu metadata chunked và recon incomplete 0/63 thành cùng một hiện tượng.
- Vì vậy cần audit khả năng đo/truyền framing metadata trước khi kết luận đây hoàn toàn là
  giới hạn quan sát bất khả khắc phục hoặc một lỗi chỉ cần sửa timeout.

Nguồn: `v2-on/runs/amh/assess-report.json:68,350,885`; `s8k/assess-report.json:345,880`.
Stock template 6553 không có affected-version comparison; product name + empty-body sink chỉ
là tín hiệu reachability, không tự chứng minh effect. Đó là giới hạn witness, không đổi confusion.

### 28000: version đã route đúng; thiếu P_i

`v2-on/runs/584/ledger.jsonl:22` nhận version 6.3.0.1 từ Nuclei, report có **B=True**.
Unknown còn vì `p_nopriv_async_handler` pending/body `0` nhập nhằng và `p_crawler_config_on`
chưa có bằng chứng (`assess-report.json:159,164,705`). Chưa có cơ sở gọi đây là bug routing version→B.
Chỉ có thể sửa thành TP nếu thu được bằng chứng hợp lệ trong access model, không tự đặt P_i=True.

### Hai TP riêng của v2 là inferred từ recon

- 1001000: WordPress 4.7.1 + REST root reachable (`q7r/ledger.jsonl:18,24`), không impact confirmation.
- 3460: version 2.6.6 + registration form (`3sd/ledger.jsonl:29,34`), không admin-created impact.
  Native tool của 3460 còn có adapter ValueError trước launch, trong khi assessment vẫn completed
  và kết luận bằng recon (`3sd/assess-report.json:520,821`). Lỗi tool có thể bị che nếu chỉ nhìn run_status.

Tám TP v2-on gồm **3 confirmed** (7600,10692,28121) và **5 inferred**
(1001000,24917,23752,3460,10924). “Inferred” là đường kết luận được chấp nhận, không phải lỗi;
nhưng không nên mặc định mọi TP v2 đã có effect witness hoặc mạnh hơn mọi TP baseline.

## 4. Generation và attribution

Funnel không phải “23 draft hợp lệ bị chặn hết vì fixture”:
**23 calls = 5 provider errors + 11 terminal output_valid/pending + 7 gate rejects**.
Output-valid 18 là cumulative (11 pending + 7 reject), không phải 18 template executable.
Không candidate nào được admission/dispatch; do đó chưa có bằng chứng lợi ích phát hiện từ template
model-sinh trên lượt này. Hai profile có cùng TP set; chênh một TN là lỗi vận hành của fixed6553
ở nogen. Tokens on tăng khoảng **11.1%** (1,893,519 vs 1,704,689); không thể quy chênh TN cho generation.

+3 TP vs D-091 đi cùng log tool trước không được gọi, nay gọi và có accepted impact. Đây là
bằng chứng chẩn đoán mạnh cho acquisition/integration; không nên viết “không phải phương pháp”:
scheduler, collection và conclusion là các thành phần của phương pháp. Chưa có ablation/repetition
để tách riêng causal contribution của parallel scheduling, các fix tích hợp và biến thiên LLM.
v2-off cũ chỉ historical nên chưa phải control hiện hành cho hiệu ứng native tools.

## 5. Hoàn tất execution không đồng nghĩa custody/semantic errors bằng 0

- `63 assess_ok` là mức process/driver; inner status vẫn có 6 partial+1 error ở nogen,
  4 partial+1 error ở on. Scorer giữ chúng ở Unknown, không bỏ khỏi mẫu số.
- Ledger 126/126 restore_ok=true và 34 state workflows rc0 được xác nhận. Nhưng raw p2-state
  của nogen đã bị on ghi đè và chưa được copy vào workspace: ledger chứng minh checks đã chạy theo
  log, không phục dựng được bytes đã mất. Đây là hạn chế custody thật, không chỉ cosmetic filename.
- RUN-REPORT §10.1 nêu 8942-fixed khác giữa hai profile là sai cho lượt này: cả hai đều NA/completed;
  thay đổi Unknown→NA là so nogen với D-091. Không sửa raw report đang nằm trong checksum;
  ghi erratum tại review này.
- RUN-REPORT §3.3 câu “No impact_confirmed=True accepted … anywhere” cần giới hạn **cho 25213**;
  ba CVE khác có accepted impact đúng thiết kế. README hash stale và redact state mới vẫn còn TODO.

## 6. Đoạn kết quả có thể dùng

> Trên cohort 63 ca, nuclei_only đạt recall Applicable 34.48%, cao hơn v2-on 27.59%; v2-on có
> coverage 33.33% so với 15.87% và xác định đúng 13 ca Not Applicable. Hai phương pháp có sáu TP
> chung và các TP riêng, nên không phương pháp nào bao phủ toàn bộ TP của phương pháp kia.
> Audit per-case ghi nhận các stock match không đủ xác nhận impact, cùng các giới hạn bằng chứng
> và lỗi vận hành của v2. Ba TP v2 được xác nhận bằng impact, năm TP qua suy luận version/precondition.
> Generation chưa có candidate được admission; lượt đo đơn chưa chứng minh ưu thế tổng thể hoặc
> lợi ích phát hiện bổ sung của nhánh sinh template.

Artifact tính lại (không raw secret): `reviews/artifacts/d095b-labels-vs-evidence-2026-11-18.json`.
Đề nghị trước tiên sửa cách diễn giải, ghi errata và hoàn tất redact/custody; audit robustness,
framing và evidence gap thành việc riêng. Không chạy thêm hoặc tune để “phải vượt 10 TP”.
