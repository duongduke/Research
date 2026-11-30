# Đánh giá Fusion v2 fix-v1 — 03/11/2026

**Kết luận:** attribution được xác nhận về phân loại lỗi; fix-v1 chưa đủ điều kiện kỹ thuật để chuyển ngay sang pilot. Có hai lỗi P1 và một lỗi P2 đã tái lập offline. Response kiểm thử là tổng hợp, không phải benchmark mới hoặc FP/FN đã đo từ DeepSeek thật.

Nguồn: context §140, D-070, spec/implementation note fix-v1, code, phase14 tests, campaign attribution, baseline N=65 và freeze manifest D-069. Chat tham chiếu chưa đọc được qua `read_thread`; review dựa trên workspace và báo cáo người dùng.

## 1. Findings trước pilot

**F1 — P1: incomplete-empty vẫn có thể tạo claim True được phần mềm accept.**

`experiments/fusion-v2/rules/verifier.py:393–396` bỏ qua contract check nếu probe không có executable contract; cuối hàm vẫn có thể trả accepted (`:458`). Live v4 không có `probe_direct_file_reachable`, và verifier không có gate `response_complete`.

Tái lập bằng Services, LiveAdapter/FakeTransport, RawManifest và `claims.accept()` thật: HTTP 200, Content-Length 63, received 0, complete=false; record giữ đúng metadata và marker incomplete, nhưng proposal tổng hợp `p_plugin_files_present=True` vẫn được accepted/True, `contract_checks=null`. Mapping `notes/collector-mapping-30cve.md:2502` đòi HTTP 200 **với body rỗng**, không phải chỉ nhận được 0 byte. D-070 §2b cũng không coi partial response là valid empty success. Prompt/annotation chưa cưỡng chế điều này. LLM verifier được gọi sau software acceptance; kết quả gọi không thay thế gate ledger (`runtime/coordinator.py:637–689`).

Yêu cầu sửa: giữ partial response làm evidence, nhưng claim cần chứng minh body rỗng không được True khi response chưa nhận đủ. Thể hiện yêu cầu theo condition/probe contract hoặc validation tương đương, không dựa trên GT/case ID. Không cấm mọi claim từ partial response: header/status/token đã nhận có thể đủ cho điều kiện khác. Kiểm acceptance thật với complete-empty, incomplete-empty, partial-nonempty và trang rewrite 200. Đây là đường nhận evidence không đủ đã chứng minh, chưa phải FP live.

**F2 — P1: span quá lớn bị bỏ, làm contract trên excerpt đảo chiều.**

`adapters/live.py:343–345` dừng khi span đã gộp vượt MAX_WINDOW_BYTES = 12000. Body UM tổng hợp có page-id-6 trong head và marker phía sau; các cửa sổ gộp thành một span lớn rồi bị bỏ:

| Đầu vào contract UM | true_match | false_match |
|---|---|---|
| Response đầy đủ | true | false |
| Excerpt mới | false | true |

Thực đo offline: windows=[], excerpt 8023 byte. Negative lookahead về sự vắng mặt um-form trở thành đúng sau khi phần chứa form bị cắt. Chưa suy ra verdict CVE end-to-end.

Yêu cầu sửa: bảo toàn witness bằng span nhỏ, không bỏ toàn bộ merged span. Nếu giới hạn không giữ đủ, ghi view thiếu coverage và không dùng sự vắng mặt trong excerpt để hỗ trợ False. Kiểm cả True/False/ambiguity, không chỉ tín hiệu dương. Không sửa frozen mapping/rule CVE để đạt verdict mong muốn.

**F3 — P2: literal xuất hiện trước match thật vẫn làm mất version.**

`adapters/live.py:314–322` chỉ lấy literal đầu tiên sau head. Response có `content="other"` khoảng 9000 ký tự, `WordPress blog` khoảng 15000, rồi generator thật khoảng 24000: raw extracted=5.8.2/true_match=true, excerpt extracted=null/true_match=false.

Yêu cầu sửa: chọn span của match contract thực, bảo toàn tín hiệu đối nghịch/ambiguity; literal chỉ trợ giúp tìm kiếm. Nếu không bảo toàn đủ vì giới hạn, không tuyên bố view đã giữ tín hiệu. Phase14 tests hiện chưa phủ anchor lặp này.

## 2. Xác nhận và giới hạn kiểm chứng

- Rebuild attribution trong bộ nhớ cho 21 entry; primary defects/summary khớp: excerpt-truncation 12, transport-incomplete 6, redirect-block 3.
- Đếm trực tiếp campaign CSV: 20 planner-stop-error; tất cả case tương ứng Unknown trong baseline fusion N=65, đóng góp recall delta=0. Danh sách đầy đủ còn có CVE-2020-25213__fixed (1 lần), thiếu ở báo cáo tóm tắt. Count đúng: 6340=8, 5798=5, 8942=3, 29447=2, 28121=1, 25213=1; implementation note §5 đang sai một số count.
- `build_attribution_7delta.py --check` trả rc=1 trên Windows. Diff đã kiểm: 22 chuỗi path metadata khác separator (21 run_dir + 1 path scope), không đổi summary/defect. Chuẩn hóa path cho checker portable; không ghi đè attribution lịch sử để che khác biệt.
- V3 backup khớp 53396058…; v4 khớp 0911e3f3…. Recon 8192 có trong cấu hình/loader; đường redirect:evidence không follow đích theo code đã đọc.
- `python -m pytest tests/ -q -p no:cacheprovider` chưa chạy được: Python local thiếu pytest. **297 passed là số trong báo cáo**, chưa được reviewer tái chạy. Reproductions chạy trực tiếp Python 3.12 thành công.
- Không live/DeepSeek/SSH/scanner/benchmark/commit; không sửa runtime/mapping/methods/metrics/GT/campaign.

Script: `reviews/fusion-v2-fix-v1-audit-2026-11-03.py`.
Output: `reviews/artifacts/fusion-v2-fix-v1-2026-11-03/audit.json`.

## 3. Versioning

Freeze vẫn af6beef6…. 40/46 tệp pin khớp, 6 mismatch: adapters/live.py, config/agents.example.yaml, config/evidence-contracts-live.json, runtime/executor.py, runtime/raw_manifest.py, runtime/transport.py. Đây là thay đổi sau campaign, không tự thân chứng minh kết quả cũ bị sửa.

Git hiện chỉ có commit cũ; cả experiments/fusion-v2/ đang untracked. Chưa xác minh một bản đầy đủ source D-069 ở nơi khác. Commit/archive hiện tại chỉ lưu fix-v1, không khôi phục source D-069.

1. Lưu snapshot riêng bản hiện tại, ghi rõ fix-v1 trước sửa tiếp; giữ manifest D-069/campaign cũ. Commit phạm vi rõ, không gom mọi thay đổi workspace.
2. Tìm source đúng thời điểm campaign trong bản copy/VM/backup còn lại. Chỉ nhận là D-069 khi mọi tệp pinned khớp manifest cũ; giữ byte/line ending khi kiểm. Review chưa truy cập VM.
3. Không tìm được thì ghi rõ giới hạn tái lập source; không dựng snapshot giả bằng revert theo trí nhớ hoặc suy source từ hash.
4. Sau sửa F1–F3, tạo commit/archive và manifest **mới**, path/ID/timestamp thật, pin code/config/contract/model/request/retry/skill + pilot/state schedule. Không chạy builder hiện tại đè manifest cũ: builder hard-code D-069/v3/time cũ và OUT vẫn là benchmark-freeze-manifest.json (`build_freeze_manifest.py:31,33,177`).

## 4. Khuyến nghị ba điểm chờ

**(a) Pilot:** hoãn khuyến nghị chạy ngay tới khi F1–F3 được sửa/kiểm offline và source mới được freeze. Sau đó 1×8 (7 delta + 10924 2FA-on control) là phạm vi chẩn đoán hợp lý. Giữ mọi attempt/error/Unknown; verify state trước và restore exact sau từng batch. Không lấy việc phục hồi cả 7 verdict làm điều kiện thành công; nếu 6553 vẫn incomplete thì Unknown có thể đúng. Subset được chọn sau khi biết lỗi không phải efficacy benchmark độc lập hay thay thế 3×65. Review không cấp quyền lab.

**(b) Deterministic control:** giữ trong kế hoạch, chưa trộn implementation vào hardening/pilot. Cần cùng observation/excerpt/contract/scope và logic kết luận; phần chưa implement/thiếu bằng chứng →Unknown, không lấy GT/reference predicate lấp vào. Dùng evidence do LLM planner đã chọn chỉ đối chứng **khâu diễn giải trên evidence đó**, không cô lập giá trị planner/toàn bộ multi-agent pipeline. D-071 là đề xuất, chưa phải phương pháp/kết quả accepted.

**(c) Git:** ưu tiên source+manifest đúng version trước pilot; commit hiện tại không thay thế phục hồi source D-069. Review chưa commit/archive version.

Thứ tự khuyến nghị: bảo toàn bản hiện tại → sửa completeness/evidence view → kiểm offline → freeze source mới → pilot giới hạn → đọc trace → quyết định control/chiến dịch sau.
