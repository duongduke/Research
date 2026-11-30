# Review F1–F3, live contract v5 — 04/11/2026

**Khuyến nghị: chọn (b) với phạm vi hẹp — hoàn tất kiểm điều kiện body rỗng của 6553 trước pilot.** Các repro F1–F3 cũ đã được xử lý trong kiểm tra trực tiếp. Freeze nguồn mới hợp lệ tại thời điểm review. Tuy nhiên rewritten-200 vẫn vượt software verifier, nên chưa coi gói pilot sẵn sàng. Gate bảo thủ và giới hạn lookahead dưới đây không cần biến thành một đợt tối ưu không giới hạn.

Review dựa trên source/artifact trong workspace, báo cáo người dùng, D-070/D-071 và review 03/11. Không sửa runtime, test, contract, manifest hay nhãn; không lab/DeepSeek/commit. Các response kiểm tra là tổng hợp offline, chưa phải FP/FN live.

## 1. Những phần đã xác nhận

- F1: 200, complete=false, received=0/declared=63 → Unknown/partial; complete-empty vẫn True/accepted. Header-only partial vẫn True/accepted.
- F2: repro UM span lớn cũ giữ đủ marker bằng 6 cửa sổ, excerpt 19063 byte; contract raw và excerpt cùng true_match=true/false_match=false. Phần cửa sổ thêm nằm trong giới hạn; tổng excerpt còn bao gồm head và marker.
- F3: generator sau hai decoy cũ được giữ, extracted=5.8.2 trong cả raw và excerpt. Kiểm tra chứa hai asset version cũng giữ cả tín hiệu đối nghịch.
- `benchmark-freeze-manifest-fix-v1.json` hash **790caf5f7832ab1538cd4d7cec4e272ca7fcdf050b72f15937c0d1f6d046adc2**; toàn bộ **48 tệp** nguồn/config/input và **43 tệp test** khớp. Hai aggregate tree hash cũng khớp khi dùng path trong manifest.
- Live contract v5 khớp **bf2ddee0ce97035def8415d7726f5c9fae725587db68c1d3a6a7f756ab8fae22**; backup v3/v4 và D-069 manifest giữ hash cũ. Gọi builder với đường manifest D-069 trả **rc=2**, hash trước/sau không đổi.
- Python local vẫn thiếu pytest; số **322 passed** là báo cáo engineer, reviewer chưa tái chạy full suite. Các kiểm tra trên chạy trực tiếp bằng Python 3.12 và hàm thật; không thay bộ test bằng một pytest giả.

## 2. P1 còn lại: rewritten-200 chưa đáp ứng contract 6553

`experiments/fusion-v2/rules/verifier.py:460–461` vẫn bỏ qua executable-contract check của `probe_direct_file_reachable` vì chưa có entry. Tái lập qua Services, LiveAdapter/FakeTransport, RawManifest và `claims.accept()` thật:

| Response tổng hợp 6553 | Claim đề xuất | Software acceptance |
|---|---|---|
| Incomplete-empty, 0/63 byte | True | Unknown / partial |
| Complete-empty | True | True / accepted |
| Complete 200 + body rewrite 40 byte | True | **True / accepted** |

Mapping đóng băng tại `notes/collector-mapping-30cve.md:2502–2503` yêu cầu **HTTP 200 và body rỗng**, còn 200 với front-page/rewrite là ambiguity. Review trước đã yêu cầu control rewrite-200; spec §8 cũng ghi “rewritten-200 → theo contract”. Đây là thực thi điều kiện đã có, không phải đề xuất thêm CVE hay đổi GT. `tests/test_phase14_f1_completeness_gate.py:181–187` hiện còn assert việc accept True cho body không rỗng, nên test xanh không đóng được lỗ hổng này.

**Yêu cầu tối thiểu trước pilot:** cưỡng chế hỗ trợ True theo response thật: status 200, body đã nhận đầy đủ và body thực rỗng. Không tính độ dài excerpt để quyết body rỗng vì excerpt chứa status/header/annotation. Response rewrite/nonempty, incomplete, status không hỗ trợ hay metadata chưa đủ phải giữ Unknown theo contract hiện hành. Probe one-sided: không tạo False/NA-b từ các control âm.

Kiểm qua acceptance thật: complete-empty, incomplete-empty, partial-nonempty, complete rewrite, 403/404/500, và các claim không được hỗ trợ. Giữ request/GT/mapping/methods/metrics cũ. Nếu bổ sung executable live contract/metadata guard, bump version/hash và lưu manifest mới; không ghi đè v5/freeze 790caf để che sự thay đổi.

Đây là đường chấp nhận proposal sai điều kiện đã tái lập; chưa chứng minh LLM thật sẽ đưa proposal đó hoặc đã có một FP live.

## 3. Các giới hạn bảo thủ cần mô tả đúng

### False không đồng nghĩa với suy từ sự vắng mặt

`rules/verifier.py:539–546` hạ **mọi** False của body-dependent check trên view truncated về Unknown. Control asset `?ver=3.1.4` (đối nghịch với 3.1.3) cho:

| Body tổng hợp, cùng witness version | false_match | Kết quả claim False |
|---|---|---|
| Trang 86 byte | true | False / accepted |
| Cùng witness + 25000 byte filler | true | Unknown / partial |

Ở cả hai: ambiguity=false; bản dài có coverage_incomplete=false. Version khác là witness quan sát được, không phải token bị vắng. Vì vậy đây là gate False bảo thủ theo độ đầy đủ của view, rộng hơn yêu cầu “không suy absence từ đoạn cắt”.

Có thể giữ chính sách này cho pilot chẩn đoán nếu ghi đúng version và lý do Unknown; không bắt buộc tối ưu trước pilot. Refinement sau nên phân biệt từng nhánh/witness cần bằng chứng toàn body, không dựa chỉ vào dấu True/False. Tương tự, body_required=true + partial chặn cả token body đã nhận đủ là lựa chọn bảo thủ đúng wording §8 hiện tại, không phải P1 mới; reviewer không yêu cầu sửa khẩn cấp để tìm TP.

### coverage_incomplete=false chưa chứng minh giữ mọi tín hiệu

UM dùng lookahead nên `re.search()` có thể trả span status trong head, còn witness phía sau vẫn dựa vào literal hint đầu (`adapters/live.py:385–398`). Body có boundary-decoy `xum-formx xuser_login-7x x_wpnoncex` trước marker hợp lệ xa hơn vẫn làm raw true_match=true, excerpt true_match=false/false_match=true trong kiểm tra bộ nhớ; metadata coverage_incomplete=false, truncated=true.

Gate mới dự kiến hạ claim từ view đó về Unknown theo đường code đã đọc, ngăn tái dùng false absence. Chưa chạy full claim path cho riêng boundary-decoy, chưa thấy bằng chứng True giả từ trường hợp này. Ghi là giới hạn thu/giữ tín hiệu và sửa câu “contract signal never lost”; không dùng nó để đặt thêm mục tiêu phục hồi recall trước pilot.

## 4. Thứ tự việc tiếp theo cho engineer

1. Bảo toàn source v5 hiện tại bằng snapshot/archive có allowlist manifest; commit hiện tại chỉ lưu version này. Việc phục hồi source D-069 vẫn là công việc riêng, chưa có bản xác minh. Không cần dựng lại lịch sử để sửa lỗi hiện tại.
2. Sửa duy nhất P1 rewritten-200 theo contract 6553, chạy controls acceptance và hồi quy phù hợp. Các giới hạn bảo thủ ở §3 có thể giữ và báo nguyên trạng.
3. Đóng băng source/contract mới và **gói pilot cụ thể**: đúng 8 case/1 replicate, batch/state trước từng case, restore baseline và gate dừng. Freeze 790caf hiện pin source + **lịch 3×65 D-069**, chưa pin lịch mới 1×8; đừng dùng việc hash nguồn khớp để nói plan pilot đã hoàn chỉnh.
4. Sau khi user cho phép lab, chạy pilot một lần, giữ mọi attempt/error/Unknown. Nếu 6553 tiếp tục incomplete thì Unknown có thể đúng; không chạy bù cho đủ 7 verdict. Chưa làm deterministic control trong đợt này.

Không có phê duyệt lab/commit hoặc thay trạng thái D-071 trong review này. Khuyến nghị là **(b) hẹp → snapshot/freeze version kết quả → (a)**; phần snapshot bảo toàn hiện tại có thể thực hiện trước khi sửa. Source D-069 chưa phục hồi không được biến thành một snapshot giả gắn nhãn D-069.

## 5. Tái lập

`python -B reviews/artifacts/fusion-v2-fix-v1-followup-2026-11-04/audit.py`

Script và output cùng thư mục mới `reviews/artifacts/fusion-v2-fix-v1-followup-2026-11-04/`. Chúng dùng response tổng hợp và acceptance thật, lưu riêng với lịch sử review/campaign. Repro cũ được kiểm lại từ các hàm của script postfix, không chạy phần ghi output lịch sử. Artifact 03/11 không bị reviewer ghi đè.
