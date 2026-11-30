# Cải thiện đóng góp của template sinh mới

**Ngày:** 2026-11-18. **Trạng thái:** PROPOSED — D-096; chưa triển khai, chưa cho phép run mới.

Theo yêu cầu hiện tại, tập trung nhánh sinh template. Không gộp sửa mọi Unknown, mở authenticated,
bật WPScan, nới impact policy hay chạy lại toàn benchmark. D095b/raw/metric/mapping lịch sử giữ nguyên.

## 1. Vấn đề và giả thuyết cần kiểm nghiệm

Audit `reviews/Chan_doan_nhanh_sinh_template_d095b_2026-11-18.md` xác nhận 23 model calls:
**7 YAML thật + 11 model-pending không YAML + 5 provider errors**. Không phải 18 executable drafts.
Gate có cơ chế evaluator fixtures tách model, nhưng campaign chưa cấp validation material phù hợp.
Prompt/gate còn trộn matcher chứng minh một quan sát với matcher phát hiện vulnerability.

Giả thuyết đề xuất: **sinh probe theo dữ kiện còn thiếu, có nguồn công khai và contract kiểm định
đúng loại claim**, sẽ tăng số bằng chứng HTTP mới được chấp nhận và hữu ích cho kết luận so với
yêu cầu chung “hãy viết template cho CVE”, trong cùng ngân sách và cùng biên truy cập.

Đây là đóng góp dự kiến để kiểm nghiệm, chưa khẳng định novelty so với literature hoặc hiệu quả.
Viết YAML bằng LLM, sửa plumbing hay đạt admission riêng lẻ chưa đủ chứng minh cải thiện đánh giá CVE.

## 2. Giao một mục tiêu bằng chứng cụ thể

Input drafter gồm public CVE/product knowledge, policy và mục tiêu typed, ví dụ:

```
goal_kind: component_version
component: <product cần xác minh>
missing_fact: version hiện chưa có bằng chứng HTTP được chấp nhận
allowed_scope: unauth, read-only, origin và request đã phê duyệt
required_output: request + extractor/matcher + evidence contract + source references
```

Có thể dùng facts HTTP đã được verifier chấp nhận để tránh lặp công việc; không gửi GT, internal
version/config, expected target label, control captures hay historical verdict vào model. Mục tiêu
chỉ định loại thông tin cần thu, không chỉ định giá trị đúng trên scored target.

MVP ưu tiên identity/component-version và một condition đã được cho phép. Version/identity là
fact channels; không ép chúng phải là một điều kiện impact trong paths. Chỉ mở channel có định nghĩa
và kiểm định rõ; không cho model tạo predicate tuỳ ý hoặc tự sửa `observable:false`.

Candidate phải chỉ ra fact nào sẽ được thêm, nguồn nào hỗ trợ endpoint và extractor, kết luận nào
vẫn chưa thể suy ra. Nếu dữ kiện đã có từ cùng nguồn recon, ghi duplicate; không tính là đóng góp mới.
Không serialise toàn bộ Recon/Nuclei để chờ generation: dependency vào accepted facts được ghi riêng.

## 3. Cấp nguồn đủ để viết request, không chỉ đủ kể lại CVE

Source packet ngoài advisory/range có thể gồm tài liệu HTTP/API chính thức, release metadata,
public source của component/route và ví dụ response công khai. Pin URL/revision/hash và đoạn làm
căn cứ cho request, product binding, trường version/state và false/ambiguity cases.

Phải phân biệt `has_cve_description` với `has_supported_observation`. Không bịa endpoint/version
khi advisory không mô tả. Không nạp lab README chứa reproduction/verdict hoặc lời giải template
đích của held-out evaluation rồi gọi đó là sinh mới. Không biến một CVE có hành vi cần auth thành
unauth-exploitable chỉ bằng một fingerprint.

Mẫu output yêu cầu model tự viết request/matcher/extractor/contract; host chỉ có thể serialize/compile
cú pháp tương đương đã kiểm, không điền thay các trường ngữ nghĩa. Giữ pending có lý do khi không có
check hợp lệ. Ban đầu giữ 1 initial + tối đa 1 schema/grammar repair; thay budget phải được ghi riêng.

## 4. Oracle theo loại claim

Không dùng một luật “positive là affected, control là fixed và phải no-match” cho mọi template.

| Loại claim | Kiểm định đúng | Không được suy ra |
|---|---|---|
| Product identity | Nhận đúng product trên các release được kiểm; không nhận nhầm decoy/wrong product | Product hiện diện ⇒ có CVE |
| Component version | Trích đúng version và binding trên cả release affected lẫn fixed; thiếu/ambiguous→Unknown | Matcher match ⇒ Applicable |
| Deployment condition | Nhận đúng trạng thái condition; positive/negative theo feature/config, không mặc định theo fixed/vuln | Feature có mặt ⇒ impact đã xảy ra |
| CVE-specific effect, nếu nằm trong scope | Witness thực tế đủ chứng minh effect trên control đúng; không match các phản hồi thất bại/decoy | Version string/generic error ⇒ impact |

Ví dụ minh hoạ: template version có thể match cả release A và release B rồi trích hai version khác
nhau; version comparison xử lý affected-range sau đó. Không buộc extractor phải “mù” trên bản vá.
Version alone chỉ góp B; thiếu P_i vẫn Unknown, còn B=False có thể hỗ trợ NA-a theo rule hiện hành.

Gate phải kiểm đồng thời native matcher, extractor và evidence contract. Expected values do
validator độc lập xác lập, không do model tự đặt. Có control wrong-product, missing token,
generic error/403/login page và response incomplete phù hợp từng kiểu. Synthetic response hữu ích
cho regression nhưng không thay real control khi cần chứng minh component semantics/impact.

Hướng dẫn chính thức cũng tách kiểm cú pháp YAML khỏi thử trên các hệ thống/control phù hợp:
[Nuclei Template Creation Guide](https://github.com/projectdiscovery/nuclei-templates/blob/main/TEMPLATE-CREATION-GUIDE.md).

## 5. Tách generation, validation và quyền thực thi

```mermaid
flowchart LR
    A[Public sources + goal + accepted HTTP facts] --> B[LLM draft + contract]
    B --> C[Schema/policy + pin candidate hash]
    C --> D[Trusted typed validator]
    E[Independent development controls] --> D
    D --> F[Attestation bound to hashes]
    F --> G[Request admission]
    G --> H[Actual target HTTP]
    H --> I[Verifier / ledger / conclusion]
```

- Validator có registry/service riêng, không dùng chung thư mục tìm static draft. Không bỏ qua model
  bằng YAML viết sẵn trong lượt đo generation.
- Pin template + contract + effective request trước khi kiểm control. Validator có thể dùng capture
  đã có **nếu đúng effective request**; nếu cần capture mới trên development instances thì đó là
  collection được phê duyệt riêng, sau kiểm policy/origin/request. Không tự lấy scored target làm control.
- Kiểm request tương đương (method/path/query/effective headers/body), response completeness,
  expected assertion/extraction và provenance. Không chỉ ghép hai response “cùng CVE”.
- Validator giữ control bytes/labels nội bộ; trả attestation hạn chế, gắn với candidate/contract/request/
  control-set/protocol hashes. Không đưa control bytes/GT vào prompt, repair feedback hoặc target ledger.
- Gate pass không cấp quyền endpoint mới. Admission vẫn kiểm exact request, origin, scope, pinned bytes;
  endpoint ngoài allowlist phải pending/chờ quyết định cụ thể, không tự thêm bởi model.
- Không upgrade mọi pending G7 trong mapping. Chỉ generated check cụ thể có attestation mới đủ điều kiện
  được xét verified; identity vẫn phải dựa trên target HTTP hợp lệ, không mượn expected product/version.
- Không dùng no-match để khẳng định target an toàn. Không mở POST/auth/payload/CGI/RCE/state-changing
  cho draft qua quyết định này. Một scope mở rộng, nếu sau này cần, là decision riêng.

## 6. Funnel và định nghĩa đóng góp

Phân biệt: `sources_supported → model_called → draft_emitted | model_declined | provider_error →
schema_valid → controls_available → semantic_validation_passed → admitted → binary_executed →
new_claim_accepted → useful_for_conclusion`.

Giữ reason và counters từng tầng. JSON pending không nằm trong draft_emitted. Validate offline
không tính binary execution; admit không tính claim accepted. Một fact giống hệt recon không tính
nguồn bằng chứng độc lập. Request mới không mặc định đồng nghĩa thông tin mới.

Đo ba mức, báo cả numerator/denominator:

1. **Khả năng sinh/chạy:** số YAML thật, semantically validated, admitted và thực chạy trên toàn số
   generation attempts, kèm chi phí/errors/declines. Không bỏ ca khó khỏi funnel.
2. **Giá trị bằng chứng:** số fact mới được chấp nhận so với cùng hệ thống không generation, identity/
   version/state/effect riêng; wrong/ambiguous/duplicate claims và wrong-product controls.
3. **Giá trị đánh giá CVE:** delta TP/TN/FP/FN_def/U_A/U_N và metric frozen; bao nhiêu verdict thực sự
   cần generated evidence. Chỉ version rõ hơn nhưng verdict vẫn Unknown là giá trị trung gian, không TP mới.

Không đặt mục tiêu phải admission hoặc vượt baseline; cũng không coi YAML nhiều hơn là thành công.

## 7. Trình tự triển khai đề xuất

1. **Offline:** sửa phân loại funnel; audit 7 YAML thật và 11 declines; xác định goal/source/allowed request/
   control tương ứng. Bắt đầu từ version drafts của 3440/8942 như candidate phát triển vì artifact đã có,
   không chọn theo kỳ vọng gain. Pending và control fail vẫn được giữ.
2. **Sau quyết định:** hiện thực typed fact channel + typed validator + registry riêng, source packet và
   goal-directed prompt; kiểm không leak/no static draft bypass và đầy đủ failure paths. Freeze revision mới,
   giữ d095b/mapping lịch sử. Chỉ sửa generated path, không mở chiến dịch sửa mọi probe pending.
3. **Pilot có giới hạn:** fresh model→pinned draft→validation→admission→binary thật→accepted target fact.
   Một cơ chế thông suốt chưa đủ chứng minh utility; kiểm fact mới có vượt recon hay không.
4. **Đánh giá contribution:** cùng code/model/settings/controls/admission cho: (a) không generation,
   (b) generic generation với hạ tầng validation đã sửa, (c) goal-directed generation. Không dùng baseline
   generic bị thiếu fixture để tạo ưu thế giả cho đề xuất. Giữ budget công bằng, candidate/output isolation,
   mọi attempt và repeated runs theo protocol sẽ chốt.
5. Chốt development/control/evaluation split trước lượt mới. N63 đã được xem và dùng chẩn đoán,
   nên dùng nó cho engineering/development, không gọi lại là test set chưa từng thấy. Cần deployment/
   release/CVE holdout độc lập cho claim tương ứng; nêu rõ đơn vị generalisation và số distinct CVE.

Nếu public unauth HTTP không có thông tin cần thiết, template không thể tạo ra thông tin từ hư không.
Không cam kết cứu toàn bộ 12 CVE hay 35 B=Unknown. Nếu admitted probes chỉ lặp recon thì nhánh sinh
chưa chứng minh đóng góp bổ sung; cần báo kết quả đó thay vì nới chuẩn để tăng số.
