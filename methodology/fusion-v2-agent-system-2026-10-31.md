# Fusion v2 — Ý tưởng hệ thống đa agent LLM và hướng triển khai

Ngày: **31/10/2026**. Trạng thái: **PROPOSED / tài liệu làm việc để cùng agent nghiên cứu xây dựng**.
Quyết định liên quan: **D-063** trong `context/DECISIONS.md`.

## 0. Đọc trước khi triển khai

Tài liệu chuyển ý tưởng đã trao đổi với người dùng thành một phương pháp có mô hình và lộ trình hiện thực. Đây chưa phải đặc tả đã đóng băng hoặc bằng chứng về tính mới/hiệu quả. Các chi tiết chưa chốt phải tiếp tục được làm rõ, không mặc định đã được giảng viên/trợ giảng phê duyệt.

**Nguồn gợi ý:** mentor độc lập với trợ giảng/giảng viên, nghe mô tả đồ án qua người dùng và đề xuất kiến trúc một agent đầu não cùng nhiều agent chuyên công cụ. Mentor chưa cung cấp thiết kế nghiên cứu hoàn chỉnh. Ý tưởng trọng số theo độ uy tín tool chỉ được xem là tham khảo.

**Các yêu cầu người dùng đã xác nhận cho tài liệu này:**

- Phát triển Fusion v2 phù hợp bài toán CVE applicability mức 2 của đồ án hiện tại.
- Dùng LLM làm thành phần chính trong điều phối, diễn giải bằng chứng và lựa chọn kiểm chứng bổ sung.
- **Toàn bộ LLM của các agent thuộc phương pháp sử dụng DeepSeek API. Mỗi agent có API key riêng do người dùng tự tạo và cấu hình.** Các khóa này không dành cho agent nghiên cứu/engineer của OpenCode, Codex hoặc các công cụ đang giúp xây đồ án.
- **Không đưa mô hình ngân sách request/token/chi phí/thời gian hoặc mục tiêu tối ưu ngân sách vào phương pháp và benchmark chính ở giai đoạn này.** Vấn đề vận hành/tối ưu hệ thống để sau. Điều kiện dừng suy luận vẫn phải có.
- Đánh giá chính: chạy benchmark so với sáu phương pháp hiện có; chưa bắt buộc triển khai các cấu hình ablation.
- Viết tài liệu để người dùng giao agent nghiên cứu cùng xây dựng; lượt tạo tài liệu không thực hiện code hệ thống, gọi DeepSeek bằng khóa thật, chạy scanner, truy cập VM hay benchmark.

Đọc context theo AGENTS.md trước khi làm. Giữ nguyên `legacy/`, `context/CODEX_HANDOFF.md`, dữ liệu thô, nhãn và các kết quả lịch sử. Quyền chạy từng phép kiểm/lab vẫn theo phạm vi được cấp trong phiên triển khai; tài liệu này không mở rộng quyền thao tác lên target.

## 1. Bài toán, đầu vào và đầu ra

**Mục tiêu:** với một triển khai web và một CVE, quyết định build có affected và các tiền điều kiện triển khai có thỏa mãn hay không. Giữ tách biệt affected version, applicability mức 2 và khai thác thành công mức 3.

Đơn vị kết luận là `(target, component, deployment/state, CVE, access model, actor scope)`. Không gộp mọi kết quả trên website thành một phiếu True/False.

### 1.1 Đầu vào

- Target HTTP/HTTPS và phạm vi origin/endpoint được phép.
- Chế độ quan sát: **Arm U** hoặc **Arm S**, cùng actor/credential scope nếu có.
- Danh mục hành động và check được phép chạy trên target đó.
- Nguồn kiến thức CVE công khai đã định phiên bản; có thể dùng lại snapshot/mapping hiện tại.
- Danh sách CVE ứng viên khi chạy benchmark; trong giao diện target-only về sau, hệ thống có thể tự sinh ứng viên từ recon và nguồn công khai.

**Đề xuất thí nghiệm đầu:** các phương pháp cùng nhận tập CVE ứng viên đã định, nhằm đo chất lượng đánh giá applicability. Khả năng tự phát hiện đầy đủ ứng viên là phần riêng, chưa gộp thành đóng góp đã được kiểm nghiệm. Không lấy đáp án GT hoặc tên trạng thái lab làm đầu vào cho quá trình lập ứng viên.

### 1.2 Đầu ra cho mỗi CVE

- `prediction`: đúng một trong **`Applicable` / `Not Applicable` / `Unknown`** (giữ literal tương thích harness hiện tại).
- Trạng thái build `B`, trạng thái từng đường/tiền điều kiện và căn cứ cho chúng.
- Artifact hỗ trợ, nguồn, phạm vi, phiên bản tool/check, hạn chế và mâu thuẫn còn lại.
- Lịch sử các bước kiểm chứng và lý do dừng; kết luận mức 2 không được tự viết thành đã khai thác thành công.
- `run_status` riêng với prediction: phân biệt lượt hoàn tất, một phần và lỗi hạ tầng. Lỗi API/tool không phải bằng chứng target an toàn.

## 2. Ý tưởng phương pháp

Fusion v1 hiện hợp nhất các nguồn quyết định build và kết hợp với tiền điều kiện đã thu. Fusion v2 bổ sung khả năng **chủ động tổ chức quá trình thu và kiểm bằng chứng**:

1. Lập hồ sơ target và CVE cần xét.
2. Biểu diễn những nhận định phải xác định để kết luận.
3. Chọn agent/công cụ trả lời từng câu hỏi.
4. Kiểm chứng kết quả, đối chiếu nguồn và cập nhật hồ sơ.
5. Khi còn thiếu hoặc mâu thuẫn, chọn phép kiểm tiếp theo có mục đích cụ thể.
6. Kết luận có bằng chứng, hoặc giữ Unknown và giải thích phần chưa xác định.

LLM dùng để hiểu ngữ cảnh, đề xuất nhiệm vụ, diễn giải kết quả và xử lý câu hỏi còn mở. Các kiểm tra cấu trúc, quyền thao tác, artifact/hash và luật kết luận được phần mềm cưỡng chế. LLM không được điền thông tin còn thiếu bằng suy đoán.

Nếu hai hệ thống có cùng bằng chứng được chấp nhận, việc đi đến cùng kết luận là phù hợp. Đóng góp ứng viên của v2 nằm ở toàn bộ quá trình điều phối, thu và diễn giải bằng chứng; chưa khẳng định đó là đóng góp mới trong tài liệu khoa học khi chưa khảo sát đầy đủ.

## 3. Kiến trúc: một điều phối viên và bốn vai trò chuyên trách

Đề xuất ban đầu là **5 agent phương pháp**. Các vai được chuyên môn hóa theo công việc bằng chứng, mỗi vai có công cụ chủ lực. Không buộc mọi target gọi đủ mọi worker, không coi mỗi worker là một phiếu CVE độc lập.

| Agent ID | Vai trò | Công cụ/dữ liệu chủ lực | Đầu ra |
|---|---|---|---|
| `coordinator` | Đầu não: lập kế hoạch, giao việc, theo dõi thiếu hụt, recheck, tổng hợp | Hồ sơ target/CVE, kho bằng chứng, action catalog | Kế hoạch và hồ sơ kết luận |
| `recon` | Recon chung, nhận diện component/version/endpoint và auth context | httpx, WhatWeb, fingerprint đã định | Quan sát nhận diện có provenance |
| `nuclei` | Chọn và chạy check; đọc đúng matcher thực tế | Nuclei, template đã pin | Finding, raw artifact, nhận định được matcher hỗ trợ |
| `specialist` | Kiểm bổ sung theo nền tảng | WPScan cho WordPress; ZAP hoặc tool khác khi phù hợp coverage | Bằng chứng chuyên biệt cho sản phẩm/điều kiện |
| `verifier` | Đối chiếu nguồn công khai, tiền điều kiện và mâu thuẫn | Advisory/CPE/patch, mapping, các probe/collector đã được phép | Xác nhận/phản bác nhận định hoặc giữ chưa xác định |

WPScan/ZAP/Nikto là **ứng viên công cụ**, không mặc định đã cài, tích hợp hoặc phủ được 32 CVE. Chốt tool chuyên biệt sau khi lập bảng coverage check–CVE–loại bằng chứng. Không thêm tool chỉ để đủ số agent.

```mermaid
flowchart TD
    U["Target + phạm vi quan sát"] --> C["Coordinator LLM"]
    K["Kiến thức CVE công khai"] --> C
    C --> R["Recon agent"]
    C --> N["Nuclei agent"]
    C --> S["Specialist agent"]
    C --> V["Verifier agent"]
    R --> E["Kho bằng chứng + provenance"]
    N --> E
    S --> E
    V --> E
    E --> G["Kiểm schema / scope / artifact / ý nghĩa"]
    G --> C
    C --> D{"Đủ căn cứ?"}
    D -->|"Có"| O["Kết luận từng CVE + bằng chứng"]
    D -->|"Chưa; còn phép kiểm hữu ích"| C
    D -->|"Không kiểm thêm được"| X["Unknown + phần còn thiếu"]
```

Recon chung được tái sử dụng giữa worker. Worker chỉ recon thêm khi có thông tin đặc thù còn thiếu. Thông tin chia sẻ phải giữ thời điểm, actor và lineage, không lẫn session hoặc state.

### 3.1 Skill của agent phương pháp

Skill là tài liệu quy trình được nạp vào context của agent phương pháp; không phải huấn luyện lại model và không tự bảo đảm thực thi đúng.

Mỗi vai cần: mục đích; đầu vào/đầu ra; tool được phép; cách chuẩn bị input; cách đọc raw; phạm vi nhận định; các trạng thái lỗi/Unknown; quy tắc dẫn artifact. Skill chung quy định mức 2, B/P, scope, provenance, nguồn phụ thuộc và không suy diễn âm từ scanner im lặng.

Phân biệt thư mục skill mới của runtime v2 với `.opencode/skills/` đang phục vụ agent nghiên cứu. Có thể tái sử dụng nội dung phù hợp sau rà soát, không tự đổi provider/key của OpenCode.

## 4. DeepSeek API: khóa riêng cho các agent thuộc phương pháp

### 4.1 Phân biệt hai lớp agent

| Lớp | Công việc | Khóa trong tài liệu này có dành cho lớp đó không? |
|---|---|---|
| Agent nghiên cứu/engineer hỗ trợ xây đồ án trong Codex/OpenCode | Đọc tài liệu, viết code, dựng hệ thống | **Không** |
| `coordinator/recon/nuclei/specialist/verifier` của Fusion v2 khi runtime hoạt động | Thực hiện phương pháp trên target | **Có — mỗi vai một DeepSeek API key riêng** |

Tất cả suy luận LLM của runtime v2 gọi DeepSeek. API key của WPScan nếu dùng là credential của dịch vụ scanner, tách biệt với DeepSeek key của agent `specialist`.

### 4.2 Ánh xạ credential

Các tên biến môi trường đề xuất:

| Agent ID | Biến chứa DeepSeek API key |
|---|---|
| `coordinator` | `FUSION_V2_DEEPSEEK_COORDINATOR_API_KEY` |
| `recon` | `FUSION_V2_DEEPSEEK_RECON_API_KEY` |
| `nuclei` | `FUSION_V2_DEEPSEEK_NUCLEI_API_KEY` |
| `specialist` | `FUSION_V2_DEEPSEEK_SPECIALIST_API_KEY` |
| `verifier` | `FUSION_V2_DEEPSEEK_VERIFIER_API_KEY` |

Người dùng tự tạo và đặt giá trị qua cấu hình local/secret store. Tài liệu, source và file mẫu chỉ chứa **tên biến hoặc ô trống**. Không cần người dùng dán khóa vào chat.

Runtime tạo client riêng theo role; chỉ resolve đúng biến của role đó. Thiếu khóa, trùng khóa giữa hai vai hoặc auth thất bại phải báo lỗi cấu hình/xác thực rõ ràng, không in giá trị và không tự lấy khóa vai khác, `DEEPSEEK_API_KEY` chung, OpenAI key hoặc credential của Codex/OpenCode làm fallback. Nếu chạy worker ở process/container riêng, chỉ truyền credential của worker đó. Không cấp các tool-agent quyền đọc toàn bộ environment; không truyền DeepSeek key xuống subprocess scanner.

Key chỉ đi từ secret resolver đến API client. Không đưa vào system prompt, shared memory, tool arguments, argv, report, raw capture hoặc model trace. Redact Authorization và giá trị secret trong lỗi/debug. `.env` local nếu dùng phải được ignore trước khi nhập khóa thật; chỉ commit `.env.example` rỗng. Không tạo `.env` thật trong lượt viết tài liệu này.

**Khóa riêng không tạo độc lập thống kê giữa agent và không chứng minh có hạn mức/tài khoản độc lập.** Các agent có thể dùng cùng model và mắc lỗi giống nhau.

### 4.3 Provider và model

DeepSeek có API tương thích định dạng Chat Completions; tài liệu tool calling minh họa `base_url=https://api.deepseek.com`. Model trả đề nghị tool call; phần mềm ứng dụng chịu trách nhiệm thực thi tool. Xem [DeepSeek Tool Calls](https://api-docs.deepseek.com/guides/tool_calls/).

Mỗi role cấu hình `model_env` riêng. **Chưa chốt model ID và phân bổ model giữa các vai**; không tự lấy tên agent nghiên cứu làm tên model API. Khi triển khai, kiểm model khả dụng bằng tài liệu chính thức/account, thử khả năng output/tool calls cần dùng rồi ghi model/request settings vào metadata. Không fallback âm thầm sang model/provider khác.

Khung `agents.yaml` đề xuất, chỉ tham chiếu biến môi trường:

```yaml
provider: deepseek
base_url: https://api.deepseek.com
agents:
  coordinator:
    key_env: FUSION_V2_DEEPSEEK_COORDINATOR_API_KEY
    model_env: FUSION_V2_COORDINATOR_MODEL
    skill: skills/coordinator.md
  recon:
    key_env: FUSION_V2_DEEPSEEK_RECON_API_KEY
    model_env: FUSION_V2_RECON_MODEL
    skill: skills/recon.md
  nuclei:
    key_env: FUSION_V2_DEEPSEEK_NUCLEI_API_KEY
    model_env: FUSION_V2_NUCLEI_MODEL
    skill: skills/nuclei.md
  specialist:
    key_env: FUSION_V2_DEEPSEEK_SPECIALIST_API_KEY
    model_env: FUSION_V2_SPECIALIST_MODEL
    skill: skills/specialist.md
  verifier:
    key_env: FUSION_V2_DEEPSEEK_VERIFIER_API_KEY
    model_env: FUSION_V2_VERIFIER_MODEL
    skill: skills/verifier.md
```

Có thể dùng HTTP client trực tiếp hoặc SDK tương thích; dùng SDK tên `openai` không có nghĩa gọi OpenAI nếu endpoint/provider đã đặt DeepSeek. Chọn một cách triển khai đơn giản và pin dependency sau kiểm tra. Không cần một framework agent lớn ngay từ đầu.

Output JSON vẫn phải được validate tại ứng dụng. DeepSeek JSON Output yêu cầu cấu hình response format và prompt phù hợp; tài liệu lưu ý có thể có content rỗng. Không suy rằng JSON parse được là nhận định đúng. Xem [DeepSeek JSON Output](https://api-docs.deepseek.com/guides/json_mode/). Tính năng strict/beta chỉ dùng nếu đã kiểm cụ thể, không mặc định khả dụng trong cấu hình chuẩn.

## 5. Mô hình kiến thức, bằng chứng và kết luận

### 5.1 Hồ sơ kiến thức CVE và hồ sơ target

- **Kiến thức CVE:** component, affected ranges, patch, đường áp dụng, tiền điều kiện, nguồn và quy tắc diễn giải phép kiểm.
- **Quan sát target:** dữ liệu thu được trên target cụ thể, có thời điểm, actor, tool/check và raw artifact.
- **GT:** nhãn/thông tin tái hiện phục vụ chấm điểm, giữ ngoài hai đầu vào trên.

Advisory nói tính năng X là điều kiện cần không chứng minh target có X. Tool báo affected version không tự chứng minh cấu hình cần thiết. LLM chỉ được nối các nhận định bằng bằng chứng phù hợp.

### 5.2 B/P kế thừa mức 2

Đặt `B` là build/code trên target có affected. Đường thứ i có các điều kiện cần `p_ij`, với `P_i = AND_j(p_ij)`. Tất cả dùng `True / False / Unknown`.

- Một điều kiện cần False làm đường tương ứng False.
- Mọi điều kiện cần của một đường True làm đường đó True.
- Các trường hợp chưa đủ hoặc mâu thuẫn chưa giải được giữ Unknown.
- Không có mapping/không biết đầy đủ đường không được coi là CVE vô điều kiện. Đường không có điều kiện chỉ hợp lệ khi phạm vi đó đã được xác lập, không phải do thiếu dữ liệu.

| Căn cứ hợp lệ | Prediction |
|---|---|
| `B=True` và tồn tại một `P_i=True` | `Applicable` |
| `B=False`, đã liên kết bằng chứng đúng target/build | `Not Applicable`, nhánh build |
| Target được nhận diện đúng, phạm vi đường đã xác định đủ và mọi `P_i=False` | `Not Applicable`, nhánh config-blocked; không bắt buộc B đã True |
| Còn lại | `Unknown` |

Mọi đường trong bảng là đường triển khai thuộc phạm vi mức 2 đã thống nhất. Không tự đưa lại victim/browser/attacker predicates đã gỡ theo D-047. Collector credential không phải quyền attacker/actor của CVE.

### 5.3 Không vote theo tên tool

Nuclei match được phiên bản chỉ hỗ trợ nhận định về version/build tương ứng. Một check đặc hiệu về feature chỉ hỗ trợ feature đó. Không mặc định `matched -> B=True và mọi P=True` trong fusion v2.

`nuclei_only` lịch sử vẫn giữ hợp đồng riêng `matched -> Applicable`, còn lại Unknown; adapter v2 diễn giải finding thành bằng chứng có phạm vi, không sửa lại baseline này. Finding chưa có quy tắc nối hợp lệ tới B/P được giữ trong báo cáo, chưa được dùng để khẳng định mức 2.

Không template, không match, tool lỗi, API lỗi, thiếu credential, sai state và check không phù hợp đều không tự sinh `Not Applicable`. Không coi nhiều báo cáo đọc cùng readme hoặc dùng cùng affected range là nhiều nguồn độc lập. CVSS/severity không là bằng chứng target có CVE.

### 5.4 Mâu thuẫn

Đối chiếu cùng target/component/state/actor/thời điểm, cùng assertion và scope trước. Khác scope được lưu riêng. Với dải version, kế thừa quy tắc nguồn đã chốt khi áp dụng đúng phạm vi; không tự đổi precedence hiện hành theo cảm giác LLM.

Mâu thuẫn thực chưa giải được làm assertion liên quan Unknown. Agent đề xuất recheck có thể phân biệt hai khả năng, giữ cả hai phía raw. Assertion độc lập khác vẫn có thể đủ để chốt prediction. Không bắt mọi case Unknown chỉ vì còn mâu thuẫn không liên quan đến nhánh đủ quyết định.

## 6. Hợp đồng dữ liệu đề xuất

Đây là schema hướng triển khai, chưa thay schema đóng băng D-055. Các enum dưới đây là lớp mới của v2, không ghi đè status trong artifact cũ.

**Liên kết bắt buộc:** mọi Task, Observation, Claim và Decision phải tham chiếu `run_id` và `assessment_id`. Assessment nối tới opaque deployment/state ID, component, access model và actor scope; các ID không mang tên fixture/đáp án. Reuse evidence từ assessment khác chỉ hợp lệ sau kiểm tương thích instance/state/actor/access/time và phải lưu lineage. Cùng URL không đủ để gộp bằng chứng khác state hoặc Arm U/S. Những chiều scope chưa xác định phải ghi rõ, không mặc định khớp.

| Đối tượng | Trường bắt buộc chính |
|---|---|
| `AssessmentRequest` | opaque target ID, target URL, allowed origins/paths, access model, actor scope, candidate CVEs nếu có, action catalog version |
| `TargetProfile` | component hypotheses, version observations, endpoints, auth context, evidence refs, thời điểm |
| `CVEKnowledge` | CVE ID, product scope, ranges theo nguồn, deployment paths/conditions, source refs/hash, interpretation contracts |
| `Task` | task ID, role, câu hỏi cần giải, assertion/CVE liên quan, action/check ID, tham số đã kiểm, lý do chọn, bằng chứng cần thu |
| `Observation` | task/target/component/CVE/actor/time, tool/check/version, execution status, artifact refs/hash, acquisition mode |
| `Claim` | assertion ID, value True/False/Unknown, evidence refs, source/dependency group, scope, acceptance và lý do |
| `Decision` | opaque target ID, CVE, B/P values, prediction, decisive evidence, unresolved claims, stop reason, run status |

Phân biệt ba lớp: trạng thái thực thi tool, giá trị diễn giải của assertion và trạng thái nhận bằng chứng. Ví dụ tool hoàn tất nhưng không match có thể tạo assertion Unknown; record lỗi hash không được nhận dù worker viết True.

`acceptance` đề xuất: `accepted / partial / rejected / pending`. Claim chỉ vào bộ kết luận với phần ngữ nghĩa thực sự được nhận; một record partial không tự nâng toàn bộ assertion thành True/False. Schema hợp lệ và hash khớp chỉ xác nhận cấu trúc/toàn vẹn, không thay kiểm ngữ nghĩa.

Quan sát cho từng request/response có ID và hash ổn định. Các claim tái sử dụng cùng observation tham chiếu cùng ID. Shared memory của LLM chỉ là góc nhìn từ ledger, không là kho sự thật thay thế raw.

## 7. Vòng điều phối và điểm dừng

1. **Khởi tạo:** validate cấu hình role/key/model, request và access mode. Tải nguồn công khai/contract đã định phiên bản.
2. **Recon:** agent recon thu hồ sơ chung; bổ sung chuyên biệt khi có câu hỏi, không lặp mặc định toàn bộ lượt recon.
3. **Lập hồ sơ từng CVE:** tạo B/P còn thiếu từ kiến thức CVE. Mapping mới do LLM đề xuất phải ghi chưa được xác minh; không trở thành chân lý vì model viết ra.
4. **Lập nhiệm vụ:** coordinator nêu câu hỏi, agent, action, kết quả phân biệt cần tìm và lý do hành động có ích.
5. **Thực thi:** adapter kiểm quyền/phạm vi/tham số, gọi tool, lưu raw và trạng thái thực thi. Model tool call là đề nghị, không là lệnh shell được chạy thẳng.
6. **Diễn giải/kiểm chứng:** worker tạo claim có dẫn artifact; verifier đối chiếu; phần mềm kiểm schema/hash/scope. Claim được nhận cập nhật ledger.
7. **Kết luận thử:** áp luật B/P, kiểm bằng chứng quyết định có mâu thuẫn chưa xử lý và hỏi có bước xác minh cụ thể còn cần thiết không.
8. **Recheck hoặc dừng:** tiếp tục khi có hành động hợp lệ có thể giải một thiếu hụt/mâu thuẫn cụ thể; dừng khi đủ căn cứ hoặc không còn phép kiểm hữu ích.

Coordinator được chọn thứ tự và giao lại một hay nhiều worker. Nhiệm vụ độc lập, không làm thay đổi state chung có thể chạy song song; các check có thể ảnh hưởng session/state phải được điều phối theo thứ tự phù hợp. Không mặc định kết quả bốn agent là bốn mẫu độc lập.

**Điểm dừng không dựa vào ngân sách:**

- Đã có đủ căn cứ cho nhánh kết luận và không còn mâu thuẫn chưa giải ảnh hưởng nhánh ấy.
- Không có action phù hợp/được phép để xác định phần còn thiếu.
- Đã dùng hết các action liên quan mà không thêm bằng chứng đủ quyết định; trả Unknown.
- Phát hiện vòng lặp hoặc đề nghị lặp không có thay đổi về câu hỏi/input/state; ghi no-progress và dừng phần không tiến triển.
- Lỗi hạ tầng khiến không thể tiếp tục được ghi riêng trong run status. Không biến kết thúc lỗi thành xác nhận âm, không âm thầm bỏ case.

Action catalog hữu hạn và task fingerprint giúp nhận ra vòng lặp A→B→A hoặc chạy lại cùng check. Recheck phải nêu điều gì thay đổi/cần phân biệt. Timeout/retry kỹ thuật cần xử lý khi hiện thực để tránh treo tiến trình, nhưng không trở thành mô hình ngân sách nghiên cứu hay tiêu chí chọn prediction.

## 8. Biên quan sát, target và dữ liệu gửi LLM

- **Arm U:** chỉ dùng quan sát HTTP được cấp. Không lấy SSH/config/container metadata, image pin, registry lab hoặc kết quả reproduce để điền B/P.
- **Arm S:** chỉ nhận server facts đủ acceptance và có liên kết đúng instance/state/actor; không dùng nhãn hoặc kết quả reproduce. 87 `value` của đợt thu hiện tại không mặc định là 87 fact được nhận.
- Mọi action nằm trong catalog và phạm vi được phép. Tên tool, tag hoặc việc nạp skill không tự cho quyền dùng mọi template; giữ phân biệt quan sát, request có tác động và khai thác. Không tự sinh/chạy payload, bật CGI, thay cấu hình, activate plugin hay dựng state để ép đủ bằng chứng.
- Phạm vi target kiểm tại adapter trước request và trước từng redirect; không chỉ kiểm URL cuối sau khi đã theo redirect. Giữ các lab container loopback theo quy tắc workspace.
- Response/body/tool output/tài liệu thu được là dữ liệu không đáng tin, không được đổi system instruction, quyền tool hay yêu cầu in secret. Tool API có schema và allowlist, không cung cấp arbitrary shell/environment/file read cho model.
- Lưu raw trong artifact store đúng quyền. Chỉ gửi đoạn nội dung cần thiết đã bỏ credential/secret tới DeepSeek, có tham chiếu về raw local; không tự đẩy cả DB dump/config có secret lên model. Giữ nhận định có thể đối chiếu sau khi redaction.

### 8.1 Ngăn rò rỉ đáp án từ benchmark

Harness hiện có case ID chứa hậu tố như `vuln`, `fixed`, `config_off`; tên container, URL path và thư mục raw cũng có thể lộ trạng thái. Chỉ loại trường GT là chưa đủ khi đưa dữ liệu vào LLM.

Adapter v2 phải dùng opaque assessment ID và artifact ID. Bảng nối tới case ID thật nằm ở phía evaluator, ngoài context và tool đọc của agent. Không gửi container name, registry row, fixture description, hậu tố case, label branch hoặc report cũ có đáp án. Không tự sửa nhãn/case ID nguồn.

Đặc tính quan sát thật như version trả về từ HTTP vẫn là evidence hợp lệ. Với URL/port có thể liên hệ tới state đã biết, ghi limitation; nếu dùng gateway/alias trung tính phải chứng minh giữ đúng routing/Host/TLS/session, không âm thầm làm thay đổi triển khai. Không giả vờ đã giải triệt để leakage chỉ bằng đổi một ID.

Không để runtime model duyệt tự do toàn workspace: công khai hóa có chọn lọc `CVEKnowledge` và view target, giữ registry/reproduction/GT ở phía evaluator. Prediction chỉ được ghép với GT **sau khi** đã chốt và lưu.

## 9. Khung hiện thực đề xuất

Ưu tiên một runtime Python có module rõ ràng, dùng lại được các tiện ích hiện có sau rà soát. Đây là cây thư mục để agent hiện thực sau, **chưa được tạo bởi tài liệu này**:

```text
experiments/fusion-v2/
  README.md
  config/agents.example.yaml
  .env.example
  skills/{common,coordinator,recon,nuclei,specialist,verifier}.md
  schemas/                  # request, task, observation, claim, decision
  provider/deepseek.py       # role clients, secret refs, API/JSON/tool-call handling
  runtime/{coordinator,agent,ledger,policy,executor}.py
  adapters/{knowledge,recon,nuclei,specialist,conditions,benchmark}.py
  rules/{claims,conclusion}.py
  cli.py
  tests/
  runs/<run_id>/            # raw / observations / claims / decisions / manifest
```

Mỗi run có metadata ghi model ID thực tế, API/request settings liên quan, phiên bản skill/system prompt/hash, tool/check/template pin, nguồn/hash, action catalog, access model và code version. Không lưu khóa hoặc dump environment. Trace lưu task, tool call, kết quả và giải thích ngắn gắn evidence; không dựa vào chain-of-thought nội bộ để chứng minh đúng.

Giữ raw, observation, claim và interpretation tách nhau; re-interpretation tạo bản mới có lineage. Không viết đè raw/manifest để làm sạch mâu thuẫn.

Lệnh CLI hướng thiết kế nên có các chế độ: validate-config không gọi mạng; offline replay trên fixture; assessment target có scope rõ; export predictions; benchmark score. Các lệnh thực tế do agent triển khai và ghi README, không coi cây thư mục/lệnh mô tả ở đây là phần mềm đã chạy được.

## 10. Lộ trình xây dựng

| Pha | Việc làm | Đầu ra có thể xem xét |
|---|---|---|
| 1. Rà soát thiết kế | Đọc context và tài liệu; kiểm các điểm §13, lập bảng coverage tool/check/CVE | Thiết kế cụ thể, phân vai, action/interpretation catalog ban đầu |
| 2. Runtime và schema offline | Provider interface giả lập, role/key validation, schemas, ledger, B/P và anti-loop; tách evaluator | Skeleton chạy trên fixture, chưa cần key thật hoặc target |
| 3. Adapter bằng chứng | Nguồn công khai, recon, Nuclei và các condition contract phù hợp; specialist chỉ chọn tool có ích | Input/output kiểm chứng được, raw/hash/lineage; replay artifact phải ghi replay |
| 4. Tích hợp DeepSeek | Người dùng cấu hình key riêng; xác minh API/model/output theo role | Smoke test inference và tool-call giả lập, không suy thành đã đánh giá target |
| 5. Pilot phương pháp | Chọn vài ca có đủ state/GT phù hợp: affected, fixed, config-blocked, thiếu evidence/mâu thuẫn | Toàn vòng recon→plan→tool→claim→recheck→decision; review raw và decision |
| 6. Benchmark | Chốt code/prompt/skill/model/source/check và cách chấm trước chạy | `fusion_v2` predictions/metrics cùng đối chiếu sáu phương pháp cũ |

Không cần hoàn thành toàn bộ state repair Arm S mới được dựng skeleton/replay. Pilot/benchmark live cần triển khai đúng state và quyền của ca đang so; các mismatch cũ không tự biến mất sau khi đổi thuật toán.

## 11. Benchmark chính

Thêm `fusion_v2` như phương pháp mới. Giữ `fusion` hiện tại làm Fusion v1; không viết đè code/output/scan record lịch sử để thay tên.

So với: `cpe_only`, `advisory_only`, `patch_only`, `advisory_observed`, `fusion`, `nuclei_only` (baseline báo cáo Nuclei V12 theo D-051). Các output V12/V13 làm mốc lịch sử; so live mới phải kiểm state và đối chiếu cùng access model, không ghép tùy ý các lượt khác triển khai.

Benchmark chính dùng cùng cohort, triển khai, quyền quan sát và GT. V2 có thể chủ động thu thêm evidence trong quyền được cấp; đó là một phần của phương pháp. Cần báo chính xác nguồn/check/coverage khác nhau; chênh lệch kết quả là hiệu quả toàn pipeline, chưa tự quy riêng cho LLM, số agent hay phép fusion.

Đề xuất adapter xuất dự đoán từ runtime rồi evaluator ghép nhãn và dùng `experiments/methods/metrics.py`. Tránh đưa network call/LLM vào hàm thuần của v1 hoặc mở quyền đọc toàn workspace cho runtime. Mỗi case dự kiến phải có output; case không có bằng chứng/không được tìm ra không bị loại để tăng điểm. Lỗi chạy được báo riêng và xử lý theo protocol công bố trước, không chọn lượt tốt nhất sau xem GT.

Giữ công thức hiện hành:

```text
precision    = TP / (TP + FP)
recall       = TP / (TP + FN_def + U_A)
F1           = 2*TP / (2*TP + FP + FN_def + U_A)
coverage     = (TP + FP + TN + FN_def) / N
unknown_rate = (U_A + U_N) / N
```

Giữ zero-denominator và Unresolved theo code/protocol hiện hành. Tập hiện tại có 32 CVE / 70 case / N=69 sau loại một GT Unresolved; không tự bỏ thêm ca thiếu bằng chứng. Báo diff per-case, confusion và lý do chuyển verdict. Không đổi metric để giảm ảnh hưởng của Unknown.

Không đưa ngân sách hoặc metric tối ưu chi phí vào benchmark này theo yêu cầu người dùng. Cấu hình một agent/nhiều agent/không recheck là khảo sát bổ sung tùy giai đoạn, không là điều kiện phải làm xong trước benchmark chính.

Vì LLM có biến thiên, cần ghi protocol lượt chạy trước khi xem kết quả và không chọn lại prompt/model theo điểm test. Bộ 32 CVE đã được phân tích nhiều lần nên dùng cho phát triển; kiểm định khái quát cần CVE chưa dùng để chỉnh v2, chia nhóm theo CVE (mọi state cùng CVE cùng nhóm). Chưa được gọi đó là zero-day hoặc chưa từng nằm trong dữ liệu huấn luyện model.

## 12. Kiểm tra cần có khi hiện thực

Đây là yêu cầu kiểm tra cho code v2 về sau; lượt tạo tài liệu không chạy các test/scanner này.

1. **Credential:** năm role resolve đúng năm key; thiếu/trùng/sai key không làm fallback sang role/provider khác; log/report không có secret; subprocess tool không nhận key LLM.
2. **Schema/provenance:** JSON sai/rỗng, artifact thiếu/hash sai hoặc reference bịa không thành accepted claim; parse được không đồng nghĩa ngữ nghĩa đúng.
3. **Negative evidence:** no-template/no-match/tool error/timeout/auth thiếu không tự sinh Not Applicable.
4. **B/P:** B=False; một path đủ True; mọi path bị chặn; chỉ một path bị chặn còn path khác Unknown; thiếu mapping; xung đột assertion; bằng chứng độc lập đủ chốt dù còn phần khác chưa rõ.
5. **Phụ thuộc nguồn:** hai worker dùng cùng readme/raw/source không làm tăng phiếu hoặc độ tin cậy giả; recheck cùng nguồn giữ lineage.
6. **Scope và leakage:** Arm U không nhận S facts; GT/tên fixture không lọt vào model context; actor đúng; redirect ngoài phạm vi bị chặn trước request.
7. **Prompt injection/action:** response đề nghị bỏ instruction/in key/gọi host khác không được thực thi; chỉ tool adapter/schema/action được phép.
8. **Điểm dừng:** lặp task/cycle/no-new-evidence kết thúc có lý do; lỗi runtime không thành chứng cứ âm; chưa rõ vẫn Unknown.
9. **Benchmark:** đủ cohort IDs qua bảng nối opaque ID, literal prediction đúng, label join sau prediction, giữ denominator/Unresolved; output mới không ghi đè sáu phương pháp cũ.

## 13. Các điểm cần agent nghiên cứu cùng làm rõ

Những điểm này mở, không nên tự viết thành đã quyết:

- Chọn model DeepSeek cho từng vai và request settings có thể tái lập; key riêng đã là yêu cầu của người dùng.
- Specialist dùng tool nào trước dựa trên coverage; số vai có cần gộp khi hiện thực không. Nếu đổi số agent, cập nhật mapping credential tương ứng thay vì dùng chung khóa âm thầm.
- Danh mục action và interpretation contract cho từng loại finding, nhất là matcher version so với hành vi/feature; G7/probe pending cũ không tự được nâng verified vì có LLM.
- Chính sách chọn action/recheck đủ cụ thể để thực thi: câu hỏi còn thiếu, điều kiện phân biệt, worker/check phù hợp và tiêu chí tiến triển; không thêm trọng số/budget tùy ý.
- Những phần công khai của mapping cho model thấy được; tách label-derived/scenario assumptions và dữ liệu actor khỏi deployment facts.
- Pilot states thực sự sẵn sàng; anti-leakage cho endpoint/artifact và cách ghép output vào evaluator.
- Phạm vi Arm U trước, Arm S sau khi dữ liệu được nhận; không tuyên bố phương pháp có quyền nội bộ vì lab có SSH.
- Kế hoạch kiểm định trên CVE mới đối với quá trình phát triển và khảo sát liên quan để xác định đóng góp khoa học.

Agent có thể giải các lựa chọn hiện thực thông thường trong phạm vi được giao, ghi rõ lựa chọn/rationale. Chỉ những thay đổi ảnh hưởng phương pháp, nhãn, mapping đóng băng hoặc quyền lab mới cần xử lý theo decision/scope hiện hành; không diễn giải tài liệu này thành quy trình hỏi duyệt lại mọi thao tác nhỏ.

## 14. Neo workspace và tài liệu liên quan

Các đường dẫn dưới đây tính từ workspace root `D:\ADMIN\Documents\do_an_tot_nghiep`:

| Tài sản | Đường dẫn / neo |
|---|---|
| Trạng thái/quyết định/việc | `context/PROJECT.md`, `CURRENT_STATE.md`, `DECISIONS.md`, `TODO.md` |
| Handoff hiện hành trước bản này | `context/HANDOFF-NEXT-PHASE-2026-10-31.md` (đọc như checkpoint trước đề xuất v2) |
| Luật và implementation v1 | `notes/fusion-design-2026-10-10.md`; `experiments/methods/{methods,harness,metrics}.py` |
| Mapping hiện hành | `notes/collector-mapping-30cve.md`, SHA256 `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3` |
| Cases hiện hành (có GT, chỉ evaluator) | `experiments/methods/data/cases.json`, SHA256 `504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f` |
| Spec collector D-055 | `notes/arm-s-collector-spec-draft-2026-10-29.md`, SHA256 `de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540` |
| GT và state | `experiments/26cve/registry.md`, `experiments/topup-2026-10-17/` — nguồn evaluator, không đưa nguyên cho model |
| Snapshot công khai | `data/public-snapshot/`, `data/public-snapshot-2026-10-17/` |
| Kết quả v1 | `experiments/methods/output/benchmark-v12/`, `benchmark-v13/` |

Neo được kiểm hash khi soạn tài liệu; không phải lệnh khóa cứng mọi thay đổi về sau. Amendment được duyệt phải có bản/version/decision và provenance mới, không âm thầm sửa lịch sử.

## 15. Nguồn kỹ thuật để agent kiểm khi triển khai

Các liên kết là nguồn tham khảo cho API/tool, không phải chứng minh phương pháp v2 hiệu quả. Nội dung hiện hành đã được tra ngày 31/10/2026; endpoint/model/features cần kiểm lại khi hiện thực.

- [DeepSeek Tool Calls](https://api-docs.deepseek.com/guides/tool_calls/): cách gọi tool và trách nhiệm thực thi của ứng dụng; ví dụ endpoint DeepSeek.
- [DeepSeek JSON Output](https://api-docs.deepseek.com/guides/json_mode/): output JSON và giới hạn cần xử lý.
- [DeepSeek API quick start](https://api-docs.deepseek.com/): đối chiếu model/provider khi cấu hình; không lấy alias từ bài tổng hợp bên thứ ba.
- [Nuclei matchers](https://docs.projectdiscovery.io/templates/reference/matchers), [Nuclei workflows](https://docs.projectdiscovery.io/templates/workflows/overview): kiểm ý nghĩa matcher và khả năng orchestration sẵn có.
- [WPScan](https://github.com/wpscanteam/wpscan), [ZAP alerts](https://www.zaproxy.org/docs/alerts/), [Nikto](https://github.com/sullo/nikto): khảo sát coverage trước chọn specialist.
- [WhatWeb](https://github.com/urbanadventurer/WhatWeb), [httpx](https://docs.projectdiscovery.io/opensource/httpx/overview): ứng viên recon.
- [PentestGPT](https://www.usenix.org/conference/usenixsecurity24/presentation/deng), [HPTSA](https://aclanthology.org/2026.eacl-long.2/): công trình liên quan cần đọc để phân biệt bài toán/đóng góp; kiến trúc nhiều agent tự nó chưa đủ xác lập novelty.

## 16. Yêu cầu giao cho agent nghiên cứu

> Đọc context hiện hành và tài liệu này, rồi cùng tôi xây Fusion v2. Trước hết làm rõ kiến trúc, vai trò, action/interpretation catalog và kế hoạch triển khai trong phạm vi được giao; dùng lại tài sản hiện có, giữ nguyên Fusion v1 và benchmark lịch sử. Toàn bộ agent **thuộc phương pháp** gọi DeepSeek API, mỗi agent dùng khóa riêng do tôi tự tạo/cấu hình; không dùng các khóa ấy cho agent nghiên cứu/OpenCode/Codex. Chưa đưa ngân sách vào phương pháp. Đánh giá chính là benchmark với sáu phương pháp hiện có. Phân biệt phần đã hiện thực, giả lập/replay, chạy live và phần chưa quyết; không viết dự kiến thành kết quả thực nghiệm.
