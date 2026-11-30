# Prompt gửi researcher — sửa điều kiện thực thi rồi giao lab

Đọc AGENTS.md, context/PROJECT.md → CURRENT_STATE.md → DECISIONS.md → TODO.md,
sau đó đọc reviews/Ra_soat_D095_truoc_khi_giao_lab_2026-11-17.md và chạy lại
reviews/repro_d095_runner_gates_2026-11-17.py để kiểm chứng các finding offline.

Tôi đồng ý tiếp tục đến lượt đo N=63, nhưng chỉ sau khi các lỗi triển khai dưới đây
được sửa, nghiệm thu và freeze mới. Không chạy ngay bộ runner d095 hiện tại.
D-095 đạt phần sửa scope/custody; hash 7b23b980… không chứng minh runner an toàn ở nhánh lỗi.
Không cần hỏi lại GO cho các bước trong phạm vi này sau khi đủ điều kiện; lỗi hệ thống thì dừng báo.

1. Giao engineer sửa trong bản runner/campaign mới, giữ nguyên d095 và các file nó pin:
   - Phase 1 chặn dispatch nếu snapshot/baseline phục hồi không dùng được; bắt exception/timeout,
     luôn cleanup→restore→verify khi đã dispatch, persist mọi attempt và status lỗi.
   - Phase 2 bổ sung snapshot→assess→cleanup→restore→verify ở evaluator-side cho state-changing
     actions, kể cả candidate generation được admission; clone chưa restore không dùng ở profile sau.
     Không đưa DB/config/password/GT vào scanner hay model.
   - Sửa parser password TSV làm mất activation_key rỗng ở dòng cuối và bỏ qua restore.
   - Bỏ workaround xoá PROFILE.json; giữ guard profile/flags/output hoạt động thật.
   - Pin scorer và mọi dependency thực chạy; accounting gồm cả failed/gate-failed attempts.
   - Sửa tài liệu stale trong bản mới: 23752 not-run, scope table 24917-only, hash EXPECTED cũ.
     Không lấy conclusion viết sẵn trong reconciliation làm kết quả mới; G7 control report không
     được suy ra 25213 promotable chỉ từ stock match.

2. Kiểm chứng các nhánh failure ở trên bằng regression có ý nghĩa; báo đúng môi trường và số test
   thực chạy. Researcher tự đối chiếu artifact. Tạo manifest revision mới nối d095, giữ toàn bộ bản cũ,
   pin code/scorer/state/gate dependency và input scanner thực dùng (JSON label-free + TSV).
   Không sửa manifest frozen để giữ hash cũ. Scope/methodology/cohort/GT/budget không đổi;
   nếu cần thay chúng, ghi decision mới trước khi tiếp tục.

3. Giao lab staging bản đã nghiệm thu: lấy bytes thật của gate_action.sh từ lab, inspect và lưu SHA256
   cùng dependency resolution; không bịa bản sao/hash. Sync scanner/lab đúng file theo manifest mới,
   tạo state dir, verify hash live, ingress/loopback/CGI-off, label-free input và key/model sẵn sàng
   mà không in secret. Gate từng ca trước đo. Không dùng hash lịch sử làm bằng chứng live.

4. Khi mọi gate đạt, chạy đúng một lượt mới đủ 63 case cho:
   nuclei_only full-scope + v2-on-nogen + v2-on, production assess/API/binary thật, output mới tách profile.
   Phase 1 dự kiến 38 approved dispatch / 23 missing not_run / 2 auth out_of_scope not_run;
   24917 không có đặc quyền; 41773 dùng derived LFI-only qua ingress, CGI vẫn off.
   Baseline giữ matched→Applicable, else Unknown. 25213 v2 giữ pending theo D-094;
   không nâng G7/đổi matcher/contract giữa campaign. Generation 1 initial + tối đa 1 repair;
   không fixture/gen7 thay generation thật, không ép draft phải qua gate hoặc đặt mục tiêu TP.
   Giữ mọi attempt/error/partial/Unknown, không best-run selection. Áp dụng D-087 §8:
   lỗi ca riêng error/pending rồi tiếp ca độc lập, lỗi hệ thống dừng và báo, không silent resume.

5. Song song chuẩn bị export redact của w8p/10692 và mọi state JSON/raw/JSONL/log/excerpt/report
   có secret/password hash. Giữ raw nội bộ nguyên vẹn, checksum/mapping export riêng, scan lại bản
   xuất; chỉ chuẩn bị artifact, chưa publish/gửi ra ngoài. Direct-origin 41773 là diagnostic riêng,
   không thay kết quả ingress. Reuse v2-off + 5 baseline khác chỉ khi đủ chứng cứ D-091 §7;
   ghi rõ measured/reused/historical, không gọi cả 9 hàng đều fresh.

Bàn giao manifest/hash mới, preflight + state restore evidence, per-case results, confusion/metrics,
funnel generation theo CVE, tool trace, token/time/failed-attempt accounting và hạn chế còn mở.
Cập nhật CURRENT_STATE.md/TODO.md; không thay accepted decision âm thầm và không tuyên bố đã đo
khi chưa có raw tương ứng. Nếu thiếu access/môi trường, báo chính xác bước chưa làm và giữ artifact.
