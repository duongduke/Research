# Rà soát D-095 trước khi giao lab — 2026-11-17

## Kết luận

**D-095 đúng phần sửa scope/custody; bộ runner hiện tại chưa đủ điều kiện chạy tự động toàn N=63.**
Nghiệm thu §201 không chứng minh các nhánh lỗi snapshot/cleanup/restore đã được cưỡng chế.
Không thay đổi trạng thái ACCEPTED của D-095 hay methodology. Cần sửa triển khai, kiểm hồi quy,
freeze revision mới rồi staging/gate trước đo. Không cần mở thêm pilot phương pháp bắt buộc.

Lượt này chỉ đọc, hash-verify, dry-run và tái lập offline với mọi lệnh ngoài được mock.
Không SSH, staging, Docker, API thật hoặc benchmark. Không sửa code/manifest/data frozen.

## Những gì xác minh lại được

- Manifest d095 SHA256 `7b23b980e8a61be2e52aac5b00291a7d7b440cf68a7dd39c4a91e600dbd78efb`.
- Manifest d094 SHA256 `acd192071895e4cdb266645c0babac59a28f1f23b83fd362c1f1c19880801328`, còn nguyên.
- 157 đường dẫn file local có pin được kiểm qua các bản ghi path/sha256 và các map path→hash:
  **0 mismatch**. Đây là kiểm bytes local, không xác minh lab-side hoặc mọi hash cấu trúc/prompt.
- Diff d094→d095 đúng 7 top-level key; code có 63 file + tests có 68 file được pin.
- `build_cases_tsv_label_free.py --check`: OK 63 dòng, SHA256
  `c24aace6f2b2c7758be9a9641df1629f08a9d8dad9acb9e92310ecc3cd3841ac`.
- Đếm độc lập TSV×catalog: approved **38 case/17 CVE**, missing **23/12**,
  out_of_scope **2/1**. Đây là dự kiến Phase 1, không phải số dispatch đã đo, cũng không giới hạn
  generation của v2-on vào 38 case.
- `run_all.py --profile v2-on-nogen --dry-run`: 63 case, tools on/native on/generation off,
  không tạo output. Scorer Phase 2 thực tế tồn tại nhưng không có trong code pins.
- Không tái chạy được pytest tại Python Windows hiện tại: `No module named pytest`.
  Con số 79+102/842 pass là báo cáo lịch sử, không phải kết quả tái chạy trong review này.

## Finding cần sửa trước full run

### F1 — P1: Phase 2 chưa dọn side effect giữa các profile

`n63-final-2026-11-17/run_phase2.sh:90–96` chỉ assess rồi gọi gate wrapper restore;
không có snapshot/cleanup/verify. `arm-u/ops/case-gate.sh:734` restore WordPress URL/title/plugin/options,
không xoá user được tạo, khôi phục password hash hay xoá file upload. Inner path cũng không có cleanup:
runner-shim chỉ cấu hình ingress và gọi CLI, run_all gọi subprocess/ghi kết quả,
runtime nuclei runner chạy binary rồi parse. Template state-changing không tự cleanup các thay đổi đó.

Hậu quả: state do nuclei_only hoặc v2-on-nogen để lại có thể ảnh hưởng lượt sau; gate option/plugin
không chứng minh cùng baseline state. Cần workflow evaluator-side đầy đủ cho cả hai phase, kể cả
timeout/exception. Với v2-on, phải kiểm soát cả side effect có thể có từ candidate được admission,
không mặc định mọi CVE missing đều read-only. Giữ privileged state ngoài scanner/model.

### F2 — P1: Phase 1 chưa cưỡng chế snapshot/restore và có đường bỏ cleanup

`run_phase1.py:300–303`: state_snapshot lỗi hoặc copy lỗi vẫn đi tiếp scan.
`322–324`: cleanup/restore/verify chỉ được lưu, không đổi operational status khi thất bại.
Không có try/finally bảo đảm cleanup khi scan/SSH/JSON phát sinh exception. Gate fail ở `288–296`
chỉ continue; chưa phân biệt hệ thống theo D-087 §8.

Tái lập qua hàm main thật với external calls mock:

| Kịch bản | Kết quả quan sát |
|---|---|
| snapshot rc1 | scan vẫn được gọi 1 lần; record match; main rc0 |
| restore rc1 + verify rc1 | record vẫn match; main rc0 |
| scan timeout | cleanup/restore/verify 0 lần; record hiện tại chưa được persist |

Cần chặn dispatch khi chưa có baseline phục hồi dùng được; lưu raw prediction riêng với
operational status error/pending; luôn thử cleanup/restore/verify và lưu kết quả khi đã dispatch.
Lỗi ca riêng ghi error/pending rồi tiếp ca độc lập; clone chưa restore không được dùng ở profile kế.
Lỗi hệ thống dừng/bảo toàn artifact/báo về, không tự đổi method hay silently resume (D-087 §8).

### F3 — P1: parser có thể bỏ khôi phục mật khẩu

`tools/state_tool.py:91` dùng `pw.stdout.strip().splitlines()`, mất tab cuối dòng cuối
khi user_activation_key rỗng. `173–175` thấy <4 field rồi continue, bỏ password restore.
Tái lập cleanup thật với WP-CLI mock, placeholder tổng hợp (không hash lab): baseline chỉ còn
3 field, **0 UPDATE**, cleanup vẫn báo `ok=true`. Cần bảo toàn field TSV rỗng và báo lỗi parse;
thêm regression user cuối/duy nhất, activation key rỗng, password thay đổi và verify sau restore.

### F4 — P2: workaround cũ xoá PROFILE.json, bỏ bảo vệ profile

`run_phase2.sh:66–70` vẫn xoá PROFILE.json trước mỗi ca với lý do guard đọc sai label.
Lỗi guard đã sửa trong §199 (`run_all.py:155–207`). Xoá file giờ làm mất kiểm soát
profile/flags cũ. Bỏ workaround, giữ file provenance; profile/out phải nhất quán và lỗi mismatch
phải fail closed, không xoá file để vượt guard.

### F5 — P2: dependency scoring thiếu pin; tổng thời gian bỏ failed attempt

`finalize_phase2.sh:36` gọi
`campaign-2026-11-12/phase2-resume-2026-11-12/score_v2_profiles.py`, nhưng file không nằm trong
`code.files` của d095. Cần pin scorer thực chạy và kiểm đầy đủ dependency evaluator/scanner/lab.
`finalize_phase2.sh:27–33` tạo timing table chỉ với assess_rc=0, loại failed/gate-failed attempts.
Raw table được giữ nên không kết luận mất toàn bộ dữ liệu hoặc tự động đổi mẫu số metrics;
tuy nhiên accounting thời gian/attempt phải bao phủ cả lỗi, phân tách time thành công nếu cần.

## Finding về provenance/diễn giải

- Manifest d095:26 vẫn ghi **23752 not-run**; :66–68 và :1278–1280 vẫn trỏ bảng D-088 24917-only.
  Đây là mô tả/link stale; runtime chọn catalog approved, không phải bằng chứng 23752 bị skip.
  Việc grep đúng literal "24917 only" không đủ chứng minh không còn mâu thuẫn scope.
- `EXPECTED-SCOPE-D095.md:1` mang hash candidate `8235c92c…`, khác manifest cuối `7b23b980…`.
- `g7_controls.py:75–88` suy ra promotable từ stock match trên affected và no-match trên fixed;
  không đủ xác minh witness upload thật của 25213. Script report-only, chưa thấy nó sửa overlay;
  không dùng cờ promotable để nâng G7. Overlay/hash/date trong narrative script cũng stale.
- `reconcile_23752_10924.py:82–87,111–116` có conclusion string từ lượt lịch sử;
  phải kiểm raw/status lượt mới, không chép chuỗi viết sẵn thành kết quả đo hiện tại.
- 25213 giữ **pending**, stock nuclei_only giữ rule của baseline; không đổi contract/G7 giữa campaign.
- 41773 được chấm qua ingress; direct-origin matrix là diagnostic riêng, không điền kết quả direct
  vào hàng đo ingress. Không tự kết luận direct/ingress tương đương khi matrix còn thiếu.
- D-091 §7 cho reuse v2-off + 5 baseline khác chỉ khi chứng minh input/code/rule không đổi và
  reconcile 23752/10924; không gọi 9 hàng đều fresh nếu chỉ đo mới 3 hàng.
- State snapshots mới có password hashes: bản xuất redact phải bao phủ state JSON, raw dump,
  JSONL, excerpt, logs/reports ngoài w8p/10692. Giữ raw nội bộ, checksum export riêng, không publish.

## Artifact tái lập và cách tiếp tục

- Script stdlib: `reviews/repro_d095_runner_gates_2026-11-17.py`.
- Kết quả: `reviews/artifacts/d095-runner-gates-2026-11-17.json`.
- Prompt bàn giao: `reviews/Prompt_xu_ly_D095_va_giao_lab_2026-11-17.md`.

Giữ d095 và bộ runner nó pin như bằng chứng lịch sử; làm bản sửa trong revision/campaign mới,
liên kết previous_revision, pin mọi dependency thực chạy. Sửa triển khai để đáp ứng quyết định
hiện hành không tự đổi methodology; nếu cần đổi scope/rule/budget thì ghi decision mới trước.
Chỉ GO có điều kiện sau khi các finding được đóng bằng kiểm chứng và live staging/gate đạt.
