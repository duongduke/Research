# Spec — Adapter Nuclei offline cho CVE-2021-24917 (D-073 PROPOSED)

Ngày: **2026-11-06**. Trạng thái: **spec cho engineer — chưa implement**.
Nguồn: D-073 (DECISIONS.md) + `reviews/Ra_soat_thiet_ke_Nuclei_Fusion_v2_2026-11-06.md`.

> Mục tiêu: dựng đường offline đầy đủ `dispatch → observation → claim → verifier → ledger`
> cho **đúng 1 check `nuclei_24917`**, dùng fixture V12 đã lưu và runner giả (stub). Chuẩn bị
> cấu hình runner thật (binary + YAML đã pin) nhưng **không chạy thật**. Mặc định tắt.

---

## 0. Phạm vi & KHÔNG làm

- **Làm:** snapshot hash trước sửa; feature flag mặc định OFF; adapter nuclei (offline, fixture);
  contract `nuclei_24917`; test toàn tuyến + provenance + policy/stub argv; test 23752 chống đếm lặp.
- **KHÔNG làm:** không chạy binary nuclei thật; không đụng lab/SSH; không sửa frozen mapping
  `02eede51…` / methods `f129afd3…` / metrics `507b07e8…` / replay contract `d4f691c4…`; không đổi
  rule kết luận; không đụng 6553 (để task rewritten-200 riêng); không đụng WPScan + 4 template
  SQL/traversal. Toàn bộ đợt này dùng **fixture + stub**, không có lưu lượng mạng thật.

---

## 1. Snapshot trước sửa (bắt buộc, chạy đầu tiên)

- Dùng `experiments/fusion-v2/build_freeze_manifest.py` (đã tham số hoá, có guard từ chối ghi đè
  `benchmark-freeze-manifest.json`). Snapshot **fix-v1 hiện tại** (label `fix-v1 pre-nuclei-adapter`,
  decision ref D-073) ra file riêng, ví dụ `experiments/fusion-v2/snapshot-fix-v1-pre-nuclei-2026-11-06.json`.
- Scope snapshot = allowlist source + config của `experiments/fusion-v2/` (code `.py`, `config/*.json`,
  `skills/*.md`, tests) — **không** gồm secrets (`.env`), `config/live-targets*.json`, `runs/`,
  `campaign-2026-11-03/`, logs. Giữ hash `contract v5 bf2ddee0…`, D-069 `af6beef6…`, fix-v1 `790caf5f…`
  nguyên vẹn.
- Ghi rõ trong output: đường dẫn snapshot + sha256 của file snapshot.

---

## 2. Feature flag mặc định OFF

- Tích hợp nuclei gated sau 1 flag đọc từ env (đề xuất `FUSION_V2_ENABLE_NUCLEI`, mặc định `0/off`).
- Khi OFF: `probe_additions` cho `nuclei_*` **không được nạp** → coordinator không thấy check nuclei
  → hành vi byte-identical với fix-v1 hiện tại (không hồi quy). Khi ON (chỉ trong test): nạp check.
- Test xác nhận: OFF → không có task `nuclei_*` nào được sinh; ON → có.

---

## 3. Nơi cắm (đã xác nhận trong code)

- `runtime/coordinator.py`: `_NUCLEI_PREFIXES=("nuclei_",)` route role `nuclei`; `_probe_contracts()`
  merge `probe_additions[cve_id]` từ live contract; `_build_task()` lấy `request`/`interpret` từ contract.
- `runtime/executor.py`: `run(task)` → `validate_request` → `adapter.lookup(assessment_id, check_id)` →
  dựng Observation. **Hạn chế cần xử:** executor chỉ copy danh sách trường cố định (dòng 154–188);
  `no_match`/`unavailable` trả observation **rỗng artifact_refs** (dòng 125–137).
- `adapters/replay.py`: `ReplayAdapter.lookup` chỉ đọc `observations.json` theo `probe_id`.
- `rules/verifier.py`: G7 cần `validation_status=="verified"`; contract check đọc
  `evidence_contracts[check_id]` + excerpt; dependency qua `source-dependencies.json:check_groups`.

**Thiết kế adapter:** KHÔNG sửa `ReplayAdapter`. Tạo `NucleiReplayAdapter` **wrap** ReplayAdapter,
`acquisition_mode="replay"`, route `nuclei_*` sang fixture runner, còn lại delegate. Mọi thay đổi
executor là **cộng thêm trường provenance** (chỉ nuclei adapter set; replay/live không set → không hồi quy).

---

## 4. Thành phần mới

### 4.1 `runtime/nuclei_runner.py` (interface runner)

```
NucleiRunner (base)          run(target_url, template_id) -> Finding | no_finding
FixtureNucleiRunner          đọc fixture V12 đã lưu (JSONL + rr/http/*.txt) -> Finding
SubprocessNucleiRunner       (thật, DEFAULT chưa dùng) dựng argv từ pins, chạy subprocess, parse JSONL
```

- `Finding` (dict) tối thiểu: `template_id`, `template_sha256`, `matcher_status` (bool),
  `request` (đã redact), `response_status`, `response_headers` (đã redact, gồm Location),
  `extracted_results` (đã redact), `raw_ref`, `raw_sha256`, `binary_sha256` (cho runner thật),
  `argv` (cho runner thật).
- `FixtureNucleiRunner`: map `assessment_id → case_id` qua bridge → thư mục
  `experiments/methods/nuclei/scans-v12/CVE-2021-24917__{vuln,fixed}/`. Đọc `rr/http/*.txt` (response
  đã lưu) + `nuclei.jsonl` (nếu có match) + `case-meta.txt` (template_sha256, binary_sha256).
  **Vuln (8830)** → marker có → `matcher_status=true`; **Fixed (8831)** → Location `?404`, JSONL rỗng
  → `matcher_status=false` NHƯNG vẫn trả Finding với raw response (xem §6 no-match).
- `SubprocessNucleiRunner`: xem §8.

### 4.2 `adapters/nuclei.py` (`NucleiReplayAdapter`)

- `lookup`: `nuclei_*` → fixture runner → records (1 record/case); check khác → delegate ReplayAdapter.
- Mỗi record cho executor dựng Observation gồm: `condition_id=p_secret_login_configured`,
  `probe_id=nuclei_24917`, `excerpt` (response đã redact: status line + headers, KHÔNG body cần),
  `excerpt_sha256`, `response_complete=true`, `redirect_followed=false`, `redirect_status=302`,
  `redirect_target` (đã redact), `raw_sha256`, `artifact_ref`, `validation_status` (từ contract),
  `predicate_value=None` (giá trị do contract/worker dẫn xuất, KHÔNG do adapter tự gán),
  provenance `tool` (template_id/sha256, matcher_branch, matcher_status, binary_sha256, argv).
- `artifact_sha256`/`verify_artifact`: dùng raw-manifest đăng ký file fixture (rr/http + JSONL + case-meta).

### 4.3 Contract `nuclei_24917` (thêm vào `evidence-contracts-live.json`)

- `probe_additions.CVE-2021-24917.nuclei_24917`:
  - `request`: `{"method":"GET","path":"/wp-admin/options.php","headers":["Referer: something"]}`
  - `maps_to`: `p_secret_login_configured`
  - `redirect`: `"evidence"` (ghi Location, KHÔNG follow — nhất quán D-070 v4)
  - `true_when`: 3xx + Location chứa `redirect_to=%2Fwp-admin%2Fsomething&reauth=1` + Location KHÔNG
    chứa `wp-login.php` (theo matcher YAML `and`: `!contains(location,'wp-login.php')` ∧ marker).
    Pattern đề xuất (engineer tinh chỉnh + test):
    `(?s)HTTP/1\.[01]\s+30[12378]\b.*?^Location:\s*(?!\S*wp-login\.php)\S*redirect_to=%2Fwp-admin%2Fsomething&reauth=1`
  - `false_when`: `null` (one-sided — no-match không phải False)
  - `ambiguity_when`: 200/401/403/404/500 hoặc Location chứa `wp-login.php`
  - `otherwise`: `Unknown`
  - `validation_status`: `"verified"` + `validation_note` trỏ cặp V12 (D-050, plugin active cả 1.9/1.9.1)
  - `contract_ref`: D-073 + `template_coverage.json` (template_sha256 `28425602…`)
- `body_required.nuclei_24917 = false` (tín hiệu nằm ở status line + Location header, không cần body).

### 4.4 `source-dependencies.json`

- Thêm `check_groups`: `"nuclei_24917": "same-surface:wps_hide_login_redirect"` và
  `"probe_secret_login_redirect": "same-surface:wps_hide_login_redirect"` — đánh dấu hai check quan sát
  cùng bề mặt (khác request: nuclei có Referer, probe là decoy). Dùng cho test dependency (không bắt
  buộc đổi verdict, chỉ ghi nhận không độc lập). **Chỉ thêm, không xoá** group cũ.

---

## 5. Redaction + no-follow (bắt buộc, có test)

- Excerpt KHÔNG được chứa slug bí mật `rqsecret` (là canary của lab); thay bằng `[REDACTED]`.
- Giữ nguyên phần quyết định matcher: `redirect_to=%2Fwp-admin%2Fsomething&reauth=1`.
- `redirect_followed=false`, `redirect_target` đã redact; policy KHÔNG cho phép contact đích redirect.
- Test: excerpt chứa marker, KHÔNG chứa `rqsecret`; `redirect_followed=false`.

---

## 6. No-match giữ raw (khắc phục executor dòng 125–137)

- Với nuclei, "no-match" (scanner chạy, response thu được nhưng không khớp) **là một observation có
  chứng cứ** (response 302 `?404` đã lưu), KHÔNG phải `no_match`/`unavailable` rỗng ref.
- Adapter trả `status="ok"` + record `matcher_status=false` + excerpt/artifact cho cả match và no-match.
- Claim từ no-match → contract không có `true_when` khớp → verifier trả Unknown (không phải False).
- Test audit xác nhận: observation no-match **có** artifact_ref/hash (raw response 302 ?404 được lưu,
  hash khớp raw-manifest); claim giữ Unknown (không phải False/NA).

---

## 7. Test toàn tuyến (pytest, fixture + stub, KHÔNG mạng)

1. **dispatch→observation:** bật flag ON, chạy offline trên ca vuln → có observation `nuclei_24917`
   với provenance đủ (template_sha256 `28425602…`, request đã redact, matcher_status=true,
   redirect_followed=false, Location đã redact).
2. **match → claim True:** contract + G7 verified → claim `p_secret_login_configured` accepted True
   (excerpt khớp true_when).
3. **no-match → claim Unknown:** ca fixed → observation có raw, claim Unknown (không False).
4. **G7 pending:** bản contract `validation_status="pending"` → observation lưu được, claim bị chặn
   (Unknown, acceptance=pending), KHÔNG True/False.
5. **Sai hash:** artifact hash lệch raw-manifest → claim rejected (hash gate).
6. **Sai scope:** claim/observation scope khác CVE/assessment → rejected (scope gate).
7. **Lỗi runner:** fixture runner ném lỗi → observation `tool_error`, claim Unknown (không False).
8. **Response sai shape:** fixture response không phải redirect/Location thiếu → contract không khớp
   → Unknown (không crash).
9. **23752 chống đếm lặp:** hai check trỏ cùng raw response (nuclei 23752 + probe_config_application_public
   hoặc hai record same-response) → dependency group ghi nhận không độc lập, KHÔNG tăng confidence.
10. **Flag OFF:** không sinh task nuclei; hành vi giống fix-v1.

---

## 8. Cấu hình runner thật (chuẩn bị, KHÔNG chạy)

- Pin từ `experiments/methods/nuclei/pins.txt`: binary sha256 `c49588140f…`, version v3.11.1,
  template_sha256 `28425602…` (CVE-2021-24917.yaml), templates_commit `ecfecad2…`.
- `SubprocessNucleiRunner` dựng argv cố định từ cmd V12:
  `nuclei -u <loopback> -t <yaml_path> -jsonl -nc -duc -ni -nh -timeout 10 -retries 1 -rl 5 -stats=false -sresp -srd <tmp_rr>`
  — **không** `-follow-redirects`, **không** `-id` làm bộ lọc duy nhất (phải `-t <yaml cụ thể>`);
  verify `-t` trỏ đúng file YAML có sha256 khớp pin; `-u` phải loopback (`127.0.0.1`).
- Test bằng **stub/mock subprocess** (không gọi binary thật): assert argv đúng từng flag, đường YAML
  khớp hash, target loopback; assert policy **từ chối** target non-loopback và `-follow-redirects`.
- Ghi rõ: cấu hình này **chỉ chuẩn bị**; chạy thật cần quyết định scope lab riêng (disclosure path).

---

## 9. Deliverable cho researcher review (đừng tự chốt)

1. Đường dẫn snapshot + sha256 (fix-v1 pre-nuclei).
2. Danh sách file sửa/thêm (relative path) + diff tóm tắt.
3. Kết quả `pytest` (tên test + pass/fail), đặc biệt 10 test ở §7.
4. Ghi chú rõ: feature OFF mặc định; runner thật chưa chạy; không thay đổi neo.
5. Điểm nghi vấn (nếu có) để researcher quyết — KHÔNG tự sửa methodology.

---

## 10. Neo & guardrail (nhắc lại)

- Không sửa: mapping `02eede51…`, cases `504ecf92…`, methods `f129afd3…`, metrics `507b07e8…`,
  replay contract `d4f691c4…`, contract v5 `bf2ddee0…`, freeze `af6beef6…`/`790caf5f…`, eligibility `89f565dc…`.
- Không commit git; không lab; không mạng thật; loopback-only. Giữ D-063/064/065/071/073 PROPOSED.
- Không sửa `legacy/`, `context/CODEX_HANDOFF.md`.

---

## Addendum P1 (2026-11-06) — sửa 3 lỗi P1 theo `reviews/Ra_soat_adapter_Nuclei_Phase15_2026-11-06.md`

Sửa trước khi nối CLI/freeze/lab. Vẫn stub + fixture, chưa chạy binary thật.

### A1 — Parse URL chuẩn, từ chối userinfo, ràng buộc đúng origin loopback

- `check_argv_policy` (`runtime/nuclei_runner.py`) đang cắt chuỗi bằng `split` → URL có userinfo
  dạng `http://127.0.0.1@evil.invalid/…` qua gate. Thay bằng `urllib.parse.urlsplit`:
  - reject `username`/`password` (userinfo) → `NucleiPolicyError`;
  - so `scheme` ∈ {http,https} + `hostname` ∈ origin loopback đã cấu hình (127.0.0.1/localhost/::1)
    + `port` khớp origin đã cấp (không phải "bắt đầu bằng loopback");
  - reject URL mơ hồ (không scheme, hostname rỗng, path dẫn ra ngoài).
- Kiểm redirect isolation + egress native runner: không `-follow-redirects`, không `-proxy`/`-config`
  trỏ ngoài, không kế thừa proxy env làm đổi đích. Test regression cho userinfo-bypass.

### A2 — Thư mục output riêng mỗi attempt + chặn evidence quyết định

- `SubprocessNucleiRunner.run`: `out_dir` phải duy nhất theo run/assessment/attempt (kể cả retry),
  KHÔNG chỉ theo hash target (hiện `nuclei-{hash(target)[:8]}`). Mỗi attempt thư mục riêng.
- Nếu subprocess lỗi (rc≠0, timeout), thiếu capture (không có rr/http dump), parse lỗi JSONL/dump →
  ném `NucleiRunnerError` (→ tool_error → Unknown). **Không** đọc artifact cũ từ attempt trước
  (lỗi "stub lần 1 match, lần 2 exit 2 vẫn trả match + raw hash lần 1").
- Bind JSONL ↔ raw **cùng exchange**: kiểm `template-id`/`matched-at`/`url` của JSONL khớp target +
  template đã pin, và tag của dump khớp template trước khi cho verifier dùng.
- `response_complete` chỉ True khi capture chứng minh được (declared==received), không mặc định True;
  đăng ký excerpt/hash qua manifest như fixture runner.

### A3 — Phân biệt no-match hợp lệ với output thiếu/bất nhất

- `_read_jsonl` phải phân biệt: file **tồn tại và rỗng** (no-match hợp lệ) vs file **thiếu/không đọc
  được** (→ `NucleiRunnerError`, KHÔNG coi là no-match).
- Mismatch raw/JSONL phải **lưu là bất nhất** và **chặn claim quyết định**: nếu `matcher_status=false`
  nhưng raw khớp điều kiện đã pin (marker có) → ghi `evidence_inconsistent=true` + reason; verifier
  phải giữ Unknown (không True, không False). No-match hợp lệ giữ raw ref để audit.
- Verifier: observation có `nuclei.matcher_status=false` hoặc `evidence_inconsistent=true` → claim
  quyết định (True/False) không được accept → Unknown. `matcher_status=true` + true_when khớp → True.

### A4 — Giữ overlay riêng + gate provenance theo flag OFF

- Overlay `config/evidence-contracts-nuclei.json` giữ nguyên (KHÔNG sửa live v5 `bf2ddee0…`).
- Các entry mới trong `source-dependencies.json` (`nuclei_24917` + `probe_secret_login_redirect` →
  `same-surface:wps_hide_login_redirect`) chỉ nạp khi flag ON; khi OFF provenance phải **byte-identical**
  fix-v1 (không chỉ "so vài trường"). Test OFF so ledger/provenance đầy đủ.

### A5 — Test Windows + hồi quy

- Test `test_subprocess_runner_parses_a_stubbed_run` (dòng ~883) đang hardcode tên dump có dấu hai
  chấm ASCII (`127_0_0_1:8830_…`) → không portable trên Windows. Tìm file trong thư mục fixture bằng
  glob và copy sang tên đích portable (thay `:`).
- Thêm test hồi quy cho A1 (userinfo-bypass), A2 (attempt riêng + chặn khi subprocess lỗi/thiếu
  capture/JSONL-raw lệch), A3 (thiếu JSONL vs no-match hợp lệ + mismatch → Unknown).

### A6 — Deliverable

- `pytest tests/ -q` đầy đủ (đủ pass) + riêng test phase15. Báo diff từng file sửa + danh sách test
  mới. Không commit, không lab, không chạy binary thật. Chờ researcher review trước khi nối CLI/freeze.
