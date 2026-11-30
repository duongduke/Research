# D-086 §4 — Native diagnostic: gate → admission → binary nuclei → observation → verifier → ledger

Ngày: **2026-11-12**. Phạm vi: **D-086 §4** (native diagnostic, profile D-083) trên nhánh
**model-draft**, dùng **raw model output đã lưu** (gen7 của D-085). Cặp fixture:
`case-q7r` = WordPress **4.7.1** (`CVE-2017-1001000__vuln`, dương) / `case-vrs` = WordPress
**4.7.2** (`CVE-2017-1001000__fixed`, đối chứng).

> **Nhãn bắt buộc:** đây là **scripted diagnostic** over **saved model output**.
> **KHÔNG** phải generation mới, **KHÔNG** phải phép đo yield/recall, **KHÔNG** phải
> benchmark N=63, **KHÔNG** dùng model (không gọi API nào), **KHÔNG** có draft viết tay,
> **KHÔNG** hạ gate. Mọi attempt (kể cả lượt lỗi harness) được giữ.

## 0. Kết quả một dòng

**Gen7 (raw `4b6fa0d1…`) → re-serialize `d4534b26…` → gate 9/9 → admission `admitted`
→ binary nuclei thật (pin `c49588…` v3.11.1) chạy trên cả 2 target → q7r match
(`nuclei_called=true`, claim `p_version_observed=True` 4.7.1 accepted) → verdict
**Applicable**; vrs no-match (claim nuclei **Unknown**, không False) → verdict
**Not Applicable (nhánh a)** từ `B=False` (4.7.2 qua recon).**

- `nuclei_called = true` ở **cả hai** lượt cuối, `runner = subprocess-nuclei`, `is_live=true`.
- Control no-match **không** sinh `False`: claim nuclei là `Unknown` (one-sided contract).

## 1. Candidate đã pin (một artifact cho cả hai target)

| artifact | sha256 | ý nghĩa |
|---|---|---|
| raw gen7 envelope | `4b6fa0d126ed4a77728d18e92e9338fc2344ce8e08d8dc407bbef26e5a8c764c` | `draft_attempts[-1].raw_sha256` của D-085 (provenance **lượt sinh**, giữ nguyên) |
| `candidate/draft-CVE-2017-1001000.yaml` | `d4534b26721db9c9e6e01b8828541e5187f4c94c1fc52f8c8ee4366981900bee` | re-serialize bằng loader đã sửa (giữ `on: extracted`), **= hash D-086 replay** |
| `candidate/template-CVE-2017-1001000.yaml` (projection `id`/`info`/`http`) | `9fbf002663d5c898e4932638b2849a6db7f060ad2a44050260e061f43d79c0a8` | projection nuclei; **byte-identical** với projection D-085 đã ghi |

- `contract.true_when.on = "extracted"` (string), `true_when.pattern = ^4\.7(\.0|\.1)?$`;
  `check_id = draft_cve_2017_1001000_wp_rest_id`; template id
  `draft_cve_2017_1001000_wp_rest_id_version`; assertion `p_version_observed` (kind `version`).
- **Không** sửa tay `on` / `match` / `assertion` / `contract`. Parser chỉ đổi cách **đọc/ghi**.
- Fixture registry (`37e285fa…`, capture `6d2937d9…` dương / `c0694ef5…` đối chứng) chỉ là
  **template validation** (evaluator-side), gắn vào draft **trong bộ nhớ** khi gate; file
  draft đã pin **không** chứa block `fixtures` (đó là lý do hash = `d4534b26…`).
- Chi tiết hash/identity: `verification/pin-crosscheck-2026-11-12.md`.

## 2. Bảng 2 ca (lượt CUỐI) × chuỗi bằng chứng

| ca | target | gate | admission | binary_attempt | binary_result | nuclei_called | claim nuclei (`p_version_observed`) | B | verdict |
|---|---|---|---|---|---|---|---|---|---|
| **q7r** (4.7.1, dương) | `http://case-q7r.lab.test:18080` | **9/9 passed** | **admitted** (`e20e1727…`) | **true** | **match** (`status:pass,regex:pass`) | **true** (`subprocess-nuclei`) | `True`, version `4.7.1`, **accepted** | `True` | **Applicable** |
| **vrs** (4.7.2, đối chứng) | `http://case-vrs.lab.test:18080` | **9/9 passed** | **admitted** (`fa3d15c1…`) | **true** | **no_match** (`status:pass,regex:fail`) | **true** (`subprocess-nuclei`) | `Unknown`, extracted `4.7.2`, **accepted** | `False` | **Not Applicable (a)** |

Chi tiết bổ sung:

| ca | execution gate | `P_i` | run_status / stop | ledger |
|---|---|---|---|---|
| q7r | approved, `live_authorized=true` (14/14 check) | `['True']` (`p_rest_reachable` qua recon `probe_rest_root`) | `completed` / `enough-evidence` | `runs/q7r-attempt3/ledger.jsonl` — `11ae8ac1d0fedeb4691fc748e32ff1faae795eba80fcda77247b56f0a8c7830c` (27 record) |
| vrs | approved, `live_authorized=true` (14/14 check) | `['True']` | `completed` / `enough-evidence` | `runs/vrs-attempt2/ledger.jsonl` — `1bb6393a974687970296fca51089780a22233ff78c096f2aeb6ea96c9c27f7cd` (33 record) |

Raw refs (đã copy về bundle, hash khớp report):

| ca | rr/http dump | nuclei.jsonl |
|---|---|---|
| q7r | `runs/q7r-attempt3/tools/nuclei-…/attempt-01/rr/http/case_q7r_lab_test:18080_draft_cve_2017_1001000_wp_rest_id_version.txt` — `a533c868…`, 52,467 B | `…/attempt-01/nuclei.jsonl` — `fa18f2f8…`, 60,787 B (1 match record) |
| vrs | `runs/vrs-attempt2/tools/nuclei-…/attempt-01/rr/http/case_vrs_lab_test:18080_draft_cve_2017_1001000_wp_rest_id_version.txt` — `9d0af404…`, 52,478 B | `…/attempt-01/nuclei.jsonl` — `e3b0c442…`, **0 B** (không match) |

### 2.1 Nhật ký attempt (giữ mọi lượt)

| # | run dir | việc đã xảy ra | dùng cho kết luận? |
|---|---|---|---|
| 1 | `runs/q7r` | **lỗi harness**: context-manager bật tool-flag đã thoát trước `coordinator.run()` ⇒ `nuclei_enabled()` false ⇒ check draft bị lọc khỏi probe additions; **binary không chạy**, verdict Applicable chỉ từ recon | **KHÔNG** — giữ làm attempt, ghi rõ lỗi |
| 2 | `runs/q7r-attempt2` | binary chạy, match, verdict đúng | không (được attempt 3 thay: thiếu 2 ledger event) |
| 3 | `runs/vrs` | binary chạy, no_match, verdict đúng | không (được vrs-attempt2 thay) |
| 4 | **`runs/q7r-attempt3`** | **FINAL** — trace đầy đủ `draft_execution_gate` + `draft_research` | **CÓ** |
| 5 | **`runs/vrs-attempt2`** | **FINAL** | **CÓ** |

Không có transport retry, không có runner error, không có verifier error trong 5 lượt.
Lượt 1 là lỗi **harness** (không phải lỗi runtime/gate/binary) và được ghi lại chứ không xoá.

## 3. Chuỗi bằng chứng (từ ledger, lượt cuối)

`runs/q7r-attempt3/ledger.jsonl` (thứ tự `seq`, 27 record):

```
1  draft_execution_gate   (verdict=approved, live_authorized=true, 14 checks)
2  draft_research         (state=replayed_artifact, model_called=false, raw 4b6fa0d1…)
3-5 assertion(init)
6  draft_admission        (state=admitted, admission_id e20e1727…)
7  catalog_lookup         (status=missing — không có template review cho CVE này)
8  nuclei_branch
9  nuclei_missing         (catalog: missing; research branch = model)
10 draft                  (path/sha d4534b26…, gate 9/9, execution_state=scheduled)
11 nuclei_candidate       (source=draft-gate, template_origin=model)
12 nuclei_scheduled       (runner=subprocess-nuclei, template_sha256 9fbf0026…)
13-14 fingerprint + task
15 nuclei_planner_chose   (scripted fixed schedule — xem §4)
16 nuclei_binary_attempt
17 observation            (tool=nuclei, source=nuclei-live, artifact rr dump)
18 claim                  (p_version_observed=True, version=4.7.1, accepted)
19 assertion
20 nuclei_binary_result   (outcome=match)
21 nuclei_called          (nuclei_called=true, runner=subprocess-nuclei)
22-26 recon task → observation → claim (p_rest_reachable=True) → assertion
27 decision               (B=True, P_i=[True], prediction=Applicable)
```

vrs (33 record) giống hệt phần đầu, thêm `nuclei_no_match` (seq 22) và
`observe_wp_generator` (True, 4.7.2) trước decision.

Verifier (thật, `rules/verifier.py::verify` qua `rules/claims.accept`) trên claim q7r:
`evidence_refs=ok`, `scope=ok`, `hash=ok`, `g7=verified`, contract `true_match=true`
(`extracted=4.7.1`), không conflict, không `nuclei_evidence` flag. Claim vrs `Unknown`
được accept dưới nhánh **abstention** (có artifact hash) — **không** phải False.

## 4. Phần nào là production code, phần nào là scripted

**Production (không sửa):** `gate_draft` (9 check), `gate_execution` (14 check),
`admit_draft_candidate` + `native_scope_profile`, `SubprocessNucleiRunner`
(binary pin, argv policy, JSONL↔rr cross-check), `NucleiReplayAdapter` routing,
`Executor`, `rules/claims.accept` → `rules/verifier.verify`, `Ledger`,
`rules/conclusion.conclude_from_ledger` / `b_from_version_claim`.

**Scripted / thay thế (ghi rõ):**

1. **Candidate** — không phải model sinh trong lượt chạy; là artifact **pin từ raw gen7
   đã lưu** (D-086 §1/§2). `draft_research.state = "replayed_artifact"`,
   `model_called=false`, `new_generation=false`.
2. **Schedule** — planner là hàm lịch cố định `[draft_*, probe_rest_root,
   observe_wp_generator]`; đây **không** phải lượt planner tự chọn và **không** được trộn
   với kết quả benchmark. (`scripted_schedule` trong report ghi từng bước chọn/skip.)
3. **Worker/verifier proposal** — dùng `MockProvider` / `MockContractInterpreter`
   (deterministic stand-in đã có trong repo), **không gọi LLM**. Quyết định cuối vẫn do
   `rules/verifier.verify` + `rules/conclusion` (software) chứ không do model.
4. **Plan trace** — plan được dựng từ candidate đã pin (thay vì nhánh
   `_maybe_research_template` sinh template trong lượt); admission/contracts vẫn do
   `admit_draft_candidate` + `draft_contracts_for_plan` tạo ra.

## 5. Điều đã chứng minh / chưa chứng minh

**Đã chứng minh (fact):**

- Raw output model đã lưu (đúng `on: extracted`) sau khi sửa parser **qua được gate 9/9**
  trên **cùng** artifact dùng cho cả 2 target.
- Admission (4 fact: scope profile + gate + pinned artifact/hash + allowlist/argv) →
  `admitted`, có `native_action` (template path/sha/id, request, argv preview).
- **Binary nuclei thật chạy** (`nuclei_called=true`, `runner=subprocess-nuclei`,
  binary `c49588…` v3.11.1, template projection `9fbf0026…`) — không phải fixture/draft-HTTP.
- Observation → verifier → ledger → conclusion đi hết: q7r **Applicable**,
  vrs **Not Applicable (a)**.
- Control no-match giữ claim `Unknown` (không False); verdict NA-a đến từ `B=False`
  của claim **recon** `observe_wp_generator` (4.7.2 — ngoài affected set `{4.7, 4.7.1}`).

**Chưa chứng minh / giới hạn:**

- Không đo chất lượng model/planner: không gọi model, worker/verifier là stand-in
  deterministic; kết quả chỉ chứng minh **cơ chế** gate→admission→binary→verifier→ledger.
- Chưa phải nhánh "model sinh template **trong** lượt assess" (nhánh đó cần gọi drafter);
  đây là **replay artifact đã pin**, đúng như D-086 §4 cho phép.
- `nuclei_trace.catalog_lookup.status = "missing"` (không có template review cho
  CVE-2017-1001000) — plan trace phản ánh catalog thật, còn candidate là draft đã pin.
- Chỉ 1 candidate × 2 target, không phải cohort: **không** suy ra recall/precision.
- Claim vrs mang `version=4.7.2` dù `value=Unknown`: đó là token extract được từ excerpt,
  **không** được dùng cho B (chỉ claim `value=True` + version mới vào `b_from_version_claim`).
- `response_complete = null` (response chunked, không có `Content-Length`) — verifier chỉ
  chặn khi `response_complete is False`, nên không ảnh hưởng; đã ghi để minh bạch.
- Ingress hostname: script dùng **đúng cơ chế in-memory** của `~/n63-runner/runner-shim.py`
  (D-080/D-075) — thêm **một** hostname `case-*.lab.test:18080` vào `LOOPBACK_HOSTS` và
  set `FUSION_V2_INGRESS_ORIGINS`; **không sửa file**, không mở host khác. Traffic vẫn
  `127.0.0.1 → SSH tunnel → labtest loopback ingress`.
- Lượt 1 (`runs/q7r`) là lỗi harness, **không** dùng cho kết luận.

## 6. Môi trường & an toàn

- Lab: `armu-q7r` (4.7.1) `127.0.0.1:19006`, `armu-vrs` (4.7.2) `127.0.0.1:19005`,
  `armu-db` `127.0.0.1:13340`, `armu-ingress` (nginx loopback:80, route theo Host).
  Không có listener non-loopback trên 19005/19006. Host lạ → **421**. Siteurl/home =
  origin ingress của từng ca. Chi tiết: `verification/lab-state-2026-11-12.txt`.
- Scanner: walkzz (`192.168.153.136`), tunnel `127.0.0.1:18080 → labtest 127.0.0.1:80`,
  `/etc/hosts` tạm 2 hostname; **đã dọn** sau khi chạy (hosts restored, tunnel closed,
  temp file xoá). Chi tiết + hash code sync: `verification/scanner-state-2026-11-12.txt`.
- Binary pin `c49588140f357cbd…` (Nuclei v3.11.1); template/artifact pin như §1.
- Request: chỉ `GET /` (template) + `GET /?rest_route=/` + `GET /` (recon) — unauth,
  không payload/CGI/RCE/state-change. Không có cổng nào lộ ra ngoài loopback.

## 7. Cấu trúc bundle & tái lập

```
D086-native-gen7/
├── README.md                          (file này)
├── summary-d086-native-gen7.json       bảng máy-đọc + attempt log + report hashes
├── candidate/                          draft + projection + candidate-pin.json
├── harness/
│   ├── d086_candidate_pin_2026-11-12.py    (stage A: rebuild/verify pin, offline)
│   └── d086_native_diagnostic_2026-11-12.py (stage B: scripted diagnostic, mọi lượt)
├── runs/{q7r,q7r-attempt2,vrs,q7r-attempt3,vrs-attempt2}/
│   ├── d086-diagnostic.json           gate/execution_gate/admission/nuclei_trace/steps/version_claims
│   ├── decisions.json, ledger.jsonl, ledger-summary.json, raw-manifest.json
│   ├── raw/…                           recon captures (probe_rest_root, observe_wp_generator)
│   └── tools/…/attempt-01/             nuclei.jsonl + rr/http/*.txt + argv/home
├── verification/                       lab + scanner state, pin cross-check
└── SHA256SUMS
```

Tái lập (trên scanner walkzz, cwd = repo đã sync):

```bash
# 0) pin candidate (offline) — phải ra đúng 3 hash ở §1
python3 -B arm-u/benchmark-n63/offline-review/D086-native-gen7/harness/d086_candidate_pin_2026-11-12.py \
  --assess-report /home/walkzz/d085-out/q7r-gen7-gate-pending/assess-report.json \
  --candidate-dir arm-u/benchmark-n63/offline-review/D086-native-gen7/candidate

# 1) tunnel + hosts tạm (D-085 procedure): /etc/hosts 2 hostname → 127.0.0.1,
#    ssh -L 127.0.0.1:18080:127.0.0.1:80 labtest@192.168.153.141

# 2) một ca (lặp cho q7r/vrs, đổi --url/--case-label/--out/--run-id)
FV2_CASE_HOST=case-q7r.lab.test python3 -B \
  arm-u/benchmark-n63/offline-review/D086-native-gen7/harness/d086_native_diagnostic_2026-11-12.py \
  --assess-report /home/walkzz/d085-out/q7r-gen7-gate-pending/assess-report.json \
  --candidate-dir arm-u/benchmark-n63/offline-review/D086-native-gen7/candidate \
  --fixture-registry /home/walkzz/d085-out/fixture-registry/fixture-registry.json \
  --url http://case-q7r.lab.test:18080 --case-label q7r \
  --out ~/d086-out/q7r --run-binary \
  --nuclei-binary /home/walkzz/nuclei-pinned/nuclei --wpscan-binary /usr/local/bin/wpscan
```

Report của lượt cuối là `d086-diagnostic.json` (không phải `assess-report.json`) vì
đây là harness riêng, có thêm `scripted_diagnostic`, `scripted_schedule`,
`ingress_exception`, `gate`, `execution_gate`, `admission`; các field
`prediction`/`B`/`P_i`/`steps`/`version_claims`/`nuclei_trace` giữ đúng shape của assess.
