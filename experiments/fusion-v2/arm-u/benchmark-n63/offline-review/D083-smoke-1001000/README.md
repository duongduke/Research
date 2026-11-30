# D-083 smoke — model → draft → gate/admission → binary nuclei → verifier

Ngày chạy: 2026-11-12 (UTC của 2 lượt: `2026-11-11T17:15:50Z` cho `q7r`, cùng ngày cho `vrs`).
Phạm vi: **D-083 ACCEPTED** — MỘT smoke trên cặp fixture read-only `CVE-2017-1001000`
(`case-q7r` = WP 4.7.1 / `case-vrs` = WP 4.7.2), profile GET/HEAD, unauth, origin loopback +
allowlist ingress, **không payload/CGI/RCE/state-change**. **Không** phải benchmark N=63; không
đổi GT/mapping/methods/metrics/template pin/catalog/freeze; không commit.

> **Kết quả một dòng:** model thật (`deepseek` / `deepseek-flash`, `not_a_real_model=false`)
> **đã được gọi** và **đã sinh YAML** cho cả 2 ca; nhưng **gate dừng ở `pending`** vì YAML do
> model trả về thiếu khối contract `rq_c1` (`check_id`/`assertion`/`match`/`contract`) ⇒
> **không có admission, binary nuclei không chạy** (`nuclei_called=false`), verdict `Unknown`
> ở cả 2 ca. Mọi attempt (kể cả 1 timeout + 1 JSON lỗi) được giữ nguyên.

---

## 1. Điều kiện tiên quyết — đã kiểm

| Hạng mục | Trạng thái | Bằng chứng |
|---|---|---|
| Drafter key/model trên **workspace** `.env` | có (2 biến, có giá trị) | chỉ đọc tên biến, không in giá trị |
| Drafter key/model trên **walkzz** `.env` | **đã sync thêm 2 dòng** (5 key role method giữ nguyên) | `verify-builds-and-env.txt` §`.env variable names present` |
| `drafter_provider()` resolve | `PROVIDER`, `provider.name=deepseek`, `provider.model=deepseek-flash` | kiểm offline trước khi chạy (không in key) |
| Code trên walkzz | **trước đó là bản trước F1/F2/F3** (thiếu `runtime/nuclei_admission.py`, `runtime/nuclei_matchers.py`); **đã sync từ workspace** và hash 2 phía khớp | `verify-builds-and-env.txt` §code hashes |
| Nuclei binary pin | `c4958814…` v3.11.1 | `verify-builds-and-env.txt` |
| Catalog pin | `394a2b9c…` (`frozen=false`, 32 entry: 1 approved / 18 out_of_scope / 13 missing) | report `nuclei_trace.catalog_lookup.catalog` |
| Fixture build q7r/vrs | `4.7.1` / `4.7.2`, HTTP 200 qua ingress | `verify-builds-and-env.txt` |
| Host lạ qua ingress | `421` (không leak backend port) | `verify-builds-and-env.txt` |
| Fixture dương/đối chứng | sha256 khớp pin trong `fixture-registry.json` (`6d2937d9…` / `c0694ef5…`) | registry + `fixtures/` trên walkzz |

Hạ tầng scanner→lab: `/etc/hosts` tạm thời (2 hostname → 127.0.0.1) + SSH tunnel
`walkzz 127.0.0.1:18080 → labtest 127.0.0.1:80` (loopback-only, dựng bằng `~/n63-runner/start-tunnel.sh`
+ askpass tạm). Đã dọn sau lượt chạy (xem §8).

## 2. Lệnh đã chạy (nguyên văn)

Chạy trên **walkzz**, `cwd=/home/walkzz/armu/experiments/fusion-v2`, qua `runner-shim.py`
(D-080: chỉ thêm đúng hostname ingress vào `LOOPBACK_HOSTS` trong bộ nhớ + đặt
`FUSION_V2_INGRESS_ORIGINS`; không sửa file):

```bash
# ca q7r (vuln, kỳ vọng match)
FV2_CASE_HOST=case-q7r.lab.test python3 /home/walkzz/n63-runner/runner-shim.py assess \
  --url http://case-q7r.lab.test:18080 --cve CVE-2017-1001000 \
  --provider deepseek --transport http --tools on --allow-native-tools \
  --nuclei-binary /home/walkzz/nuclei-pinned/nuclei \
  --wpscan-binary /usr/local/bin/wpscan \
  --draft-fixture-dir /home/walkzz/d083-out/fixture-registry \
  --run-id d083-q7r-2026-11-12 --out /home/walkzz/d083-out/q7r

# ca vrs (fixed, kỳ vọng no-match) — cùng lệnh, đổi host/out/run-id
```

### 2.1 Sai lệch so với lệnh trong đề bài (bắt buộc, có lý do)

1. `--draft-fixture-dir` trỏ **thư mục chỉ có `fixture-registry.json`**, không trỏ
   `config/template-drafts`. Lý do: `runtime/template_draft.find_draft()` tìm file YAML theo
   `rq_c1.cve_id`, và `coordinator._maybe_research_template()` **return sớm khi `draft.found`**
   (`coordinator.py`, nhánh `if draft.get("found"): return  # an explicitly supplied fixture draft
   is used instead`). Vì `config/template-drafts/` có sẵn `CVE-2017-1001000.yaml` (draft
   hand-written), truyền đúng thư mục đó sẽ **bỏ qua model** và chạy draft viết tay — trái yêu
   cầu "model thật". Thư mục `fixture-registry/` là bản copy nguyên văn registry
   (`sha256=37e285fa…`, trùng file trong `config/template-drafts/`), **không** chứa YAML nào, nên
   `find_draft` trả `None` → nhánh model chạy; positive/control vẫn do evaluator cấp.
   Đây không phải sửa config/frozen file.
2. Có `--nuclei-binary` / `--wpscan-binary` tường minh: default trong code là
   `/home/labtest/nuclei-pinned/nuclei` và `/usr/bin/wpscan` — **không tồn tại trên walkzz**.
3. Dùng `runner-shim.py` thay `cli.py` trực tiếp: `cli.py` từ chối `--allow-native-tools` với
   hostname không nằm trong `LOOPBACK_HOSTS`; shim là cơ chế đã dùng ở D-080/D-075 native.
4. **Không** chạy phiên bản draft hand-written; nếu chạy nó sẽ không kiểm nhánh model và tiêu
   một lượt không đúng phạm vi D-083.

## 3. Bảng kết quả 2 ca

| ca | build | draft provider / model | `not_a_real_model` | draft state | gate | admission | binary_attempt | binary_result | `nuclei_called` | claim | verdict |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `q7r` (`case-q7r.lab.test`) | WP 4.7.1 | `deepseek` / `deepseek-flash` | `false` | `drafted` | **`pending`** — `draft_error: draft has no rq_c1.check_id` | `null` | `attempted=false` (0 records) | `n=0` | **`false`** | `p_version_observed=True` **accepted**, version `4.7.1` | `Unknown` (B=Unknown; P_i=[True]) |
| `vrs` (`case-vrs.lab.test`) | WP 4.7.2 | `deepseek` / `deepseek-flash` | `false` | `drafted` | **`pending`** — `draft_error: draft has no rq_c1.check_id` | `null` | `attempted=false` (0 records) | `n=0` | **`false`** | `p_version_observed=True` **accepted**, version `4.7.2` | `Unknown` (B=Unknown; P_i=[True]) |

- `nuclei_trace.candidate.nuclei_candidate=false`, `check_id=null`, `template_origin=null`
  (draft có `template_origin="model"` nhưng chưa thành candidate).
- `nuclei_trace.draft.gate.checks=[]`: lỗi xảy ra **trước** các check (không đọc được
  `rq_c1.check_id`), nên không có kết quả từng check.
- Không có thư mục `tools/` trong run dir của cả 2 ca; không có `nuclei.jsonl`/`rr` dump
  ⇒ **binary chưa từng được gọi**.
- `tools.nuclei.runner_binding.bound_to="default-pinned"` / `template_id=CVE-2021-24917` là runner
  **mặc định** được dựng sẵn (giữ pin 24917 như D-082 F3); nó **không** phải một execution —
  `admission=null`, `scheduled_check=null`, `binary_attempt.attempted=false`.
- `candidate.draft_execution.reason` vẫn là câu tại thời điểm lập plan ("no draft artifact yet");
  draft thực tế đã được sinh sau đó và bị gate chặn (xem §4).
- `run_status=completed`, `stop_reason=relevant-actions-exhausted`, `rounds=2`;
  `n_claims=2`, `n_tasks=2`, `n_verifications=2` (2 probe recon), `case_metadata_source=synthetic-url-cve`.

## 4. Model thật đã sinh gì?

Cả 2 lượt: `draft_research.branch=model-research`, `state=drafted`,
`provider=deepseek`, `model=deepseek-flash`, `not_a_real_model=false`,
`target_contacted=false`, `observation_created=false`, `no_ground_truth_inputs=true`.
Nguồn chỉ là public snapshot đã lưu (`advisory.html`, `nvd.json`, `cpe.json`; sha256 ghi trong
`draft_research.source_artifacts`); `source_missing` chỉ có "no case README (optional…)".

| | `q7r` | `vrs` |
|---|---|---|
| `template_id` | `cve-2017-1001000-wordpress-version-observed` | `cve-2017-1001000-wp-core-version` |
| request | `GET {{BaseURL}}/` (không header, không body) | `GET {{BaseURL}}/` |
| matcher | status 200 **AND** dsl `contains(body,'name="generator"') && (contains(body,'content="WordPress 4.7"') \|\| contains(body,'content="WordPress 4.7.1"'))` | status 200 **AND** regex body `(?i)<meta…name=["']generator["']…content=["']WordPress\s+4\.7(\.[01])?["']` |
| extractor | không có | regex `wp_version` (`group: 1`) |
| `yaml_sha256` | `95708ff0…` (draft) / `1fe5ba17…` (projection) | `9008b0a3…` (draft) / `61f75a92…` (projection) |
| `output_envelope` | `json` | `json` |
| **`rq_c1` contract** | **chỉ có `fixtures` (do evaluator chèn) — không có `check_id`/`cve_id`/`assertion`/`match`/`contract`** | **như trên** |

⇒ Model sinh **đúng dạng YAML Nuclei read-only/version-check** (GET `/`, matcher version) và
không đụng payload, **nhưng không tuân thủ schema contract `rq_c1`** mà prompt yêu cầu
(`output_schema` trong `build_drafter_messages` có liệt kê đầy đủ các field). Runtime **không**
tự suy diễn/điền các field thiếu (`template_research.draft_template` chỉ chèn `fixtures`), nên
`draft_check_id()` raise và gate ghi `pending` với lý do chính xác — **không** có template giả
được tạo.

Kiểm thêm **offline** (cùng code/hash, file `offline-matcher-check.json`): nếu bỏ qua lỗi thiếu
contract, matcher **native** của cả 2 template đều `match` trên fixture dương (4.7.1) và
`no_match` trên fixture đối chứng (4.7.2) — tức hai check `fixture_positive`/`fixture_control`
sẽ **pass**; gate dừng **trước** các check này vì `draft_check_id()` raise trước tiên. Không có
dấu hiệu model sinh matcher sai (ví dụ regex `4\.7(\.[01])?["']` không khớp `4.7.2`).

## 5. Vì sao verdict là `Unknown` (không phải Applicable/NA-a)

- claim `p_version_observed=True` (4.7.1 / 4.7.2) **accepted**, g7=`verified`.
- `trace.conclusion.b_derivation`: `chosen_source=null`, `source_verdicts={}`,
  reasons = `["tier 3 (E4): no accepted target<->patched-build linkage",
  "tier 1: target product not identified from accepted HTTP evidence"]`, `observed_version=4.7.1`.
- Nguyên nhân implementation (không phải model): case tổng hợp URL+CVE đặt
  `identity_family="public-snapshot"` (`cli._synthetic_case_view`). `methods.Context.e5()` chỉ
  chấp nhận identification khi `identity_text` khớp cả token sản phẩm **và** chuỗi
  `identity_family`; `identity_text="wordpress 4.7.1"` không chứa `"public-snapshot"` ⇒
  `identified=False` ⇒ B=Unknown. Với `--case-id` (D-080), case view lấy từ benchmark nên B
  vẫn quyết được (D-080: q7r Applicable / vrs NA-a).
- `P_i=['True']` đến từ `p_rest_reachable` (probe `probe_rest_root` verified, 200 + JSON
  `routes`) — **không** liên quan model draft.

## 6. Attempt / retry được giữ nguyên

| ca | role | attempt | kết quả |
|---|---|---|---|
| `q7r` | coordinator ×2, recon ×2, verifier ×2, drafter ×1 | — | tất cả `finish_reason=stop`, không lỗi |
| `vrs` | drafter | 1 | **lỗi**: `DeepSeek transport error: TimeoutError: The read operation timed out` |
| `vrs` | drafter | 2 | `stop` (thành công) |
| `vrs` | verifier | 1 | **lỗi**: `invalid model JSON for role 'verifier': Extra data: line 1 column 1268` |
| `vrs` | verifier | 2 | `stop` (thành công) |

Không xoá attempt nào (khác với D-075 native, nơi 2 attempt lỗi harness đã bị xoá trước khi bàn giao).

## 7. Kết luận theo câu hỏi bàn giao

1. **Drafter đã cấu hình chưa?** Có — 2 biến drafter có mặt trên workspace và đã sync sang
   `.env` riêng của walkzz; `drafter_provider()` trả provider `deepseek` model
   `deepseek-flash`. Không in giá trị key.
2. **Model thật có được gọi không?** Có — 2 lượt drafter thật qua mạng (1 retry timeout ở `vrs`),
   provenance `provider=deepseek`, `not_a_real_model=false`.
3. **Model sinh đúng YAML version-check?** Đúng phần Nuclei (GET `/`, matcher generator +
   status 200, read-only) nhưng **thiếu khối contract `rq_c1`** ⇒ gate `pending`.
4. **Binary nuclei có chạy?** **Không** — gate chưa pass ⇒ không admission ⇒
   `binary_attempt.attempted=false`, `nuclei_called=false`, không có `tools/`.
5. **Verdict?** `Unknown` cả 2 ca (B=Unknown do synthetic identity-family; xem §5).

## 8. Cây evidence + tái lập

```
D083-smoke-1001000/
  fixture-registry/fixture-registry.json   bản copy registry (sha 37e285fa…), dùng làm --draft-fixture-dir
  q7r/ vrs/                                run dir đầy đủ: assess-report.json, ledger.jsonl, ledger-summary.json,
                                           decisions.json, provenance.json, manifest.json, raw-manifest.json,
                                           api-attempts.jsonl, raw/<asm>/…, drafts/draft-*.yaml + template-*.yaml
  q7r-assess.json / vrs-assess.json        stdout đầy đủ của assess (JSON)
  q7r-assess.err / vrs-assess.err          rỗng (rc=0)
  verify-builds-and-env.txt                build 4.7.1/4.7.2, 421 host lạ, binary/catalog/code hash, tên biến .env
  offline-matcher-check.json               native matcher của 2 draft trên fixture dương/đối chứng (offline, cùng code)
  SHA256SUMS                               sha256 mọi file trong cây này
```

Dọn dẹp sau lượt chạy (walkzz): xoá 2 dòng `/etc/hosts` (giữ `/etc/hosts.bak-d083`), kill tunnel
18080, xoá askpass tạm, xoá `.env.bak-d083` (thay đổi `.env` chỉ là **append 2 dòng**, đã verify).
Run dir gốc còn trên walkzz tại `~/d083-out/`.

## 9. Giới hạn / hai lỗ hổng implementation cần quyết định riêng

1. **Drafter contract compliance:** model bỏ `rq_c1` contract → gate không bao giờ pass với model
   hiện tại. Cần một trong: (a) prompt chặt hơn/nhắc lại schema + yêu cầu JSON envelope có
   `rq_c1`; (b) runtime normalize/validate sớm và trả `pending` *kèm* lý do schema cụ thể (hiện
   đã pending nhưng chỉ 1 dòng `draft has no rq_c1.check_id` vì raise trước checks);
   (c) coi đây là kết quả đo "model không tuân thủ" và giữ nguyên. **Không tự sửa trong D-083.**
2. **Synthetic URL+CVE path:** `identity_family="public-snapshot"` làm E5 luôn `identified=False`
   ⇒ B luôn `Unknown` khi không có `--case-id`. Cần quyết định sửa `_synthetic_case_view`
   (family = product family hoặc rỗng) — việc implementation riêng, không thuộc D-083.
3. Smoke **không** chứng minh được admission/binary/verifier cho nhánh model-draft; chỉ chứng
   minh model thật + draft + gate từ chối đúng. Không đo recall; không so D-080.
