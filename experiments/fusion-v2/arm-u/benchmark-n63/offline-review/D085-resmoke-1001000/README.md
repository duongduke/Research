# D-085 re-smoke — model → draft → (repair) → gate → admission → binary → verifier → ledger

Ngày chạy: 2026-11-11/12 UTC. Phạm vi: **D-085 §3** (re-smoke một lượt, D-083 profile) trên cặp fixture
read-only `CVE-2017-1001000` — `case-q7r` = WordPress **4.7.1** (dương), `case-vrs` = WordPress **4.7.2**
(đối chứng). Profile: GET/HEAD, unauthenticated, origin loopback + allowlist ingress, **không**
payload/CGI/RCE/state-change. **Không** phải benchmark N=63; không đổi ground truth / mapping / methods /
metrics / template pin / catalog / freeze; không commit.

> **Kết quả một dòng (fact):** model thật (`deepseek` / `deepseek-flash`, `not_a_real_model=false`) **đã được
> gọi** và **đã sinh draft đủ schema `rq_c1`** trong 9/12 lượt chạy sau khi sync code; **0/12 draft qua gate**
> (gate giữ nguyên, không hạ). Vì vậy **không có admission, binary nuclei không chạy**
> (`nuclei_called=false`, `binary_attempt.attempted=false`), **không có candidate nào được pin**, và
> **cặp q7r/vrs không được chạy** trong lượt này. Toàn bộ attempt (kể cả timeout/JSON lỗi) được giữ.

---

## 1. Điều kiện tiên quyết — đã kiểm

| Hạng mục | Trạng thái | Bằng chứng |
|---|---|---|
| Code workspace ↔ walkzz | **khớp**: 100 file `.py` (trừ `tests/test_phase24_d085_drafter_identity.py` chỉ có ở workspace) | `summary/workspace-py.sha256`, `summary/walkzz-py.sha256` |
| `template_research.py` (schema-repair) | walkzz = workspace `1c53a3e9…` | `verify-builds-and-env.txt` |
| `cli.py` (synthetic identity fix) | walkzz = workspace `11e1f382…` | `verify-builds-and-env.txt` |
| `coordinator.py` (D-085 counter lift) | walkzz = workspace `677fa1df…` | `verify-builds-and-env.txt` |
| Pytest D-085 (offline) | **14/14 pass** trên workspace | chạy `python3 -m pytest -q tests/test_phase24_d085_drafter_identity.py` |
| Drafter `.env` trên walkzz | `FUSION_V2_DEEPSEEK_DRAFTER_API_KEY` + `FUSION_V2_DRAFTER_MODEL` = set (không in giá trị) | `verify-builds-and-env.txt` |
| Drafter resolve | `provider=deepseek`, `model=deepseek-flash`, `reason=None` | kiểm offline trước khi chạy |
| Nuclei binary pin | `c4958814…`, Nuclei v3.11.1 | `verify-builds-and-env.txt` |
| Catalog pin | `394a2b9c…` (32 entry: 1 approved / 18 out_of_scope / 13 missing) | report `nuclei_trace.catalog_lookup.catalog` |
| Fixture build | q7r `content="WordPress 4.7.1"` / vrs `content="WordPress 4.7.2"`; `$wp_version` 4.7.1 / 4.7.2 | `verify-builds-and-env.txt`, `d085-container-verify.txt` |
| Host lạ qua ingress | **421** (không leak backend port) | `verify-builds-and-env.txt` |
| Port công bố | chỉ `127.0.0.1` (19005/19006/80) | `d085-container-verify.txt` |
| Fixture registry / captures | sha khớp `37e285fa…` / `6d2937d9…` / `c0694ef5…` | `verify-builds-and-env.txt` |

Hạ tầng scanner→lab: `/etc/hosts` tạm (2 hostname → 127.0.0.1) + SSH tunnel
`walkzz 127.0.0.1:18080 → labtest 127.0.0.1:80` (loopback-only, `~/n63-runner/start-tunnel-d085.sh`).
Đã dọn sau khi chạy (xem §7).

## 2. Lệnh đã chạy (nguyên văn)

Trên **walkzz**, `cwd=/home/walkzz/armu/experiments/fusion-v2`, qua `runner-shim.py` (D-080: chỉ thêm
đúng hostname ingress vào `LOOPBACK_HOSTS` trong bộ nhớ + đặt `FUSION_V2_INGRESS_ORIGINS`; không sửa file):

```bash
FV2_CASE_HOST=case-q7r.lab.test python3 /home/walkzz/n63-runner/runner-shim.py assess \
  --url http://case-q7r.lab.test:18080 --cve CVE-2017-1001000 \
  --provider deepseek --transport http --tools on --allow-native-tools \
  --nuclei-binary /home/walkzz/nuclei-pinned/nuclei \
  --wpscan-binary /usr/local/bin/wpscan \
  --draft-fixture-dir /home/walkzz/d085-out/fixture-registry \
  --run-id d085-q7r-genN-2026-11-12 --out /home/walkzz/d085-out/q7r
```

`--draft-fixture-dir` cố ý trỏ **thư mục chỉ có `fixture-registry.json`** (bản copy registry
`sha256=37e285fa…`), **không** trỏ `config/template-drafts/`: thư mục đó có sẵn `CVE-2017-1001000.yaml`
viết tay, và `coordinator._maybe_research_template()` return sớm khi `draft.found` → sẽ **bỏ qua model**.
Đây không phải sửa config/frozen file.

### 2.1 Sai lệch bắt buộc phải ghi

1. **Lượt chạy đầu tiên (gen0) chạy khi runtime trên walkzz CHƯA sync** (chỉ `cli.py` được copy; lệnh
   `rsync` không có `-R` đã đặt `coordinator.py`/`template_research.py` vào gốc repo thay vì `runtime/`).
   Hệ quả: gen0 dùng code cũ (không có schema-repair/counter), và lỗi drafter ở gen0
   (`DeepseekOutputError: invalid JSON … Extra data`) được xử lý theo hành vi cũ. **gen0 giữ nguyên làm
   evidence nhưng bị loại khỏi kết luận D-085.** Sau đó đã sync đúng chỗ, xoá 2 file stray ở gốc repo,
   và verify 100/100 file `.py` khớp (`summary/*-py.sha256`).
2. `--nuclei-binary` / `--wpscan-binary` tường minh: default trong code là `/home/labtest/…` và
   `/usr/bin/wpscan` — không tồn tại trên walkzz.
3. Dùng `runner-shim.py` thay `cli.py` trực tiếp: `cli.py` từ chối `--allow-native-tools` với hostname
   không nằm trong `LOOPBACK_HOSTS`; shim là cơ chế đã dùng ở D-080/D-075 native.

## 3. Kết quả theo từng lượt generation

Model được gọi thật ở mọi lượt (trừ khi provider timeout trước khi trả nội dung). Bảng đầy đủ ở
`summary/generations-summary.md` + `.json`; mỗi lượt có run dir riêng trong `generations/`.

| gen | draft state | schema_repairs | transport_retries | gate | admission | binary_attempt | nuclei_called | prediction (đường không-draft) | B |
|---|---|---|---|---|---|---|---|---|---|
| gen0 (code cũ, loại) | pending — provider JSON lỗi | n/a (code cũ) | n/a | pending | null | attempted=false | false | Applicable | True |
| gen1 | drafted | 0 | 0 | pending | null | attempted=false | false | Applicable | True |
| gen2 | drafted | 0 | 0 | pending | null | attempted=false | false | Applicable | True |
| gen3 | drafted | 0 | 1 | pending | null | attempted=false | false | Applicable | True |
| gen4 | drafted | 0 | 1 | pending | null | attempted=false | false | Applicable | True |
| gen5 | pending — provider timeout | 0 | 1 | pending | null | attempted=false | false | Applicable | True |
| gen6 | drafted | 0 | 1 | pending | null | attempted=false | false | Applicable | True |
| gen7 | drafted (gần nhất) | 0 | 1 | pending | null | attempted=false | false | Applicable | True |
| gen8 | pending — provider timeout | 0 | 1 | pending | null | attempted=false | false | Applicable | True |
| gen9 | drafted | 0 | 0 | pending | null | attempted=false | false | Applicable | True |
| gen10 | pending — provider timeout | 0 | 1 | pending | null | attempted=false | false | Applicable | True |
| gen11 | drafted | 0 | 0 | pending | null | attempted=false | false | Applicable | True |
| gen12 | drafted | 0 | 0 | pending | null | attempted=false | false | Applicable | True |

- **Không lượt nào** có `nuclei_trace.candidate.nuclei_candidate=true`, `admission.state="admitted"`,
  `binary_attempt.attempted=true`, `nuclei_called=true`, hay thư mục `tools/`/`nuclei.jsonl`/`rr`.
- `planner_chose.chosen=false` ở mọi lượt (planner không có candidate để chọn — đúng hệ quả của gate pending).
- Mọi lượt kết thúc `run_status=completed`, `stop_reason=enough-evidence` ở **đường không-draft**
  (2 claim recon + 2 verifier + ledger), **không** phải nhờ draft.

### 3.1 Vì sao gate pending (nguyên văn lý do, phân loại)

| Nhóm lỗi | Gen | Lý do gate (rút gọn) |
|---|---|---|
| `rq_c1.match` sai dialect | 1, 2, 6, 12 | `status_code == 200 AND body =~ /.../`, `body =~ /.../`, `body =~ '...'` — evaluator chỉ nhận `status == 200 && contains(...)/regex(body, '...')` |
| `assertion_kind` sai | 3, 4 | `assertion_kind 'build' is not ('version','state','impact')` (model copy `kind: build` từ block `assertions` của prompt) |
| `contract.true_when` thiếu `on` | 7 | `fixture_positive: … native=True, declared-match=True, claim=Unknown` — model ghi `true: extracted` thay vì `on: extracted` |
| option ngoài gate (`http[0].redirects` / `max-redirects`) | 4, 11 | `http[0].redirects is refused: … an option that changes the request or its execution would reach the binary un-checked` |
| DSL function ngoài safe subset | 9 | `compare_versions(wp_version, '>=4.7')` |
| provider timeout (sau 1 retry nội bộ vẫn fail) | 5, 8, 10 | `DeepseekTransportError: TimeoutError: The read operation timed out` |
| provider JSON lỗi (code cũ, gen0) | 0 | JSON object + prose "Note: … here it is in full:" → `Extra data: line 3 column 1` |

**Không** có lượt nào vi phạm policy read-only: không POST/body/credential/CGI/raw/sink. Lỗi nằm ở
**ngữ nghĩa contract** (dialect/field shape), không phải ở request.

Gen7 là gần nhất: native matcher + `rq_c1.match` + `assertion_kind` đều đúng; chỉ `contract.true_when`
thiếu `on` → fixture dương trả `claim=Unknown`. **Không được sửa draft hộ model.**

### 3.2 Về schema-repair (D-085 §1) và identity (D-085 §2)

- **Prompt không đổi giữa các lượt:** cả 12 lượt sau sync có cùng `prompt_sha256=046f97e1…`
  (rebuild lại từ code + data trên walkzz, khớp `prompt_sha256` của mọi report; file
  `summary/drafter-prompt-1001000.json`). Lượt gen0 (code cũ) dùng prompt khác `e64b84f4…`.
  Vì vậy khác biệt giữa các draft là do model, không do prompt bị sửa giữa các lượt.

- **Schema-repair không được kích hoạt bởi model thật**: cả 9 draft parse được đều có đủ 8 field
  `REQUIRED_RQ_C1`, nên `schema_repairs=0`; không lượt nào cần repair. Đường repair chỉ được kiểm
  **offline** (14/14 test, `tests/test_phase24_d085_drafter_identity.py`).
- **Attempt/retry chi tiết:** 8/13 lượt có timeout ở attempt drafter đầu; provider tự retry **một lần**
  (`transport_retries=1`), 5 lượt retry thành công (gen3/4/6/7; gen0 retry xong lại trả JSON+prose),
  3 lượt fail cả 2 attempt (gen5/8/10). Không xoá attempt nào; raw/hash nằm trong `api-attempts.jsonl`
  và `draft_attempts` của report.
- **Identity fix có tác dụng thật**: mọi lượt (kể cả gen0) có `B=True` và `prediction=Applicable` trên
  q7r, dựa trên claim `p_version_observed=True` version `4.7.1` (recon `observe_wp_generator`, accepted,
  verifier `g7=verified`) + `p_rest_reachable=True`. Không còn `identity_family="public-snapshot"`.
  Đây là **đường HTTP evidence**, không phải metadata benchmark.
- Lưu ý: prediction `Applicable` ở đây **không** phải kết quả của draft/binary; nó là kết quả của
  recon + fusion trên evidence HTTP thật (B=True, P_i=[True]). Không dùng nó để suy ra chain đã chạy.

## 4. Candidate pin — KHÔNG CÓ

Không có candidate nào qua gate ⇒ **không có hash để pin**. Hash draft/projection của từng lượt vẫn được
giữ trong `summary/generations-summary.json` (`yaml_sha256`, `template_sha256`) và file YAML trong
`generations/genN/drafts/`, nhưng chúng **không phải** candidate đã gate+admit, nên **không** được dùng
cho cặp q7r/vrs.

## 5. Cặp q7r/vrs và scripted diagnostic

- **Không chạy `vrs`.** D-085 §3 yêu cầu binary chạy **cùng candidate/hash** trên cặp q7r/vrs. Không có
  candidate hợp lệ ⇒ chạy `vrs` sẽ là một generation độc lập (khác hash), không tạo thành cặp đối chứng.
  Đã không chạy để tránh tạo artifact dễ bị đọc nhầm là "cặp".
- **Không dùng scripted diagnostic / harness riêng.** Lý do: harness đó (D-085 §3) chỉ để chạy **đúng
  candidate đã pin** qua `SubprocessNucleiRunner`; không có candidate. Dùng draft viết tay
  (`config/template-drafts/CVE-2017-1001000.yaml`) sẽ vi phạm ràng buộc "KHÔNG draft viết tay" và
  "KHÔNG hạ gate" (chạy template chưa được gate/admit).

## 6. Evidence tree

```
D085-resmoke-1001000/
  README.md
  fixture-registry/fixture-registry.json        bản copy registry (sha 37e285fa…), dùng làm --draft-fixture-dir
  verify-builds-and-env.txt                     build 4.7.1/4.7.2, 421, binary/catalog/code hash, .env names, tunnel
  d085-container-verify.txt                     labtest: image id, WORDPRESS_VERSION, port loopback, $wp_version
  generations/gen0-oldsync/ … gen12/            mỗi run dir: assess-report.json, api-attempts.jsonl, ledger.jsonl,
                                                ledger-summary.json, decisions.json, provenance.json, manifest.json,
                                                raw-manifest.json, drafts/ (draft + projection), raw/ (HTTP captures),
                                                stdout-assess.json / stdout-assess.err
  summary/generations-summary.json|.md          bảng máy sinh từ assess-report.json (hash, gate checks, attempts)
  summary/drafter-prompt-1001000.json           prompt chính xác (2 message) rebuild từ code+data trên walkzz;
                                                sha256 canonical = 046f97e1… = prompt_sha256 của mọi lượt sau sync
  summary/workspace-py.sha256                   sha256 100 file .py phía workspace (trừ runs/results/arm-u/…)
  summary/walkzz-py.sha256                      sha256 100 file .py phía walkzz (sau sync)
  SHA256SUMS                                    sha256 mọi file trong cây này
```

Ghi chú provenance: `raw_refs` trong report ghi đường dẫn **tại thời điểm chạy**
(`/home/walkzz/d085-out/q7r/raw/...`). Sau khi chạy, mỗi run dir được đổi tên thành `q7r-genN-gate-pending`
rồi copy vào `generations/genN/`; nội dung file không đổi.

## 7. Dọn dẹp sau lượt chạy (walkzz)

- Xoá 2 dòng `/etc/hosts` (backup `/home/walkzz/hosts.bak-d085`).
- Kill tunnel `127.0.0.1:18080`, xoá `/home/walkzz/.d085-askpass.sh`.
- Run dir gốc vẫn ở `/home/walkzz/d085-out/` (gồm cả các gen đã đổi tên).

## 8. Blocker / giới hạn (fact) và gợi ý cho researcher (không phải quyết định)

**Fact — chuỗi chưa đi hết:**

1. Không có draft nào qua gate ⇒ không có admission ⇒ binary chưa chạy trên cặp này
   (`nuclei_called=false`; không `tools/`, không `nuclei.jsonl`, không `rr`).
2. Model sinh **đúng schema** (đủ `rq_c1`) nhưng **sai ngữ nghĩa contract** theo 5 kiểu ở §3.1.
   Đây là hành vi model, không phải gate bị lỗi: gate từ chối đúng và không tự điền field.
3. Schema-repair (D-085 §1) **chưa được chứng minh với model thật** — chỉ offline. Hai lý do quan sát được:
   (a) model luôn điền đủ 8 field nên schema không kích hoạt repair; (b) khi output là JSON + prose
   (gen0), `provider.complete()` raise `DeepseekOutputError` **trước** `template_research`, nên repair
   turn không thể gửi lại output đó.
4. `validate_draft_schema()` không kiểm block `contract` (`true_when.on`), nên lỗi shape kiểu gen7
   chỉ lộ ở gate (sau khi đã inject fixture), không được đưa vào lượt repair. Việc này **khớp** ranh giới
   "schema trước fixture / gate sau" mà D-085 vẽ ra, nhưng câu chữ D-085 ("requires the full `rq_c1` +
   evidence contract") có thể được đọc rộng hơn. **Không tự sửa.**

**Quan sát cho researcher (hypothesis, chưa kiểm):**

- Prompt đưa block `assertions` với `kind: build` cho `p_version_observed`, trong khi gate chỉ nhận
  `assertion_kind ∈ {version,state,impact}` → dễ gây map sai (2/9 draft).
- `"match": "<same matcher expression as http[0].matchers>"` là mơ hồ: native matchers là **cấu trúc**
  (status/dsl/regex), còn `rq_c1.match` phải là **chuỗi DSL an toàn**. Model chọn pseudo-syntax
  (`body =~ …`, `AND`) ở 4/9 draft.
- `contract.true_when` cần `on: extracted|excerpt`; model ghi `true: extracted` ở 3 draft.

**Gợi ý (cần quyết định mới, KHÔNG thực hiện trong lượt này):** nếu muốn chứng minh nốt
model→gate→admission→binary, cần một decision về (i) đưa đúng grammar DSL + field `on` vào prompt,
hoặc (ii) mở schema validation cho block `contract` để lượt repair duy nhất bắt được lỗi shape, hoặc
(iii) chấp nhận "model không tuân thủ contract" là kết quả đo và giữ pending. Không hạ gate, không sửa
draft hộ model, không dùng draft viết tay.

## 9. Trả lời trực tiếp 6 câu hỏi bàn giao

1. **Model thật có sinh đủ contract không, cần repair mấy lượt?** Có — 9/12 lượt (sau sync) sinh draft
   parse được với đủ 8 field `rq_c1`; **0 lượt cần schema-repair** (`schema_repairs=0`). 8 lượt có
   timeout ở attempt đầu (provider tự retry 1 lần); 3 lượt fail cả 2 attempt (gen5/8/10); 1 lượt
   (gen0, code cũ) retry sau timeout rồi trả JSON + prose → provider JSON lỗi. Lượt repair của D-085
   **chưa được chạy với model thật**.
2. **Bảng 2 ca?** Chỉ có **q7r** (13 lượt generation, bảng §3); **vrs không chạy** vì không có candidate
   để tạo cặp cùng hash. `schema_repairs=0` mọi lượt; gate `pending` 13/13; admission `null`; binary
   `attempted=false`; `nuclei_called=false`; claim (đường không-draft) `p_version_observed=True` 4.7.1 +
   `p_rest_reachable=True` → verdict `Applicable`, B=True.
3. **Hash candidate đã pin?** **Không có** — 0 candidate qua gate. Hash draft/projection từng lượt có
   trong `summary/generations-summary.json` nhưng không phải candidate đã gate+admit.
4. **Binary nuclei có thật sự chạy?** **Không.** `nuclei_called=false`, `binary_attempt.attempted=false`,
   không `tools/`/`nuclei.jsonl`/`rr`; binary mới chỉ được verify hash/version ở preflight.
5. **Có dùng scripted diagnostic không?** **Không** — không có candidate pin để chạy; và không dùng draft
   viết tay để thay thế.
6. **Evidence + blocker?** Cây evidence §6; blocker §8. Không có kết quả recall/benchmark mới; không đổi
   D-083/D-080/D-069; D-085 §3 chưa hoàn tất phần admission→binary.
