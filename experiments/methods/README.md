# Phương pháp & evaluation harness — bộ 6 method (D-044 step 3) + benchmark

Tài liệu này giải thích **phần hiện thực** của đồ án: các phương pháp đánh giá mức-2 *applicability* và harness chạy benchmark trên bộ nhãn chuẩn 32 CVE. Mục §3–§5 đi vào code (đặc biệt `fusion()`), các mục còn lại là cách dùng và kết quả.

---

## 1. Bộ method hiện tại (D-044 step 3; D-045 + D-046)

| Phương pháp | Mức | Nguồn dải (B) | Điều kiện `P_i` (E6) | Biết mức-2? |
|---|---|---|---|---|
| **`cpe_only`** | 1 (so version) | CPE (`cpe.json`, lọc product) | — | không |
| **`advisory_only`** | 1 (so version) | advisory (**gộp NVD `affected[]`** làm fallback) | — | không |
| **`patch_only`** | 1 (so version) | **patch**: fix-commit → release (`patch_ranges.json`) | — | không |
| **`advisory_observed`** | 2 (version + điều kiện) | advisory (gộp) — **chỉ nguồn này** | ✅ | có (khi bằng chứng đủ) |
| **`fusion`** | 2 (version + điều kiện) | advisory (gộp) **+ patch + CPE** (+ E4 patch) | ✅ | có (khi bằng chứng đủ) |
| **`nuclei_only`** | *riêng* (tool thật, không phải B/P_i) | template scanner ProjectDiscovery (`nuclei_scan.json`) | — (không đọc E6) | **matched → Applicable; còn lại → Unknown** |

**D-046 (2026-10-27) tách advisory làm hai:** `advisory_only` **chỉ so version** (đối xứng
`cpe_only`, khác duy nhất ở nguồn dải — không còn abstain vì advisory *nêu tên* tiền điều
kiện, không còn tầng vá E4), còn `advisory_observed` = *advisory + E6* = **fusion trừ CPE
trừ patch**. Hai câu hỏi đánh giá vì thế tách sạch:

- **Q1** (level-1 vs level-2): `{cpe, advisory, patch}` vs `{advisory_observed, fusion}`;
- **Q2** (một nguồn + E6 vs nhiều nguồn + E6): `advisory_observed` vs `fusion`.

**D-044 step 2 thêm `patch_only`** — baseline mức 1 đọc **bằng chứng mã nguồn**: fix commit
công khai (từ advisory/NVD reference tag `Patch`) → bản release đầu tiên chứa nó, trace trên
kho mã **chính thức** của sản phẩm (`experiments/methods/data/patch_ranges.json`, dựng một lần
bởi `experiments/patch/build_patch_ranges.py`; method **không** gọi git/SVN lúc chạy). Dải
patch là **cận trên only** (`version < fixed_release`), có `line`-scope khi bản vá phát hành
theo từng nhánh. CVE không trace được fix-commit/release → `status != resolved` → `Unknown`
(thiếu dữ liệu ≠ ngoài dải). Nguồn gốc + bằng chứng: `NOTE-patch-traces-2026-10-27.md`.

**Đã bỏ (D-044):** `http_version_only` (bản sao code của `cpe_only` — cùng gọi
`_level1` trên bảng CPE) và `nvd_only` (đọc cây `configurations` — cùng tập literal
với `cpe.json`). NVD chỉ còn là **nguồn gộp** vào advisory, không phải một nguồn
độc lập.

**D-044 step 3 thêm `nuclei_only` — cấu hình lịch sử V10**: ProjectDiscovery nuclei
v3.11.1 + snapshot template commit `ecfecad2…`, quét **loopback** trên chính deployment
của từng case, mỗi ca đúng **một** template CVE (chỉ template **detection** đọc-được;
12/19 template trong bộ phủ là *exploit-shaped* nên **không chạy**). Luật: `matched` →
`Applicable`, còn lại (không match / không có template / template bị giữ vì an toàn /
quét sai state) → `Unknown` — **không bao giờ** `Not Applicable`, vì scanner im lặng
không phải bằng chứng an toàn. Input đóng băng + hash: `data/nuclei_scan.json`
(sha256 `ced9f8f1…`), dựng bởi `nuclei/build_nuclei_scan.py`. Bộ 6 method đã đủ.

**D-049 (2026-10-28) thêm biến thể V11 với phạm vi thao tác mở rộng** — 12 template
*exploit-shaped* được chạy trên **lab disposable loopback của chính project** (uỷ quyền
D-049), cùng binary/template pin. Input thứ hai đóng băng + hash:
`data/nuclei_scan_v11.json` (sha256 `75f2d4a5…`, dựng bởi `nuclei/build_nuclei_scan_v11.py`;
suy ra từ V10 và **không** sửa V10). Luật **không đổi** (`matched` → `Applicable`, còn
lại → `Unknown`). Chọn input bằng `--scan-version v10|v11|v12` hoặc
`RQ_C1_NUCLEI_SCAN_VERSION` — **mặc định v10**, nên `output/benchmark-v10` vẫn tái lập được.
Chạy một lần → `output/benchmark-v11/`; chỉ cột `nuclei_only` đổi (TP 1→7). Note:
`NOTE-d049-nuclei-v11-2026-10-28.md`. V11 là cấu hình thử nghiệm lịch sử, không phải trần engine hoặc bằng chứng mức 3 đồng nhất.

**Baseline báo cáo chính = V12 (D-050/D-051):** `data/nuclei_scan_v12.json` chứa các lượt đã sửa state/bổ sung ca thiếu, giữ cùng binary/template pin và luật output. V12 có 11 TP/0 FP, recall .34375; V10/V11 giữ lịch sử. Dùng `--scan-version v12` để tái lập baseline chính; mặc định runtime không đổi trong lần sửa tài liệu này.

**Không gán mức cố định cho Nuclei.** Đây là scanner thực thi request và logic matcher theo template. V12 có match nhánh readme/version (28000), dấu hiệu body rỗng chưa chứng minh RCE (6553), LFI (41773), phản hồi upload (25213) và disclosure. Mức bằng chứng phải theo template/nhánh match/raw response, không theo tên CVE, tag exploit hay quyền được cấp. `nuclei_only` hiện chỉ đọc scan record đã lưu; việc không đọc server facts là hợp đồng của harness hiện tại, không phải giới hạn chung của engine. Xem `reviews/Ra_soat_lai_vai_tro_Nuclei_2026-10-29.md`.

Điểm chung: **thiếu dữ liệu ≠ version ngoài dải**. Mọi phương pháp trả `{Applicable, NotApplicable, Unknown}`; `Unknown` là *từ chối kết luận trung thực*, không phải "an toàn".

---

## 2. Ý tưởng fusion trong một đoạn

Một CVE chỉ **áp dụng** nếu hai điều cùng đúng:

- **`B`** — build đang chạy **thực sự chứa mã bị lỗi** (version ∈ dải affected, hoặc nối được với bản vá);
- **`P`** — tồn tại **một đường tác động** mà **mọi điều kiện bắt buộc** của nó đều thỏa (`P_i = True`).

Nếu `B` sai (build đã vá) → **Not Applicable**. Nếu mọi đường đều bị chặn bởi ≥1 điều kiện thiếu → **Not Applicable** (config-blocked). Còn lại, khi bằng chứng chưa đủ → **Unknown**. Nguyên tắc: **"đủ bằng chứng" = xác định được đủ điều kiện bắt buộc**, *không phải* đếm số nguồn đồng thuận.

**Thang ablation (D-046):** `cpe_only` = không E3, không E6 (mức 1) · `advisory_only` = có E3 (biết *tên* điều kiện) nhưng vẫn chỉ so version (mức 1) · `patch_only` = bằng chứng mã (fix-commit → release), vẫn chỉ so version (mức 1) · `advisory_observed` = E3 + E6, **một** nguồn dải (mức 2) · `fusion` = E3 + E6 + **nhiều** nguồn dải (mức 2). Nghĩa là: `advisory_observed` và `fusion` dùng **cùng** một đoạn code `P_i`/kết luận, chỉ khác cách tính `B`; ba method mức 1 dùng chung `_level1`, chỉ khác danh sách dải.

---

## 3. Luồng dữ liệu (đọc code theo thứ tự)

```
notes/collector-mapping-30cve.md   ─┐
data/public-snapshot*/             ─┼─► build_inputs.py ─► data/{cases,observations,advisory_ranges}.json
experiments/**/captures, artifacts ─┘                              │
                                                                   │
experiments/patch/patch_traces.json ─► build_patch_ranges.py ─► data/patch_ranges.json
experiments/methods/nuclei/template_coverage.json + scans/ ─► build_nuclei_scan.py ─► data/nuclei_scan.json
                                                                   ▼
                                                     methods.py  (Context + 6 methods)
                                                                   │
                                              harness.py  ──► output/benchmark*/{predictions,metrics,run-metadata}.json
                                                                   │
                                                     metrics.py (chấm điểm, ghép nhãn)
```

- **`build_inputs.py`** — ETL: đọc mapping + snapshot + capture, kiểm hash artifact, sinh 3 file JSON đầu vào (`cases.json`, `observations.json`, `advisory_ranges.json`). Đây là file lớn nhất (~1.500 dòng) vì mỗi CVE có quy tắc trích xuất riêng.
- **`experiments/patch/`** — nguồn gốc của nguồn dải **patch**: `patch_traces.json` (trace ghi tay: URL nguồn + lệnh + kết quả) → `build_patch_ranges.py` (offline, deterministic; kiểm bất biến "cận trên only" và "resolved ⇒ có commit + release + dải") → `data/patch_ranges.json` (đóng băng, hash-pin trong `harness.py`).
- **`experiments/methods/nuclei/`** — nguồn của kênh **nuclei**: `template_coverage.json` (template + sha256 + loại + có chạy được không, cho cả 32 CVE) + `scans/<case_id>/` (output thô) → `build_nuclei_scan.py` → `data/nuclei_scan.json` (đóng băng, hash-pin trong `harness.py`).
- **`methods.py`** — 6 phương pháp, là **hàm thuần**: nhận `case` + `Context`, trả dự đoán + lý do + bằng chứng.
- **`harness.py`** — nạp dữ liệu (kiểm sha256 mapping + manifest snapshot + sha256 patch ranges + sha256 nuclei scan, và **70/70** case có record nuclei), chạy method, ghép nhãn **sau khi** dự đoán, chấm điểm.
- **`metrics.py`** — công thức precision/recall/F1/coverage/Unknown.
- **`fixture/`** — bộ kiểm thử tổng hợp (281 check) chạy cùng code path với dữ liệu thật.


---

## 4. Giải thích `fusion()` từng bước

Hàm ở `methods.py:826`. Các bước dưới đây bám đúng code (số dòng ghi kèm).

> **`advisory_observed` = `fusion` trừ CPE trừ patch (D-046).** Hàm ở `methods.py:746`.
> Nó giữ **nguyên** tier-4 `P_i` và kết luận canonical — hai method gọi **cùng** một
> helper `_conclude_level2()` (`methods.py:686`) nên không thể lệch nhau; khác biệt duy
> nhất là cách tính `B`: `advisory_observed` chỉ đọc dải folded-advisory, không có kênh
> CPE và không có tầng E4 (E4 là bằng chứng *vá*, thuộc `fusion`/`patch_only`). Kiểm thử
> fixture ràng buộc bất biến này: *advisory_observed ≡ fusion ở mọi ca mà dải advisory
> quyết được `B`*.

### Bước 0 — Lấy bằng chứng đã được "chấp nhận" (dòng 846–870)

```python
preds  = ctx.accepted_predicates(case)   # condition_id -> True/False/Unknown
e5     = ctx.e5(case)                    # product + version suy ra từ HTTP
folded = ctx.advisory_folded(cve_id)     # dải hiệu dụng: advisory → fallback NVD affected[]
patch  = ctx.patch_ranges_for(cve_id)    # fix-commit → release (D-044 step 2)
cpe    = ctx.cpe_ranges(cve_id, ...)     # dải affected (CPE, đã lọc theo product)
```

`advisory_folded()` (`methods.py:284–308`, D-045 DD-1) là **nguồn dải duy nhất ngoài
CPE** trong fusion tier-2: advisory normalized range là **chính**; nếu null/rỗng thì
fallback sang **NVD CNA `affected[]`** đã chuẩn hoá (`nvd_affected_ranges`,
`methods.py:257–282`); nếu cả hai rỗng → **không có dải** (missing data). Trường `affected[]`
`n/a`/free-text/bound không phải số bị **bỏ qua và ghi lại**, `changes[]` chỉ là
provenance của bản vá — không bao giờ thành dải.

Điểm then chốt: `accepted_predicates` áp **cổng G7** (`methods.py:380–412`) — một probe chỉ cho ra `True`/`False` khi `validation.status == "verified"`. Probe `pending`/`needs_control` → **`Unknown`**, dù capture nói gì. Điều kiện không có probe (`observable:false`) → `Unknown`. Đây là lý do fusion abstain nhiều (xem §5).

`e5()` (`methods.py:414–464`) chỉ dùng observation **verified** của các condition nhận diện sản phẩm, đối chiếu `identity_tokens`/`identity_family`; không thấy version → `version_status = "not_observed"`.

### Bước 1 — Tier 3 (E4): build đã vá chưa? (dòng 874–887)

```python
link = ctx.patch_linkage(case)
if link["linked"]:
    B = False          # nhánh a — kết luận được kể cả khi version ẩn
```

`patch_linkage` (`methods.py:466–487`) chỉ trả `linked=True` khi có **condition `kind: build`** liên quan bản vá với **probe verified = True**. Một bản vá của distro mà **không nối được** với target đang chạy **không** tính.

> Vì sao tier 3 chạy **trước** tier 1/2: một build đã vá là bằng chứng âm đủ mạnh, không cần biết version. Tầng này **chỉ có ở `fusion`** — `advisory_observed` bỏ nó (D-046).

### Bước 2 — Tier 1/2: tính `B` từ identity + version (dòng 888–962)

```python
if not product_identified:     B = Unknown   # chưa nhận diện được sản phẩm
elif version is None:          B = Unknown   # không quan sát được version ≠ ngoài dải
else:
    adv_v   = verdict từ folded advisory   # advisory chính, affected[] fallback
    patch_v = verdict từ patch range       # None khi trace chưa resolved
    cpe_v   = verdict từ cpe
    # precedence folded-advisory > patch > cpe cho CÙNG khẳng định + CÙNG phạm vi:
    if adv_v is not None:      B = adv_v      # (kể cả khi patch_v/cpe_v khác → ghi disagreement)
    elif patch_v is not None:  B = patch_v    # D-044 step 2
    elif cpe_v is not None:    B = cpe_v
    else:                      B = Unknown
```

Hai chi tiết dễ sai:
- Dải rỗng **sau khi lọc product** (hoặc folded advisory không có dải) = *thiếu dữ liệu*, trả `None` (Unknown), **không** phải `False`.
- Mâu thuẫn **trong nội bộ fold** (advisory vs `affected[]`, ví dụ CVE-2021-24917 quan sát 1.9) → advisory thắng, ghi ở `evidence.tier2_source_verdicts.fold_disagreement`; mâu thuẫn giữa **các kênh** (advisory/patch/cpe) cũng được ghi: `disagreement: True` (có ít nhất hai kênh khác verdict) + `advisory_patch_disagreement` (riêng cặp advisory↔patch, D-044 step 2). Nhánh "nvd≠cpe same-tier conflict → Unknown" đã **bị bỏ** cùng `nvd_only` (D-045 §2).
- **Patch chưa resolved ⇒ `None` (Unknown), không phải `False`**: `tier2_source_verdicts.patch_status` ghi lý do. Vì vậy một CVE không trace được fix-commit **không** bị coi là "ngoài dải".

`versioncmp.match_ranges` quyết định `True/False/None`; xem §5.

### Bước 3 — Tier 4: tính `P_i` cho từng đường tác động (`_conclude_level2`, dòng 702–725 — dùng chung với `advisory_observed`)

```python
for path in ctx.paths(cve_id):                 # mỗi path có all_of = danh sách condition_id
    vals = [ _pred(preds, c) for c in path["all_of"] ]
    if any(v == "False" for v in vals):        P_i = "False"   # thiếu ≥1 điều kiện → đường bị chặn
    elif vals and all(v == "True" for v in vals): P_i = "True" # mọi điều kiện đều thỏa → đường mở
    elif not vals:                              P_i = "True"    # conjunction rỗng (không có tiền điều kiện)
    else:                                       P_i = "Unknown"
```

- "Đường bị chặn" chỉ cần **một** điều kiện `False` — không cần mọi điều kiện vắng.
- `P_i = True` đòi **tất cả** điều kiện `True`; chỉ một cái `Unknown` là cả đường `Unknown`.
- Conjunction rỗng = đường không có tiền điều kiện quan sát được (ví dụ CVE-2021-23017) → `True`, nhưng vẫn cần `B`.

### Bước 4 — Kết luận canonical (`_conclude_level2`, dòng 727–744 — dùng chung với `advisory_observed`)

```python
if B is True and any(P_i == "True"):                       → Applicable
elif B is False:                                            → NotApplicable   (nhánh a)
elif product_identified and scope_ok and all(P_i == "False"): → NotApplicable (nhánh b)
else:                                                       → Unknown
```

- **Nhánh b không cần `B=True`**: nếu mọi đường đều bị chặn thì kết luận âm bền vững dù build affected hay không; thiếu version chỉ làm `B` chưa rõ, không phá nhánh này.
- `Unknown` luôn kèm danh sách `undecided_conditions` (điều kiện chưa giải được) để truy vết.

### Trace thật (từ `output/benchmark-v6/predictions.json`)

| Case | B | P_i | Kết quả | Lý do |
|---|---|---|---|---|
| `CVE-2017-1001000__vuln` | True (4.7.1 ∈ dải) | `p_rest_reachable = True` (200 + body `routes`) | **Applicable** | đường mở |
| `CVE-2024-10924__2fa_on` | True (9.1.1.1 ∈ dải) | `p_2fa_enabled = True`, `p_skip_onboarding_route = True` | **Applicable** | đường mở |
| `CVE-2024-10924__2fa_off` | (không cần) | `p_2fa_enabled = False` (404 `rest_no_route`) | **Not Applicable (b)** | mọi đường bị chặn |
| `CVE-2021-41773__weakened` | True (2.4.49 ∈ dải) | `p_diroots_require_all_granted = Unknown` (`observable:false`) | **Unknown** | trần quan sát |
| `CVE-2021-23017__backport` | Unknown (version ẩn) | path rỗng → `True` | **Unknown** | thiếu `B` |
| `CVE-2024-10924__9_1_2_2fa_on_fixed` | False (9.1.2 ngoài dải) | — | **Not Applicable (a)** | `advisory_only` cũng NA-a từ fallback `affected[]` (D-045) |

---

## 5. Các hàm phụ trợ quan trọng

- **`Context`** (`methods.py:175–487`) — lớp truy cập dữ liệu đóng băng: `conditions`, `paths`, `probes` từ mapping; `cpe_ranges` lọc theo `vendor:product` của case (chỉ giữ entry `vulnerable`, bỏ entry sai product); `advisory_folded`/`nvd_affected_ranges`/`fold_disagreement` cài DD-1 (advisory chính → fallback `affected[]`, ghi disagreement); `patch_entry`/`patch_ranges_for` cài nguồn patch (D-044 step 2).
- **`accepted_predicates`** (`380–412`) — **cổng G7**: chỉ probe `verified` mới cho `True/False`; `pending`/`needs_control`/không probe → `Unknown`.
- **`e5`** (`414–464`) — version/identity từ HTTP; khớp token sản phẩm; không thấy → `not_observed`.
- **`patch_linkage`** (`466–487`) — E4: chỉ nhận bằng chứng build đã vá **nối được với target**.
- **`patch_entry` / `patch_ranges_for`** (`310–337`) — đọc `patch_ranges.json`; `patch_ranges_for` **rỗng hoá** danh sách dải khi `status != resolved` (thiếu dữ liệu), trả kèm `fix_commit`/`fix_commit_source`/`fixed_release`/`trace_method` cho provenance.
- **`_level1`** (`506–533`) — **rule mức 1 dùng chung** cho `cpe_only`, `advisory_only` và `patch_only` (D-046/D-044 step 2): cùng thứ tự guard (identity → có dải → có version → so dải), cùng cách xử lý thiếu dữ liệu; chỉ khác danh sách dải.
- **`_conclude_level2`** (`686–744`) — **tier-4 `P_i` + kết luận canonical dùng chung** cho `advisory_observed`
  và `fusion`; hai method chỉ khác cách tính `B`.
- **`versioncmp.py`** — so version: `release` (số chấm, `5.0 == 5.0.0`, pre-release xếp dưới), `lex`; **distro revision vs upstream version không so được → `None`** (`scope_mismatch`), nên method abstain thay vì đoán. `match_ranges` trả `True/False/None`.
- **`metrics.py`** — `precision = TP/(TP+FP)`; `recall = TP/(TP+FN_def+U_A)` (giữ `U_A` trong mẫu số); `F1 = 2TP/(2TP+FP+FN_def+U_A)`; `coverage`, `Unknown rate`; mẫu số 0 → `N/A`.
- **`harness.py`** — `load` (kiểm sha256 mapping + manifest snapshot), `check` (gate cấu trúc, **không** tính metric), `benchmark --run-benchmark` (chạy `methods.METHODS`, ghép nhãn **sau** dự đoán, chấm điểm). **Label isolation**: method chỉ nhận case view không có nhãn/build/config; lỗi nếu nhãn rò vào.

---

## 6. Bộ dữ liệu (đóng băng trước đánh giá)

- **32 CVE ID** (31 resolved + 1 `Unresolved`: CVE-2019-6341), **70 case** (Applicable 32 / Not Applicable 37 / Unresolved 1).
- Nhãn chuẩn lấy từ **tái hiện trong sandbox** (execution evidence), **độc lập** với phương pháp — xem `experiments/26cve/registry.md`.
- Input đóng băng: mapping `notes/collector-mapping-30cve.md` (sha256 `02eede51…` = D-047/D-058 §4, sau `fb1d78ea…` = D-042 được giữ tại `notes/archive/`), snapshot `data/public-snapshot*/` (kiểm bằng manifest sha256), patch traces `data/patch_ranges.json` (sha256 `195c1720…`, D-048 — **32/32 CVE resolved**: 18 `advisory_named` + 14 `release_diff_located`, 0 `no_fix_commit`). Lịch sử: D-044 step 2 đóng băng `853e73d1…` (18 resolved / 14 `no_fix_commit`) — đã được D-048 mở rộng.
- Input **scanner**: `data/nuclei_scan.json` (sha256 `ced9f8f1…`, D-044 step 3) — 70/70 record; 19/32 CVE có template (**0** version-matcher, 19 payload), 7 chạy được, 12 exploit-shaped (không chạy), 13 không có template; 13 ca được quét, **1** match.
- Input **scanner V11** (D-049): `data/nuclei_scan_v11.json` (sha256 `75f2d4a5…`) = V10 + 27 ca chạy 12 template exploit trên lab → **6 match**, tất cả trên build vulnerable (`CVE-2018-7600`, `CVE-2020-25213`, `CVE-2021-41773`, `CVE-2023-28121`, `CVE-2024-10924`, `CVE-2024-28000`); 2 ca `CVE-2019-6340` state (ii)/(iii) không deploy nên không quét. V11 `nuclei_only`: 7/0/0/25/37 (recall 0.219, F1 0.359, coverage 0.101); 5 method B/P_i **không đổi**. So sánh: `output/benchmark-v11/` vs `output/benchmark-v10/`.

## 7. Cách chạy lại

```bash
python3 experiments/methods/build_inputs.py                     # Phase A — sinh 3 input (cases/observations/advisory_ranges)
python3 experiments/patch/build_patch_ranges.py --check         # kiểm input patch = đúng bản dựng từ patch_traces.json
python3 experiments/methods/nuclei/build_template_coverage.py --check   # template đã đóng băng còn khớp sha256
python3 experiments/methods/nuclei/build_nuclei_scan.py --check         # input scanner dựng lại y hệt
python3 experiments/methods/nuclei/build_nuclei_scan_v11.py --check     # input V11 (D-049) dựng lại y hệt
python3 experiments/methods/fixture/run_fixture.py              # Phase C — 288 kiểm thử, kỳ vọng pass hết
python3 experiments/methods/harness.py load                     # kiểm hash mapping + snapshot + patch + nuclei scan
python3 experiments/methods/harness.py check                    # gate cấu trúc, không tính metric
python3 experiments/methods/harness.py benchmark --run-benchmark --out <thư-mục>   # mỗi lần chạy một thư mục mới
```

> Traces patch (`experiments/patch/patch_traces.json`) là dữ liệu **thu một lần** từ nguồn công khai;
> `build_patch_ranges.py` chỉ đọc file đó (không mạng, không git/SVN). Muốn trace lại: xem lệnh ghi trong
> `trace_method`/`trace_evidence` của từng CVE + `NOTE-patch-traces-2026-10-27.md`.

## 8. Kết quả V10 (2026-10-27, D-044 step 3, N = 69)

| Phương pháp | Mức | TP | FP | TN | `FN_def` | `U_A` | `U_N` | precision | recall | F1 | coverage | Unknown rate |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `cpe_only` | 1 | 14 | 3 | 12 | 0 | 18 | 22 | 0.824 | 0.438 | 0.571 | 0.420 | 0.580 |
| `advisory_only` | 1 | 13 | 2 | 12 | 0 | 19 | 23 | 0.867 | 0.406 | 0.553 | 0.391 | 0.609 |
| `patch_only` | 1 | 14 | 2 | 12 | 0 | 18 | 23 | 0.875 | 0.438 | 0.583 | 0.406 | 0.594 |
| `advisory_observed` | 2 | 8 | 0 | 13 | 0 | 24 | 24 | 1.0 | 0.250 | 0.400 | 0.304 | 0.696 |
| **`fusion`** | 2 | **8** | **0** | **14** | **0** | **24** | **23** | **1.0** | **0.250** | **0.400** | **0.319** | **0.681** |
| `nuclei_only` | *tool* | 1 | 0 | 0 | 0 | 31 | 37 | 1.0 | 0.031 | 0.061 | 0.014 | 0.986 |

(N = 69 ca đã chấm; `CVE-2019-6341__unresolved` bị loại khỏi mẫu số. `FN_def = 0` ở cả 6 method.)

**V9 → V10 (D-044 step 3):** chỉ **thêm cột** `nuclei_only`; 5 method cũ **0 ô đổi**
(0/350 ô, metric block y hệt `output/benchmark-v9/metrics.json`). `nuclei_only`: **1**
`Applicable` (`CVE-2023-23752__4_2_7_default`, TP), **69** `Unknown`, **0** `Not Applicable`.
Con số này **có điều kiện theo biên an toàn**: 12/19 template là exploit-shaped nên không
chạy, 13 CVE không có template, và 4 ca được quét trong state không-nhãn (plugin inactive) —
tất cả đều thành `Unknown` theo luật. Đọc là *"scanner thật, chạy detection-only, chỉ đưa
ra được 1 kết luận Applicable"*, **không** phải "nuclei kém chính xác".

**V8 → V9 (D-048, 2026-10-27):** mở rộng patch coverage 18 → 32 CVE ⇒ `patch_only`
8/2/7 → **14/2/12** (P 0.875, R 0.438 — cao nhất trong ba method mức 1); 4 method còn lại
0 ô đổi. Chi tiết: `NOTE-d048-patch-expansion-2026-10-27.md`.

**V7 → V8 (D-044 step 2):** thêm cột `patch_only` (17/70 ô quyết được: 10 Applicable / 7 Not Applicable,
53 Unknown); `cpe_only`, `advisory_only`, `advisory_observed` và `fusion` **0 ô đổi** (70/70 giữ nguyên).
Lúc đó `fusion` ghi thêm verdict `patch` + provenance cho mọi ca nhưng dải patch **không** làm đổi kết luận
nào (`decided disagreements = 0`), và `patch_only` có recall thấp hơn advisory vì 14 CVE chưa trace được
commit (đã mở rộng ở D-048/V9). Chi tiết: `NOTE-d046-step2-2026-10-27.md`.

**V6 → V7 (D-046 step 1b):** `cpe_only` và `fusion` **không đổi ô nào** (0/70 mỗi
cột); `advisory_only` đổi **15 ô**, tất cả `Unknown → Applicable` — 13 TP mới và **2 FP**
mới (`CVE-2021-41773__default_249`, `CVE-2024-10924__9_1_1_1_2fa_off`, đều là ca
config-blocked: level 1 không đọc config). Nó **tránh** được FP `CVE-2017-1001000__fixed`
mà CPE mắc (dải advisory `{4.7, 4.7.1}` đúng, CPE liệt cả 4.7.2) và trả `Unknown` cho 4
CVE có advisory null (8942, 10692, 25213, 44026). Cột mới `advisory_observed` khác
`fusion` **đúng 1 ô**: `CVE-2019-8942__fixed` (`fusion` NA-a nhờ dải CPE; `advisory_observed`
`Unknown` vì dải advisory null). Chi tiết: `NOTE-d046-step1b-2026-10-27.md`.

**Đọc kết quả:** hai method mức 2 **không bao giờ false-positive** nhưng recall thấp hơn
baseline, vì mức-2 đòi bằng chứng điều kiện tiên quyết mà HTTP thường **không quan sát
được** ("trần quan sát"). Ở V7 `fusion` còn **24** ca `Applicable` bị trả `Unknown` (V3:
25 ca; phân tích V3: 3 ca nâng được bằng capture, 2 ca cần thêm probe, 20 ca cấu trúc).
Hai so sánh chính vì thế đọc được trực tiếp trên bảng: **Q1** (`cpe_only`/`advisory_only`
→ `advisory_observed`/`fusion`: precision 0.82–0.87 → 1.0, recall 0.41–0.44 → 0.25) và
**Q2** (`advisory_observed` vs `fusion`: gần như trùng — thêm nguồn dải **không** mua được
recall, vì nút cổ chai là E6). Kết quả thô ở `output/benchmark/` (V1), `benchmark-v2/` … `benchmark-v7/`.

## 9. Cấu trúc thư mục

- `methods.py` — `Context` + 5 phương pháp B/P_i (D-044 step 2: 3 method mức 1 + 2 method mức 2) + `nuclei_only`
  (D-044 step 3: đọc `nuclei_scan.json`, không đọc mapping/snapshot/advisory/observation); `fusion()` và
  `advisory_observed()` dùng chung `_conclude_level2()`; ba method mức 1 dùng chung `_level1()`.
- `versioncmp.py` — so version/range (release, pre-release, distro revision).
- `metrics.py` — công thức metric.
- `harness.py` — load + kiểm hash, chạy, chấm điểm.
- `build_inputs.py` — ETL: mapping + snapshot + capture → `data/{cases,observations,advisory_ranges}.json`.
- `data/patch_ranges.json` — input của `patch_only` (D-044 step 2), dựng từ `experiments/patch/` (offline).
- `data/nuclei_scan.json` — input của `nuclei_only` (D-044 step 3), dựng từ `nuclei/` (offline, từ output thô).
- `fixture/` — bộ kiểm thử tổng hợp + kết quả.
- `output/` — kết quả benchmark V1 … V10.

## 10. Chi tiết kỹ thuật

Nhật ký hiện thực, các bất biến (invariants), lịch sử sửa và quyết định kỹ thuật nằm ở **`IMPLEMENTATION-NOTES.md`**. Các ghi chú theo từng vòng (`NOTE-*.md`, `REPORT-step3.md`) giữ nguyên lịch sử làm việc.
