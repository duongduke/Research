# D-108 (PROPOSED) — hai lỗi vòng 2: draft 6340 không dispatch được + report `state_changes` rỗng

> **Phạm vi:** offline only. Không lab, không API, không nuclei binary, không benchmark,
> không commit. Không sửa mapping (`5c9291c5…` lúc bắt đầu; file đã bị session song song
> nâng lên `5c611094…` trong lúc làm — xem §6), không sửa live contract (session song song
> nâng v5/v6 → v7 `82f7f7e7…` lúc 17:33), không sửa `config/validation-controls/`.
> **Không có entry quyết định nào được ghi:** "D-108" trong note/code là **đề xuất**, chờ
> researcher sign-off.
>
> Ngày: 2026-11-24. Nguồn lỗi: `arm-u/benchmark-n63/offline-review/TARGETED-MEASURE-D107-D106-round2-2026-11-24.md`
> + CURRENT_STATE §232.

## 1. Defect 1 — draft D-106 (CVE-2019-6340) bị pinned-stock gate / id-mismatch chặn

**Hiện tượng (đo trên lab, §232):** 4/4 ca 6340 có `gate passed`, `attested`,
`admission.state=admitted`, nhưng dispatch chết ở preflight:

```
NucleiRunnerError: requested template '<draft id>' does not match the pinned template
'CVE-2019-6340' (stage=preflight, launched=false)
```

**Root cause (tái lập offline, không cần lab):**

1. `cli._assess_candidate_pins()` trả `pinned_stock=True` cho một entry `approved` có
   template stock đã pin; `cli._assess_adapters()` dựng
   `SubprocessNucleiRunner(pinned_stock=True, template_sha256=<stock pin>)`.
2. Coordinator draft branch (`runtime/coordinator.py::_maybe_research_template`) gọi
   `_bind_native_runner(admission)`; hàm này gọi `bind_candidate(...)` **không** override
   `pinned_stock`, nên runner vẫn ở `PINNED_STOCK_GATE`.
3. `bind_candidate` → `load_pinned_artifact(mode=PINNED_STOCK_GATE)` → gate stock từ chối
   mọi document do model sinh. Với projection của D-106, projection **không** có `rq_c1`
   (nó bị `nuclei_template_projection()` bỏ), nên lý do từ chối cụ thể là:
   `info.classification.cve-id 'CVE-2019-6340' disagrees with the template id
   'cve-2019-6340-state-draft'` → `PinnedStockGateError`.
4. `_bind_native_runner` bắt exception → `bound: False`; **nhưng** caller đã
   `self._native_checks.add(check_id)` **trước** khi bind ⇒ check vẫn được route vào runner
   (vẫn pin template stock) ⇒ `run()` so `template_id` và ném id-mismatch ở `stage=preflight`.

**Fix:**

* `runtime/coordinator.py::_bind_native_runner()` — bind candidate sinh bởi model bằng
  **draft gate**, không bao giờ bằng pinned-stock gate; record `template_kind: "draft"`:

```diff
             bound = binder(
                 template_path=action.get("template_path"),
                 template_sha256=action.get("template_sha256"),
                 template_id=action.get("template_id"),
                 admission_id=action.get("admission_id"),
+                # D-108: a model-authored candidate is validated by the draft gate
+                # only; the pinned-stock gate is for the upstream hash-pinned
+                # templates and stays exactly as it is for them.
+                pinned_stock=False,
             )
```

* `runtime/coordinator.py::_maybe_research_template()` — bind **trước**, chỉ thêm vào
  `_native_checks` khi bind thành công; nếu không bind được thì fail-closed sang đường
  read-only HTTP (recon), và route được ghi đúng (`draft_route`) thay vì luôn "native":

```diff
-        if native_route:
-            self._native_checks.add(check_id)
-            binding = self._bind_native_runner(admission)
-            target["native_binding"] = binding
+        runner_bound = False
+        if native_route:
+            binding = self._bind_native_runner(admission)
+            target["native_binding"] = binding
+            runner_bound = bool(binding.get("bound"))
+            if runner_bound:
+                self._native_checks.add(check_id)
+            else:
+                self._native_checks.discard(check_id)
+                target["native_binding"] = {**binding, "fallback": "read-only-http", ...}
+        draft_route = ("native" if (native_route and runner_bound)
+                       else ("fixture" if fixture_route else "http"))
```

  Ba chỗ ghi `"route": "native" if native_route else "fixture"` (approved / scheduled /
  overlay meta) dùng `draft_route`; `executable_transports` chỉ `["fake"]` khi thực sự là
  fixture route (trước đây một live run không-native-route cũng bị gán `["fake"]`, nay là
  `[]` vì đi qua HTTP).
* `cli.py::_assess_tools_block()` — `native_binding` / `draft_execution` đọc thêm fallback
  `plan["condition_draft"]` (D-106 giữ plan `approved` nguyên vẹn nên hai field nằm ở đó;
  trước fix report luôn `null`).

**Không đổi:** pinned-stock gate (`load_pinned_stock_artifact`,
`validate_pinned_stock_artifact`) và đường stock trong `cli._assess_candidate_pins()` /
`_assess_adapters()` — template stock vẫn `pinned_stock=True`.

## 2. Defect 2 — wrapper nuốt `state_changes` của `LiveAdapter`

**Hiện tượng (đo, §232):** `assess-report.state_changes = {n: 0, "no state-changing probe
ran"}` dù probe D-107 đã POST và cần restore; `resolved_ips`/`origin_admission` không được
persist.

**Root cause:** `cli.py` đọc `WpscanRoutingAdapter.provenance()` (kế thừa
`NucleiReplayAdapter.provenance()`); wrapper chỉ **delegate** `lookup()` xuống
`LiveAdapter` nên block `state_changes` (nằm trên inner adapter) không được merge.

**Fix —** `adapters/nuclei.py`:

```diff
     def provenance(self) -> dict:
         overlay = getattr(self.contracts, "meta", {}).get("nuclei_overlay") or {}
-        return {
+        out = {
             ...
         }
+        out.update(self.inner_state_changes())
+        return out
+
+    def inner_state_changes(self) -> dict:
+        """The wrapped adapter's ``state_changes`` block (D-107), carried verbatim."""
+        provider = getattr(self.inner, "provenance", None)
+        ...
+        return {"state_changes": block, "state_changes_source": "inner-adapter"}
```

* Block được copy **verbatim** (entries + `origin_admission`/`resolved_ips`/`basis` +
  descriptor restore), gắn nguồn `state_changes_source: "inner-adapter"`.
* Wrapper không mất block riêng của nó (`instrument`, `nuclei`, `wpscan`).
* **Record model-visible không đổi:** vẫn chỉ `state_changing` + `restore_required`; không
  có `restore`/`delete_sql`/`origin_admission`/`deterministic_read` trong record.
* Adapter replay/evidence (inner không có `state_changes`) không đổi report.

## 3. Test mới — `tests/test_phase53_round2_dispatch_and_state_report.py` (7 test)

| test | chứng minh |
|---|---|
| `test_a_d106_draft_dispatches_on_a_runner_built_for_the_pinned_stock_template` | runner dựng đúng shape lab (`pinned_stock=True`, template stock 6340) + draft D-106 admitted → bind `draft`, `runner.pinned_stock=False`, gate draft, `-t` = projection của draft, **không** có runner error, claim `p_jsonapi_route_on=True accepted` (reason `true_when`) |
| `test_the_pinned_stock_gate_is_unchanged_for_real_stock_templates` | `_assess_candidate_pins` vẫn `pinned_stock=True`; stock artifact vẫn pass `PINNED_STOCK_GATE`; **cùng gate vẫn từ chối** draft (root cause tái lập); draft gate vẫn nhận projection |
| `test_a_draft_whose_binding_is_refused_is_not_routed_to_the_nuclei_runner` | bind lần 2 bị từ chối → `bound:false`, `fallback:"read-only-http"`, draft **không** vào `called.checks`/`binary_attempt`, chạy như `draft_http`, route `"http"`, claim Unknown |
| `test_the_wrapper_provenance_carries_the_inner_state_change_block` | hostname `case-dkg.lab.test:18080` resolve 127.0.0.1 → wrapper `state_changes.n=1`, `origin_admission{host,port,resolved_ips,basis:resolved-loopback}`, `deterministic_read.value=True`, `restore.marker`; record model-visible không lộ schema |
| `test_a_wrapped_run_without_a_state_change_reports_zero` | inner block `n=0`, `restore_required=false`, không phải fallback text của cli |
| `test_the_assess_report_carries_the_state_change_through_the_wrapper` | end-to-end (mock) `tools=on`: `report["state_changes"]` + `provenance.json.adapter.state_changes` có entry POST + `origin_admission` + restore |
| `test_a_non_state_changing_assess_reports_n_zero` | cùng pipeline, ca không có allowance → `n=0`, không có probe D-107 trong `tool_sequence` |

**Mutation checks (đã chạy, file khôi phục byte-identical sau mỗi lần):**

* bỏ `pinned_stock=False` → test 1 đỏ (và test 3 đỏ vì caller không còn xin draft gate).
* bỏ nhánh `if binding.get("bound")` (luôn `add`) → test 3 đỏ (`fallback` mất, check vào
  `native_checks`).
* bỏ `out.update(self.inner_state_changes())` → 4 test Fix-2 đỏ.

## 4. Kết quả suite

* File mới: `7 passed` (30.9 s).
* Full suite (18:54→19:10, `pytest tests -q`): **1094 passed / 3 failed (967 s)** — đúng
  **3 pin-drift đã biết**:
  `test_phase27_d087_campaign_freeze::test_campaign_manifest_hashes_still_match_the_workspace`
  (manifest d099 pin live-v5 `bf2ddee0…`, workspace nay là live v7 `82f7f7e7…` — session
  song song), `phase29::test_1d_…` (12/67 code file lệch pin), `phase29::test_2g_…`
  (builder `c38001c8…` ≠ pin `73bc9ddf…`). **Không có regression chức năng.**
* **Drift do session song song 6340-preconditions (không phải regression của lượt này):**
  * mapping `5c9291c5…` → `5c611094…` (D-105 protocol: `probe_jsonapi_route`
    `pending→verified`, `p_link_field_fixture` `observable:true` + probe mới); pin
    `harness/build_inputs/knowledge` đã được session đó cập nhật `5c611094…`.
  * live contract v6 `12f1746f…` → **v7 `82f7f7e7…`** (17:33).
  * 1 failure tạm thời giữa lượt: `test_phase49_…::test_an_approved_case_that_drafts_reports_applies_true_not_not_applicable`
    (D-106 trigger không mở vì `probe_jsonapi_route` nay "deciding" ⇒
    `blocked_by_existing_check`). Đã được session song song sửa (phase49 mtime 18:45) ⇒
    lượt suite cuối **pass**. Đây là **hệ quả đúng theo thiết kế D-106**, không phải lỗi
    của 2 fix này.
  * Vì mapping pin đứng ở `5c9291c5…` suốt đầu lượt, validation trung gian của tôi dùng một
    pytest plugin scratch (`/tmp/opencode/pinpatch.py`, **không** nằm trong repo) để đọc
    hash thật; khi session song song cập nhật pin, mọi lượt sau chạy bằng gate thật.
* **Drift do lượt này:** sửa 3 file **đã nằm trong** 12/67 drift (`cli.py`,
  `runtime/coordinator.py`, `adapters/nuclei.py`) ⇒ **số file drift không tăng (12/67)**.
  Revision manifest kế tiếp phải re-pin 3 file này (byte đổi).

## 5. Hệ quả / giới hạn đã biết

1. **Reachability của D-106 trên mapping mới:** với `probe_jsonapi_route` đã `verified`,
   `p_jsonapi_route_on` có check "deciding" ⇒ trigger D-106 **không còn mở cho 6340** trên
   mapping hiện hành. Fix 1 vì vậy là fix **cơ chế** (đúng cho mọi approved CVE có pending
   condition + cho mapping đã dùng ở lượt đo round-2), không phải con đường đang mở cho
   6340 hôm nay. Test 1 buộc trigger bằng test double và ghi rõ điều này trong docstring.
2. **Chưa merge `failures` của inner:** khi probe bị **từ chối** (vd `origin_not_loopback`),
   audit `origin_admission` nằm trong `LiveAdapter.failures` (list) nhưng
   `WpscanRoutingAdapter.failures()` chỉ trả list của wrapper ⇒ report mất lý do từ chối.
   Lượt đo round-2 không dính (probe được admit), nên không sửa trong phạm vi này; đề xuất
   mở rộng merge tương tự ở `failures()` nếu researcher muốn audit cả nhánh từ chối.
3. **Trace gap có sẵn (không sửa):** một draft được dispatch qua planner path không sinh
   `nuclei_planner_chose`/`nuclei_binary_attempt`/`nuclei_process_started`; binary call vẫn
   được ghi ở `nuclei_called`/`nuclei_binary_result`. Test dùng `called.checks` và ghi chú.
4. **Chưa chạy lại lab:** verdict 6340/3440 chỉ đổi khi đo lại (round 3); lượt này không
   tạo claim nào về verdict.
5. Không sửa `notes/collector-mapping-30cve.md`, `config/evidence-contracts-live*.json`,
   `config/validation-controls/**`, không sửa test của session song song.

## 6. Trạng thái bàn giao

* Code đã sửa: `runtime/coordinator.py`, `adapters/nuclei.py`, `cli.py`.
* Test mới: `tests/test_phase53_round2_dispatch_and_state_report.py` (7).
* File đã **không** commit; không build revision manifest.
* Lượt đo kế (round 3) cần sync: 3 file trên + mapping/live contract mới nhất của session
  song song + `runtime/state_changing.py`, `adapters/live.py`,
  `config/validation-controls/**` (từ §231/§232) — và re-pin manifest.
