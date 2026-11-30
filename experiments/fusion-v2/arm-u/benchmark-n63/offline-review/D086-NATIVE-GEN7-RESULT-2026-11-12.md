# Native diagnostic D-086 §4 — chain model-draft → binary đã chứng minh (scripted, gen7)

Ngày 2026-11-12. Kết quả native diagnostic dùng raw gen7 đã lưu (KHÔNG gọi model, KHÔNG generation mới, KHÔNG benchmark
N=63). Evidence `offline-review/D086-native-gen7/` (68 file + SHA256SUMS 68/68 OK). Scripted diagnostic ghi nhãn rõ.

## 1. Đính chính root cause

- **Root cause D-085 = parser, KHÔNG phải model.** `yaml.safe_load` đổi khóa `on`→boolean `True` (YAML 1.1), `safe_dump`→
  `true`. Model ĐÃ ghi `on: extracted` đúng ở cả 9 raw. Sau sửa loader cô lập, gen7 qua gate 9/9 (không sửa tay field nào).
- 12 lượt D-085 cũ là **đợt dò lỗi**, không phải tỷ lệ yield/efficacy đã thiết kế trước.

## 2. Candidate pin (một artifact cho cả 2 target)

| artifact | sha256 |
|---|---|
| raw gen7 envelope (provenance lượt sinh gốc) | `4b6fa0d126ed4a…764c` |
| draft re-serialize (giữ `on: extracted`) | `d4534b26721db9c9…0bee` |
| projection `id/info/http` (byte-identical D-085) | `9fbf002663d5c898…79c0a8` |

## 3. Trace native cặp đối chứng (chain đủ trong ledger)

| ca | gate | admission | binary_attempt | binary_result | nuclei_called | claim nuclei | B | verdict |
|---|---|---|---|---|---|---|---|---|
| `q7r` 4.7.1 | 9/9 | admitted | true | **match** | **true** (subprocess-nuclei) | `p_version_observed=True` 4.7.1 accepted | True | **Applicable** |
| `vrs` 4.7.2 | 9/9 | admitted | true | **no_match** | **true** (subprocess-nuclei) | **Unknown** (4.7.2, accepted abstention) | False (từ recon 4.7.2) | **Not Applicable (a)** |

Chain q7r (27 record): gate → draft_research(replayed, model_called=false) → admission → catalog_lookup(missing) → draft →
nuclei_candidate/scheduled → planner_chose → binary_attempt → observation → claim → assertion → binary_result(match) →
nuclei_called(true) → recon p_rest_reachable → decision. **Binary nuclei thật chạy** (c49588… v3.11.1, `-t` = pin `9fbf0026…`,
`evidence_inconsistent=false`, nuclei.jsonl 60 787 B q7r / 0 B vrs). No-match KHÔNG sinh False; B=False đến từ recon `observe_wp_generator` 4.7.2.

## 4. Scripted diagnostic (ghi rõ)

- Dùng raw model output đã lưu (không gọi model), candidate pin từ gen7, **lịch cố định** `[draft_*, probe_rest_root, observe_wp_generator]`, worker/verifier proposal dùng MockProvider/MockContractInterpreter deterministic.
- Production KHÔNG sửa: gate_draft(9) + gate_execution(14) + admit_draft_candidate(8) + SubprocessNucleiRunner + adapter + Executor + verifier + Ledger + conclusion đều là code thật.
- Giữ mọi attempt (runs/q7r = lỗi harness lần đầu, không dùng kết luận; lượt sau mới có binary). Anchors nguyên vẹn.

## 5. Kết luận + giới hạn

- **ĐÃ chứng minh**: gate → admission → binary nuclei → observation → verifier → ledger cho nhánh model-draft (trên raw gen7
  đã lưu, scripted). Đây là lần đầu binary nuclei thật chạy qua đường model-sinh template.
- **CHƯA**: (a) model sinh trong lượt `assess` live (chưa gọi model với prompt D-086 mới — 12 lượt D-085 dùng prompt cũ, 8/9
  còn grammar lỗi); (b) yield/efficacy của nhánh generation (1 candidate × 2 target, không suy recall/precision).
- Không đo chất lượng model/planner (không LLM trong diagnostic này).

## 6. Bước tiếp (cần quyết định, chưa chạy N=63)

1. **Đo yield generation** (nếu muốn đưa nhánh model-sinh vào N=63): một lượt generation mới với prompt D-086, budget + repair
   định trước, giữ mọi lỗi, không chọn theo verdict.
2. **Freeze manifest + cấu hình đo N=63**: catalog frozen (hash mới), cohort D-080, tool on/off + `v2-on-nogen`, cách thu 6
   baseline qua ingress.
3. Gate H + redaction tiếp tục là việc riêng.
