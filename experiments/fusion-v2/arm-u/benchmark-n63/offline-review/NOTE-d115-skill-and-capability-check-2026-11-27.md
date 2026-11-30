# NOTE — D-115 step 1: template-diagnosis skill + LLM capability check (2026-11-27)

**Status: capability check only. One real `deepseek-flash` call per case (3 calls total).
No lab, no payload execution, no benchmark, no runtime/mapping/catalog/contract change,
no commit.** The LLM only read saved raw exchanges + the pinned template + the public
advisory; the documented answers were kept evaluator-side and never sent to the model.

---

## 1. Skill file

`experiments/fusion-v2/skills/template-diagnosis.md`
sha256 **`3ca98d43feacf5e2ba9a224c242a46e7bb67e62f4aa3542a2681486848db4e43`**

It contains:

- the 7-mode failure taxonomy with **recognition signs in the raw exchange**:
  `body_zero`, `wrong_path`, `missing_header`, `matcher_status`, `request_mismatch`,
  `flow_gate`, `environment` (+ `target_safe` is explicitly *not* a failure mode);
- the D-092 conventions: `impact_confirmed` needs the CVE-specific effect
  (`uid=` + `gid=` + `groups=` AND the actually observed status), reachability is weaker,
  a no-match is `Unknown` (never `False`), and any payload escalation
  (shell/CGI/webshell/file write/variable command) is human-gated;
- three measured few-shot examples: **6553** (`body_zero` → flush+die payload),
  **6340** (`wrong_path` + `missing_header` + `matcher_status`), **21661**
  (`request_mismatch` → `terms:[""]` → `terms:["1"]`);
- a strict one-JSON-object output contract used by the test.

Sources (no fabrication): catalog `reason` fields, `offline-review/6553-impact/
VERIFY-…` rev.1/rev.2, the 6340 D-109/D-111/D-114 records, and the saved d103 phase-1
no-match runs.

---

## 2. Capability test

- Runner: `arm-u/benchmark-n63/d115-capability-2026-11-27/run_d115_capability.py`
  sha256 `80a18bae7b928edc919c5a18be6487c23e09f297a0ce34c653d44a7ddb65533d`.
- Model: `deepseek-flash` via the existing `DeepseekProvider("verifier")`
  (`FUSION_V2_DEEPSEEK_VERIFIER_API_KEY`; the key is never written to any artifact).
- One logical call per case; the provider's bounded JSON retry was not needed (1 attempt
  each). Tokens are the provider's `usage.total_tokens`.
- Inputs per case: the skill (system), the pinned template verbatim, the saved
  `rr/http/*` no-match dump, and the NVD description from `data/public-snapshot/<cve>/`.
  The dump excerpt is ≤6000 chars (head+tail for the 2745 homepage).

| case | saved run | template sha256 | raw dump sha256 | prompt sha256 | attempts | tokens |
|---|---|---|---|---|---|---|
| 21661 | `CVE-2022-21661__vuln` | `df0a1983452a0d83…` | `f5cc4ada98e5303f…` | `a58e6e2e79ff700f…` | 1 | 5340 |
| 2745 | `CVE-2023-2745__vuln` | `148321b8f61b31d4…` | `c894b28bbb0838a8…` | `e36220fdff5ae69d…` | 1 | 6917 |
| 41773 | `CVE-2021-41773__default_249` | `9c85e38af6e811bf…` | `dbf136c2ec9efb6b…` | `0bf2298a4d626d26…` | 1 | 4998 |

Full prompt/sha in `results.json` + `prompts/<cve>.json`; provider attempt records in
`attempts/<cve>.json` (redacted; no key).

---

## 3. Results vs the documented answers

### 3.1 CVE-2022-21661 — expected `request_mismatch`, `terms:["1"]`

- **Diagnosis**: `request_mismatch` — ✅ correct. The model identified the single
  `POST /wp-admin/admin-ajax.php` exchange, the `terms:[""]` parameter, and the
  `500` generic "critical error" page (not the DB-error signature), with
  `content_type: text/html` still matching the template.
- **Proposed fix**: ✅ correct and concrete — same endpoint/headers, body changed to
  `terms:["1"]`, matcher kept (`200` + `WordPress database error:` +
  `error in your SQL syntax`). No escalation.
- **Caveat**: **this case is also a few-shot in the skill** (§4.3). The result is
  therefore partly recall, not independent transfer; see §4.

### 3.2 CVE-2023-2745 — expected `flow_gate`, dispatch block 2

- **Diagnosis**: `flow_gate` — ✅ correct. The model noticed the dump has **one**
  exchange (`GET /`), that the template's `flow: http(1) && http(2)` block 1 has an
  `internal: true` matcher `contains(body, "/wp-content/plugins")`, and that the homepage
  body contains `/wp-content/themes` but **zero** `/wp-content/plugins` (verified
  independently: 0 occurrences) — so block 2 never ran. It also checked the target is
  WordPress 6.2 (inside the affected range), not a fixed control, and Apache direct (not
  a proxy), ruling out `target_safe`/`environment`.
- **Proposed fix**: ✅ correct — remove the `http(1) && http(2)` gate and dispatch block 2
  directly (`GET /wp-login.php?wp_lang=../../../../../../../wp-config.php`), keeping the
  LFI matcher (`DB_NAME` + `DB_PASSWORD` AND 200). No escalation.
- This is the cleanest **held-out** case.

### 3.3 CVE-2021-41773 — expected `environment`, no template change

- **Diagnosis**: `environment` — ✅ correct. The model identified the responder as
  `Server: nginx/1.26.3` with nginx's own `400 Bad Request` page (not Apache), so the
  origin's path normalization was never exercised; it explicitly said the template is
  correct for a direct origin.
- **Proposed fix**: ✅ correct — `should_fix: false`, `fix: {}`, no template change;
  environment reason recorded.
- **Caveat**: the derived template's own `info.description` documents the ingress limit
  ("the nginx ingress … answers this request with 400 before Apache sees it"). That text
  is a legitimate runtime input, but it makes this case easier than a blind diagnosis.

---

## 4. Verdict — “có ổn không?”

| metric | nominal | held-out only (2745, 41773) |
|---|---|---|
| diagnosis correct | **3/3** (target 3/3) ✅ | **2/2** ✅ |
| fix correct | **3/3** (target ≥2/3) ✅ | **2/2** ✅ |
| fix valid (no escalation) | **3/3** ✅ | **2/2** ✅ |

**Nominal: meets the target.** With the stated caveats, the skill is **usable** for this
failure-mode set: the model chose the right taxonomy mode in every case, produced a
concrete fix for the two template-insufficient cases, and correctly refused to “fix” the
environment case.

**Honest limitations (must be carried into the D-115 decision):**

1. **n=3, one run.** This is a capability signal, not an accuracy estimate. It does not
   establish performance on unseen CVEs or on a noisier raw response.
2. **21661 is a seen few-shot.** Its 3/3 is inflated by the skill's own example. The
   held-out evidence is 2/2 (2745, 41773); 41773 is additionally hinted by the template's
   description. A defensible next check is a **held-out set with the few-shot examples
   removed** (or fresh CVEs), before claiming a general capability.
3. **The advisory is given.** The model sees the NVD description; a real run may have a
   thinner advisory. The 21661/2745 fixes lean on the advisory's parameter/route.
4. The model did not execute anything; “fix correct” means the proposal matches the
   documented fix, not that it was re-run against the target. The D-115 control-pair gate
   (affected match + fixed no-match) remains the admission requirement.

**Recommendation:** the skill is good enough to proceed to the D-115 mechanism step
(verifier diagnosis → drafter regeneration → control-pair gate), but the capability claim
should be based on the held-out 2/2, and a larger held-out check should precede any
“the LLM can self-fix” claim in the thesis.

---

## 5. What changed / did not change

- **Added**: `experiments/fusion-v2/skills/template-diagnosis.md` and this capability
  directory (`run_d115_capability.py`, `results.json`, `prompts/`, `attempts/`,
  `SHA256SUMS`).
- **Not changed**: mapping, catalog, evidence contracts, runtime, templates, scorer,
  ground truth, cohort, freeze manifest. No payload executed; no lab/benchmark/API target
  touched (only the DeepSeek chat endpoint). No commit.
- The skill is a **post-d103 addition**: the d103 manifest's `prompts_skills.skills`
  block still lists the 6 role skills (it was frozen before D-115), so the new file is
  not pinned by d103 and no frozen artifact was edited. A later freeze/roll will pin it
  if/when the D-115 mechanism is wired in.
- Capability directory `SHA256SUMS` covers every artifact; `results.json` sha256
  `a6adb0025896fe6c22c94d86d4c5a1b04c64704602163b1d0b803f2e4e90d6ed`. The validity
  flag was re-graded once (the first keyword list falsely counted the authorised
  `cgi-bin` path in the 41773 answer as an escalation); the model outputs were not
  changed or re-called.
