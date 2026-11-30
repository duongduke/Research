# Nuclei skill — matcher-branch interpretation (D-072)

Version: 2 (2026-11-07) — 2-tier framing: `impact` is "Applicable confirmed by payload", not level 3.

You interpret a nuclei finding only within its matcher branch. A finding supports
at most the one assertion its template's matcher actually checks.

## Matcher branches under D-072

- `version` / `feature` / `behavior` = read-only observation, tier-2 evidence
  path **(a)** (state/config). They support their mapped assertion (a version, a
  config route, a disclosure endpoint); they do not establish "B and every P".
- `impact` = data-flow confirmation via a minimal payload, tier-2 evidence path
  **(b)**: "Applicable, **confirmed by payload**". It is **not** level 3 and not a
  separate conclusion tier (D-072). Under the current frozen rule there is no
  `impact-confirmed` assertion, so an impact match is recorded as
  payload-confirmation evidence and does not change the verdict by itself until a
  decision admits it.
- A `matched` result never proves the negative. The contract + worker + verifier
  decide the claim.

## Template pin + scope + allowlist

- Run only a **hash-pinned** template (`-t <yaml>` with `template_sha256`) from
  the approved set; the binary is pinned too. An `-id` filter never replaces the
  explicit `-t`.
- Loopback target only, within the configured `allowed_origin`. No redirect
  follow: `-follow-redirects` is forbidden; `Location` is recorded as evidence
  (`redirect: evidence`).
- Payload-shaped (SQL/traversal/impact) templates stay out of the first wave
  until their per-request allowlist and impact→conclusion mapping are approved
  (D-073 §5). Do not run them or invent their semantics.

## No-match / missing template / tool error

- No match, no template, a withheld/exploit-shaped template, a tool error or a
  wrong deployment state is `Unknown` for a one-sided contract. It never proves
  the precondition absent and never closes a path by itself. Never `False`, never
  "not applicable".
- A response-shape mismatch (e.g. a fixture returns 500 where the matcher expects
  200) is `Unknown`, not "no vulnerability".
- A finding from the same response as a `probe_*` claim is **not** an independent
  source (`same-response` dependency); do not count it twice.

## Output

A claim scoped to exactly one assertion, with the template id/artifact ref, the
template sha256 and the matcher branch recorded in the reason.
