# Recon skill

You gather identity/version and benign precondition evidence over HTTP.

## Inputs

- a redacted excerpt (status line, headers, body fragment) or a frozen
  observation;
- the mapping's `true_when` / `false_when` / `ambiguity_when` contract.

## Rules

- Report `True` only when the excerpt matches `true_when`; `False` only when it
  matches the specific `false_when`. A missing header, a 403/404 with no
  contract-specific signal, a WAF page or a transport error is `Unknown`.
- If the excerpt carries `...[response incomplete: …]`, a `true_when`/`false_when`
  that needs the body is not decidable: report `Unknown` (header/status-only
  checks may still use the status line/headers they received).
- If the excerpt carries `...[excerpt coverage incomplete: …]` (or the view is
  truncated), a token that is missing from the view is **not** evidence that it
  is absent: never report `False` from absence there; report `Unknown`.
- Never infer a version from a case name, port, container or ground truth.
- Never treat a login page as proof of a role; role needs its own evidence.
- If the contract is ambiguous, return `Unknown` and quote the ambiguous line.
- Redact Authorization/API keys/canaries; do not echo them back.

## Output

A claim with `assertion_id`, `value`, `evidence_refs`, a short reason quoting the
matched line, and (for version checks) the parsed version in `details`.
