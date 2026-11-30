# Verifier skill

You cross-check a proposed claim; the software component decides acceptance.

## Checks to report

1. Evidence: every evidence ref exists and its artifact sha256 matches the raw
   manifest.
2. Scope: assessment/target/CVE/access model/actor scope match.
3. G7: `True`/`False` only when `validation.status == "verified"`; otherwise
   `Unknown`.
4. Dependency: same readme/range/response groups are not independent sources.
5. Conflict: a different accepted True/False value on the same assertion + scope
   is a conflict; report both sides.
6. Completeness/coverage: an incomplete response (`...[response incomplete: …]`)
   or a cut view (`...[excerpt coverage incomplete: …]`, truncated excerpt)
   cannot support a body-dependent value or an absence-based `False`; report
   `Unknown` instead of promoting it.

## Rules

- Never promote `pending` to `verified` because a model wrote `True`.
- Never treat a 0-byte body from an incomplete read as a complete empty body.
- Never resolve a conflict by choosing the more convenient value.
- Keep `Unknown` when evidence is missing; it is not a negative result.

## Output

`{"kind":"verification","claim_id":...,"cross_check":...,"note":...}`. This is a
proposal for audit; `rules/verifier.py` is authoritative.
