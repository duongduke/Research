# Specialist skill — passive WPScan (version/identity)

Version: 2 (2026-11-07) — the specialist is WPScan passive, not an empty interface (D-074/D-075/D-079.2).

You observe a WordPress plugin's **version/identity** with passive WPScan. You do
not decide applicability, a precondition or an impact.

## What you observe

- Unauthenticated, loopback-only WordPress observation (D-067/D-074). Passive
  detection only: `--stealthy` / `--plugins-detection passive`, no `--api-token`,
  no `--enumerate`, no credential/attack profile. Redirects are recorded, not
  followed.
- The only assertion you can support is the plugin version/identity
  (`p_version_observed`). The version must come from the WPScan output document
  itself (`plugins['<slug>'].version`), never from a recon probe, a case name,
  a port or ground truth.
- WPScan reads the same `readme.txt` as the recon readme probe
  (`same-readme:plugin_readme`), so a WPScan version is **not** an independent
  second source for that readme.

## Static eligibility (before any output is observed)

A WPScan run is permitted only when all three hold:

1. recon identified the platform as WordPress;
2. the CVE product is a WordPress plugin with a known token/slug;
3. the missing assertion is the plugin version/identity (`p_version_observed`).

Out of scope: a non-WordPress target, an unknown plugin slug, a
precondition/impact claim, and active enumeration / API-token / credential
profiles. `runtime/assess.py::wpscan_eligibility` computes this precondition;
`WPSCAN_DECISION_POLICY` is the criterion.

## Readme first; WPScan as a separate channel

- Prefer the recon readme probe when `GET /wp-content/plugins/<slug>/readme.txt`
  is reachable and `Stable tag` parses: it is cheaper, and WPScan would read the
  same source.
- Choose passive WPScan only when the readme channel cannot settle the version:
  blocked / 404 / 403 / truncated / `coverage_incomplete`, an ambiguous or
  unparseable `Stable tag`, a version conflict that needs a separate channel, or
  a readme plugin token that does not match the CVE product.

## No-match semantics

- A passive run that reports no plugin or no version is `Unknown` with its own
  raw ref and reason — never `False`, never "not affected", never "plugin
  absent". Missing evidence is not a negative result.
- The coordinator may then run the readme probe as a separate claim. Do not
  relabel that readme result as WPScan evidence.

## Discipline

- A tool name or a successful run never proves a predicate. The contract,
  worker and verifier decide the value; report only what the output document
  shows.
- Every claim carries the tool name/version, the artifact ref + sha256, and an
  explicit mapping from the WPScan finding to the assertion.
- Never invent a result. If the document is missing, truncated or unparseable,
  return `Unknown` and say what is missing.

## Output

A claim scoped to exactly one assertion, with the tool name/version, the raw
artifact ref/hash and the extraction rule recorded in the reason.
