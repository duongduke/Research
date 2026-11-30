# Patch provenance — fix-commit → release traces for `patch_only` (D-044 step 2)

> Recording date: **2026-10-27**. Engineer: DeepSeek V4.1 Flash.
> Frozen output: `experiments/methods/data/patch_ranges.json` (sha256
> `853e73d14556199ab20aa45c67cbcf46432ef4562a8f7a5d73c043697e18ca43`, 44,886 bytes,
> 32 CVE entries). Source of truth: `experiments/patch/patch_traces.json`. Builder:
> `experiments/patch/build_patch_ranges.py` (offline, deterministic, no git/SVN, no
> network — re-derives the frozen file from the traces and enforces the invariants).
>
> Scope note: this file records **data collection**, not results. It contains no
> performance number and no interpretation.
>
> **SUPERSEDED IN PART (2026-10-27, same day, D-048):** the 14 `no_fix_commit` entries
> recorded in §2/§4 below were subsequently re-traced by **release diff** in the products'
> official public repositories — every one of them is now `resolved` with
> `provenance_kind: release_diff_located`, and the frozen input is
> `195c172042802444ca54239f394b7bf3ec0f7b948adeded43d1e0cf75c642454` (32/32 resolved). §0–§3
> still describe the D-044 step-2 method and its 18 advisory/NVD-named traces, which are
> unchanged. See `NOTE-d048-patch-expansion-2026-10-27.md`.

## 0. Method of tracing (and what is deliberately *not* used)

**Input channel for the commit identity** (D-003-clean, same discipline as
`advisory_ranges.json`):

1. the frozen advisory artifact `data/public-snapshot*/CVE-*/advisory.<ext>` of that
   CVE, or
2. an NVD `references[]` URL **tagged `Patch`** in that CVE's frozen `nvd.json`.

A hash is **never** invented, and never obtained by searching a repository for the CVE
id. If neither channel carries a code revision, the CVE is `no_fix_commit` — the honest
answer, not a gap to fill.

**Trace channel** = the product's *official public code history only*
(`plugins.svn.wordpress.org`, `develop.svn.wordpress.org`, `svn.apache.org`,
`github.com/roundcube/roundcubemail`, `git.drupalcode.org/project/drupal.git`).
**Not used:** lab zips, lab reproduction outcomes, `experiments/26cve/*` READMEs, PoC
artifacts, ground-truth labels. Nothing from the lab is an input to this file.

**Containment** = the release-level "which release first contains this commit":

* git products — a **bare partial clone** (`git clone --bare --filter=tree:0 <repo>`,
  4–28 MB, no blobs) then `git tag --contains <commit>`; the earliest *stable* tag per
  release line is the bound (beta/rc tags are ignored for the bound).
* SVN products — `svn log -q -r <fix-rev>:HEAD <tag-url>`. A tag cut **after** the fix
  lists the revision (contained); a tag cut **before** it lists nothing. Where the
  vendor deleted the old tag, the file was read with a **peg revision**
  (`svn cat -r <rev> <url>@<rev>`), and where the tag was never published
  (wordpress.org plugin releases are generated from `trunk`), the release is pinned by
  the `Stable tag:` line of the same public commit.

**Range shape.** `ranges` is **upper bound only**: `{"end_excluding": "<fixed_release>"}`
(i.e. `version < fixed_release`). No lower bound is ever pinned, so a version below the
advisory's introduced release is still inside the patch range — the documented
limitation of this channel ("pin cận trên, không pin cận dưới"). Where the product
maintains several release lines and the fix shipped per line, one **line-scoped** branch
is recorded per line (`{"line": "1.4", "end_excluding": "1.4.4", "out_of_scope":
"unknown"}`); `out_of_scope: "unknown"` makes an observation on a line the trace does not
cover **Unknown**, never "outside the range". `line` is a scope filter, not a lower
bound.

**Status semantics.** `resolved` = commit **and** first-containing release both
established; `no_fix_commit` = no code revision in the advisory/NVD reference;
`untraced` = a candidate commit exists but the release could not be established. In
`patch_only` any status other than `resolved`, or an empty range list, yields `Unknown`.

## 1. The CVE-2023-32243 proof of concept (the off-by-one demonstration)

This is the case the benchmark was built around: the CPE channel says
`versionEndExcluding = 5.7.1`, the advisory says `<= 5.7.1`, and the **code** says the fix
is in **5.7.2**.

| step | command | observed |
|---|---|---|
| 1. commit identity | read the frozen advisory `data/public-snapshot/CVE-2023-32243/advisory.html` (Patchstack article, raw HTML) | it links the changeset diff `plugins.trac.wordpress.org/changeset?old_path=%2F…%2Ftags%2F5.7.1%2Fincludes%2FTraits%2FLogin_Registration.php&old=2911002&new_path=%2F…%2Ftags%2F5.7.2%2F…` |
| 2. commit content | `svn log -v -r 2910988 https://plugins.svn.wordpress.org/essential-addons-for-elementor-lite` | `r2910988` (2023-05-11) *"Update to version 5.7.2 from GitHub"* — adds `tags/5.7.2` from `trunk:2910987` **and** modifies `trunk` + `tags/5.7.2` `includes/Traits/Login_Registration.php` |
| 3. target file, fixed side | `svn cat -r 2910988 .../tags/5.7.2/includes/Traits/Login_Registration.php@2910988` | 55,919 bytes |
| 4. target file, affected side | `svn cat -r 2910987 .../tags/5.7.1/includes/Traits/Login_Registration.php@2910987` | 55,588 bytes — the tag itself was **deleted later** (it no longer exists at HEAD), so the peg revision is required |
| 5. the fix hunk | `diff -u Login_Registration.5.7.1.php Login_Registration.5.7.2.php` | adds `check_password_reset_key($rp_data_db['rp_key'], $rp_data_db['rp_login'])` and `hash_equals($rp_data_db['rp_key'], $rp_key)` on the reset-password path — i.e. exactly the reset-key validation the advisory says was missing |

**Result:** `fix_commit = r2910988`, `fixed_release = 5.7.2`,
`ranges = [{"end_excluding": "5.7.2"}]` — the fix is present in 5.7.2 and absent from
5.7.1, so `version < 5.7.2` is the correct affected interval and the CPE bound
(`< 5.7.1`) is the off-by-one.

**Honest caveat:** in this repository the fix and the release are the *same* commit
(the vendor publishes tags from `trunk`), and `tags/5.7.1` has been removed from the
public SVN. So "not in 5.7.1" is established by reading 5.7.1 at its peg revision, not by
enumerating tags that contain the commit. Note also that **Arm U does not observe the
version of CVE-2023-32243** (no HTTP version signal), so this trace produces **no
benchmark cell** — it is a range-quality fact, visible only where the version is known
(e.g. Arm S, D-040). Reported as such, not spun as a fusion gain.

## 2. Coverage (actual)

| status | n CVEs | CVEs |
|---|---:|---|
| `resolved` | **18** | 2015-3440, 2018-7600, 2018-7602, 2019-10692, 2020-12625, 2020-12640, 2020-12641, 2020-25213, 2021-41773, 2021-42013, 2021-44026, 2022-21661, 2023-2745, 2023-32243, 2023-5631, 2023-6553, 2024-10924, 2024-37383 |
| `no_fix_commit` | **14** | 2014-3704, 2017-1001000, 2019-6340, 2019-6341, 2019-8942, 2020-13671, 2021-23017, 2021-24917, 2021-29447, 2023-23752, 2023-28121, 2023-3460, 2023-5798, 2024-28000 |
| `untraced` | 0 | — |
| **total** | **32** | (the full benchmark CVE set) |

Benchmark effect: **17 of the 70 cases** (24.3 %) have a decidable patch verdict
(10 Applicable / 7 Not Applicable); the other 53 are `Unknown` — 10 cases because the CVE
has no public fix commit and 43 because the product/version is unobservable at Arm U.

## 3. Per-CVE traces (resolved entries)

Every row below is reproducible with the command in `trace_method` and the recorded
output in `trace_evidence` of `experiments/patch/patch_traces.json`; the frozen
`patch_ranges.json` carries the same strings.

| CVE | commit (source) | repo | first release containing it | range(s) |
|---|---|---|---|---|
| CVE-2015-3440 | `r32311` — advisory's change list (`rev=32311&stop_rev=32300`); `upgrade_421()` deletes suspicious stored comments | develop.svn.wordpress.org `branches/4.2` | **4.2.1** (`svn log -q -r 32311:HEAD tags/4.2.1` lists it) | `line 4.2 < 4.2.1` |
| CVE-2018-7600 | `2266d2a8…` (7.x) + `5ac8738f…` (8.5.x) — both URLs on SA-CORE-2018-002 | git.drupalcode.org drupal | **7.58** / **8.5.1** (`git tag --contains`) | `line 7 < 7.58`, `line 8.5 < 8.5.1` |
| CVE-2018-7602 | `080daa38…` (7.x) + `bb6d3966…` (8.5.x) — both `.diff` URLs on SA-CORE-2018-004 | git.drupalcode.org drupal | **7.59** / **8.5.3** | `line 7 < 7.59`, `line 8.5 < 8.5.3` |
| CVE-2019-10692 | `r2061434` — NVD `Patch`; message *"7.11.18 … Fixed potential REST API exploit (affects 7.11.00 - 7.11.17)"* | plugins.svn.wordpress.org/wp-google-maps | **7.11.18** (`tags/7.11.18` created 3 h later at `r2061516`) | `line 7.11 < 7.11.18` |
| CVE-2020-12625 | `87e4cd0c…` — NVD `Patch` | github.com/roundcube/roundcubemail | **1.5.0** (first stable tag; `1.5-beta` precedes) + advisory backports 1.4.4 / 1.3.11 / 1.2.10 | lines 1.2 / 1.3 / 1.4 / 1.5 / 1.6 / 1.7 |
| CVE-2020-12640 | `814eadb6…` — NVD `Patch` | roundcube | **1.4.4** + advisory backports 1.3.11 / 1.2.10 | lines 1.2 / 1.3 / 1.4 |
| CVE-2020-12641 | `fcfb0994…` — NVD `Patch` | roundcube | **1.4.4** + same backports | lines 1.2 / 1.3 / 1.4 |
| CVE-2020-25213 | `r2373068` — NVD `Patch`; deletes the elFinder connector files, sets `Stable tag: 6.9` | plugins.svn.wordpress.org/wp-file-manager | **6.9** (no `tags/6.9` in SVN — release generated from trunk) | `< 6.9` |
| CVE-2021-41773 | `r1893775` — Apache advisory *"fixed by r1893775 in 2.4.x … 2.4.50 released"* | svn.apache.org httpd | **2.4.50** (`tags/2.4.50` lists r1893775; `tags/2.4.49` does not) | `line 2.4 < 2.4.50` |
| CVE-2021-42013 | `r1893977` (+ r1893980, r1893982) — Apache advisory *"fixed by r1893977, r1893980, r1893982 in 2.4.x … 2.4.51"* | svn.apache.org httpd | **2.4.51** (in `tags/2.4.51`, not in `tags/2.4.50`) | `line 2.4 < 2.4.51` |
| CVE-2021-44026 | `c8947ecb…` (1.4 line) + `ee809bde…` (1.3 line) — both in the NVD `Patch` refs | roundcube | **1.4.12** / **1.3.17** | lines 1.3 / 1.4 |
| CVE-2022-21661 | `17efac8c…` — NVD `Patch` (*"Query: Improve sanitization within WP_Tax_Query"*) | github.com/WordPress/wordpress-develop | **5.8.3** (5.9 is not a descendant → separate backport) | `line 5.8 < 5.8.3` |
| CVE-2023-2745 | `r55765` — NVD `Patch` (*"I18N: Introduce sanitization function for locale … Merges [55760] to branch 6.2"*) | develop.svn.wordpress.org | **6.2.1** | `line 6.2 < 6.2.1` |
| CVE-2023-32243 | `r2910988` — advisory changeset link | plugins.svn.wordpress.org/essential-addons-for-elementor-lite | **5.7.2** | `< 5.7.2` |
| CVE-2023-5631 | `41756cc3…` (1.6 line) + `6ee6e7ae…` (1.7 line) — NVD `Patch` | roundcube | **1.6.4** / **1.7.0** | lines 1.6 / 1.7 |
| CVE-2023-6553 | `r3006541` — NVD `Patch`; *"Version 1.3.8"*, adds `tags/1.3.8` | plugins.svn.wordpress.org/backup-backup | **1.3.8** | `< 1.3.8` |
| CVE-2024-10924 | `r3188431` — NVD `Patch`; modifies the 2FA `skip_onboarding` REST classes | plugins.svn.wordpress.org/really-simple-ssl | **9.1.2** (`Stable tag` becomes 9.1.2 at `r3188444`, 13 min later; `tags/9.1.2` was deleted by the vendor) | `< 9.1.2` |
| CVE-2024-37383 | `43aaaa52…` — NVD `Patch` | roundcube | **1.6.7** (commit containment) and **1.5.7** (the release the frozen advisory artifact names) | lines 1.5 / 1.6 |

### Two notes that matter for honesty

* **CVE-2023-5631** — the benchmark's fixed control is **1.5.5** (a stand-in for 1.4.15,
  D-023.4), but neither the frozen advisory artifact (*"Security update 1.6.4 released"*)
  nor the NVD references name the 1.4/1.5 backport commits. Those lines are therefore
  **out of scope → Unknown** in the patch channel instead of being guessed; the single
  bound published by the trace (1.6.4) would have misclassified a *vulnerable* 1.5.0 as
  fixed, which is exactly the error-mode a line-scoped range prevents.
* **CVE-2021-41773 / 42013** — the advisory publishes *revision* numbers, not hashes;
  `svn log -q -r <rev>:HEAD <tag>` is the SVN equivalent of `git tag --contains` and was
  run on both the fixed and the preceding tag to prove containment *and* absence.

## 4. The 14 `no_fix_commit` CVEs (why each failed, and what would be needed)

| CVE | why no fix commit |
|---|---|
| CVE-2014-3704 | the Drupal SA names the fixed releases (7.32 …) but carries no commit id; the other NVD `Patch` entries are mailing-list posts |
| CVE-2017-1001000 | the Make/Core disclosure post (2017-02-01) names the fixed release 4.7.2 and no changeset; NVD has **no** `Patch`-tagged reference |
| CVE-2019-6340 | SA names the fixed releases (8.6.10 / 8.5.11 / 7.65) and no commit; the NVD `Patch` tag points at an **exploit-db PoC**, which must not be used as a fix |
| CVE-2019-6341 | SA names the fixed releases (8.6.13 …) and no commit |
| CVE-2019-8942 | the advisory artifact (RIPS blog) describes the sink but names no changeset; no `Patch`-tagged NVD reference |
| CVE-2020-13671 | SA names the fixed releases (8.9.9 / 9.0.7) and no commit |
| CVE-2021-23017 | the nginx advisory publishes a **patch file** (`patch.2021.resolver.txt`) and the fixed releases (1.21.0 / 1.20.1), no revision; nginx's canonical repository is Mercurial and no changeset id appears in the advisory/NVD references |
| CVE-2021-24917 | WPScan entry names the fixed version (1.9.1) only |
| CVE-2021-29447 | the GitHub advisory names `Patched versions 5.7.1` and no patch commit; NVD has no `Patch`-tagged reference |
| CVE-2023-23752 | the Joomla Security Centre entry names the fixed release (4.2.8) and no commit hash |
| CVE-2023-28121 | the WooCommerce/Wordfence advisory names fixed versions only |
| CVE-2023-3460 | the NVD `Patch` tag points at the **WPScan vulnerability-database page**, not a code revision |
| CVE-2023-5798 | WPScan entry names the fixed version (1.4.4) only |
| CVE-2024-28000 | the Patchstack write-up names the fixed version and no commit |

**What would close these** (deliberately *not* done here, because it would breach the
"hash from the advisory/NVD reference" rule): (a) the vendor adding a commit/changeset
link to the advisory; (b) a decision to allow commit discovery by searching the official
repository for the security fix (e.g. Drupal's `SA-CORE-*` commit message, the WordPress
`changeset` for a release), which is still public-source evidence but no longer
"advisory-derived". That is a **methodology decision for the researcher**, not an
implementation choice; the current file stays honest-Unknown.

## 5. Reproducing / re-checking

```bash
# 1. the frozen input is exactly what the traces produce (no network needed)
python3 experiments/patch/build_patch_ranges.py --check

# 2. the harness verifies the hash it pins
python3 experiments/methods/harness.py load      # prints the patch_ranges sha256 + coverage

# 3. re-trace a single CVE (public repos, no credentials)
#    git products:
git clone --bare --filter=tree:0 https://github.com/roundcube/roundcubemail /tmp/rc.git
git -C /tmp/rc.git tag --contains 87e4cd0cf2c550e77586860b94e5c75d2b7686d0 | sort -V | head
#    SVN products (contained ⇔ the revision appears in the tag's history):
svn log -q -r 1893775:HEAD https://svn.apache.org/repos/asf/httpd/httpd/tags/2.4.50
svn log -q -r 1893775:HEAD https://svn.apache.org/repos/asf/httpd/httpd/tags/2.4.49   # empty
```

The clones used here lived in `/tmp/opencode/patchtrace/` (Roundcube 4.2 MB,
wordpress-develop 23 MB, Drupal 28 MB, all `--filter=tree:0`); nothing was written into
the workspace except the two JSON files above.
