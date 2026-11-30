# NOTE — ProjectDiscovery nuclei template coverage for the 32-CVE benchmark (D-044 step 3)

> ⚠️ **ERRATUM (2026-10-28, researcher):** hai chỗ cần sửa trước khi trích vào luận — xem
> `reviews/Kiem_chung_nhan_dinh_Nuclei_V11_2026-10-28.md`: (1) độ phủ plugin WordPress là
> **9/10** (không phải 9/9 — thiếu CVE-2023-5798); (2) câu "không có version matching cho mọi CVE
> template" suy rộng quá mức — phải thu hẹp phạm vi: nhận định này chỉ đúng cho **corpus snapshot
> đã khoá**, không phải cho mọi template Nuclei. Xem thêm `reviews/Phan_loai_Nuclei_theo_muc_bang_chung_2026-10-28.md`.

> **Date:** 2026-10-27. **Scope:** offline coverage enumeration only (no lab traffic); the
> scan run and its results are in `NOTE-d046-step3-2026-10-27.md`.
> **Question answered:** of the 32 benchmark CVEs, which have a public
> ProjectDiscovery **detection** template, what kind of template is it, and can it be
> run inside this project's no-exploitation boundary?
>
> **Nothing here is a measurement of scanner performance** — it is a property of the
> public template corpus at one pinned commit.

## 1. What was searched (and how)

| Item | Value |
|---|---|
| Corpus | `github.com/projectdiscovery/nuclei-templates`, snapshot commit **`ecfecad2dec6d5d0ea506b8a3329f0e5a0f792f5`** (main, 2026-10-27T07:04:18Z) |
| Tarball (reproducible fetch) | `https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/ecfecad2dec6d5d0ea506b8a3329f0e5a0f792f5`, sha256 **`155ba263819ec51121b724c0e8c7858bd180f3d05a64a23e080c1b1b030124f4`** |
| Files scanned | **14,178** `.yaml`/`.yml` files (whole repo, not just `http/cves/`) |
| Match rule | CVE id present **in the file path** *or* **anywhere in the file content** (references/description). Both were checked; no content-only hit exists for a benchmark CVE except `CVE-2021-41773` being referenced inside `CVE-2021-42013.yaml` |
| Scanner binary pinned for the run | nuclei **v3.11.1**, linux_amd64, binary sha256 `c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251` (release zip sha256 `ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6`) |
| Frozen copies | the 19 templates are copied verbatim into `experiments/methods/nuclei/templates/`; per-file sha256 in `experiments/methods/nuclei/template_coverage.json` (snapshot digest `6d63f0434000e4ff…`) |

Template **type** follows the task's taxonomy:

* **version-matcher** — identifies the product/version only, makes no CVE-specific request;
* **payload** — sends a CVE-specific probe and matches the response.

**Result: 19/32 covered, 13/32 not covered, 19/19 are `payload`, 0/19 are
`version-matcher`.** The zero is structural, not a sampling accident: nuclei's model is
*one template per CVE*, and every CVE template in the corpus sends a CVE-specific
request. ProjectDiscovery does ship product/version detectors
(`http/technologies/drupal-detect.yaml`, `joomla-detect.yaml`,
`roundcube-webmail-portal.yaml`, `http/technologies/wordpress/…`), but those assert **no
CVE** — they cannot stand in for CVE coverage, and nuclei has no version→CVE matcher.

## 2. The 19 CVEs that have a template

`run?` = may the template be executed **unmodified** under this project's boundary
(loopback target; no command execution, no file write, no user/credential/config change)?
`✔` = yes, `✘` = no (exploit-shaped ⇒ the case stays `Unknown`; see §4).

| # | CVE | product | template ID (path) | type | what the template claims to match | run? |
|---|---|---|---|---|---|---|
| 1 | CVE-2014-3704 | Drupal 7 | `CVE-2014-3704` (`http/cves/2014/`) | payload | Drupal `expandArguments` SQLi, 7.x < 7.32 — error-based probe (`updatexml`/`md5`) | ✔ |
| 2 | CVE-2018-7600 | Drupal | `CVE-2018-7600` | payload | "Drupalgeddon2" RCE, <7.58 / 8.x<8.3.9 / 8.4.x<8.4.6 / 8.5.x<8.5.1 — `passthru('cat /etc/passwd')` | ✘ |
| 3 | CVE-2018-7602 | Drupal 7/8 | `CVE-2018-7602` | payload | "Drupalgeddon3" RCE, 7.x<7.59 / 8.x<8.5.3 — `#post_render` passthru | ✘ |
| 4 | CVE-2019-6340 | Drupal 8 | `CVE-2019-6340` | payload | Drupal REST/JSON:API RCE — Guzzle `FnStream` gadget POSTed to `/node/1?_format=hal_json` | ✘ |
| 5 | CVE-2019-10692 | WP Google Maps | `CVE-2019-10692` | payload | plugin < 7.11.18 SQLi — `fields=* from wp_users-- -` on the `wpgmza/v1/markers` route | ✔ |
| 6 | CVE-2020-12641 | Roundcube | `CVE-2020-12641` | payload | Roundcube < 1.4.4 `im_convert_path` command injection — installer step-2 config POST | ✘ |
| 7 | CVE-2020-25213 | WP File Manager | `CVE-2020-25213` | payload | elFinder unauth upload RCE (<6.9) — multipart upload of `poc.txt` | ✘ |
| 8 | CVE-2021-24917 | WPS Hide Login | `CVE-2021-24917` | payload | plugin < 1.9.1 login-path disclosure — `GET /wp-admin/options.php` redirect check | ✔ |
| 9 | CVE-2021-41773 | Apache httpd | `CVE-2021-41773` | payload | Apache **2.4.49** traversal/RCE — 2 LFI reads + 1 `POST …/bin/sh` (`echo…`) | ✘ |
| 10 | CVE-2021-42013 | Apache httpd | `CVE-2021-42013` | payload | Apache **2.4.49–2.4.50** traversal/RCE (double-encoded) — same shape as #9 | ✘ |
| 11 | CVE-2022-21661 | WordPress core | `CVE-2022-21661` | payload | WP < 5.8.3 `WP_Query` SQLi — empty `terms` array provokes a SQL syntax error | ✔ |
| 12 | CVE-2023-23752 | Joomla 4 | `CVE-2023-23752` | payload | Joomla **4.0.0–4.2.7** webservice config disclosure — `GET /api/index.php/v1/config/application?public=true` | ✔ |
| 13 | CVE-2023-2745 | WordPress core | `CVE-2023-2745` | payload | WP core **≤ 6.2** `wp_lang` directory traversal — reads `wp-config.php` | ✔ |
| 14 | CVE-2023-28121 | WooCommerce Payments | `CVE-2023-28121` | payload | WooPayments ≤ 5.6.1 unauth admin access — creates an administrator via `/wp/v2/users` | ✘ |
| 15 | CVE-2023-32243 | Essential Addons | `CVE-2023-32243` | payload | Essential Addons **5.4.0–5.7.1** password reset — `eael-resetpassword-submit` | ✘ |
| 16 | CVE-2023-3460 | Ultimate Member | `CVE-2023-3460` | payload | Ultimate Member < 2.6.7 privilege escalation — registers `wp_càpabilities[administrator]` | ✘ |
| 17 | CVE-2023-6553 | Backup Migration | `CVE-2023-6553` | payload | plugin **≤ 1.3.7** RCE — readme + `backup-heart.php` reachability (**no version check**) | ✔ |
| 18 | CVE-2024-10924 | Really Simple Security | `CVE-2024-10924` | payload | RSS **9.0.0–9.1.1.1** auth bypass — `skip_onboarding` with the login nonce, then `/wp-admin/profile.php` | ✘ |
| 19 | CVE-2024-28000 | LiteSpeed Cache | `CVE-2024-28000` | payload | LiteSpeed Cache **1.9–6.3.0.1** priv-esc — readme version + create user + `roles: [administrator]` | ✘ |

Every template's claimed range agrees with the benchmark's affected range; the only
noticeable difference is CVE-2023-6553, whose template **does not test the version at
all** (see §4.3).

## 3. The 13 CVEs with **no** template (the honest sparse result)

| CVE | product | why it matters |
|---|---|---|
| CVE-2015-3440 | WordPress core (stored XSS < 4.2.1) | 4 of the 6 WordPress-core benchmark CVEs have no template |
| CVE-2017-1001000 | WordPress core (REST content injection 4.7.0–4.7.1) | — |
| CVE-2019-8942 | WordPress core (image-crop RCE < 5.0.1) | — |
| CVE-2021-29447 | WordPress core (XXE 5.6.0–5.7.0 + PHP 8) | — |
| CVE-2019-6341 | Drupal core (stored XSS) | — |
| CVE-2020-13671 | Drupal core (upload→RCE) | — |
| CVE-2020-12625 | Roundcube (CDATA XSS 1.4.3) | 5 of the 6 Roundcube benchmark CVEs have no template |
| CVE-2020-12640 | Roundcube (installer LFI < 1.4.4) | — |
| CVE-2021-44026 | Roundcube (search SQLi) | — |
| CVE-2023-5631 | Roundcube (SVG XSS) | — |
| CVE-2024-37383 | Roundcube (SVG `animate` XSS) | — |
| CVE-2021-23017 | nginx resolver off-by-one | nginx is a "minor" product (D-009); no template |
| CVE-2023-5798 | WP plugin Assistant (SSRF) | — |

**Distribution of coverage by product family (fact):** WordPress plugins **9/9**,
Apache httpd **2/2**, Joomla **1/1**, Drupal core **4/6**, WordPress core **2/6**,
Roundcube **1/6**, nginx **0/1**. In one line: **the corpus covers the widely-exploited
plugin and web-server CVEs almost completely, and is silent on most core-CMS and webmail
CVEs** — exactly the region this benchmark was built in. All 13 uncovered CVEs are
core-CMS/webmail/nginx except CVE-2023-5798 (a plugin SSRF).

## 4. What the coverage means for a "real scanner baseline" (read before the run note)

### 4.1 A template is not automatically a *detection* template
12 of the 19 templates do something to the target that this project's safety boundary
forbids: execute a command (7600, 7602, 6340, 41773, 42013), upload/write a file (25213,
12641), create or escalate a user (28121, 3460, 28000), reset a credential (32243), or
perform the auth bypass itself (10924). They were **not run**, and the D-044/D-046 rule
turns "no verdict" into `Unknown` — never `Not Applicable`.

That is not a defect of the method; it is a measured property of the tool corpus:
**nuclei's CVE templates are largely exploit-shaped**, so a scanner baseline under a
no-exploitation assessment policy can only speak for 7 of 32 CVEs.

### 4.2 The 7 runnable templates
`CVE-2014-3704`, `CVE-2019-10692`, `CVE-2021-24917`, `CVE-2022-21661`, `CVE-2023-2745`,
`CVE-2023-6553`, `CVE-2023-23752` — all read-only (LFI read, SQL error/read, redirect
observation, config disclosure, reachability probe).

### 4.3 Two known weaknesses visible already at the coverage stage
* **CVE-2023-6553's template has no version check**: it only verifies the readme and the
  `backup-heart.php` reachability, so it can fire on the *patched* build. (In the actual
  run it did not fire, because the heartbeat response body is 21 bytes, not the 0 bytes
  the matcher requires — see the step-3 note.)
* **CVE-2024-28000's template needs a `litespeed_hash` input** the benchmark does not
  supply, i.e. the public template cannot even attempt the escalation from the benchmark's
  evidence set; it is excluded as exploit-shaped regardless.

### 4.4 Possible follow-ups (each needs a new decision, not applied here)
1. **Derived detection-only variants** — e.g. run only the two LFI requests of
   `CVE-2021-41773.yaml` / `CVE-2021-42013.yaml` (drop the `POST …/bin/sh` request). This
   would make 9–11 CVEs scoreable, but it means running a **modified** template, so the
   column would no longer be "the public template as shipped"; the modification must be
   frozen, documented and re-run as its own variant.
2. **Exploit templates on the disposable lab** — out of scope by the agreed boundary
   (they execute code / change credentials), and they would measure exploitation, not
   applicability (level 3, rejected by D-008).

---
**Provenance of this note:** template coverage is derived from the pinned tarball; the
per-template sha256, the classification and the runnability reason for every CVE live in
`experiments/methods/nuclei/template_coverage.json` (regenerable with
`python3 experiments/methods/nuclei/build_template_coverage.py --check`), and the frozen
copies are in `experiments/methods/nuclei/templates/`.
