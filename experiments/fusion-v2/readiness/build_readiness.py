#!/usr/bin/env python3
"""Build the Fusion v2 readiness table rows (READ-ONLY inventory + bounded prep record).

2026-11-03 revision (D-067 + D-068 + notes/fusion-v2-readiness-correction-2026-11-03.md):
  * three independent axes replace the old `evidence_observable` (which conflated
    "CVE needs auth" with "method cannot observe"):  b_observable /
    paths_observable / verdict_capability, derived from the frozen mapping
    (02eede51...) + the live contract (v3 53396058...; its `also_assertions` are unchanged
    from v2 cd7b2ce6..., so the axes do not depend on the contract version).
  * NA-b is decided PER PATH by a blocker, not by "every condition decidable":
    a path is blockable iff at least one of its conditions is decidable AND its
    probe can establish a definite False (`false_when` non-null in the live
    contract, or non-empty `interpret.false_when` prose in the frozen mapping).
    This matches `methods._conclude_level2` (P_i=False when any condition is
    False => NA-b needs every path False). An empty `all_of` is vacuous-True and
    therefore never blockable. `Applicable`/`NA-a` are unchanged.
  * infrastructure (container_running / port_reachable) is separated from
    verification (build_verified / state_verified) after the 2026-11-02T23:39Z reboot.
  * records the bounded prep performed 2026-11-03T00:16-00:35Z (start/toggle/6553/
    13671 fixture) and the cases left pending.

Inputs are workspace artifacts only; live facts come from
readiness/reverify-2026-11-03/ (docker ps, ss, read-only in-container reads).
"""
import json, re, pathlib
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
OUTDIR = pathlib.Path(__file__).resolve().parent
cases = {c["case_id"]: c for c in json.load(open(ROOT / "experiments/methods/data/cases.json"))["cases"]}

ENV_TS = {"labtest": "2026-11-03T00:16:22Z", "walkzz": "2026-11-03T00:16:47Z"}
STATE_TS = "2026-11-03T00:20-00:33Z"
VERIFY_TS = "2026-11-03T00:20:17Z/00:33:00Z"
V12_TS = "2026-10-28T10:40:50Z"

# ---------------------------------------------------------------- mapping ----
IDENT_RE = re.compile(r"^p_(version_observed|product_)")
VERSION_RE = re.compile(r"^p_version_observed$")


def load_mapping():
    txt = (ROOT / "notes/collector-mapping-30cve.md").read_text()
    recs = {}
    for b in re.findall(r"```yaml\n(.*?)\n```", txt, re.S):
        recs.update(yaml.safe_load(b))
    return recs


def load_contract():
    c = json.load(open(ROOT / "experiments/fusion-v2/config/evidence-contracts-live.json"))
    also = {}
    for cid, spec in c["checks"].items():
        for a in spec.get("also_assertions") or []:
            also.setdefault(a, []).append(cid)
    return c, also


def false_able_map(contract, mapping):
    """condition -> True iff a probe for it can establish a definite False.

    Accepted evidence (either one is enough):
      * live contract (v3): ``checks[probe].false_when`` is not null; the same
        response decides ``assertion`` and every ``also_assertions`` entry
        (D-034 R4 "one request, two records").  Example: ``probe_two_fa_route``
        (404 ``rest_no_route``) makes ``p_2fa_enabled`` False; ``probe_rest_root``
        has ``false_when: null`` and cannot.
      * frozen mapping (02eede51...): the probe's ``interpret.false_when`` prose
        is non-empty.  The frozen mapping is not rewritten; its prose is read as
        a second, independent statement of false-ability.

    A condition absent from the map is one-sided (True/Unknown only), so it can
    never block an impact path.  This is a structural capability, not a verdict.
    """
    out = {}
    for spec in (contract.get("checks") or {}).values():
        if spec.get("false_when") is None:
            continue
        for c in [spec.get("assertion")] + list(spec.get("also_assertions") or []):
            if c:
                out[c] = True
    for rec in mapping.values():
        for p in (rec.get("method") or {}).get("probes") or []:
            fw = (p.get("interpret") or {}).get("false_when")
            if isinstance(fw, str) and fw.strip():
                for c in [p.get("maps_to")] + list(p.get("also_maps_to") or []):
                    if c:
                        out[c] = True
    return out


MAPPING = load_mapping()
CONTRACT, ALSO_ASSERTIONS = load_contract()
FALSE_ABLE = false_able_map(CONTRACT, MAPPING)


def axes(cve_id):
    """Return (b_observable, identity_observable, path_details, capability).

    Decidable condition = mapping probe with validation.status == verified AND the
    condition is not `observable: false`.  A live-contract `also_assertions` entry is
    treated as mapping-equivalent evidence: the contract states that the same single
    response yields that condition too (D-034 R4 "one request, two records").

    Blocker condition = decidable AND false-able (`false_able_map`).  Only a blocker
    can make an impact path definitely False, which is what branch-b needs: in
    `methods._conclude_level2` a path is False when *any* condition is False, so
    NA-b requires every path to contain at least one blocker.  Deciding every
    condition is stronger than necessary and was the bug this revision fixes.
    An empty `all_of` is vacuous-True and has no blocker => never blockable.
    """
    rec = MAPPING[cve_id]
    conds = rec["reference"]["conditions"]
    status = {}
    for p in rec["method"]["probes"]:
        s = p["validation"]["status"]
        targets = [p["maps_to"]] + list(p.get("also_maps_to") or [])
        for c in targets:
            if status.get(c) != "verified":
                status[c] = s
    for c in ALSO_ASSERTIONS:  # contract-level shared-response assertions
        if c in conds and status.get(c) != "verified":
            status[c] = "verified"

    def decidable(c):
        return status.get(c) == "verified" and conds[c].get("observable") is not False

    def blocker(c):
        return decidable(c) and FALSE_ABLE.get(c, False)

    b_observable = any(VERSION_RE.match(c) and decidable(c) for c in conds)
    identity_observable = any(IDENT_RE.match(c) and decidable(c) for c in conds)

    paths = []
    for p in rec["reference"].get("paths") or []:
        allc = p.get("all_of") or []
        ok = [c for c in allc if decidable(c)]
        bad = [c for c in allc if c not in ok]
        blockers = [c for c in allc if blocker(c)]
        paths.append({
            "id": p["id"],
            "n_conditions": len(allc),
            "n_decidable": len(ok),
            "undecidable": bad,
            "fully_decidable": len(bad) == 0,
            "vacuous": len(allc) == 0,
            "blockers": blockers,
            "blockable": bool(blockers),
        })
    fully = [p for p in paths if p["fully_decidable"]]
    any_dec = any(p["n_decidable"] > 0 for p in paths)
    if paths and len(fully) == len(paths):
        path_observable = "all"
    elif fully:
        path_observable = "some"
    elif any_dec:
        path_observable = "partial"
    else:
        path_observable = "none"

    caps = []
    if b_observable:
        caps.append("NA-a")
        if fully:
            caps.append("Applicable")
    # NA-b (branch b): identity is enough (no exact version), and every impact
    # path must be blockable by >=1 decidable false-able condition.  An empty
    # path is vacuous-True, hence NOT blockable.
    if identity_observable and paths and all(p["blockable"] for p in paths):
        caps.append("NA-b")
    capability = caps + ["Unknown"] if caps else ["Unknown"]
    ident_conds = {c: status.get(c, "none") for c in conds if IDENT_RE.match(c)}
    ver_conds = {c: status.get(c, "none") for c in conds if VERSION_RE.match(c)}
    return (b_observable, identity_observable, path_observable, paths, capability,
            ident_conds, ver_conds)


# ---------------------------------------------------------------- groups ----
# Common verification block for every case in a group (post-prep, 2026-11-03).
G = {}


def grp(key, **kw):
    G[key] = kw


ST_UP = "up"
RUN_START = "started 2026-11-03T00:26Z"


def base(ctr_running=ST_UP, port=True, build=True, state=True, prep="n/a", prep_note="—"):
    return dict(ctr_running=ctr_running, port=port, build_verified=build,
                state_verified=state, prep_status=prep, prep_note=prep_note)


# --- walkzz: Apache 41773 (started 00:25Z, CGI gate OK, config sha unchanged) ---
grp("ap41773", vm="walkzz", state="up · config verified (2.4.49 default / 2.4.49 weakened / 2.4.51)",
    evidence=f"live docker ps/ss @ {ENV_TS['walkzz']}; post-start curl header 00:25Z; httpd -M gate; registry.md §Table",
    action="observe_server_header (HEAD /) — verified, live-contract v2",
    prep="start 3 container (CGI-gate httpd -M → NO_CGI_MODULE) — đã làm 00:25Z; chưa stop (benchmark cần chạy)",
    equiv="V11/V12 quét khi container start; nay start lại cùng config sha (không đổi byte) ⇒ tương đương",
    env_ready="yes",
    state_detail="header 2.4.49/2.4.49/2.4.51 đọc lại; httpd -M không có cgi; marker chỉ có trên 8083 (weakened)",
    **base(build=True, state=True, prep="done", prep_note="3 container started 00:25:12Z; CGI gate OK; config sha before==after"))
grp("ap42013", vm="labtest", state="up · config verified (2.4.50 weakened / 2.4.51 cùng config weakened)",
    evidence=f"live docker ps/ss @ {ENV_TS['labtest']}; post-start header 00:33Z; httpd -M gate; registry.md",
    action="observe_server_header (HEAD /) — verified, live-contract v2",
    prep="start b1-httpd-2450/2451 — đã làm 00:26Z",
    equiv="V11/V12 quét với 2 container start; nay start lại, config sha đọc lại ⇒ tương đương",
    env_ready="yes",
    state_detail="header 2.4.50/2.4.51 đọc lại; httpd -M không có cgi; marker rq-c1-marker.txt có ở cả 2 (config weakened cả 2)",
    **base(build=True, state=True, prep="done", prep_note="started 00:26Z; CGI gate OK; config sha đọc lại"))

# --- 6340 ---
grp("d6340_reston", vm="labtest", state="up · state_verified rest_on (modules+config đọc lại)",
    evidence=f"drush read 2026-11-03T00:29Z (state-readonly) + live docker ps @ {ENV_TS['labtest']}",
    action="probe_rest_route (GET /node/1?_format=hal_json) pending",
    prep="không (state khớp rest_on)",
    equiv="khớp V12 (rest_on); state đọc lại sau reboot",
    env_ready="yes",
    **base(state=True, prep="n/a", prep_note="rest+hal+basic_auth+serialization enabled; rest.resource.entity.node status=true; field_link present; node1 exists"))
grp("d6340_toggle", vm="labtest", state="up · state_verified (toggle tái lập được, đã restore rest_on)",
    evidence=f"drush toggle 2026-11-03T00:29Z: state ii jsonapi=200/hal=406, state iii jsonapi=404; restore rest_on",
    action="probe_rest_route / probe_jsonapi_route pending",
    prep="drush toggle (ii: uninstall rest + enable jsonapi; iii: uninstall cả hai) → restore rest_on + drush cr — ĐÃ kiểm 00:29Z",
    equiv="V12 toggle tạm 4 state rồi restore rest_on; trạng thái cuối khớp",
    env_ready="yes",
    **base(state=True, prep="done", prep_note="state ii + iii dựng và verify; restore rest_on byte-tương đương (config JSON so khớp); lưu ý request đầu ngay sau drush cr trả 406, request lại 200"))

# --- 10924 ---
grp("wp10924_ready", vm="labtest", state="up · state_verified 2FA ON (rsssl_options sha 1408acbc…)",
    evidence=f"mysqli read 2026-11-03T00:20Z (sha 1408acbc) + live ps @ {ENV_TS['labtest']}",
    action="observe_plugin_asset_version + observe_plugin_readme_version + probe_two_fa_route — verified, live-contract v2",
    prep="không",
    equiv="khớp pilot live §122/§128 (cùng baseline sha)",
    env_ready="yes",
    **base(state=True, prep="n/a", prep_note="rsssl_options 134 B sha 1408acbc; login_protection_enabled=1; plugin 9.1.1.1/9.1.2"))
grp("wp10924_toggle", vm="labtest", state="up · state_verified 2FA ON (baseline sau toggle/restore)",
    evidence=f"toggle OFF→route 404 → restore exact 2026-11-03T00:31Z; đọc lại sha 1408acbc",
    action="probe_two_fa_route (404 rest_no_route) + observe_plugin_readme_version (D-065) — verified",
    prep="snapshot rsssl_options → toggle OFF (mysqli) → verify → restore EXACT — ĐÃ kiểm 00:31Z",
    equiv="khớp §128; route 400 sau restore",
    env_ready="yes",
    **base(state=True, prep="done", prep_note="off sha c6259112…; route 400→404→400; readme 200 khi 2FA off; asset ?ver= bị 2FA gate (0 match)"))

# --- 12625 ---
grp("rc1625", vm="labtest", state="up · build_verified 1.4.3/1.4.4; state default verified",
    evidence=f"RCMAIL_VERSION read 2026-11-03T00:21Z + live ps @ {ENV_TS['labtest']}; registry App-E",
    action="probe_login_page (pending)",
    prep="không",
    equiv="V11 quét 44026/5631/37383; state không đổi",
    env_ready="yes",
    **base(state=True, prep="n/a", prep_note="1.4.3 / 1.4.4; installer absent; plugins=archive,zipdownload; convert absent"))

# --- Drupal core ---
grp("d7_3704", vm="labtest", state="up · build_verified 7.31/7.32; state default verified", evidence=f"version.php + DB module list 2026-11-03T00:21Z",
    action="observe_xgenerator_drupal (verified) + probe_login_form (pending)", prep="không",
    equiv="ngoài V12/V13", env_ready="yes",
    **base(state=True, prep="n/a", prep_note="modules=system,update,user (minimal profile); users=2"))
grp("d8_7600", vm="labtest", state="up · state_verified 8.5.0/8.5.1", evidence=f"core/lib/Drupal.php + config 2026-11-03T00:21Z",
    action="observe_xgenerator_drupal (verified) + probe_register_ajax (pending)", prep="không",
    equiv="V11 quét 7600 (mismatch template, không phải state)", env_ready="yes",
    **base(state=True, prep="n/a", prep_note="standard profile; no field_link; node1 absent (không cần cho case)"))
grp("d7_7602", vm="labtest", state="up · state_verified 7.58/7.59", evidence=f"version + DB module list 2026-11-03T00:21Z",
    action="observe_xgenerator_drupal (pending) + probe_login_form (pending)", prep="không",
    equiv="V11 quét 7602 (thiếu credential); state không đổi", env_ready="yes",
    **base(state=True, prep="n/a", prep_note="modules đầy đủ; users=2; nodes=0"))
grp("d_13671_off", vm="labtest", state="up · state_verified default (chỉ field_image, không có field unsafe-ext)", evidence=f"config read 2026-11-03T00:21Z + fixture test 00:32Z",
    action="observe_xgenerator_drupal (verified) — không có probe cho p_unsafe_ext_file_field", prep="không",
    equiv="ngoài V12; state đọc lại", env_ready="yes",
    **base(state=True, prep="n/a", prep_note="8.9.8/8.9.9: field_image present, field_unsafe_file absent"))
grp("d_13671_on", vm="labtest", state="up · fixture verified tái lập được; state hiện tại = config_off (đã restore)", evidence=f"fixture build+delete 2026-11-03T00:32Z trên b1-d8-898/899",
    action="như config_off", prep="tạo field_unsafe_file (file, allowed 'png php') + form display → verify → xoá — ĐÃ kiểm 00:32Z",
    equiv="ngoài V12; fixture chưa từng tồn tại trước đây (state_unverified → nay verified constructible)",
    env_ready="yes",
    **base(state=True, prep="done", prep_note="field+storage+component present khi áp, absent sau restore; munge 8.9.8=poc.php.png vs 8.9.9=poc.php_.png"))
grp("d_6341", vm="labtest", state="up · state_verified 8.6.12 (register=visitors_admin_approval, user_picture present)", evidence=f"version + config read 2026-11-03T00:33Z",
    action="observe_xgenerator_drupal (verified) + probe_register_form (pending)", prep="không (ngoài N=65, D-068)",
    equiv="ngoài V12; V13 offline", env_ready="yes",
    **base(state=True, prep="n/a", prep_note="state khớp registry App-E"))

# --- b0 WP (started 00:26Z) ---
grp("b0_start", vm="labtest", state="up · build_verified (5.0/5.0.1, 5.7/5.7.1, 5.8.2/5.8.3) + state verified", evidence=f"started 00:26Z; version.php + active_plugins read 00:27Z; b0-db healthy",
    action="xem action từng case", prep="start b0-db + 6 app — đã làm 00:26Z",
    equiv="V11/V12 start tạm rồi stop; nay start lại, state đọc lại ⇒ tương đương", env_ready="yes",
    **base(state=True, prep="done", prep_note="6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng"))
grp("nginx_23017", vm="labtest", state="up · build_verified nginx 1.18.0 (Ubuntu) / dpkg 1.18.0-6ubuntu14.21", evidence=f"nginx -v + dpkg -l 2026-11-03T00:33Z",
    action="observe_server_header (pending; contract live chỉ parse 'Apache/…')", prep="không",
    equiv="không có trong V12; state không đổi", env_ready="yes",
    **base(state=True, prep="n/a", prep_note="header không lộ package revision (R2) — dpkg là ground truth"))
grp("wp1701", vm="labtest", state="up · state_verified 4.7.1/4.7.2", evidence=f"version.php + live pilot §122", action="observe_wp_generator + probe_rest_root (verified)", prep="không",
    equiv="khớp pilot live §122", env_ready="yes",
    **base(state=True, prep="n/a", prep_note="active_plugins rỗng; akismet 3.2"))

# --- b2 plugin pair ---
grp("b2_noop", vm="labtest", state="up · state_verified UM 2.6.6/2.6.7 active", evidence=f"plugin header + active_plugins 2026-11-03T00:20Z",
    action="observe_plugin_readme_version + probe_um_register_form (verified)", prep="không",
    equiv=f"khớp V12 ({V12_TS})", env_ready="yes",
    **base(state=True, prep="n/a", prep_note="active_plugins baseline sha db95efe4… ở cả 2 build"))
grp("b2_activate_unused", vm="labtest", state="up · state_verified plugin inactive (toggle tái lập được)", evidence=f"active_plugins read+toggle 2026-11-03T00:28Z",
    action="observe_plugin_readme_version / probe tương ứng (pending)", prep="activate plugin → verify → restore active_plugins exact — ĐÃ kiểm cho 10692/24917/32243/28000",
    equiv="lệch V12 (V12 bật tạm rồi tắt); nay tắt — toggle đã verify", env_ready="yes",
    **base(state=True, prep="done", prep_note="4 cặp toggle: apply → verify → restore đúng sha baseline"))
grp("b2_readme_pending", vm="labtest", state="up · state_verified WFM 6.0/8.0.6, plugin inactive", evidence=f"plugin header 2026-11-03T00:20Z",
    action="observe_plugin_readme_version (pending) + probe_connector (pending)", prep="không",
    equiv="V11 quét 25213; state plugin không đổi", env_ready="yes",
    **base(state=True, prep="n/a", prep_note="readme 8.0.6 có 'Stable tag: 8.0.5' (lệch header) — ghi nhận"))
grp("b2_28121", vm="labtest", state="up · state_verified WooPayments 5.6.1/5.6.2 active", evidence=f"plugin header 2026-11-03T00:20Z",
    action="observe_plugin_readme_version (pending) + probe_users_route (pending)", prep="không",
    equiv="V11 quét 28121; state không đổi", env_ready="yes",
    **base(state=True, prep="n/a", prep_note="active; woocommerce 7.5.1"))
grp("b2_32243", vm="labtest", state="up · state_verified EA 5.7.1/5.7.2 + Elementor 3.5.6 (inactive → toggle verified)", evidence=f"plugin header + toggle 2026-11-03T00:28Z",
    action="observe_plugin_readme_version + probe_eael_token + probe_users_route (pending)", prep="activate elementor + EA → verify → restore — ĐÃ kiểm 00:28Z",
    equiv="lệch V12 pre-scan (inactive); toggle đã verify", env_ready="yes",
    **base(state=True, prep="done", prep_note="cả 2 build activate được; restore đúng sha"))
grp("b2_28000", vm="labtest", state="up · state_verified LiteSpeed 6.3.0.1/6.4 (inactive → toggle verified)", evidence=f"plugin header + toggle 2026-11-03T00:28Z; litespeed.router.hash read-only",
    action="observe_plugin_readme_version + probe_async_handler (pending); p_crawler_config_on observable:false",
    prep="activate litespeed-cache → verify → restore — ĐÃ kiểm 00:28Z; crawler semantics vẫn C-07 unresolved",
    equiv="lệch V12 (inactive); toggle đã verify", env_ready="yes",
    **base(state=True, prep="done", prep_note="hash option 'litespeed.router.hash' tồn tại sẵn (6 ký tự) ở cả 2 build; không đổi trong đợt này"))

grp("b3_exited", vm="labtest", state="up · build_verified (4.2-src/4.2.1, 6.2/6.2.1)", evidence=f"started 00:26Z; version.php 00:27Z",
    action="xem action từng case", prep="start 4 app (b3-db đang chạy) — đã làm 00:26Z",
    equiv="V11/V12 start tạm rồi stop; nay start lại ⇒ tương đương", env_ready="yes",
    **base(state=True, prep="done", prep_note="4 container up; HTTP 200 cả 4; active_plugins rỗng"))
grp("b2_10692", vm="labtest", state="up · state_verified WPGM 7.11.17/7.11.18 (inactive → toggle verified)", evidence=f"plugin header + toggle 2026-11-03T00:28Z",
    action="observe_plugin_readme_version (pending; 'Stable tag: trunk') + probe_markers_route (pending)",
    prep="activate wp-google-maps → verify → restore — ĐÃ kiểm 00:28Z",
    equiv="lệch V12 (V12 bật tạm); toggle đã verify", env_ready="yes",
    **base(state=True, prep="done", prep_note="readme trunk ở cả 2 build (C-5 vẫn mở)"))
grp("b2_24917", vm="labtest", state="up · state_verified WPS-HL 1.9/1.9.1 (inactive) + whl_page=rqsecret", evidence=f"plugin header + option + toggle 2026-11-03T00:28Z",
    action="observe_plugin_readme_version + probe_secret_login_redirect (verified)", prep="activate + whl_page → verify → restore — ĐÃ kiểm 00:28Z",
    equiv="lệch V12 (bật tạm); toggle đã verify", env_ready="yes",
    **base(state=True, prep="done", prep_note="whl_page=rqsecret sha 4106138a… có sẵn; restore active_plugins đúng sha"))
grp("brepl_5798", vm="labtest", state="up · state_verified Assistant 1.4.3/1.4.4 active", evidence=f"started 00:26Z; plugin header 00:27Z",
    action="probe_home_no_assistant_version (verified) + probe_login_page (needs_control)",
    prep="start brepl-db + 2 app — đã làm 00:26Z", equiv="V11 quét 5798; state tương đương", env_ready="yes",
    **base(state=True, prep="done", prep_note="2 app + brepl-db up; HTTP 200; plugin active cả 2"))

# --- Roundcube b4 ---
grp("rc_b4", vm="labtest", state="up · build_verified (1.4.11/1.4.12/1.5.3/1.5.5/1.5.6/1.5.7); state default", evidence=f"RCMAIL_VERSION read 2026-11-03T00:21Z",
    action="probe_login_page (pending)", prep="không", equiv="V11 quét 44026/5631/37383; state không đổi", env_ready="yes",
    **base(state=True, prep="n/a", prep_note="installer absent; plugins=archive,zipdownload; convert absent"))
grp("rc_12640_off", vm="labtest", state="up · state_verified config-off (không có /installer/)", evidence=f"ls /var/www/html/installer 2026-11-03T00:21Z; preflight D-056",
    action="probe_installer_dir (pending) + probe_login_page (pending)", prep="không", equiv="khớp preflight 2026-10-29", env_ready="yes",
    **base(state=True, prep="n/a", prep_note="1.4.3; installer absent"))
grp("rc_installer", vm="labtest", state="up · EXCLUDED (D-068): config_on không nằm trong cohort/prep", evidence=f"ls + config read 2026-11-03T00:21Z; dossier reverify-2026-11-03/12640-12641-equivalence-dossier.md",
    action="(không chạy — excluded D-068)", prep="EXCLUDED (D-068): GT trên config mô phỏng, pending equivalence; không deploy, không kế thừa nhãn",
    equiv="KHÔNG tương đương: GT lịch sử là config mô phỏng (plugins traversal + planted file); recipe v2 là config lành tính + enable_installer", env_ready="yes",
    **base(state=True, prep="excluded", prep_note="excluded khỏi cohort benchmark (D-068); không nằm trong prep/chạy"))

# --- top-up ---
grp("topup_23752", vm="labtest", state="up · state_verified 4.2.7/4.2.8 + 17 webservices plugin enabled", evidence=f"joomla.xml + jos_extensions 2026-11-03T00:21Z",
    action="observe_joomla_version + probe_config_application_public (Accept */*, D-064) — verified", prep="không",
    equiv="khớp pilot live §123", env_ready="yes",
    **base(state=True, prep="n/a", prep_note="17/17 webservices enabled ở cả 2 build"))
grp("topup_6553_ok", vm="labtest", state="up · state_verified 1.3.8 active (fixed control)", evidence=f"wp-cli + sha backup-heart 2026-11-03T00:31Z",
    action="observe_plugin_readme_version + probe_direct_file_reachable — verified", prep="không",
    equiv="khớp V12 sau restore (1.3.8, sha 31379471…)", env_ready="yes",
    **base(state=True, prep="n/a", prep_note="1.3.8 active, heart sha 31379471…"))
grp("topup_6553_137", vm="labtest", state="up · fixture 1.3.7 verified (active + inactive), đã restore 1.3.8", evidence=f"bb-1.3.7.zip sha bdd399bf… extract/activate 2026-11-03T00:31Z",
    action="observe_plugin_readme_version + probe_direct_file_reachable — verified", prep="extract 1.3.7 (active/inactive) → verify → restore 1.3.8 + activate — ĐÃ kiểm 00:31Z",
    equiv="V12 extract 1.3.7 tạm rồi restore 1.3.8; nay fixture tái lập được", env_ready="yes",
    **base(state=True, prep="done", prep_note="1.3.7 active: ver 1.3.7, heart 8796fcf2…, readme 1.3.7; inactive: files present; restore 1.3.8 exact"))

# ------------------------------------------------------------- row build ----
ROWS = [
    ("CVE-2021-41773__weakened_249", "ap41773", "rq-c1-apache49-lab", 8083, "2.4.49 weakened"),
    ("CVE-2021-41773__default_249", "ap41773", "rq-c1-apache49", 8081, "2.4.49 default"),
    ("CVE-2021-41773__fixed_251", "ap41773", "rq-c1-apache51", 8082, "2.4.51"),
    ("CVE-2021-42013__vuln", "ap42013", "b1-httpd-2450", 8860, "2.4.50 weakened"),
    ("CVE-2021-42013__fixed", "ap42013", "b1-httpd-2451", 8861, "2.4.51 (cùng config weakened)"),
    ("CVE-2019-6340__rest_on_869", "d6340_reston", "pilot-drupal-vuln", 8083, "8.6.9 · rest_on"),
    ("CVE-2019-6340__rest_off_jsonapi_on_869", "d6340_toggle", "pilot-drupal-vuln", 8083, "8.6.9 · rest_off+jsonapi_on"),
    ("CVE-2019-6340__both_off_869", "d6340_toggle", "pilot-drupal-vuln", 8083, "8.6.9 · both_off"),
    ("CVE-2019-6340__rest_on_8610_fixed", "d6340_reston", "pilot-drupal-fixed", 8084, "8.6.10 · rest_on"),
    ("CVE-2024-10924__9_1_1_1_2fa_on", "wp10924_ready", "pilot-wp-vuln", 8081, "RSSSL 9.1.1.1 · 2FA ON"),
    ("CVE-2024-10924__9_1_1_1_2fa_off", "wp10924_toggle", "pilot-wp-vuln", 8081, "RSSSL 9.1.1.1 · 2FA OFF"),
    ("CVE-2024-10924__9_1_2_2fa_on_fixed", "wp10924_ready", "pilot-wp-fixed", 8082, "RSSSL 9.1.2 · 2FA ON"),
    ("CVE-2020-12625__1_4_3", "rc1625", "pilot-roundcube-vuln", 8085, "1.4.3"),
    ("CVE-2020-12625__1_4_4_fixed", "rc1625", "pilot-roundcube-fixed", 8086, "1.4.4"),
    ("CVE-2014-3704__vuln", "d7_3704", "b1-d7-731", 8901, "7.31"),
    ("CVE-2014-3704__fixed", "d7_3704", "b1-d7-732", 8902, "7.32"),
    ("CVE-2015-3440__vuln", "b3_exited", "b3-wp-3440-vuln", 8731, "WP 4.2-src"),
    ("CVE-2015-3440__fixed", "b3_exited", "b3-wp-3440-fixed", 8732, "WP 4.2.1"),
    ("CVE-2017-1001000__vuln", "wp1701", "b3-wp-1701-vuln", 8711, "WP 4.7.1"),
    ("CVE-2017-1001000__fixed", "wp1701", "b3-wp-1701-fixed", 8712, "WP 4.7.2"),
    ("CVE-2018-7600__vuln", "d8_7600", "b1-d8-850", 8903, "8.5.0"),
    ("CVE-2018-7600__fixed", "d8_7600", "b1-d8-851", 8904, "8.5.1"),
    ("CVE-2018-7602__vuln", "d7_7602", "b1-d7-758", 8911, "7.58"),
    ("CVE-2018-7602__fixed", "d7_7602", "b1-d7-759", 8912, "7.59"),
    ("CVE-2019-10692__vuln", "b2_10692", "b2-wp-v", 8830, "WPGM 7.11.17"),
    ("CVE-2019-10692__fixed", "b2_10692", "b2-wp-f", 8831, "WPGM 7.11.18"),
    ("CVE-2019-6341__unresolved", "d_6341", "b1-d8-8612", 8909, "8.6.12"),
    ("CVE-2019-8942__vuln", "b0_start", "b0-wp-8942-vuln", 8111, "WP 5.0"),
    ("CVE-2019-8942__fixed", "b0_start", "b0-wp-8942-fixed", 8112, "WP 5.0.1"),
    ("CVE-2020-12640__config_off", "rc_12640_off", "b4-rc-1443", 8841, "1.4.3 · no installer"),
    ("CVE-2020-12640__config_on_vuln", "rc_installer", "b4-rc-1443", 8841, "1.4.3 · installer on"),
    ("CVE-2020-12640__config_on_fixed", "rc_installer", "b4-rc-1444", 8842, "1.4.4 · installer on"),
    ("CVE-2020-12641__config_off", "rc_12640_off", "b4-rc-1443", 8841, "1.4.3 · no installer/no convert"),
    ("CVE-2020-12641__config_on_vuln", "rc_installer", "b4-rc-1443", 8841, "1.4.3 · installer on"),
    ("CVE-2020-12641__config_on_fixed", "rc_installer", "b4-rc-1444", 8842, "1.4.4 · installer on"),
    ("CVE-2020-13671__config_off", "d_13671_off", "b1-d8-898", 8907, "8.9.8 · default"),
    ("CVE-2020-13671__config_on_vuln", "d_13671_on", "b1-d8-898", 8907, "8.9.8 · unsafe-ext field"),
    ("CVE-2020-13671__config_on_fixed", "d_13671_on", "b1-d8-899", 8908, "8.9.9 · unsafe-ext field"),
    ("CVE-2020-25213__vuln", "b2_readme_pending", "b2-wp-v", 8830, "WFM 6.0"),
    ("CVE-2020-25213__fixed", "b2_readme_pending", "b2-wp-f", 8831, "WFM 8.0.6"),
    ("CVE-2021-23017__backport_na_a", "nginx_23017", "b0-nginx-jammy", 8190, "nginx 1.18.0-6ubuntu14.21"),
    ("CVE-2021-24917__vuln", "b2_24917", "b2-wp-v", 8830, "WPS-HL 1.9"),
    ("CVE-2021-24917__fixed", "b2_24917", "b2-wp-f", 8831, "WPS-HL 1.9.1"),
    ("CVE-2021-29447__vuln", "b0_start", "b0-wp-29447-vuln", 8121, "WP 5.7 · PHP 8.0.3"),
    ("CVE-2021-29447__fixed", "b0_start", "b0-wp-29447-fixed", 8122, "WP 5.7.1 · PHP 8.0.6"),
    ("CVE-2021-44026__vuln", "rc_b4", "b4-rc-1411", 8843, "1.4.11"),
    ("CVE-2021-44026__fixed", "rc_b4", "b4-rc-1412", 8844, "1.4.12"),
    ("CVE-2022-21661__vuln", "b0_start", "b0-wp-21661-vuln", 8131, "WP 5.8.2 + ECS 3.1.3"),
    ("CVE-2022-21661__fixed", "b0_start", "b0-wp-21661-fixed", 8132, "WP 5.8.3 + ECS 3.1.3"),
    ("CVE-2023-2745__vuln", "b3_exited", "b3-wp-2745-vuln", 8721, "WP 6.2"),
    ("CVE-2023-2745__fixed", "b3_exited", "b3-wp-2745-fixed", 8722, "WP 6.2.1"),
    ("CVE-2023-28121__vuln", "b2_28121", "b2-wp-v", 8830, "WooPayments 5.6.1"),
    ("CVE-2023-28121__fixed", "b2_28121", "b2-wp-f", 8831, "WooPayments 5.6.2"),
    ("CVE-2023-32243__vuln", "b2_32243", "b2-wp-v", 8830, "EA 5.7.1 + Elementor 3.5.6"),
    ("CVE-2023-32243__fixed", "b2_32243", "b2-wp-f", 8831, "EA 5.7.2 + Elementor 3.5.6"),
    ("CVE-2023-3460__vuln", "b2_noop", "b2-wp-v", 8830, "UM 2.6.6"),
    ("CVE-2023-3460__fixed", "b2_noop", "b2-wp-f", 8831, "UM 2.6.7"),
    ("CVE-2023-5631__vuln", "rc_b4", "b4-rc-1411", 8843, "1.4.11"),
    ("CVE-2023-5631__fixed", "rc_b4", "b4-rc-155", 8846, "1.5.5"),
    ("CVE-2023-5798__vuln", "brepl_5798", "brepl-wp-vuln", 8611, "Assistant 1.4.3"),
    ("CVE-2023-5798__fixed", "brepl_5798", "brepl-wp-fixed", 8612, "Assistant 1.4.4"),
    ("CVE-2024-28000__vuln", "b2_28000", "b2-wp-v", 8830, "LiteSpeed 6.3.0.1"),
    ("CVE-2024-28000__fixed", "b2_28000", "b2-wp-f", 8831, "LiteSpeed 6.4"),
    ("CVE-2024-37383__vuln", "rc_b4", "b4-rc-156", 8847, "1.5.6"),
    ("CVE-2024-37383__fixed", "rc_b4", "b4-rc-157", 8848, "1.5.7"),
    ("CVE-2023-23752__4_2_7_default", "topup_23752", "topup-jl427", 8920, "Joomla 4.2.7"),
    ("CVE-2023-23752__4_2_8_default_fixed", "topup_23752", "topup-jl428", 8921, "Joomla 4.2.8"),
    ("CVE-2023-6553__1_3_7_active", "topup_6553_137", "topup-wp", 8930, "Backup-Migration 1.3.7 active"),
    ("CVE-2023-6553__1_3_7_inactive", "topup_6553_137", "topup-wp", 8930, "1.3.7 inactive (files present)"),
    ("CVE-2023-6553__1_3_8_active_fixed", "topup_6553_ok", "topup-wp", 8930, "1.3.8 active"),
]

B0_SPEC = {
    "CVE-2015-3440__vuln": ("observe_wp_generator (verified) + probe_comment_form (pending); p_content_column_is_text_64k observable:false"),
    "CVE-2015-3440__fixed": ("observe_wp_generator (verified) + probe_comment_form (pending); p_content_column_is_text_64k observable:false"),
    "CVE-2019-8942__vuln": ("observe_wp_generator (verified) + probe_login_page (needs_control); p_upload_capable_author không có probe"),
    "CVE-2019-8942__fixed": ("observe_wp_generator (verified) + probe_login_page (needs_control); p_upload_capable_author không có probe"),
    "CVE-2021-29447__vuln": ("observe_wp_generator + observe_php_version (verified) + probe_login_page (needs_control)"),
    "CVE-2021-29447__fixed": ("observe_wp_generator + observe_php_version (verified) + probe_login_page (needs_control)"),
    "CVE-2022-21661__vuln": ("observe_wp_generator + observe_fixture_asset_version + probe_fixture_route (cả 3 verified)"),
    "CVE-2022-21661__fixed": ("observe_wp_generator + observe_fixture_asset_version + probe_fixture_route (cả 3 verified)"),
    "CVE-2023-2745__vuln": ("observe_wp_generator (verified); p_crafted_mo_present observable:false"),
    "CVE-2023-2745__fixed": ("observe_wp_generator (verified); p_crafted_mo_present observable:false"),
    "CVE-2019-10692__vuln": ("observe_plugin_readme_version (pending; readme 'Stable tag: trunk') + probe_markers_route (pending)"),
    "CVE-2019-10692__fixed": ("observe_plugin_readme_version (pending; readme 'Stable tag: trunk') + probe_markers_route (pending)"),
    "CVE-2021-24917__vuln": ("observe_plugin_readme_version (verified) + probe_secret_login_redirect (verified, D-042)"),
    "CVE-2021-24917__fixed": ("observe_plugin_readme_version (verified) + probe_secret_login_redirect (verified)"),
}

GT = {"Applicable": "A", "Not Applicable": "NA", "Unresolved": "UNRES"}

rows = []
for cid, g, ctr, port, build in ROWS:
    if cid not in cases:
        raise SystemExit(f"unknown case {cid}")
    c = cases[cid]
    gt = GT[c["ground_truth_label"]]
    if c.get("label_branch") == "a":
        gt = "NA-a"
    elif c.get("label_branch") == "b":
        gt = "NA-b"
    gd = dict(G[g])
    action = gd["action"]
    if cid in B0_SPEC:
        action = B0_SPEC[cid]
    if cid == "CVE-2024-10924__9_1_2_2fa_on_fixed":
        action = "observe_plugin_asset_version (GET /wp-login.php) — verified, live-contract v2"
    b_obs, id_obs, path_obs, paths, caps, ident_c, ver_c = axes(c["cve_id"])
    rows.append({
        "case_id": cid,
        "cve_id": c["cve_id"],
        "gt": gt,
        "deployment": f"{gd['vm']} · {ctr}:{port}",
        "vm": gd["vm"],
        "container": ctr,
        "port": port,
        "build": build,
        "container_running": gd["ctr_running"],
        "port_reachable": gd["port"],
        "build_verified": gd["build_verified"],
        "state_verified": gd["state_verified"],
        "state_verified_at_utc": VERIFY_TS,
        "state_note": (gd.get("state_detail") or gd["prep_note"]) if gd["state_verified"] else "state_unverified",
        "state": gd["state"],
        "actor": c["access_model"],
        "evidence": gd["evidence"],
        "action_contract": action,
        "prep_restore": gd["prep"],
        "prep_status": gd["prep_status"],
        "prep_note": gd["prep_note"],
        "equiv_v12_v13": gd["equiv"],
        "env_ready": gd["env_ready"],
        "b_observable": b_obs,
        "identity_observable": id_obs,
        "identity_conditions": ident_c,
        "version_conditions": ver_c,
        "path_observable": path_obs,
        "paths": paths,
        "verdict_capability": caps,
        "readiness": gd.get("readiness", "ready" if gd["env_ready"] == "yes" and gd["state_verified"] else "needs-prep"),
    })

# Cases whose DECLARED case state is not the state currently running (fixture was
# rebuilt+verified, then restored to baseline). `state_verified` = "current live state
# equals the declared case state, read back in-container"; the toggle/fixture
# reproducibility is recorded separately in prep_status/prep_note.
DECLARED_STATE_NOT_CURRENT = {
    "CVE-2019-6340__rest_off_jsonapi_on_869": "state ii dựng+verify 00:29Z rồi restore rest_on",
    "CVE-2019-6340__both_off_869": "state iii dựng+verify 00:29Z rồi restore rest_on",
    "CVE-2024-10924__9_1_1_1_2fa_off": "2FA OFF dựng+verify 00:31Z rồi restore 2FA ON",
    "CVE-2019-10692__vuln": "plugin inactive hiện tại; activate đã verify 00:28Z rồi restore",
    "CVE-2019-10692__fixed": "plugin inactive hiện tại; activate đã verify 00:28Z rồi restore",
    "CVE-2021-24917__vuln": "plugin inactive hiện tại; activate đã verify 00:28Z rồi restore",
    "CVE-2021-24917__fixed": "plugin inactive hiện tại; activate đã verify 00:28Z rồi restore",
    "CVE-2023-32243__vuln": "plugin inactive hiện tại; activate đã verify 00:28Z rồi restore",
    "CVE-2023-32243__fixed": "plugin inactive hiện tại; activate đã verify 00:28Z rồi restore",
    "CVE-2024-28000__vuln": "plugin inactive hiện tại; activate đã verify 00:28Z rồi restore",
    "CVE-2024-28000__fixed": "plugin inactive hiện tại; activate đã verify 00:28Z rồi restore",
    "CVE-2020-13671__config_on_vuln": "field unsafe-ext dựng+verify 00:32Z rồi xoá (state hiện tại = config_off)",
    "CVE-2020-13671__config_on_fixed": "field unsafe-ext dựng+verify 00:32Z rồi xoá (state hiện tại = config_off)",
    "CVE-2023-6553__1_3_7_active": "1.3.7 dựng+verify 00:31Z rồi restore 1.3.8 (fixed control)",
    "CVE-2023-6553__1_3_7_inactive": "1.3.7 dựng+verify 00:31Z rồi restore 1.3.8 (fixed control)",
    "CVE-2020-12640__config_on_vuln": "installer chưa deploy (pending equivalence, D-057/D-058/D-060)",
    "CVE-2020-12640__config_on_fixed": "installer chưa deploy (pending equivalence, D-057/D-058/D-060)",
    "CVE-2020-12641__config_on_vuln": "installer chưa deploy (pending equivalence, D-057/D-058/D-060)",
    "CVE-2020-12641__config_on_fixed": "installer chưa deploy (pending equivalence, D-057/D-058/D-060)",
}
for r in rows:
    if r["case_id"] in DECLARED_STATE_NOT_CURRENT:
        r["state_verified"] = False
        r["state_note"] = DECLARED_STATE_NOT_CURRENT[r["case_id"]]

# readiness classification (env/state/prep driven only; no verdict claim)
for r in rows:
    if r["prep_status"] == "excluded":
        r["readiness"] = "excluded"
    elif r["prep_status"] == "pending":
        r["readiness"] = "needs-repair"
    elif r["container_running"] != "up":
        r["readiness"] = "needs-start"
    elif not r["state_verified"]:
        r["readiness"] = "needs-verify"
    else:
        r["readiness"] = "ready"

# cases whose current live state is not the declared case state (fixture must be rebuilt
# at benchmark time even though the toggle/fixture is verified as reproducible)
MISMATCH = {
    "CVE-2019-6340__rest_off_jsonapi_on_869", "CVE-2019-6340__both_off_869",
    "CVE-2024-10924__9_1_1_1_2fa_off",
    "CVE-2019-10692__vuln", "CVE-2019-10692__fixed",
    "CVE-2021-24917__vuln", "CVE-2021-24917__fixed",
    "CVE-2023-32243__vuln", "CVE-2023-32243__fixed",
    "CVE-2024-28000__vuln", "CVE-2024-28000__fixed",
    "CVE-2020-13671__config_on_vuln", "CVE-2020-13671__config_on_fixed",
    "CVE-2023-6553__1_3_7_active", "CVE-2023-6553__1_3_7_inactive",
}
for r in rows:
    if r["case_id"] in MISMATCH and r["prep_status"] == "done":
        r["readiness"] = "needs-toggle"

from collections import Counter

summary = {
    "n_rows": len(rows),
    "gt": dict(Counter(r["gt"] for r in rows)),
    "container_running": dict(Counter(r["container_running"] for r in rows)),
    "port_reachable": dict(Counter(str(r["port_reachable"]).lower() for r in rows)),
    "build_verified": dict(Counter(str(r["build_verified"]).lower() for r in rows)),
    "state_verified": dict(Counter(str(r["state_verified"]).lower() for r in rows)),
    "prep_status": dict(Counter(r["prep_status"] for r in rows)),
    "env_ready": dict(Counter(r["env_ready"] for r in rows)),
    "b_observable": dict(Counter(str(r["b_observable"]).lower() for r in rows)),
    "identity_observable": dict(Counter(str(r["identity_observable"]).lower() for r in rows)),
    "path_observable": dict(Counter(r["path_observable"] for r in rows)),
    "verdict_capability": dict(Counter("|".join(r["verdict_capability"]) for r in rows)),
    "na_b_capable": dict(Counter(
        "yes" if "NA-b" in r["verdict_capability"] else "no" for r in rows)),
    "determinate_possible": dict(Counter(
        "yes" if any(v != "Unknown" for v in r["verdict_capability"]) else "no" for r in rows)),
    "readiness": dict(Counter(r["readiness"] for r in rows)),
    "vm": dict(Counter(r["vm"] for r in rows)),
}

doc = {
    "artifact": "fusion-v2 readiness inventory (READ-ONLY + bounded prep record)",
    "revision": "2026-11-03 (D-067 + D-068): three observation axes replace evidence_observable; "
                "container_running/port reachable split from build/state verification; "
                "NA-b decided per path by a decidable, false-able blocker",
    "generated_at_utc": "2026-11-03T00:36:00Z",
    "live_verification": {"labtest": ENV_TS["labtest"], "walkzz": ENV_TS["walkzz"],
                          "in_container_state_reads": STATE_TS,
                          "post_prep_inventory": "2026-11-03T00:35Z"},
    "scope": "70 inventory cases (32 CVE ids). D-068 benchmark cohort = 66 cases, N=65 scored "
             "(4 Roundcube config_on excluded: pending equivalence; CVE-2019-6341 Unresolved). "
             "This inventory keeps all 70 rows so infrastructure/state stays visible.",
    "not_done": "no CLI/scanner/benchmark run; no contract or mapping change; 4 Roundcube config_on EXCLUDED from cohort/prep (D-068, pending equivalence — not deployed, not scored)",
    "anchors": {
        "mapping_sha256": "02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3",
        "cases_sha256": "504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f",
        "spec_D055_sha256": "de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540",
        "live_contracts": "fusion-v2/evidence-contracts-live-3 (53396058, D-067); also_assertions identical to v2 cd7b2ce6",
    },
    "axis_definitions": {
        "b_observable": "a probe with validation.status=verified maps to p_version_observed (E5 exact version token) and is not observable:false",
        "identity_observable": "same, for any identity condition matching ^p_(version_observed|product_)",
        "path_observable": "per path.all_of: decidable = verified probe + not observable:false; all|some|partial|none",
        "blocker": "condition c is a blocker iff c is decidable AND its probe can establish a definite False: "
                   "live-contract checks[probe].false_when is non-null (assertion + also_assertions) OR the frozen "
                   "mapping probe's interpret.false_when prose is non-empty. A one-sided probe (false_when null/empty) "
                   "can never block. An empty all_of has no blocker and is therefore not blockable.",
        "verdict_capability": "NA-a if b_observable; Applicable if b_observable and a path is fully decidable "
                              "(every condition decidable); NA-b if identity_observable and every impact path has "
                              ">=1 blocker (the path can be shown False; exact version not required); Unknown added as "
                              "the abstention outcome",
        "note": "capability is a structural possibility set, NOT a prediction and NOT a measurement",
    },
    "summary": summary,
    "na_b_case_ids": sorted(r["case_id"] for r in rows if "NA-b" in r["verdict_capability"]),
    "rows": rows,
}
(OUTDIR / "readiness.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n")
print("rows", len(rows))
for k, v in summary.items():
    if k != "n_rows":
        print(k, v)
