"""D-097 offline fixtures: a synthetic observation packet + typed control sets.

**These are test doubles, not collected evidence.**  Every byte here is written by
the test, in a temporary directory, and is labelled ``packet_kind: test-fixture`` /
``kind: synthetic`` (or, where a test exercises the *trusted* attestation path, an
explicitly declared ``kind: capture`` **test double** whose ``provenance`` says so).
Nothing in this module is a measurement, a collected capture or a public source.

Why the fixtures exist at all (D-097 §2/§4):

* ``collect_sources`` now requires a **verified observation surface** for a typed
  goal; the real stored packets for these CVEs do not document one, so the branch
  correctly stays ``pending`` and a test that exercises the generation mechanism has
  to supply its own packet;
* the claim-type oracle requires **typed controls** (affected+fixed for a version
  claim, wrong-product for identity, positive/negative for state, witness+decoy for
  an effect), each pinned by sha256 and bound to the candidate's effective request.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

VULN_VERSION = "4.7.1"
FIXED_VERSION = "4.7.2"
PRODUCT_TOKEN = "wordpress"

_ADVISORY_HTML = """\
<html><body>
<h1>WordPress 4.7.2 security release</h1>
<p>WordPress 4.7.2 fixes a content injection issue in the REST API.</p>
<p>The product publishes its build on every page through a generator tag:
the HTML head carries <code>meta name="generator" content="WordPress &lt;version&gt;"</code>
so a read-only <code>GET /</code> names the running version.</p>
<p>Affected branches are 4.7.0 through 4.7.1; 4.7.2 is the fixed release.</p>
</body></html>
"""

_NVD = {
    "vulnerabilities": [{
        "cve": {
            "id": "CVE-2017-1001000",
            "descriptions": [{
                "lang": "en",
                "value": ("The register_routes function in the REST API in WordPress 4.7.x "
                          "before 4.7.2 does not require an integer identifier, which allows "
                          "remote attackers to modify arbitrary pages."),
            }],
            "configurations": [{
                "nodes": [{
                    "cpeMatch": [{
                        "criteria": "cpe:2.3:a:wordpress:wordpress:4.7:*:*:*:*:*:*:*",
                        "vulnerable": True,
                        "versionStartIncluding": "4.7",
                        "versionEndExcluding": "4.7.2",
                    }],
                }],
            }],
        },
    }],
}

_CPE = {
    "cpe_match": [
        {"cpeName": "cpe:2.3:a:wordpress:wordpress:4.7:*:*:*:*:*:*:*",
         "vulnerable": True, "versionStartIncluding": "4.7", "versionEndExcluding": "4.7.2"},
        {"cpeName": "cpe:2.3:a:wordpress:wordpress:4.7.2:*:*:*:*:*:*:*",
         "vulnerable": False},
    ],
}

_SURFACES = {
    "schema": "fusion-v2/observation-surfaces-1",
    "cve_id": "CVE-2017-1001000",
    "packet_kind": "test-fixture",
    "note": ("SYNTHETIC test packet written by tests/d097_support.py; it documents the "
             "surface shape, not a collected observation"),
    "surfaces": [
        {
            "surface_id": "product_generator_meta",
            "goal_kinds": ["component_version", "identity"],
            "method": "GET",
            "path": "/",
            "response_signal": 'meta name="generator" content="<product> <version>"',
            "access_model": "unauth",
            "request_class": "read_only",
            "evidence": [
                {"role": "endpoint", "artifact": "REPLACED",
                 "quote": "read-only <code>GET /</code>"},
                {"role": "response_signal", "artifact": "REPLACED",
                 "quote": 'meta name="generator" content="WordPress &lt;version&gt;"'},
            ],
        },
    ],
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_packet(root: Path, *, cve_id: str = "CVE-2017-1001000") -> dict:
    """Write one synthetic source packet (+ observation surfaces) under ``root``.

    Returns ``{root, directory, artifacts, surfaces_path, cve_id}``.  The packet has
    the same shape ``collect_sources`` reads (``advisory.html`` / ``nvd.json`` /
    ``cpe.json``) plus the ``observation-surfaces.json`` sidecar whose evidence
    quotes are verbatim substrings of ``advisory.html``.
    """
    root = Path(root)
    directory = root / cve_id
    directory.mkdir(parents=True, exist_ok=True)
    advisory = directory / "advisory.html"
    advisory.write_text(_ADVISORY_HTML.replace("CVE-2017-1001000", cve_id), encoding="utf-8")
    (directory / "nvd.json").write_text(json.dumps(_NVD, indent=1), encoding="utf-8")
    (directory / "cpe.json").write_text(json.dumps(_CPE, indent=1), encoding="utf-8")
    surfaces = json.loads(json.dumps(_SURFACES))
    surfaces["cve_id"] = cve_id
    for entry in surfaces["surfaces"]:
        for evidence in entry["evidence"]:
            evidence["artifact"] = str(advisory)
    surfaces_path = directory / "observation-surfaces.json"
    surfaces_path.write_text(json.dumps(surfaces, indent=1), encoding="utf-8")
    return {
        "root": root,
        "directory": directory,
        "advisory": advisory,
        "surfaces_path": surfaces_path,
        "artifact_rel": _repo_relative(advisory),
        "cve_id": cve_id,
    }


def _repo_relative(path: Path) -> str:
    fusion = Path(__file__).resolve().parents[1]
    repo = fusion.parents[1]
    try:
        return str(Path(path).resolve().relative_to(Path(repo).resolve()))
    except ValueError:
        return str(path)


def capture(path: Path, body: str, *, status: int = 200,
            headers=("Content-Type: text/html",)) -> dict:
    """Write one raw HTTP capture and return its pinned descriptor."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = f"HTTP/1.1 {status} OK\n" + "\n".join(headers) + "\n\n" + body
    data = text.encode("utf-8")
    path.write_bytes(data)
    return {"path": str(path), "sha256": sha256_bytes(data), "bytes": len(data)}


_PRODUCT_BODY = ('<html><head><meta name="generator" content="{product} {version}">'
                 '</head><body>blog</body></html>')


def write_controls(root: Path, *, cve_id: str = "CVE-2017-1001000",
                   claim_kind: str = "version", kind: str = "synthetic",
                   request: dict = None, product: str = "WordPress",
                   decoy_product: str = "Drupal") -> dict:
    """Write a typed control set (D-097 §4 shape) and return it.

    ``kind`` is the declared provenance of each capture: ``synthetic`` (a
    hand-written regression fixture) or ``capture`` (a *declared* capture; the test
    double path is used only where a test exercises the trusted-attestation flow,
    and its provenance block says ``test_double: true``).
    """
    root = Path(root) / "controls"
    root.mkdir(parents=True, exist_ok=True)
    request = request if isinstance(request, dict) else {"method": "GET", "path": "/",
                                                         "query": "", "headers": [], "body": None}
    controls = {}
    if claim_kind == "version":
        controls["affected"] = dict(
            capture(root / f"{cve_id}__affected.txt",
                    _PRODUCT_BODY.format(version=VULN_VERSION, product=product)),
            expect_version=VULN_VERSION,
        )
        controls["fixed"] = dict(
            capture(root / f"{cve_id}__fixed.txt",
                    _PRODUCT_BODY.format(version=FIXED_VERSION, product=product)),
            expect_version=FIXED_VERSION,
        )
    elif claim_kind == "identity":
        controls["positive"] = capture(
            root / f"{cve_id}__positive.txt",
            f'<html><head><meta name="generator" content="{product} 4.7.1">'
            '</head><body>blog</body></html>')
        controls["wrong_product"] = capture(
            root / f"{cve_id}__wrong_product.txt",
            f'<html><head><meta name="generator" content="{decoy_product} 8.8.0">'
            '</head><body>other site</body></html>')
    elif claim_kind == "state":
        controls["positive"] = capture(
            root / f"{cve_id}__state_positive.txt",
            f'<html><body><div id="comments-open">{product} comment form</div></body></html>')
        controls["negative"] = capture(
            root / f"{cve_id}__state_negative.txt",
            '<html><body><p>Comments are closed.</p></body></html>')
    else:  # impact
        controls["positive"] = capture(
            root / f"{cve_id}__effect_witness.txt",
            f"<html><body>{product} post_content changed: rq-c1 marker 1</body></html>")
        controls["decoy"] = capture(
            root / f"{cve_id}__decoy.txt",
            "<html><body>403 Forbidden: login required</body></html>", status=403)
    for name, control in controls.items():
        control["kind"] = kind
        control["request"] = dict(request)
        control["provenance"] = {
            "collected_from": "tests/d097_support.py synthetic fixture",
            "collected_at_utc": "2026-11-18T00:00:00Z",
            "independent_expected": (
                "the expected value is written by the test before the candidate exists"
            ),
            "test_double": kind != "capture",
        }
        control["completeness"] = {"status_line": True, "headers": True, "body": True,
                                  "truncated": False}
    return {
        "schema": "fusion-v2/draft-control-set-1",
        "cve_id": cve_id,
        "claim_kind": claim_kind,
        "packet_kind": "test-fixture",
        "controls": controls,
    }


def write_control_registry(directory: Path, control_set: dict) -> Path:
    """Write ``<CVE>.json`` into a trusted-validator registry directory."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{str(control_set['cve_id']).upper()}.json"
    path.write_text(json.dumps(control_set, indent=1), encoding="utf-8")
    return path
