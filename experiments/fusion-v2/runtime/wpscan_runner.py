"""WPScan runner interface + offline fixture runner (demo spec §2, 2026-11-06).

Three responsibilities, all offline by default:

* :func:`demo_enabled` — the demo/tool flag.  **Default OFF**: with
  ``FUSION_V2_ENABLE_DEMO`` unset/0 the runtime loads no ``wpscan_*`` check and
  the dependency/contract overlays are not merged (the frozen defaults are
  reproduced exactly).
* :class:`FixtureWpscanRunner` — replays a **simulated** WPScan JSON document
  stored under ``experiments/fusion-v2/fixtures/wpscan-24917/``.  No captured
  WPScan output exists yet, so every fixture is labelled as such in the finding,
  in the redacted excerpt and in the run report.  It is a demo fixture, never a
  measurement.
* :class:`SubprocessWpscanRunner` — the real runner, **prepared and never
  executed here** (task scope: build + offline test only).  It builds the pinned
  argv, enforces the loopback / passive / no-API-token / no-``--enumerate``
  policy, isolates the child environment (proxy variables removed, private
  ``HOME``) and verifies the local binary version before it runs.

The runner returns *records*; it never interprets a signal (no predicate value,
no B, no label).  Version absence is ``plugin_version=None`` -> ``Unknown``, never
"not affected".
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from runtime.nuclei_runner import (
    NucleiPolicyError,
    _parse_loopback_target,
    _safe_slug,
    redact_fixture_text,
)
from runtime.policy import origin_of
from runtime.raw_manifest import RawManifest

__all__ = [
    "DEMO_FLAG_ENV",
    "demo_enabled",
    "WPSCAN_CHECK_PREFIX",
    "WPSCAN_BINARY",
    "WPSCAN_VERSION_PIN",
    "PLUGIN_SLUG",
    "FIXTURES_DIR",
    "REQUIRED_FLAGS",
    "FORBIDDEN_FLAGS",
    "WpscanRunnerError",
    "WpscanPolicyError",
    "build_argv",
    "check_argv_policy",
    "parse_wpscan_json",
    "render_excerpt",
    "FixtureWpscanRunner",
    "SubprocessWpscanRunner",
    "parse_version_output",
]

# --------------------------------------------------------------------------- #
# Feature flag (demo spec §0/§1)
# --------------------------------------------------------------------------- #
DEMO_FLAG_ENV = "FUSION_V2_ENABLE_DEMO"
_TRUE_VALUES = ("1", "true", "yes", "on")


def demo_enabled(environ=None) -> bool:
    """Is the demo tool integration enabled?  **Default OFF**."""
    env = os.environ if environ is None else environ
    value = env.get(DEMO_FLAG_ENV, "")
    return str(value).strip().lower() in _TRUE_VALUES


# --------------------------------------------------------------------------- #
# Pins
# --------------------------------------------------------------------------- #
REPO = Path(__file__).resolve().parents[3]
WPSCAN_CHECK_PREFIX = "wpscan_"
#: local binary confirmed with ``wpscan --help`` / ``wpscan --version`` (3.8.28).
#: The lab VM must re-check its own version at preflight (DEMO-24917.md).
WPSCAN_BINARY = Path("/usr/bin/wpscan")
WPSCAN_VERSION_PIN = "3.8.28"
PLUGIN_SLUG = "wps-hide-login"
FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "wpscan-24917"
FIXTURE_MARKER = "__fixture__"

#: option block pinned by the demo spec §2 (order matters for the policy test)
REQUIRED_FLAGS = ("--no-banner", "--no-update", "--stealthy", "--disable-tls-checks")
FORBIDDEN_FLAGS = (
    "--api-token",          # no API token: passive detection only
    "--enumerate", "-e",    # no enumeration
    "--update",
    "--force",              # never bypass the WordPress check
    "--proxy", "--proxy-auth", "--http-auth", "--cookie-string", "--cookie-jar",
    "--passwords", "-P", "--usernames", "-U", "--password-attack",
)
#: flags that consume the next token (used to reject stray positionals)
VALUED_FLAGS = {
    "--url", "--output", "-o", "--format", "-f", "--plugins-detection",
    "--detection-mode", "--plugins-version-detection", "--max-threads", "-t",
    "--request-timeout", "--connect-timeout", "--throttle", "--user-agent", "--ua",
    "--wp-content-dir", "--wp-plugins-dir", "--login-uri", "--exclude-usernames",
    "--exclude-content-based",
}


class WpscanRunnerError(RuntimeError):
    """The runner could not produce an observation (never a negative result)."""


class WpscanPolicyError(WpscanRunnerError):
    """An argv violates the runner policy (target/passive/no-enumeration rules)."""


# --------------------------------------------------------------------------- #
# argv + policy
# --------------------------------------------------------------------------- #
def build_argv(
    *,
    binary: Path,
    target_url: str,
    output_path: Path,
    plugins_detection: str = "passive",
) -> List[str]:
    """The pinned argv (demo spec §2).

    ``wpscan --url <loopback> --no-banner --no-update --stealthy
    --plugins-detection passive --disable-tls-checks --format json --output <json>``

    ``--stealthy`` = ``--random-user-agent --detection-mode passive
    --plugins-version-detection passive`` (wpscan --help).  No ``--api-token``, no
    ``--enumerate``, no aggressive detection.
    """
    return [
        str(binary),
        "--url", str(target_url),
        "--no-banner",
        "--no-update",
        "--stealthy",
        "--plugins-detection", str(plugins_detection),
        "--disable-tls-checks",
        "--format", "json",
        "--output", str(output_path),
    ]


def _flag_values(argv: Sequence[str], flag: str) -> List[str]:
    out = []
    for index, item in enumerate(argv[:-1]):
        if item == flag:
            out.append(argv[index + 1])
    return out


def check_argv_policy(argv: Sequence[str], *, allowed_origin: Optional[str] = None) -> dict:
    """Enforce the WPScan runner policy on a built argv; raise :class:`WpscanPolicyError`.

    Rules:

    * exactly one ``--url``; parsed with :func:`runtime.nuclei_runner._parse_loopback_target`
      (userinfo/ambiguous URLs rejected, scheme/host/port must be the loopback lab
      origin, ``allowed_origin`` when the caller pins one);
    * the passive option block is mandatory and ``--plugins-detection`` may only be
      ``passive`` (also for ``--detection-mode`` / ``--plugins-version-detection``);
    * ``--api-token``, ``--enumerate``/``-e`` and the credential/attack options are
      rejected;
    * exactly one ``--output`` and ``--format json`` (machine-readable evidence);
    * no stray positional argument.
    """
    argv = [str(item) for item in (argv or [])]
    if not argv:
        raise WpscanPolicyError("empty argv")

    lowered = [item.lower() for item in argv]
    for flag in FORBIDDEN_FLAGS:
        if flag in lowered:
            raise WpscanPolicyError(
                f"{flag} is not allowed: the demo runs WPScan in passive detection mode "
                "without an API token and without enumeration"
            )
    for item in argv:
        if item.startswith("--api-token=") or item.startswith("--enumerate=") \
                or item.startswith("-e=") or item.startswith("--update=") \
                or item.startswith("--proxy=") or item.startswith("--proxy-auth="):
            raise WpscanPolicyError(
                f"{item.split('=', 1)[0]} is not allowed: the demo runs WPScan in passive "
                "detection mode without an API token and without enumeration"
            )

    for flag in REQUIRED_FLAGS:
        if flag not in argv:
            raise WpscanPolicyError(f"required flag {flag} is missing from the WPScan argv")
    if "json" not in _flag_values(argv, "--format") + _flag_values(argv, "-f"):
        raise WpscanPolicyError("--format json is required (machine-readable evidence)")
    outputs = _flag_values(argv, "--output") + _flag_values(argv, "-o")
    if len(outputs) != 1:
        raise WpscanPolicyError("exactly one --output <json> is required")

    modes = {
        "--plugins-detection": _flag_values(argv, "--plugins-detection"),
        "--detection-mode": _flag_values(argv, "--detection-mode"),
        "--plugins-version-detection": _flag_values(argv, "--plugins-version-detection"),
    }
    if modes["--plugins-detection"] != ["passive"]:
        raise WpscanPolicyError("--plugins-detection must be 'passive' exactly once")
    for flag in ("--detection-mode", "--plugins-version-detection"):
        for value in modes[flag]:
            if value != "passive":
                raise WpscanPolicyError(f"{flag} {value!r} is not allowed; only 'passive'")

    targets = _flag_values(argv, "--url")
    if len(targets) != 1:
        raise WpscanPolicyError("exactly one --url target is required")
    try:
        parsed_target = _parse_loopback_target(targets[0], allowed_origin=allowed_origin)
    except NucleiPolicyError as exc:
        # the shared loopback policy is reused; re-raise under this runner's type
        raise WpscanPolicyError(str(exc)) from exc

    for index, item in enumerate(argv):
        if index == 0:
            continue                     # binary path
        if item.startswith("-"):
            continue
        previous = argv[index - 1]
        if previous not in VALUED_FLAGS:
            raise WpscanPolicyError(f"stray argument {item!r} in the WPScan argv")

    return {
        "ok": True,
        "target": targets[0],
        "target_origin": parsed_target["origin"],
        "allowed_origin": origin_of(allowed_origin) if allowed_origin is not None else None,
        "loopback": True,
        "passive_only": True,
        "api_token": False,
        "enumerate": False,
        "output": outputs[0],
        "required_flags": list(REQUIRED_FLAGS),
    }


# --------------------------------------------------------------------------- #
# JSON parsing
# --------------------------------------------------------------------------- #
def parse_wpscan_json(document, *, plugin_slug: str = PLUGIN_SLUG) -> dict:
    """Parse a WPScan ``--format json`` document (never fabricates a version).

    Only the **detected** plugin version (``plugins[slug].version.number``) is
    read.  ``latest_version`` is the WPScan database value, not an observation of
    the target, so it is never used as the observed version.
    """
    if not isinstance(document, dict):
        raise WpscanRunnerError("WPScan output is not a JSON object")

    wordpress = document.get("version")
    if isinstance(wordpress, dict):
        wordpress_version = wordpress.get("number") or wordpress.get("version")
    elif isinstance(wordpress, str):
        wordpress_version = wordpress
    else:
        wordpress_version = None
    wordpress_version = str(wordpress_version).strip() if wordpress_version else None

    plugins = document.get("plugins")
    entry = plugins.get(plugin_slug) if isinstance(plugins, dict) else None
    present = isinstance(entry, dict)
    version = None
    found_by = None
    confidence = None
    if present:
        detected = entry.get("version")
        if isinstance(detected, dict):
            version = detected.get("number") or detected.get("version")
            found_by = detected.get("found_by")
            confidence = detected.get("confidence")
        elif isinstance(detected, str):
            version = detected
        if isinstance(version, str):
            version = version.strip() or None
        elif version is not None:
            version = str(version).strip() or None
        if found_by is not None:
            found_by = str(found_by)
        # `latest_version` is deliberately NOT read: it is the scanner database
        # value, not an observation of the target plugin.

    target_url = document.get("target_url") or None
    return {
        "plugin_slug": plugin_slug,
        "plugin_present": present,
        "plugin_version": version,
        "plugin_version_found_by": found_by,
        "plugin_confidence": confidence,
        "wordpress_version": wordpress_version,
        "target_url": str(target_url) if target_url else None,
        "n_plugins": len(plugins) if isinstance(plugins, dict) else 0,
    }


def render_excerpt(parsed: dict, *, evidence_format: str, fixture: bool = False) -> str:
    """Deterministic, redacted excerpt of the WPScan result (the worker's input)."""
    lines = ["# WPScan output excerpt (redacted)"]
    lines.append(
        "evidence_format: SIMULATED FIXTURE — no captured WPScan run"
        if fixture else f"evidence_format: {evidence_format}"
    )
    lines.append(f"target: {parsed.get('target_url') or 'unknown'}")
    lines.append(f"wordpress_version: {parsed.get('wordpress_version') or 'unknown'}")
    lines.append(f"plugin: {parsed.get('plugin_slug')}")
    lines.append(f"plugin_presence: {'present' if parsed.get('plugin_present') else 'absent'}")
    lines.append(f"plugin_version: {parsed.get('plugin_version') or 'unknown'}")
    if parsed.get("plugin_version_found_by"):
        lines.append(f"plugin_version_found_by: {parsed['plugin_version_found_by']}")
    if parsed.get("plugin_confidence") is not None:
        lines.append(f"plugin_confidence: {parsed['plugin_confidence']}")
    return redact_fixture_text("\n".join(lines))


def parse_version_output(text: str) -> Optional[str]:
    """Extract the WPScan version from ``wpscan --version`` output."""
    if not text:
        return None
    match = re.search(r"Current Version:\s*([0-9]+\.[0-9]+\.[0-9]+)", text)
    if match:
        return match.group(1)
    match = re.search(r"Version\s+([0-9]+\.[0-9]+\.[0-9]+)", text)
    return match.group(1) if match else None


# --------------------------------------------------------------------------- #
# Fixture runner (offline, SIMULATED output — labelled)
# --------------------------------------------------------------------------- #
class FixtureWpscanRunner:
    """Replay a **simulated** WPScan JSON document; never touches the network.

    The fixture file must carry a ``__fixture__`` marker starting with
    "SIMULATED": a real captured WPScan output may not be passed off as a fixture
    (and vice versa) because the label is what keeps the evidence honest.
    """

    is_live = False
    name = "wpscan-fixture"
    version = WPSCAN_VERSION_PIN
    evidence_format = "wpscan-fixture-json"

    def __init__(
        self,
        bridge,
        *,
        fixtures_dir: Optional[Path] = None,
        repo_root: Path = REPO,
        manifest: Optional[RawManifest] = None,
        case_files: Optional[Dict[str, Path]] = None,
    ):
        self.bridge = bridge
        self.repo_root = Path(repo_root)
        self.fixtures_dir = Path(fixtures_dir) if fixtures_dir is not None else FIXTURES_DIR
        self.manifest = manifest or RawManifest("adhoc-wpscan-fixture", repo_root=self.repo_root)
        self.case_files = dict(case_files or {})

    # -- paths ------------------------------------------------------------ #
    def fixture_path(self, case_id: str) -> Path:
        path = self.case_files.get(case_id) or (self.fixtures_dir / f"{case_id}.json")
        path = Path(path)
        if not path.is_file():
            raise WpscanRunnerError(f"no WPScan fixture for case {case_id!r} under {self.fixtures_dir}")
        return path

    def _ref(self, path: Path) -> str:
        path = Path(path)
        try:
            return str(path.resolve().relative_to(self.repo_root.resolve()))
        except ValueError:
            return str(path)

    # -- runner interface -------------------------------------------------- #
    def run(self, target_url: Optional[str] = None, plugin_slug: str = PLUGIN_SLUG,
            assessment_id: Optional[str] = None) -> dict:
        if not assessment_id:
            raise WpscanRunnerError("FixtureWpscanRunner needs an assessment_id")
        case_id = self.bridge.real_case_id(assessment_id)
        if case_id is None:
            raise WpscanRunnerError("assessment id not in the opaque map")

        path = self.fixture_path(case_id)
        raw_bytes = self.manifest.read_bytes(path, source=f"wpscan-fixture:{case_id}")
        raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        try:
            document = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise WpscanRunnerError(
                f"WPScan fixture {case_id!r} is not parsable JSON ({type(exc).__name__})"
            ) from exc
        marker = str((document or {}).get(FIXTURE_MARKER) or "")
        if not marker.upper().startswith("SIMULATED"):
            raise WpscanRunnerError(
                f"WPScan fixture {case_id!r} does not carry a SIMULATED {FIXTURE_MARKER} label; "
                "refusing to present unlabelled evidence as a fixture"
            )

        parsed = parse_wpscan_json(document, plugin_slug=plugin_slug)
        excerpt = render_excerpt(parsed, evidence_format=self.evidence_format, fixture=True)
        excerpt_entry = self.manifest.record_excerpt(
            path, excerpt, source=f"wpscan-fixture:{case_id}:excerpt",
            check_id=None, assertion_id=None, artifact_sha256=raw_sha256, raw_sha256=raw_sha256,
            truncated=False, windows=[], coverage_incomplete=False, coverage_gaps=[],
        )
        return {
            "runner": self.name,
            "is_live": False,
            "fixture": True,
            "fixture_label": marker,
            "argv": None,
            "policy": None,
            "returncode": None,
            "attempt": None,
            "attempt_id": None,
            "case_source": "SIMULATED WPScan fixture (no captured WPScan output exists yet)",
            "wpscan_version": WPSCAN_VERSION_PIN,
            "evidence_format": self.evidence_format,
            "case_id": case_id,
            "target_url_recorded": parsed.get("target_url"),
            **{k: parsed[k] for k in (
                "plugin_slug", "plugin_present", "plugin_version",
                "plugin_version_found_by", "plugin_confidence", "wordpress_version", "n_plugins",
            )},
            "excerpt": excerpt,
            "excerpt_sha256": excerpt_entry["excerpt_sha256"],
            "excerpt_offset": None,
            "response_complete": True,
            "completeness_basis": "fixture document fully read (sha256 recorded)",
            "declared_content_length": len(raw_bytes),
            "received_bytes": len(raw_bytes),
            "raw_ref": self._ref(path),
            "raw_sha256": raw_sha256,
            "raw_bytes": len(raw_bytes),
        }


# --------------------------------------------------------------------------- #
# Real runner — prepared, NEVER executed by the offline demo (spec §6)
# --------------------------------------------------------------------------- #
class SubprocessWpscanRunner:  # pragma: no cover - never executed by the offline path
    """The **real** runner: pinned argv, loopback only, passive only.

    Prepared from the local ``wpscan 3.8.28`` and the demo spec §2; executing it
    needs the lab-scope approval described in ``DEMO-24917.md``.
    """

    is_live = True
    name = "wpscan-subprocess"
    version = WPSCAN_VERSION_PIN
    evidence_format = "wpscan-json"
    PROXY_ENV_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
                      "http_proxy", "https_proxy", "all_proxy", "no_proxy")

    def __init__(
        self,
        bridge=None,
        *,
        manifest: Optional[RawManifest] = None,
        repo_root: Path = REPO,
        binary: Path = WPSCAN_BINARY,
        version_pin: Optional[str] = WPSCAN_VERSION_PIN,
        subprocess_runner=None,
        workdir: Optional[Path] = None,
        verify_version: bool = True,
        run_id: Optional[str] = None,
        allowed_origin: Optional[str] = None,
        timeout: float = 300,
    ):
        self.bridge = bridge
        self.repo_root = Path(repo_root)
        self.manifest = manifest or RawManifest("adhoc-wpscan-subprocess", repo_root=self.repo_root)
        self.binary = Path(binary)
        self.version_pin = version_pin
        self.subprocess_runner = subprocess_runner or subprocess.run
        self.workdir = Path(workdir) if workdir is not None else self.repo_root / "runs"
        self.verify_version = bool(verify_version)
        self.run_id = run_id or "adhoc"
        self.allowed_origin = allowed_origin
        self.timeout = float(timeout)
        self._attempt = 0

    # -- binary ------------------------------------------------------------ #
    def check_version(self) -> dict:
        """Run ``wpscan --version`` and compare it with the pin (fail closed)."""
        try:
            completed = self.subprocess_runner(
                [str(self.binary), "--version"],
                capture_output=True, timeout=60, check=False,
                env=self._environment(None),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise WpscanRunnerError(
                f"WPScan version check could not run ({type(exc).__name__})"
            ) from exc
        stdout = getattr(completed, "stdout", b"") or b""
        stderr = getattr(completed, "stderr", b"") or b""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        found = parse_version_output(f"{stdout}\n{stderr}")
        if not found:
            raise WpscanRunnerError("WPScan version could not be parsed from --version output")
        if self.version_pin and found != self.version_pin:
            raise WpscanPolicyError(
                f"WPScan version {found} does not match the pin {self.version_pin}"
            )
        return {"path": str(self.binary), "version": found, "pin": self.version_pin}

    def _environment(self, out_dir: Optional[Path]) -> dict:
        env = {key: value for key, value in os.environ.items()
               if key.upper() not in {name.upper() for name in self.PROXY_ENV_VARS}}
        if out_dir is not None:
            home = Path(out_dir) / "home"
            home.mkdir(parents=True, exist_ok=True)
            env["HOME"] = str(home)
            env["XDG_CONFIG_HOME"] = str(home / ".config")
        return env

    def _attempt_dir(self, assessment_id: Optional[str]) -> Path:
        self._attempt += 1
        return (
            self.workdir
            / f"wpscan-{_safe_slug(self.run_id)}"
            / f"assessment-{_safe_slug(assessment_id)}"
            / f"attempt-{self._attempt:02d}"
        )

    def _ref(self, path: Path) -> str:
        path = Path(path)
        try:
            return str(path.resolve().relative_to(self.repo_root.resolve()))
        except ValueError:
            return str(path)

    def argv_for(self, target_url: str, *, output_path: Path) -> List[str]:
        return build_argv(binary=self.binary, target_url=target_url, output_path=Path(output_path))

    # -- run ---------------------------------------------------------------- #
    def run(self, target_url: Optional[str] = None, plugin_slug: str = PLUGIN_SLUG,
            assessment_id: Optional[str] = None) -> dict:
        if not target_url:
            raise WpscanRunnerError("SubprocessWpscanRunner needs a target_url")
        version = self.check_version() if self.verify_version else {
            "path": str(self.binary), "version": None, "pin": self.version_pin,
        }

        out_dir = self._attempt_dir(assessment_id)
        if out_dir.exists():
            raise WpscanRunnerError(
                f"attempt output directory already exists: {out_dir}; refusing to reuse it"
            )
        output_path = out_dir / "wpscan.json"
        argv = self.argv_for(target_url, output_path=output_path)
        policy = check_argv_policy(argv, allowed_origin=self.allowed_origin or target_url)
        out_dir.mkdir(parents=True)

        try:
            completed = self.subprocess_runner(
                argv, capture_output=True, timeout=self.timeout, check=False,
                env=self._environment(out_dir),
            )
        except subprocess.TimeoutExpired as exc:
            raise WpscanRunnerError(
                f"WPScan timed out after {self.timeout:g}s; a timeout is not a no-match"
            ) from exc
        except OSError as exc:
            raise WpscanRunnerError(
                f"WPScan could not be executed ({type(exc).__name__}: {exc})"
            ) from exc

        returncode = getattr(completed, "returncode", None)
        if returncode != 0:
            raise WpscanRunnerError(
                f"WPScan exited with rc={returncode!r}; a failed process is not a no-match"
            )
        if not output_path.is_file():
            raise WpscanRunnerError(
                f"WPScan produced no --output JSON ({output_path}); a missing output file "
                "is not a no-match"
            )
        raw_bytes = self.manifest.read_bytes(output_path, source=f"wpscan-live:{target_url}")
        raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        try:
            document = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise WpscanRunnerError(
                f"WPScan output is not parsable JSON ({type(exc).__name__})"
            ) from exc
        if FIXTURE_MARKER in (document or {}):
            raise WpscanRunnerError(
                "the live runner read a SIMULATED fixture document; refusing to report it as live output"
            )

        parsed = parse_wpscan_json(document, plugin_slug=plugin_slug)
        excerpt = render_excerpt(parsed, evidence_format=self.evidence_format, fixture=False)
        excerpt_entry = self.manifest.record_excerpt(
            output_path, excerpt, source=f"wpscan-live:{target_url}:excerpt",
            check_id=None, assertion_id=None, artifact_sha256=raw_sha256, raw_sha256=raw_sha256,
            truncated=False, windows=[], coverage_incomplete=False, coverage_gaps=[],
        )
        return {
            "runner": self.name,
            "is_live": True,
            "fixture": False,
            "fixture_label": None,
            "argv": argv,
            "policy": policy,
            "returncode": returncode,
            "attempt": self._attempt,
            "attempt_id": out_dir.name,
            "output_dir": str(out_dir),
            "case_source": "live WPScan run (demo mode, loopback only)",
            "wpscan_version": version.get("version") or self.version_pin,
            "wpscan_version_check": version,
            "evidence_format": self.evidence_format,
            "target_url_recorded": parsed.get("target_url") or target_url,
            **{k: parsed[k] for k in (
                "plugin_slug", "plugin_present", "plugin_version",
                "plugin_version_found_by", "plugin_confidence", "wordpress_version", "n_plugins",
            )},
            "excerpt": excerpt,
            "excerpt_sha256": excerpt_entry["excerpt_sha256"],
            "excerpt_offset": None,
            "response_complete": True,
            "completeness_basis": "tool output file fully read (sha256 recorded)",
            "declared_content_length": len(raw_bytes),
            "received_bytes": len(raw_bytes),
            "raw_ref": self._ref(output_path),
            "raw_sha256": raw_sha256,
            "raw_bytes": len(raw_bytes),
        }
