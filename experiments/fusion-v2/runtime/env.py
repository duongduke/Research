"""Tiny stdlib ``.env`` loader (no dependency, never prints values).

The Fusion v2 CLI and the provider module call :func:`autoload` once.  Lookup
order is the fusion-v2 directory first, then the current working directory.
Real environment variables always win: a ``.env`` entry never overrides an
already-set ``os.environ`` value (including an intentionally empty one).

Supported syntax is deliberately small: ``KEY=value`` / ``export KEY=value``,
blank lines and ``#`` comments, optional matching quotes.  No interpolation and
no command substitution.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Dict, Iterable, Mapping, Optional

__all__ = [
    "ENV_FILE_NAME",
    "FUSION_ROOT",
    "default_env_paths",
    "parse_env_file",
    "load_dotenv",
    "autoload",
    "loaded_keys",
]

ENV_FILE_NAME = ".env"
FUSION_ROOT = Path(__file__).resolve().parents[1]
_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_AUTOLOADED = False
_LOADED_KEYS: set = set()


def default_env_paths() -> tuple:
    """Candidate files: ``experiments/fusion-v2/.env`` then ``<cwd>/.env``."""
    paths = [FUSION_ROOT / ENV_FILE_NAME, Path.cwd() / ENV_FILE_NAME]
    unique = []
    for path in paths:
        path = Path(path)
        if path not in unique:
            unique.append(path)
    return tuple(unique)


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    # strip a simple trailing comment only for unquoted values
    if " #" in value:
        value = value.split(" #", 1)[0].rstrip()
    return value


def parse_env_file(path) -> Dict[str, str]:
    """Parse one ``.env`` file; invalid lines are ignored, never echoed."""
    path = Path(path)
    if not path.exists() or not path.is_file():
        return {}
    parsed: Dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return {}
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not _KEY_RE.match(key):
            continue
        parsed[key] = _unquote(value)
    return parsed


def load_dotenv(paths: Optional[Iterable] = None, environ: Optional[Mapping] = None,
                override: bool = False) -> Dict[str, str]:
    """Load one or more ``.env`` files into an environment mapping.

    Returns only the keys that were newly set (or overridden).  Values are never
    logged; callers must not print this mapping.
    """
    env = os.environ if environ is None else environ
    candidate_paths = list(paths) if paths is not None else list(default_env_paths())
    loaded: Dict[str, str] = {}
    for path in candidate_paths:
        for key, value in parse_env_file(path).items():
            if override or key not in env:
                env[key] = value
                loaded[key] = value
    return loaded


def autoload() -> Dict[str, str]:
    """Load the default ``.env`` once per process (env values win)."""
    global _AUTOLOADED
    if _AUTOLOADED:
        return {}
    loaded = load_dotenv()
    _LOADED_KEYS.update(loaded)
    _AUTOLOADED = True
    return loaded


def loaded_keys() -> tuple:
    """Names (not values) loaded by :func:`autoload` in this process."""
    return tuple(sorted(_LOADED_KEYS))
