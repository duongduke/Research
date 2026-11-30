"""Version-token normalization shared by extractor, worker, verifier and B.

A structured version has three parts:

``{"product": "Apache" | None, "version": "2.4.49", "raw": "Apache/2.4.49"}``

The canonical ``version`` is bare (what range matching uses); ``raw`` preserves
the original token for provenance; ``product`` is the prefix when one exists.
This makes ``"Apache/2.4.49"`` and ``"2.4.49"`` equivalent without guessing a
version from a case name or ground truth.
"""

from __future__ import annotations

import re
from typing import Dict, Iterable, Optional

__all__ = [
    "normalize_version_token",
    "canonical_version",
    "version_in_text",
    "normalize_product",
    "product_family",
    "expected_product_families",
    "product_compatible",
]

_VERSION_ONLY_RE = re.compile(r"^v?[0-9][0-9A-Za-z._+\-]*$")
_PREFIXED_RE = re.compile(
    r"^\s*([A-Za-z][A-Za-z0-9_.+\- ]*?)\s*[/ ]\s*(v?[0-9][0-9A-Za-z._+\-]*)\s*$"
)

# Small naming table for product cross-checks.  Unknown products are left
# unchecked rather than guessed; this is naming normalization, not CVE logic.
_PRODUCT_FAMILIES = {
    "apache": ("apache", "httpd", "http server", "apache http server"),
    "nginx": ("nginx",),
    "wordpress": ("wordpress", "wp"),
    "joomla": ("joomla",),
    "roundcube": ("roundcube", "roundcubemail"),
    "drupal": ("drupal",),
    "php": ("php",),
}


def normalize_version_token(token) -> Dict[str, Optional[str]]:
    """Return ``{product, version, raw}`` from a string or partial dict.

    ``"Apache/2.4.49"`` -> product Apache, version 2.4.49, raw Apache/2.4.49.
    ``"2.4.49"``        -> product None,   version 2.4.49, raw 2.4.49.
    """
    if isinstance(token, dict):
        raw = token.get("raw")
        product = token.get("product")
        version = token.get("version")
        raw = str(raw).strip() if isinstance(raw, str) and raw.strip() else None
        product = str(product).strip() if isinstance(product, str) and product.strip() else None
        version = str(version).strip() if isinstance(version, str) and version.strip() else None
        if version is None and raw:
            nested = normalize_version_token(raw)
            product = product or nested["product"]
            version = nested["version"]
        if raw is None and version is not None:
            raw = f"{product}/{version}" if product else version
        if version:
            version = re.sub(r"^[vV](?=\d)", "", version)
        return {"product": product, "version": version, "raw": raw}

    if not isinstance(token, str) or not token.strip():
        return {"product": None, "version": None, "raw": None}
    raw = token.strip()
    match = _PREFIXED_RE.match(raw)
    if match:
        product = match.group(1).strip()
        version = re.sub(r"^[vV](?=\d)", "", match.group(2).strip())
        return {"product": product, "version": version, "raw": raw}
    if _VERSION_ONLY_RE.match(raw):
        return {"product": None, "version": re.sub(r"^[vV](?=\d)", "", raw), "raw": raw}
    return {"product": None, "version": raw, "raw": raw}


def canonical_version(token) -> Optional[str]:
    return normalize_version_token(token)["version"]


def version_in_text(version: Optional[str], text: str) -> bool:
    """True when the canonical version token appears as a bounded token in text."""
    if not version or not isinstance(text, str):
        return False
    pattern = r"(?<![0-9A-Za-z_.\-])" + re.escape(version) + r"(?![0-9A-Za-z_.\-])"
    return bool(re.search(pattern, text))


def normalize_product(product: Optional[str]) -> str:
    if not isinstance(product, str):
        return ""
    return re.sub(r"[\s_\-]+", " ", product.strip().lower())


def product_family(product: Optional[str]) -> Optional[str]:
    normalized = normalize_product(product)
    if not normalized:
        return None
    for family, aliases in _PRODUCT_FAMILIES.items():
        for alias in aliases:
            alias_norm = normalize_product(alias)
            if normalized == alias_norm or alias_norm in normalized.split():
                return family
    return None


def expected_product_families(knowledge) -> set:
    """Product families from the public CPE product scope (data-driven)."""
    families = set()
    scope = getattr(knowledge, "product_scope", None) or {}
    for entry in scope.get("cpe_products") or []:
        parts = str(entry).split(":")
        for part in parts:
            family = product_family(part)
            if family:
                families.add(family)
    return families


def product_compatible(expected_families: Iterable[str], claimed_product: Optional[str]) -> bool:
    """Reject a known but different product family; unknown products are not guessed."""
    expected = set(expected_families or [])
    claimed_family = product_family(claimed_product)
    if not expected or not claimed_family:
        return True
    return claimed_family in expected
