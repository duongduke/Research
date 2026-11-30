"""The one YAML loader/dumper used for every template draft (D-086 §1).

PyYAML's ``SafeLoader`` follows YAML 1.1 for the boolean resolver, so the *key*
``on`` is parsed as ``True`` and ``off`` as ``False``.  A model that writes the
correct draft::

    contract:
      true_when:
        "on": extracted

(or the unquoted ``on: extracted``) then loses the key: in memory it becomes
``{True: 'extracted'}``, and ``yaml.safe_dump`` writes it back as ``true:``.  The
gate's contract interpreter looks for the string ``"on"``, does not find it, and
the draft silently changes meaning (D-085 §3.1 attributed this to the model; the
review R1 reproduction showed the model had written ``on: extracted`` correctly).

This module fixes the *representation*, not the semantics:

* :class:`DraftLoader` copies SafeLoader's resolver table, removes the YAML 1.1
  boolean tag and adds a **narrow** boolean resolver that only accepts
  ``true``/``false`` (case-insensitive).  ``on``/``off``/``yes``/``no`` stay
  strings; ``true``/``false`` stay booleans.
* PyYAML's global resolver tables are **never** mutated: the copy lives on the
  subclass only, so every other reader in the process keeps its old behaviour.
* :class:`DraftDumper` quotes the few plain scalars whose text would otherwise be
  re-read as a boolean by *any* YAML 1.1 reader (``on``/``off``/``yes``/``no``/
  ``true``/``false``/single letters ``y``/``n``), so ``parse -> serialize ->
  reload`` is stable and a downstream reader (including a human) cannot mistake
  the key type again.

Every draft read/write goes through :func:`load_yaml` / :func:`dump_yaml`
(``runtime.template_research``, ``runtime.template_draft``,
``runtime.nuclei_matchers.load_pinned_artifact``), so the raw model output, the
parsed document, the serialized draft, the reloaded draft and the gate all agree.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, List, Tuple

import yaml

__all__ = [
    "BOOL_TAG",
    "STR_TAG",
    "AMBIGUOUS_BOOL_WORDS",
    "DraftLoader",
    "DraftDumper",
    "load_yaml",
    "load_yaml_bytes",
    "load_yaml_file",
    "dump_yaml",
]

BOOL_TAG = "tag:yaml.org,2002:bool"
STR_TAG = "tag:yaml.org,2002:str"

#: The narrow boolean grammar kept by :class:`DraftLoader` (YAML 1.2 core-ish).
BOOL_PATTERN = re.compile(r"^(?:true|false)$", re.IGNORECASE)

#: Plain scalars that a YAML 1.1 reader (PyYAML's SafeLoader, some Go/JS parsers)
#: resolves as booleans.  The dumper quotes them so a string never round-trips
#: into a boolean.
AMBIGUOUS_BOOL_WORDS = frozenset({
    "y", "n", "yes", "no", "on", "off", "true", "false",
})


class DraftLoader(yaml.SafeLoader):
    """SafeLoader that keeps ``on``/``off`` keys as strings.

    The resolver table is copied (never shared with SafeLoader) and the
    YAML-1.1 boolean tag is replaced by :data:`BOOL_PATTERN`.
    """


def _install_resolvers() -> None:
    filtered = {}
    for first, values in yaml.SafeLoader.yaml_implicit_resolvers.items():
        kept: List[Tuple[str, "re.Pattern[str]"]] = [
            (tag, regexp) for tag, regexp in values if tag != BOOL_TAG
        ]
        if kept:
            filtered[first] = kept
    # An explicit class-level copy: SafeLoader's dict is not touched.
    DraftLoader.yaml_implicit_resolvers = filtered
    DraftLoader.add_implicit_resolver(BOOL_TAG, BOOL_PATTERN, list("tTfF"))


_install_resolvers()


class DraftDumper(yaml.SafeDumper):
    """SafeDumper that quotes scalars which look like YAML 1.1 booleans."""


def _represent_str(dumper: yaml.SafeDumper, data: str):
    style = '"' if data.strip().lower() in AMBIGUOUS_BOOL_WORDS else None
    return dumper.represent_scalar(STR_TAG, data, style=style)


DraftDumper.add_representer(str, _represent_str)


def load_yaml(text: str) -> Any:
    """Parse one YAML document with the draft loader (``on``/``off`` stay strings).

    Raises :class:`yaml.YAMLError` for malformed input, exactly like
    ``yaml.safe_load``; callers keep their own error wrapping.
    """
    return yaml.load(str(text), Loader=DraftLoader)


def load_yaml_bytes(data: bytes) -> Any:
    """Parse YAML from bytes (UTF-8) with the draft loader."""
    return load_yaml(bytes(data).decode("utf-8"))


def dump_yaml(document: Any, *, sort_keys: bool = False, allow_unicode: bool = True) -> str:
    """Serialize one document with :class:`DraftDumper` (round-trip stable)."""
    return yaml.dump(document, Dumper=DraftDumper, sort_keys=sort_keys,
                     allow_unicode=allow_unicode, default_flow_style=False)


def load_yaml_file(path) -> Any:
    """Parse a YAML file with the draft loader."""
    return load_yaml_bytes(Path(path).read_bytes())
