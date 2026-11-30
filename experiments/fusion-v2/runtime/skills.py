"""Skill loading for method-runtime agents (phase 2 spec §1.5).

Each agent's system prompt = its base instruction + ``skills/common.md`` + its
role skill.  Missing skills are a configuration error, not a warning: a real
DeepSeek call would otherwise run without the process contract.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Dict, Optional

__all__ = ["SkillSet", "SkillMissing", "SKILLS_DIR", "ROLE_SKILLS"]

ROLE_SKILLS = ("coordinator", "recon", "nuclei", "specialist", "verifier")
SKILLS_DIR = Path(__file__).resolve().parents[1] / "skills"


class SkillMissing(RuntimeError):
    """A required skill document is not present."""


class SkillSet:
    """Loads ``skills/common.md`` + ``skills/<role>.md``."""

    def __init__(self, root: Optional[Path] = None, roles=ROLE_SKILLS, require: bool = True):
        self.root = Path(root) if root is not None else SKILLS_DIR
        self.roles = tuple(roles)
        self.require = require
        self._cache: Dict[str, str] = {}

    def path_for(self, role: str) -> Path:
        return self.root / f"{role}.md"

    def _read(self, path: Path, label: str) -> str:
        if not path.exists():
            if self.require:
                raise SkillMissing(f"missing skill document: {path} ({label})")
            return ""
        key = str(path)
        if key not in self._cache:
            self._cache[key] = path.read_text(encoding="utf-8").strip()
        return self._cache[key]

    def common(self) -> str:
        return self._read(self.root / "common.md", "common")

    def role(self, role: str) -> str:
        if role not in self.roles:
            raise SkillMissing(f"unknown role skill {role!r}; expected one of {self.roles}")
        return self._read(self.path_for(role), role)

    def system_for(self, role: str, base: str) -> str:
        """Compose the system prompt: base instruction + common + role skill."""
        parts = [base.strip(), "# Common skill\n\n" + self.common(),
                 f"# {role.capitalize()} skill\n\n" + self.role(role)]
        return "\n\n".join(part for part in parts if part)

    def inventory(self) -> dict:
        """Hashes/lengths for run metadata; no content is included."""
        out = {}
        for name, path in [("common", self.root / "common.md")] + [
            (role, self.path_for(role)) for role in self.roles
        ]:
            if not path.exists():
                out[name] = {"path": str(path), "present": False}
                continue
            data = path.read_bytes()
            out[name] = {
                "path": str(path),
                "present": True,
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
            }
        return out

    def verify_required(self) -> list:
        """Return missing paths (for validate-config)."""
        missing = []
        if not (self.root / "common.md").exists():
            missing.append(str(self.root / "common.md"))
        for role in self.roles:
            if not self.path_for(role).exists():
                missing.append(str(self.path_for(role)))
        return missing
