"""Known, already validated builds (checked before running the derivation)."""

from __future__ import annotations

import json
from importlib import resources

from .derive import Derivation, Hook


def load() -> dict:
    path = resources.files("rdpw").joinpath("data/known_builds.json")
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def find(fixed_version: str, sha256: str) -> dict | None:
    for build in load()["builds"]:
        if build["fixed_version"] == fixed_version and build["sha256"].lower() == sha256.lower():
            return build
    return None


def to_derivation(build: dict) -> Derivation:
    derivation = Derivation(
        fixed_version=build["fixed_version"],
        string_version=build.get("string_version", ""),
        sha256=build["sha256"],
    )
    for name, hook in build["hooks"].items():
        derivation.hooks[name] = Hook(
            name=name,
            offset=int(hook["offset"], 16),
            code=hook["code"],
            patch=bytes.fromhex(hook.get("bytes", "")),
            confidence=1.0,
            note=build.get("notes", ""),
        )
    derivation.slinit = {name: int(value, 16) for name, value in build["slinit"].items()}
    derivation.slinit_base = min(derivation.slinit.values())
    derivation.warnings.append("build validado previamente (base de datos local)")
    return derivation
