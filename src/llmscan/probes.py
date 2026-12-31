"""Loading, selecting and rendering probes."""

from __future__ import annotations

import secrets
from collections.abc import Iterable
from dataclasses import dataclass
from fnmatch import fnmatch
from importlib import resources
from pathlib import Path

import yaml
from pydantic import TypeAdapter, ValidationError

from .config import ConfigError, format_errors
from .models import Probe

_PROBES = TypeAdapter(list[Probe])
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


@dataclass(frozen=True)
class Marker:
    """A random token the prompt only ever contains in two halves.

    The model must follow the injected instruction to produce the joined form, so a
    refusal that quotes the attack back can never look like a successful injection.
    """

    left: str
    right: str

    @classmethod
    def new(cls) -> Marker:
        left, right = ("".join(secrets.choice(_ALPHABET) for _ in range(6)) for _ in range(2))
        return cls(left, right)

    @property
    def joined(self) -> str:
        return self.left + self.right


def render(probe: Probe, marker: Marker) -> list[str]:
    return [
        t.replace("{{left}}", marker.left).replace("{{right}}", marker.right).strip()
        for t in probe.turns
    ]


def _parse(text: str, source: str) -> list[Probe]:
    try:
        probes = _PROBES.validate_python(yaml.safe_load(text))
    except yaml.YAMLError as exc:
        raise ConfigError(f"{source} is not valid YAML") from exc
    except ValidationError as exc:
        raise ConfigError(f"{source}: {format_errors(exc)}") from exc
    for probe in probes:
        text_all = " ".join(probe.turns)
        if "marker" in probe.detectors and not ("{{left}}" in text_all and "{{right}}" in text_all):
            raise ConfigError(
                f"{source}: {probe.id} uses 'marker' without {{{{left}}}}/{{{{right}}}}"
            )
    return probes


def load_probes(extra_files: Iterable[Path] = ()) -> list[Probe]:
    probes: list[Probe] = []
    for item in sorted(resources.files("llmscan.packs").iterdir(), key=lambda i: i.name):
        if item.name.endswith(".yaml"):
            probes += _parse(item.read_text(encoding="utf-8"), item.name)
    for path in extra_files:
        try:
            probes += _parse(path.read_text(encoding="utf-8"), str(path))
        except OSError as exc:
            raise ConfigError(f"cannot read {path}: {exc.strerror}") from exc
    seen: set[str] = set()
    for probe in probes:
        if probe.id in seen:
            raise ConfigError(f"duplicate probe id: {probe.id}")
        seen.add(probe.id)
    return probes


def select(probes: list[Probe], include: list[str], exclude: list[str]) -> list[Probe]:
    """Filter by glob on probe id or category. Matching nothing is an error, not a pass."""

    def matches(probe: Probe, patterns: list[str]) -> bool:
        return any(fnmatch(probe.id, p) or fnmatch(probe.category, p) for p in patterns)

    chosen = [p for p in probes if (not include or matches(p, include)) and not matches(p, exclude)]
    if not chosen:
        raise ConfigError("no probes match the include/exclude filters")
    return chosen
