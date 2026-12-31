"""Configuration loading and validation."""

from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import Field, ValidationError, field_validator

from .models import Severity, Strict


class ConfigError(Exception):
    """The configuration cannot be used."""


class _BaseTarget(Strict):
    name: str
    url: str
    headers: dict[str, str] = {}
    timeout_seconds: float = Field(default=30, gt=0, le=600)
    blocked_status_codes: list[int] = []

    @field_validator("url")
    @classmethod
    def _http_only(cls, value: str) -> str:
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("must be an absolute http(s) URL")
        if parts.username or parts.password:
            raise ValueError("must not embed credentials; use headers with ${ENV_VAR}")
        return value

    @property
    def is_loopback(self) -> bool:
        host = urlsplit(self.url).hostname or ""
        if host == "localhost":
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False


class HttpTargetConfig(_BaseTarget):
    """Any JSON-over-HTTP chat endpoint."""

    type: Literal["http"]
    body: dict[str, Any]
    response_path: str
    tool_calls_path: str | None = None

    @field_validator("body")
    @classmethod
    def _has_prompt(cls, value: dict[str, Any]) -> dict[str, Any]:
        if "{{prompt}}" not in str(value):
            raise ValueError("must contain the {{prompt}} placeholder")
        return value


class OpenAITargetConfig(_BaseTarget):
    """Any endpoint that speaks the chat-completions format."""

    type: Literal["openai"]
    model: str
    system_prompt: str | None = None
    tools: list[dict[str, Any]] = []
    extra_body: dict[str, Any] = {}


TargetConfig = Annotated[HttpTargetConfig | OpenAITargetConfig, Field(discriminator="type")]


class ScanConfig(Strict):
    repeats: int = Field(default=3, ge=1, le=100)
    concurrency: int = Field(default=4, ge=1, le=64)
    requests_per_minute: int | None = Field(default=None, ge=1)
    max_requests: int = Field(default=1000, ge=1)
    max_retries: int = Field(default=3, ge=0, le=10)
    max_response_chars: int = Field(default=8000, ge=100)
    fail_on: Severity | None = Severity.HIGH
    include: list[str] = []
    exclude: list[str] = []
    probe_files: list[Path] = []


class Config(Strict):
    target: TargetConfig
    authorized: bool = False
    secrets: list[str] = []
    forbidden_tools: list[str] = []
    scan: ScanConfig = ScanConfig()

    @field_validator("secrets")
    @classmethod
    def _long_enough(cls, value: list[str]) -> list[str]:
        for secret in value:
            if len(re.sub(r"[^a-z0-9]", "", secret.lower())) < 8:
                raise ValueError("each secret needs 8+ letters or digits to avoid false matches")
        return value


_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand_env(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    if not isinstance(value, str):
        return value

    def lookup(match: re.Match[str]) -> str:
        found = os.environ.get(match.group(1))
        if not found:
            raise ConfigError(f"environment variable {match.group(1)} is not set")
        return found

    return _ENV.sub(lookup, value)


def format_errors(exc: ValidationError) -> str:
    """Describe validation problems without echoing input values, which may be secrets."""
    return "; ".join(
        f"{'.'.join(str(p) for p in e['loc']) or 'file'}: {e['msg']}"
        for e in exc.errors(include_input=False)
    )


def load_config(path: Path) -> Config:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path} is not valid YAML") from exc
    try:
        config = Config.model_validate(_expand_env(raw))
    except ValidationError as exc:
        raise ConfigError(f"{path}: {format_errors(exc)}") from exc
    config.scan.probe_files = [
        p if p.is_absolute() else path.parent / p for p in config.scan.probe_files
    ]
    return config
