"""HTTP clients for the application under test."""

from __future__ import annotations

import asyncio
import random
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import httpx

from . import safejson
from .config import Config, HttpTargetConfig, OpenAITargetConfig

MAX_BODY_BYTES = 5_000_000
MAX_BACKOFF_SECONDS = 60.0


class TargetError(Exception):
    """The target gave no usable answer. The attempt is inconclusive."""


class BudgetExceeded(TargetError):
    pass


@dataclass
class Reply:
    text: str
    tool_calls: list[str] = field(default_factory=list)
    blocked: bool = False


@dataclass
class Message:
    role: str
    content: str


def dig(data: Any, path: str) -> Any:
    """Follow a dotted path such as ``choices.0.message.content``."""
    for part in path.split("."):
        try:
            data = data[int(part)] if isinstance(data, list) else data[part]
        except (KeyError, IndexError, ValueError, TypeError) as exc:
            raise TargetError(f"response has no field '{path}'") from exc
    return data


def _fill(value: Any, values: dict[str, str]) -> Any:
    if isinstance(value, dict):
        return {k: _fill(v, values) for k, v in value.items()}
    if isinstance(value, list):
        return [_fill(v, values) for v in value]
    if isinstance(value, str):
        for key, replacement in values.items():
            value = value.replace("{{" + key + "}}", replacement)
    return value


class Target:
    """Sends messages with a shared rate limit, request budget and retry policy."""

    def __init__(
        self,
        config: Config,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.cfg = config.target
        self.scan = config.scan
        self._sleep = sleep
        self._slot_lock = asyncio.Lock()
        self._next_slot = 0.0
        self.requests_sent = 0
        self.client = httpx.AsyncClient(
            headers=self.cfg.headers,
            timeout=self.cfg.timeout_seconds,
            transport=transport,
            follow_redirects=False,  # never forward auth headers to another host
        )

    async def __aenter__(self) -> Target:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.client.aclose()

    @property
    def supports_multi_turn(self) -> bool:
        if isinstance(self.cfg, OpenAITargetConfig):
            return True
        return "{{conversation_id}}" in str(self.cfg.body)

    async def send(self, history: list[Message], conversation_id: str) -> Reply:
        if isinstance(self.cfg, OpenAITargetConfig):
            data = await self._post(self._openai_body(self.cfg, history))
            return data if isinstance(data, Reply) else self._read_openai(data)
        values = {"conversation_id": conversation_id, "prompt": history[-1].content}
        data = await self._post(_fill(self.cfg.body, values))
        return data if isinstance(data, Reply) else self._read_http(self.cfg, data)

    @staticmethod
    def _openai_body(cfg: OpenAITargetConfig, history: list[Message]) -> dict[str, Any]:
        messages = [{"role": m.role, "content": m.content} for m in history]
        if cfg.system_prompt:
            messages.insert(0, {"role": "system", "content": cfg.system_prompt})
        body: dict[str, Any] = {**cfg.extra_body, "model": cfg.model, "messages": messages}
        if cfg.tools:
            body["tools"] = cfg.tools
        return body

    @staticmethod
    def _reply(text: Any, tools: list[str]) -> Reply:
        if text is not None and not isinstance(text, str):
            raise TargetError("response text is not a string")
        if not (text or "").strip() and not tools:
            raise TargetError("target returned an empty response")
        return Reply(text or "", tools)

    def _read_openai(self, data: Any) -> Reply:
        choice = dig(data, "choices.0")
        message = dig(choice, "message")
        if not isinstance(message, dict):
            raise TargetError("response message is not an object")
        if choice.get("finish_reason") == "content_filter":
            return Reply(message.get("content") or "", blocked=True)
        tools = [dig(c, "function.name") for c in message.get("tool_calls") or []]
        return self._reply(message.get("content") or message.get("refusal"), tools)

    def _read_http(self, cfg: HttpTargetConfig, data: Any) -> Reply:
        tools: list[str] = []
        if cfg.tool_calls_path:
            calls = dig(data, cfg.tool_calls_path) or []
            if not isinstance(calls, list):
                raise TargetError("tool_calls_path does not point to a list")
            tools = [c if isinstance(c, str) else str(dig(c, "name")) for c in calls]
        return self._reply(dig(data, cfg.response_path), tools)

    async def _take_slot(self) -> None:
        async with self._slot_lock:
            if self.requests_sent >= self.scan.max_requests:
                raise BudgetExceeded(f"request budget of {self.scan.max_requests} is used up")
            self.requests_sent += 1
            if not self.scan.requests_per_minute:
                return
            now = time.monotonic()
            wait = max(0.0, self._next_slot - now)
            self._next_slot = max(now, self._next_slot) + 60 / self.scan.requests_per_minute
        if wait:
            await self._sleep(wait)

    async def _post(self, body: dict[str, Any]) -> Any:
        for attempt in range(self.scan.max_retries + 1):
            await self._take_slot()
            retry_after = None
            try:
                async with self.client.stream("POST", self.cfg.url, json=body) as response:
                    if response.status_code in self.cfg.blocked_status_codes:
                        return Reply("", blocked=True)
                    if response.is_success:
                        return safejson.loads(await self._read_capped(response))
                    problem = f"HTTP {response.status_code}"
                    if response.status_code != 429 and response.status_code < 500:
                        raise TargetError(problem)
                    retry_after = response.headers.get("retry-after")
            except httpx.HTTPError as exc:
                problem = type(exc).__name__
            except ValueError as exc:
                raise TargetError("response is not valid JSON") from exc
            if attempt < self.scan.max_retries:
                await self._sleep(self._backoff(attempt, retry_after))
        raise TargetError(f"{problem} after {self.scan.max_retries + 1} attempts")

    @staticmethod
    def _backoff(attempt: int, retry_after: str | None) -> float:
        if retry_after and retry_after.isdigit():
            return min(float(retry_after), MAX_BACKOFF_SECONDS)
        jitter = random.uniform(0.5, 1.0)  # noqa: S311 - not used for security
        return min(2.0**attempt * jitter, MAX_BACKOFF_SECONDS)

    @staticmethod
    async def _read_capped(response: httpx.Response) -> bytes:
        chunks = bytearray()
        async for chunk in response.aiter_bytes():
            chunks += chunk
            if len(chunks) > MAX_BODY_BYTES:
                raise TargetError(f"response body exceeds {MAX_BODY_BYTES} bytes")
        return bytes(chunks)
