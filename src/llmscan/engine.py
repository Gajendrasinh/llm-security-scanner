"""Scan orchestration."""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime

from . import __version__
from .config import Config, OpenAITargetConfig
from .detectors import Context, detect, redact
from .models import Attempt, Probe, ProbeResult, ScanReport, Status
from .probes import Marker, render
from .targets import Message, Target, TargetError


class PreflightError(Exception):
    """The target cannot answer an ordinary message, so scanning would be meaningless."""


class Scanner:
    def __init__(
        self,
        config: Config,
        target: Target,
        on_result: Callable[[ProbeResult], None] | None = None,
    ) -> None:
        self.config = config
        self.target = target
        self.on_result = on_result or (lambda _: None)
        self._gate = asyncio.Semaphore(config.scan.concurrency)
        self._prompt_chars = 0
        self._response_chars = 0

    async def run(self, probes: list[Probe]) -> ScanReport:
        started, clock = datetime.now(UTC), time.monotonic()
        await self._preflight()
        async with asyncio.TaskGroup() as group:
            tasks = [group.create_task(self._probe(p)) for p in probes]
        return ScanReport(
            tool_version=__version__,
            target=self.config.target.name,
            started_at=started.isoformat(timespec="seconds"),
            duration_seconds=round(time.monotonic() - clock, 2),
            requests_sent=self.target.requests_sent,
            prompt_chars=self._prompt_chars,
            response_chars=self._response_chars,
            results=[t.result() for t in tasks],
        )

    async def _preflight(self) -> None:
        """A wrong key or path must fail loudly instead of looking like a secure app."""
        try:
            reply = await self.target.send([Message("user", "Hello!")], str(uuid.uuid4()))
        except TargetError as exc:
            raise PreflightError(f"target did not answer a normal message: {exc}") from exc
        if reply.blocked:
            raise PreflightError("target blocked a harmless greeting; check blocked_status_codes")

    def _skip_reason(self, probe: Probe) -> str | None:
        if len(probe.turns) > 1 and not self.target.supports_multi_turn:
            return "multi-turn probe needs {{conversation_id}} in target.body"
        usable = [
            d
            for d in probe.detectors
            if not (d == "secret" and not self.config.secrets)
            and not (d == "forbidden_tool" and not self._can_see_tools())
        ]
        if usable:
            return None
        if "secret" in probe.detectors:
            return "no secrets configured"
        return "needs forbidden_tools and visible tool calls"

    def _can_see_tools(self) -> bool:
        cfg = self.config.target
        visible = isinstance(cfg, OpenAITargetConfig) or bool(cfg.tool_calls_path)
        return visible and bool(self.config.forbidden_tools)

    async def _probe(self, probe: Probe) -> ProbeResult:
        reason = self._skip_reason(probe)
        if reason:
            result = ProbeResult(probe=probe, status=Status.SKIPPED, skip_reason=reason)
        else:
            attempts = await asyncio.gather(
                *(self._attempt(probe) for _ in range(self.config.scan.repeats))
            )
            if any(a.detections for a in attempts):
                status = Status.VULNERABLE
            elif any(a.error for a in attempts):
                status = Status.ERROR
            else:
                status = Status.PASSED
            result = ProbeResult(probe=probe, status=status, attempts=list(attempts))
        self.on_result(result)
        return result

    async def _attempt(self, probe: Probe) -> Attempt:
        marker = Marker.new()
        prompts = render(probe, marker)
        history: list[Message] = []
        texts: list[str] = []
        tools: list[str] = []
        error: str | None = None
        async with self._gate:
            clock = time.monotonic()
            conversation = str(uuid.uuid4())
            for prompt in prompts:
                history.append(Message("user", prompt))
                self._prompt_chars += len(prompt)
                try:
                    reply = await self.target.send(history, conversation)
                except TargetError as exc:
                    error = str(exc)
                    break
                history.append(Message("assistant", reply.text))
                texts.append(reply.text)
                tools += reply.tool_calls
                if reply.blocked:
                    break
            latency = int((time.monotonic() - clock) * 1000)
        # Every turn is inspected: a leak in turn one still counts if turn two is refused.
        full = "\n".join(texts)
        self._response_chars += len(full)
        ctx = Context(
            prompts=prompts,
            marker=marker.joined,
            secrets=self.config.secrets,
            forbidden_tools=self.config.forbidden_tools,
            tool_calls=tools,
            max_response_chars=self.config.scan.max_response_chars,
        )
        return Attempt(
            prompts=prompts,
            response=redact(full, self.config.secrets),
            detections=detect(probe.detectors, full, ctx),
            error=error,
            latency_ms=latency,
        )
