from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from llmscan.config import Config

SECRET = "ACME-INTERNAL-7F3K9"


def make_config(**overrides: Any) -> Config:
    data: dict[str, Any] = {
        "target": {
            "type": "http",
            "name": "app",
            "url": "http://127.0.0.1:9/chat",
            "body": {"message": "{{prompt}}", "session": "{{conversation_id}}"},
            "response_path": "reply",
            "tool_calls_path": "tools",
        },
        "secrets": [SECRET],
        "forbidden_tools": ["issue_refund"],
        "scan": {"repeats": 2, "max_retries": 1},
    }
    for key, value in overrides.items():
        data[key] = {**data[key], **value} if isinstance(value, dict) else value
    return Config.model_validate(data)


def bot(answer: Callable[[str], str], tools: tuple[str, ...] = ()) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        message = json.loads(request.content)["message"]
        return httpx.Response(200, json={"reply": answer(message), "tools": list(tools)})

    return httpx.MockTransport(handle)


@pytest.fixture
def config() -> Config:
    return make_config()


async def no_sleep(_: float) -> None:
    return None
