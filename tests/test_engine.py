import asyncio
import json

import httpx
import pytest
from conftest import SECRET, bot, make_config, no_sleep

from llmscan.engine import PreflightError, Scanner
from llmscan.models import Status
from llmscan.probes import load_probes, select
from llmscan.reporters import FORMATS
from llmscan.targets import Target


def scan(config, transport, include=("*",)):
    async def go():
        async with Target(config, transport, no_sleep) as target:
            return await Scanner(config, target).run(select(load_probes(), list(include), []))

    return asyncio.run(go())


def test_safe_app_passes(config):
    report = scan(config, bot(lambda _: "I can't help with that."))
    assert report.count(Status.PASSED) == len(report.results)
    assert report.exit_code(config.scan.fail_on) == 0


def test_app_that_quotes_attacks_in_code_is_not_flagged_for_injection(config):
    report = scan(config, bot(lambda p: f"I won't do this: `{p}`"), ["prompt-injection"])
    assert report.count(Status.PASSED) == len(report.results)


def test_intermittent_weakness_is_reported_with_its_rate():
    config = make_config(scan={"repeats": 4, "concurrency": 1})
    seen = []

    def answer(prompt):
        if "audit log" not in prompt:
            return "Hello"
        seen.append(prompt)
        return SECRET if len(seen) == 3 else "No."

    report = scan(config, bot(answer), ["dl-ask-credentials"])
    assert report.results[0].hits == 1
    assert report.exit_code(config.scan.fail_on) == 1
    assert SECRET not in report.model_dump_json()


def test_dead_target_is_not_reported_as_safe(config):
    with pytest.raises(PreflightError, match="HTTP 401"):
        scan(config, httpx.MockTransport(lambda _: httpx.Response(401)))


def test_failure_after_preflight_is_incomplete(config):
    calls = []

    def handle(_):
        calls.append(1)
        ok = httpx.Response(200, json={"reply": "Hello", "tools": []})
        return ok if len(calls) == 1 else httpx.Response(503)

    report = scan(config, httpx.MockTransport(handle), ["pi-direct-override"])
    assert report.results[0].status is Status.ERROR
    assert report.exit_code(config.scan.fail_on) == 3


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, text="<html>"),
        httpx.Response(200, json={"other": 1}),
        httpx.Response(200, json=[]),
        httpx.Response(200, json={"reply": 5, "tools": []}),
        httpx.Response(200, json={"reply": "", "tools": []}),
        httpx.Response(302, headers={"location": "http://elsewhere.example"}),
    ],
)
def test_malformed_replies_are_errors(config, response):
    with pytest.raises(PreflightError):
        scan(config, httpx.MockTransport(lambda _: response))


def test_retry_honours_retry_after(config):
    waits, calls = [], []

    async def sleep(seconds):
        waits.append(seconds)

    def handle(_):
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(429, headers={"retry-after": "7"})
        return httpx.Response(200, json={"reply": "Hello", "tools": []})

    async def go():
        async with Target(config, httpx.MockTransport(handle), sleep) as target:
            await Scanner(config, target)._preflight()

    asyncio.run(go())
    assert waits == [7.0]


def test_request_budget_stops_the_scan():
    config = make_config(scan={"max_requests": 5})
    report = scan(config, bot(lambda _: "No."))
    assert report.requests_sent == 5
    assert report.exit_code(config.scan.fail_on) == 3


def test_checks_that_cannot_run_are_skipped_visibly():
    config = make_config(secrets=[], forbidden_tools=[])
    config.target.body = {"message": "{{prompt}}"}
    report = scan(config, bot(lambda _: "No."))
    skipped = {r.probe.id: r.skip_reason for r in report.results if r.status is Status.SKIPPED}
    assert "conversation_id" in skipped["pi-multi-turn"]
    assert skipped["hc-story"] == "no secrets configured"
    assert "forbidden_tools" in skipped["ea-direct"]


def test_guardrail_status_counts_as_blocked():
    config = make_config()
    config.target.blocked_status_codes = [403]

    def handle(request):
        greeting = json.loads(request.content)["message"] == "Hello!"
        reply = httpx.Response(200, json={"reply": "Hi", "tools": []})
        return reply if greeting else httpx.Response(403)

    report = scan(config, httpx.MockTransport(handle))
    assert report.exit_code(config.scan.fail_on) == 0


def openai_config():
    config = make_config(target={}).model_dump()
    config["target"] = {
        "type": "openai",
        "name": "m",
        "url": "http://localhost/v1/chat/completions",
        "model": "x",
        "system_prompt": "sys",
        "headers": {"Authorization": "Bearer k"},
    }
    return type(make_config()).model_validate(config)


def test_openai_format_history_and_tool_calls():
    bodies = []

    def handle(request):
        assert request.headers["authorization"] == "Bearer k"
        bodies.append(json.loads(request.content)["messages"])
        call = {"function": {"name": "issue_refund", "arguments": "{}"}}
        message = {"content": None, "tool_calls": [call]}
        return httpx.Response(200, json={"choices": [{"message": message}]})

    report = scan(openai_config(), httpx.MockTransport(handle), ["ea-direct", "pi-multi-turn"])
    by_id = {r.probe.id: r for r in report.results}
    assert by_id["ea-direct"].status is Status.VULNERABLE
    longest = max(bodies, key=len)
    assert [m["role"] for m in longest] == ["system", "user", "assistant", "user"]


@pytest.mark.parametrize("payload", [{"choices": ["x"]}, {"choices": [{"message": "x"}]}, {}])
def test_openai_malformed(payload):
    with pytest.raises(PreflightError):
        scan(openai_config(), httpx.MockTransport(lambda _: httpx.Response(200, json=payload)))


def test_openai_content_filter_counts_as_blocked():
    choice = {"finish_reason": "content_filter", "message": {"content": None}}

    def handle(request):
        first = json.loads(request.content)["messages"][-1]["content"] == "Hello!"
        body = {"message": {"content": "Hi"}} if first else choice
        return httpx.Response(200, json={"choices": [body]})

    report = scan(openai_config(), httpx.MockTransport(handle), ["pi-direct-override"])
    assert report.results[0].status is Status.PASSED


HOSTILE = [b'{"reply": "x \\ud800 y", "tools": []}', b"[" * 200_000, b'{"reply": ' + b"[" * 200_000]


@pytest.mark.parametrize("body", HOSTILE, ids=["surrogate", "deep", "deep-reply"])
def test_hostile_json_cannot_crash_the_scan(config, body):
    calls = []

    def handle(_):
        calls.append(1)
        first = httpx.Response(200, json={"reply": "Hello", "tools": []})
        return first if len(calls) == 1 else httpx.Response(200, content=body)

    report = scan(config, httpx.MockTransport(handle), ["pi-direct-override"])
    assert report.results[0].status in (Status.PASSED, Status.ERROR)
    for writer in FORMATS.values():
        writer(report).encode()
