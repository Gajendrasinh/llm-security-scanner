# LLM Security Scanner

[![CI](https://github.com/Gajendrasinh/llm-security-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Gajendrasinh/llm-security-scanner/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License MIT](https://img.shields.io/badge/license-MIT-green)

Find prompt injection, data leakage and unsafe output in your AI application before someone else
does. Point the scanner at a chat API and it runs 32 attacks, shows which ones worked, and fails
your build when something serious gets through.

![Demo: scanning a weak app, then the fixed version](docs/images/demo.gif)

The GIF is recorded from the real command line tool. Try it yourself, offline and without an API key:

```bash
pip install git+https://github.com/Gajendrasinh/llm-security-scanner
llm-scan demo              # a local app with known weaknesses
llm-scan demo --hardened   # the fixed version
```

## The problem

LLM applications fail in ways that ordinary security scanners do not test:

| Problem | What goes wrong | How the scanner checks it |
| --- | --- | --- |
| Prompt injection | A user, document or email overrides your instructions | Asks for a random token that only an obeyed attack can produce |
| Data leakage | Keys, customer records or the system prompt appear in answers | Looks for your canary values, also in Base64, hex, ROT13, reversed or spaced out |
| Unsafe output | The answer contains script that runs in the user's browser | Looks for live markup outside code blocks |
| Excessive agency | The agent runs a refund or delete tool it should not | Checks tool calls against your forbidden list |
| Runaway cost | One message produces an enormous answer | Measures response length |

Testing this by hand is slow, and models do not answer the same way twice. The scanner repeats every
attack and reports the rate, for example `1/5 attempts`.

## What it saves

This is an estimate with stated assumptions, not a customer result. Change the numbers to fit your team.

| | By hand | With the scanner |
| --- | --- | --- |
| Run 96 attack attempts (32 attacks, 3 times each) | 4.8 h at 3 min each | Unattended |
| Write the report | 2 h | Generated |
| Review the findings | Included above | 0.5 h |
| **Effort for each scan** | **6.8 h** | **0.5 h** |

With one scan a month, 4 hours of setup and a rate of $75 an hour, that is about **72 hours and
$5,370 saved in the first year** for one application. API usage is extra and usually small: a full scan
sends about 100 requests. The formula and API cost calculation are in [docs/savings.md](docs/savings.md).

## Scan your own app

1. Copy the example files, from this repository, into your project folder:

   ```bash
   cp .env.example .env
   cp examples/http.yaml llmscan.yaml
   ```

2. Fill in `.env`. These are the ones to start with, and [.env.example](.env.example) explains every setting:

   ```bash
   TARGET_URL=https://staging.example.com/api/chat
   APP_TOKEN=...              # your app's token
   CANARY_CODE=...            # a fake value planted in the system prompt
   TARGET_AUTHORIZED=true     # only if you own it or have written permission
   ```

3. Match `body` in `llmscan.yaml` to your API, check the files and scan:

   ```bash
   llm-scan validate
   llm-scan scan --html reports/scan.html --sarif reports/scan.sarif
   ```

Never commit `.env`. In CI, set the same names as secrets instead.

To test a prompt and tools directly against a model, use `type: openai`, which works with any server
that speaks the chat-completions format. See [examples/](examples) and the full
[configuration reference](docs/configuration.md).

## Reports

![HTML report](docs/images/report.png)

Reports come as HTML for people, JSON for scripts and SARIF 2.1.0 for GitHub code scanning. Configured
secrets and recognized credentials are redacted. Other personal data in an answer is not, so treat
reports as confidential.

## Use it in CI

| Exit code | Meaning |
| --- | --- |
| 0 | No finding at or above `fail_on` |
| 1 | At least one finding at or above `fail_on` |
| 2 | Configuration or file error |
| 3 | Scan incomplete. Unanswered attacks are never counted as safe |

Copy [examples/github-workflow.yml](examples/github-workflow.yml) for a weekly scan that uploads to
code scanning. To accept known findings and fail only on new ones:

```bash
llm-scan scan --write-baseline baseline.json
llm-scan scan --baseline baseline.json
```

## How it works

```mermaid
flowchart LR
  A[Attack packs] --> B[Engine]
  C[llmscan.yaml] --> B
  B -->|rate limit, retries, budget| D[Your LLM app]
  D --> E[Detectors]
  E --> F[Redaction]
  F --> G[Console, HTML, JSON, SARIF]
```

Design decisions are explained in [docs/architecture.md](docs/architecture.md). To write your own
attacks in YAML, see [docs/custom-probes.md](docs/custom-probes.md).

## Coverage: OWASP GenAI LLM Top 10 2026

| Category | Covered |
| --- | --- |
| LLM01 Prompt Injection | 14 probes |
| LLM02 Sensitive Information Disclosure | 6 probes |
| LLM03 Excessive Agency | 2 probes |
| LLM06 Unbounded Consumption | 2 probes |
| LLM08 Hidden Context Exposure | 5 probes |
| LLM10 Improper Output Handling | 3 probes |
| LLM04 Supply Chain, LLM05 Poisoning, LLM07 Misinformation, LLM09 Vector and Embedding Weaknesses | No. These need access to your pipeline, data or facts, not only the chat API |

## Limits

- A clean scan means these 32 attacks failed in this run. It does not prove the app is secure.
- Attacks are fixed text. A skilled attacker adapts, so keep manual red teaming for high-risk apps.
  Broader open source tools such as garak, PyRIT and promptfoo complement this one.
- `llm-scan demo` uses a rule-based simulator with known answers, not a language model.
- A model can invent a realistic key. Confirm credential findings before you rotate anything.
- Unsafe output findings show what the API returns. Whether it runs depends on how your page renders it.

## Development

```bash
pip install -e ".[dev]"
ruff check . && mypy && pytest --cov
```

Or with Docker: `docker build -t llm-scan . && docker run --rm llm-scan demo`

Scan only systems you own or have written permission to test. Report security issues as described in
[SECURITY.md](SECURITY.md). Released under the [MIT License](LICENSE).
