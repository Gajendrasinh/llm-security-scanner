# Changelog

## 1.1.0

- Settings can come from a `.env` file. `.env.example` lists all of them
- `${NAME:-default}` and comma-separated lists in config files
- Fixed: malformed JSON from a target could crash the scan. Unexpected failures now exit with 3

## 1.0.0

- 32 probes mapped to the OWASP GenAI LLM Top 10 2026
- HTTP and chat-completions targets, multi-turn attacks and tool call checks
- HTML, JSON and SARIF reports with redaction
- Baselines, CI exit codes and an offline demo
