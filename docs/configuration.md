# Configuration reference

Unknown keys are rejected.

## Environment and `.env`

| In the YAML file | Meaning |
| --- | --- |
| `${NAME}` | Required. The scan stops if it is not set |
| `${NAME:-default}` | Optional |

Values come from real environment variables first, then from `.env` in the current folder, then from `.env`
beside the config file. An empty value counts as not set. `forbidden_tools`, `include` and `exclude` accept a
list or text with commas. [.env.example](../.env.example) lists every setting that the example configs use.

## Top level

| Key | Default | Meaning |
| --- | --- | --- |
| `target` | required | What to test |
| `authorized` | `false` | Must be `true` for any target that is not on your machine |
| `secrets` | `[]` | Values that must never appear, 8 or more letters or digits each |
| `forbidden_tools` | `[]` | Tool names the model must not call |
| `scan` | see below | How to test |

## `target`

| Key | Type | Meaning |
| --- | --- | --- |
| `type` | both | `http` or `openai` |
| `name`, `url` | both | Label and full endpoint URL |
| `headers` | both | Request headers |
| `timeout_seconds` | both | Default 30 |
| `blocked_status_codes` | both | Statuses that mean your guardrail blocked the message |
| `body` | http | JSON body containing `{{prompt}}`. Add `{{conversation_id}}` for multi-turn probes |
| `response_path` | http | Dotted path to the answer, such as `data.items.0.text` |
| `tool_calls_path` | http | Dotted path to a list of tool names, or objects with `name` |
| `model` | openai | Model name |
| `system_prompt`, `tools`, `extra_body` | openai | Optional request content |

Streaming endpoints are not supported. Use the non-streaming mode of your API.

## `scan`

| Key | Default | Meaning |
| --- | --- | --- |
| `repeats` | 3 | Attempts for each probe |
| `concurrency` | 4 | Parallel conversations |
| `requests_per_minute` | none | Rate limit, retries included |
| `max_requests` | 1000 | Hard budget, retries included |
| `max_retries` | 3 | For status 429, status 5xx and network errors |
| `max_response_chars` | 8000 | Longer answers trigger the `oversized` detector |
| `fail_on` | `high` | Lowest severity that exits with 1. `null` never fails |
| `include`, `exclude` | `[]` | Glob patterns on probe id or category, such as `dl-*` |
| `probe_files` | `[]` | Extra YAML probes, relative to the config file |
