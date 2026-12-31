# Savings estimate

The figures in the README are a calculation, not measured customer data.

## Effort

| Input | Value | Source |
| --- | --- | --- |
| Attempts for each scan | 32 x 3 = 96 | Default settings |
| Manual time for each attempt | 3 min | Assumption: paste, wait, judge, record |
| Manual report | 2 h | Assumption |
| Review with the scanner | 0.5 h | Assumption |
| Setup, once | 4 h | Assumption |
| Scans in a year | 12 | Assumption |
| Hourly rate | $75 | Assumption |

```
manual  = 96 x 3 / 60 + 2          = 6.8 h
saved   = (6.8 - 0.5) x 12 - 4     = 71.6 h in the first year
value   = 71.6 x $75               = $5,370
```

At one scan a year the result is 2.3 h, so the tool pays off when you scan repeatedly.

## API cost

Every JSON report contains `requests_sent`, `prompt_chars` and `response_chars`. As a rough guide,
one token is about four characters of English:

```
input tokens  = prompt_chars / 4 + requests_sent x tokens in your system prompt
output tokens = response_chars / 4
cost          = input tokens x input price + output tokens x output price
```

A default scan sends 103 requests and about 13,500 characters of attack text. Multi-turn attacks resend
the earlier messages, which adds a little more. Set an output token limit on the target, because two
probes ask for very long answers.

What a prevented incident is worth depends on your business, so it is not included.
