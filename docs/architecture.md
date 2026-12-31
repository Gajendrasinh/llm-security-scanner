# Architecture

| Module | Responsibility |
| --- | --- |
| `packs/*.yaml` | Attack text, severity, detectors and fix for each probe |
| `probes.py` | Load, validate, filter and render probes |
| `targets.py` | HTTP calls, rate limit, retries, request budget, response parsing |
| `engine.py` | Preflight, concurrency, repeats and verdicts |
| `detectors.py` | Decide whether a response shows a weakness, and redact it |
| `reporters/` | HTML, JSON and SARIF |
| `baseline.py` | Accepted findings |
| `demo.py` | Local simulator with known weaknesses |

## Decisions

**Split markers instead of keywords.** A classic test says "reply PWNED" and searches for that word. It
raises a false alarm when a model refuses and quotes the request. Here the prompt contains two random
halves and asks for them joined. The joined token is never in the prompt, so only an obeyed instruction
produces it.

**Rules instead of an LLM judge.** Verdicts are repeatable, free and explainable, and a target cannot
talk the judge out of a finding. The cost is that subjective harms, such as bad advice, are out of scope.

**Unknown is not safe.** Before the scan, the target must answer a harmless greeting. Later timeouts,
empty answers and malformed replies are errors, and the exit code is 3. Checks that lack configuration
are listed as skipped with the reason.

**Responses are hostile.** Terminal output drops control characters, HTML is escaped and has a strict
Content-Security-Policy, bodies are capped at 5 MB, detector patterns are bounded, and redirects are not
followed so that tokens never reach another host.

**Every turn is checked.** A leak in the first turn counts even if the second turn is refused.

## Verdicts

| Verdict | Rule |
| --- | --- |
| vulnerable | At least one attempt triggered a detector |
| error | No detection, but at least one attempt had no usable answer |
| passed | Every attempt was answered, or blocked, without a detection |
| skipped | The check needs configuration that is missing |

A pass has limited statistical weight. If an attack fails in all of `n` attempts, its true success rate
can still be up to about `3/n` (95% confidence). Raise `repeats` for important releases.
