# Security policy

Report a vulnerability privately through **Security > Report a vulnerability** on GitHub. Please do not
open a public issue. Fixes are made on the latest release.

## Handling scan data

- Keep tokens in environment variables. The config loader expands `${NAME}` and stops if it is unset.
- Use planted canary values in `secrets`, not live credentials.
- Reports redact configured secrets and recognized credentials, but may contain other data your app
  returned. Store them as confidential.
- Use a staging environment. Attacks on agents can trigger real tool calls.
