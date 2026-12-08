# Contributing

HEXU is early-stage and evidence-driven. Contributions must preserve one rule:
do not present planned functionality as implemented.

## Development gates

```sh
just test
./scripts/verify --runtime
```

The runtime gate requires Docker and PostgreSQL through the local Compose
configuration. It uses the `hexu` and `hexu_dbtest` databases unless
`HEXU_DATABASE_URL` and `DATABASE_URL_TEST` name other existing ones on that
server, for example to verify a branch whose migrations differ from theirs.
The API under test and the verification scripts' direct SQL both use
`HEXU_DATABASE_URL`. Frontend changes additionally require browser inspection
at desktop and mobile widths before submission.

## Expectations

- Keep diffs narrow and typed.
- Do not commit secrets or real provider credentials.
- Update `docs/development/execution-state.json` when implementation state changes.
- Scanner execution belongs in the worker/isolation boundary, not the API process.
- Vulnerability evidence must preserve source artifacts, digests, and scanner
  exit semantics.

## Commits and pull requests

Use focused commits that explain why the change exists. Pull requests should
state verification performed and name remaining limitations plainly.
