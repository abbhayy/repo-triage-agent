# Repo Triage Agent

A bounded, read-only software engineering agent that reviews a repository's
documentation, tests, and CI signals. Inspired by practical repository triage
and AI evaluation workflows. No shell execution, file-writing tool, or arbitrary
network browsing is available to the planner.

## Architecture

```mermaid
flowchart LR
    U[CLI request] --> A[Bounded agent loop]
    A <--> P[Offline planner or Groq model]
    A --> V[Tool allowlist and argument validation]
    V --> L[List repository files]
    V --> R[Read allowed text files]
    V --> Q[Inspect quality signals]
    L --> A
    R --> A
    Q --> A
    A --> E[Report and hashed tool trace]
```

## Run locally

Python 3.11+; standard library only.

```sh
python agent.py . --mode offline
python agent.py . --mode offline --json
python -m unittest -v
```

Offline mode is a deterministic baseline, not an AI model. It lets you see the
agent loop using local repository metadata without credentials or network calls.

### Optional LLM mode

Set the Groq API key in your shell environment (never commit the key), then run:

```sh
python agent.py /path/to/public/repo --mode groq --allow-remote
```

The model can request a limited set of read-only tools. LLM mode transmits selected
repository text to Groq; only use repositories whose contents you're authorized
to share. Set GROQ_MODEL to choose a supported tool-calling model. See
[Groq tool-use docs](https://console.groq.com/docs/tool-use/overview).

## Engineering features

- Bounded step count, file count, individual read size, and HTTP response size.
- Path confinement, symlink blocking, secret-like filenames excluded.
- Redaction of common secret formats, not a complete secret scanner.
- Explicit remote-mode consent, provider timeout, and sanitized errors.
- Structured JSON report and trace containing tool names, outcomes, sizes and
  hashes, not raw tool results.
- Offline unit tests for the planner loop, tool validation, secret redaction,
  traversal, symlinks and budget limits.

## Limitations

A report is not proof of passing tests or security. The agent does not run builds
or analyze generated artifacts. Repository text may contain prompt injection;
the read-only allowlist reduces impact but does not guarantee correct outputs.
The live Groq provider requires a user's API key and has not been exercised in
offline tests. A production rollout should add access controls, observability,
rate limits and evaluation on a representative repository set.
