# RIFTAVYR handbook

**RIFTAVYR** is an open-source, scope-enforced web application and API security assessment pipeline. This handbook explains how to install it, run it, read its results and work on its code.

> Use RIFTAVYR only on systems you own or are explicitly authorised in writing to test.

## Start here

| I want to... | Read |
|---|---|
| Run my first scan | [Quickstart](quickstart.md) |
| Install natively or with Docker | [Installation](installation.md) |
| Know every command and flag, or use CI | [Usage](usage.md) |
| Edit config, scope, identities or permissions | [Configuration reference](reference.md) |
| See what each of the 30 stages does | [Stages](stages.md) |
| See which external tools are used | [Integrated tools](tools.md) |
| Understand the design | [Architecture](architecture.md) |
| Understand the safety controls | [Safety](safety.md) |
| Set up AI, QITO, browser worker, Burp, MCP | [Integrations](integrations.md) |
| Browse a run in the dashboard | [Dashboard](dashboard.md) |
| Review self-improvement proposals | [Evolution](evolution.md) |
| Contribute | [Development](development.md), [Implementation ledger](implementation_ledger.md), [Versioning](VERSIONING.md) |

## Two questions worth keeping separate

*Did the work finish?* Check stage statuses and `coverage_summary.json`. *What does the evidence establish?* Read the finding, its verification record and the artifacts. A completed stage can still produce an unconfirmed observation, and a zero exit code does not prove full coverage.

[Source repository](https://github.com/ELAVYNOR/RIFTAVYR.git)
