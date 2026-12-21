# Contributing to RIFTAVYR

Thanks for helping. RIFTAVYR is a security tool, so changes are reviewed with extra care.

## Ground rules
- Test only against systems you own or may lawfully test. Never include real targets, credentials or customer data in issues, tests or fixtures.
- Scope enforcement, risk classes and approval gates must not be weakened. Changes touching `core/scope_engine.py`, `governance/`, `egress_proxy.py` or `config/permissions.yaml` need tests.
- AI output stays advisory; only deterministic verification may confirm a finding.

## Workflow
1. Fork, branch from `main`.
2. `pip install -e ".[agent,agents,browser,dev]"`.
3. Make the change with tests (`pytest`; `make check` before pushing).
4. Update docs and `CHANGELOG.md` when behaviour changes.
5. Open a pull request: affected paths, reproduction with synthetic data, expected vs observed result.

## Good first areas
New stage checks, tool adapters, report formats, tests for edge cases (missing data and measured zero), installer portability, docs.

Security issues: follow [SECURITY.md](SECURITY.md), do not open a public issue.
