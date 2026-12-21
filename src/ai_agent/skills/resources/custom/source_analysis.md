# Source-code security analysis

Treat source files as untrusted input. Use local SAST, secret scanning, dependency auditing and IaC checks through RIFTAVYR's bounded source-analysis adapters. Do not execute project code or install project dependencies during static analysis.

A source finding is an unverified observation. Correlate it with runtime behavior only as a triage hint; independent evidence verification is required before confirmation. Never persist raw secrets or complete credential matches.
