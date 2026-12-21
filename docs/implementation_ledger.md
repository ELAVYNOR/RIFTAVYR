# Implementation ledger

First place to look when a behaviour regresses. A named test describes intent; a particular result belongs in its test report.

| Behaviour | Implementation | Regression coverage |
|---|---|---|
| Create missing local files, preserve environment | `src/security_analyzer/core/installer/project_environment.py` | `tests/test_native_install_portability.py` |
| Portable installer actions | `src/security_analyzer/core/installer/` | `tests/test_native_offline_demo.py`, `tests/test_native_runtime_compat.py` |
| Docker installation | `scripts/bootstrap.sh`, `scripts/riftavyr-docker.sh` | `tests/test_docker_installation.py` |
| Cleanup protects private files | `scripts/clean_generated_metadata.py` | see tests matching `hygiene` / `cleanup` |
| Status, provenance, resume | `src/security_analyzer/core/orchestrator.py` | `tests/test_security_analyzer_step13.py` |
| DNS scope, passive intel, Amass v5 | `src/security_analyzer/discovery/` | `tests/test_dns_scope_passive_and_amass_v5.py` |
| Metasploit discovery gating | `src/security_analyzer/exploitation/` | `tests/test_metasploit_automatic_discovery.py` |
| AI transport selection | `src/qito/runtime_config.py`, `src/qito/credentials.py` | `tests/test_qito_runtime_config.py`, `tests/test_qito_credentials.py` |
| Browser transport package | `src/qito/browser_transport.py` | `tests/test_qito_json_browser_roundtrip.py` |
| Model response processing | `src/ai_agent/engine/agent_engine/config/qito_model.py` | `tests/test_ai_agent_step15.py`, `tests/test_ai_agent_step16.py` |
| Browser data privacy | `src/browser/security/` | `tests/test_browser_step9.py` |
| Dashboard summaries | `src/frontend/projection.py` | `tests/frontend/test_component_summaries.py` |
| Recorded-run inspection | `src/frontend/recorded.py`, `src/frontend/monitor.py` | `tests/frontend/test_step04.py` |
| Demo data excluded from packages | `pyproject.toml`, `MANIFEST.in` | `tests/frontend/test_step04_packaging.py` |
| Local storage and results | `src/riftavyr_local/` | `tests/test_local_storage_and_results.py` |
| Worker message shape | `src/riftavyr_evolution/internal/protocol/protocol.go` | `src/riftavyr_evolution/internal/protocol/protocol_test.go` |

## Disputed result

Preserve the test name, interpreter, working directory and settings file. Reproduce with the smallest fixture. Record dependencies on a local profile or provider key. Keep infrastructure failures apart from product assertions.
