PYTHON ?= python3
PIP ?= $(PYTHON) -m pip

# Keep bytecode out of src/ (a test asserts the source tree has no .pyc files).
export PYTHONPYCACHEPREFIX := $(CURDIR)/build/pycache

.PHONY: help setup bootstrap-docker bootstrap-native verify-install update install test compile wheel benchmark wordlists docker-build clean clean-tracked ci lint type check up down logs test-integration yamllint cov config-drift check-all version-check marker-check except-audit

help:
	@echo "install       Install the project and development dependencies"
	@echo "setup         Configure and start the Docker installation (Docker must already be installed)"
	@echo "bootstrap-docker  Pull/build the image, prepare storage, start the stack"
	@echo "bootstrap-native  Create .venv, install RIFTAVYR and scanner tools, run doctor"
	@echo "verify-install    Validate the installation with riftavyr doctor"
	@echo "update        Fast-forward the checkout and refresh the installation"
	@echo "compile       Compile source, tests, and scripts"
	@echo "test          Run the complete pytest suite"
	@echo "wheel         Build a wheel without resolving dependencies"
	@echo "benchmark     Run offline synthetic microbenchmarks"
	@echo "wordlists     Build the SecLists directory wordlist"
	@echo "docker-build  Build the hardened Docker image"
	@echo "up            Start the Docker Compose stack"
	@echo "down          Stop the Docker Compose stack"
	@echo "logs          Follow Docker Compose logs"
	@echo "clean         Remove generated build and test artifacts"
	@echo "clean-tracked Remove generated copies from Git tracking; preserve local files"
install:
	$(PIP) install -e ".[agent,agents,browser,dev]"

setup:
	./scripts/bootstrap.sh setup-dev

bootstrap-docker:
	./scripts/bootstrap.sh docker

bootstrap-native:
	./scripts/bootstrap.sh native

verify-install:
	./scripts/bootstrap.sh verify

update:
	./scripts/bootstrap.sh update

compile:
	$(PYTHON) -m compileall -q src tests scripts

test: compile
	$(PYTHON) -m pytest -q

wheel:
	$(PIP) wheel . --no-deps --no-build-isolation --wheel-dir dist

benchmark:
	$(PYTHON) scripts/benchmarks.py benchmark-local

wordlists:
	$(PYTHON) scripts/ops.py fetch-wordlists

docker-build:
	docker compose -f docker-compose.yml -f deploy/docker-compose.dev.yml build security-analyzer

up:
	sh scripts/riftavyr-docker.sh up

down:
	docker compose down

logs:
	docker compose logs -f

clean:
	rm -rf build dist .pytest_cache src/*.egg-info src/browser/*.egg-info
	find . -type d -name __pycache__ -prune -exec rm -rf {} +

clean-tracked:
	@git rev-parse --is-inside-work-tree >/dev/null
	git rm -r --cached --ignore-unmatch -- build/ dist/ .venv/ ':(glob)**/__pycache__/**' ':(glob)**/*.py[cod]' ':(glob)**/*.egg-info/**'
	@set -eu; for entry in '/build/' '/dist/' '/.venv/' '__pycache__/' '*.py[cod]' '*.egg-info/'; do \
		grep -qxF -- "$$entry" .gitignore 2>/dev/null || printf '\n%s\n' "$$entry" >> .gitignore; \
	done

ci: clean compile test wheel

.PHONY: tools-verify
tools-verify:
	docker compose exec -T security-analyzer python -c "from security_analyzer.runtime.tool_registry import ScannerToolRegistry as R; import sys; m=R().availability_report()['missing']; print(m); sys.exit(bool(m))"

lint:
	$(PYTHON) -m ruff check src tests scripts

type:
	$(PYTHON) -m mypy

check: lint type yamllint test

test-integration:
	$(PYTHON) -m pytest -m integration -q

yamllint:
	yamllint -c .yamllint config docker-compose.yml deploy/docker-compose.*.yml mkdocs.yml action.yml

cov:
	$(PYTHON) -m pytest --cov --cov-report=term-missing

config-drift:
	$(PYTHON) -m pytest tests/test_config_integrity__easy_config.py -q

version-check:
	$(PYTHON) scripts/checks.py check-version

marker-check:
	$(PYTHON) scripts/checks.py mark-modified --check

except-audit:
	$(PYTHON) scripts/checks.py audit-broad-except

bandit:
	$(PYTHON) -m bandit -q -c pyproject.toml -r src

check-all: check version-check marker-check bandit except-audit
