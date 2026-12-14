# Linux/macOS convenience targets. On Windows use the PowerShell commands in README.md.
PYTHON ?= .venv/bin/python

.PHONY: install test lint report scan availability

install:
	python3 -m venv .venv
	$(PYTHON) -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest -q

lint:
	$(PYTHON) -m ruff check bofcheck tests

report:
	$(PYTHON) -m bofcheck build-kb
	$(PYTHON) -m bofcheck report

# samples/vuln.c is meant to fail (exit 1); keep going so all reports are written.
scan:
	-$(PYTHON) -m bofcheck scan samples --format md --format json --format sarif

availability:
	$(PYTHON) -m bofcheck availability
