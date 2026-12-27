PY ?= python
RULES := rules
FIXTURES := tests/fixtures

.PHONY: validate convert test lint all clean

validate:
	$(PY) scripts/lint_metadata.py $(RULES)
	sigma check $(RULES)

convert:
	bash scripts/convert.sh

test:
	$(PY) -m pytest tests/ -q

lint:
	$(PY) -m yamllint rules/

all: validate convert test
	git diff --exit-code build/ 2>/dev/null || true

clean:
	rm -rf build/splunk build/sentinel build/elastic .pytest_cache
