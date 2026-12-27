PY ?= python
RULES := rules
FIXTURES := tests/fixtures

.PHONY: validate convert test dettest fixtures coverage all clean

validate:
	$(PY) scripts/lint_metadata.py $(RULES)
	sigma check $(RULES)

convert:
	bash scripts/convert.sh

dettest:
	$(PY) -m dettest $(RULES) $(FIXTURES)

fixtures:
	$(PY) scripts/check_fixtures.py $(RULES) $(FIXTURES)

test:
	$(PY) -m pytest tests/ -q
	$(PY) -m dettest $(RULES) $(FIXTURES)
	$(PY) scripts/check_fixtures.py $(RULES) $(FIXTURES)

coverage:
	$(PY) scripts/build_coverage.py --rules $(RULES) --out reports/coverage.json --md reports/coverage.md
	$(PY) scripts/build_metrics.py --rules $(RULES) --fixtures $(FIXTURES) --build build --out reports/metrics.md

all: validate convert coverage test

clean:
	rm -rf build/splunk build/sentinel build/elastic .pytest_cache
