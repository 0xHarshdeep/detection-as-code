PY ?= python
RULES := rules
FIXTURES := tests/fixtures

.PHONY: validate convert test dettest fixtures all clean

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

all: validate convert test

clean:
	rm -rf build/splunk build/sentinel build/elastic .pytest_cache
