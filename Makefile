PY ?= python
RULES := rules

.PHONY: validate convert test all clean

validate:
	$(PY) scripts/lint_metadata.py $(RULES)
	sigma check $(RULES)

convert:
	bash scripts/convert.sh

test:
	$(PY) -m pytest tests/ -q

all: validate convert test

clean:
	rm -rf build/splunk build/sentinel build/elastic .pytest_cache
