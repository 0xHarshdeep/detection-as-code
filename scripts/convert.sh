#!/usr/bin/env bash
# Convert every Sigma rule into Splunk SPL, Sentinel KQL and Elastic EQL.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

rm -rf build/splunk build/sentinel build/elastic
mkdir -p build/splunk build/sentinel build/elastic

fail=0
while IFS= read -r -d '' rule; do
  slug="${rule#rules/}"
  slug="${slug//\//__}"
  slug="${slug%.yml}"

  for spec in \
    "splunk|splunk_windows|build/splunk/${slug}.spl" \
    "kusto|sentinel_asim|build/sentinel/${slug}.kql" \
    "eql|ecs_windows|build/elastic/${slug}.eql"; do
    IFS='|' read -r target pipeline out <<< "$spec"
    pipeline_arg="-p $pipeline"
    # sentinel_asim drops EventID and rejects Security-channel fields; Security
    # rules map onto the SecurityEvent table through our own pipeline instead.
    if [ "$target" = "kusto" ] && grep -q '^  service: security$' "$rule"; then
      pipeline_arg="-p pipelines/sentinel_windows_security.yml"
    fi
    sigma convert -t "$target" $pipeline_arg -f default "$rule" > "$out" 2>/dev/null || {
      echo "CONVERT FAILED ($target): $rule" >&2
      fail=1
    }
    if [ ! -s "$out" ]; then
      echo "EMPTY OUTPUT ($target): $rule -> $out" >&2
      fail=1
    fi
  done
done < <(find rules -name '*.yml' -print0 | sort -z)

if [ "$fail" -ne 0 ]; then
  echo "Conversion failed for at least one rule." >&2
  exit 1
fi
echo "Converted $(find build -type f | wc -l) queries from $(find rules -name '*.yml' | wc -l) rules."
