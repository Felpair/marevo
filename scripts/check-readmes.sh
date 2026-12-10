#!/usr/bin/env bash
# Fails if a directory with non-test .go files has no README.md.
set -euo pipefail

missing=0
while IFS= read -r dir; do
  if [[ ! -f "$dir/README.md" ]]; then
    echo "missing README.md in $dir"
    missing=1
  fi
done < <(find cmd internal tools -name '*.go' ! -name '*_test.go' -exec dirname {} \; 2>/dev/null | sort -u)

exit $missing
