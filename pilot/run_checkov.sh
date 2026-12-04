#!/usr/bin/env bash
# Rerun the Nov 18 pilot: print the failed Checkov check IDs for each pilot case.
set -euo pipefail
cd "$(dirname "$0")"
for d in cases/*/; do
  n=$(basename "$d")
  ids=$(checkov -d "$d" --framework terraform -o json --quiet --skip-download --soft-fail 2>/dev/null | python3 -c '
import sys, json
d = json.load(sys.stdin)
d = d[0] if isinstance(d, list) else d
f = d.get("results", {}).get("failed_checks", [])
print(" ".join(sorted({c["check_id"] for c in f})) or "NONE")' 2>/dev/null || echo "NONE")
  printf "%-22s %s\n" "$n" "$ids"
done
