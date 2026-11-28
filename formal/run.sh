#!/usr/bin/env bash
# Run every ProVerif model with a timeout; write outputs to formal/out/.
# Usage: formal/run.sh [file.pv ...]   (default: all models)
# Env: PV_TIMEOUT (seconds, default 600), PROVERIF (binary, default proverif).
set -u
here="$(cd "$(dirname "$0")" && pwd)"
pv_dir="$here/proverif"
out_dir="$here/out"
mkdir -p "$out_dir"
timeout_s="${PV_TIMEOUT:-600}"
proverif="${PROVERIF:-proverif}"

if ! command -v "$proverif" >/dev/null 2>&1; then
  echo "proverif not found (set PROVERIF=/path/to/proverif)" >&2
  exit 2
fi

if [ "$#" -gt 0 ]; then
  files=("$@")
else
  files=(ingest.pv ingest_broken_origin.pv equiv_ack.pv equiv_type.pv)
fi

"$proverif" -help 2>&1 | head -n 1 > "$out_dir/VERSION" || true
status=0
for f in "${files[@]}"; do
  name="$(basename "$f" .pv)"
  path="$f"; [ -f "$path" ] || path="$pv_dir/$f"
  log="$out_dir/$name.txt"
  start=$(date +%s.%N)
  timeout "$timeout_s" "$proverif" "$path" > "$log" 2>&1
  rc=$?
  end=$(date +%s.%N)
  secs=$(awk -v a="$start" -v b="$end" 'BEGIN{printf "%.2f", b-a}')
  if [ "$rc" -eq 124 ]; then
    echo "DID NOT TERMINATE within ${timeout_s}s" >> "$log"
    echo "== $name: did not terminate (${timeout_s}s)"
  else
    echo "== $name: exit $rc, ${secs}s"
    [ "$rc" -ne 0 ] && status=1
  fi
  echo "wall_time_s=$secs exit=$rc" >> "$log"
  grep -E '^(RESULT|Verification summary)|^Query ' "$log" | sed 's/^/   /'
done
exit $status
