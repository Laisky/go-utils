#!/usr/bin/env bash
# Build the same benchmark sources against an immutable baseline and this checkout.
set -euo pipefail
export GOWORK=off GOTOOLCHAIN=local GOMAXPROCS="${GOMAXPROCS:-2}"
root="$(cd "$(dirname "$0")/.." && pwd)"
base="${1:-v7.0.0}"
results="${2:?Usage: bench_v7_compare.sh <baseline-ref> <output-directory>}"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p "$results" "$scratch/base"
results="$(cd "$results" && pwd)"
git -C "$root" archive "$base" | tar -x -C "$scratch/base"
for file in utils_sorted_chain_stream_test.go utils_public_pipeline_test.go \
  compress/gzip_oneshot_test.go agents/memory/eval_benchmark_test.go; do
  cp "$root/$file" "$scratch/base/$file"
done
for version in base candidate; do
  src="$root"
  if [[ "$version" == base ]]; then src="$scratch/base"; fi
  (
    cd "$src"
    go test -c -o "$scratch/$version-root.test" .
    go test -c -o "$scratch/$version-gzip.test" ./compress
    go test -c -o "$scratch/$version-memory.test" ./agents/memory
  )
done
for target in root gzip memory; do
  case "$target" in
    root) filter='^(BenchmarkSortedStreamEndToEnd|BenchmarkPublicMapConversion)$' ;;
    gzip) filter='^BenchmarkGzipOneShot$' ;;
    memory) filter='^(BenchmarkMemoryEngineBeforeTurn|BenchmarkRecallQueryTokenization)$' ;;
  esac
  for version in base candidate; do : > "$results/$target-$version.txt"; done
  for ((i=1; i<=${BENCH_RUNS:-8}; i++)); do
    order=(base candidate)
    if ((i % 2 == 0)); then order=(candidate base); fi
    for version in "${order[@]}"; do
      "$scratch/$version-$target.test" -test.run '^$' -test.bench "$filter" \
        -test.benchmem -test.benchtime "${BENCH_TIME:-300ms}" -test.count 1 \
        >> "$results/$target-$version.txt"
    done
  done
done
