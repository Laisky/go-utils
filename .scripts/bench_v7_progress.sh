#!/usr/bin/env bash
# Build identical workloads from two immutable checkpoints and the current checkout.
set -euo pipefail
export GOWORK=off GOTOOLCHAIN=local GOMAXPROCS="${GOMAXPROCS:-2}"
root="$(cd "$(dirname "$0")/.." && pwd)"
release="${1:?Usage: bench_v7_progress.sh <release-ref> <first-pass-ref> <output-directory>}"
first="${2:?Missing first-pass ref}"
out="${3:?Missing output directory}"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p "$out"
out="$(cd "$out" && pwd)"
for stage in release first second; do
  src="$root"
  if [[ "$stage" != second ]]; then
    ref="$release"
    if [[ "$stage" == first ]]; then ref="$first"; fi
    src="$scratch/$stage"
    mkdir -p "$src"
    git -C "$root" archive "$ref" | tar -x -C "$src"
    for file in algorithm/topk_pipeline_test.go compress/stream_lifecycle_test.go \
      compress/gzip_oneshot_test.go utils_sorted_chain_stream_test.go; do
      cp "$root/$file" "$src/$file"
    done
  fi
  (
    cd "$src"
    go test -c -o "$scratch/$stage-topk.test" ./algorithm
    go test -c -o "$scratch/$stage-compress.test" ./compress
    go test -c -o "$scratch/$stage-merge.test" .
  )
  for suite in topk stream gzip merge; do : > "$out/$stage-$suite.txt"; done
done
for ((i=0; i<${BENCH_RUNS:-9}; i++)); do
  case $((i % 3)) in
    0) order=(release first second) ;;
    1) order=(first second release) ;;
    2) order=(second release first) ;;
  esac
  for stage in "${order[@]}"; do
    for suite in topk stream gzip merge; do
      binary="$suite"
      case "$suite" in
        topk) filter='^BenchmarkTopKPublicPipeline$' ;;
        stream) binary=compress; filter='^BenchmarkStreamingGzipLifecycle$' ;;
        gzip) binary=compress; filter='^BenchmarkGzipOneShot$/^(compress|decompress)$/^64KiB$' ;;
        merge) filter='^BenchmarkSortedStreamEndToEnd$/^streams=32$' ;;
      esac
      "$scratch/$stage-$binary.test" -test.run '^$' -test.bench "$filter" -test.benchmem \
        -test.benchtime "${BENCH_TIME:-150ms}" -test.count 1 >> "$out/$stage-$suite.txt"
    done
  done
done
