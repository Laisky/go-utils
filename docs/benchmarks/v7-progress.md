# go-utils v7 measured progression

**Checkpoints:** [v7.0.0](https://github.com/Laisky/go-utils/tree/7db750bce80a36b373b6acd53b1872c1a2590716) → [pass 1](https://github.com/Laisky/go-utils/tree/59682e1eab0bfcdbe0bfc7e0e1e949a4fda5f9fa) → pass 2 (this revision). See the [pass 1 report](v7-hot-paths.md) for detailed collection, gzip, and memory results.

## Production code size

| Metric | v7.0.0 | Pass 1 | Pass 2 | Pass 2 vs pass 1 | Pass 2 vs release |
| --- | ---: | ---: | ---: | ---: | ---: |
| Physical production Go lines | 44,642 | 44,070 | 44,032 | −38 (−0.09%) | −610 (−1.37%) |
| Nonblank production Go source, parsed without comments and reformatted | 31,923 | 31,737 | 31,701 | −36 (−0.11%) | −222 (−0.70%) |

Tests, generated files and the benchmark report are not production lines. Pass 2 removes duplicated buffered gzip lifecycle and FileIO read/stat plumbing. Top-K adds a small bounded-heap fast path. The repository-wide implementation reduction is still modest; larger gains require retiring or consolidating whole capabilities, not deleting more comments.

## Latency and allocation progression

Medians; all three checkpoints rerun on the same host, not copied from the pass 1 report. Values are **µs/op**. [Raw samples](v7-progress-samples.csv) include B/op and allocs/op. Nine process samples per checkpoint per workload; Go 1.27.4, AMD EPYC 9V74 Linux/amd64, GOMAXPROCS=2, 150 ms per sample, cyclic run order. The top-K and streaming series used CPU affinity 6–7; the merge and one-shot series used 4–5. Compare only within a workload.

| Workload | Release | Pass 1 | Pass 2 | Incremental vs pass 1 | Cumulative vs release |
| --- | ---: | ---: | ---: | ---: | ---: |
| Top-K, random 8,192 inputs, K=32 | 1,710.6 | 1,538.8 | 294.4 | **−80.9%** | **−82.8%** |
| Top-K, random 8,192 inputs, K=4,096 | 2,835.8 | 3,027.1 | 2,322.4 | **−23.3%** | **−18.1%** |
| Top-K, ascending 8,192 inputs, K=32 | 1,316.0 | 1,326.1 | 961.0 | **−27.5%** | **−27.0%** |
| One-shot gzip compress, 64 KiB | 1,393.8 | 162.3 | 154.8 | No detectable change | **−88.9%** |
| One-shot gzip decompress, 64 KiB | 917.2 | 30.9 | 31.2 | No detectable change | **−96.6%** |
| Merge and drain 32 sorted streams | 3,183 | 2,472 | 2,546 | No detectable change | **−20.0%** |
| Buffered standard gzip, 64 KiB | 483.6 | 474.5 | 485.7 | No detectable change | No detectable change |
| Buffered parallel gzip, 64 KiB | 369.6 | 345.1 | 352.5 | No detectable change | No detectable change |

Top-K K=32 allocations were **8,202 → 8,202 → 41**; K=4,096 was **8,210 → 8,210 → 4,114**. The ascending workload keeps updating the heap boundary, so it quantifies the output-intensive case rather than only the favorable random low-K path. Already-reduced 32-stream merge allocations stayed **8,240 → 76 → 76**. Streaming gzip allocation counts stayed at 20 (standard) and 59 (parallel). `benchstat` found significance for Top-K versus pass 1 (p≤0.001 on all three); the unchanged controls and streaming latencies had p≥0.38 versus pass 1. Wall-clock results describe these fixtures, not production p95 or throughput.

## Behavior and local acceptance

- **Top-K:** the public pipeline compares both sorted outputs against sorting the complete finite input, covering duplicate values, empty/short inputs, varied K, and invalid requests. Keeping only K candidates also avoids allocating a result based on the requested K when the stream is shorter.
- **Streaming gzip:** both buffered backends complete several members, control flush boundaries, and decode via Go's standard reader on all three checkpoints. The old release's one-shot decoder dropped the final bytes in a separate multi-member fixture; pass 1 and pass 2 read them correctly. The stream lifecycle refactor does not change one-shot wire format again.
- **MCP FileIO:** ordinary and versioned adapters send identical read/stat requests and share decoding of common metadata, while retaining different version policies. The fixture passes across all three checkpoints, including missing versions and ignoring unknown version fields on ordinary requests.
- Focused race tests for the algorithm, compression, FileIO, and root public pipeline plus `go build ./...` and `go vet ./...` passed on **Go 1.27.0 and 1.27.4**. No live FileIO, external Tongsuo, production load or exhaustive repository-wide race suite was qualified.

Reproduce the three-way comparison with:

```sh
bash .scripts/bench_v7_progress.sh v7.0.0 59682e1 ./progress-output
benchstat ./progress-output/{release,first,second}-topk.txt
benchstat ./progress-output/{first,second}-stream.txt
```
