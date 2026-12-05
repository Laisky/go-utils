# v7 source and hot-path qualification

Baseline: [v7.0.0 / `7db750bc`](https://github.com/Laisky/go-utils/tree/7db750bce80a36b373b6acd53b1872c1a2590716). Candidate: this change. No new dependencies; Go remains 1.27.0 or newer.

## Design and observed behavior

- **Gzip:** one-shot compression now uses the standard gzip writer, emitting one member rather than a data member plus an empty member. It does not implicitly flush a caller-owned buffered writer; call `Flush` on that writer if needed. Decompression still reads historical multi-member files. A size cap now writes at most exactly that many bytes, even when the cap falls partway through a chunk. The caller must discard partial output if decoding reports an error. The separate `NewGZip` and `NewPGZip` streaming APIs are unchanged. The three intentional contract checks fail on v7.0.0 and pass here.
- **Collections:** a sorted merge reuses one priority item per input stream instead of boxing one per value and looking it up in a map. Finite streams close, preserve duplicates, and support both orders. Map normalization traverses one reflection iterator and sizes the result map up front; recursive pruning retains its existing behavior. `ReverseSlice` delegates to `slices.Reverse`.
- **Memory:** shared typed JSONL and metadata file helpers retain order, tolerant reads, and existing storage encodings. Recall iterates without materializing token slices, and typed canonical JSON removes temporary maps from response identity calculation. Historical identities are checked against fixed baseline goldens.
- **Source cleanup:** removed commented-out prototypes for a channel algorithm, a remote lock, and RSA PEM helpers. Roman numeral construction uses contiguous Unicode code points for I–XII; the digest of all 3,999 supported outputs matches v7.0.0.

The design follows Go's [standard gzip writer contract](https://pkg.go.dev/compress/gzip),
[iterator APIs](https://pkg.go.dev/strings#FieldsFuncSeq), and [diagnostics guidance](https://go.dev/doc/diagnostics).
The successful gzip writer goes back to a [`sync.Pool`](https://pkg.go.dev/sync#Pool) only after it detaches from the caller's sink. Cold calls still allocate flate state and GC can empty the pool. The measurements below are allocation traffic and elapsed time, not RSS, concurrency saturation, or production p95.

## Production source size

| Metric (excludes tests and generated source) | v7.0.0 | Candidate | Change |
| --- | ---: | ---: | ---: |
| Physical Go source lines | 44,642 | 44,070 | −572 (−1.28%) |
| Nonblank Go source after parsing without comments and formatting | 31,923 | 31,737 | −186 (−0.58%) |

Physical counts include comments and blanks; 356 removed lines were commented-out implementations. The comment-free line metric is a source-size proxy, not binary size or statement coverage. The whole-repository implementation reduction is modest. The next large candidate is legacy remote memory journaling; it represents roughly 980 production lines, but should only be removed after measuring downstream capability and exercising mixed-version journals, persisted state, and failure recovery. This change does not remove that capability.

## Performance

Median elapsed time per operation. Each row has 6–8 samples per variant; [individual samples](v7-hot-paths-samples.csv) include iterations, bytes, and allocations. The separately built binaries used Go 1.27.4, Linux/amd64, AMD EPYC 9V74, and GOMAXPROCS=2, alternating baseline and candidate order. Stream and map runs used 300 ms and 250 ms per sample; gzip 200 ms and mock-backed memory 300 ms. Memory timings varied on the shared host, so treat the smaller median difference as directional, not a production speedup.

| Workload | Before → after (µs/op) | Elapsed change | Allocations/op |
| --- | ---: | ---: | ---: |
| Gzip compress, 1 KiB | 988.35 → 23.76 | −97.6% | 19 → 1 |
| Gzip compress, 64 KiB | 1550.56 → 162.44 | −89.5% | 19 → 1 |
| Gzip compress, 1 MiB | 4005.20 → 2851.59 | −28.8% | 19 → 1 |
| Gzip decompress, 1 KiB | 925.33 → 18.45 | −98.0% | 8 → 9 |
| Gzip decompress, 64 KiB | 912.67 → 36.18 | −96.0% | 10 → 11 |
| Gzip decompress, 1 MiB | 1044.82 → 278.78 | −73.3% | 36 → 37 |
| Merge 3 finite streams | 235.30 → 194.77 | −17.2% | 781 → 14 |
| Merge 32 finite streams | 3224.91 → 2791.09 | −13.5% | 8240 → 76 |
| Normalize 32 map entries | 8.53 → 6.07 | −28.9% | 138 → 132 |
| Normalize 1024 map entries | 286.30 → 220.10 | −23.1% | 4119 → 4102 |
| Memory recall, mock-backed public `BeforeTurn` | 259.98 → 245.20 | −5.7% (noisy) | 688 → 364 |
| Recall query tokenizer, isolated | 1.89 → 0.80 | −57.5% | 11 → 2 |

Gzip decompression trades one small allocation for removing the previous 4 MiB buffer: approximately 4.24 MB → 41–42 KB allocated per call. Compression falls from ~5.27 MB allocated per call to approximately 0.15–13.8 KB in the warm benchmarks. The merge benchmark drains every output and checks it; map conversion checks output size and a sentinel value. The memory workload uses a seeded local mock, not a live MCP or an LLM provider.

## Local qualification and reproduction

```sh
GOWORK=off GOTOOLCHAIN=local go build ./...
GOWORK=off GOTOOLCHAIN=local go vet ./...
bash .scripts/test_v7_public.sh
BENCH_RUNS=8 bash .scripts/bench_v7_compare.sh v7.0.0 ./perf-output
```

The public fixture crosses sorted streams, JSON over actual loopback HTTP, gzip, atomic file copy, and decoding/readback. Focused race suites cover stream ordering, map pruning, gzip interoperability and errors, memory round trips and upgrades using a local FileIO fixture, archived JSON, UTC-independent recall tokenization, ordinary alert HTTP delivery, and representative ML-KEM/SLH-DSA round trips. Initial Go 1.27.4 compile-only test discovery included 35 packages; it is not a substitute for executing every test. The full suite, external Tongsuo, production load, and live provider integrations were not qualified here. The optional live MCP test was skipped without credentials and is not part of the local script. No CI workflow changed.

For a baseline comparison, copy the fixture files into a clean v7.0.0 checkout and run the same test script with `--baseline`. The only omitted cases are the three explicitly changed gzip contracts. The benchmark script does the worktree staging automatically; for comparing reruns, use [benchstat](https://pkg.go.dev/golang.org/x/perf/cmd/benchstat).
