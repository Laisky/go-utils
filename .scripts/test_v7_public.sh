#!/usr/bin/env bash
# Run the release-independent, local public behavior fixtures; no service credentials are used.
set -euo pipefail
export GOWORK=off GOTOOLCHAIN=local
cd "$(dirname "$0")/.."
go test -race -count=1 -json -timeout=3m . -run '^(TestPublicPipelineEndToEnd|TestSortedStreamEndToEnd|TestCombineSortedChain|TestConvert2Map|TestRemoveEmptyVal|TestReverseSlice|TestUniqueStrings|TestNewExpiredRLock|TestRWManager_Lock)$'
go test -race -count=1 -json -timeout=3m ./algorithm ./common ./counter ./json
gzip_tests='TestGZCompressor|TestPGZCompressor|TestGzCompress|TestGzipOneShotReuse|TestUnzipAndZipFiles'
if [[ "${1:-}" != --baseline ]]; then
  gzip_tests+='|TestGzipOneShotSingleMember|TestGzipOneShotCallerBuffer|TestGzipOneShotLimit|TestGzipOneShotFailureBoundaries'
fi
go test -race -count=1 -json -timeout=3m ./compress -run "^($gzip_tests)$"
go test -race -count=1 -json -timeout=3m ./agents/memory -run '^(TestMemoryEngineBehaviorRoundTrip|TestArchivePortableJSONRoundTrip|TestArchiveLocalCompatibility|TestDefaultLocalLegacyFixture|TestDefaultUnversionedMCPCompatibility|TestDefaultBackendsConcurrentTurns|TestAfterTurnIdempotent|TestBeforeTurnRecall|TestBeforeTurnCompaction|TestBeforeTurnRecallPrefersRelevantFacts|TestStoredJSONLRecordsKeepOrder|TestAppendAndLoadJSONLHelpers|TestDamagedSessionFilesAreRepaired|TestEnsureSessionScaffoldAndMetaIO|TestRecallQueryTokenization)$'
go test -race -count=1 -json -timeout=3m ./log -run '^(TestAlertFidelityDefaultHookHTTP|TestAlertNilHTTPClient|TestZapForkHooksFieldsAndFilter)$'
go test -race -count=1 -json -timeout=3m ./crypto/pqc -run '^(TestMLKEM512|TestSLHDSA)$'
