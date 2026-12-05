package utils_test

import (
	"bytes"
	stdjson "encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	utils "github.com/Laisky/go-utils/v7"
	"github.com/Laisky/go-utils/v7/common"
	"github.com/Laisky/go-utils/v7/compress"
	"github.com/Laisky/go-utils/v7/json"
)

// TestPublicPipelineEndToEnd verifies sorted data across JSON, local HTTP, GZIP and atomic file storage.
func TestPublicPipelineEndToEnd(t *testing.T) {
	type batch struct {
		Values []int `json:"values"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b batch
		if r.Method != http.MethodPost || r.Header.Get("X-Fixture") != "batch" || stdjson.NewDecoder(r.Body).Decode(&b) != nil {
			http.Error(w, "bad batch", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := stdjson.NewEncoder(w).Encode(b); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	merged, err := utils.CombineSortedChain(common.SortOrderAsc, closedStream(1, 3, 7), closedStream(1, 2, 9))
	require.NoError(t, err)
	var request batch
	for v := range merged {
		request.Values = append(request.Values, v)
	}
	var reply batch
	require.NoError(t, utils.RequestJSONWithClient(server.Client(), http.MethodPost, server.URL,
		&utils.RequestData{Headers: map[string]string{"X-Fixture": "batch"}, Data: request}, &reply))
	require.Equal(t, []int{1, 1, 2, 3, 7, 9}, reply.Values)
	encoded, err := json.MarshalToString(reply)
	require.NoError(t, err)
	var archive bytes.Buffer
	require.NoError(t, compress.GzCompress(bytes.NewBufferString(encoded), &archive))
	dir := t.TempDir()
	source, target := filepath.Join(dir, "batch.gz"), filepath.Join(dir, "copy.gz")
	require.NoError(t, os.WriteFile(source, archive.Bytes(), 0600))
	require.NoError(t, utils.CopyFileAtomic(source, target))
	copied, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, archive.Bytes(), copied)
	var plain bytes.Buffer
	require.NoError(t, compress.GzDecompress(bytes.NewReader(copied), &plain, compress.WithGzDecompressMaxBytes(int64(len(encoded)))))
	require.Equal(t, encoded, plain.String())
	var decoded batch
	require.NoError(t, json.UnmarshalFromString(plain.String(), &decoded))
	require.Equal(t, request, decoded)
}

// BenchmarkPublicMapConversion measures map normalization through the exported helper.
func BenchmarkPublicMapConversion(b *testing.B) {
	for _, size := range []int{32, 1024} {
		b.Run(fmt.Sprintf("entries=%d", size), func(b *testing.B) {
			input := make(map[string]int, size)
			for i := range size {
				input[fmt.Sprintf("field-%d", i)] = i
			}
			b.ReportAllocs()
			for b.Loop() {
				got := utils.ConvertMap2StringKey(input)
				if len(got) != size || got["field-1"] != 1 {
					b.Fatal("map normalization changed values")
				}
			}
		})
	}
}
