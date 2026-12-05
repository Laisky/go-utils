package compress_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"

	"github.com/Laisky/go-utils/v7/compress"
	"github.com/stretchr/testify/require"
)

// gzipFixture builds the two concatenated members historically written by the
// one-shot API, including the final empty member.
func gzipFixture(t testing.TB, payload []byte) []byte {
	t.Helper()
	var dst bytes.Buffer
	w := gzip.NewWriter(&dst)
	_, err := w.Write(payload)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	w.Reset(&dst)
	require.NoError(t, w.Close())
	return dst.Bytes()
}

// errWriter lets the caller observe error identity without network or disk.
type errWriter struct{ err error }

// Write returns the configured sink error.
func (w errWriter) Write([]byte) (int, error) { return 0, w.err }

// errReader lets the caller interrupt a stream without stopping later requests.
type errReader struct{ err error }

// Read returns the configured source error.
func (r errReader) Read([]byte) (int, error) { return 0, r.err }

// TestGzipOneShotReuse verifies error recovery and independent concurrent round trips.
func TestGzipOneShotReuse(t *testing.T) {
	payload := []byte(strings.Repeat("temporary archive contents\n", 1000))
	encoded := gzipFixture(t, payload)
	injected := errors.New("test sink unavailable")
	require.ErrorIs(t, compress.GzCompress(bytes.NewReader(payload), errWriter{injected}), injected)
	require.ErrorIs(t, compress.GzCompress(io.MultiReader(bytes.NewReader(payload), errReader{injected}), io.Discard), injected)
	require.ErrorIs(t, compress.GzDecompress(bytes.NewReader(encoded), errWriter{injected}), injected)

	t.Run("concurrent requests", func(t *testing.T) {
		var wg sync.WaitGroup
		for _, input := range [][]byte{nil, payload, []byte("another client"), []byte("final payload")} {
			want := gzipFixture(t, input)
			wg.Go(func() {
				var zip, plain bytes.Buffer
				if err := compress.GzCompress(bytes.NewReader(input), &zip); err != nil {
					t.Error(err)
					return
				}
				if err := compress.GzDecompress(bytes.NewReader(zip.Bytes()), &plain); err != nil {
					t.Error(err)
					return
				}
				if !bytes.Equal(plain.Bytes(), input) {
					t.Error("round-trip payload changed")
				}
				plain.Reset()
				if err := compress.GzDecompress(bytes.NewReader(want), &plain); err != nil {
					t.Error(err)
					return
				}
				if !bytes.Equal(plain.Bytes(), input) {
					t.Error("decoded payload changed")
				}
			})
		}
		wg.Wait()
	})
}

// TestGzipOneShotSingleMember verifies the standard wire format without a redundant empty member.
func TestGzipOneShotSingleMember(t *testing.T) {
	var compressed bytes.Buffer
	const text = "single gzip member"
	require.NoError(t, compress.GzCompress(strings.NewReader(text), &compressed))
	reader, err := gzip.NewReader(&compressed)
	require.NoError(t, err)
	reader.Multistream(false)
	plain, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	require.Equal(t, text, string(plain))
	require.Empty(t, compressed.Bytes())
}

// TestGzipOneShotCallerBuffer verifies that the caller owns its writer's flush timing.
func TestGzipOneShotCallerBuffer(t *testing.T) {
	var dst bytes.Buffer
	writer := bufio.NewWriterSize(&dst, 4*1024*1024)
	payload := []byte("pre-buffered destination")
	require.NoError(t, compress.GzCompress(bytes.NewReader(payload), writer))
	require.Empty(t, dst.Bytes())
	require.NoError(t, writer.Flush())
	var plain bytes.Buffer
	require.NoError(t, compress.GzDecompress(bytes.NewReader(dst.Bytes()), &plain))
	require.Equal(t, payload, plain.Bytes())
	_, err := writer.WriteString("follow-up")
	require.NoError(t, err)
	require.NoError(t, writer.Flush())
	require.True(t, bytes.HasSuffix(dst.Bytes(), []byte("follow-up")))
}

// TestGzipOneShotLimit checks exact nonaligned caps and legacy stream decoding.
func TestGzipOneShotLimit(t *testing.T) {
	const chunk = 4 * 1024 * 1024
	payload := make([]byte, chunk+1024)
	rng := rand.NewChaCha8([32]byte{7})
	_, err := rng.Read(payload)
	require.NoError(t, err)
	encoded := gzipFixture(t, payload)
	var plain bytes.Buffer

	const cap = chunk - 7
	err = compress.GzDecompress(bytes.NewReader(encoded), &plain, compress.WithGzDecompressMaxBytes(cap))
	require.ErrorContains(t, err, "exceed limit")
	require.Equal(t, payload[:cap], plain.Bytes())

	plain.Reset()
	err = compress.GzDecompress(bytes.NewReader(encoded), &plain, compress.WithGzDecompressMaxBytes(int64(len(payload))))
	require.NoError(t, err)
	require.Equal(t, payload, plain.Bytes())
}

// BenchmarkGzipOneShot measures public API calls, excluding fixture setup.
func BenchmarkGzipOneShot(b *testing.B) {
	for _, size := range []struct {
		name string
		n    int
	}{{"1KiB", 1024}, {"64KiB", 65536}, {"1MiB", 1048576}} {
		payload := make([]byte, size.n)
		for i := range payload {
			payload[i] = byte((i*17 + i/251) % 239)
		}
		encoded := gzipFixture(b, payload)
		b.Run("compress/"+size.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(size.n))
			for b.Loop() {
				if err := compress.GzCompress(bytes.NewReader(payload), io.Discard); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("decompress/"+size.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(size.n))
			for b.Loop() {
				if err := compress.GzDecompress(bytes.NewReader(encoded), io.Discard); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
