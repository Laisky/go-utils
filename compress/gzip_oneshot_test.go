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

// gzipMember independently encodes one standard member for correctness tests.
func gzipMember(t testing.TB, payload []byte) []byte {
	t.Helper()
	var dst bytes.Buffer
	w := gzip.NewWriter(&dst)
	_, err := w.Write(payload)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return dst.Bytes()
}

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

// observedWriter records accepted bytes, injects write errors and detects close and flush calls.
type observedWriter struct {
	buf             bytes.Buffer
	failCall        int
	err             error
	writes          int
	closed, flushed bool
}

// Write accepts p unless the configured write ordinal fails.
func (w *observedWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes == w.failCall {
		return 0, w.err
	}
	return w.buf.Write(p)
}

// Close records whether a caller-owned destination was closed.
func (w *observedWriter) Close() error { w.closed = true; return nil }

// Flush records whether a caller-owned destination was flushed.
func (w *observedWriter) Flush() error { w.flushed = true; return nil }

// shortWriter reports an incomplete write without returning an error.
type shortWriter struct{ buf bytes.Buffer }

// Write records exactly one byte fewer than supplied for a nonempty write.
func (w *shortWriter) Write(p []byte) (int, error) { return w.buf.Write(p[:max(0, len(p)-1)]) }

// TestGzipOneShotReuse verifies error recovery and independent concurrent round trips.
func TestGzipOneShotReuse(t *testing.T) {
	payload := []byte(strings.Repeat("temporary archive contents\n", 1000))
	encoded := gzipFixture(t, payload)
	injected := errors.New("test sink unavailable")
	t.Run("source failure", func(t *testing.T) {
		var out observedWriter
		input := io.MultiReader(strings.NewReader("partial content"), errReader{injected})
		require.ErrorIs(t, compress.GzCompress(input, &out), injected)
		t.Logf("destination received %d bytes before source failure", out.buf.Len())
		require.False(t, out.flushed)
		require.False(t, out.closed)
		reader, err := gzip.NewReader(bytes.NewReader(out.buf.Bytes()))
		if err != nil {
			if out.buf.Len() == 0 {
				require.ErrorIs(t, err, io.EOF)
			} else {
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			}
			return
		}
		_, err = io.ReadAll(reader)
		require.ErrorIs(t, err, io.ErrUnexpectedEOF, "a failed compression must not be finalized as a valid member")
		if closeErr := reader.Close(); closeErr != nil {
			require.ErrorIs(t, closeErr, err)
		}
	})
	for _, tc := range []struct {
		name  string
		call  int
		stage string
	}{
		{"first destination write", 1, "copy data"},
		{"destination write during finalization", 2, "close gzip"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := &observedWriter{failCall: tc.call, err: injected}
			err := compress.GzCompress(strings.NewReader("small payload"), out)
			require.ErrorIs(t, err, injected)
			require.ErrorContains(t, err, tc.stage)
			require.False(t, out.flushed)
			require.False(t, out.closed)
		})
	}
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

	var caller observedWriter
	require.NoError(t, compress.GzCompress(bytes.NewReader(payload), &caller))
	require.False(t, caller.closed)
	require.False(t, caller.flushed)
	plain.Reset()
	require.NoError(t, compress.GzDecompress(bytes.NewReader(caller.buf.Bytes()), &plain))
	require.Equal(t, payload, plain.Bytes())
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

// TestGzipOneShotFailureBoundaries checks exact caps, trailers, multistream
// parsing and sink errors with independent, small standard-library fixtures.
func TestGzipOneShotFailureBoundaries(t *testing.T) {
	const count = 16
	payload := []byte("0123456789abcdef")
	single := gzipMember(t, payload)
	first, second := gzipMember(t, payload[:7]), gzipMember(t, payload[7:])
	checksum := bytes.Clone(single)
	checksum[len(checksum)-8] ^= 1
	size := bytes.Clone(single)
	size[len(size)-4] ^= 1
	secondChecksum := bytes.Clone(second)
	secondChecksum[len(secondChecksum)-8] ^= 1
	join := func(a, b []byte) []byte { return append(bytes.Clone(a), b...) }
	for _, tc := range []struct {
		name       string
		archive    []byte
		limits     []int
		cause      error
		checkLimit bool
	}{
		{"valid", single, []int{count, count + 1}, nil, false},
		{"over cap", single, []int{count - 1}, nil, true},
		{"checksum", checksum, []int{count, count + 1}, gzip.ErrChecksum, false},
		{"size", size, []int{count, count + 1}, gzip.ErrChecksum, false},
		{"truncated", single[:len(single)-1], []int{count, count + 1}, io.ErrUnexpectedEOF, false},
		{"two members", join(first, second), []int{count, count + 1}, nil, false},
		{"second checksum", join(first, secondChecksum), []int{count, count + 1}, gzip.ErrChecksum, false},
		{"second truncated", join(first, second[:len(second)-1]), []int{count, count + 1}, io.ErrUnexpectedEOF, false},
		{"empty second member", join(single, gzipMember(t, nil)), []int{count}, nil, false},
		{"invalid header suffix", join(single, []byte("not a gzip header")), []int{count, count + 1}, gzip.ErrHeader, false},
		{"partial header suffix", join(single, []byte{0x1f}), []int{count, count + 1}, io.ErrUnexpectedEOF, false},
		{"second checksum beyond cap", join(first, secondChecksum), []int{7}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, limit := range tc.limits {
				var out bytes.Buffer
				err := compress.GzDecompress(bytes.NewReader(tc.archive), &out, compress.WithGzDecompressMaxBytes(int64(limit)))
				require.LessOrEqual(t, out.Len(), limit, "limit=%d", limit)
				switch {
				case tc.checkLimit:
					require.ErrorContains(t, err, "exceed limit")
					require.Equal(t, payload[:limit], out.Bytes())
				case tc.cause != nil:
					require.ErrorIs(t, err, tc.cause, "limit=%d", limit)
				default:
					require.NoError(t, err, "limit=%d", limit)
					require.Equal(t, payload, out.Bytes())
				}
			}
		})
	}
	t.Run("short writer", func(t *testing.T) {
		var out shortWriter
		err := compress.GzDecompress(bytes.NewReader(single), &out, compress.WithGzDecompressMaxBytes(count+1))
		require.ErrorIs(t, err, io.ErrShortWrite)
		require.Equal(t, payload[:count-1], out.buf.Bytes())
	})
	t.Run("writer error", func(t *testing.T) {
		sentinel := errors.New("destination write failed")
		out := &observedWriter{failCall: 1, err: sentinel}
		err := compress.GzDecompress(bytes.NewReader(single), out, compress.WithGzDecompressMaxBytes(count+1))
		require.ErrorIs(t, err, sentinel)
		require.Empty(t, out.buf.Bytes())
		require.False(t, out.closed)
		require.False(t, out.flushed)
	})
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
