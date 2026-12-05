package compress_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v7/compress"
)

// publicStreams exposes the two production streaming constructors to the same checks.
var publicStreams = []struct {
	name string
	new  func(io.Writer, ...compress.Option) (compress.Compressor, error)
}{
	{"standard", func(w io.Writer, opts ...compress.Option) (compress.Compressor, error) {
		return compress.NewGZip(w, opts...)
	}},
	{"parallel", func(w io.Writer, opts ...compress.Option) (compress.Compressor, error) {
		return compress.NewPGZip(w, opts...)
	}},
}

// TestStreamingGzipOptionErrorContext identifies which constructor rejected an option.
func TestStreamingGzipOptionErrorContext(t *testing.T) {
	_, err := compress.NewGZip(io.Discard, compress.WithBufSizeByte(-1))
	require.ErrorContains(t, err, "configure gzip stream:")
	require.ErrorContains(t, err, "BufSizeByte")
	_, err = compress.NewPGZip(io.Discard, compress.WithBufSizeByte(-1))
	require.ErrorContains(t, err, "configure parallel gzip stream:")
	require.ErrorContains(t, err, "BufSizeByte")
}

// TestStreamingGzipLifecycle verifies member boundaries, buffering, and decoding through both public APIs.
func TestStreamingGzipLifecycle(t *testing.T) {
	for _, variant := range publicStreams {
		t.Run(variant.name, func(t *testing.T) {
			var compressed bytes.Buffer
			stream, err := variant.new(&compressed, compress.WithBufSizeByte(32*1024))
			require.NoError(t, err)
			n, err := stream.WriteString("first")
			require.NoError(t, err)
			require.Equal(t, 5, n)
			require.NoError(t, stream.WriteFooter())
			require.Empty(t, compressed.Bytes())
			n, err = stream.Write([]byte(" second"))
			require.NoError(t, err)
			require.Equal(t, 7, n)
			require.NoError(t, stream.Flush())
			_, err = stream.WriteString(" third")
			require.NoError(t, err)
			require.NoError(t, stream.Flush())
			decoder, err := gzip.NewReader(&compressed)
			require.NoError(t, err)
			decoded, err := io.ReadAll(decoder)
			require.NoError(t, err)
			require.NoError(t, decoder.Close())
			require.Equal(t, "first second third", string(decoded))
		})
	}
}

// BenchmarkStreamingGzipLifecycle measures one buffered writer, member completion and flush.
func BenchmarkStreamingGzipLifecycle(b *testing.B) {
	for _, variant := range publicStreams {
		b.Run(variant.name, func(b *testing.B) {
			payload := []byte(strings.Repeat("buffered stream fixture\n", 2730))
			b.ReportAllocs()
			b.SetBytes(int64(len(payload)))
			for b.Loop() {
				stream, err := variant.new(io.Discard, compress.WithBufSizeByte(32*1024))
				if err != nil {
					b.Fatal(err)
				}
				if _, err := stream.Write(payload); err != nil {
					b.Fatal(err)
				}
				if err := stream.Flush(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
