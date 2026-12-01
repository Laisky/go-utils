package txn

import (
	"runtime"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/require"
)

// TestDecodeStopsAtEntryLimit rejects too many entries while parsing them, before
// they use memory. Each of these entries needs only three bytes of JSON.
func TestDecodeStopsAtEntryLimit(t *testing.T) {
	for _, body := range []string{
		`{"changes":[{}` + strings.Repeat(",{}", 2_000_000) + `]}`,
		`{"data":[""` + strings.Repeat(`,""`, 4_000_000) + `]}`,
	} {
		encoder, err := zstd.NewWriter(nil)
		require.NoError(t, err)
		frame := encoder.EncodeAll([]byte(body), nil)
		require.NoError(t, encoder.Close())
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err = Decode(frame, "demo")
		runtime.ReadMemStats(&after)
		require.ErrorContains(t, err, "too many")
		require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(64<<20))
	}
}
