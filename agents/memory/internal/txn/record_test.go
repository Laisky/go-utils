package txn

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/require"
)

// testRecord covers every kind, shared payloads and bytes that are not UTF-8.
func testRecord() Record {
	return Record{ID: "id", Project: "demo", Session: "s", Existing: true, Changes: []Change{
		{Path: "/memory/s/a", Kind: KindWrite, Data: "\xff\x00binary", BaseExists: true, BaseVersion: "v:1"},
		{Path: "/memory/s/b", Kind: KindAppend, Data: "line\n", BaseExists: true, BaseSize: 7, BaseTail: "\xfe\n"},
		{Path: "/memory/s/c", Kind: KindAppend, Data: "line\n", BaseExists: true, BaseSize: 9, Optional: true},
		{Path: "/memory/s/d", Kind: KindDelete, BaseExists: true, BaseSize: 3, BaseSum: "sum"},
	}}
}

// TestRecordRoundTrip preserves every byte and stores equal payloads once.
func TestRecordRoundTrip(t *testing.T) {
	record := testRecord()
	frame, err := record.Encode()
	require.NoError(t, err)
	decoded, err := Decode(frame, "demo")
	require.NoError(t, err)
	require.Equal(t, record, decoded)

	payload := strings.Repeat("0123456789abcdef", 4096)
	single := Record{ID: "id", Project: "demo", Session: "s", Changes: []Change{{Path: "/memory/s/a", Kind: KindWrite, Data: payload}}}
	for _, name := range []string{"b", "c", "d"} {
		single.Changes = append(single.Changes, Change{Path: "/memory/s/" + name, Kind: KindWrite, Data: payload})
	}
	frame, err = single.Encode()
	require.NoError(t, err)
	decoder, err := zstd.NewReader(nil)
	require.NoError(t, err)
	defer decoder.Close()
	body, err := decoder.DecodeAll(frame, nil)
	require.NoError(t, err)
	var wire wireRecord
	require.NoError(t, json.Unmarshal(body, &wire))
	require.Equal(t, limited[[]byte]{[]byte(payload)}, wire.Data)
	require.Len(t, wire.Changes, 4)
	for _, change := range wire.Changes {
		require.Zero(t, change.Data)
	}
}

// TestDecodeRejectsDamage fails closed on every truncation, on a changed checksum,
// and on one flipped bit in each byte, unless the decoded record is unchanged.
func TestDecodeRejectsDamage(t *testing.T) {
	frame, err := testRecord().Encode()
	require.NoError(t, err)
	for size := range len(frame) {
		_, err = Decode(frame[:size], "demo")
		require.Errorf(t, err, "truncated to %d bytes", size)
	}
	checksum := append([]byte(nil), frame...)
	checksum[len(checksum)-1] ^= 1
	_, err = Decode(checksum, "demo")
	require.Error(t, err, "only the checksum was changed")
	for index := range frame {
		damaged := append([]byte(nil), frame...)
		damaged[index] ^= 0x10
		if record, err := Decode(damaged, "demo"); err == nil {
			require.Equalf(t, testRecord(), record, "undetected damage at byte %d", index)
		}
	}
}

// TestDecodeRejectsForeignRecords never replays an unknown version, another
// project, or a target outside the recorded session.
func TestDecodeRejectsForeignRecords(t *testing.T) {
	frame, err := testRecord().Encode()
	require.NoError(t, err)
	_, err = Decode(frame, "other")
	require.ErrorContains(t, err, "another project")

	for name, change := range map[string]func(*wireRecord){
		"version":       func(wire *wireRecord) { wire.Version++ },
		"format":        func(wire *wireRecord) { wire.Format = "other" },
		"identity":      func(wire *wireRecord) { wire.ID = "" },
		"session":       func(wire *wireRecord) { wire.Session = ".." },
		"other session": func(wire *wireRecord) { wire.Changes[0].Path = "/memory/other/a" },
		"backslash":     func(wire *wireRecord) { wire.Changes[0].Path = `/memory/s/..\\other` },
		"traversal":     func(wire *wireRecord) { wire.Changes[0].Path = "/memory/s/../other/a" },
		"session root":  func(wire *wireRecord) { wire.Changes[0].Path = "/memory/s" },
		"kind":          func(wire *wireRecord) { wire.Changes[0].Kind = "rename" },
		"payload":       func(wire *wireRecord) { wire.Changes[0].Data = 99 },
		"size":          func(wire *wireRecord) { wire.Changes[1].BaseSize = -1 },
		"tail":          func(wire *wireRecord) { wire.Changes[1].BaseTail = []byte("longer than the base") },
	} {
		t.Run(name, func(t *testing.T) {
			wire := wireRecord{
				Format: recordFormat, Version: recordVersion, ID: "id", Project: "demo", Session: "s",
				Changes: []wireChange{{Path: "/memory/s/a", Kind: KindWrite}, {Path: "/memory/s/b", Kind: KindAppend}},
				Data:    [][]byte{[]byte("x")},
			}
			change(&wire)
			body, err := json.Marshal(wire)
			require.NoError(t, err)
			encoder, err := zstd.NewWriter(nil)
			require.NoError(t, err)
			_, err = Decode(encoder.EncodeAll(body, nil), "demo")
			require.Error(t, err)
			require.NoError(t, encoder.Close())
		})
	}
}

// TestDecodeMemoryIsBounded shares one payload between all changes that use it. A
// tiny frame must not be able to claim gigabytes of memory.
func TestDecodeMemoryIsBounded(t *testing.T) {
	wire := wireRecord{
		Format: recordFormat, Version: recordVersion, ID: "id", Project: "demo", Session: "s",
		Data: [][]byte{make([]byte, 1<<20)},
	}
	encode := func() []byte {
		body, err := json.Marshal(wire)
		require.NoError(t, err)
		encoder, err := zstd.NewWriter(nil)
		require.NoError(t, err)
		defer func() { require.NoError(t, encoder.Close()) }()
		return encoder.EncodeAll(body, nil)
	}
	for index := range 512 {
		wire.Changes = append(wire.Changes, wireChange{Path: fmt.Sprintf("/memory/s/%d", index), Kind: KindWrite})
	}
	frame := encode()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	record, err := Decode(frame, "demo")
	runtime.ReadMemStats(&after)
	require.NoError(t, err)
	require.Len(t, record.Changes, 512)
	require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(64<<20))

	wire.Changes = append(wire.Changes, wire.Changes[0])
	_, err = Decode(encode(), "demo")
	require.ErrorContains(t, err, "twice")
	wire.Changes = make([]wireChange, maxChanges+1)
	_, err = Decode(encode(), "demo")
	require.ErrorContains(t, err, "too many")
}

// TestValidateSession accepts one path segment only.
func TestValidateSession(t *testing.T) {
	for _, session := range []string{"", ".", "..", "a/b", `a\b`, "a\x00", strings.Repeat("x", 129)} {
		require.Errorf(t, ValidateSession(session), "%q", session)
	}
	require.NoError(t, ValidateSession("user-1.session_2"))
}
