// Package txn holds the parts of the memory commit protocol that the local and
// remote backends share: a staged view of storage, and the redo journal record
// whose publication is a transaction's single commit point.
package txn

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"path"
	"strings"

	"github.com/Laisky/errors/v2"
	"github.com/klauspost/compress/zstd"

	"github.com/Laisky/go-utils/v6/agents/files"
)

const (
	recordFormat  = "go-utils/agents-memory-journal"
	recordVersion = 1
	// MaxBytes bounds the content staged by one transaction, and maxChanges its
	// number of files. Optional content has its own small limit, so it cannot use
	// up the space for required content. Decoding bounds both sizes and counts, so
	// a damaged or malicious record cannot use much more memory than a valid one.
	MaxBytes         = 64 << 20
	maxOptionalBytes = 1 << 20
	maxRecordBytes   = 2 * MaxBytes
	maxChanges       = 16384
)

// ErrCannotStart reports that storage refused a write that is needed before a
// transaction's callback can run. Nothing was changed.
var ErrCannotStart = errors.New("memory transaction cannot start because storage cannot be written")

// Kind identifies a physical change to one file.
type Kind string

const (
	// KindWrite replaces or creates a file with Change.Data.
	KindWrite Kind = "write"
	// KindAppend extends a file of BaseSize bytes with Change.Data. It also
	// creates a missing file, whose BaseSize is zero.
	KindAppend Kind = "append"
	// KindDelete removes a file.
	KindDelete Kind = "delete"
)

// Change is one file's complete effect. It can be replayed any number of times.
type Change struct {
	Path string
	Kind Kind
	Data string
	// BaseExists and BaseSize describe the file before the transaction.
	BaseExists bool
	BaseSize   int64
	// BaseTail is the end of an appended file's original content, if known. It
	// lets a replay verify that the original content is still in place.
	BaseTail string
	// BaseSum is the SHA-256 of a replaced or deleted file's original content, if
	// known. It shows whether another program has changed the file since.
	BaseSum string
	// BaseVersion is the file's version before the transaction, if versioned.
	BaseVersion string
	// Optional marks telemetry that must never fail the transaction.
	Optional bool
}

// Record describes one committed transaction.
type Record struct {
	ID      string
	Project string
	Session string
	// Existing means that the session existed before the transaction. If it is
	// missing later, it was deleted.
	Existing bool
	Changes  []Change
}

type wireRecord struct {
	Format   string              `json:"format"`
	Version  int                 `json:"version"`
	ID       string              `json:"id"`
	Project  string              `json:"project"`
	Session  string              `json:"session"`
	Existing bool                `json:"existing,omitempty"`
	Changes  limited[wireChange] `json:"changes"`
	// Data holds each distinct payload once: a turn appends equal event bytes to
	// several logs. Byte slices keep non-UTF-8 archives intact in JSON.
	Data limited[[]byte] `json:"data"`
}

// limited is a JSON array that stops decoding at maxChanges elements, before
// further ones use memory. An element can need only three bytes of JSON.
type limited[T any] []T

// UnmarshalJSON decodes one element at a time.
func (list *limited[T]) UnmarshalJSON(body []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if start, err := decoder.Token(); err != nil || start != json.Delim('[') {
		return errors.New("journal entries must be an array")
	}
	for decoder.More() {
		if len(*list) >= maxChanges {
			return errors.New("journal record has too many entries")
		}
		var element T
		if err := decoder.Decode(&element); err != nil {
			return errors.Wrap(err, "decode journal entry")
		}
		*list = append(*list, element)
	}
	return nil
}

type wireChange struct {
	Path        string `json:"path"`
	Kind        Kind   `json:"kind"`
	Data        int    `json:"data"`
	BaseExists  bool   `json:"base_exists,omitempty"`
	BaseSize    int64  `json:"base_size,omitempty"`
	BaseTail    []byte `json:"base_tail,omitempty"`
	BaseSum     string `json:"base_sum,omitempty"`
	BaseVersion string `json:"base_version,omitempty"`
	Optional    bool   `json:"optional,omitempty"`
}

// Required returns the changes that are not optional.
func Required(changes []Change) []Change {
	required := make([]Change, 0, len(changes))
	for _, change := range changes {
		if !change.Optional {
			required = append(required, change)
		}
	}
	return required
}

// NewID returns a random transaction or owner identity.
func NewID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", errors.Wrap(err, "generate transaction identity")
	}
	return hex.EncodeToString(id[:]), nil
}

// SessionRoot returns the only subtree a session's transactions may change.
func SessionRoot(session string) string { return "/memory/" + session }

// ValidateSession accepts exactly one non-traversing path segment.
func ValidateSession(session string) error {
	if session == "" || session == "." || session == ".." || len(session) > 128 || strings.ContainsAny(session, `/\`) {
		return errors.New("transaction session must be one path segment")
	}
	for _, r := range session {
		if r < 0x20 || r == 0x7f {
			return errors.New("transaction session must not contain control characters")
		}
	}
	return nil
}

// Encode returns a zstd frame whose checksum detects truncation and corruption.
func (record Record) Encode() ([]byte, error) {
	wire := wireRecord{
		Format: recordFormat, Version: recordVersion,
		ID: record.ID, Project: record.Project, Session: record.Session, Existing: record.Existing,
		Changes: make([]wireChange, 0, len(record.Changes)), Data: [][]byte{},
	}
	payloads := map[string]int{}
	for _, change := range record.Changes {
		index, ok := payloads[change.Data]
		if !ok {
			index = len(wire.Data)
			payloads[change.Data] = index
			wire.Data = append(wire.Data, []byte(change.Data))
		}
		wire.Changes = append(wire.Changes, wireChange{
			Path: change.Path, Kind: change.Kind, Data: index, BaseExists: change.BaseExists,
			BaseSize: change.BaseSize, BaseTail: []byte(change.BaseTail), BaseSum: change.BaseSum,
			BaseVersion: change.BaseVersion, Optional: change.Optional,
		})
	}
	body, err := json.Marshal(wire)
	if err != nil {
		return nil, errors.Wrap(err, "marshal journal record")
	}
	if len(body) > maxRecordBytes {
		return nil, errors.Wrap(files.ErrStorageBudgetExceeded, "journal record is too large")
	}
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderCRC(true), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, errors.Wrap(err, "create journal encoder")
	}
	frame := encoder.EncodeAll(body, nil)
	if err = encoder.Close(); err != nil {
		return nil, errors.Wrap(err, "close journal encoder")
	}
	return frame, nil
}

// Decode verifies and decodes a frame, failing closed on unknown versions and on
// any change outside the recorded session, so replay cannot reach other data.
func Decode(frame []byte, project string) (Record, error) {
	decoder, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(maxRecordBytes), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return Record{}, errors.Wrap(err, "create journal decoder")
	}
	defer decoder.Close()
	body, err := decoder.DecodeAll(frame, nil)
	if err != nil {
		return Record{}, errors.Wrap(err, "decode journal frame")
	}
	var wire wireRecord
	if err = json.Unmarshal(body, &wire); err != nil {
		return Record{}, errors.Wrap(err, "decode journal record")
	}
	if wire.Format != recordFormat || wire.Version != recordVersion {
		return Record{}, errors.Errorf("unsupported journal format %q version %d", wire.Format, wire.Version)
	}
	// Two spellings of a project share one journal on a case-insensitive
	// filesystem. Elsewhere, they have separate ones.
	if wire.ID == "" || !strings.EqualFold(wire.Project, project) {
		return Record{}, errors.New("journal record belongs to another project")
	}
	if err = ValidateSession(wire.Session); err != nil {
		return Record{}, errors.Wrap(err, "validate journal session")
	}
	if len(wire.Data) > len(wire.Changes) {
		return Record{}, errors.New("journal record has too many entries")
	}
	// Changes share one copy of each payload, however often it is referenced.
	payloads := make([]string, len(wire.Data))
	for index, data := range wire.Data {
		payloads[index] = string(data)
	}
	record := Record{
		ID: wire.ID, Project: wire.Project, Session: wire.Session, Existing: wire.Existing,
		Changes: make([]Change, 0, len(wire.Changes)),
	}
	seen := make(map[string]struct{}, len(wire.Changes))
	for _, change := range wire.Changes {
		if _, duplicate := seen[change.Path]; duplicate {
			return Record{}, errors.New("journal record changes a file twice")
		}
		seen[change.Path] = struct{}{}
		if err = validateTarget(SessionRoot(wire.Session), change.Path); err != nil {
			return Record{}, errors.Wrap(err, "validate journal target")
		}
		if change.Data < 0 || change.Data >= len(wire.Data) || change.BaseSize < int64(len(change.BaseTail)) ||
			(change.Kind != KindWrite && change.Kind != KindAppend && change.Kind != KindDelete) {
			return Record{}, errors.New("journal record contains an invalid change")
		}
		record.Changes = append(record.Changes, Change{
			Path: change.Path, Kind: change.Kind, Data: payloads[change.Data],
			BaseExists: change.BaseExists, BaseSize: change.BaseSize, BaseTail: string(change.BaseTail),
			BaseSum: change.BaseSum, BaseVersion: change.BaseVersion, Optional: change.Optional,
		})
	}
	return record, nil
}

// validateTarget requires a canonical file path strictly below root. Backslashes
// are rejected because they separate path elements on Windows.
func validateTarget(root, target string) error {
	if !strings.HasPrefix(target, root+"/") || path.Clean(target) != target || strings.Contains(target, `\`) {
		return errors.New("transaction may only change canonical paths inside its session")
	}
	return nil
}
