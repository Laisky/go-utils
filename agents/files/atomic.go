package files

import (
	"context"

	"github.com/Laisky/errors/v2"
)

// ErrAtomicUnsupported indicates a server that definitively does not provide
// the atomic snapshot and commit capability.
var ErrAtomicUnsupported = errors.New("file storage does not support atomic batches")

// AtomicFile describes a physical file in the namespace snapshot. Content is
// fetched only if a caller reads it, and must match Version.
type AtomicFile struct {
	Path      string `json:"path"`
	Version   string `json:"version"`
	UpdatedAt string `json:"updated_at"`
	SizeBytes int64  `json:"size_bytes"`
}

// AtomicSnapshot is metadata for one physical namespace at a stable revision.
type AtomicSnapshot struct {
	Revision string       `json:"revision"`
	Files    []AtomicFile `json:"files"`
}

// AtomicMutation describes an exact-file operation using the lower-case verbs
// "truncate", "overwrite", "append", and "delete".
type AtomicMutation struct {
	Path      string `json:"path"`
	Operation string `json:"operation"`
	Content   string `json:"content"`
	Offset    int64  `json:"offset"`
	Optional  bool   `json:"optional,omitempty"`
}

// AtomicStorage is an optional storage capability. The snapshot is physical, not
// an overlay; versioned reads must return content and version together. Commit
// validates the same namespace revision and admits quota and mutations together.
// The same request ID and payload can be replayed after a lost acknowledgement.
type AtomicStorage interface {
	Storage
	AtomicOwner() Storage
	SnapshotAtomic(ctx context.Context, project, root string) (AtomicSnapshot, error)
	ReadVersion(ctx context.Context, project, path string, offset, length int64) (content, version string, err error)
	CommitAtomic(ctx context.Context, project, root, revision, requestID string, operations []AtomicMutation) error
}
