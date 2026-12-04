package files

import (
	"context"

	"github.com/Laisky/errors/v2"
)

var (
	// ErrVersionConflict reports that a conditional operation was definitely not
	// applied because the file no longer has the expected version.
	ErrVersionConflict = errors.New("file version conflict")
	// ErrOutcomeUnknown reports that a mutation may or may not have been applied,
	// for example because its acknowledgement was lost. Re-read the file and
	// reconcile; do not repeat a non-idempotent mutation unconditionally.
	ErrOutcomeUnknown = errors.New("file mutation outcome is unknown")
	// ErrVersioningUnsupported reports that a capability check proved that storage
	// does not enforce file versions. Individual operations never return it.
	ErrVersioningUnsupported = errors.New("file storage does not support file versions")
	// ErrVersionMissing reports a response without the file version it must have,
	// for example from an older server in a mixed deployment. After a mutation it
	// is joined with ErrOutcomeUnknown, because the condition may not have been
	// checked although the change was applied.
	ErrVersionMissing = errors.New("file storage response has no file version")
)

// VersionedStorage is an optional Storage capability: atomic single-file
// mutations conditioned on an opaque version. It does not add methods to
// Storage, so existing implementations remain valid.
//
// A version identifies one committed state of one file and is never reused,
// even when a file is deleted and recreated. The empty version means that the
// file does not exist. Every mutation advances the version, including those made
// through unconditional Storage methods.
type VersionedStorage interface {
	Storage
	// VersionOwner returns the storage whose content these methods access. An
	// implementation returns itself. A type that embeds versioned storage promotes
	// these methods, but they bypass its own Read and Write, for example if those
	// encrypt content. Because the promoted VersionOwner returns the embedded value,
	// callers can detect this and must then use only the ordinary methods. A
	// wrapper that overrides all versioned methods also overrides VersionOwner.
	VersionOwner() Storage
	// SupportsVersions reports whether project's backend enforces versions. It
	// must not change stored data. An error means that support is undetermined.
	SupportsVersions(ctx context.Context, project string) (bool, error)
	// ReadVersion returns a byte range and the version of the same snapshot.
	// length -1 reads to the end. A missing file returns empty values.
	ReadVersion(ctx context.Context, project, path string, offset, length int64) (content, version string, err error)
	// StatVersion returns metadata and the version of the same snapshot.
	// Directories and missing paths have an empty version.
	StatVersion(ctx context.Context, project, path string) (info FileInfo, version string, err error)
	// WriteVersion applies a write only if the file still has version, or only
	// if it does not exist when version is empty. It returns the new version.
	// ErrVersionConflict means not applied; ErrOutcomeUnknown means undetermined.
	WriteVersion(ctx context.Context, project, path, content string,
		mode WriteMode, offset int64, version string) (newVersion string, err error)
	// DeleteVersion deletes one existing file only if it still has version. Its
	// errors have the same meaning as those of WriteVersion.
	DeleteVersion(ctx context.Context, project, path, version string) error
}
