package files

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Laisky/errors/v2"
)

const (
	snapshotAtomicTool = "file_snapshot_atomic"
	commitAtomicTool   = "file_commit_atomic"
)

var _ AtomicStorage = (*MCPStorage)(nil)

// AtomicOwner identifies the storage targeted by the atomic methods.
func (storage *MCPStorage) AtomicOwner() Storage { return storage }

// SnapshotAtomic reads a physical namespace and its opaque revision. A
// transport failure or malformed response never triggers legacy fallback.
func (storage *MCPStorage) SnapshotAtomic(ctx context.Context, project, root string) (AtomicSnapshot, error) {
	if err := validateFilePath(project, root); err != nil {
		return AtomicSnapshot{}, errors.Wrap(err, "validate atomic snapshot location")
	}
	var out AtomicSnapshot
	err := storage.callWithRetry(ctx, snapshotAtomicTool, map[string]any{"project": project, "root": root}, &out)
	if err != nil {
		var toolErr *ToolError
		if errors.As(err, &toolErr) {
			switch {
			case toolErr.Code == "TOOL_NOT_FOUND",
				toolErr.Code == "" && (toolErr.Message == "tool not found" ||
					strings.HasPrefix(toolErr.Message, fmt.Sprintf("tool '%s' not found", snapshotAtomicTool))):
				return AtomicSnapshot{}, errors.Join(errors.WithStack(ErrAtomicUnsupported), err)
			}
		}
		return AtomicSnapshot{}, errors.Wrap(err, "call file_snapshot_atomic")
	}
	if out.Revision == "" {
		return AtomicSnapshot{}, errors.New("missing FileIO snapshot revision")
	}
	return out, nil
}

// CommitAtomic sends a batch, retrying the identical request ID and payload
// after lost acknowledgements. A new batch is never substituted for this one.
func (storage *MCPStorage) CommitAtomic(
	ctx context.Context, project, root, revision, requestID string, operations []AtomicMutation,
) error {
	if err := validateFilePath(project, root); err != nil {
		return errors.Wrap(err, "validate atomic commit location")
	}
	if revision == "" || requestID == "" {
		return errors.New("atomic revision and request ID are required")
	}
	if operations == nil {
		operations = []AtomicMutation{}
	}
	args := map[string]any{
		"project": project, "root": root, "revision": revision, "request_id": requestID, "operations": operations,
	}
	var uncertain error
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return errors.Join(uncertain, errors.Wrap(err, "atomic commit request context"))
		}
		var out struct {
			Committed bool `json:"committed"`
		}
		err := storage.caller.CallTool(ctx, commitAtomicTool, args, &out)
		if err == nil && out.Committed {
			return nil
		}
		if err == nil {
			err = errors.New("missing FileIO commit acknowledgement")
		}
		var toolErr *ToolError
		definite := false
		if errors.As(err, &toolErr) {
			switch toolErr.Code {
			case ErrorCodeInvalidArgument, ErrorCodeInvalidPath, ErrorCodeInvalidOffset, ErrorCodeNotFound,
				ErrorCodeIsDirectory, ErrorCodeNotDirectory, ErrorCodeNotEmpty, ErrorCodePermissionDenied,
				ErrorCodePayloadTooLarge, ErrorCodeQuotaExceeded, ErrorCodePreconditionRequired,
				ErrorCodeVersionConflict, ErrorCodeResourceBusy:
				definite = true
			case ErrorCodeSearchBackendError:
				// A generic internal server error does not establish a rollback.
			}
		}
		err = errors.Wrap(err, "call file_commit_atomic")
		if !definite {
			uncertain = errors.Join(errors.WithStack(ErrOutcomeUnknown), err)
		} else if !toolErr.IsRetryable() {
			return errors.Join(uncertain, err)
		}
		if attempt >= len(storage.retryDelays) {
			return errors.Join(uncertain, err)
		}
		timer := time.NewTimer(storage.retryDelays[attempt])
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}
