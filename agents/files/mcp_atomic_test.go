package files

import (
	"context"
	"encoding/json"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type atomicCaller func(context.Context, string, any, any) error

func (f atomicCaller) CallTool(ctx context.Context, name string, args, out any) error {
	return f(ctx, name, args, out)
}

func TestAtomicBatchAcknowledgement(t *testing.T) {
	for _, test := range []struct {
		name      string
		responses []error
		expected  error
	}{
		{"replay after disconnect", []error{io.ErrUnexpectedEOF, nil}, nil},
		{"definite quota rejection", []error{&ToolError{Code: ErrorCodeQuotaExceeded}}, &ToolError{}},
		{"unresolved acknowledgement", []error{io.ErrUnexpectedEOF, io.ErrUnexpectedEOF}, ErrOutcomeUnknown},
		{"conflict after an uncertain attempt", []error{io.ErrUnexpectedEOF, &ToolError{Code: ErrorCodeVersionConflict}}, ErrOutcomeUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			i := 0
			var original []byte
			s, err := NewMCPStorage(MCPStorageConfig{RetryDelays: []time.Duration{time.Millisecond}, Caller: atomicCaller(func(_ context.Context, name string, args, out any) error {
				require.Equal(t, commitAtomicTool, name)
				payload, err := json.Marshal(args)
				require.NoError(t, err)
				if i == 0 {
					original = payload
				} else {
					require.Equal(t, original, payload)
				}
				result := test.responses[i]
				i++
				if result == nil {
					return json.Unmarshal([]byte(`{"committed":true}`), out)
				}
				return result
			})})
			require.NoError(t, err)
			err = s.CommitAtomic(t.Context(), "project", "/memory/demo", "snapshot", "same-id",
				[]AtomicMutation{{Path: "/memory/demo/file", Operation: "append", Content: "one"}})
			switch test.expected {
			case nil:
				require.NoError(t, err)
			case ErrOutcomeUnknown:
				require.ErrorIs(t, err, ErrOutcomeUnknown)
			default:
				require.True(t, hasToolCode(err, ErrorCodeQuotaExceeded))
				require.NotErrorIs(t, err, ErrOutcomeUnknown)
			}
			if test.expected != nil {
				require.ErrorContains(t, err, "call file_commit_atomic:")
				require.ErrorIs(t, err, test.responses[len(test.responses)-1])
			}
			require.Equal(t, len(test.responses), i)
		})
	}
}

func TestAtomicSnapshotSeparatesUnsupportedFromFailure(t *testing.T) {
	for _, test := range []struct {
		name        string
		failure     error
		unsupported bool
	}{
		{"old server", &ToolError{Message: "tool 'file_snapshot_atomic' not found: tool not found"}, true},
		{"transport failure", io.ErrUnexpectedEOF, false},
		{"authorization rejection", &ToolError{Code: ErrorCodePermissionDenied}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, err := NewMCPStorage(MCPStorageConfig{Caller: atomicCaller(func(_ context.Context, name string, _, _ any) error {
				require.Equal(t, snapshotAtomicTool, name)
				return test.failure
			})})
			require.NoError(t, err)
			_, err = s.SnapshotAtomic(t.Context(), "project", "/memory/demo")
			require.Error(t, err)
			if test.unsupported {
				require.ErrorIs(t, err, ErrAtomicUnsupported)
			} else {
				require.NotErrorIs(t, err, ErrAtomicUnsupported)
			}
		})
	}
}
