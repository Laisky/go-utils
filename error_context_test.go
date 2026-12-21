package utils

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCommandAndRaceErrorContext preserves the cause at public helper boundaries.
func TestCommandAndRaceErrorContext(t *testing.T) {
	opts := CMDOptions{MaxOutputBytes: -1}
	t.Run("captured command", func(t *testing.T) {
		_, err := RunCMDWithOptions(t.Context(), "", nil, nil, opts)
		require.ErrorContains(t, err, "prepare captured command")
		require.ErrorContains(t, err, "command limits must not be negative")
	})
	t.Run("streamed command", func(t *testing.T) {
		err := RunCMD2WithOptions(t.Context(), "", nil, nil, nil, nil, opts)
		require.ErrorContains(t, err, "validate streaming command options")
		require.ErrorContains(t, err, "command limits must not be negative")

	})
	t.Run("race preserves callback cause", func(t *testing.T) {
		cause := errors.New("callback failure")
		err := RaceErrWithCtx(t.Context(), func(context.Context) error { return cause })
		require.ErrorContains(t, err, "run racing function")
		require.ErrorIs(t, err, cause)
		require.NoError(t, RaceErrWithCtx(t.Context(), func(context.Context) error { return nil }))
	})
}
