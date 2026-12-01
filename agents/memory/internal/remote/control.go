package remote

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/Laisky/errors/v2"

	"github.com/Laisky/go-utils/v6/agents/files"
	"github.com/Laisky/go-utils/v6/agents/memory/internal/txn"
)

const (
	controlFormat  = "go-utils/agents-memory-control"
	controlVersion = 1
	stateIdle      = "idle"
	stateLocked    = "locked"
	stateCommitted = "committed"
)

// control is the only mutable state of a session's protocol.
type control struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	Session string `json:"session"`
	State   string `json:"state"`
	// Nonce makes the content of every update unique.
	Nonce string `json:"nonce"`
	// Owner identifies one lease, and LeaseMS its duration.
	Owner   string `json:"owner,omitempty"`
	LeaseMS int64  `json:"lease_ms,omitempty"`
	// ID and Journal hold the committed transaction until it has been applied.
	ID      string `json:"id,omitempty"`
	Journal []byte `json:"journal,omitempty"`
	// Commits counts all finished transactions; Completed lists the latest IDs.
	Commits   int64    `json:"commits,omitempty"`
	Completed []string `json:"completed,omitempty"`

	// minBytes is the smallest size to store. A compressed journal can be smaller
	// than one of its changes. Padding makes the commit request at least as large
	// as each required change, so a server with a limit for one write refuses the
	// transaction before the commit point, instead of refusing a change after it.
	minBytes int
}

// session names one control file.
type session struct {
	project, name, path string
}

// readControl loads the session's protocol state. A missing file is idle.
func (engine *Engine) readControl(ctx context.Context, target session) (control, string, error) {
	body, version, err := engine.store.ReadVersion(ctx, target.project, target.path, 0, -1)
	if err != nil {
		return control{}, "", errors.Wrap(err, "read memory session state")
	}
	if version == "" {
		return control{Format: controlFormat, Version: controlVersion, Session: target.name, State: stateIdle}, "", nil
	}
	var current control
	if err = json.Unmarshal([]byte(body), &current); err != nil {
		return control{}, "", errors.Wrap(err, "decode memory session state")
	}
	known := current.Format == controlFormat && current.Version == controlVersion &&
		(current.State == stateIdle || current.State == stateLocked || current.State == stateCommitted)
	if !known || current.Session != target.name {
		return control{}, "", errors.New("unsupported memory session state; upgrade every client of this storage")
	}
	return current, version, nil
}

// writeControl replaces the session state if it still has version, and gives the
// new state a unique nonce.
func (engine *Engine) writeControl(
	ctx context.Context, target session, next *control, version string,
) (string, error) {
	nonce, err := txn.NewID()
	if err != nil {
		return "", errors.Wrap(err, "identify memory session update")
	}
	next.Nonce = nonce
	body, err := json.Marshal(next)
	if err != nil {
		return "", errors.Wrap(err, "encode memory session state")
	}
	content := string(body) + strings.Repeat(" ", max(0, next.minBytes-len(body)))
	newVersion, err := engine.store.WriteVersion(
		ctx, target.project, target.path, content, files.WriteModeTruncate, 0, version)
	return newVersion, errors.Wrap(err, "write memory session state")
}

// currentVersion returns only the version of the session state.
func (engine *Engine) currentVersion(ctx context.Context, target session) (string, error) {
	_, version, err := engine.store.StatVersion(ctx, target.project, target.path)
	return version, errors.Wrap(err, "check memory session state")
}

// next returns a new state that keeps only the session's identity and history.
func (current control) next(state string) control {
	return control{
		Format: controlFormat, Version: controlVersion, Session: current.Session,
		State: state, Commits: current.Commits, Completed: current.Completed,
	}
}

// leaseDuration returns the owner's declared lease, bounded against bad values.
func (current control) leaseDuration() time.Duration {
	// Clamp before converting, because a large value would overflow.
	return time.Duration(min(max(current.LeaseMS, 1), maxLease.Milliseconds())) * time.Millisecond
}
