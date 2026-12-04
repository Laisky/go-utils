package remote

import (
	"context"
	"slices"
	"time"

	"github.com/Laisky/errors/v2"

	"github.com/Laisky/go-utils/v7/agents/files"
	"github.com/Laisky/go-utils/v7/agents/memory/internal/txn"
)

// finish applies a committed transaction and returns its session to idle. Several
// clients may do this concurrently. Each change is safe to repeat, so a client
// that finds the committed record updated simply starts again with the new one.
func (engine *Engine) finish(ctx context.Context, target session, current control, version string) error {
	id := current.ID
	for range applyAttempts {
		record, err := txn.Decode(current.Journal, target.project)
		if err != nil {
			return errors.Wrap(err, "read committed memory transaction")
		}
		// Decode accepts another spelling of the project, which can be the same
		// local directory. On a server, it can be a different project.
		if record.ID != current.ID || record.Project != target.project || record.Session != target.name {
			return errors.New("committed memory transaction belongs to another project or session")
		}
		result, err := engine.applyAll(ctx, target, version, record)
		switch {
		case err != nil:
			return err
		case result == changeApplied:
			done, completeErr := engine.complete(ctx, target, current, version)
			if completeErr != nil || done {
				return completeErr
			}
		case result == changeMoved:
			if err = engine.updateJournal(ctx, target, current, version, record); err != nil {
				return err
			}
		}
		if current, version, err = engine.readControl(ctx, target); err != nil {
			return err
		}
		if current.State != stateCommitted || current.ID != id {
			return nil // Another client has finished this transaction.
		}
	}
	return errors.New("files kept changing while applying a memory transaction")
}

// applyAll applies changes in order until one needs an updated record. Failures
// of optional changes are ignored.
func (engine *Engine) applyAll(
	ctx context.Context, target session, version string, record txn.Record,
) (progress, error) {
	for index := range record.Changes {
		change := &record.Changes[index]
		result, err := engine.apply(ctx, target, version, change)
		if err != nil && !change.Optional {
			return changeApplied, errors.Wrapf(err, "apply %s", change.Path)
		}
		if err == nil && result != changeApplied {
			return result, nil
		}
	}
	return changeApplied, nil
}

// updateJournal records the new position of a moved append before it is sent, so
// every client checks the same position. A conflict or lost response needs no
// handling, because the caller continues with whatever is stored.
func (engine *Engine) updateJournal(
	ctx context.Context, target session, current control, version string, record txn.Record,
) error {
	frame, err := record.Encode()
	if err != nil {
		return errors.Wrap(err, "encode moved memory transaction")
	}
	next := current
	next.Journal = frame
	_, err = engine.writeControl(ctx, target, &next, version)
	if errors.Is(err, files.ErrVersionConflict) || errors.Is(err, files.ErrOutcomeUnknown) {
		return nil
	}
	return errors.Wrap(err, "update memory transaction")
}

// complete returns a session to idle after all changes have been applied.
// When another write supersedes this version, the caller must check the new
// record: a moved journal is still committed and requires replay.
func (engine *Engine) complete(ctx context.Context, target session, current control, version string) (bool, error) {
	var err error
	for range resolveAttempts {
		next := current.next(stateIdle)
		next.Commits++
		next.Completed = append(slices.Clone(current.Completed), current.ID)
		next.Completed = next.Completed[max(0, len(next.Completed)-completedWindow):]
		_, err = engine.writeControl(ctx, target, &next, version)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, files.ErrVersionConflict) && !errors.Is(err, files.ErrOutcomeUnknown) {
			break
		}
		live, readErr := engine.currentVersion(ctx, target)
		if readErr == nil && live != version {
			return false, nil
		}
	}
	return false, errors.Wrap(err, "complete memory transaction")
}

// progress is the result of trying to apply changes.
type progress int

const (
	// changeApplied means that the change is visible.
	changeApplied progress = iota
	// changeMoved means that an append got a new position, which must be recorded
	// in the control file before it is applied.
	changeMoved
	// changeSuperseded means that another client updated the control file.
	changeSuperseded
)

// apply makes one change visible exactly once.
//
// Only transactions change memory files. If something else did since the
// snapshot, its data is kept where possible: an append moves behind it, a changed
// file is not deleted, and only a full replacement takes precedence, as with any
// unconditional write. The session is checked after reading the file and before
// adopting the file's version, so a delayed client cannot overwrite the result of
// a later transaction.
func (engine *Engine) apply(
	ctx context.Context, target session, controlVersion string, change *txn.Change,
) (progress, error) {
	var err error
	base := change.BaseVersion
	for attempt := range applyAttempts {
		if attempt > 0 && !pause(ctx, min(time.Duration(attempt)*minPoll, maxPoll)) {
			return changeApplied, errors.Wrap(ctx.Err(), "apply change")
		}
		switch change.Kind {
		case txn.KindDelete:
			err = engine.store.DeleteVersion(ctx, target.project, change.Path, base)
		case txn.KindAppend:
			_, err = engine.store.WriteVersion(
				ctx, target.project, change.Path, change.Data, files.WriteModeAppend, 0, base)
		default:
			_, err = engine.store.WriteVersion(
				ctx, target.project, change.Path, change.Data, files.WriteModeTruncate, 0, base)
		}
		if err == nil {
			return changeApplied, nil
		}
		if !errors.Is(err, files.ErrVersionConflict) && !errors.Is(err, files.ErrOutcomeUnknown) {
			return changeApplied, errors.Wrap(err, "change file")
		}
		seen, readErr := engine.observe(ctx, target.project, *change)
		if readErr != nil {
			err = errors.Join(err, readErr)
			continue
		}
		if seen.applied && seen.version != base {
			return changeApplied, nil
		}
		live, readErr := engine.currentVersion(ctx, target)
		if readErr != nil {
			err = errors.Join(err, readErr)
			continue
		}
		switch {
		case live != controlVersion:
			return changeSuperseded, nil
		case seen.version == base:
			// Not applied yet; repeating the same condition is safe.
		case change.Kind == txn.KindDelete:
			return changeApplied, nil
		case change.Kind == txn.KindAppend:
			change.BaseExists, change.BaseVersion, change.BaseSize = seen.version != "", seen.version, seen.size
			return changeMoved, nil
		default:
			base = seen.version
		}
	}
	return changeApplied, errors.Wrap(err, "file kept changing while applying a transaction")
}
