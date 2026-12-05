package memory

import (
	"context"
	"fmt"
	"maps"
	"time"

	"github.com/Laisky/errors/v2"
	"github.com/Laisky/zap"

	"github.com/Laisky/go-utils/v7/log"
)

// errSnapshotTaken discards a transaction that was only needed to read a
// consistent snapshot, because loading may stage a rebuilt index.
var errSnapshotTaken = errors.New("memory snapshot taken")

// turnExtraction is a model-assisted result computed outside any transaction,
// with the active facts that its decisions were based on.
type turnExtraction struct {
	facts  map[string]MemoryFact
	result HeuristicFactResult
}

// extractTurnFacts calls the configured heuristic on a consistent snapshot that
// is released first, so a slow model call does not block the session. It returns
// nil only if storage has no transactions. Persistence then calls the heuristic
// itself, as it always has, unless storage has transactions by that time. If the
// turn is already persisted, the result is empty and the heuristic is not called,
// not even if the turn's ID is removed before persistence. A heuristic failure
// leaves only rule-based facts.
func (engine *StandardEngine) extractTurnFacts(
	ctx context.Context, in AfterTurnInput, conversation normalizedConversation,
) (*turnExtraction, error) {
	var extraction *turnExtraction
	var input *HeuristicFactInput
	snapshot := false // The callback finished; its transaction is then discarded.
	err := engine.atomically(ctx, in.Project, in.SessionID, func(bound *StandardEngine) error {
		if !bound.inTransaction() {
			return nil
		}
		extraction = &turnExtraction{}
		meta, err := bound.loadMeta(ctx, in.Project, in.SessionID)
		if err != nil {
			return errors.Wrap(err, "load meta")
		}
		if contains(meta.ProcessedTurnIDs, in.TurnID) {
			snapshot = true
			return errors.WithStack(errSnapshotTaken)
		}
		items, _, err := bound.resolvePersistInputItems(ctx, in, conversation)
		if err != nil {
			return errors.Wrap(err, "prepare turn input for extraction")
		}
		index, err := bound.loadActiveFactsIndex(ctx, in.Project, in.SessionID)
		if err != nil {
			return errors.Wrap(err, "load active facts index")
		}
		extraction.facts = index.Facts
		input = &HeuristicFactInput{
			TurnID: in.TurnID, UserID: in.UserID, InputItems: items,
			NowRFC3339:    engine.conf.TimeNow().UTC().Format(time.RFC3339),
			ExistingFacts: make([]MemoryFact, 0, len(index.Facts)),
		}
		for _, fact := range index.Facts {
			input.ExistingFacts = append(input.ExistingFacts, fact)
		}
		snapshot = true
		return errors.WithStack(errSnapshotTaken)
	})
	if extraction == nil || !snapshot {
		return nil, err
	}
	if input == nil {
		return extraction, nil
	}
	extraction.result = engine.modelFacts(ctx, *input)
	return extraction, nil
}

// modelFacts returns the decisions of the configured heuristic for input. A
// failure is logged and returns an empty result, which leaves only rule-based
// facts. It must not be called inside a transaction, because a slow model would
// block the session.
func (engine *StandardEngine) modelFacts(ctx context.Context, input HeuristicFactInput) HeuristicFactResult {
	result, err := engine.heuristic.ExtractAndMergeFacts(ctx, input)
	if err != nil {
		// A custom heuristic's error could contain its input, so only log its type.
		log.Shared.Debug("memory continues with rule-based facts only",
			zap.String("error_type", fmt.Sprintf("%T", errors.Cause(err))))
		return HeuristicFactResult{}
	}
	return result
}

// resultFor returns the decisions that are still valid for current. A decision
// about a fact that was added, changed or removed since the snapshot is dropped,
// so it cannot overwrite or delete newer knowledge.
func (extraction *turnExtraction) resultFor(current map[string]MemoryFact) HeuristicFactResult {
	if maps.Equal(extraction.facts, current) {
		return extraction.result
	}
	var valid HeuristicFactResult
	for _, fact := range extraction.result.UpdatedFacts {
		identity := factIdentity(fact)
		before, existed := extraction.facts[identity]
		if now, exists := current[identity]; existed == exists && before == now {
			valid.UpdatedFacts = append(valid.UpdatedFacts, fact)
		}
	}
	for _, factID := range extraction.result.DeletedFactIDs {
		if maps.Equal(factsWithID(extraction.facts, factID), factsWithID(current, factID)) {
			valid.DeletedFactIDs = append(valid.DeletedFactIDs, factID)
		}
	}
	return valid
}

// factsWithID indexes the active facts sharing factID by their full identity.
func factsWithID(active map[string]MemoryFact, factID string) map[string]MemoryFact {
	matched := map[string]MemoryFact{}
	for _, fact := range activeFactsByFactID(active, factID) {
		matched[factIdentity(fact)] = fact
	}
	return matched
}
