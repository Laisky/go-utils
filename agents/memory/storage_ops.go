package memory

import (
	"context"
	"encoding/json"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/Laisky/errors/v2"
	"github.com/Laisky/zap"

	"github.com/Laisky/go-utils/v7/agents/files"
	storageengine "github.com/Laisky/go-utils/v7/agents/memory/storage"
	"github.com/Laisky/go-utils/v7/log"
)

// appendJSONL marshals records into JSONL and appends them to path.
func (engine *StandardEngine) appendJSONL(ctx context.Context, project, filePath string, records any) error {
	body, err := marshalJSONL(records)
	if err != nil {
		return errors.Wrap(err, "marshal jsonl")
	}
	if body == "" {
		return nil
	}

	if err = engine.storage.Write(ctx, project, filePath, body, storageengine.WriteModeAppend, 0); err != nil {
		return errors.Wrap(err, "append jsonl")
	}

	return nil
}

// readJSONL returns the exact content of one JSONL file and whether the file exists.
func (engine *StandardEngine) readJSONL(
	ctx context.Context, project, filePath string,
) (body string, exists bool, err error) {
	return engine.readStoredFile(ctx, project, filePath, "file")
}

// readStoredFile reads an existing regular file and labels storage errors.
func (engine *StandardEngine) readStoredFile(
	ctx context.Context, project, filePath, label string,
) (body string, exists bool, err error) {
	info, err := engine.storage.Stat(ctx, project, filePath)
	if err != nil {
		return "", false, errors.Wrap(err, "stat "+label)
	}
	if !info.Exists || info.Type != storageengine.FileTypeFile {
		return "", false, nil
	}

	body, err = engine.storage.Read(ctx, project, filePath, 0, -1)
	if err != nil {
		return "", false, errors.Wrap(err, "read "+label)
	}

	return body, true, nil
}

// loadJSONL loads one JSONL file and returns non-empty lines while handling missing files.
// Callers skip lines that they cannot decode, so never rewrite a file from decoded
// records alone. Use readJSONL and filterJSONL for that.
func (engine *StandardEngine) loadJSONL(ctx context.Context, project, filePath string) ([]string, error) {
	body, exists, err := engine.readJSONL(ctx, project, filePath)
	if err != nil || !exists {
		return nil, errors.Wrap(err, "load jsonl lines")
	}

	return parseJSONLLines(body), nil
}

// loadContextEvents decodes context events from a file path and returns parsed events.
func (engine *StandardEngine) loadContextEvents(ctx context.Context, project, filePath string) ([]LogEvent, error) {
	events, err := loadJSONLRecords[LogEvent](ctx, engine, project, filePath, nil)
	return events, errors.Wrap(err, "load jsonl")
}

// loadContextEventsWithFallback loads canonical runtime context first.
func (engine *StandardEngine) loadContextEventsWithFallback(
	ctx context.Context,
	project, sessionID string,
) ([]LogEvent, error) {
	events, err := engine.loadContextEvents(ctx, project, runtimeContextPath(sessionID))
	if err != nil {
		return nil, errors.Wrap(err, "load runtime context")
	}
	if len(events) > 0 {
		return events, nil
	}

	events, err = engine.loadContextEvents(ctx, project, legacyContextPath(sessionID))
	if err != nil {
		return nil, errors.Wrap(err, "load legacy context")
	}

	return events, nil
}

// loadFactsFromFile decodes memory facts from a file path and returns parsed facts.
func (engine *StandardEngine) loadFactsFromFile(ctx context.Context, project, filePath string) ([]MemoryFact, error) {
	facts, err := loadJSONLRecords[MemoryFact](ctx, engine, project, filePath, nil)
	return facts, errors.Wrap(err, "load facts jsonl")
}

// loadJSONLRecords appends decodable records in file order without rewriting the source.
func loadJSONLRecords[T any](
	ctx context.Context, engine *StandardEngine, project, filePath string, dst []T,
) ([]T, error) {
	body, _, err := engine.readJSONL(ctx, project, filePath)
	if err != nil {
		return nil, errors.Wrap(err, "load jsonl records")
	}
	if dst == nil {
		if body == "" {
			return []T{}, nil
		}
		// Bound speculative allocation for files with mostly blank or invalid lines.
		dst = make([]T, 0, min(strings.Count(body, "\n")+1, 64))
	}
	for line := range strings.SplitSeq(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var record T
		if err = json.Unmarshal([]byte(line), &record); err == nil {
			dst = append(dst, record)
		}
	}
	return dst, nil
}

// loadRecallFacts loads active facts and ranks them for recall relevance.
func (engine *StandardEngine) loadRecallFacts(
	ctx context.Context,
	project, sessionID, query string,
) ([]MemoryFact, error) {
	activeIndex, err := engine.loadActiveFactsIndex(ctx, project, sessionID)
	if err == nil && len(activeIndex.Facts) > 0 {
		facts := make([]MemoryFact, 0, len(activeIndex.Facts))
		now := engine.conf.TimeNow().UTC()
		for _, fact := range activeIndex.Facts {
			if isFactExpired(now, fact) {
				continue
			}
			facts = append(facts, fact)
		}
		facts = rankFactsForRecall(now, facts, query)
		facts = deduplicateFacts(facts)
		if len(facts) > engine.conf.RecallFactsLimit {
			facts = facts[:engine.conf.RecallFactsLimit]
		}

		return facts, nil
	}

	now := engine.conf.TimeNow().UTC()
	facts := make([]MemoryFact, 0, engine.conf.RecallFactsLimit)
	for _, tier := range []string{memoryTierL0, memoryTierL2, memoryTierL1} {
		tierFacts, err := engine.loadTierFacts(ctx, project, sessionID, tier)
		if err != nil {
			return nil, errors.Wrapf(err, "load tier facts %s", tier)
		}
		for _, fact := range tierFacts {
			if isFactExpired(now, fact) {
				continue
			}
			facts = append(facts, fact)
		}
	}

	if len(facts) == 0 {
		legacyFacts, err := engine.loadFactsFromFile(ctx, project, legacyFactsPath(sessionID))
		if err != nil {
			return nil, errors.Wrap(err, "load legacy facts")
		}
		for _, fact := range legacyFacts {
			if isFactExpired(now, fact) {
				continue
			}
			facts = append(facts, fact)
		}
	}

	facts = rankFactsForRecall(now, facts, query)
	facts = deduplicateFacts(facts)
	if len(facts) > engine.conf.RecallFactsLimit {
		facts = facts[:engine.conf.RecallFactsLimit]
	}

	return facts, nil
}

// loadTierFacts loads all facts in one tier and returns decoded records across shards.
func (engine *StandardEngine) loadTierFacts(
	ctx context.Context,
	project, sessionID, tier string,
) ([]MemoryFact, error) {
	root := tierRootPath(sessionID, tier)
	fileInfos, err := engine.listFiles(ctx, project, root, ".jsonl")
	if err != nil {
		return nil, errors.Wrap(err, "list tier files")
	}

	facts := make([]MemoryFact, 0, len(fileInfos)*8)
	for _, info := range fileInfos {
		tierFacts, readErr := engine.loadFactsFromFile(ctx, project, info.Path)
		if readErr != nil {
			return nil, errors.Wrapf(readErr, "load tier file %s", info.Path)
		}
		facts = append(facts, tierFacts...)
	}

	return facts, nil
}

// writeTieredFacts appends facts to tier-specific shard files grouped by target path.
func (engine *StandardEngine) writeTieredFacts(
	ctx context.Context,
	project, sessionID string,
	now time.Time,
	facts []MemoryFact,
) error {
	groups := make(map[string][]MemoryFact)
	for _, fact := range facts {
		targetPath := tierFactsShardPath(sessionID, fact.Tier, now)
		groups[targetPath] = append(groups[targetPath], fact)
	}

	paths := make([]string, 0, len(groups))
	for p := range groups {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	for _, filePath := range paths {
		if err := engine.appendJSONL(ctx, project, filePath, groups[filePath]); err != nil {
			return errors.Wrapf(err, "write tier facts %s", filePath)
		}
	}

	return nil
}

// listEntries lists a directory. Ordinary storage, such as a wrapper around an MCP
// adapter, can report a missing directory as an error, which means it is empty.
func (engine *StandardEngine) listEntries(
	ctx context.Context, project, root string, depth, limit int,
) ([]storageengine.FileInfo, error) {
	entries, _, err := engine.storage.List(ctx, project, root, depth, limit)
	var toolErr *files.ToolError
	if !engine.inTransaction() && errors.As(err, &toolErr) && toolErr.Code == files.ErrorCodeNotFound {
		return nil, nil
	}
	return entries, errors.Wrap(err, "list entries")
}

// listFiles lists files under root, filters by suffix, and returns sorted file infos.
func (engine *StandardEngine) listFiles(
	ctx context.Context,
	project, root, suffix string,
) ([]storageengine.FileInfo, error) {
	entries, err := engine.listEntries(ctx, project, root, 16, 4096)
	if err != nil {
		return nil, errors.Wrap(err, "list memory files")
	}

	filtered := make([]storageengine.FileInfo, 0, len(entries))
	for _, entry := range entries {
		if entry.Type != storageengine.FileTypeFile {
			continue
		}
		if suffix != "" && !strings.HasSuffix(entry.Path, suffix) {
			continue
		}
		filtered = append(filtered, entry)
	}

	sort.SliceStable(filtered, func(i, j int) bool {
		return filtered[i].Path > filtered[j].Path
	})

	return filtered, nil
}

// errDamagedDocument marks stored JSON that cannot be decoded, in contrast to a
// failure to read it.
var errDamagedDocument = errors.New("memory document is damaged")

// decodeDocument decodes the first JSON value in body. Older versions use no
// locks, so two of them that write at the same time can leave the end of a longer
// document behind a complete one.
func decodeDocument(body string, out any) error {
	if err := json.NewDecoder(strings.NewReader(body)).Decode(out); err != nil {
		return errors.Join(errors.WithStack(errDamagedDocument), errors.Wrap(err, "decode stored JSON"))
	}
	return nil
}

// loadMeta loads canonical metadata and falls back to legacy metadata file, also
// if the canonical file is damaged.
func (engine *StandardEngine) loadMeta(ctx context.Context, project, sessionID string) (MemoryMeta, error) {
	statePath := metaStatePath(sessionID)
	stateInfo, err := engine.storage.Stat(ctx, project, statePath)
	if err != nil {
		return MemoryMeta{}, errors.Wrap(err, "stat state meta")
	}

	meta, err := engine.loadMetaFile(ctx, project, statePath)
	if err != nil && !errors.Is(err, errDamagedDocument) {
		return MemoryMeta{}, errors.Wrap(err, "load state meta")
	}
	// The result is also empty if the file is damaged. Older versions empty the file
	// before they write it, and can stop in between.
	empty := meta.UpdatedAt == "" && meta.LatestTurnID == "" && len(meta.ProcessedTurnIDs) == 0
	if stateInfo.Exists && stateInfo.Type == storageengine.FileTypeFile && !empty {
		return meta, nil
	}

	// A damaged file would make every later turn fail, so use the other copy, or
	// start again. Only the list of processed turns is lost then.
	legacy, err := engine.loadMetaFile(ctx, project, legacyMetaPath(sessionID))
	if errors.Is(err, errDamagedDocument) {
		log.Shared.Warn("memory session state is damaged and starts again", zap.Error(err))
		return MemoryMeta{Version: 1}, nil
	}
	if err != nil {
		return MemoryMeta{}, errors.Wrap(err, "load legacy meta")
	}
	if legacy.Version == 0 {
		legacy.Version = 1
	}

	return legacy, nil
}

// loadMetaFile loads metadata from one file path and returns default empty metadata when file is missing.
func (engine *StandardEngine) loadMetaFile(ctx context.Context, project, filePath string) (MemoryMeta, error) {
	body, _, err := engine.readStoredFile(ctx, project, filePath, "meta file")
	if err != nil {
		return MemoryMeta{}, errors.Wrap(err, "load memory metadata")
	}
	if strings.TrimSpace(body) == "" {
		return MemoryMeta{Version: 1}, nil
	}

	compat := memoryMetaCompat{}
	if err = decodeDocument(body, &compat); err != nil {
		return MemoryMeta{}, errors.Wrap(err, "unmarshal meta")
	}

	processed := compat.ProcessedTurnIDs
	if len(processed) == 0 {
		processed = compat.ProcessedTurn
	}

	meta := MemoryMeta{
		Version:           compat.Version,
		LatestTurnID:      compat.LatestTurnID,
		ProcessedTurnIDs:  processed,
		LastCompactAt:     compat.LastCompactAt,
		LastMaintenanceAt: compat.LastMaintenanceAt,
		UpdatedAt:         compat.UpdatedAt,
	}
	if meta.Version == 0 {
		meta.Version = 1
	}

	return meta, nil
}

// writeMeta writes metadata to canonical and legacy files for migration compatibility.
func (engine *StandardEngine) writeMeta(ctx context.Context, project, sessionID string, meta MemoryMeta) error {
	body, err := json.Marshal(meta)
	if err != nil {
		return errors.Wrap(err, "marshal meta")
	}

	if err = engine.storage.Write(
		ctx,
		project,
		metaStatePath(sessionID),
		string(body),
		storageengine.WriteModeTruncate,
		0,
	); err != nil {
		return errors.Wrap(err, "write state meta")
	}
	if err = engine.storage.Write(
		ctx,
		project,
		legacyMetaPath(sessionID),
		string(body),
		storageengine.WriteModeTruncate,
		0,
	); err != nil {
		return errors.Wrap(err, "write legacy meta")
	}

	return nil
}

// ensureSessionScaffold ensures policy and summary scaffold files exist for a session.
func (engine *StandardEngine) ensureSessionScaffold(ctx context.Context, project, sessionID string) error {
	if err := engine.ensurePolicy(ctx, project, sessionID); err != nil {
		return errors.Wrap(err, "ensure policy")
	}

	for _, dir := range knownSummaryDirs(sessionID) {
		if err := engine.ensureSummaryFiles(ctx, project, dir); err != nil {
			return errors.Wrapf(err, "ensure summary files for %s", dir)
		}
	}

	if err := engine.ensureWatermarks(ctx, project, sessionID); err != nil {
		return errors.Wrap(err, "ensure watermarks")
	}

	return nil
}

// ensurePolicy writes the default policy file when it does not already exist.
func (engine *StandardEngine) ensurePolicy(ctx context.Context, project, sessionID string) error {
	return engine.ensureJSONFile(ctx, project, metaPolicyPath(sessionID), "policy", func() any {
		return defaultMemoryPolicy(engine.conf)
	})
}

// ensureWatermarks writes default watermarks when the file does not already exist.
func (engine *StandardEngine) ensureWatermarks(ctx context.Context, project, sessionID string) error {
	return engine.ensureJSONFile(ctx, project, metaWatermarksPath(sessionID), "watermarks", func() any {
		return MemoryWatermarks{UpdatedAt: engine.conf.TimeNow().UTC().Format(time.RFC3339)}
	})
}

// ensureMetrics writes default metrics when the file does not already exist.
func (engine *StandardEngine) ensureMetrics(ctx context.Context, project, sessionID string) error {
	return engine.ensureJSONFile(ctx, project, metaMetricsPath(sessionID), "metrics", func() any {
		return MemoryMetrics{UpdatedAt: engine.conf.TimeNow().UTC().Format(time.RFC3339)}
	})
}

// ensureJSONFile writes the lazily computed default only if no regular file exists.
func (engine *StandardEngine) ensureJSONFile(
	ctx context.Context, project, filePath, label string, defaultValue func() any,
) error {
	info, err := engine.storage.Stat(ctx, project, filePath)
	if err != nil {
		return errors.Wrap(err, "stat "+label)
	}
	if info.Exists && info.Type == storageengine.FileTypeFile {
		return nil
	}
	return engine.writeJSONFile(ctx, project, filePath, label, defaultValue())
}

// writeJSONFile marshals a document and atomically replaces it when called in a transaction.
func (engine *StandardEngine) writeJSONFile(ctx context.Context, project, filePath, label string, doc any) error {
	body, err := json.Marshal(doc)
	if err != nil {
		return errors.Wrap(err, "marshal "+label)
	}
	if err = engine.storage.Write(ctx, project, filePath, string(body), storageengine.WriteModeTruncate, 0); err != nil {
		return errors.Wrap(err, "write "+label)
	}
	return nil
}

// ensureSummaryFiles creates placeholder abstract and overview files when they are missing.
func (engine *StandardEngine) ensureSummaryFiles(ctx context.Context, project, dir string) error {
	abstractPath := path.Join(dir, ".abstract")
	overviewPath := path.Join(dir, ".overview")

	if err := engine.ensureTextFile(ctx, project, abstractPath, buildDefaultAbstract(dir)); err != nil {
		return errors.Wrap(err, "ensure abstract")
	}
	if err := engine.ensureTextFile(ctx, project, overviewPath, buildDefaultOverview(dir)); err != nil {
		return errors.Wrap(err, "ensure overview")
	}

	return nil
}

// ensureTextFile writes content only when path does not already exist as a file.
func (engine *StandardEngine) ensureTextFile(ctx context.Context, project, filePath, content string) error {
	info, err := engine.storage.Stat(ctx, project, filePath)
	if err != nil {
		return errors.Wrap(err, "stat text file")
	}
	if info.Exists && info.Type == storageengine.FileTypeFile {
		return nil
	}

	if err = engine.storage.Write(ctx, project, filePath, content, storageengine.WriteModeTruncate, 0); err != nil {
		return errors.Wrap(err, "write text file")
	}

	return nil
}

// buildDefaultAbstract builds a deterministic default abstract for a folder and returns 100-200 words.
func buildDefaultAbstract(dir string) string {
	text := strings.Join([]string{
		"This folder is part of the memory storage hierarchy for one agent session.",
		"It stores structured data that supports recall, retention, and historical traceability.",
		"Writers append immutable records whenever possible, and maintenance jobs compact or archive old data",
		"without losing essential meaning.",
		"Files under this path can include event logs, tiered memory facts, runtime context snapshots,",
		"and metadata state documents.",
		"The primary goal is predictable retrieval quality with bounded storage growth and clear",
		"operational observability.",
		"Readers should treat this directory as a managed area and avoid manual mutation unless performing recovery.",
		"Path: " + dir + ".",
	}, " ")

	if wordCount(text) < 100 {
		text += " This abstract intentionally includes enough context so listing calls can quickly " +
			"explain folder intent without loading all underlying records."
	}

	return text
}

// buildDefaultOverview builds a deterministic default overview for a folder and returns <=2000 words.
func buildDefaultOverview(dir string) string {
	return strings.Join([]string{
		"Overview for", dir + ".",
		"This folder belongs to the managed memory layout and can contain session metadata,",
		"raw immutable event shards, compact summaries, tiered fact records, and runtime",
		"context files.",
		"Retention and cleanup are policy driven.",
		"L0 facts are durable unless explicitly removed for compliance.",
		"L1 and L2 facts can expire automatically based on UTC retention windows.",
		"Background maintenance can archive old raw shards, refresh summary files, and remove",
		"expired data while preserving read-path continuity.",
		"Consumers should prefer SDK APIs for reads and writes to maintain consistency guarantees.",
	}, " ")
}
