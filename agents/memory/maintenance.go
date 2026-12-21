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

	storageengine "github.com/Laisky/go-utils/v7/agents/memory/storage"
	"github.com/Laisky/go-utils/v7/log"
)

// RunMaintenance runs compaction, retention sweeping, and summary refresh for one session.
// Independent retention and summaries continue after ordinary archive/sweep failures.
// Summary refresh also proceeds after an ordinary consolidation failure.
// Consolidation and the success timestamp require all preceding stages to succeed.
// With transactional storage each stage commits separately: a failed stage cannot
// undo another one, such as the removal of expired facts, and turns of the same
// session can proceed between stages.
func (engine *StandardEngine) RunMaintenance(ctx context.Context, project, sessionID string) error {
	if strings.TrimSpace(project) == "" {
		return errors.Errorf("project is required")
	}
	// Security: reject traversal-capable session IDs before any per-session path
	// is built, preventing cross-session namespace escape under /memory/<session>/.
	if err := validateSessionID(sessionID); err != nil {
		return errors.Wrap(err, "validate maintenance session")
	}

	if err := ctx.Err(); err != nil {
		return errors.Wrap(err, "maintenance canceled")
	}

	if err := engine.atomically(ctx, project, sessionID, func(bound *StandardEngine) error {
		return bound.prepareMaintenance(ctx, project, sessionID)
	}); err != nil {
		return errors.Wrap(err, "prepare session maintenance")
	}

	// Keep the original successful ordering. Retained raw shards and partially
	// swept facts are not valid inputs for the usual consolidation cycle.
	var stageErrors []error
	// runStage records a named failure and stops the pipeline on cancellation.
	runStage := func(name string, run func() error) bool {
		if ctxErr := ctx.Err(); ctxErr != nil {
			stageErrors = append(stageErrors, errors.Wrap(ctxErr, "maintenance canceled"))
			return false
		}
		if stageErr := run(); stageErr != nil {
			stageErrors = append(stageErrors, errors.Wrap(stageErr, name))
			if errors.Is(stageErr, context.Canceled) || errors.Is(stageErr, context.DeadlineExceeded) {
				return false
			}
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			stageErrors = append(stageErrors, errors.Wrap(ctxErr, "maintenance canceled"))
			return false
		}
		return true
	}
	if !runStage("archive raw shards", func() error { return engine.archiveRawShards(ctx, project, sessionID) }) {
		return errors.Join(stageErrors...)
	}
	for _, tier := range []string{memoryTierL1, memoryTierL2} {
		if !runStage("sweep expired "+tier+" facts", func() error {
			return engine.atomically(ctx, project, sessionID, func(bound *StandardEngine) error {
				return bound.sweepExpiredTierFacts(ctx, project, sessionID, tier)
			})
		}) {
			return errors.Join(stageErrors...)
		}
	}
	if len(stageErrors) == 0 {
		if !runStage("run consolidation", func() error { return engine.RunConsolidation(ctx, project, sessionID) }) {
			return errors.Join(stageErrors...)
		}
	}
	// Summaries only describe current directory state; they do not require a
	// successful archive or consolidation and are safe after partial cleanup.
	if !runStage("refresh summaries", func() error {
		return engine.atomically(ctx, project, sessionID, func(bound *StandardEngine) error {
			return bound.refreshSummaries(ctx, project, sessionID)
		})
	}) {
		return errors.Join(stageErrors...)
	}
	if len(stageErrors) != 0 {
		return errors.Join(stageErrors...)
	}

	return engine.atomically(ctx, project, sessionID, func(bound *StandardEngine) error {
		return bound.recordMaintenance(ctx, project, sessionID)
	})
}

// prepareMaintenance creates missing files and compacts a large runtime context.
func (engine *StandardEngine) prepareMaintenance(ctx context.Context, project, sessionID string) error {
	if err := engine.ensureSessionScaffold(ctx, project, sessionID); err != nil {
		return errors.Wrap(err, "ensure session scaffold")
	}

	if err := ctx.Err(); err != nil {
		return errors.Wrap(err, "maintenance canceled")
	}

	engine.recordMetrics(ctx, project, sessionID, nil)
	contextEvents, err := engine.loadContextEventsWithFallback(ctx, project, sessionID)
	if err != nil {
		return errors.Wrap(err, "load context for maintenance")
	}
	if err := ctx.Err(); err != nil {
		return errors.Wrap(err, "maintenance canceled")
	}
	if len(contextEvents) > engine.conf.RecentContextItems*2 {
		if err = engine.compactRuntimeContext(ctx, project, sessionID, contextEvents, 0); err != nil {
			return errors.Wrap(err, "compact runtime context")
		}
	}

	return nil
}

// recordMaintenance saves the time of a completely successful maintenance run.
func (engine *StandardEngine) recordMaintenance(ctx context.Context, project, sessionID string) error {
	meta, err := engine.loadMeta(ctx, project, sessionID)
	if err != nil {
		return errors.Wrap(err, "load meta")
	}
	if err := ctx.Err(); err != nil {
		return errors.Wrap(err, "maintenance canceled")
	}
	meta.LastMaintenanceAt = engine.conf.TimeNow().UTC().Format(time.RFC3339)
	meta.UpdatedAt = meta.LastMaintenanceAt
	if err = engine.writeMeta(ctx, project, sessionID, meta); err != nil {
		return errors.Wrap(err, "write meta")
	}

	return nil
}

// archiveRawShards archives old raw log shards and records compact summary events.
func (engine *StandardEngine) archiveRawShards(ctx context.Context, project, sessionID string) error {
	filesInfo, err := engine.listFiles(ctx, project, eventsRawRootPath(sessionID), ".jsonl")
	if err != nil {
		return errors.Wrap(err, "list raw shards")
	}

	now := engine.conf.TimeNow().UTC()
	for _, info := range filesInfo {
		shardDate, ok := parseRawShardDate(info.Path)
		if !ok || now.Sub(shardDate) < engine.conf.CompactionMinAge {
			continue
		}
		archivePath := archiveShardPath(sessionID, shardDate, path.Base(info.Path))
		if engine.conf.ArchiveFormat == ArchiveFormatZstdBase64V1 {
			archivePath += ".b64.json"
		}
		if err = engine.archiveRawShard(ctx, project, sessionID, info.Path, archivePath, now); err != nil {
			return err
		}
	}

	return nil
}

// archiveRawShard replaces one raw shard by its archive in two transactions. A
// transaction reads its own staged writes, so verifying the archive in the
// transaction that writes it would prove nothing about storage. The second one
// verifies the stored archive, and requires an unchanged shard, before deleting it.
func (engine *StandardEngine) archiveRawShard(
	ctx context.Context, project, sessionID, rawPath, archivePath string, now time.Time,
) error {
	var body string
	var frame []byte
	if err := engine.atomically(ctx, project, sessionID, func(bound *StandardEngine) error {
		var err error
		if body, err = bound.storage.Read(ctx, project, rawPath, 0, -1); err != nil {
			return errors.Wrapf(err, "read raw shard %s", rawPath)
		}
		if strings.TrimSpace(body) == "" {
			return errors.Wrapf(bound.storage.Delete(ctx, project, rawPath, false),
				"delete empty raw shard %s", rawPath)
		}
		if frame, err = compressZstd(body); err != nil {
			return errors.Wrapf(err, "compress raw shard %s", rawPath)
		}
		return errors.Wrapf(bound.writeArchive(ctx, project, archivePath, frame),
			"persist archive shard %s", archivePath)
	}); err != nil || frame == nil {
		return err
	}

	return engine.atomically(ctx, project, sessionID, func(bound *StandardEngine) error {
		if err := bound.verifyArchive(ctx, project, archivePath, frame); err != nil {
			return errors.Wrapf(err, "persist archive shard %s", archivePath)
		}
		current, err := bound.storage.Read(ctx, project, rawPath, 0, -1)
		if err != nil {
			return errors.Wrapf(err, "read raw shard %s", rawPath)
		}
		if current != body {
			return errors.Errorf("raw shard %s changed while it was archived; raw shard retained", rawPath)
		}
		if err = bound.storage.Delete(ctx, project, rawPath, false); err != nil {
			return errors.Wrapf(err, "delete raw shard %s", rawPath)
		}

		summaryEvent := LogEvent{
			ID:      "archive-" + now.Format("20060102T150405.000000000"),
			TS:      now.Format(time.RFC3339),
			Type:    "compact_summary",
			Summary: "archived raw shard " + rawPath,
		}
		return errors.Wrap(bound.appendJSONL(
			ctx, project, compactShardPath(sessionID, now), []LogEvent{summaryEvent},
		), "append archive compact summary")
	})
}

// parseRawShardDate parses shard date from raw event path and returns parsed day and parse result.
func parseRawShardDate(filePath string) (time.Time, bool) {
	parts := strings.Split(strings.TrimSpace(filePath), "/")
	if len(parts) < 4 {
		return time.Time{}, false
	}
	for idx := 0; idx+2 < len(parts); idx++ {
		year := parts[idx]
		month := parts[idx+1]
		day := parts[idx+2]
		if len(year) != 4 || len(month) != 2 || len(day) != 2 {
			continue
		}
		dateValue, err := time.Parse("2006-01-02", year+"-"+month+"-"+day)
		if err != nil {
			continue
		}
		return dateValue.UTC(), true
	}

	return time.Time{}, false
}

// recordExpiry returns the expiry time of one stored fact line. Only that field has
// to be readable, so damage to another field cannot keep expired data. ok is false
// if the line has no readable expiry time.
func recordExpiry(line string) (expiry time.Time, ok bool) {
	var record struct {
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal([]byte(line), &record); err != nil {
		return time.Time{}, false
	}
	expiry, err := time.Parse(time.RFC3339, record.ExpiresAt)
	return expiry, err == nil
}

// sweepTierShard selects the lines of one tier shard that have not expired.
//
// Parameters:
//   - now: The current UTC time.
//   - body: The content of the shard.
//   - due: Whether the last normal record of the shard would have expired.
//
// Returns:
//   - The kept lines, byte for byte. A line that cannot be decoded and has no
//     readable expiry time is kept until due, and then for as long as the shard
//     has a record that expires later, for example because the retention period
//     was longer before. A fact without an expiry time is always kept.
//   - The number of removed lines, and how many of them could not be decoded and
//     had no readable expiry time.
func sweepTierShard(now time.Time, body string, due bool) (kept string, removed, damaged int) {
	active := false
	kept, removed = filterJSONL(body, func(line string) bool {
		expiry, ok := recordExpiry(line)
		active = active || ok && expiry.After(now)
		return !ok || expiry.After(now)
	})
	if due && !active {
		kept, damaged = filterJSONL(kept, func(line string) bool {
			var fact MemoryFact
			return json.Unmarshal([]byte(line), &fact) == nil
		})
	}
	return kept, removed + damaged, damaged
}

// sweepExpiredTierFacts removes expired records from a specific tier and rewrites affected shards.
// See sweepTierShard for records that cannot be decoded.
func (engine *StandardEngine) sweepExpiredTierFacts(ctx context.Context, project, sessionID, tier string) error {
	fileInfos, err := engine.listFiles(ctx, project, tierRootPath(sessionID, tier), ".jsonl")
	if err != nil {
		return errors.Wrap(err, "list tier files")
	}

	now := engine.conf.TimeNow().UTC()
	for _, info := range fileInfos {
		body, _, readErr := engine.readJSONL(ctx, project, info.Path)
		if readErr != nil {
			return errors.Wrapf(readErr, "load tier file %s", info.Path)
		}

		// All records of one day get the same expiry time, and it is the latest for
		// the last day of the shard.
		lastDay, known := tierShardLastDay(sessionID, tier, info.Path)
		due := known && isFactExpired(now, applyTierPolicy(lastDay, engine.conf, MemoryFact{Tier: tier}))
		kept, removed, damaged := sweepTierShard(now, body, due)
		if removed == 0 {
			continue
		}
		if damaged > 0 {
			log.Shared.Info("removing expired memory records that cannot be decoded",
				zap.String("tier", tier), zap.Int("records", damaged))
		}
		if kept == "" {
			if delErr := engine.storage.Delete(ctx, project, info.Path, false); delErr != nil {
				return errors.Wrapf(delErr, "delete expired tier file %s", info.Path)
			}
			continue
		}

		if writeErr := engine.storage.Write(
			ctx,
			project,
			info.Path,
			kept,
			storageengine.WriteModeTruncate,
			0,
		); writeErr != nil {
			return errors.Wrapf(writeErr, "rewrite tier file %s", info.Path)
		}
	}

	return nil
}

// refreshSummaries refreshes abstract and overview files for known directories.
func (engine *StandardEngine) refreshSummaries(ctx context.Context, project, sessionID string) error {
	for _, dir := range knownSummaryDirs(sessionID) {
		if err := engine.refreshDirectorySummary(ctx, project, dir); err != nil {
			return errors.Wrapf(err, "refresh summary for %s", dir)
		}
	}

	return nil
}

// refreshDirectorySummary rewrites abstract and overview files based on current folder state.
func (engine *StandardEngine) refreshDirectorySummary(ctx context.Context, project, dir string) error {
	entries, err := engine.listEntries(ctx, project, dir, 3, 200)
	if err != nil {
		return errors.Wrap(err, "list directory entries")
	}

	abstractPath := path.Join(dir, ".abstract")
	overviewPath := path.Join(dir, ".overview")

	abstract := buildDefaultAbstract(dir)
	if wordCount(abstract) > 200 {
		parts := strings.Fields(abstract)
		abstract = strings.Join(parts[:200], " ")
	}

	overview := engine.buildOverviewFromEntries(dir, entries)
	if wordCount(overview) > 2000 {
		parts := strings.Fields(overview)
		overview = strings.Join(parts[:2000], " ")
	}

	if err = engine.storage.Write(
		ctx,
		project,
		abstractPath,
		abstract,
		storageengine.WriteModeTruncate,
		0,
	); err != nil {
		return errors.Wrap(err, "write abstract")
	}
	if err = engine.storage.Write(
		ctx,
		project,
		overviewPath,
		overview,
		storageengine.WriteModeTruncate,
		0,
	); err != nil {
		return errors.Wrap(err, "write overview")
	}

	return nil
}

// buildOverviewFromEntries builds directory overview text from current entries and returns the rendered summary.
func (engine *StandardEngine) buildOverviewFromEntries(dir string, entries []storageengine.FileInfo) string {
	fileCount := 0
	dirCount := 0
	unknownCount := 0
	totalBytes := int64(0)
	paths := make([]string, 0, len(entries))

	for _, entry := range entries {
		switch entry.Type {
		case storageengine.FileTypeFile:
			fileCount++
			totalBytes += entry.SizeBytes
		case storageengine.FileTypeDirectory:
			dirCount++
		default:
			unknownCount++
		}
		paths = append(paths, entry.Path)
	}

	sort.Strings(paths)
	if len(paths) > 20 {
		paths = paths[:20]
	}

	payload := map[string]any{
		"generated_at": engine.conf.TimeNow().UTC().Format(time.RFC3339),
		"path":         dir,
		"stats": map[string]any{
			"files":       fileCount,
			"directories": dirCount,
			"unknown":     unknownCount,
			"total_bytes": totalBytes,
		},
		"sample_paths": paths,
	}
	buf, err := json.Marshal(payload)
	if err != nil {
		return buildDefaultOverview(dir)
	}

	return "Directory overview snapshot: " + string(buf)
}
