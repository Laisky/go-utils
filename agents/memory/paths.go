package memory

import (
	"fmt"
	"path"
	"strings"
	"time"
)

// sessionBasePath builds standardized memory directory path per session.
func sessionBasePath(sessionID string) string {
	return "/memory/" + sessionID
}

// legacyLogPath returns the legacy append-only log path for a session.
func legacyLogPath(sessionID string) string {
	return path.Join(sessionBasePath(sessionID), legacyLogFileName)
}

// legacyContextPath returns the legacy runtime context path for a session.
func legacyContextPath(sessionID string) string {
	return path.Join(sessionBasePath(sessionID), legacyContextFileName)
}

// legacyFactsPath returns the legacy facts file path for a session.
func legacyFactsPath(sessionID string) string {
	return path.Join(sessionBasePath(sessionID), legacyMemoryFactsFileName)
}

// legacyMetaPath returns the legacy metadata path for a session.
func legacyMetaPath(sessionID string) string {
	return path.Join(sessionBasePath(sessionID), legacyMetaFileName)
}

// metaStatePath returns the canonical metadata state file path.
func metaStatePath(sessionID string) string {
	return path.Join(sessionBasePath(sessionID), "meta", "state.json")
}

// metaPolicyPath returns the canonical metadata policy file path.
func metaPolicyPath(sessionID string) string {
	return path.Join(sessionBasePath(sessionID), "meta", "policy.json")
}

// metaWatermarksPath returns the canonical metadata watermarks path.
func metaWatermarksPath(sessionID string) string {
	return path.Join(sessionBasePath(sessionID), "meta", "watermarks.json")
}

// metaMetricsPath returns the canonical metrics file path.
func metaMetricsPath(sessionID string) string {
	return path.Join(sessionBasePath(sessionID), "meta", "metrics.json")
}

// runtimeContextPath returns the canonical runtime context path.
func runtimeContextPath(sessionID string) string {
	return path.Join(sessionBasePath(sessionID), "runtime", "context", "current.jsonl")
}

// latestCompactPointerPath returns the latest compact pointer path.
func latestCompactPointerPath(sessionID string) string {
	return path.Join(sessionBasePath(sessionID), "runtime", "context", "latest_compact_pointer.json")
}

// eventsRawRootPath returns the root path for raw event logs.
func eventsRawRootPath(sessionID string) string {
	return path.Join(sessionBasePath(sessionID), "events", "raw")
}

// eventsCompactRootPath returns the root path for compact summary events.
func eventsCompactRootPath(sessionID string) string {
	return path.Join(sessionBasePath(sessionID), "events", "compact")
}

// eventsArchiveRootPath returns the root path for archived event shards.
func eventsArchiveRootPath(sessionID string) string {
	return path.Join(sessionBasePath(sessionID), "events", "archive")
}

// insightsRootPath returns the root path for offline-consolidated insights.
func insightsRootPath(sessionID string) string {
	return path.Join(sessionBasePath(sessionID), "insights")
}

// indexesRootPath returns the root path for exact index files.
func indexesRootPath(sessionID string) string {
	return path.Join(sessionBasePath(sessionID), "indexes")
}

// activeFactsIndexPath returns the exact active-facts index path.
func activeFactsIndexPath(sessionID string) string {
	return path.Join(indexesRootPath(sessionID), "active_facts.json")
}

// tierRootPath returns the root path for one memory tier.
func tierRootPath(sessionID, tier string) string {
	return path.Join(sessionBasePath(sessionID), "memory_tiers", tier)
}

// rawLogShardPath returns the daily shard path for append-only raw logs.
func rawLogShardPath(sessionID string, now time.Time) string {
	day := now.UTC()
	return path.Join(
		eventsRawRootPath(sessionID),
		day.Format("2006"),
		day.Format("01"),
		day.Format("02"),
		fmt.Sprintf("log-%s.jsonl", day.Format("20060102")),
	)
}

// compactShardPath returns the daily shard path for compact summary events.
func compactShardPath(sessionID string, now time.Time) string {
	day := now.UTC()
	return path.Join(
		eventsCompactRootPath(sessionID),
		day.Format("2006"),
		day.Format("01"),
		day.Format("02"),
		fmt.Sprintf("compact-%s.jsonl", day.Format("20060102")),
	)
}

// archiveShardPath returns the archive path for one raw shard.
func archiveShardPath(sessionID string, shardDate time.Time, rawName string) string {
	day := shardDate.UTC()
	return path.Join(
		eventsArchiveRootPath(sessionID),
		day.Format("2006"),
		day.Format("01"),
		day.Format("02"),
		rawName+".zst",
	)
}

// tierShardLastDay returns the last UTC day whose facts are stored in a daily L1 or
// weekly L2 shard. ok is false for every other file, so its age is unknown.
func tierShardLastDay(sessionID, tier, filePath string) (day time.Time, ok bool) {
	period := strings.TrimSuffix(strings.TrimPrefix(path.Base(filePath), "facts-"), ".jsonl")
	switch tier {
	case memoryTierL1:
		parsed, err := time.Parse("20060102", period)
		if err != nil {
			return time.Time{}, false
		}
		day = parsed
	case memoryTierL2:
		var year, week int
		if _, err := fmt.Sscanf(period, "%d-W%d", &year, &week); err != nil {
			return time.Time{}, false
		}
		// The first ISO week contains January 4, and weeks end on Sunday.
		day = time.Date(year, time.January, 4, 0, 0, 0, 0, time.UTC)
		day = day.AddDate(0, 0, (7-int(day.Weekday()))%7+7*(week-1))
	default:
		return time.Time{}, false
	}
	// This also rejects dates that do not exist, and files elsewhere.
	return day, tierFactsShardPath(sessionID, tier, day) == filePath
}

// tierFactsShardPath returns a tier-specific sharded facts file path.
func tierFactsShardPath(sessionID, tier string, now time.Time) string {
	ts := now.UTC()
	switch tier {
	case memoryTierL0:
		return path.Join(
			tierRootPath(sessionID, tier),
			ts.Format("2006"),
			ts.Format("01"),
			fmt.Sprintf("facts-%s.jsonl", ts.Format("200601")),
		)
	case memoryTierL1:
		return path.Join(
			tierRootPath(sessionID, tier),
			ts.Format("2006"),
			ts.Format("01"),
			fmt.Sprintf("facts-%s.jsonl", ts.Format("20060102")),
		)
	default:
		year, week := ts.ISOWeek()
		return path.Join(
			tierRootPath(sessionID, memoryTierL2),
			fmt.Sprintf("%04d", year),
			fmt.Sprintf("%02d", week),
			fmt.Sprintf("facts-%04d-W%02d.jsonl", year, week),
		)
	}
}

// insightsShardPath returns the daily shard path for insight records.
func insightsShardPath(sessionID string, now time.Time) string {
	day := now.UTC()
	return path.Join(
		insightsRootPath(sessionID),
		day.Format("2006"),
		day.Format("01"),
		day.Format("02"),
		fmt.Sprintf("insights-%s.jsonl", day.Format("20060102")),
	)
}

// knownSummaryDirs returns all directories that should contain summary files.
func knownSummaryDirs(sessionID string) []string {
	base := sessionBasePath(sessionID)
	return []string{
		base,
		path.Join(base, "meta"),
		path.Join(base, "events"),
		path.Join(base, "events", "raw"),
		path.Join(base, "events", "compact"),
		path.Join(base, "events", "archive"),
		path.Join(base, "indexes"),
		path.Join(base, "insights"),
		path.Join(base, "memory_tiers"),
		tierRootPath(sessionID, memoryTierL0),
		tierRootPath(sessionID, memoryTierL1),
		tierRootPath(sessionID, memoryTierL2),
		path.Join(base, "runtime"),
		path.Join(base, "runtime", "context"),
	}
}
