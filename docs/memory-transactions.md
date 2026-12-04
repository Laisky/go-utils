# Memory transactions

`memory.NewEngine` uses the strongest consistency boundary the storage backend
offers. Applications need no new constructor, option or storage root. Local
transactions use the existing filesystem; native FileIO batches use PostgreSQL.

## Which storage is covered

| Storage passed to `memory.NewEngine` | Result |
| --- | --- |
| `local.NewEngine` on Linux, macOS, the BSDs, illumos and Windows | Transactions on the existing root |
| `mcp.NewEngine`, `files.NewMCPStorage`, `storage.FromFilesStorage`, with native batch-capable FileIO | Native transactions on the existing physical project files |
| An older FileIO server with only single-file versions | Compatibility with the existing journal protocol for cooperating clients; no atomicity against ordinary FileIO operations or project-quota rejection |
| Custom storage implementing `storage.TransactionalEngine` or `files.AtomicStorage`, including its owner method | Transactions |
| Custom storage implementing only `files.VersionedStorage` | Legacy journal compatibility; not equivalent to a server transaction |
| A type that embeds one of the backends above, for example to encrypt content | The previous independent writes through that type's own methods, and one warning in the log. See [wrappers](#wrappers). |
| Other custom storage, or a FileIO server without file versions | The previous independent writes, and one warning per storage type in the log |
| `local.NewEngine` without suitable file locks: on AIX, Solaris, Plan 9, js or wasip1, or on a filesystem that does not support them | The previous independent writes, and one warning |

Storage that keeps independent writes also keeps the previous risk: after a
partial failure, a lost response or a concurrent call, events can be duplicated
and updates lost. To remove it, upgrade the FileIO server, or implement one of
these interfaces:

- `files.AtomicStorage` provides a physical namespace revision, versioned reads,
  and a durable all-or-none commit with same-request replay.
- `files.VersionedStorage` provides single-file conditional writes and deletes.
  Its legacy journal coordinates other journal participants, not ordinary writers.
- `storage.TransactionalEngine` suits a backend with its own transactions, such
  as a database. Its documentation defines the contract.

The client probes for native support by acquiring a read-only snapshot. Only a
definitive unknown-tool response selects the existing compatibility path;
authorization, transport, malformed responses, conflicts, quota failures and
all failures after staging never trigger fallback. Roll out the server capability
before depending on native guarantees, and finish the server rollout before
mixing requests among instances. The old SDK journal was introduced on the
development branch; if you evaluated that version, stop its writers and finish
pending journal replay before switching those sessions to native batches. Leave
previously stored memory files and ordinary FileIO untouched.

### Wrappers

Embedding a backend in Go also promotes its transactional methods, which do not
call the wrapper's own `Read` and `Write`. Using them could store unencrypted
content. `NewEngine` therefore uses these methods only if `TransactionOwner`,
`AtomicOwner` or `VersionOwner` returns the exact value passed to it, and a promoted owner method
returns the embedded backend instead. To get transactions, a wrapper must
override `Transaction`, wrap the view that its callback receives in the same way
as its own methods, and override `TransactionOwner` to return itself. The
equivalent for `files.VersionedStorage` is to override every versioned method
and `VersionOwner`.

## What is guaranteed

These guarantees apply to native FileIO and supported local storage except where
noted; the older per-file protocol is a compatibility path only.

- **Atomic:** all events, facts, indexes, both metadata copies, watermarks and
  the processed-turn marker of an `AfterTurn` commit together, or none do.
- **Recoverable:** local storage finishes durable published work on later calls.
  Native FileIO either commits the whole batch with an outcome receipt or rolls
  it back. After a lost acknowledgement the SDK retries the **same batch and
  request ID**, not the callback. Retrying `AfterTurn` at the application level
  requires using the same `TurnID` and original input.
- **Conflict-safe:** competing operations can prepare in parallel. The server
  checks the physical namespace revision and net project quota under its normal
  writer boundary, shared with ordinary writes, deletes and renames. A stale
  snapshot fails without modifying files. Unrelated sessions do not invalidate
  one another, although mutations share the existing tenant quota lock.
- **Not blocked by models:** model-assisted fact extraction runs on a snapshot,
  without holding the session. When its result is saved, decisions about facts
  that another turn changed in the meantime are dropped. Newer facts are never
  overwritten or deleted by older decisions, and the model is not called again.
  If storage gets transactions between these two steps, for example because its
  server is upgraded, that turn saves only rule-based facts.

`BeforeTurn`, consolidation and directory summaries are one transaction each.
Maintenance commits each stage separately, so a failed archive cannot undo the
removal of expired facts. Archiving uses two transactions: the second one reads
the stored archive back before it deletes the raw shard.

Some stored records cannot be decoded, for example after an interrupted write by an
older version. They are not recalled as facts, events or insights, but search reads
files as text and can still return their content. The removal of expired facts and
the compaction of the runtime context do not drop them as a side effect. They keep
every other record byte for byte, together with fields that this version does not
know. Damaged L1 and L2 facts are removed automatically:

- A fact expires if its `expires_at` can be read, even if another field cannot.
- Without a readable `expires_at`, for example in a record that was cut off, it is
  removed when the last normal fact of its daily or weekly file would expire under
  the current settings. By default, that is one day after the date of an L1 file
  and seven days after the Sunday of an L2 file. If the file has a fact that
  expires later, the record stays until that fact expires. The number of removed
  records is logged, but not their content.

A file with another name has no known period, so such records in it are kept. No
retention period applies to the runtime context. Older versions drop these records
whenever they rewrite a file, which can be earlier.

Two things never fail an operation. Metrics, and a rebuilt fact index, commit
together with the operation but are skipped if they cannot be written. If a
custom transaction view has no `WriteOptional`, metrics are written in a separate
transaction afterwards, so a crash between the two can lose them. Search only
adds recall hints, so a search outage, or the time limit of the local search,
costs only those results. A canceled or expired request still fails. Failures on
any other state abort the transaction.

Recall and existing directory summaries need no write access. If storage refuses
the write that starts a transaction, for example because of a read-only key, a
full quota or a full disk, `BeforeTurn` and `ListDirWithAbstract` read without a
transaction, as in earlier versions. They can then see part of an unfinished
commit, and write nothing. A missing summary cannot be created then, so listing
it returns an error, also as before.

`AfterTurn` recognizes a repeated turn only while its ID is among the latest
`Config.MaxProcessedTurns`. Model calls can be repeated, for example when two
clients process the same turn at the same time.

### Errors

| Error | Meaning |
| --- | --- |
| `storage.PublishedCommit(err)` returns `CommitOutcomeDurable` | Committed. The next operation finishes applying it, unless an older version changes the same files first. |
| `storage.PublishedCommit(err)` returns `CommitOutcomeUncertain` | The local journal is in place, but may not survive a power loss. Nothing has been applied. The next operation must make the journal durable before it applies it. |
| `errors.Is(err, files.ErrOutcomeUnknown)` | The remote result could not be determined, for example because the connection is down. |
| Any other error from local or versioned MCP storage | Not committed. |

For `AfterTurn`, the response is always the same: retry the same turn. Other
operations are not idempotent, so check the outcome before repeating them.
`BeforeTurn` and `ListDirWithAbstract` also return their output when the error
reports a published commit. Custom transactional storage may not classify errors.

## Local storage

Files keep their paths, contents, inodes, hard links and permissions. **There is
no data migration.** Locks and journals are stored in `@memory-txn` in the
storage root, a name that cannot be a project.

1. A transaction takes its session's lock file and stages changes in memory.
2. Before committing, it checks that every target can be written.
3. It writes the changes to a journal, flushes it, renames it into place and
   flushes the directories. **This is the commit point.**
4. It changes the files in place, adds new records with `O_APPEND`, and flushes
   them. Then it overwrites the start
   of the journal with a mark, flushes that, and removes the journal, all before
   releasing the lock.

Recovery writes the journal again before using it, and rewrites every byte of
the changed files. After a failed `fsync`, the operating system can report later
flushes as successful even though data was lost, so neither the journal nor a
file that merely looks complete can be trusted.

The mark is durable without a directory flush. If a power failure undoes the
removal, the journal that reappears is already marked and is not applied again.
If the mark cannot be flushed, the journal stays, and the session returns the
error in every process until an operation succeeds in marking it.

Ordinary `Write` and `Delete` calls below `/memory` take the same locks and
finish a pending journal first. Ordinary reads finish one in their session, and
`List` and `Search` in every session they include, but reads otherwise take no
lock. If a journal cannot be finished, they return what is stored. As before, a read that overlaps a commit can mix old and new content, even
within one file. Use `Transaction` for consistent reads.

Limits:

- A lock wait ends with the caller's context, or after 30 seconds. A transaction
  callback must not change the same session through the original engine.
- One transaction can change 16,384 files and stage 64 MiB, plus 1 MiB of
  optional content. It cannot delete a
  directory, use one path as both a file and a directory, or change one file
  through two names, such as hard links. Overwriting part of a file reads all of
  it, within `Limits.MaxReadBytes`.
- The filesystem must support file locks, atomic renames and flushes. Do not
  assume that network filesystems do.
- On Windows, file contents are flushed, but directory entries cannot be. A
  commit survives a process crash, but is not guaranteed to survive a power loss.
  Windows and macOS builds are cross-compiled and vetted, but this change was
  only run on Linux.
- If applying a committed change fails, for example because the disk is full,
  changes to that session return the error until the cause is gone. The session
  then recovers by itself without losing data. Reads, recall and existing
  summaries keep working.
- The process needs write access to the storage root to create `@memory-txn`.
  Without it, the root can be read, and recall works without storing metrics or a
  rebuilt fact index.
- A damaged or unknown journal is renamed to `<key>.damaged-<id>` and kept, with a
  warning in the log. Its session continues with the files as they are. No call
  has reported the transaction in it as finished.

## Remote FileIO storage

Each session has a control file at `/.memory-txn/<hash>.json`. Every change to it
is conditional on its version:

1. A client takes a short lease by updating the control file, and renews it while
   it works.
2. It commits by replacing the lease with a compressed journal, on condition that
   the lease is unchanged. **This is the commit point.** A client whose lease was
   taken over can no longer commit.
3. It changes each file on condition of that file's version before the
   transaction, then releases the session. Any client can finish this step, and
   competing clients still apply each change once. Because of this condition, an
   append that was applied starts exactly where the file ended before. Only that
   position shows whether it was applied. If another program has changed the
   file, the append's new position is first saved in the control file.

Other clients take over an unfinished commit after one second. They take over a
lease after seeing it unchanged for its whole duration (15 seconds) on their own
clock, so clocks need not agree. If a commit response is lost, the client finds
the outcome in the control file. If the commit is not there, the client first
changes the control file, so that a delayed request can no longer succeed.

Limits:

- One transaction's compressed journal, and each of its changes, must fit in one
  server write (2 MB by default). The commit request is padded to the size of the
  largest change, so the server rejects a larger one before anything changes.
- No file may grow past the server's file limit. This is checked before the
  commit point, so set `MaxFileBytes` if the server's limit is not the default
  10,000,000 bytes. The append-only `log.jsonl`, `context.jsonl` and
  `memory_facts.jsonl` can reach it in a long-lived session. As before, saving new
  turns then fails until the file is made smaller, but recall and maintenance
  keep working.
- If the server still refuses a change after the commit point, for example
  because its quota is full or `MaxFileBytes` is too high, every operation on that
  session returns the error. To resolve it, free quota, raise the server's limit,
  or back up the file and make it smaller with an ordinary write. The next
  operation then finishes the commit.
- Waiting for a session is bounded only by the caller's context. A call can
  outlive its context by up to three seconds to resolve and apply a commit and to
  release its lease. With `files.WithMCPBudget`, all of this counts towards the
  budget. If the budget runs out, others may have to wait for the lease to expire.
- Transactions are not coordinated with reads of other sessions, or with ordinary
  reads. These can see a commit that is only partly applied.
- Content must be valid UTF-8, so set `Config.ArchiveFormat` to
  `ArchiveFormatZstdBase64V1`. Binary archives are rejected and keep their raw
  data.
- Unconditional writes by other programs do not take part. If one changes a file
  during a commit, appended data from both is kept and the changed file is not
  deleted, but a complete replacement wins. There are two exceptions, because a
  file cannot show who wrote its text. If the other program's text is at exactly
  the expected position and starts with the same bytes as the append, the append
  counts as applied and is not added again. Memory appends complete lines with
  record IDs and times, so in practice this needs a copy of the same record. If
  the other program rewrites the file after an append was applied but before that
  was confirmed, the append can be added again. Do not edit memory files directly.
- One race cannot be excluded with single-file conditions. A request to create a
  file could be delayed until a later transaction has deleted that same file, and
  would then recreate it. Memory only deletes daily or weekly shards after
  `CompactionMinAge` or their retention period (one day or more by default), so
  avoid making these very short.
- The server may index control files and keep their history, like other files.
  Never delete them while clients are running.

`MCPStorage.Write` and `Delete` also work with servers that require versions for
every change, outside transactions as well. They stay unconditional: each call
uses the version that is current when it is sent. Recursive deletion removes one
file at a time and is not atomic. Each call deletes a file at most once, at the
version it first saw. If the file changes meanwhile, it is kept and the call
returns `files.ErrVersionConflict`. This also protects a shared `@DEFAULT` file
that becomes visible when a project's own file is deleted. A change whose
response was lost returns `files.ErrOutcomeUnknown` if its result cannot be
proven. A request to create a file is not sent again after that, because another
client could have deleted the file in the meantime. Finding the same text in the file does not prove that an append
succeeded. Requests to older servers are unchanged.

## Upgrade and rollback

**Upgrading is automatic.** Start the new version on the existing storage. It
uses the same files and formats, so there is nothing to convert or configure, and
other instances do not have to be stopped.

While old and new instances run at the same time:

- **Both keep each other's log records.** They add records without overwriting
  each other. The only exception is a write during recovery, described below.
- **Old instances keep their own risks.** They use no locks. If one saves a turn
  in a session while another instance, old or new, does the same, an update to the
  fact index, the list of processed turns or the counters can be lost, as before.
- **Recovery keeps newer data.** If a local commit was
  interrupted, and an old instance has since changed or deleted one of its files,
  or deleted the session, the new version keeps it that way. It discards the rest
  of the commit and logs a warning. The interrupted call did not report success,
  so retry it. If its turn had been partly written, this can duplicate its events,
  as after a crash of the old version. Metrics and a rebuilt index are only left
  out if their own file has changed or is missing. Two cases cannot be detected,
  and can restore files: the interrupted commit was the first in its session, or
  it only added files and the deleted session was created again. If an old
  instance writes a file between this check and recovery's own write, one of the
  two changes can be lost, including a saved log record.
- **Damaged state is repaired.** Two old instances that write
  `meta/state.json` at the same time can damage it, and every later turn then
  fails in the old version. An old instance that stops while writing it can leave
  it empty. The new version uses the complete document in that file, or else the
  copy in `meta.json`. If both are damaged, it starts a new
  list of processed turns and logs a warning. It also replaces damaged watermarks.
  The next saved turn repairs the files for old instances too.

Old MCP clients cannot change files on a FileIO server that enforces versions, so
on such a server they never change the same files as new ones. The new version
does not repair duplicates or gaps left by earlier failures.

**Rollback.** Old versions can be started at any time. They ignore the lock,
journal and control files. If a commit was interrupted, they see the files as
they are, like after their own crashes.

## Verification

The tests use the ordinary constructors with a strict comparison of the complete
persisted state:

- **Local:** errors and real process exits at every commit step, repeatedly
  interrupted recovery, failed flushes, torn files, several processes, real
  permission failures, and randomized comparison with ordinary file operations.
- **Remote:** SDK tests distinguish unsupported endpoints from ambiguous and
  definitive failures. The FileIO server integration suite exercises native
  PostgreSQL quota, conflicts and lost acknowledgements through the MCP boundary.
  Legacy fixture tests cover journal replay, not native durability.
- **Compatibility:** `agents/memory/testdata/legacy_session_v6.json` is an
  immutable storage tree written by the last release without transactions. Other
  tests change files like that release, with direct writes and no locks, during
  and after an interrupted commit.

```sh
go test -race ./agents/...
```

The original reproductions of issue #145 are kept unchanged, behind the
`memory_integrity_repro` build tag. **They still fail**, because their custom
storage and their server without file versions have no transactions, so they keep
the previous behavior. The tests above cover the same failures on the default
storage, and pass:

```sh
go test -tags memory_integrity_repro -run '^TestAfterTurnRecovery' ./agents/memory
```

On Unix, run the tests as a nonroot user. The permission tests are skipped as root.
