package txn

import (
	"context"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Laisky/errors/v2"

	"github.com/Laisky/go-utils/v7/agents/files"
)

const (
	defaultListDepth = 8
	defaultListLimit = 1000
)

// Options configures a View.
type Options struct {
	// Project is the only project visible through the view.
	Project string
	// Session is the only session whose files may be changed.
	Session string
	// ReadOnly, when set, is returned by every attempted mutation.
	ReadOnly error
	// CheckContent optionally rejects content the backend cannot store exactly. It
	// receives appended content, and the complete result of any other write.
	CheckContent func(content string) error
}

// View stages one transaction's mutations in memory above a base storage that
// the caller keeps unchanged meanwhile. It reads its own writes; nothing reaches
// the base until the owner publishes Changes. It is unusable after Close.
//
// Read, Stat and List reflect staged changes. Search is a retrieval hint over
// committed data and omits results from files the transaction changed. A mutation
// must target a file inside the session. Directories cannot be deleted, and one
// transaction cannot use a path both as a file and as a directory. Overwriting
// part of a file reads all of it, within the backend's read limit. A List depth or
// limit below one selects 8 levels or 1000 entries for every backend.
type View struct {
	base files.Storage
	opts Options

	mu     sync.Mutex
	closed bool
	// bytes counts staged content of required (false) and optional (true) files.
	bytes  map[bool]int
	stats  map[string]files.FileInfo
	staged map[string]*stagedFile
	order  []string
	// parents holds every ancestor of a staged file, which must be a directory.
	parents map[string]struct{}
}

// stagedFile is one file's pending state. While tail is true, its content is the
// unchanged base content followed by data; otherwise data is all of it.
type stagedFile struct {
	baseExists bool
	baseSize   int64
	exists     bool
	tail       bool
	optional   bool
	data       []byte
	updatedAt  string
}

var _ files.Storage = (*View)(nil)

// NewView creates an empty view above base.
func NewView(base files.Storage, opts Options) *View {
	return &View{
		base: base, opts: opts, bytes: map[bool]int{},
		stats:   map[string]files.FileInfo{},
		staged:  map[string]*stagedFile{},
		parents: map[string]struct{}{},
	}
}

// Close makes every later operation fail, so a view cannot escape its callback.
func (view *View) Close() {
	view.mu.Lock()
	defer view.mu.Unlock()
	view.closed = true
}

// Changes returns the net effect per file in first-change order.
func (view *View) Changes() []Change {
	view.mu.Lock()
	defer view.mu.Unlock()
	changes := make([]Change, 0, len(view.order))
	for _, target := range view.order {
		file := view.staged[target]
		change := Change{
			Path: target, Kind: KindWrite, Data: string(file.data),
			BaseExists: file.baseExists, BaseSize: file.baseSize, Optional: file.optional,
		}
		switch {
		case !file.exists && !file.baseExists, file.baseExists && file.tail && len(file.data) == 0:
			continue
		case !file.exists:
			change.Kind, change.Data = KindDelete, ""
		case file.tail:
			change.Kind = KindAppend
		}
		changes = append(changes, change)
	}
	return changes
}

// Read returns a byte range of the staged content. A missing file is empty.
func (view *View) Read(ctx context.Context, project, target string, offset, length int64) (string, error) {
	view.mu.Lock()
	defer view.mu.Unlock()
	target, err := view.admit(ctx, project, target)
	if err != nil {
		return "", err
	}
	file := view.staged[target]
	if file == nil {
		content, err := view.base.Read(ctx, project, target, offset, length)
		return content, errors.Wrap(err, "read committed file")
	}
	if offset < 0 || length < -1 {
		return "", errors.New("offset must be >= 0 and length must be >= -1")
	}
	return view.read(ctx, target, file, offset, length)
}

// read returns a range of a staged file, loading base bytes only when needed.
func (view *View) read(
	ctx context.Context, target string, file *stagedFile, offset, length int64,
) (string, error) {
	if !file.exists {
		return "", nil
	}
	size := file.size()
	if offset > size {
		return "", errors.New("offset out of range")
	}
	end := size
	if length >= 0 && length < size-offset {
		end = offset + length
	}
	start := size - int64(len(file.data))
	head := ""
	if offset < start && offset < end {
		var err error
		if head, err = view.base.Read(ctx, view.opts.Project, target, offset, min(end, start)-offset); err != nil {
			return "", errors.Wrap(err, "read unchanged content")
		}
		if int64(len(head)) != min(end, start)-offset {
			return "", errors.New("file changed outside its transaction")
		}
	}
	if end <= start {
		return head, nil
	}
	return head + string(file.data[max(0, offset-start):end-start]), nil
}

// Write stages content using the selected mode and offset.
func (view *View) Write(
	ctx context.Context, project, target, content string, mode files.WriteMode, offset int64,
) error {
	return view.write(ctx, project, target, content, mode, offset, false)
}

// WriteOptional replaces a telemetry file that must not fail the transaction. If
// the same file is also changed normally, the normal guarantee applies to it.
func (view *View) WriteOptional(ctx context.Context, project, target, content string) error {
	return view.write(ctx, project, target, content, files.WriteModeTruncate, 0, true)
}

// write validates and stages one write, leaving the view unchanged on failure.
func (view *View) write(ctx context.Context,
	project, target, content string, mode files.WriteMode, offset int64, optional bool,
) error {
	view.mu.Lock()
	defer view.mu.Unlock()
	target, file, err := view.open(ctx, project, target)
	if err != nil {
		return err
	}
	if offset < 0 {
		return errors.New("offset must be >= 0")
	}
	if !file.exists {
		// Appending to a file that never existed stays an append, so it can be
		// combined with one by a client outside the protocol.
		file.tail, file.data = !file.baseExists, nil
	}
	data, tail := []byte(content), false
	switch mode {
	case files.WriteModeTruncate:
	case files.WriteModeAppend:
		data, tail = append(file.data[:len(file.data):len(file.data)], content...), file.tail
	case files.WriteModeOverwrite:
		before := ""
		if file.exists {
			if before, err = view.read(ctx, target, &file, 0, -1); err != nil {
				return err
			}
		}
		if offset > int64(len(before)) {
			return errors.New("offset out of range")
		}
		data = append([]byte(before[:offset]), content...)
		if len(data) < len(before) {
			data = append(data, before[len(data):]...)
		}
	default:
		return errors.Errorf("unsupported write mode `%s`", mode)
	}
	if view.opts.CheckContent != nil {
		checked := content
		if mode != files.WriteModeAppend {
			checked = string(data) // Overwriting part of a character can break it.
		}
		if err = view.opts.CheckContent(checked); err != nil {
			return errors.Wrap(err, "check staged content")
		}
	}
	replaced := 0
	if previous := view.staged[target]; previous != nil {
		optional = optional && previous.optional
		if optional == previous.optional {
			replaced = len(previous.data)
		}
	}
	limit := MaxBytes
	if optional {
		limit = maxOptionalBytes
	}
	if view.bytes[optional]-replaced+len(data) > limit {
		return errors.Wrapf(files.ErrStorageBudgetExceeded, "transaction exceeds %d staged bytes", limit)
	}
	file.exists, file.tail, file.data, file.optional = true, tail, data, optional
	view.stage(target, file)
	return nil
}

// Delete stages the removal of one file; a missing file is unchanged.
func (view *View) Delete(ctx context.Context, project, target string, _ bool) error {
	view.mu.Lock()
	defer view.mu.Unlock()
	target, file, err := view.open(ctx, project, target)
	if err != nil {
		return err
	}
	if !file.exists {
		return nil
	}
	file.exists, file.tail, file.data, file.optional = false, false, nil, false
	view.stage(target, file)
	return nil
}

// Stat returns staged metadata when the transaction changed the file.
func (view *View) Stat(ctx context.Context, project, target string) (files.FileInfo, error) {
	view.mu.Lock()
	defer view.mu.Unlock()
	target, err := view.admit(ctx, project, target)
	if err != nil {
		return files.FileInfo{}, err
	}
	if file := view.staged[target]; file != nil {
		return file.info(target), nil
	}
	info, err := view.stat(ctx, target)
	if err != nil || info.Exists {
		return info, err
	}
	for other, file := range view.staged {
		if file.exists && strings.HasPrefix(other, target+"/") {
			return files.FileInfo{
				Path: target, Exists: true, Type: files.FileTypeDirectory, UpdatedAt: file.updatedAt,
			}, nil
		}
	}
	return info, nil
}

// List merges staged files, and the directories they imply, into the base listing.
func (view *View) List(
	ctx context.Context, project, root string, depth, limit int,
) ([]files.FileInfo, bool, error) {
	view.mu.Lock()
	defer view.mu.Unlock()
	root, err := view.admit(ctx, project, root)
	if err != nil {
		return nil, false, err
	}
	if depth <= 0 {
		depth = defaultListDepth
	}
	if limit <= 0 {
		limit = defaultListLimit
	}
	prefix, deleted := strings.TrimSuffix(root, "/")+"/", 0
	for target, file := range view.staged {
		if !file.exists && file.baseExists && strings.HasPrefix(target, prefix) {
			deleted++
		}
	}
	// Staged deletions must not use up the caller's limit.
	entries, more, err := view.base.List(ctx, project, root, depth, limit+deleted)
	if err != nil || len(view.staged) == 0 {
		return entries, more, errors.Wrap(err, "list committed files")
	}
	merged := make(map[string]files.FileInfo, len(entries)+len(view.staged))
	for _, entry := range entries {
		merged[entry.Path] = entry
	}
	for target, file := range view.staged {
		relative, inside := strings.CutPrefix(target, prefix)
		if !inside {
			continue
		}
		if !file.exists {
			delete(merged, target)
			continue
		}
		segments := strings.Split(relative, "/")
		if len(segments) <= depth {
			merged[target] = file.info(target)
		}
		for count := 1; count < len(segments) && count <= depth; count++ {
			directory := prefix + strings.Join(segments[:count], "/")
			if _, ok := merged[directory]; !ok {
				merged[directory] = files.FileInfo{
					Path: directory, Exists: true, Type: files.FileTypeDirectory, UpdatedAt: file.updatedAt,
				}
			}
		}
	}
	result := make([]files.FileInfo, 0, len(merged))
	for _, entry := range merged {
		result = append(result, entry)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	if len(result) > limit {
		return result[:limit], true, nil
	}
	return result, more, nil
}

// Search returns committed matches except those in files the transaction changed.
func (view *View) Search(
	ctx context.Context, project, query, prefix string, limit int,
) ([]files.FileChunk, error) {
	view.mu.Lock()
	defer view.mu.Unlock()
	if _, err := view.admit(ctx, project, prefix); err != nil {
		return nil, err
	}
	chunks, err := view.base.Search(ctx, project, query, prefix, limit)
	if err != nil || len(view.staged) == 0 {
		return chunks, errors.Wrap(err, "search committed files")
	}
	kept := make([]files.FileChunk, 0, len(chunks))
	for _, chunk := range chunks {
		if view.staged[chunk.FilePath] == nil {
			kept = append(kept, chunk)
		}
	}
	return kept, nil
}

// admit rejects closed views, other projects and canceled contexts.
func (view *View) admit(ctx context.Context, project, target string) (string, error) {
	if view.closed {
		return "", errors.New("transaction view used outside its callback")
	}
	if project != view.opts.Project {
		return "", errors.New("transaction view belongs to another project")
	}
	return strings.TrimSpace(target), errors.Wrap(ctx.Err(), "transaction context")
}

// open admits a mutation and returns a private copy of the target's state.
func (view *View) open(ctx context.Context, project, target string) (string, stagedFile, error) {
	target, err := view.admit(ctx, project, target)
	if err != nil {
		return "", stagedFile{}, err
	}
	if view.opts.ReadOnly != nil {
		return "", stagedFile{}, errors.Wrap(view.opts.ReadOnly, "transaction is read-only")
	}
	if err = validateTarget(SessionRoot(view.opts.Session), target); err != nil {
		return "", stagedFile{}, err
	}
	if file := view.staged[target]; file != nil {
		return target, *file, nil
	}
	if len(view.staged) >= maxChanges {
		return "", stagedFile{}, errors.Wrapf(files.ErrStorageBudgetExceeded,
			"transaction changes more than %d files", maxChanges)
	}
	if err = view.checkShape(target); err != nil {
		return "", stagedFile{}, err
	}
	info, err := view.stat(ctx, target)
	if err != nil {
		return "", stagedFile{}, errors.Wrap(err, "inspect transaction target")
	}
	if !info.Exists {
		return target, stagedFile{}, view.checkParents(ctx, target)
	}
	if info.Type != files.FileTypeFile {
		return "", stagedFile{}, errors.New("transaction target is not a regular file")
	}
	return target, stagedFile{
		baseExists: true, baseSize: info.SizeBytes, exists: true, tail: true,
	}, nil
}

// checkShape rejects using one path both as a file and as a directory. A conflict
// found only after the commit point could never be applied. The check covers
// every path staged so far, even if its file was deleted again, because changes
// are applied one at a time.
func (view *View) checkShape(target string) error {
	if _, ok := view.parents[target]; ok {
		return errors.New("transaction already uses its target as a directory")
	}
	for parent := path.Dir(target); parent != "/"; parent = path.Dir(parent) {
		if view.staged[parent] != nil {
			return errors.New("transaction already uses its target's parent as a file")
		}
	}
	return nil
}

// checkParents requires that no stored ancestor of a new file is itself a file.
func (view *View) checkParents(ctx context.Context, target string) error {
	for parent := path.Dir(target); parent != "/"; parent = path.Dir(parent) {
		if _, ok := view.parents[parent]; ok {
			return nil // Checked for an earlier file.
		}
		info, err := view.stat(ctx, parent)
		if err != nil {
			return errors.Wrap(err, "inspect transaction target's parent")
		}
		if info.Exists {
			if info.Type != files.FileTypeDirectory {
				return errors.New("transaction target's parent is not a directory")
			}
			return nil
		}
	}
	return nil
}

// stat caches base metadata, which cannot change during the transaction.
func (view *View) stat(ctx context.Context, target string) (files.FileInfo, error) {
	if info, ok := view.stats[target]; ok {
		return info, nil
	}
	info, err := view.base.Stat(ctx, view.opts.Project, target)
	if err != nil {
		return files.FileInfo{}, errors.Wrap(err, "stat committed file")
	}
	view.stats[target] = info
	return info, nil
}

// stage records a validated state and its size.
func (view *View) stage(target string, file stagedFile) {
	if previous := view.staged[target]; previous != nil {
		view.bytes[previous.optional] -= len(previous.data)
	} else {
		view.order = append(view.order, target)
		for parent := path.Dir(target); parent != "/"; parent = path.Dir(parent) {
			view.parents[parent] = struct{}{}
		}
	}
	file.updatedAt = time.Now().UTC().Format(time.RFC3339)
	view.bytes[file.optional] += len(file.data)
	view.staged[target] = &file
}

// size returns the staged length in bytes.
func (file *stagedFile) size() int64 {
	if file.tail {
		return file.baseSize + int64(len(file.data))
	}
	return int64(len(file.data))
}

// info returns staged metadata for target.
func (file *stagedFile) info(target string) files.FileInfo {
	if !file.exists {
		return files.FileInfo{Path: target, Type: files.FileTypeUnknown}
	}
	return files.FileInfo{
		Path: target, Exists: true, Type: files.FileTypeFile,
		SizeBytes: file.size(), UpdatedAt: file.updatedAt,
	}
}
