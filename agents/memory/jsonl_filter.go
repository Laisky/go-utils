package memory

import "strings"

// filterJSONL selects stored JSONL lines without decoding and encoding them again,
// so lines that cannot be decoded and fields of other versions are not lost.
//
// Parameters:
//   - body: The stored JSONL content.
//   - keep: Reports whether to keep a line. It is not called for blank lines,
//     which are always dropped.
//
// Returns:
//   - The kept lines, byte for byte. A missing final newline is added, because the
//     next append would otherwise join its first record to an incomplete line.
//   - The number of lines that keep rejected.
func filterJSONL(body string, keep func(line string) bool) (kept string, rejected int) {
	var lines strings.Builder
	for line := range strings.Lines(body) {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !keep(line) {
			rejected++
			continue
		}
		lines.WriteString(line)
		if !strings.HasSuffix(line, "\n") {
			lines.WriteByte('\n')
		}
	}
	return lines.String(), rejected
}
