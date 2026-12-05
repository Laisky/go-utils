package memory

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/Laisky/errors/v2"
)

// normalizedConversation stores caller history and current-turn slices after contract normalization.
type normalizedConversation struct {
	AllItems     []ResponseItem
	HistoryItems []ResponseItem
	CurrentItems []ResponseItem
	HistoryIDs   map[string]struct{}
	CurrentIDs   map[string]struct{}
	CurrentStart int
	CurrentCount int
}

// normalizeBeforeTurnConversation resolves legacy and V2 conversation input fields into one normalized shape.
func normalizeBeforeTurnConversation(in BeforeTurnInput) (normalizedConversation, error) {
	items, start, count := resolveConversationItems(
		in.ConversationItems,
		in.CurrentInput,
		in.CurrentInputStart,
		in.CurrentInputCount,
	)
	if count == 0 {
		return normalizedConversation{}, newValidationError(
			ValidationErrorCodeCurrentInputRequired,
			"current_input",
			"current input items are required",
		)
	}

	return buildNormalizedConversation(items, start, count)
}

// normalizeAfterTurnConversation resolves legacy and V2 after-turn fields into one normalized shape.
func normalizeAfterTurnConversation(in AfterTurnInput) (normalizedConversation, error) {
	items, start, count := resolveConversationItems(
		in.ConversationItems,
		in.InputItems,
		in.CurrentInputStart,
		in.CurrentInputCount,
	)
	if len(items) == 0 {
		return buildNormalizedConversation(nil, 0, 0)
	}

	return buildNormalizedConversation(items, start, count)
}

// resolveConversationItems picks the effective conversation slice and current-turn boundary.
func resolveConversationItems(
	conversationItems, fallbackCurrent []ResponseItem,
	start, count int,
) ([]ResponseItem, int, int) {
	if len(conversationItems) == 0 {
		items := cloneResponseItems(fallbackCurrent)
		return items, 0, len(items)
	}

	items := cloneResponseItems(conversationItems)
	if start < 0 {
		start = 0
	}
	if start > len(items) {
		start = len(items)
	}
	if count <= 0 || count > len(items)-start {
		count = len(items) - start
	}

	return items, start, count
}

// buildNormalizedConversation builds one normalized conversation with stable identity sets.
func buildNormalizedConversation(items []ResponseItem, start, count int) (normalizedConversation, error) {
	if start < 0 || count < 0 || start > len(items) || count > len(items)-start {
		return normalizedConversation{}, errors.Errorf("invalid conversation boundary")
	}

	conversation := normalizedConversation{
		AllItems:     cloneResponseItems(items),
		HistoryItems: cloneResponseItems(items[:start]),
		CurrentItems: cloneResponseItems(items[start : start+count]),
		HistoryIDs:   make(map[string]struct{}, start),
		CurrentIDs:   make(map[string]struct{}, count),
		CurrentStart: start,
		CurrentCount: count,
	}

	for _, item := range conversation.HistoryItems {
		conversation.HistoryIDs[responseItemIdentity(item)] = struct{}{}
	}
	for _, item := range conversation.CurrentItems {
		conversation.CurrentIDs[responseItemIdentity(item)] = struct{}{}
	}

	return conversation, nil
}

// cloneResponseItems copies the slice header and item contents shallowly for safe manipulation.
func cloneResponseItems(items []ResponseItem) []ResponseItem {
	if len(items) == 0 {
		return nil
	}

	cloned := make([]ResponseItem, len(items))
	copy(cloned, items)
	return cloned
}

// canonicalResponseContent fixes the legacy JSON map-key ordering for stored item IDs.
type canonicalResponseContent struct {
	FileID   string `json:"file_id"`
	Filename string `json:"filename"`
	ImageURL string `json:"image_url"`
	Text     string `json:"text"`
	Type     string `json:"type"`
}

// responseItemIdentity returns a stable identity for one response item.
func responseItemIdentity(item ResponseItem) string {
	if item.Metadata != nil {
		if itemID := strings.TrimSpace(item.Metadata["item_id"]); itemID != "" {
			return itemID
		}
	}

	// Field order matches encoding/json's lexically sorted legacy map keys.
	normalized := struct {
		CallID  string                     `json:"call_id"`
		Content []canonicalResponseContent `json:"content"`
		Output  string                     `json:"output"`
		Role    string                     `json:"role"`
		Type    string                     `json:"type"`
	}{
		CallID:  strings.TrimSpace(item.CallID),
		Content: normalizeResponseContentParts(item.Content),
		Output:  normalizeFactValue(item.Output),
		Role:    strings.TrimSpace(item.Role),
		Type:    strings.TrimSpace(item.Type),
	}
	buf, err := json.Marshal(normalized)
	if err != nil {
		return strings.TrimSpace(item.Type + ":" + item.Role + ":" + extractInputText([]ResponseItem{item}))
	}

	sum := sha1.Sum(buf)
	return "item-" + hex.EncodeToString(sum[:8])
}

// normalizeResponseContentParts converts content parts into a stable canonical representation.
func normalizeResponseContentParts(parts []ResponseContentPart) []canonicalResponseContent {
	if len(parts) == 0 {
		return nil
	}
	normalized := make([]canonicalResponseContent, len(parts))
	for i, part := range parts {
		normalized[i] = canonicalResponseContent{
			FileID:   strings.TrimSpace(part.FileID),
			Filename: strings.TrimSpace(part.Filename),
			ImageURL: strings.TrimSpace(part.ImageURL),
			Text:     normalizeFactValue(part.Text),
			Type:     strings.TrimSpace(part.Type),
		}
	}
	return normalized
}

// filterItemsByIdentity keeps items whose identities are not present in excluded.
func filterItemsByIdentity(items []ResponseItem, excluded map[string]struct{}) ([]ResponseItem, int) {
	if len(items) == 0 || len(excluded) == 0 {
		return cloneResponseItems(items), 0
	}

	filtered := make([]ResponseItem, 0, len(items))
	dropped := 0
	for _, item := range items {
		identity := responseItemIdentity(item)
		if _, ok := excluded[identity]; ok {
			dropped++
			continue
		}
		filtered = append(filtered, item)
	}

	return filtered, dropped
}

// mergeIdentitySets creates one identity set from one or more source sets.
func mergeIdentitySets(sets ...map[string]struct{}) map[string]struct{} {
	total := 0
	for _, set := range sets {
		total += len(set)
	}
	merged := make(map[string]struct{}, total)
	for _, set := range sets {
		for key := range set {
			merged[key] = struct{}{}
		}
	}

	return merged
}
