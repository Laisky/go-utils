package memory

import (
	"context"
	"time"

	storageengine "github.com/Laisky/go-utils/v7/agents/memory/storage"
)

// ResponseItem is a Responses API style item.
type ResponseItem struct {
	Type     string                `json:"type"`
	Role     string                `json:"role,omitempty"`
	Content  []ResponseContentPart `json:"content,omitempty"`
	CallID   string                `json:"call_id,omitempty"`
	Output   string                `json:"output,omitempty"`
	Metadata map[string]string     `json:"metadata,omitempty"`
}

// ResponseContentPart is one content part inside a message item.
type ResponseContentPart struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	ImageURL string `json:"image_url,omitempty"`
	FileID   string `json:"file_id,omitempty"`
	Filename string `json:"filename,omitempty"`
}

// BeforeTurnInput defines engine input before model invocation.
type BeforeTurnInput struct {
	Project           string
	SessionID         string
	UserID            string
	TurnID            string
	ConversationItems []ResponseItem
	CurrentInputStart int
	CurrentInputCount int
	CurrentInput      []ResponseItem
	BaseInstructions  string
	MaxInputTok       int
}

// BeforeTurnOutput is prepared context payload for model request.
type BeforeTurnOutput struct {
	InputItems        []ResponseItem
	RecallFactIDs     []string
	RecallInsightIDs  []string
	ContextTokenCount int
}

// AfterTurnInput defines engine input after model response.
type AfterTurnInput struct {
	Project           string
	SessionID         string
	UserID            string
	TurnID            string
	ConversationItems []ResponseItem
	CurrentInputStart int
	CurrentInputCount int
	InputItems        []ResponseItem
	OutputItems       []ResponseItem
}

// DirectorySummary describes one listed directory and its abstract metadata.
type DirectorySummary struct {
	Path        string
	Abstract    string
	UpdatedAt   string
	HasOverview bool
}

// Engine defines standard memory lifecycle hooks for one turn.
type Engine interface {
	BeforeTurn(ctx context.Context, in BeforeTurnInput) (BeforeTurnOutput, error)
	AfterTurn(ctx context.Context, in AfterTurnInput) error
}

// Management defines optional memory maintenance and directory discovery operations.
type Management interface {
	RunMaintenance(ctx context.Context, project, sessionID string) error
	RunConsolidation(ctx context.Context, project, sessionID string) error
	ListDirWithAbstract(
		ctx context.Context,
		project, sessionID, path string,
		depth, limit int,
	) ([]DirectorySummary, error)
}

// Config controls behavior of standard memory engine.
type Config struct {
	RecentContextItems     int
	RecallFactsLimit       int
	InsightRecallLimit     int
	SearchLimit            int
	CompactThreshold       float64
	L1RetentionDays        int
	L2RetentionDays        int
	ConsolidationMinEvents int
	CompactionMinAge       time.Duration
	SummaryRefreshInterval time.Duration
	MaxProcessedTurns      int
	// ArchiveFormat selects the representation for newly archived raw shards.
	// The zero value preserves historical binary .zst files. Text-only backends
	// such as MCP require the explicit ArchiveFormatZstdBase64V1 opt-in.
	ArchiveFormat ArchiveFormat
	// LLMAPIBase is the OpenAI-compatible endpoint base.
	// Supported forms:
	//   - full endpoint: https://host[/optional-prefix]/v1/responses
	//   - API base: https://host[/optional-prefix] or https://host[/optional-prefix]/v1
	//   - host only: host or host:port (HTTPS is assumed automatically)
	// The engine normalizes all forms to .../v1/responses.
	//
	// Security: LLMAPIKey and the current turn plus stored memory facts are
	// sent to this endpoint, so NewEngine validates it before building the
	// client: it must use https, have a valid host and port, and must not
	// contain URL userinfo; other schemes and malformed URLs make NewEngine
	// fail. Plain http requires LLMAllowInsecureHTTP. The built-in client only
	// follows redirects that stay on the endpoint's origin.
	LLMAPIBase string
	LLMAPIKey  string
	// LLMAllowInsecureHTTP is an explicit, insecure opt-in that additionally
	// accepts a cleartext http LLMAPIBase, for local development only. With it
	// the API key and memory payloads are sent unencrypted. It applies to any
	// host; there is no implicit loopback exception. Leave it false in
	// production.
	LLMAllowInsecureHTTP bool
	LLMModel             string
	LLMTimeout           time.Duration
	LLMMaxOutputTokens   int
	HeuristicClient      HeuristicClient
	TimeNow              func() time.Time
}

// StandardEngine is a storage-backed implementation of Engine.
type StandardEngine struct {
	storage   storageengine.Engine
	heuristic HeuristicClient
	conf      Config
}

// HeuristicClient defines model-assisted memory processing for heuristic tasks.
type HeuristicClient interface {
	// ExtractAndMergeFacts extracts key facts from current turn and merges against existing facts.
	// Args:
	//   - ctx: request context.
	//   - in: current turn input and existing facts.
	//
	// Returns:
	//   - HeuristicFactResult: model-suggested memory mutations.
	//   - error: extraction or merge failure.
	ExtractAndMergeFacts(ctx context.Context, in HeuristicFactInput) (HeuristicFactResult, error)
}

// HeuristicFactInput stores payload for model-assisted fact extraction and merge.
type HeuristicFactInput struct {
	TurnID        string
	NowRFC3339    string
	UserID        string
	InputItems    []ResponseItem
	ExistingFacts []MemoryFact
}

// HeuristicFactResult stores model-suggested fact writes and deletions.
type HeuristicFactResult struct {
	UpdatedFacts   []MemoryFact
	DeletedFactIDs []string
}

// NewEngine creates a standard memory engine with pluggable storage backend.
//
// Storage from local.NewEngine, mcp.NewEngine and files.NewMCPStorage gets atomic,
// recoverable operations that are serialized per session across clients. So does
// custom storage implementing storage.TransactionalEngine or
// files.VersionedStorage, if its owner method returns the storage itself. A
// wrapper that only promotes these methods from an embedded backend does not
// qualify, because they bypass its own Read and Write. Such wrappers, other custom
// storage, FileIO servers without file versions, and local storage without file
// locks keep the historical independent writes, which are reported once in the
// log. See docs/memory-transactions.md for guarantees and upgrade steps.
func NewEngine(storage storageengine.Engine, conf Config) (*StandardEngine, error) {
	return newStandardEngine(storage, conf)
}
