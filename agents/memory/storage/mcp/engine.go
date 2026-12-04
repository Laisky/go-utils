package mcp

import (
	"context"
	"strings"
	"time"

	"github.com/Laisky/errors/v2"

	"github.com/Laisky/go-utils/v6/agents/files"
	memorystorage "github.com/Laisky/go-utils/v6/agents/memory/storage"
)

// Config controls MCP-backed memory storage engine initialization.
type Config struct {
	// Caller is a prebuilt MCP tool caller. When set, Endpoint and APIKey are
	// ignored. To reach a cleartext http MCP server during local development,
	// build the caller with files.NewMCPClient and its explicit
	// AllowInsecureHTTP opt-in and pass it here.
	Caller files.ToolCaller
	// Endpoint is the MCP endpoint used when Caller is nil. It must use https,
	// have a valid host and port, and must not contain URL userinfo (see
	// files.MCPClientConfig); otherwise NewEngine fails before any request.
	Endpoint string
	// APIKey is the bearer credential used when Caller is nil.
	APIKey       string
	RetryDelays  []time.Duration
	DefaultDepth int
	DefaultLimit int
	// MaxFileBytes is the server's limit for one file; see
	// files.MCPStorageConfig. Like the three settings above, it is only used with
	// Caller. An Endpoint uses the defaults.
	MaxFileBytes int64
}

// NewEngine creates an MCP plugin implementing the standard memory storage interface.
//
// Parameters:
//   - ctx: The context used for endpoint-based bootstrap checks.
//   - conf: The MCP plugin configuration.
//
// Returns:
//   - memorystorage.Engine: The initialized MCP-backed storage engine.
//   - error: Non-nil when configuration is invalid or MCP bootstrap fails.
func NewEngine(ctx context.Context, conf Config) (memorystorage.Engine, error) {
	if conf.Caller != nil {
		engine, err := files.NewMCPStorage(files.MCPStorageConfig{
			Caller:       conf.Caller,
			RetryDelays:  conf.RetryDelays,
			DefaultDepth: conf.DefaultDepth,
			DefaultLimit: conf.DefaultLimit,
			MaxFileBytes: conf.MaxFileBytes,
		})
		if err != nil {
			return nil, errors.Wrap(err, "new mcp storage from caller")
		}

		return engine, nil
	}

	if strings.TrimSpace(conf.Endpoint) == "" {
		return nil, errors.Errorf("endpoint is required when caller is nil")
	}
	if strings.TrimSpace(conf.APIKey) == "" {
		return nil, errors.Errorf("api key is required when caller is nil")
	}

	engine, err := files.NewMCPStorageFromConfig(ctx, conf.Endpoint, conf.APIKey)
	if err != nil {
		return nil, errors.Wrap(err, "new mcp storage from config")
	}

	return engine, nil
}
