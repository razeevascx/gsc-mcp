package transport

import (
	"context"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/razeevascx/gsc-mcp/internal/tools"
)

func ServeStdio(ctx context.Context, provider func(context.Context) (*http.Client, error)) error {
	return tools.NewServer(provider).Run(ctx, &mcp.StdioTransport{})
}
