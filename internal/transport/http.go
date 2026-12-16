package transport

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/razeevascx/gsc-mcp/internal/tools"
	"golang.org/x/oauth2"
)

// PublicHost is the configured external host when a proxy forwards over loopback.
// An empty host keeps the SDK's default localhost protection.
type HTTP struct{ PublicHost string }

func (t HTTP) ServeMCP(w http.ResponseWriter, r *http.Request, source oauth2.TokenSource) {
	if t.PublicHost != "" && !strings.EqualFold(r.Host, t.PublicHost) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	s := tools.NewServer(func(ctx context.Context) (*http.Client, error) {
		token, err := source.Token()
		if err != nil {
			return nil, errors.New("Google authorization failed. Retry or sign in again at /oauth/login")
		}
		c := oauth2.NewClient(ctx, oauth2.StaticTokenSource(token))
		c.Timeout = 45 * time.Second
		return c, nil
	})
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true,
		DisableLocalhostProtection: t.PublicHost != "",
	})
	handler.ServeHTTP(w, r)
}
