package oauth

import (
	"crypto/aes"
	"crypto/cipher"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/razeevascx/gsc-mcp/internal/transport"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

func TestHosted(t *testing.T) {
	b, _ := aes.NewCipher(make([]byte, 32))
	v, _ := cipher.NewGCMWithRandomNonce(b)
	h := Server{vault: v, origin: "https://example.com", cfg: oauth2.Config{ClientID: "test", ClientSecret: "example", Endpoint: google.Endpoint, RedirectURL: "https://example.com/oauth/callback"}}
	routes := h.Handler(transport.ServeMCP)
	token := h.seal("test")
	for _, tc := range []struct {
		path, method, auth, body string
		status                   int
	}{
		{"/", "GET", "", "", 200},
		{"/oauth/login", "GET", "", "", 302},
		{"/oauth/callback?code=fake", "GET", "", "", 400},
		{"/mcp", "POST", "", "", 401},
		{"/mcp", "POST", token + "x", "", 401},
		{"/mcp", "POST", token, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`, 200},
		{"/mcp", "POST", token, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, 200},
	} {
		req := httptest.NewRequest(tc.method, h.origin+tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+tc.auth)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, req)
		if w.Code != tc.status || tc.status == http.StatusOK && tc.path == "/mcp" && !strings.Contains(w.Body.String(), `"result"`) {
			t.Errorf("%s got %d: %s", tc.path, w.Code, w.Body.String())
		}
	}
}
