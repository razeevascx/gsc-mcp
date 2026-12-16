package oauth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"net"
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
	routes := h.Handler(transport.HTTP{PublicHost: "example.com"}.ServeMCP)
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
		req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3000}))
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

func TestLocalLoginRedirect(t *testing.T) {
	h := Server{origin: "http://localhost:3000", cfg: oauth2.Config{Endpoint: google.Endpoint, RedirectURL: "http://localhost:3000/oauth/callback"}}
	w := httptest.NewRecorder()
	h.login(w, httptest.NewRequest("GET", h.origin+"/oauth/login", nil))
	u, err := w.Result().Location()
	if err != nil || u.Host != "accounts.google.com" || u.Query().Get("redirect_uri") != h.cfg.RedirectURL {
		t.Fatal("expected direct Google login with localhost callback")
	}
}

func TestRejectUnexpectedHost(t *testing.T) {
	for _, host := range []string{"example.com", ""} {
		r := httptest.NewRequest("POST", "https://untrusted.example/mcp", nil)
		r.Header.Set("X-Forwarded-Host", "example.com")
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3000}))
		w := httptest.NewRecorder()
		transport.HTTP{PublicHost: host}.ServeMCP(w, r, nil)
		if w.Code != 403 {
			t.Fatalf("host %q: got %d", host, w.Code)
		}
	}
}

func TestPublicPages(t *testing.T) {
	routes := Server{}.Handler(nil)
	for _, path := range []string{"/", "/privacy", "/terms", "/site.css", "/logo.svg", "/logo.png"} {
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || w.Body.Len() == 0 {
			t.Fatalf("%s returned %d", path, w.Code)
		}
		if strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
			for _, link := range []string{`src="/logo.svg"`, `href="/privacy"`, `href="/terms"`, "</html>"} {
				if !strings.Contains(w.Body.String(), link) {
					t.Errorf("%s missing %s", path, link)
				}
			}
		}
	}
}
