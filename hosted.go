package main

import (
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

type hosted struct {
	cfg    oauth2.Config
	vault  cipher.AEAD
	origin string
}

func serveHTTP() error {
	host := cmp.Or(os.Getenv("GSC_HOST"), os.Getenv("VERCEL_PROJECT_PRODUCTION_URL"), os.Getenv("VERCEL_URL"))
	origin := "https://" + host
	h := hosted{origin: origin, cfg: oauth2.Config{
		ClientID: os.Getenv("client_id"), ClientSecret: os.Getenv("client_secret"),
		Endpoint: google.Endpoint, RedirectURL: origin + "/oauth/callback", Scopes: []string{scope},
	}}
	key, err := hex.DecodeString(os.Getenv("GSC_TOKEN_KEY"))
	if err == nil && len(key) == 32 {
		block, _ := aes.NewCipher(key)
		h.vault, err = cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return err
		}
	}
	srv := http.Server{Addr: ":" + cmp.Or(os.Getenv("PORT"), "3000"), Handler: h.routes(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second}
	return srv.ListenAndServe()
}

func (h hosted) routes() http.Handler {
	mux := http.NewServeMux()
	h.connectorRoutes(mux)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><title>GSC-MCP</title><main><h1>GSC-MCP</h1><p>Connect Google Search Console to your MCP client. This grants read and write access, including property and sitemap removal.</p><p><a href="/oauth/login">Sign in with Google</a> to create a private bearer token.</p><p>Streamable HTTP endpoint <code>/mcp</code></p></main>`)
	})
	mux.HandleFunc("GET /oauth/login", h.login)
	mux.HandleFunc("GET /oauth/callback", h.callback)
	mux.HandleFunc("/mcp", h.mcp)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		if h.vault == nil || h.cfg.ClientID == "" || h.cfg.ClientSecret == "" || h.origin == "https://" {
			http.Error(w, "Hosted OAuth configuration incomplete", 503)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != h.origin && origin != "https://chatgpt.com" {
			http.Error(w, "Forbidden", 403)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

const cookieName = "__Host-gsc"

func flowCookie(value string, age int) *http.Cookie {
	return &http.Cookie{Name: cookieName, Value: value, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, Path: "/", MaxAge: age}
}
func (h hosted) login(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Host, strings.TrimPrefix(h.origin, "https://")) {
		http.Redirect(w, r, h.origin+"/oauth/login", 302)
		return
	}
	state, verifier := rand.Text(), oauth2.GenerateVerifier()
	http.SetCookie(w, flowCookie(state+"."+verifier, 600))
	http.Redirect(w, r, h.cfg.AuthCodeURL(state, oauth2.AccessTypeOffline, oauth2.SetAuthURLParam("prompt", "consent"), oauth2.S256ChallengeOption(verifier)), 302)
}

func (h hosted) callback(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		http.Error(w, "Restart sign-in at /oauth/login", 400)
		return
	}
	state, verifier, ok := strings.Cut(cookie.Value, ".")
	q := r.URL.Query()
	if !ok || state == "" || state != q.Get("state") || verifier == "" {
		http.Error(w, "Sign-in cancelled or invalid. Retry at /oauth/login", 400)
		return
	}
	http.SetCookie(w, flowCookie("", -1))
	if flow, found := strings.CutPrefix(verifier, "v1."); found {
		h.finishConnector(w, r, flow)
		return
	}
	if q.Get("code") == "" {
		invalid(w, "access_denied")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	t, err := h.cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(verifier))
	if err != nil || t.RefreshToken == "" {
		http.Error(w, "Google sign-in failed. Check the Web client and grant offline access.", 502)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "Use %s/mcp with this private bearer token. Keep it out of chat and source control. Revoke access in your Google account to invalidate it.\n\n%s\n", h.origin, h.seal(t.RefreshToken))
}

// Random-nonce GCM includes the nonce in the ciphertext. Bind tokens to this deployment's OAuth client.
func (h hosted) seal(refresh string) string {
	return base64.RawURLEncoding.EncodeToString(h.vault.Seal(nil, nil, []byte(refresh), []byte(h.cfg.ClientID)))
}

func (h hosted) mcp(w http.ResponseWriter, r *http.Request) {
	scheme, value, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if strings.EqualFold(scheme, "Bearer") && err == nil && len(raw) > h.vault.Overhead() {
		var g grant
		if h.unpack("access", value, &g) {
			h.serveMCP(w, r, g.Refresh)
			return
		}
		refresh, err := h.vault.Open(nil, nil, raw, []byte(h.cfg.ClientID))
		if err == nil {
			h.serveMCP(w, r, string(refresh))
			return
		}
	}
	w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+h.origin+`/.well-known/oauth-protected-resource/mcp", scope="gsc"`)
	http.Error(w, "Sign in at /oauth/login and provide the bearer token", 401)
}

func (h hosted) serveMCP(w http.ResponseWriter, r *http.Request, refresh string) {
	ctx, cancel := context.WithTimeout(r.Context(), 70*time.Second)
	defer cancel()
	source := h.cfg.TokenSource(ctx, &oauth2.Token{RefreshToken: refresh})
	s := newServer(api{client: func(ctx context.Context) (*http.Client, error) {
		token, err := source.Token()
		if err != nil {
			return nil, errors.New("Google authorization failed. Retry or sign in again at /oauth/login")
		}
		c := oauth2.NewClient(ctx, oauth2.StaticTokenSource(token))
		c.Timeout = 45 * time.Second
		return c, nil
	}})
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	handler.ServeHTTP(w, r.WithContext(ctx))
}
