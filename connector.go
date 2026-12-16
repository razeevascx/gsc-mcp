package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"golang.org/x/oauth2"
)

const connectorScope = "gsc"

var chatRedirect = regexp.MustCompile(`^https://chatgpt\.com/(connector_platform_oauth_redirect|connector/oauth/[A-Za-z0-9_-]+)$`)
var challengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

type fields = map[string]any

func reply(w http.ResponseWriter, status int, data fields) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}
func invalid(w http.ResponseWriter, reason string) { reply(w, 400, fields{"error": reason}) }

func (h hosted) connectorRoutes(m *http.ServeMux) {
	resource := func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, fields{"resource": h.origin + "/mcp", "resource_name": "Google Search Console MCP", "authorization_servers": []string{h.origin}, "scopes_supported": []string{connectorScope}, "bearer_methods_supported": []string{"header"}})
	}
	m.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", resource)
	m.HandleFunc("GET /.well-known/oauth-protected-resource", resource)
	m.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, fields{"issuer": h.origin, "authorization_endpoint": h.origin + "/oauth/authorize", "token_endpoint": h.origin + "/oauth/token", "registration_endpoint": h.origin + "/oauth/register", "response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"}, "scopes_supported": []string{connectorScope}, "token_endpoint_auth_methods_supported": []string{"none"}, "code_challenge_methods_supported": []string{"S256"}, "authorization_response_iss_parameter_supported": true})
	})
	m.HandleFunc("POST /oauth/register", h.registerClient)
	m.HandleFunc("GET /oauth/authorize", h.authorizeConnector)
	m.HandleFunc("POST /oauth/token", h.exchangeConnector)
}

// Separate AEAD contexts prevent substituting a registration, code or refresh
// credential for an access token. The audience includes the canonical MCP URL.
type grant struct {
	Client, Redirect, State, Challenge, Verifier, Code, Refresh string `json:",omitempty"`
	Expires                                                     int64
}

func (h hosted) binding(kind string) []byte {
	return []byte(kind + "\x00" + h.origin + "/mcp\x00" + h.cfg.ClientID)
}
func (h hosted) pack(kind string, g grant, ttl time.Duration) string {
	g.Expires = time.Now().Add(ttl).Unix()
	b, _ := json.Marshal(g)
	return base64.RawURLEncoding.EncodeToString(h.vault.Seal(nil, nil, b, h.binding(kind)))
}
func (h hosted) unpack(kind, value string, g *grant) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(b) <= h.vault.Overhead() {
		return false
	}
	raw, err := h.vault.Open(nil, nil, b, h.binding(kind))
	return err == nil && json.Unmarshal(raw, g) == nil && g.Expires > time.Now().Unix()
}
func (h hosted) registerClient(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Redirects []string `json:"redirect_uris"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req) != nil || len(req.Redirects) != 1 || !chatRedirect.MatchString(req.Redirects[0]) {
		invalid(w, "invalid_redirect_uri")
		return
	}
	id := h.pack("client", grant{Redirect: req.Redirects[0]}, 10*365*24*time.Hour)
	reply(w, 201, fields{"client_id": id, "client_id_issued_at": time.Now().Unix(), "redirect_uris": req.Redirects, "token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}, "scope": connectorScope})
}
func (h hosted) validResource(q url.Values) bool {
	return len(q["resource"]) == 0 || len(q["resource"]) == 1 && q.Get("resource") == h.origin+"/mcp"
}
func (h hosted) authorizeConnector(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var client grant
	if !h.unpack("client", q.Get("client_id"), &client) || client.Redirect != q.Get("redirect_uri") {
		invalid(w, "invalid_client")
		return
	}
	if !h.validResource(q) {
		invalid(w, "invalid_target")
		return
	}
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || !challengePattern.MatchString(q.Get("code_challenge")) || q.Get("state") == "" || len(q.Get("state")) > 1500 {
		invalid(w, "invalid_request")
		return
	}
	if s := q.Get("scope"); s != "" && s != connectorScope {
		invalid(w, "invalid_scope")
		return
	}
	flow := grant{Redirect: client.Redirect, Client: q.Get("client_id"), State: q.Get("state"), Challenge: q.Get("code_challenge"), Verifier: oauth2.GenerateVerifier()}
	state := rand.Text()
	http.SetCookie(w, flowCookie(state+".v1."+h.pack("flow", flow, 10*time.Minute), 600))
	http.Redirect(w, r, h.cfg.AuthCodeURL(state, oauth2.AccessTypeOffline, oauth2.SetAuthURLParam("prompt", "consent"), oauth2.S256ChallengeOption(flow.Verifier)), 302)
}

func (h hosted) finishConnector(w http.ResponseWriter, r *http.Request, value string) {
	var g grant
	if !h.unpack("flow", value, &g) {
		invalid(w, "invalid_request")
		return
	}
	args := url.Values{"state": {g.State}, "iss": {h.origin}}
	g.State = ""
	g.Code = r.URL.Query().Get("code")
	if g.Code == "" {
		args.Set("error", "access_denied")
	} else {
		// Defer redemption until the MCP client proves possession of its PKCE
		// verifier. Google's single-use code prevents replay across instances.
		args.Set("code", h.pack("code", g, 2*time.Minute))
	}
	http.Redirect(w, r, g.Redirect+"?"+args.Encode(), 302)
}
func (h hosted) exchangeConnector(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32768)
	if r.ParseForm() != nil {
		invalid(w, "invalid_request")
		return
	}
	q := r.PostForm
	if !h.validResource(q) {
		invalid(w, "invalid_target")
		return
	}
	var g grant
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	switch q.Get("grant_type") {
	case "authorization_code":
		v := q.Get("code_verifier")
		if !h.unpack("code", q.Get("code"), &g) || g.Client != q.Get("client_id") || g.Redirect != q.Get("redirect_uri") || !verifierPattern.MatchString(v) || oauth2.S256ChallengeFromVerifier(v) != g.Challenge {
			invalid(w, "invalid_grant")
			return
		}
		t, err := h.cfg.Exchange(ctx, g.Code, oauth2.VerifierOption(g.Verifier))
		if err != nil || t.RefreshToken == "" {
			invalid(w, "invalid_grant")
			return
		}
		g = grant{Client: g.Client, Refresh: t.RefreshToken}
	case "refresh_token":
		if !h.unpack("refresh", q.Get("refresh_token"), &g) || g.Client != q.Get("client_id") {
			invalid(w, "invalid_grant")
			return
		}
		t, err := h.cfg.TokenSource(ctx, &oauth2.Token{RefreshToken: g.Refresh}).Token()
		if err != nil {
			invalid(w, "invalid_grant")
			return
		}
		g.Refresh = t.RefreshToken
	default:
		invalid(w, "unsupported_grant_type")
		return
	}
	reply(w, 200, fields{"access_token": h.pack("access", g, time.Hour), "token_type": "Bearer", "expires_in": 3600, "refresh_token": h.pack("refresh", g, 30*24*time.Hour), "resource": h.origin + "/mcp", "scope": connectorScope})
}
