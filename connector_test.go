package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"golang.org/x/oauth2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestConnector(t *testing.T) {
	google := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.FormValue("code") != "example" && r.FormValue("refresh_token") != "mock" {
			t.Error("bad exchange")
		}
		w.Write([]byte(`{"access_token":"mock-access","refresh_token":"mock","expires_in":3600}`))
	}))
	defer google.Close()
	b, _ := aes.NewCipher(make([]byte, 32))
	v, _ := cipher.NewGCMWithRandomNonce(b)
	h := hosted{vault: v, origin: "https://example.com", cfg: oauth2.Config{ClientID: "test", ClientSecret: "mock", Endpoint: oauth2.Endpoint{TokenURL: google.URL, AuthURL: "https://accounts.google.com/auth"}}}
	routes := h.routes()
	call := func(path, body, auth string, cookie *http.Cookie, status int) *httptest.ResponseRecorder {
		method := "GET"
		if body != "" {
			method = "POST"
		}
		r := httptest.NewRequest(method, h.origin+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if path == "/mcp" || path == "/oauth/register" {
			r.Header.Set("Content-Type", "application/json")
		}
		r.Header.Set("Accept", "application/json, text/event-stream")
		if auth != "" {
			r.Header.Set("Authorization", "Bearer "+auth)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s got %d expected %d", r.URL.Path, w.Code, status)
		}
		return w
	}
	get := func(w *httptest.ResponseRecorder, key string) string {
		var data fields
		if json.Unmarshal(w.Body.Bytes(), &data) != nil || data[key] == nil {
			t.Fatal(key)
		}
		return data[key].(string)
	}
	call("/.well-known/oauth-protected-resource/mcp", "", "", nil, 200)
	call("/.well-known/oauth-authorization-server", "", "", nil, 200)
	call("/oauth/register", `{"redirect_uris":["https://example.org"]}`, "", nil, 400)
	redirect := "https://chatgpt.com/connector/oauth/test"
	id := get(call("/oauth/register", `{"redirect_uris":["`+redirect+`"]}`, "", nil, 201), "client_id")
	verifier := oauth2.GenerateVerifier()
	q := url.Values{"client_id": {id}, "redirect_uri": {redirect}, "response_type": {"code"}, "state": {"state"}, "code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}, "code_challenge_method": {"S256"}, "resource": {h.origin + "/mcp"}}
	start := call("/oauth/authorize?"+q.Encode(), "", "", nil, 302).Result()
	u, _ := start.Location()
	done := call("/oauth/callback?code=example&state="+u.Query().Get("state"), "", "", start.Cookies()[0], 302).Result()
	back, _ := done.Location()
	if back.Query().Get("state") != "state" || back.Query().Get("iss") != h.origin || back.Host != "chatgpt.com" {
		t.Fatal("wrong callback")
	}
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {id}, "code": {back.Query().Get("code")}, "redirect_uri": {redirect}, "code_verifier": {oauth2.GenerateVerifier()}}
	call("/oauth/token", form.Encode(), "", nil, 400)
	form.Set("code_verifier", verifier)
	response := call("/oauth/token", form.Encode(), "", nil, 200)
	refresh := get(response, "refresh_token")
	list := `{"jsonrpc":"2.0","method":"tools/list","id":2}`
	call("/mcp", list, refresh, nil, 401)
	call("/mcp", list, get(response, "access_token"), nil, 200)
	f := url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}}
	call("/oauth/token", f.Encode(), "", nil, 200)
}
