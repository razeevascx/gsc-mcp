package oauth

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/razeevascx/gsc-mcp/internal/transport"
	"golang.org/x/oauth2"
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
	h := Server{vault: v, origin: "https://example.com", cfg: oauth2.Config{ClientID: "test", ClientSecret: "mock", Endpoint: oauth2.Endpoint{TokenURL: google.URL, AuthURL: "https://accounts.google.com/auth"}}}
	routes := h.Handler(transport.ServeMCP)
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
		r.Header.Set("Origin", h.origin)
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
	pending := call("/oauth/authorize?"+q.Encode(), "", "", nil, 200)
	cookies := pending.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != consentCookie || !strings.Contains(pending.Body.String(), redirect) {
		t.Fatal("consent page")
	}
	var flow grant
	if !h.unpack("pending", cookies[0].Value, &flow) {
		t.Fatal("pending flow")
	}
	call("/oauth/consent", "decision=allow&csrf=wrong", "", cookies[0], 400)
	deny := call("/oauth/consent", "decision=deny&csrf="+flow.Nonce, "", cookies[0], 303)
	if !strings.Contains(deny.Header().Get("Location"), "access_denied") {
		t.Fatal("denial")
	}
	start := call("/oauth/consent", "decision=allow&csrf="+flow.Nonce, "", cookies[0], 303).Result()
	u, _ := start.Location()
	done := call("/oauth/callback?code=example&state="+u.Query().Get("state"), "", "", start.Cookies()[1], 302).Result()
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

func TestClientDocument(t *testing.T) {
	const id = "https://chatgpt.com/oauth/client.json"
	const redirect = "https://chatgpt.com/connector_platform_oauth_redirect"
	data := []byte(`{"client_id":"https://chatgpt.com/oauth/client.json","redirect_uris":["https://chatgpt.com/connector_platform_oauth_redirect"],"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["none","private_key_jwt"]}`)
	if !chatDocument.MatchString(id) || !validDocument(data, id, redirect) || validDocument(data, id+"x", redirect) || validDocument(data, id, redirect+"/other") {
		t.Fatal("metadata identity check")
	}
	for _, bad := range []string{"http://chatgpt.com/oauth/client.json", "https://chatgpt.com.evil.test/oauth/client.json", id + "?next=other", "https://chatgpt.com/oauth/../client.json"} {
		if chatDocument.MatchString(bad) {
			t.Fatal("untrusted metadata URL")
		}
	}
}
