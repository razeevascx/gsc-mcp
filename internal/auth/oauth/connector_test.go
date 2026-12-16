package oauth

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"github.com/razeevascx/gsc-mcp/internal/testutil"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/razeevascx/gsc-mcp/internal/transport"
	"golang.org/x/oauth2"
)

func TestConnector(t *testing.T) {
	t.Run("ChatGPT", func(t *testing.T) { testConnector(t, testClient, testRedirect) })
	t.Run("Codex", func(t *testing.T) { testConnector(t, codexClient, "http://127.0.0.1:62223/callback") })
}

func testConnector(t *testing.T, id, redirect string) {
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
	h.metadataTransport = mockMetadata
	routes := h.Handler(transport.HTTP{}.ServeMCP)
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
	call("/oauth/register", "{}", "", nil, 404)

	verifier := oauth2.GenerateVerifier()
	q := url.Values{"client_id": {id}, "redirect_uri": {redirect}, "response_type": {"code"}, "state": {"state"}, "code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}, "code_challenge_method": {"S256"}, "resource": {h.origin + "/mcp"}}
	bad := q.Encode()
	call("/oauth/authorize?"+strings.Replace(bad, "chatgpt.com", "untrusted.example", 1), "", "", nil, 400)
	start := call("/oauth/authorize?"+q.Encode(), "", "", nil, 302).Result()
	u, _ := start.Location()
	if u.Host != "accounts.google.com" || u.Query().Get("code_challenge_method") != "S256" || u.Query().Get("state") == "" {
		t.Fatal("expected direct Google OAuth redirect")
	}
	call("/oauth/callback?code=example&state=wrong", "", "", start.Cookies()[0], 400)
	done := call("/oauth/callback?code=example&state="+u.Query().Get("state"), "", "", start.Cookies()[0], 302).Result()
	back, _ := done.Location()
	if back.Query().Get("state") != "state" || back.Query().Get("iss") != h.origin || back.Scheme+"://"+back.Host+back.Path != redirect {
		t.Fatal("wrong callback")
	}
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {id}, "code": {back.Query().Get("code")}, "redirect_uri": {redirect}, "code_verifier": {oauth2.GenerateVerifier()}}
	call("/oauth/token", form.Encode(), "", nil, 400)
	form.Set("code_verifier", verifier)
	form.Set("redirect_uri", redirect+"/other")
	call("/oauth/token", form.Encode(), "", nil, 400)
	form.Set("redirect_uri", redirect)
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

const testClient = "https://chatgpt.com/oauth/client.json"
const testRedirect = "https://chatgpt.com/connector_platform_oauth_redirect"

var mockMetadata = testutil.Transport(func(r *http.Request) (*http.Response, error) {
	client, redirects := testClient, []string{testRedirect}
	if r.URL.String() == codexClient {
		client, redirects = codexClient, []string{"http://127.0.0.1/callback", "http://localhost/callback"}
	}
	data, _ := json.Marshal(fields{"client_id": client, "redirect_uris": redirects, "token_endpoint_auth_methods_supported": []string{"none"}})
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(data)))}, nil
})

func TestCodexRedirects(t *testing.T) {
	h := Server{metadataTransport: mockMetadata}
	for _, bad := range []string{"http://localhost:65536/callback", "http://127.0.0.1:3000/callback?next=evil", "http://localhost.example.com:3000/callback", "http://127.0.0.1:1234/other", testRedirect} {
		if h.registered(t.Context(), codexClient, bad) {
			t.Errorf("accepted %s", bad)
		}
	}
	if h.registered(t.Context(), testClient, "http://localhost:1234/callback") {
		t.Error("web client used native redirect")
	}
}
