package oauth

import (
	"crypto/aes"
	"crypto/cipher"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

// Set GSC_BROWSER_SESSION to a dedicated agent-browser session to exercise
// the browser's direct redirects and secure localhost cookie handling.
func TestBrowserGoogleRedirect(t *testing.T) {
	session := os.Getenv("GSC_BROWSER_SESSION")
	if session == "" {
		t.Skip("set GSC_BROWSER_SESSION to run the browser test")
	}
	mux := http.NewServeMux()
	ts := httptest.NewServer(mux)
	defer ts.Close()
	origin := strings.Replace(ts.URL, "127.0.0.1", "localhost", 1)
	b, _ := aes.NewCipher(make([]byte, 32))
	vault, _ := cipher.NewGCMWithRandomNonce(b)
	h := New(origin, oauth2.Config{ClientID: "mock", ClientSecret: "mock", Endpoint: oauth2.Endpoint{AuthURL: origin + "/mock-google"}}, vault)
	h.metadataTransport = mockMetadata
	mux.Handle("/", h.Handler(nil))
	mux.HandleFunc("GET /mock-google", func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie(cookieName); err != nil || r.URL.Query().Get("state") == "" {
			http.Error(w, "missing login state", 400)
			return
		}
		w.Write([]byte("Reached mock Google"))
	})

	redirect := "https://chatgpt.com/connector_platform_oauth_redirect"
	q := url.Values{"client_id": {testClient}, "redirect_uri": {redirect}, "response_type": {"code"}, "state": {"browser-test"}, "code_challenge": {oauth2.S256ChallengeFromVerifier(oauth2.GenerateVerifier())}, "code_challenge_method": {"S256"}, "resource": {origin + "/mcp"}}
	run := func(args ...string) string {
		out, err := exec.Command("agent-browser", append([]string{"--session", session}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("browser %s: %s", args[0], out)
		}
		return string(out)
	}
	defer run("close")
	run("open", origin+"/oauth/authorize?"+q.Encode())

	run("wait", "500")
	if got := run("get", "text", "body"); !strings.Contains(got, "Reached mock Google") {
		t.Fatalf("unexpected browser result %s", got)
	}
}
