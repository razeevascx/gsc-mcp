package desktop

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/razeevascx/gsc-mcp/internal/testutil"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

func TestDesktopLoginAndRefresh(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("AppData", dir)
	path := filepath.Join(dir, "desktop.json")
	if err := os.WriteFile(path, []byte(`{"installed":{"client_id":"test","client_secret":"fake"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	var challenge string
	opens, exchanges := 0, 0
	launch := func(raw string) error {
		opens++
		u, err := url.Parse(raw)
		if err != nil {
			return err
		}
		q := u.Query()
		challenge = q.Get("code_challenge")
		if q.Get("scope") != "https://www.googleapis.com/auth/webmasters" || q.Get("access_type") != "offline" || q.Get("state") == "" || q.Get("code_challenge_method") != "S256" {
			t.Fatal("invalid consent parameters")
		}
		for _, state := range []string{"wrong", q.Get("state")} {
			resp, err := http.Get(q.Get("redirect_uri") + "?code=test&state=" + url.QueryEscape(state))
			if err != nil {
				return err
			}
			resp.Body.Close()
			if (state == "wrong" && resp.StatusCode != 400) || (state != "wrong" && resp.StatusCode != 200) {
				t.Fatalf("unexpected callback status %d", resp.StatusCode)
			}
		}
		return nil
	}
	tr := testutil.Transport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != google.Endpoint.TokenURL {
			t.Fatalf("unexpected endpoint %s", r.URL)
		}
		exchanges++
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		switch exchanges {
		case 1:
			if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != "test" || oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != challenge {
				t.Fatal("invalid PKCE exchange")
			}
		default:
			if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != fmt.Sprint(exchanges-1) {
				t.Fatal("expected saved refresh token")
			}
		}
		body := fmt.Sprintf(`{"access_token":"fake","refresh_token":"%d","expires_in":3600,"token_type":"Bearer"}`, exchanges)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	ctx := context.WithValue(t.Context(), oauth2.HTTPClient, &http.Client{Transport: tr})
	a := &desktopAuth{path: path, open: launch}
	for range 2 {
		if _, err := a.client(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if exchanges != 1 {
		t.Fatal("valid token was not reused")
	}
	a.token.Expiry = time.Now().Add(-time.Hour)
	if _, err := a.client(ctx); err != nil {
		t.Fatal(err)
	}
	restarted := &desktopAuth{path: path, open: launch}
	if _, err := restarted.client(ctx); err != nil {
		t.Fatal(err)
	}
	if opens != 1 || exchanges != 3 {
		t.Fatalf("browser opened %d times, %d exchanges", opens, exchanges)
	}
	config, _ := os.UserConfigDir()
	files, err := filepath.Glob(filepath.Join(config, "gsc-mcp", "*.refresh"))
	if err != nil || len(files) != 1 {
		t.Fatal("expected one refresh file")
	}
	stat, err := os.Stat(files[0])
	if err != nil || runtime.GOOS != "windows" && stat.Mode().Perm() != 0600 {
		t.Fatal("unexpected cache permissions")
	}
}

func TestBrowserDenied(t *testing.T) {
	_, err := browserLogin(t.Context(), oauth2.Config{Endpoint: google.Endpoint}, func(raw string) error {
		u, err := url.Parse(raw)
		if err != nil {
			return err
		}
		resp, err := http.Get(u.Query().Get("redirect_uri") + "?error=access_denied&state=" + u.Query().Get("state"))
		if err != nil {
			return err
		}
		resp.Body.Close()
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "declined") {
		t.Fatalf("expected denial, got %v", err)
	}
}

func TestDotenvAuth(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GSC_ENV_FILE", "")
	if a, err := dotenvAuth(dir); err != nil || a != nil {
		t.Fatal("missing optional file should allow ADC")
	}
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte("client_id='sample'\nclient_secret=\"example\"\nGSC_UNRELATED_TEST=value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := dotenvAuth(dir)
	if err != nil || a == nil || a.id != "sample" || a.secret != "example" || a.open == nil {
		t.Fatal("failed to configure browser OAuth")
	}
	if os.Getenv("GSC_UNRELATED_TEST") != "" {
		t.Fatal("unrelated settings leaked into process environment")
	}
	t.Setenv("GSC_ENV_FILE", path)
	if a, err := dotenvAuth(t.TempDir()); err != nil || a == nil {
		t.Fatal("explicit file was ignored")
	}
	for _, bad := range []string{"client_id=sample", "client_secret=private", "invalid!private=value"} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := dotenvAuth(dir); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatal("invalid file must fail without exposing contents")
		}
	}
}
