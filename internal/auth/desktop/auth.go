package desktop

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/joho/godotenv"
	"github.com/razeevascx/gsc-mcp/internal/gsc"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// ClientProvider selects local OAuth or Application Default Credentials.
func ClientProvider(root context.Context) func(context.Context) (*http.Client, error) {
	path := os.Getenv("GSC_OAUTH_CLIENT_FILE")
	if path != "" {
		return (&desktopAuth{path: path, open: openBrowser}).client
	}
	if os.Getenv("GOOGLE_APPLICATION_CREDENTIALS") == "" {
		executable, err := os.Executable()
		if err != nil {
			return func(context.Context) (*http.Client, error) { return nil, err }
		}
		auth, err := dotenvAuth(filepath.Dir(executable))
		if err != nil {
			return func(context.Context) (*http.Client, error) { return nil, err }
		}
		if auth != nil {
			return auth.client
		}
	}
	adc := sync.OnceValues(func() (*http.Client, error) {
		c, err := google.DefaultClient(root, gsc.Scope)
		if err != nil {
			return nil, errors.New("configure client_id and client_secret in .env beside gsc-mcp, GSC_OAUTH_CLIENT_FILE or Application Default Credentials, then restart")
		}
		c.Timeout = 45 * time.Second
		return c, nil
	})
	return func(context.Context) (*http.Client, error) { return adc() }
}

// Read only the OAuth pair. Never load a client project's working-directory
// .env into the server environment or pass its secrets to the browser process.
func dotenvAuth(dir string) (*desktopAuth, error) {
	path := os.Getenv("GSC_ENV_FILE")
	optional := path == ""
	if optional {
		path = filepath.Join(dir, ".env")
	}
	vars, err := godotenv.Read(path)
	if optional && errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		// Parser errors may include the text of the offending line.
		return nil, errors.New("cannot read or parse gsc-mcp .env, check the file path, permissions and KEY=value syntax")
	}
	id, secret := vars["client_id"], vars["client_secret"]
	if id == "" || secret == "" {
		return nil, errors.New("gsc-mcp .env requires both client_id and client_secret from a Google Desktop OAuth client")
	}
	return &desktopAuth{id: id, secret: secret, open: openBrowser}, nil
}

type desktopAuth struct {
	path       string
	id, secret string
	open       func(string) error
	mu         sync.Mutex
	token      *oauth2.Token
}

func (a *desktopAuth) client(ctx context.Context) (*http.Client, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !a.token.Valid() {
		tok, err := a.authorize(ctx)
		if err != nil {
			return nil, err
		}
		a.token = tok
	}
	c := oauth2.NewClient(ctx, oauth2.StaticTokenSource(a.token))
	c.Timeout = 45 * time.Second
	return c, nil
}

func (a *desktopAuth) authorize(ctx context.Context) (*oauth2.Token, error) {
	id, secret := a.id, a.secret
	if a.path != "" {
		data, err := os.ReadFile(a.path)
		if err != nil {
			return nil, fmt.Errorf("read GSC_OAUTH_CLIENT_FILE: %w", err)
		}
		var file struct {
			Installed struct {
				ID     string `json:"client_id"`
				Secret string `json:"client_secret"`
			}
		}
		if json.Unmarshal(data, &file) != nil || file.Installed.ID == "" || file.Installed.Secret == "" {
			return nil, errors.New("GSC_OAUTH_CLIENT_FILE must contain a Google Desktop app OAuth client JSON download")
		}
		id, secret = file.Installed.ID, file.Installed.Secret
	}
	cfg := oauth2.Config{ClientID: id, ClientSecret: secret, Endpoint: google.Endpoint, Scopes: []string{gsc.Scope}}
	dir, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	cache := filepath.Join(dir, "gsc-mcp", fmt.Sprintf("%x.refresh", sha256.Sum256([]byte(cfg.ClientID))))
	return a.login(ctx, cfg, cache)
}

func (a *desktopAuth) login(ctx context.Context, cfg oauth2.Config, cache string) (*oauth2.Token, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	saved, err := os.ReadFile(cache)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var tok *oauth2.Token
	if len(saved) > 0 {
		tok, err = cfg.TokenSource(ctx, &oauth2.Token{RefreshToken: string(saved)}).Token()
		var failure *oauth2.RetrieveError
		if err != nil && (!errors.As(err, &failure) || failure.ErrorCode != "invalid_grant") {
			return nil, errors.New("Google token refresh failed, check connectivity and OAuth client configuration")
		}
	}
	if tok == nil {
		tok, err = browserLogin(ctx, cfg, a.open)
		if err != nil {
			return nil, err
		}
	}
	if tok.RefreshToken == "" {
		return nil, errors.New("Google did not grant offline access. Revoke the app's Google account access and retry")
	}
	if tok.RefreshToken != string(saved) {
		if err := saveRefresh(cache, tok.RefreshToken); err != nil {
			return nil, fmt.Errorf("save Google credentials: %w", err)
		}
	}
	return tok, nil
}

func saveRefresh(path, value string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".refresh-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(value)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
