package desktop

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"time"

	"golang.org/x/oauth2"
)

func browserLogin(ctx context.Context, cfg oauth2.Config, open func(string) error) (*oauth2.Token, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	cfg.RedirectURL = "http://" + ln.Addr().String() + "/callback"
	state := rand.Text()
	verifier := oauth2.GenerateVerifier()
	codes := make(chan string, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Host != ln.Addr().String() || q.Get("state") != state {
			http.Error(w, "Invalid sign-in request", http.StatusBadRequest)
			return
		}
		code := q.Get("code")
		if q.Get("error") != "" || code == "" {
			http.Error(w, "Sign-in cancelled. Return to your MCP client.", http.StatusForbidden)
			code = ""
		} else {
			fmt.Fprintln(w, "Google response received. You can close this tab and return to your MCP client.")
		}
		select {
		case codes <- code:
		default:
		}
	})
	server := http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(ln) }()
	defer server.Close()
	url := cfg.AuthCodeURL(state, oauth2.AccessTypeOffline, oauth2.SetAuthURLParam("prompt", "consent"), oauth2.S256ChallengeOption(verifier))
	if err := open(url); err != nil {
		return nil, errors.New("could not open a local browser for Google sign-in. Use Application Default Credentials on headless machines")
	}
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("Google sign-in interrupted: %w", ctx.Err())
	case err := <-stopped:
		return nil, err
	case code := <-codes:
		if code == "" {
			return nil, errors.New("Google sign-in declined, retry the tool to sign in")
		}
		tok, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(verifier))
		if err != nil {
			return nil, errors.New("Google code exchange failed, check the Desktop OAuth client and retry")
		}
		return tok, nil
	}
}

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
