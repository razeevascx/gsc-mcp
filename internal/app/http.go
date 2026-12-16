package app

import (
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/joho/godotenv"
	"github.com/razeevascx/gsc-mcp/internal/auth/oauth"
	"github.com/razeevascx/gsc-mcp/internal/gsc"
	"github.com/razeevascx/gsc-mcp/internal/transport"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

func serveHTTP() error {
	host := cmp.Or(os.Getenv("GSC_HOST"), os.Getenv("VERCEL_PROJECT_PRODUCTION_URL"), os.Getenv("VERCEL_URL"))
	origin := "https://" + host
	port := cmp.Or(os.Getenv("PORT"), "3000")
	addr := ":" + port
	id, secret, keyHex := os.Getenv("client_id"), os.Getenv("client_secret"), os.Getenv("GSC_TOKEN_KEY")
	if os.Getenv("VERCEL") != "1" && host == "" {
		path := os.Getenv("GSC_ENV_FILE")
		if path == "" {
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			path = filepath.Join(filepath.Dir(exe), ".env")
		}
		if id == "" && secret == "" {
			values, err := godotenv.Read(path)
			if err != nil {
				return errors.New("cannot load local OAuth credentials from .env")
			}
			id, secret = values["client_id"], values["client_secret"]
		}
		if keyHex == "" {
			var err error
			keyHex, err = localKey(filepath.Join(filepath.Dir(path), ".env.local.key"))
			if err != nil {
				return err
			}
		}
		addr = "127.0.0.1:" + port
		origin = "http://localhost:" + port
	}
	cfg := oauth2.Config{
		ClientID: id, ClientSecret: secret,
		Endpoint: google.Endpoint, Scopes: []string{gsc.Scope},
	}
	var vault cipher.AEAD
	key, err := hex.DecodeString(keyHex)
	if err == nil && len(key) == 32 {
		block, _ := aes.NewCipher(key)
		vault, err = cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return err
		}
	}
	srv := http.Server{Addr: addr, Handler: hostHandler(origin, host, os.Getenv("GSC_HOST_ALIASES"), cfg, vault), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second}
	return srv.ListenAndServe()
}

func localKey(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		return strings.TrimSpace(string(raw)), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	key := make([]byte, 32)
	rand.Read(key)
	encoded := hex.EncodeToString(key)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(encoded)
	return encoded, errors.Join(err, f.Close())
}

// Each configured host gets its own issuer, callback and token audience.
// Never construct OAuth URLs from an untrusted request header.
func hostHandler(origin, host, aliases string, cfg oauth2.Config, vault cipher.AEAD) http.Handler {
	build := func(origin, host string) http.Handler {
		c := cfg
		c.RedirectURL = origin + "/oauth/callback"
		return oauth.New(origin, c, vault).Handler(transport.HTTP{PublicHost: host}.ServeMCP)
	}
	primary := build(origin, host)
	if host == "" || aliases == "" {
		return primary
	}
	hosts := map[string]http.Handler{}
	for _, alias := range strings.Split(aliases, ",") {
		alias = strings.ToLower(strings.TrimSpace(alias))
		if alias != "" && alias != host {
			hosts[alias] = build("https://"+alias, alias)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handler, ok := hosts[strings.ToLower(r.Host)]; ok {
			handler.ServeHTTP(w, r)
			return
		}
		primary.ServeHTTP(w, r)
	})
}
