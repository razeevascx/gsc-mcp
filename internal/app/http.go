package app

import (
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"net/http"
	"os"
	"time"

	"github.com/razeevascx/gsc-mcp/internal/auth/oauth"
	"github.com/razeevascx/gsc-mcp/internal/gsc"
	"github.com/razeevascx/gsc-mcp/internal/transport"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

func serveHTTP() error {
	host := cmp.Or(os.Getenv("GSC_HOST"), os.Getenv("VERCEL_PROJECT_PRODUCTION_URL"), os.Getenv("VERCEL_URL"))
	origin := "https://" + host
	cfg := oauth2.Config{
		ClientID: os.Getenv("client_id"), ClientSecret: os.Getenv("client_secret"),
		Endpoint: google.Endpoint, RedirectURL: origin + "/oauth/callback", Scopes: []string{gsc.Scope},
	}
	var vault cipher.AEAD
	key, err := hex.DecodeString(os.Getenv("GSC_TOKEN_KEY"))
	if err == nil && len(key) == 32 {
		block, _ := aes.NewCipher(key)
		vault, err = cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return err
		}
	}
	srv := http.Server{Addr: ":" + cmp.Or(os.Getenv("PORT"), "3000"), Handler: oauth.New(origin, cfg, vault).Handler(transport.ServeMCP), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second}
	return srv.ListenAndServe()
}
