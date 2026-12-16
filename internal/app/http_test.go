package app

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLocalKeySurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env.local.key")
	key, err := localKey(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(key)
	if err != nil || len(raw) != 32 {
		t.Fatal("invalid local key")
	}
	next, err := localKey(path)
	if err != nil || next != key {
		t.Fatal("key changed on restart")
	}
	info, err := os.Stat(path)
	if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatal("unexpected key permissions")
	}
}

func TestConfiguredHosts(t *testing.T) {
	block, _ := aes.NewCipher(make([]byte, 32))
	vault, _ := cipher.NewGCMWithRandomNonce(block)
	handler := hostHandler("https://primary.example", "primary.example", "custom.example", oauth2.Config{ClientID: "test", ClientSecret: "test", Endpoint: google.Endpoint}, vault)
	for _, host := range []string{"primary.example", "custom.example"} {
		origin := "https://" + host
		for _, path := range []string{"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server", "/oauth/login"} {
			req := httptest.NewRequest("GET", origin+path, nil)
			req.Header.Set("X-Forwarded-Host", "untrusted.example")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if path == "/oauth/login" {
				loc, err := w.Result().Location()
				if err != nil || loc.Query().Get("redirect_uri") != origin+"/oauth/callback" {
					t.Fatal("incorrect callback", host)
				}
			} else if !strings.Contains(w.Body.String(), origin) || strings.Contains(w.Body.String(), "untrusted.example") {
				t.Fatal("incorrect discovery", host)
			}
		}
	}
}
