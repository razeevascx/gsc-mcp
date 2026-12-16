package oauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

const cookieName = "__Host-gsc"

func flowCookie(value string, age int) *http.Cookie {
	return &http.Cookie{Name: cookieName, Value: value, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, Path: "/", MaxAge: age}
}

func (h Server) login(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Host, strings.TrimPrefix(strings.TrimPrefix(h.origin, "https://"), "http://")) {
		http.Redirect(w, r, h.origin+"/oauth/login", 302)
		return
	}
	state, verifier := rand.Text(), oauth2.GenerateVerifier()
	http.SetCookie(w, flowCookie(state+"."+verifier, 600))
	http.Redirect(w, r, h.cfg.AuthCodeURL(state, oauth2.AccessTypeOffline, oauth2.SetAuthURLParam("prompt", "consent"), oauth2.S256ChallengeOption(verifier)), 302)
}

func (h Server) callback(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		http.Error(w, "Restart sign-in at /oauth/login", 400)
		return
	}
	state, verifier, ok := strings.Cut(cookie.Value, ".")
	q := r.URL.Query()
	if !ok || state == "" || state != q.Get("state") || verifier == "" {
		http.Error(w, "Sign-in cancelled or invalid. Retry at /oauth/login", 400)
		return
	}
	http.SetCookie(w, flowCookie("", -1))
	if flow, found := strings.CutPrefix(verifier, "v1."); found {
		h.finishConnector(w, r, flow)
		return
	}
	if q.Get("code") == "" {
		invalid(w, "access_denied")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	t, err := h.cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(verifier))
	if err != nil || t.RefreshToken == "" {
		http.Error(w, "Google sign-in failed. Check the Web client and grant offline access.", 502)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "Use %s/mcp with this private bearer token. Keep it out of chat and source control. Revoke access in your Google account to invalidate it.\n\n%s\n", h.origin, h.seal(t.RefreshToken))
}

// Random-nonce GCM includes the nonce in the ciphertext. Bind tokens to this deployment's OAuth client.
func (h Server) seal(refresh string) string {
	return base64.RawURLEncoding.EncodeToString(h.vault.Seal(nil, nil, []byte(refresh), []byte(h.cfg.ClientID)))
}
