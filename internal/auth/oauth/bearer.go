package oauth

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

func (h Server) authorizeMCP(w http.ResponseWriter, r *http.Request, next AuthorizedHandler) {
	serve := func(refresh string) {
		ctx, cancel := context.WithTimeout(r.Context(), 70*time.Second)
		defer cancel()
		next(w, r.WithContext(ctx), h.cfg.TokenSource(ctx, &oauth2.Token{RefreshToken: refresh}))
	}
	scheme, value, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if strings.EqualFold(scheme, "Bearer") && err == nil && len(raw) > h.vault.Overhead() {
		var g grant
		if h.unpack("access", value, &g) {
			serve(g.Refresh)
			return
		}
		refresh, err := h.vault.Open(nil, nil, raw, []byte(h.cfg.ClientID))
		if err == nil {
			serve(string(refresh))
			return
		}
	}
	w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+h.origin+`/.well-known/oauth-protected-resource/mcp", scope="gsc"`)
	http.Error(w, "Sign in at /oauth/login and provide the bearer token", 401)
}
