package oauth

import (
	"crypto/rand"
	_ "embed"
	"html/template"
	"net/http"
	"net/url"
	"time"

	"github.com/razeevascx/gsc-mcp/internal/gsc"
	"golang.org/x/oauth2"
)

const consentCookie = "__Host-gsc-consent"

//go:embed templates/consent.html
var consentHTML string

var consentPage = template.Must(template.New("consent").Parse(consentHTML))

// Ask on every connection. A pending request is not permission to start Google OAuth.
func (h Server) askConsent(w http.ResponseWriter, g grant) {
	g.Nonce = rand.Text()
	cookie := flowCookie(h.pack("pending", g, 10*time.Minute), 600)
	if len(cookie.Value) > 3800 {
		invalid(w, "invalid_request")
		return
	}
	cookie.Name = consentCookie
	http.SetCookie(w, cookie)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	consentPage.Execute(w, fields{"Scope": gsc.Scope, "Redirect": g.Redirect, "Nonce": g.Nonce})
}

func (h Server) consent(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	cookie, err := r.Cookie(consentCookie)
	var flow grant
	if err != nil || r.Header.Get("Origin") != h.origin || !h.unpack("pending", cookie.Value, &flow) || r.ParseForm() != nil || flow.Nonce == "" || flow.Nonce != r.PostForm.Get("csrf") {
		invalid(w, "invalid_request")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: consentCookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	if r.PostForm.Get("decision") != "allow" {
		http.Redirect(w, r, flow.Redirect+"?"+url.Values{"error": {"access_denied"}, "iss": {h.origin}, "state": {flow.State}}.Encode(), 303)
		return
	}
	flow.Nonce = ""
	flow.Verifier = oauth2.GenerateVerifier()
	state := rand.Text()
	http.SetCookie(w, flowCookie(state+".v1."+h.pack("flow", flow, 10*time.Minute), 600))
	http.Redirect(w, r, h.cfg.AuthCodeURL(state, oauth2.AccessTypeOffline, oauth2.SetAuthURLParam("prompt", "consent"), oauth2.S256ChallengeOption(flow.Verifier)), 303)
}
