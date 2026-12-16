package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"golang.org/x/oauth2"
	"html/template"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"time"
)

var chatDocument = regexp.MustCompile(`^https://chatgpt\.com/oauth/([a-zA-Z0-9_-]{1,128}/)?client\.json$`)

func (h hosted) registered(ctx context.Context, id, redirect string) bool {
	if !chatRedirect.MatchString(redirect) {
		return false
	}
	var client grant
	if !chatDocument.MatchString(id) {
		return h.unpack("client", id, &client) && client.Redirect == redirect
	}
	// Only fetch the exact ChatGPT HTTPS paths, without redirects or cookies.
	req, err := http.NewRequestWithContext(ctx, "GET", id, nil)
	if err != nil {
		return false
	}
	c := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != 200 || typ != "application/json" && typ != "application/client-id-metadata+json" {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32769))
	return err == nil && validDocument(data, id, redirect)
}

func validDocument(data []byte, id, redirect string) bool {
	var d struct {
		ID        string   `json:"client_id"`
		Redirects []string `json:"redirect_uris"`
		Methods   []string `json:"token_endpoint_auth_methods_supported"`
		Method    string   `json:"token_endpoint_auth_method"`
	}
	if len(data) > 32768 || json.Unmarshal(data, &d) != nil || d.ID != id || !slices.Contains(d.Redirects, redirect) {
		return false
	}
	if len(d.Methods) > 0 {
		return slices.Contains(d.Methods, "none")
	}
	return d.Method == "none"
}

const consentCookie = "__Host-gsc-consent"

var consentPage = template.Must(template.New("consent").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connect ChatGPT to Google Search Console</title>
<main><h1>Allow ChatGPT to access Google Search Console?</h1>
<p>ChatGPT will be able to read search analytics and indexed URLs, add and remove properties, and submit or remove sitemaps for the Google account you select.</p>
<p>Google permission <code>{{.Scope}}</code> includes offline access.</p>
<p>After sign-in, your browser will return to <code>{{.Redirect}}</code>.</p>
<form method="post" action="/oauth/consent"><input type="hidden" name="csrf" value="{{.Nonce}}">
<button name="decision" value="allow">Continue to Google</button>
<button name="decision" value="deny">Cancel</button></form></main></html>`))

// Ask on every connection. A pending request is not permission to start Google OAuth.
func (h hosted) askConsent(w http.ResponseWriter, g grant) {
	g.Nonce = rand.Text()
	cookie := flowCookie(h.pack("pending", g, 10*time.Minute), 600)
	if len(cookie.Value) > 3800 {
		invalid(w, "invalid_request")
		return
	}
	cookie.Name = consentCookie
	http.SetCookie(w, cookie)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	consentPage.Execute(w, fields{"Scope": scope, "Redirect": g.Redirect, "Nonce": g.Nonce})
}

func (h hosted) consent(w http.ResponseWriter, r *http.Request) {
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
