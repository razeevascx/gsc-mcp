package oauth

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"
)

const codexClient = "https://chatgpt.com/oauth/codex/client.json"

var codexCallback = regexp.MustCompile(`^http://(127\.0\.0\.1|localhost):([1-9][0-9]{0,4})/callback$`)

var chatDocument = regexp.MustCompile(`^https://chatgpt\.com/oauth/([a-zA-Z0-9_-]{1,128}/)?client\.json$`)

func (h Server) registered(ctx context.Context, id, redirect string) bool {
	// Native apps choose a fresh loopback port for each login. Compare the
	// portless callback with CIMD, but keep the exact URI in the PKCE grant.
	if id == codexClient {
		parts := codexCallback.FindStringSubmatch(redirect)
		if parts == nil {
			return false
		}
		port, _ := strconv.Atoi(parts[2])
		if port > 65535 {
			return false
		}
		redirect = "http://" + parts[1] + "/callback"
	} else if !chatRedirect.MatchString(redirect) {
		return false
	}

	if !chatDocument.MatchString(id) {
		return false
	}
	// Only fetch the exact ChatGPT HTTPS paths, without redirects or cookies.
	req, err := http.NewRequestWithContext(ctx, "GET", id, nil)
	if err != nil {
		return false
	}
	c := http.Client{Transport: h.metadataTransport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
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
