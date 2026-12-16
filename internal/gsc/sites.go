package gsc

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

type property struct {
	SiteURL string `json:"siteUrl" jsonschema:"Exact Search Console property such as sc-domain:example.com or https://example.com/"`
}

func webURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != "" && u.User == nil
}

func (p property) validate() error {
	domain, ok := strings.CutPrefix(p.SiteURL, "sc-domain:")
	if ok && domain != "" && !strings.ContainsAny(domain, " /?#") {
		return nil
	}
	if webURL(p.SiteURL) {
		return nil
	}
	return errors.New("siteUrl must be sc-domain:example.com or an absolute HTTP(S) property URL")
}

func (p property) endpoint() string { return sitesURL + "/" + url.PathEscape(p.SiteURL) }

func (g Client) ListSites(ctx context.Context, _ struct{}) (result, error) {
	return g.request(ctx, http.MethodGet, sitesURL, nil)
}

func (g Client) SiteRequest(method string) func(context.Context, property) (result, error) {
	return func(ctx context.Context, p property) (result, error) {
		if err := p.validate(); err != nil {
			return nil, err
		}
		return g.request(ctx, method, p.endpoint(), nil)
	}
}
