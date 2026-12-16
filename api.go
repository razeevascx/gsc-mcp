package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const sitesURL = "https://www.googleapis.com/webmasters/v3/sites"
const inspectionURL = "https://searchconsole.googleapis.com/v1/urlInspection/index:inspect"

type api struct {
	client func(context.Context) (*http.Client, error)
}

func (g api) request(ctx context.Context, method, endpoint string, body any) (result, error) {

	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}

		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c, err := g.client(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Search Console request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var problem struct{ Error struct{ Message string } }
		json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&problem)
		return nil, fmt.Errorf("Search Console HTTP %d: %s", resp.StatusCode, cmp.Or(problem.Error.Message, http.StatusText(resp.StatusCode)))
	}
	if method == http.MethodPut || method == http.MethodDelete {
		return result{"ok": true}, nil
	}
	var out result
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode Search Console response: %w", err)
	}
	return out, nil
}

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

func (g api) listSites(ctx context.Context, _ struct{}) (result, error) {
	return g.request(ctx, http.MethodGet, sitesURL, nil)
}

type sitemapList struct {
	property
	Index string `json:"sitemapIndex,omitempty" jsonschema:"Full URL of a sitemap index to expand"`
}

func (g api) listSitemaps(ctx context.Context, in sitemapList) (result, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	endpoint := in.endpoint() + "/sitemaps"
	if in.Index != "" {
		if !webURL(in.Index) {
			return nil, errors.New("sitemapIndex must be an absolute HTTP(S) URL")
		}
		endpoint += "?sitemapIndex=" + url.QueryEscape(in.Index)
	}
	return g.request(ctx, http.MethodGet, endpoint, nil)
}

type sitemap struct {
	property
	URL string `json:"sitemapUrl" jsonschema:"Absolute sitemap URL"`
}

func (g api) siteRequest(method string) func(context.Context, property) (result, error) {
	return func(ctx context.Context, p property) (result, error) {
		if err := p.validate(); err != nil {
			return nil, err
		}
		return g.request(ctx, method, p.endpoint(), nil)
	}
}
func (g api) sitemapRequest(method string) func(context.Context, sitemap) (result, error) {
	return func(ctx context.Context, in sitemap) (result, error) {
		if err := in.validate(); err != nil {
			return nil, err
		}
		if !webURL(in.URL) {
			return nil, errors.New("sitemapUrl must be an absolute HTTP(S) URL")
		}
		return g.request(ctx, method, in.endpoint()+"/sitemaps/"+url.PathEscape(in.URL), nil)
	}
}

type inspection struct {
	property
	URL      string `json:"inspectionUrl" jsonschema:"Absolute page URL under this property"`
	Language string `json:"languageCode,omitempty" jsonschema:"BCP 47 language code such as en-US"`
}

func (g api) inspect(ctx context.Context, in inspection) (result, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	if !webURL(in.URL) {
		return nil, errors.New("inspectionUrl must be an absolute HTTP(S) URL")
	}
	return g.request(ctx, http.MethodPost, inspectionURL, in)
}

type filter struct {
	Dimension  string `json:"dimension" jsonschema:"query, page, country, device or searchAppearance"`
	Operator   string `json:"operator,omitempty" jsonschema:"equals (default), notEquals, contains, notContains, includingRegex or excludingRegex"`
	Expression string `json:"expression" jsonschema:"Value or RE2 pattern to match"`
}
type analytics struct {
	Start       string   `json:"startDate" jsonschema:"Inclusive YYYY-MM-DD in Pacific time"`
	End         string   `json:"endDate" jsonschema:"Inclusive YYYY-MM-DD in Pacific time"`
	Dimensions  []string `json:"dimensions,omitempty" jsonschema:"Group by date, hour, query, page, country, device or searchAppearance. Omit for totals."`
	Type        string   `json:"type,omitempty" jsonschema:"web (default), image, video, news, discover or googleNews"`
	State       string   `json:"dataState,omitempty" jsonschema:"final (default), all or hourly_all"`
	Aggregation string   `json:"aggregationType,omitempty" jsonschema:"auto (default), byPage, byProperty or byNewsShowcasePanel"`
	Limit       int      `json:"rowLimit,omitempty" jsonschema:"1 to 25000, default 100"`
	Offset      int      `json:"startRow,omitempty" jsonschema:"Zero-based pagination offset"`
}
type queryInput struct {
	property
	analytics
	Filters []filter `json:"filters,omitempty" jsonschema:"All filters must match"`
}
type group struct {
	Filters []filter `json:"filters"`
}

func (g api) query(ctx context.Context, in queryInput) (result, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	start, e1 := time.Parse(time.DateOnly, in.Start)
	end, e2 := time.Parse(time.DateOnly, in.End)
	if e1 != nil || e2 != nil || end.Before(start) {
		return nil, errors.New("use YYYY-MM-DD dates with startDate on or before endDate")
	}
	if in.Limit == 0 {
		in.Limit = 100
	}
	if in.Limit < 1 || in.Limit > 25000 || in.Offset < 0 {
		return nil, errors.New("rowLimit must be 1 to 25000 and startRow must be nonnegative")
	}
	body := struct {
		analytics
		Groups []group `json:"dimensionFilterGroups,omitempty"`
	}{analytics: in.analytics}
	if len(in.Filters) > 0 {
		body.Groups = []group{{Filters: in.Filters}}
	}
	return g.request(ctx, http.MethodPost, in.endpoint()+"/searchAnalytics/query", body)
}
