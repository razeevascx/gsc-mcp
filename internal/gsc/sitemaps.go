package gsc

import (
	"context"
	"errors"
	"net/http"
	"net/url"
)

type sitemapList struct {
	property
	Index string `json:"sitemapIndex,omitempty" jsonschema:"Full URL of a sitemap index to expand"`
}

func (g Client) ListSitemaps(ctx context.Context, in sitemapList) (result, error) {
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

func (g Client) SitemapRequest(method string) func(context.Context, sitemap) (result, error) {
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
