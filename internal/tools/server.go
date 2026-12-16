package tools

import (
	"context"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/razeevascx/gsc-mcp/internal/gsc"
)

// NewServer registers Search Console tools using a lazy, request-aware HTTP client.
func NewServer(client func(context.Context) (*http.Client, error)) *mcp.Server {
	g := gsc.New(client)
	s := mcp.NewServer(&mcp.Implementation{Name: "gsc-mcp", Version: "0.2.0"}, nil)
	register(s, read, "list_sites", "List accessible Search Console properties and permission levels. Use the returned siteUrl exactly in other tools.", g.ListSites)
	register(s, read, "get_site", "Get the permission level for a Search Console property.", g.SiteRequest("GET"))
	register(s, read, "list_sitemaps", "List submitted sitemaps, optionally within a sitemap index.", g.ListSitemaps)
	register(s, read, "get_sitemap", "Get crawl status, errors and content counts for a sitemap.", g.SitemapRequest("GET"))
	register(s, read, "query_search_analytics", "Get clicks, impressions, CTR and average position. Row keys follow dimensions in order. Google returns top rows and may omit data.", g.Query)
	register(s, read, "inspect_url", "Inspect Google's indexed version of a URL, including coverage, canonical URLs and rich results. This does not run a live test.", g.Inspect)
	register(s, write, "add_site", "Add a property to the current account. Ownership verification is separate.", g.SiteRequest("PUT"))
	register(s, remove, "delete_site", "Remove the property from the current Search Console account.", g.SiteRequest("DELETE"))
	register(s, write, "submit_sitemap", "Submit or resubmit an absolute sitemap URL for this property.", g.SitemapRequest("PUT"))
	register(s, remove, "delete_sitemap", "Remove a sitemap submission from Search Console. The hosted file remains.", g.SitemapRequest("DELETE"))
	return s
}

type result = map[string]any

type operation int

const (
	read operation = iota
	write
	remove
)

func register[T any](s *mcp.Server, op operation, name, description string, run func(context.Context, T) (result, error)) {
	destructive := op == remove
	mcp.AddTool(s, &mcp.Tool{Name: name, Description: description, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: op == read, DestructiveHint: &destructive}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in T) (*mcp.CallToolResult, result, error) {
			out, err := run(ctx, in)
			return nil, out, err
		})
}
