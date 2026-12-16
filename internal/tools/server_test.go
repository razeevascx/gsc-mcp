package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/razeevascx/gsc-mcp/internal/testutil"
)

const sitesURL = "https://www.googleapis.com/webmasters/v3/sites"
const inspectionURL = "https://searchconsole.googleapis.com/v1/urlInspection/index:inspect"

func connect(t *testing.T, tr testutil.Transport) *mcp.ClientSession {
	t.Helper()
	a, b := mcp.NewInMemoryTransports()
	s := NewServer(func(context.Context) (*http.Client, error) { return &http.Client{Transport: tr}, nil })
	server, err := s.Connect(t.Context(), a, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), b, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

func TestTools(t *testing.T) {
	const site = sitesURL + "/https:%2F%2Fexample.com%2F"
	const prop = `{"siteUrl":"https://example.com/"}`
	const inspect = `{"siteUrl":"sc-domain:example.com","inspectionUrl":"https://example.com/a","languageCode":"en-US"}`
	cases := []struct{ name, args, endpoint, body string }{
		{"list_sites", "{}", sitesURL, ""},
		{"get_site", prop, site, ""},
		{"add_site", prop, site, "PUT"},
		{"delete_site", prop, site, "DELETE"},
		{"submit_sitemap", `{"siteUrl":"https://example.com/","sitemapUrl":"https://example.com/a.xml"}`, site + "/sitemaps/https:%2F%2Fexample.com%2Fa.xml", "PUT"},
		{"delete_sitemap", `{"siteUrl":"https://example.com/","sitemapUrl":"https://example.com/a.xml"}`, site + "/sitemaps/https:%2F%2Fexample.com%2Fa.xml", "DELETE"},
		{"list_sitemaps", `{"siteUrl":"https://example.com/","sitemapIndex":"https://example.com/index.xml"}`, site + "/sitemaps?sitemapIndex=https%3A%2F%2Fexample.com%2Findex.xml", ""},
		{"get_sitemap", `{"siteUrl":"https://example.com/","sitemapUrl":"https://example.com/a.xml"}`, site + "/sitemaps/https:%2F%2Fexample.com%2Fa.xml", ""},
		{"inspect_url", inspect, inspectionURL, inspect},
		{"query_search_analytics", `{"siteUrl":"https://example.com/","startDate":"2026-01-01","endDate":"2026-01-31","dimensions":["query"],"filters":[{"dimension":"country","expression":"usa"}],"startRow":200}`, site + "/searchAnalytics/query", `{"startDate":"2026-01-01","endDate":"2026-01-31","dimensions":["query"],"dimensionFilterGroups":[{"filters":[{"dimension":"country","expression":"usa"}]}],"rowLimit":100,"startRow":200}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			session := connect(t, func(r *http.Request) (*http.Response, error) {
				method := "GET"
				if tc.body == "PUT" || tc.body == "DELETE" {
					method = tc.body
				} else if tc.body != "" {
					method = "POST"
					var got, want result
					if json.NewDecoder(r.Body).Decode(&got) != nil || json.Unmarshal([]byte(tc.body), &want) != nil || !reflect.DeepEqual(got, want) {
						t.Errorf("got body %v, want %s", got, tc.body)
					}
				}
				if r.Method != method || r.URL.String() != tc.endpoint {
					t.Errorf("got %s %s, want %s %s", r.Method, r.URL, method, tc.endpoint)
				}
				if method == "PUT" || method == "DELETE" {
					return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
			})
			list, err := session.ListTools(t.Context(), nil)
			if err != nil || len(list.Tools) != len(cases) {
				t.Fatalf("tools: %v, %v", list, err)
			}
			for _, tool := range list.Tools {
				if tool.Name != tc.name {
					continue
				}
				ann := tool.Annotations
				if ann == nil || ann.ReadOnlyHint != (tc.body != "PUT" && tc.body != "DELETE") || ann.DestructiveHint == nil || *ann.DestructiveHint != (tc.body == "DELETE") {
					t.Fatalf("unexpected annotations %+v", ann)
				}
			}
			res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tc.name, Arguments: json.RawMessage(tc.args)})
			if err != nil || res.IsError || !reflect.DeepEqual(res.StructuredContent, map[string]any{"ok": true}) {
				t.Fatalf("result: %+v, %v", res, err)
			}
		})
	}
}

func TestToolErrors(t *testing.T) {
	session := connect(t, func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != sitesURL {
			t.Errorf("invalid input reached Google: %s", r.URL)
		}
		return &http.Response{StatusCode: 403, Body: io.NopCloser(strings.NewReader(`{"error":{"message":"Permission denied"}}`))}, nil
	})
	for _, tc := range []struct{ name, args, msg string }{
		{"list_sites", "{}", "Permission denied"},
		{"get_site", `{"siteUrl":".."}`, "siteUrl"},
		{"inspect_url", `{"siteUrl":"sc-domain:example.com","inspectionUrl":"/a"}`, "inspectionUrl"},
		{"query_search_analytics", `{"siteUrl":"sc-domain:example.com","startDate":"2026-02-01","endDate":"2026-01-31"}`, "startDate"},
		{"query_search_analytics", `{"siteUrl":"sc-domain:example.com","startDate":"2026-01-01","endDate":"2026-01-31","rowLimit":25001}`, "rowLimit"},
	} {
		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tc.name, Arguments: json.RawMessage(tc.args)})
		if err != nil || !res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, tc.msg) {
			t.Fatalf("%s: %+v, %v", tc.name, res, err)
		}
	}
}
