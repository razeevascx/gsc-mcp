package gsc

import (
	"context"
	"errors"
	"net/http"
	"time"
)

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

func (g Client) Query(ctx context.Context, in queryInput) (result, error) {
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
