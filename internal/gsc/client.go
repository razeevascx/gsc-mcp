package gsc

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

const Scope = "https://www.googleapis.com/auth/webmasters"
const sitesURL = "https://www.googleapis.com/webmasters/v3/sites"
const inspectionURL = "https://searchconsole.googleapis.com/v1/urlInspection/index:inspect"

type result = map[string]any

func New(provider func(context.Context) (*http.Client, error)) Client {
	return Client{client: provider}
}

type Client struct {
	client func(context.Context) (*http.Client, error)
}

func (g Client) request(ctx context.Context, method, endpoint string, body any) (result, error) {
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
