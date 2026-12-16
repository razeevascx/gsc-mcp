package gsc

import (
	"context"
	"errors"
	"net/http"
)

type inspection struct {
	property
	URL      string `json:"inspectionUrl" jsonschema:"Absolute page URL under this property"`
	Language string `json:"languageCode,omitempty" jsonschema:"BCP 47 language code such as en-US"`
}

func (g Client) Inspect(ctx context.Context, in inspection) (result, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	if !webURL(in.URL) {
		return nil, errors.New("inspectionUrl must be an absolute HTTP(S) URL")
	}
	return g.request(ctx, http.MethodPost, inspectionURL, in)
}
