package docker

import (
	"context"
	"errors"
	"net/http"
)

type discoveryResponseKey struct{}

type discoveryResponse struct {
	code    int
	partial bool
}

var errPartialDockerResponse = errors.New("partial content from Docker API")

func (c *Client) observeDiscoveryResponse(ctx context.Context) (context.Context, *discoveryResponse) {
	if c.mode != ModeAuto {
		return ctx, nil
	}
	response := &discoveryResponse{}
	return context.WithValue(ctx, discoveryResponseKey{}, response), response
}

// The SDK accepts HTTP 206 as success and may include raw response text in
// errors. Capture statuses for discovery without consuming the response body.
func observeDockerResponse(response *http.Response) {
	if response.Request == nil {
		return
	}
	observed, ok := response.Request.Context().Value(discoveryResponseKey{}).(*discoveryResponse)
	if ok {
		observed.code = response.StatusCode
		observed.partial = observed.partial || response.StatusCode == http.StatusPartialContent || response.Header.Get("Content-Range") != ""
	}
}

func (r *discoveryResponse) err() error {
	if r != nil && r.partial {
		return errPartialDockerResponse
	}
	return nil
}

func (r *discoveryResponse) status() int {
	if r == nil {
		return 0
	}
	return r.code
}
