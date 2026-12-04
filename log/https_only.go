package log

import (
	"net/http"
	"net/url"

	"github.com/Laisky/errors/v2"
)

// httpsOnlyHTTPClient validates the configured endpoint before delivery and
// disables redirects without taking ownership of the caller's client.
func httpsOnlyHTTPClient(client *http.Client, endpoint string) (*http.Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.Hostname() == "" || u.User != nil {
		// Never expose the raw endpoint or the parser error, which may contain credentials.
		return nil, errors.New("log delivery endpoint must be an absolute HTTPS URL without user information")
	}
	var selected http.Client
	if client != nil {
		selected = *client
	}
	selected.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		// Let the existing non-200 response handling close the response body.
		return http.ErrUseLastResponse
	}
	return &selected, nil
}
