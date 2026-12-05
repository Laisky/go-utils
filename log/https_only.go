package log

import (
	"net/http"
	"net/url"
	"strconv"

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
	if port := u.Port(); port != "" {
		// URL parsing only checks port syntax; a TCP port must fit in 16 bits.
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return nil, errors.New("log delivery endpoint port must be in the range 0-65535")
		}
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
