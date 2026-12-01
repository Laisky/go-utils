package log

import (
	"io"
	"net/http"

	"github.com/Laisky/graphql"
)

// maxAlertResponseBytes is how much of each response alert delivery reads, after
// any decompression by the transport. The rest is ignored. Without a limit, a
// faulty or hostile endpoint could use up memory and delay Close for a long time.
const maxAlertResponseBytes = 1 << 20

// graphqlClient returns a client for one delivery that uses the configured HTTP
// client, but reads at most maxAlertResponseBytes of each response. It changes
// only a shallow copy. Copying again for each delivery also keeps applying
// changes that the caller makes to its client between deliveries.
func (a *Alert) graphqlClient() *graphql.Client {
	client := *a.client
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	client.Transport = truncatingTransport{base: base}
	return graphql.NewClient(a.pushAPI, &client)
}

// truncatingTransport truncates the response bodies of another transport and
// otherwise leaves its requests, responses and errors unchanged. It must also
// forward each optional method that net/http looks for during a request, because
// net/http sees only the outermost transport.
type truncatingTransport struct {
	// base sends the requests. It must not be nil.
	base http.RoundTripper
}

// RoundTrip sends r with the base transport. It returns a copy of the response,
// because a custom transport may keep using its own.
func (t truncatingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(r)
	if err != nil || resp == nil || resp.Body == nil {
		return resp, err //nolint:wrapcheck // net/http checks the concrete types of transport errors
	}
	truncated := *resp
	truncated.Body = truncatedBody{
		Reader: io.LimitReader(resp.Body, maxAlertResponseBytes),
		Closer: resp.Body,
	}
	return &truncated, nil
}

// CancelRequest forwards the cancellation of r to the base transport, if that has
// this deprecated method. net/http calls it when Client.Timeout expires, and it is
// the only way to stop a transport that ignores request contexts.
func (t truncatingTransport) CancelRequest(r *http.Request) {
	if base, ok := t.base.(interface{ CancelRequest(*http.Request) }); ok {
		base.CancelRequest(r)
	}
}

// truncatedBody reads the start of a response body, but closes all of it.
type truncatedBody struct {
	io.Reader
	io.Closer
}
