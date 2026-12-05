package log

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestHTTPSOnlyEndpoints verifies endpoint checks without making requests.
func TestHTTPSOnlyEndpoints(t *testing.T) {
	for _, endpoint := range []string{
		"http://localhost", "//example.invalid/path", "ftp://example.invalid/",
		"https:example.invalid", "https:///path", "https://:443/path",
		"https://test-user@test.invalid/", "https://bad host.invalid/", "",
	} {
		a, err := NewAlert(context.Background(), endpoint, WithAlertHTTPSOnly())
		require.Error(t, err)
		require.Nil(t, a)
		require.NotContains(t, err.Error(), "test-user")
		p, err := NewPusherHTTPSOnlySender(nil, endpoint, nil)
		require.Error(t, err)
		require.Nil(t, p)
		require.NotContains(t, err.Error(), "test-user")
	}

	for _, endpoint := range []string{"https://example.invalid/path?mode=test", "https://[::1]:8443"} {
		a, err := NewAlert(context.Background(), endpoint, WithAlertHTTPSOnly())
		require.NoError(t, err)
		t.Cleanup(a.Close)
		require.Equal(t, defaultAlertPusherTimeout, a.client.Timeout)
		p, err := NewPusherHTTPSOnlySender(nil, endpoint, nil)
		require.NoError(t, err)
		require.Zero(t, p.httpcli.Timeout)
	}

	for _, tc := range []struct {
		name, endpoint string
		valid          bool
	}{
		{"above range", "https://example.invalid:65536/logs", false},
		{"above range IPv6", "https://[::1]:65536/logs", false},
		{"overflow", "https://example.invalid:18446744073709551616/logs", false},
		{"maximum", "https://example.invalid:65535/logs", true},
		{"zero port", "https://example.invalid:0/logs", true},
		{"leading zeros", "https://example.invalid:00443/logs", true},
		{"IPv6 default port", "https://[::1]/logs", true},
	} {
		t.Run(tc.name+"/Alert", func(t *testing.T) {
			a, err := NewAlert(t.Context(), tc.endpoint, WithAlertHTTPSOnly())
			if a != nil {
				t.Cleanup(a.Close)
			}
			if tc.valid {
				require.NoError(t, err)
				require.NotNil(t, a)
				return
			}
			require.Error(t, err)
			require.Nil(t, a)
			require.NotContains(t, err.Error(), tc.endpoint)
		})
		t.Run(tc.name+"/Pusher", func(t *testing.T) {
			p, err := NewPusherHTTPSOnlySender(nil, tc.endpoint, nil)
			if tc.valid {
				require.NoError(t, err)
				require.NotNil(t, p)
				return
			}
			require.Error(t, err)
			require.Nil(t, p)
			require.NotContains(t, err.Error(), tc.endpoint)
		})
	}
}

// TestHTTPSOnlyClientPolicy verifies redirect decisions without following a redirect.
func TestHTTPSOnlyClientPolicy(t *testing.T) {
	const endpoint = "https://example.invalid/logs"
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	require.NoError(t, err)
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	calls := 0
	transport := &contractTransport{}
	original := &http.Client{
		Transport: transport,
		Jar:       jar,
		Timeout:   time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			calls++
			return nil
		},
	}
	for _, opts := range [][]AlertOption{
		{WithAlertHTTPSOnly(), WithAlertHTTPClient(original)},
		{WithAlertHTTPClient(original), WithAlertHTTPSOnly()},
	} {
		a, err := NewAlert(context.Background(), endpoint, opts...)
		require.NoError(t, err)
		t.Cleanup(a.Close)
		p, err := NewPusherHTTPSOnlySender(original, endpoint, nil)
		require.NoError(t, err)
		for _, actual := range []*http.Client{a.client, p.httpcli} {
			require.NotSame(t, original, actual)
			require.Same(t, transport, actual.Transport)
			require.Same(t, jar, actual.Jar)
			require.Equal(t, time.Second, actual.Timeout)
			require.ErrorIs(t, actual.CheckRedirect(req, nil), http.ErrUseLastResponse)
		}
	}
	require.Zero(t, calls)
	require.NoError(t, original.CheckRedirect(req, nil))
	require.Equal(t, 1, calls)
}

// TestHTTPSOnlyTrustedDelivery checks successful TLS delivery without changing payloads or headers.
func TestHTTPSOnlyTrustedDelivery(t *testing.T) {
	type observation struct {
		method string
		header string
		body   []byte
		err    error
	}
	received := make(chan observation, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		received <- observation{r.Method, r.Header.Get("X-Test-Header"), body, err}
		_, _ = io.WriteString(w, `{"data":{"TelegramMonitorAlert":{"name":"ok"}}}`)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	headers := map[string]string{"X-Test-Header": "unchanged"}
	p, err := NewPusherHTTPSOnlySender(server.Client(), server.URL, headers)
	require.NoError(t, err)
	headers["X-Test-Header"] = "modified"
	require.NoError(t, p.Send(ctx, []byte("line")))
	seen := <-received
	require.NoError(t, seen.err)
	require.Equal(t, http.MethodPost, seen.method)
	require.Equal(t, "unchanged", seen.header)
	require.Equal(t, "line", string(seen.body))

	a, err := NewAlert(ctx, server.URL, WithAlertHTTPSOnly(), WithAlertHTTPClient(server.Client()),
		WithAlertType("kind"), WithAlertToken("test-value"))
	require.NoError(t, err)
	defer a.Close()
	require.NoError(t, a.Send("message"))
	select {
	case seen = <-received:
		require.NoError(t, seen.err)
		require.Equal(t, http.MethodPost, seen.method)
		var payload struct{ Variables map[string]string }
		require.NoError(t, json.Unmarshal(seen.body, &payload))
		require.Equal(t, map[string]string{"type": "kind", "token": "test-value", "msg": "message"}, payload.Variables)
	case <-ctx.Done():
		t.Fatal("TLS alert not delivered")
	}
}

// TestHTTPSOnlyCancellation verifies caller cancellation with a mock transport.
func TestHTTPSOnlyCancellation(t *testing.T) {
	for _, mode := range []string{"alert", "pusher"} {
		t.Run(mode, func(t *testing.T) {
			started := make(chan struct{})
			finished := make(chan error, 1)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			client := &http.Client{Transport: &contractTransport{roundTrip: func(r *http.Request) (*http.Response, error) {
				close(started)
				<-r.Context().Done()
				finished <- r.Context().Err()
				return nil, r.Context().Err()
			}}}

			const endpoint = "https://example.invalid/logs"
			var done <-chan struct{}
			sent := make(chan error, 1)
			if mode == "alert" {
				a, err := NewAlert(ctx, endpoint, WithAlertHTTPClient(client), WithAlertHTTPSOnly())
				require.NoError(t, err)
				defer a.Close()
				require.NoError(t, a.SendWithType("kind", "test-value", "message"))
				done = a.Done()
			} else {
				p, err := NewPusherHTTPSOnlySender(client, endpoint, nil)
				require.NoError(t, err)
				go func() { sent <- p.Send(ctx, []byte("line")) }()
			}
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("send not started")
			}
			cancel()
			select {
			case err := <-finished:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(3 * time.Second):
				t.Fatal("transport did not stop")
			}
			select {
			case <-done:
			case err := <-sent:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(3 * time.Second):
				t.Fatal("sender did not stop")
			}
		})
	}
}

// TestHTTPSOnlyNonSuccess preserves each sender's handling of non-200 responses.
func TestHTTPSOnlyNonSuccess(t *testing.T) {
	client := &http.Client{Transport: &contractTransport{roundTrip: func(*http.Request) (*http.Response, error) {
		return &http.Response{
			Status: "301 Moved Permanently", StatusCode: http.StatusMovedPermanently,
			Header: make(http.Header), Body: io.NopCloser(strings.NewReader("receiver moved")),
		}, nil
	}}}
	const endpoint = "https://example.invalid/logs"
	p, err := NewPusherHTTPSOnlySender(client, endpoint, nil)
	require.NoError(t, err)
	require.ErrorContains(t, p.Send(context.Background(), []byte("line")), "301")

	a, err := NewAlert(context.Background(), endpoint, WithAlertHTTPClient(client), WithAlertHTTPSOnly())
	require.NoError(t, err)
	t.Cleanup(a.Close)
	err = a.graphqlClient().Mutate(context.Background(), new(alertMutation), map[string]any{
		"type": "kind", "token": "test-value", "msg": "message",
	})
	require.ErrorContains(t, err, "non-200 OK status code: 301")
}
