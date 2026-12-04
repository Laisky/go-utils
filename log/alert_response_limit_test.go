package log

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Laisky/errors/v2"
	"github.com/stretchr/testify/require"
)

// alertTestResponseLimit is the documented limit. It is not derived from the
// production constant, so that the tests detect a change.
const alertTestResponseLimit = 1 << 20

// repeatedByte is an endless reader of one byte.
type repeatedByte byte

// Read fills p.
func (b repeatedByte) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(b)
	}
	return len(p), nil
}

// countedBody records how much of a response is read and when it is closed.
type countedBody struct {
	io.Reader
	read   atomic.Int64
	closed chan struct{}
	closer io.Closer
}

// Read counts the bytes it returns.
func (b *countedBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.read.Add(int64(n))
	return n, err
}

// Close records that the response was released. A second call panics.
func (b *countedBody) Close() error {
	close(b.closed)
	if b.closer != nil {
		return errors.Wrap(b.closer.Close(), "close counted body")
	}
	return nil
}

// TestAlertResponseIsTruncated reads at most the limit of an oversized response,
// whatever its status, and then releases it.
func TestAlertResponseIsTruncated(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusInternalServerError} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			content := io.LimitReader(repeatedByte('A'), 4*alertTestResponseLimit)
			body := &countedBody{Reader: io.MultiReader(strings.NewReader(`{"data":"`), content), closed: make(chan struct{})}
			client := &http.Client{Transport: &contractTransport{roundTrip: func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: status, Status: fmt.Sprint(status), Header: http.Header{}, Request: r, Body: body}, nil
			}}}
			alert, err := NewAlert(context.Background(), "http://fixture.invalid",
				WithAlertHTTPClient(client), WithAlertType("kind"), WithAlertToken("token"))
			require.NoError(t, err)
			defer alert.Close()
			require.NoError(t, alert.Send("message"))
			select {
			case <-body.closed:
			case <-time.After(10 * time.Second):
				t.Fatal("the response was not released")
			}
			require.LessOrEqual(t, body.read.Load(), int64(alertTestResponseLimit))
			alert.Close()
			select {
			case <-alert.Done():
			case <-time.After(10 * time.Second):
				t.Fatal("the worker did not stop")
			}
		})
	}
}

// mutateOnce sends one alert synchronously with the client that the worker uses.
func mutateOnce(alert *Alert) error {
	return alert.graphqlClient().Mutate(context.Background(), new(alertMutation),
		map[string]any{"type": "kind", "token": "token", "msg": "message"})
}

// newResponseAlert returns an idle alert that delivers to endpoint with client.
func newResponseAlert(t *testing.T, endpoint string, client *http.Client) *Alert {
	t.Helper()
	alert, err := NewAlert(context.Background(), endpoint,
		WithAlertHTTPClient(client), WithAlertType("kind"), WithAlertToken("token"))
	require.NoError(t, err)
	t.Cleanup(func() {
		alert.Close()
		<-alert.Done()
	})
	return alert
}

// TestAlertResponseLimitBoundary accepts a reply that ends exactly at the limit and
// rejects one that is a byte longer. Data behind a complete reply does not matter.
func TestAlertResponseLimitBoundary(t *testing.T) {
	const start, end = `{"data":{"TelegramMonitorAlert":{"name":"ok"}},"extensions":"`, `"}`
	reply := func(size int) string { return start + strings.Repeat("x", size-len(start)-len(end)) + end }
	for name, test := range map[string]struct {
		body     string
		accepted bool
	}{
		"ordinary":      {`{"data":{"TelegramMonitorAlert":{"name":"ok"}}}`, true},
		"at the limit":  {reply(alertTestResponseLimit), true},
		"one byte over": {reply(alertTestResponseLimit + 1), false},
		"trailing data": {reply(1024) + strings.Repeat(" ", 2*alertTestResponseLimit), true},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, test.body) // The client may stop reading early.
			}))
			defer server.Close()
			err := mutateOnce(newResponseAlert(t, server.URL, nil))
			require.Equal(t, test.accepted, err == nil, "%v", err)
		})
	}
}

// TestAlertResponseLimitAfterDecompression also bounds a small compressed response
// that the standard transport expands to a large one.
func TestAlertResponseLimitAfterDecompression(t *testing.T) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, err := io.Copy(writer, io.LimitReader(repeatedByte('A'), 8*alertTestResponseLimit))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	require.Less(t, compressed.Len(), alertTestResponseLimit/16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "gzip", r.Header.Get("Accept-Encoding"))
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusBadGateway)
		_, err := w.Write(compressed.Bytes())
		require.NoError(t, err)
	}))
	defer server.Close()
	// For this status, the error contains every byte that was read.
	err = mutateOnce(newResponseAlert(t, server.URL, nil))
	require.ErrorContains(t, err, "502")
	require.Equal(t, alertTestResponseLimit, strings.Count(err.Error(), "A"))
}

// TestAlertResponseLimitAfterDecompressionOK verifies a valid oversized JSON
// reply is also limited, after net/http expands it. Count the bytes delivered
// by that original gzip-decoding body, not the compressed wire representation.
func TestAlertResponseLimitAfterDecompressionOK(t *testing.T) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, err := io.WriteString(writer, `{"data":{"TelegramMonitorAlert":{"name":"`)
	require.NoError(t, err)
	_, err = io.Copy(writer, io.LimitReader(repeatedByte('A'), 4*alertTestResponseLimit))
	require.NoError(t, err)
	_, err = io.WriteString(writer, `"}}}`)
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(compressed.Bytes()) // The reader can close the connection early.
	}))
	defer server.Close()

	var body *countedBody
	client := &http.Client{Transport: &contractTransport{roundTrip: func(r *http.Request) (*http.Response, error) {
		resp, err := http.DefaultTransport.RoundTrip(r)
		if err != nil {
			return nil, errors.Wrap(err, "read local gzip fixture")
		}
		if !resp.Uncompressed {
			t.Error("fixture must be decompressed by the standard transport")
		}
		body = &countedBody{Reader: resp.Body, closer: resp.Body, closed: make(chan struct{})}
		resp.Body = body
		return resp, nil
	}}}
	require.ErrorIs(t, mutateOnce(newResponseAlert(t, server.URL, client)), io.ErrUnexpectedEOF)
	require.NotNil(t, body)
	require.Equal(t, int64(alertTestResponseLimit), body.read.Load())
	awaitAlertStage(t, body.closed, "oversized gzip response was not closed")
}

// TestAlertResponseLimitKeepsCallerState uses the caller's settings as they are at
// each delivery, and modifies neither its client nor its transport's response.
func TestAlertResponseLimitKeepsCallerState(t *testing.T) {
	const reply = `{"data":{"TelegramMonitorAlert":{"name":"ok"}}}`
	var used []string
	newTransport := func(name string) (*contractTransport, *http.Response) {
		shared := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}}
		return &contractTransport{roundTrip: func(r *http.Request) (*http.Response, error) {
			used = append(used, name+" "+r.Header.Get("Cookie"))
			shared.Body, shared.Request = io.NopCloser(strings.NewReader(reply)), r
			return shared, nil
		}}, shared
	}
	first, response := newTransport("first")
	second, _ := newTransport("second")
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	endpoint, err := url.Parse("http://fixture.invalid")
	require.NoError(t, err)
	client := &http.Client{Transport: first}
	alert := newResponseAlert(t, endpoint.String(), client)

	require.NoError(t, mutateOnce(alert))
	require.IsType(t, io.NopCloser(strings.NewReader("")), response.Body, "the limiter must not replace the transport's response body")
	// The original net/http client can itself wrap a response with a timeout
	// timer. Alert must preserve that behavior, not pretend no wrapper exists.
	client.Timeout = time.Minute
	baseline, err := client.Get(endpoint.String()) //nolint:noctx // synchronous local transport
	require.NoError(t, err)
	require.NoError(t, baseline.Body.Close())
	timedBody := baseline.Body
	used = nil
	require.NoError(t, mutateOnce(alert))
	require.IsType(t, timedBody, response.Body, "a timed response must match bare net/http")
	jar.SetCookies(endpoint, []*http.Cookie{{Name: "session", Value: "new"}})
	client.Transport, client.Jar = second, jar
	require.NoError(t, mutateOnce(alert))
	require.Equal(t, []string{"first ", "second session=new"}, used)
	require.Equal(t, &http.Client{Transport: second, Jar: jar, Timeout: time.Minute}, client)
}

// TestAlertResponseLimitKeepsTransportErrors returns transport errors unchanged.
// net/http needs their concrete type, for example to explain a TLS mismatch.
func TestAlertResponseLimitKeepsTransportErrors(t *testing.T) {
	failure := errors.New("injected transport failure")
	transport := &contractTransport{roundTrip: func(*http.Request) (*http.Response, error) { return nil, failure }}
	err := mutateOnce(newResponseAlert(t, "http://fixture.invalid", &http.Client{Transport: transport}))
	var requestErr *url.Error
	require.ErrorAs(t, err, &requestErr)
	require.Same(t, failure, requestErr.Err, "net/http must see the original concrete transport error")

	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	endpoint := strings.Replace(server.URL, "http://", "https://", 1)
	require.ErrorContains(t, mutateOnce(newResponseAlert(t, endpoint, nil)),
		"server gave HTTP response to HTTPS client")
}

// legacyTransport is a transport from before request contexts. It ignores them and
// Request.Cancel, so that only CancelRequest stops its requests.
type legacyTransport struct {
	contractTransport
	canceled chan *http.Request
	stop     func()
	onCancel func()
}

// CancelRequest records r and stops the transport.
func (t *legacyTransport) CancelRequest(r *http.Request) {
	t.onCancel()
	select {
	case t.canceled <- r:
	default: // Only the first call matters.
	}
	t.stop()
}

// readerFunc implements io.Reader.
type readerFunc func([]byte) (int, error)

// Read calls f.
func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// TestAlertTimeoutCancelsLegacyTransport applies the client's timeout to a transport
// that only supports CancelRequest, while it waits for the headers or for the body.
func TestAlertTimeoutCancelsLegacyTransport(t *testing.T) {
	for _, stage := range []string{"headers", "body"} {
		t.Run(stage, func(t *testing.T) {
			stopped, sent := make(chan struct{}), make(chan *http.Request, 1)
			entered := make(chan struct{})
			var canceledAtStage atomic.Bool
			transport := &legacyTransport{canceled: make(chan *http.Request, 1),
				stop: sync.OnceFunc(func() { close(stopped) }),
				onCancel: func() {
					select {
					case <-entered:
						canceledAtStage.Store(true)
					default:
					}
				},
			}
			defer transport.stop() // Also release the worker if the test fails.
			failure := errors.New("the request was canceled")
			transport.roundTrip = func(r *http.Request) (*http.Response, error) {
				sent <- r
				if stage == "headers" {
					close(entered)
					<-stopped
					return nil, failure
				}
				body := readerFunc(func([]byte) (int, error) {
					close(entered)
					<-stopped
					return 0, failure
				})
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r, Body: io.NopCloser(body)}, nil
			}
			alert, err := NewAlert(context.Background(), "http://fixture.invalid", WithAlertType("kind"), WithAlertToken("token"),
				WithAlertHTTPClient(&http.Client{Transport: transport, Timeout: time.Second}))
			require.NoError(t, err)
			defer alert.Close()
			require.NoError(t, alert.Send("message"))
			awaitAlertStage(t, entered, "the legacy transport did not reach the target stage")
			select {
			case canceled := <-transport.canceled:
				require.Same(t, <-sent, canceled)
				require.True(t, canceledAtStage.Load(), "the original transport must be canceled in the intended stage")
			case <-time.After(10 * time.Second):
				t.Fatal("the transport's request was not canceled")
			}
			alert.Close()
			select {
			case <-alert.Done():
			case <-time.After(10 * time.Second):
				t.Fatal("the worker did not stop")
			}
		})
	}
}

// TestAlertTimeoutWithoutCancelRequest applies the client's timeout to a transport
// that uses the request context and has no CancelRequest method.
func TestAlertTimeoutWithoutCancelRequest(t *testing.T) {
	client := &http.Client{Timeout: 50 * time.Millisecond, Transport: &contractTransport{
		roundTrip: func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			// net/http calls the hook, if there is one, at about the same time.
			time.Sleep(50 * time.Millisecond)
			return nil, r.Context().Err()
		}}}
	err := mutateOnce(newResponseAlert(t, "http://fixture.invalid", client))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	var timeout interface{ Timeout() bool }
	require.ErrorAs(t, err, &timeout)
	require.True(t, timeout.Timeout())
}
