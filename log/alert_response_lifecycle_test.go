package log

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestAlertRedirectObservesLateTrailer checks the caller's net/http callback
// against its unwrapped baseline. An undeclared trailer starts with no map.
func TestAlertRedirectObservesLateTrailer(t *testing.T) {
	const reply = `{"data":{"TelegramMonitorAlert":{"name":"ok"}}}`
	const trailerName, trailerValue = "X-Late", "populated-at-eof"
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/final" {
					_, _ = io.WriteString(w, reply)
					return
				}
				w.Header().Set("Location", "/final")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, "redirect")
				w.(http.Flusher).Flush()
				w.Header().Set(http.TrailerPrefix+trailerName, trailerValue)
			}))
			defer server.Close()
			var observed []string
			httpClient := &http.Client{
				CheckRedirect: func(r *http.Request, _ []*http.Request) error {
					if _, err := io.Copy(io.Discard, r.Response.Body); err != nil {
						return err
					}
					observed = append(observed, r.Response.Trailer.Get(trailerName))
					return nil
				},
			}
			request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, strings.NewReader("fixture"))
			require.NoError(t, err)
			response, err := httpClient.Do(request)
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
			require.Equal(t, []string{trailerValue}, observed, "the same caller's original HTTP client must expose the late trailer")
			require.NoError(t, mutateOnce(newResponseAlert(t, server.URL, httpClient)))
			require.Equal(t, []string{trailerValue, trailerValue}, observed, "Alert must preserve late trailers visible to caller redirects")
		})
	}
}

type alertStageBody struct {
	io.Reader
	onClose func()
}

func (body alertStageBody) Close() error {
	body.onClose()
	return nil
}

func awaitAlertStage(t *testing.T, event <-chan struct{}, reason string) {
	t.Helper()
	select {
	case <-event:
	case <-time.After(10 * time.Second):
		t.Fatal(reason)
	}
}

// TestAlertShutdownDuringResponse waits until the intended consumption stage
// starts. Cancellation must reach the original request before the worker exits.
func TestAlertShutdownDuringResponse(t *testing.T) {
	for _, status := range []int{0, http.StatusOK, http.StatusInternalServerError} {
		for _, parentCancellation := range []bool{false, true} {
			t.Run(fmt.Sprintf("status_%d/parent_%t", status, parentCancellation), func(t *testing.T) {
				entered, canceled, released := make(chan struct{}), make(chan struct{}), make(chan struct{})
				unblock := sync.OnceFunc(func() { close(released) })
				defer unblock()
				var closed atomic.Int64
				transport := &contractTransport{roundTrip: func(r *http.Request) (*http.Response, error) {
					wait := func() error {
						close(entered)
						select {
						case <-r.Context().Done():
							close(canceled)
							return r.Context().Err()
						case <-released:
							return context.Canceled
						}
					}
					if status == 0 {
						return nil, wait()
					}
					body := alertStageBody{
						Reader:  readerFunc(func([]byte) (int, error) { return 0, wait() }),
						onClose: func() { closed.Add(1) },
					}
					return &http.Response{StatusCode: status, Body: body, Header: http.Header{}, Request: r}, nil
				}}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				alert, err := NewAlert(ctx, "http://fixture.invalid", WithAlertHTTPClient(&http.Client{Transport: transport}),
					WithAlertType("kind"), WithAlertToken("token"), WithAlertPushTimeout(time.Minute))
				require.NoError(t, err)
				defer alert.Close()
				require.NoError(t, alert.Send("message"))
				awaitAlertStage(t, entered, "the target stage did not start")
				if parentCancellation {
					cancel()
				} else {
					alert.Close()
				}
				awaitAlertStage(t, canceled, "cancellation never reached the original request")
				awaitAlertStage(t, alert.Done(), "the worker did not stop after cancellation")
				var wantCloses int64
				if status != 0 {
					wantCloses = 1
				}
				require.Equal(t, wantCloses, closed.Load())
			})
		}
	}
}
