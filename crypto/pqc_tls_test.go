package crypto_test

import (
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	gcrypto "github.com/Laisky/go-utils/v6/crypto"
)

// TestPQCTLSNegotiation checks that TLS 1.3 negotiates each hybrid group and
// refuses a client that is limited to classical algorithms or TLS 1.2.
func TestPQCTLSNegotiation(t *testing.T) {
	for _, group := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
		t.Run(group.String(), func(t *testing.T) {
			cfg, err := gcrypto.NewPQCTLSConfig(nil, group)
			require.NoError(t, err)
			server := startPQCTestServer(t, cfg)
			client := server.Client()
			transport, ok := client.Transport.(*http.Transport)
			require.True(t, ok)
			transport.TLSClientConfig.CurvePreferences = []tls.CurveID{group}

			resp, err := client.Get(server.URL)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Equal(t, http.StatusNoContent, resp.StatusCode)
			require.NotNil(t, resp.TLS)
			require.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)
			require.Equal(t, group, resp.TLS.CurveID)
			require.NotEmpty(t, resp.TLS.VerifiedChains)

			for _, limits := range []struct {
				group tls.CurveID
				max   uint16
			}{{tls.CurveP384, tls.VersionTLS13}, {group, tls.VersionTLS12}} {
				legacy := transport.Clone()
				legacy.TLSClientConfig.CurvePreferences = []tls.CurveID{limits.group}
				legacy.TLSClientConfig.MaxVersion = limits.max
				t.Cleanup(legacy.CloseIdleConnections)
				legacyClient := &http.Client{Transport: legacy, Timeout: client.Timeout}
				resp, err := legacyClient.Get(server.URL)
				if resp != nil {
					require.NoError(t, resp.Body.Close())
				}
				require.Error(t, err)
			}
		})
	}
}

// TestPQCTLSConfigValidation checks clone isolation and fail-closed policy inputs.
func TestPQCTLSConfigValidation(t *testing.T) {
	base := &tls.Config{ServerName: "pqc.example", MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP384}}
	groups := []tls.CurveID{tls.X25519MLKEM768}
	cfg, err := gcrypto.NewPQCTLSConfig(base, groups...)
	require.NoError(t, err)
	groups[0] = tls.CurveP384
	require.Equal(t, []tls.CurveID{tls.X25519MLKEM768}, cfg.CurvePreferences)
	require.Equal(t, []tls.CurveID{tls.CurveP384}, base.CurvePreferences)
	require.Equal(t, uint16(tls.VersionTLS12), base.MinVersion)
	require.Equal(t, base.ServerName, cfg.ServerName)

	_, err = gcrypto.NewPQCTLSConfig(nil)
	require.Error(t, err)
	_, err = gcrypto.NewPQCTLSConfig(nil, tls.X25519MLKEM768, tls.CurveP384)
	require.Error(t, err)
	// The v6 API never accepts the pure-ML-KEM-1024 group ID added in Go 1.27,
	// even if the caller happens to build this module with that toolchain.
	_, err = gcrypto.NewPQCTLSConfig(nil, tls.CurveID(0x0202))
	require.Error(t, err)
	_, err = gcrypto.NewPQCTLSConfig(&tls.Config{MaxVersion: tls.VersionTLS12}, tls.X25519MLKEM768)
	require.Error(t, err)
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, nil }
	_, err = gcrypto.NewPQCTLSConfig(base, tls.X25519MLKEM768)
	require.Error(t, err)
}

// startPQCTestServer runs a real loopback TLS service with the supplied config.
func startPQCTestServer(t *testing.T, cfg *tls.Config) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	s.TLS = cfg
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}
