package crypto

import (
	"crypto/x509"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestX509SVIDErrorContext checks operation context and the original cause.
func TestX509SVIDErrorContext(t *testing.T) {
	const rootID = "spiffe://example.org"
	for _, tc := range []struct {
		name, operation, cause string
		call                   func() error
	}{
		{"create", "validate authorized X.509-SVID identity", "requires a non-root path", func() error { _, err := NewX509SVID(nil, rootID); return err }},
		{"request", "validate requested X.509-SVID identity", "requires a non-root path", func() error { _, err := NewX509SVIDCSR(nil, rootID); return err }},
		{"enroll", "validate authorized X.509-SVID identity", "requires a non-root path", func() error { _, err := NewX509SVIDByCSR(nil, nil, nil, rootID); return err }},
		{"authorize", "validate expected X.509-SVID identity", "requires a non-root path", func() error { _, err := VerifyX509SVIDForID(nil, nil, rootID); return err }},
		{"verify", "verify X.509-SVID for expected identity", "certificate chain is required", func() error { _, err := VerifyX509SVIDForID(nil, nil, svidTestID); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			require.ErrorContains(t, err, tc.operation)
			require.ErrorContains(t, errors.Unwrap(err), tc.cause)
		})
	}
	key := newCSRSignatureTestKey(t, x509.ECDSAWithSHA256)
	ca := newCSRSignatureTestCA(t, key)
	tpl := svidTestTemplate(t)
	tpl.URIs = nil
	leaf := svidTestSign(t, tpl, ca, key, key)
	t.Run("validate leaf", func(t *testing.T) {
		_, err := ValidateX509SVID(leaf)
		require.ErrorContains(t, err, "validate X.509-SVID leaf identity")
		require.ErrorContains(t, errors.Unwrap(err), "requires exactly one URI SAN")
	})
	t.Run("verify chain leaf", func(t *testing.T) {
		_, _, err := VerifyX509SVID([]*x509.Certificate{leaf}, nil)
		require.ErrorContains(t, err, "validate X.509-SVID chain leaf profile")
		require.ErrorContains(t, errors.Unwrap(err), "requires exactly one URI SAN")
	})
	t.Run("generic URI verifier keeps the underlying type", func(t *testing.T) {
		_, err := VerifyX509CertURI(leaf, svidTestID, x509.VerifyOptions{Roots: x509.NewCertPool()})
		require.ErrorContains(t, err, "verify certificate for URI identity")
		var cause x509.UnknownAuthorityError
		require.ErrorAs(t, err, &cause)
	})
}
