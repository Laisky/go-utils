package crypto

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"errors"
	"os"
	"os/exec"
	"sync"
	"testing"

	"github.com/Laisky/zap"
	"github.com/Laisky/zap/zapcore"
	"github.com/Laisky/zap/zaptest/observer"
	"github.com/stretchr/testify/require"

	glog "github.com/Laisky/go-utils/v7/log"
)

const csrWarningSVID = "spiffe://example.test/original"

// TestAcceptedCSRWarnings observes external requests in an isolated process so
// other tests cannot pre-consume the process-level warning budget.
func TestAcceptedCSRWarnings(t *testing.T) {
	const child = "GO_UTILS_ACCEPTED_CSR_WARNINGS_CHILD"
	if os.Getenv(child) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestAcceptedCSRWarnings$", "-test.timeout=45s") //nolint:gosec // current test binary
		cmd.Env = append(os.Environ(), child+"=1")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		return
	}

	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	ca := newCSRSignatureTestCA(t, pq)
	rsaKey := newCSRSignatureTestKey(t, x509.SHA256WithRSA)
	der := newCSRSignatureTestRequest(t, rsaKey, x509.SHA256WithRSA)

	core, observed := observer.New(zap.WarnLevel)
	glog.Shared = glog.Shared.WithOptions(zap.WrapCore(func(zapcore.Core) zapcore.Core { return core }))
	testRejectedCSRWarnings(t, ca, pq, der)
	require.Empty(t, observed.All())

	allow := X509CSRIdentityPolicy{
		AuthorizeRequest:     func(*x509.CertificateRequest) error { return nil },
		AuthorizeCertificate: func(*x509.Certificate) error { return nil },
	}
	csrWarningSuccessfulIssuances(t, ca, pq, rsaKey, der, allow)
	expected := map[[2]string]bool{
		{"rsa", "not_quantum_resistant"}:     true,
		{"rsa", "insecure_algorithm"}:        true,
		{"ecdsa", "not_quantum_resistant"}:   true,
		{"ed25519", "not_quantum_resistant"}: true,
	}
	require.Len(t, observed.All(), len(expected))
	for _, entry := range observed.All() {
		f := entry.ContextMap()
		require.Len(t, f, 4)
		require.Equal(t, "csr_verification", f["operation"])
		require.Contains(t, f["recommendation"], "ML-DSA")
		idx := [2]string{f["algorithm"].(string), f["reason"].(string)}
		require.True(t, expected[idx], "unexpected or duplicate diagnostic: %v", f)
		delete(expected, idx)
	}
	require.Empty(t, expected)

	// PQ request verification and PQ issuance are independently silent. A
	// classical issuer reports its own issuance, not classical CSR verification.
	pqDER := newCSRSignatureTestRequest(t, pq, x509.UnknownSignatureAlgorithm)
	count := observed.Len()
	_, err = NewX509CertByCSR(ca, pq, pqDER)
	require.NoError(t, err)
	require.Equal(t, count, observed.Len())
	rsaCA := newCSRSignatureTestCA(t, rsaKey)
	_, err = NewX509CertByCSR(rsaCA, rsaKey, pqDER)
	require.NoError(t, err)
	require.Equal(t, count+1, observed.Len())
	require.Equal(t, "certificate_issuance", observed.All()[count].ContextMap()["operation"])
	require.Equal(t, "rsa", observed.All()[count].ContextMap()["algorithm"])
}

// testRejectedCSRWarnings checks rejection without consuming successful budgets.
func testRejectedCSRWarnings(t *testing.T, ca *x509.Certificate, key crypto.Signer, der []byte) {
	t.Helper()
	req, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	badSignature := bytes.Clone(req.Signature)
	badSignature[len(badSignature)-1] ^= 1
	bad := replaceCSRSignatureTestBytes(t, der, req.Signature, badSignature)
	for _, input := range [][]byte{bad, []byte("not DER")} {
		out, err := NewX509CertByCSR(ca, key, input)
		require.Error(t, err)
		require.Empty(t, out)
	}
	out, err := NewX509SVIDByCSR(ca, key, der, "spiffe://example.test/not-authorized")
	require.Error(t, err)
	require.Empty(t, out)
	denied := errors.New("fixture policy denial")
	policy := X509CSRIdentityPolicy{
		AuthorizeRequest:     func(*x509.CertificateRequest) error { return denied },
		AuthorizeCertificate: func(*x509.Certificate) error { return nil },
	}
	out, err = NewX509CertByCSRWithPolicy(ca, key, der, policy)
	require.ErrorIs(t, err, denied)
	require.Empty(t, out)
	policy.AuthorizeRequest = func(*x509.CertificateRequest) error { return nil }
	policy.AuthorizeCertificate = func(*x509.Certificate) error { return denied }
	out, err = NewX509CertByCSRWithPolicy(ca, key, der, policy)
	require.ErrorIs(t, err, denied)
	require.Empty(t, out)
}

// csrWarningSuccessfulIssuances exercises each accepted API and its shared budget.
func csrWarningSuccessfulIssuances(t *testing.T, ca *x509.Certificate, key, rsaKey crypto.Signer,
	der []byte, allow X509CSRIdentityPolicy) {
	t.Helper()
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for j := range 8 {
		wg.Go(func() {
			var err error
			if j%2 == 0 {
				_, err = NewX509CertByCSR(ca, key, der)
			} else {
				_, err = NewX509CertByCSRWithPolicy(ca, key, der, allow)
			}
			results <- err
		})
	}
	wg.Wait()
	close(results)
	for err := range results {
		require.NoError(t, err)
	}
	ecdsa := newCSRSignatureTestRequest(t, newCSRSignatureTestKey(t, x509.ECDSAWithSHA256), x509.ECDSAWithSHA256)
	_, err := NewX509SVIDByCSR(ca, key, ecdsa, csrWarningSVID)
	require.NoError(t, err)
	ed := newCSRSignatureTestRequest(t, newCSRSignatureTestKey(t, x509.PureEd25519), x509.PureEd25519)
	_, err = NewX509SVIDByCSRWithPolicy(ca, key, ed, csrWarningSVID, allow)
	require.NoError(t, err)
	// SHA-1 is accepted by Go in the CSR context (not for issuing certificates),
	// and therefore supersedes the otherwise non-PQ classification.
	weak := newCSRSignatureTestRequest(t, rsaKey, x509.SHA1WithRSA)
	_, err = NewX509CertByCSRWithPolicy(ca, key, weak, allow)
	require.NoError(t, err)
}
