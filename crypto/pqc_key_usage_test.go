package crypto_test

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	gcrypto "github.com/Laisky/go-utils/v7/crypto"
)

func TestMLDSASubjectCertificateKeyUsage(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	_, classicalCAKey, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	name := gcrypto.WithX509CertCommonName("example.test")
	classicalCA, err := gcrypto.NewX509Cert(classicalCAKey, name, gcrypto.WithX509CertIsCA())
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(classicalCA)
	require.NoError(t, err)
	mldsaCADER, err := gcrypto.NewX509Cert(key, gcrypto.WithX509CertCommonName("pq.example.test"), gcrypto.WithX509CertIsCA())
	require.NoError(t, err)
	mldsaCA, err := x509.ParseCertificate(mldsaCADER)
	require.NoError(t, err)
	csr, err := gcrypto.NewX509CSR(key, gcrypto.WithX509CSRSubject(pkix.Name{CommonName: "example.test"}))
	require.NoError(t, err)

	const spiffeID = "spiffe://example.test/workload"
	svidCSR, err := gcrypto.NewX509SVIDCSR(key, spiffeID)
	require.NoError(t, err)
	policy := gcrypto.X509CSRIdentityPolicy{
		AuthorizeRequest:     func(*x509.CertificateRequest) error { return nil },
		AuthorizeCertificate: func(*x509.Certificate) error { return nil },
	}
	for _, tc := range []struct {
		name  string
		issue func() ([]byte, error)
		want  x509.KeyUsage
	}{
		{"self-signed", func() ([]byte, error) { return gcrypto.NewX509Cert(key, name) }, x509.KeyUsageDigitalSignature},
		{"CA", func() ([]byte, error) { return gcrypto.NewX509Cert(key, name, gcrypto.WithX509CertIsCA()) }, x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign},
		{"mixed issuer and subject", func() ([]byte, error) {
			return gcrypto.NewX509Cert(classicalCAKey, name, gcrypto.WithX509CertParent(ca), gcrypto.WithX509CertPubkey(key.PublicKey()))
		}, x509.KeyUsageDigitalSignature},
		{"classical subject and ML-DSA signer", func() ([]byte, error) {
			return gcrypto.NewX509Cert(key, name, gcrypto.WithX509CertParent(mldsaCA), gcrypto.WithX509CertPubkey(classicalCAKey.Public()))
		}, x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment},
		{"CSR", func() ([]byte, error) { return gcrypto.NewX509CertByCSR(ca, classicalCAKey, csr) }, x509.KeyUsageDigitalSignature},
		{"CSR with identity policy", func() ([]byte, error) { return gcrypto.NewX509CertByCSRWithPolicy(ca, classicalCAKey, csr, policy) }, x509.KeyUsageDigitalSignature},
		{"direct SVID", func() ([]byte, error) {
			return gcrypto.NewX509SVID(classicalCAKey, spiffeID, gcrypto.WithX509CertParent(ca), gcrypto.WithX509CertPubkey(key.PublicKey()))
		}, x509.KeyUsageDigitalSignature},
		{"CSR SVID", func() ([]byte, error) { return gcrypto.NewX509SVIDByCSR(ca, classicalCAKey, svidCSR, spiffeID) }, x509.KeyUsageDigitalSignature},
		{"CSR SVID with identity policy", func() ([]byte, error) {
			return gcrypto.NewX509SVIDByCSRWithPolicy(ca, classicalCAKey, svidCSR, spiffeID, policy)
		}, x509.KeyUsageDigitalSignature},
		{"explicit compatible", func() ([]byte, error) {
			return gcrypto.NewX509Cert(key, name, gcrypto.WithX509CertKeyUsage(x509.KeyUsageContentCommitment))
		}, x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment},
	} {
		t.Run(tc.name, func(t *testing.T) {
			der, err := tc.issue()
			require.NoError(t, err)
			parsed, err := x509.ParseCertificate(der)
			require.NoError(t, err)
			require.Equal(t, tc.want, parsed.KeyUsage)
			switch tc.name {
			case "mixed issuer and subject":
				require.NoError(t, parsed.CheckSignatureFrom(ca))
			case "classical subject and ML-DSA signer":
				require.NoError(t, parsed.CheckSignatureFrom(mldsaCA))
			}
		})
	}

	for _, bit := range []x509.KeyUsage{x509.KeyUsageKeyEncipherment, x509.KeyUsageDataEncipherment, x509.KeyUsageKeyAgreement, x509.KeyUsageEncipherOnly, x509.KeyUsageDecipherOnly, 1 << 9} {
		der, err := gcrypto.NewX509Cert(key, name, gcrypto.WithX509CertKeyUsage(bit))
		require.ErrorContains(t, err, "ML-DSA")
		require.Empty(t, der)
		der, err = gcrypto.NewX509CertByCSR(ca, classicalCAKey, csr, gcrypto.WithX509SignCSRKeyUsage(bit))
		require.ErrorContains(t, err, "ML-DSA")
		require.Empty(t, der)
	}
}

// TestMLDSARawKeyUsage exercises Go's exact DER override semantics.
func TestMLDSARawKeyUsage(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	_, classicalKey, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	name := gcrypto.WithX509CertCommonName("subject.example")
	caDER, err := gcrypto.NewX509Cert(key, name, gcrypto.WithX509CertIsCA())
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	csrDER, err := gcrypto.NewX509CSR(key, gcrypto.WithX509CSRCommonName("subject.example"))
	require.NoError(t, err)
	keyUsage := func(value ...byte) pkix.Extension {
		return pkix.Extension{Id: []int{2, 5, 29, 15}, Critical: true, Value: value}
	}
	valid := keyUsage(3, 2, 6, 64) // contentCommitment only
	for _, issue := range []struct {
		name string
		cert func(...pkix.Extension) ([]byte, error)
	}{
		{"direct", func(ext ...pkix.Extension) ([]byte, error) {
			return gcrypto.NewX509Cert(key, name, gcrypto.WithX509CertExtraExtensions(ext...))
		}},
		{"CSR", func(ext ...pkix.Extension) ([]byte, error) {
			return gcrypto.NewX509CertByCSR(ca, key, csrDER, gcrypto.WithX509SignCSRExtraExtenstions(ext...))
		}},
	} {
		t.Run(issue.name, func(t *testing.T) {
			for _, tc := range []struct {
				name string
				ext  []pkix.Extension
			}{
				{"forbidden", []pkix.Extension{keyUsage(3, 2, 5, 160)}},
				{"no signature", []pkix.Extension{keyUsage(3, 2, 5, 32)}},
				{"undefined bit", []pkix.Extension{keyUsage(3, 3, 6, 128, 64)}},
				{"empty", []pkix.Extension{keyUsage(3, 1, 0)}},
				{"wrong tag", []pkix.Extension{keyUsage(4, 2, 7, 128)}},
				{"nonzero padding", []pkix.Extension{keyUsage(3, 2, 7, 129)}},
				{"not minimally encoded", []pkix.Extension{keyUsage(3, 2, 6, 128)}},
				{"trailing data", []pkix.Extension{keyUsage(3, 2, 7, 128, 0)}},
				{"duplicate", []pkix.Extension{valid, valid}},
				{"non-CA with certSign", []pkix.Extension{keyUsage(3, 2, 2, 4)}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					der, err := issue.cert(tc.ext...)
					require.ErrorContains(t, err, "ML-DSA")
					require.Empty(t, der)
				})
			}
			der, err := issue.cert(valid)
			require.NoError(t, err)
			cert, err := x509.ParseCertificate(der)
			require.NoError(t, err)
			require.Equal(t, x509.KeyUsageContentCommitment, cert.KeyUsage)
		})
	}
	der, err := gcrypto.NewX509Cert(key, name, gcrypto.WithX509CertKeyUsage(x509.KeyUsageKeyEncipherment),
		gcrypto.WithX509CertExtraExtensions(valid))
	require.ErrorContains(t, err, "explicitly requested")
	require.Empty(t, der)
	der, err = gcrypto.NewX509Cert(key, name, gcrypto.WithX509CertIsCA(),
		gcrypto.WithX509CertExtraExtensions(pkix.Extension{Id: []int{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 0}}))
	require.ErrorContains(t, err, "requires CA BasicConstraints")
	require.Empty(t, der)
	der, err = gcrypto.NewX509Cert(key, name, gcrypto.WithX509CertIsCA(),
		gcrypto.WithX509CertExtraExtensions(keyUsage(3, 2, 2, 4),
			pkix.Extension{Id: []int{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 3, 1, 1, 255}}))
	require.NoError(t, err)
	rawCA, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.True(t, rawCA.IsCA)
	require.Equal(t, x509.KeyUsageCertSign, rawCA.KeyUsage)

	// A classical key's valid raw encipherment override remains unmodified.
	der, err = gcrypto.NewX509Cert(classicalKey, name, gcrypto.WithX509CertExtraExtensions(keyUsage(3, 2, 5, 32)))
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.Equal(t, x509.KeyUsageKeyEncipherment, cert.KeyUsage)
}

// TestMLDSALegacyKeyUsageRead ensures enforcement is issuance-only.
func TestMLDSALegacyKeyUsageRead(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "legacy.example"},
		NotBefore: now, NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.PublicKey(), key)
	require.NoError(t, err)
	cert, err := gcrypto.Der2Cert(der)
	require.NoError(t, err)
	require.Equal(t, template.KeyUsage, cert.KeyUsage)
}
