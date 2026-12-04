package crypto_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"testing"

	"github.com/Laisky/zap"
	"github.com/Laisky/zap/zapcore"
	"github.com/Laisky/zap/zaptest/observer"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/stretchr/testify/require"

	gcrypto "github.com/Laisky/go-utils/v7/crypto"
	"github.com/Laisky/go-utils/v7/crypto/pqc"
	glog "github.com/Laisky/go-utils/v7/log"
)

// TestPQCryptoWarningControls proves PQ operations stay quiet and mixed
// certificate issuance is classified by the issuer, never the subject.
func TestPQCryptoWarningControls(t *testing.T) {
	const child = "GO_UTILS_PQ_CRYPTO_WARNINGS_CHILD"
	if os.Getenv(child) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestPQCryptoWarningControls$", "-test.timeout=45s") //nolint:gosec
		cmd.Env = append(os.Environ(), child+"=1")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		return
	}
	core, observed := observer.New(zap.WarnLevel)
	glog.Shared = glog.Shared.WithOptions(zap.WrapCore(func(zapcore.Core) zapcore.Core { return core }))
	msg := []byte("test payload")
	pqKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	sig, err := pqKey.Sign(nil, msg, nil)
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(pqKey.PublicKey(), msg, sig, nil))
	der, err := gcrypto.NewX509Cert(pqKey, gcrypto.WithX509CertCommonName("PQC CA"),
		gcrypto.WithX509CertIsCA(), gcrypto.WithX509CertKeyUsage(x509.KeyUsageCertSign, x509.KeyUsageCRLSign))
	require.NoError(t, err)
	pqCA, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	csr, err := gcrypto.NewX509CSR(pqKey, gcrypto.WithX509CSRSubject(pkix.Name{CommonName: "PQ requester"}))
	require.NoError(t, err)
	require.NotEmpty(t, csr)
	crlDER, err := gcrypto.NewX509CRL(pqCA, pqKey, big.NewInt(1), nil)
	require.NoError(t, err)
	crl, err := x509.ParseRevocationList(crlDER)
	require.NoError(t, err)
	require.NoError(t, gcrypto.VerifyCRL(pqCA, crl))
	testPQTransportWithoutWarnings(t, msg)
	require.Empty(t, observed.All())

	legacyKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	der, err = gcrypto.NewX509Cert(pqKey, gcrypto.WithX509CertParent(pqCA),
		gcrypto.WithX509CertPubkey(&legacyKey.PublicKey), gcrypto.WithX509CertCommonName("classical subject"))
	require.NoError(t, err)
	require.NotEmpty(t, der)
	require.Empty(t, observed.All())

	parent := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "classical issuer"},
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, PublicKey: &legacyKey.PublicKey,
	}
	der, err = gcrypto.NewX509Cert(legacyKey, gcrypto.WithX509CertParent(parent),
		gcrypto.WithX509CertPubkey(pqKey.PublicKey()), gcrypto.WithX509CertCommonName("PQ subject"))
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.Equal(t, x509.MLDSA, cert.PublicKeyAlgorithm)
	require.Len(t, observed.All(), 1)
	require.Equal(t, "ecdsa", observed.All()[0].ContextMap()["algorithm"])
	require.Equal(t, "certificate_issuance", observed.All()[0].ContextMap()["operation"])
}

// testPQTransportWithoutWarnings exercises native raw ML-KEM, the optional
// parameter set, SLH-DSA, hybrid HPKE and a real pure-ML-KEM TLS handshake.
func testPQTransportWithoutWarnings(t *testing.T, msg []byte) {
	t.Helper()
	native, err := mlkem.GenerateKey768()
	require.NoError(t, err)
	secret, ct := native.EncapsulationKey().Encapsulate()
	recovered, err := native.Decapsulate(ct)
	require.NoError(t, err)
	require.Equal(t, secret, recovered)
	scheme := pqc.MLKEM512()
	pub, priv, err := scheme.GenerateKeyPair()
	require.NoError(t, err)
	ct, secret, err = scheme.Encapsulate(pub)
	require.NoError(t, err)
	recovered, err = scheme.Decapsulate(priv, ct)
	require.NoError(t, err)
	require.Equal(t, secret, recovered)

	slh, err := pqc.GenerateSLHDSA(slhdsa.SHA2_128f)
	require.NoError(t, err)
	sig, err := slh.Sign(slhdsa.NewMessage(msg), nil)
	require.NoError(t, err)
	require.True(t, slh.PublicKey().Verify(slhdsa.NewMessage(msg), nil, sig))
	hpkeKey, err := hpke.MLKEM1024P384().GenerateKey()
	require.NoError(t, err)
	enc, sealed, err := gcrypto.SealByPQCHPKE(hpkeKey.PublicKey(), nil, nil, msg)
	require.NoError(t, err)
	plaintext, err := gcrypto.OpenByPQCHPKE(hpkeKey, nil, nil, enc, sealed)
	require.NoError(t, err)
	require.True(t, bytes.Equal(msg, plaintext))

	conf, err := gcrypto.NewPQCTLSConfig(nil, tls.MLKEM1024)
	require.NoError(t, err)
	server := startPQCTestServer(t, conf)
	client := server.Client()
	transport, ok := client.Transport.(*http.Transport)
	require.True(t, ok)
	transport.TLSClientConfig.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
	resp, err := client.Get(server.URL)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, tls.MLKEM1024, resp.TLS.CurveID)
}
