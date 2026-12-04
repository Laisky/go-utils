package crypto_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Laisky/zap"
	"github.com/Laisky/zap/zapcore"
	"github.com/Laisky/zap/zaptest/observer"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	gutils "github.com/Laisky/go-utils/v7"
	gcrypto "github.com/Laisky/go-utils/v7/crypto"
	gjwt "github.com/Laisky/go-utils/v7/jwt"
	glog "github.com/Laisky/go-utils/v7/log"
)

// TestCryptoWarnings observes actual crypto operations in an isolated process.
func TestCryptoWarnings(t *testing.T) {
	const child = "GO_UTILS_CRYPTO_WARNINGS_CHILD"
	if os.Getenv(child) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCryptoWarnings$", "-test.timeout=45s") //nolint:gosec // current test binary
		cmd.Env = append(os.Environ(), child+"=1")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		return
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	msg := []byte("private message marker")
	core, observed := observer.New(zap.WarnLevel)
	var called atomic.Int32
	glog.Shared = glog.Shared.WithOptions(
		zap.WrapCore(func(zapcore.Core) zapcore.Core { return core }),
		zap.Hooks(func(entry zapcore.Entry) error {
			if entry.Level == zap.WarnLevel && called.Add(1) == 1 {
				// An alias re-enters the same policy key during emission.
				_, err := gcrypto.SignReaderByRSAWithSHA256(key, bytes.NewReader(msg))
				return err
			}
			return nil
		}),
	)

	warningNegativeControls(t, key, observed)
	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for i := range 12 {
		wg.Go(func() {
			var err error
			switch i % 3 {
			case 0:
				_, err = gcrypto.SignByRSAWithSHA256(key, msg)
			case 1:
				_, err = gcrypto.SignByRSAPSSWithSHA256(key, msg)
			default:
				_, err = gcrypto.SignReaderByRSAWithSHA256(key, bytes.NewReader(msg))
			}
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.Len(t, observed.All(), 1)
	require.EqualValues(t, 1, called.Load())

	sig, err := gcrypto.SignByRSAWithSHA256(key, msg)
	require.NoError(t, err)
	require.NoError(t, gcrypto.VerifyByRSAWithSHA256(&key.PublicKey, msg, sig))
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	sig, err = gcrypto.SignByRSAWithSHA256(weak, msg)
	require.NoError(t, err)
	require.NoError(t, gcrypto.VerifyByRSAWithSHA256(&weak.PublicKey, msg, sig))

	warningPKIAndExchange(t, msg)
	warningAsymmetricJWT(t)
	tongsuoAvailable := warningTongsuoSM2(t, msg)
	ctr, err := gcrypto.AesCtrStreamEncrypt(make([]byte, 32), bytes.NewReader(msg))
	require.NoError(t, err)
	pt, err := gcrypto.AesCtrStreamDecrypt(make([]byte, 32), ctr)
	require.NoError(t, err)
	decrypted, err := io.ReadAll(pt)
	require.NoError(t, err)
	require.Equal(t, msg, decrypted)
	_, err = gutils.HashTypeSha1.Hasher()
	require.NoError(t, err)
	_ = gutils.HashSHA128String(string(msg))

	seen := map[[3]string]bool{}
	for _, entry := range observed.All() {
		fields := entry.ContextMap()
		require.Len(t, fields, 4)
		require.Equal(t, zap.WarnLevel, entry.Level)
		alg, ok := fields["algorithm"].(string)
		require.True(t, ok)
		op, ok := fields["operation"].(string)
		require.True(t, ok)
		reason, ok := fields["reason"].(string)
		require.True(t, ok)
		require.NotEmpty(t, fields["recommendation"])
		require.NotContains(t, fields["recommendation"], string(msg))
		index := [3]string{alg, op, reason}
		require.False(t, seen[index], "%v duplicated", index)
		seen[index] = true
	}
	wanted := [][3]string{
		{"rsa", "signing", "not_quantum_resistant"},
		{"rsa", "signing", "insecure_algorithm"},
		{"rsa", "verification", "insecure_algorithm"},
		{"ecdsa", "certificate_issuance", "not_quantum_resistant"},
		{"ecdsa", "csr_issuance", "not_quantum_resistant"},
		{"ecdsa", "crl_issuance", "not_quantum_resistant"},
		{"ecdsa", "crl_verification", "not_quantum_resistant"},
		{"ed25519", "signing", "not_quantum_resistant"},
		{"ecdh", "key_establishment", "not_quantum_resistant"},
		{"dh", "key_establishment", "not_quantum_resistant"},
		{"aes_ctr_unauthenticated", "encryption", "insecure_algorithm"},
		{"aes_ctr_unauthenticated", "decryption", "insecure_algorithm"},
		{"sha1", "digest", "insecure_algorithm"},
		{"ecdsa", "jwt_signing", "not_quantum_resistant"},
		{"ecdsa", "jwt_verification", "not_quantum_resistant"},
	}
	if tongsuoAvailable {
		wanted = append(wanted,
			[3]string{"sm2", "signing", "not_quantum_resistant"},
			[3]string{"sm2", "verification", "not_quantum_resistant"})
	}
	for _, item := range wanted {
		require.True(t, seen[item], "%v missing from %v", item, seen)
	}
}

// warningNegativeControls exercises successful symmetric and hybrid TLS
// operations, passive classical key conversions, and rejected inputs.
func warningNegativeControls(t *testing.T, rsaKey *rsa.PrivateKey, observed *observer.ObservedLogs) {
	t.Helper()
	raw, err := gcrypto.Prikey2Der(rsaKey)
	require.NoError(t, err)
	_, err = gcrypto.Der2Prikey(raw)
	require.NoError(t, err)
	_, err = gcrypto.NewRSAPrikey(1024)
	require.Error(t, err)
	_, err = gcrypto.NewEcdh("malformed marker")
	require.Error(t, err)
	_, err = gcrypto.SignByEd25519ph(nil, strings.NewReader("malformed marker"))
	require.Error(t, err)
	ct, err := gcrypto.AEADEncrypt(make([]byte, 16), []byte("symmetric"), nil)
	require.NoError(t, err)
	pt, err := gcrypto.AEADDecrypt(make([]byte, 16), ct, nil)
	require.NoError(t, err)
	require.Equal(t, []byte("symmetric"), pt)
	_, err = gcrypto.HMACSha256([]byte("test"), strings.NewReader("symmetric"))
	require.NoError(t, err)

	conf, err := gcrypto.NewPQCTLSConfig(nil, tls.X25519MLKEM768)
	require.NoError(t, err)
	server := startPQCTestServer(t, conf)
	client := server.Client()
	transport, ok := client.Transport.(*http.Transport)
	require.True(t, ok)
	transport.TLSClientConfig.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	resp, err := client.Get(server.URL)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, tls.X25519MLKEM768, resp.TLS.CurveID)
	require.Empty(t, observed.All())
}

// warningPKIAndExchange checks original certificate/signature and shared-key behavior.
func warningPKIAndExchange(t *testing.T, msg []byte) {
	t.Helper()
	issuer, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	certDER, err := gcrypto.NewX509Cert(issuer, gcrypto.WithX509CertCommonName("issuer"),
		gcrypto.WithX509CertIsCA(), gcrypto.WithX509CertKeyUsage(x509.KeyUsageCertSign, x509.KeyUsageCRLSign))
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)
	require.NoError(t, cert.CheckSignatureFrom(cert))
	csrDER, err := gcrypto.NewX509CSR(issuer, gcrypto.WithX509CSRSubject(pkix.Name{CommonName: "requester"}))
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(csrDER)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
	crlDER, err := gcrypto.NewX509CRL(cert, issuer, big.NewInt(1), nil)
	require.NoError(t, err)
	crl, err := x509.ParseRevocationList(crlDER)
	require.NoError(t, err)
	require.NoError(t, gcrypto.VerifyCRL(cert, crl))

	ed, err := gcrypto.NewEd25519Prikey()
	require.NoError(t, err)
	sig, err := gcrypto.SignByEd25519ph(ed, bytes.NewReader(msg))
	require.NoError(t, err)
	pub, ok := ed.Public().(ed25519.PublicKey)
	require.True(t, ok)
	require.NoError(t, gcrypto.VerifyByEd25519ph(pub, bytes.NewReader(msg), sig))

	ec1, err := gcrypto.NewEcdh(gcrypto.ECDSACurveP384)
	require.NoError(t, err)
	ec2, err := gcrypto.NewEcdh(gcrypto.ECDSACurveP384)
	require.NoError(t, err)
	checkExchange(t, ec1, ec2)
	dh1, err := gcrypto.NewDHKX()
	require.NoError(t, err)
	dh2, err := gcrypto.NewDHKX()
	require.NoError(t, err)
	checkExchange(t, dh1, dh2)
}

// checkExchange proves both peers still produce the same shared secret.
func checkExchange(t *testing.T, a, b gcrypto.KeyExchange) {
	t.Helper()
	ap, err := a.PublicKey()
	require.NoError(t, err)
	bp, err := b.PublicKey()
	require.NoError(t, err)
	ak, err := a.GenerateKey(bp)
	require.NoError(t, err)
	bk, err := b.GenerateKey(ap)
	require.NoError(t, err)
	require.Equal(t, ak, bk)
}

// warningAsymmetricJWT proves the warning is emitted by actual ES256 JWT
// operations, not by a caller merely selecting or parsing a signing method.
func warningAsymmetricJWT(t *testing.T) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	priv, err := gcrypto.Prikey2Pem(key)
	require.NoError(t, err)
	pub, err := gcrypto.Pubkey2Pem(&key.PublicKey)
	require.NoError(t, err)
	codec, err := gjwt.New(gjwt.WithSignMethod(gjwt.SignMethodES256), gjwt.WithPriKeyByte(priv), gjwt.WithPubKeyByte(pub))
	require.NoError(t, err)
	token, err := codec.Sign(&jwt.RegisteredClaims{Subject: "test subject"})
	require.NoError(t, err)
	var claims jwt.RegisteredClaims
	require.NoError(t, codec.ParseClaims(token, &claims))
	require.Equal(t, "test subject", claims.Subject)
}

// warningTongsuoSM2 checks the real subprocess when the optional dependency is installed.
func warningTongsuoSM2(t *testing.T, message []byte) bool {
	t.Helper()
	path, err := exec.LookPath("tongsuo")
	if err != nil {
		return false
	}
	engine, err := gcrypto.NewTongsuo(path)
	require.NoError(t, err)
	key, err := engine.NewPrikey(t.Context())
	require.NoError(t, err)
	pub, err := engine.Prikey2Pubkey(t.Context(), key)
	require.NoError(t, err)
	sig, err := engine.SignBySm2Sm3(t.Context(), key, message)
	require.NoError(t, err)
	require.NoError(t, engine.VerifyBySm2Sm3(t.Context(), pub, sig, message))
	return true
}
