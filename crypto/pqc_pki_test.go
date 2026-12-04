package crypto_test

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	gcrypto "github.com/Laisky/go-utils/v7/crypto"
)

// TestMLDSAPKI exercises Go-native key formats, CSR issuance, CRLs, and TLS.
func TestMLDSAPKI(t *testing.T) {
	for name, params := range map[string]mldsa.Parameters{
		"44": mldsa.MLDSA44(), "65": mldsa.MLDSA65(), "87": mldsa.MLDSA87(),
	} {
		t.Run(name, func(t *testing.T) {
			caPEM, caDER, err := gcrypto.NewMLDSAPrikeyAndCert(params,
				gcrypto.WithX509CertCommonName("PQC test CA"),
				gcrypto.WithX509CertIsCA(),
				gcrypto.WithX509CertKeyUsage(x509.KeyUsageCertSign, x509.KeyUsageCRLSign))
			require.NoError(t, err)
			caKey, err := gcrypto.Pem2Prikey(caPEM)
			require.NoError(t, err)
			ca, err := x509.ParseCertificate(caDER)
			require.NoError(t, err)
			require.Equal(t, x509.MLDSA, ca.PublicKeyAlgorithm)
			require.Equal(t, x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign|x509.KeyUsageCRLSign, ca.KeyUsage)

			key, err := mldsa.GenerateKey(params)
			require.NoError(t, err)
			privPEM, err := gcrypto.Prikey2Pem(key)
			require.NoError(t, err)
			privateKey, err := gcrypto.Pem2Prikey(privPEM)
			require.NoError(t, err)
			require.True(t, key.Equal(privateKey))

			pubPEM, err := gcrypto.Pubkey2Pem(key.PublicKey())
			require.NoError(t, err)
			publicKey, err := gcrypto.Pem2Pubkey(pubPEM)
			require.NoError(t, err)
			require.True(t, key.PublicKey().Equal(publicKey))

			csrDER, err := gcrypto.NewX509CSR(privateKey,
				gcrypto.WithX509CSRSubject(pkix.Name{CommonName: "pqc.example"}),
				gcrypto.WithX509CSRDNSNames("pqc.example"))
			require.NoError(t, err)
			csr, err := x509.ParseCertificateRequest(csrDER)
			require.NoError(t, err)
			require.NoError(t, csr.CheckSignature())

			leafDER, err := gcrypto.NewX509CertByCSR(ca, caKey, csrDER,
				gcrypto.WithX509SignCSRKeyUsage(x509.KeyUsageDigitalSignature),
				gcrypto.WithX509SignCSRExtKeyUsage(x509.ExtKeyUsageServerAuth))
			require.NoError(t, err)
			leaf, err := x509.ParseCertificate(leafDER)
			require.NoError(t, err)
			require.Equal(t, x509.KeyUsageDigitalSignature, leaf.KeyUsage)
			roots := x509.NewCertPool()
			roots.AddCert(ca)
			_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "pqc.example"})
			require.NoError(t, err)

			crlDER, err := gcrypto.NewX509CRL(ca, caKey, big.NewInt(1), nil)
			require.NoError(t, err)
			crl, err := gcrypto.Der2CRL(crlDER)
			require.NoError(t, err)
			require.NoError(t, gcrypto.VerifyCRL(ca, crl))
			_, err = gcrypto.NewX509CRL(ca, key, big.NewInt(2), nil)
			require.Error(t, err)

			require.NoError(t, gcrypto.VerifyCertByPrikey(gcrypto.CertDer2Pem(leafDER), privPEM))
			pair, err := tls.X509KeyPair(gcrypto.CertDer2Pem(leafDER), privPEM)
			require.NoError(t, err)
			cfg, err := gcrypto.NewPQCTLSConfig(&tls.Config{Certificates: []tls.Certificate{pair}}, tls.MLKEM1024)
			require.NoError(t, err)
			server := startPQCTestServer(t, cfg)
			clientConfig, err := gcrypto.NewPQCTLSConfig(&tls.Config{
				RootCAs: roots, ServerName: "pqc.example",
			}, tls.MLKEM1024)
			require.NoError(t, err)
			transport := &http.Transport{TLSClientConfig: clientConfig}
			t.Cleanup(transport.CloseIdleConnections)
			client := server.Client()
			client.Transport = transport
			resp, err := client.Get(server.URL)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.NotNil(t, resp.TLS)
			require.Equal(t, tls.MLKEM1024, resp.TLS.CurveID)
			require.Len(t, resp.TLS.VerifiedChains, 1)
			require.Equal(t, x509.MLDSA, resp.TLS.VerifiedChains[0][0].PublicKeyAlgorithm)

			message := []byte("release manifest")
			signature, err := key.Sign(nil, message, &mldsa.Options{Context: "manifest-v1"})
			require.NoError(t, err)
			require.NoError(t, mldsa.Verify(key.PublicKey(), message, signature, &mldsa.Options{Context: "manifest-v1"}))
			require.Error(t, mldsa.Verify(key.PublicKey(), message, signature, &mldsa.Options{Context: "other-protocol"}))
			require.Error(t, mldsa.Verify(key.PublicKey(), []byte("wrong manifest"), signature, &mldsa.Options{Context: "manifest-v1"}))
		})
	}
}
