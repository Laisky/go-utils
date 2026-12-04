//go:build go1.27

package crypto

import (
	"crypto"
	"crypto/mldsa"
	"crypto/tls"

	"github.com/Laisky/errors/v2"
)

// asMLDSASigner returns key as a signer only if it is a non-nil ML-DSA private key.
func asMLDSASigner(key crypto.PrivateKey) crypto.Signer {
	if key, ok := key.(*mldsa.PrivateKey); ok && key != nil {
		return key
	}
	return nil
}

// isMLDSAPublicKey reports whether key is a non-nil ML-DSA public key.
func isMLDSAPublicKey(key crypto.PublicKey) bool {
	pub, ok := key.(*mldsa.PublicKey)
	return ok && pub != nil
}

// isPurePQCTLSGroup reports whether group is a supported pure-PQ TLS group.
func isPurePQCTLSGroup(group tls.CurveID) bool {
	return group == tls.MLKEM1024
}

// NewMLDSAPrikeyAndCert generates an ML-DSA private key and returns it as
// PKCS#8 PEM together with a DER certificate built from opts.
func NewMLDSAPrikeyAndCert(params mldsa.Parameters, opts ...X509CertOption) (prikeyPEM, certDER []byte, err error) {
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, nil, errors.Wrap(err, "generate ML-DSA private key")
	}
	prikeyPEM, err = Prikey2Pem(key)
	if err != nil {
		return nil, nil, errors.Wrap(err, "encode ML-DSA private key")
	}
	certDER, err = NewX509Cert(key, opts...)
	if err != nil {
		return nil, nil, errors.Wrap(err, "generate ML-DSA certificate")
	}
	return prikeyPEM, certDER, nil
}
