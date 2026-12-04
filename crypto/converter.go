package crypto

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"strings"

	"github.com/Laisky/go-utils/v7/internal/cryptowarn"

	"github.com/Laisky/errors/v2"
)

// SecureCipherSuites get golang built-in cipher suites without known insecure suites
func SecureCipherSuites(filter func(*tls.CipherSuite) bool) []uint16 {
	var cs []uint16
	for _, s := range tls.CipherSuites() {
		if filter == nil || filter(s) {
			cs = append(cs, s.ID)
		}
	}

	return cs
}

// RSAPrikeyBits width of rsa private key
type RSAPrikeyBits int

const (
	// RSAPrikeyBits2048 rsa private key with 2048 bits
	RSAPrikeyBits2048 RSAPrikeyBits = 2048
	// RSAPrikeyBits3072 rsa private key with 3072 bits
	RSAPrikeyBits3072 RSAPrikeyBits = 3072
	// RSAPrikeyBits4096 rsa private key with 4096 bits
	RSAPrikeyBits4096 RSAPrikeyBits = 4096
)

// NewRSAPrikey new rsa privat ekey
func NewRSAPrikey(bits RSAPrikeyBits) (*rsa.PrivateKey, error) {
	switch bits {
	case RSAPrikeyBits2048, RSAPrikeyBits3072, RSAPrikeyBits4096:
	default:
		return nil, errors.Errorf("not support bits %d", bits)
	}

	prikey, err := rsa.GenerateKey(rand.Reader, int(bits))
	if err != nil {
		return nil, errors.Wrapf(err, "generate rsa %d private key", bits)
	}

	cryptowarn.PublicKey(&prikey.PublicKey, cryptowarn.KeyGeneration, 0)
	return prikey, nil
}

// ECDSACurve algorithms
type ECDSACurve string

const (
	// ECDSACurveP256 ecdsa with P256
	ECDSACurveP256 ECDSACurve = "P256"
	// ECDSACurveP384 ecdsa with P384
	ECDSACurveP384 ECDSACurve = "P384"
	// ECDSACurveP521 ecdsa with P521
	ECDSACurveP521 ECDSACurve = "P521"
)

// NewECDSAPrikey new ecdsa private key
func NewECDSAPrikey(curve ECDSACurve) (*ecdsa.PrivateKey, error) {
	var c elliptic.Curve
	switch curve {
	case ECDSACurveP256:
		c = elliptic.P256()
	case ECDSACurveP384:
		c = elliptic.P384()
	case ECDSACurveP521:
		c = elliptic.P521()
	default:
		return nil, errors.Errorf("unsupport curve %s", curve)
	}

	prikey, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		return nil, errors.Wrapf(err, "generate ecdsa %s private key", curve)
	}

	cryptowarn.PublicKey(&prikey.PublicKey, cryptowarn.KeyGeneration, 0)
	return prikey, nil
}

// NewEd25519Prikey new ed25519 private key
func NewEd25519Prikey() (ed25519.PrivateKey, error) {
	_, pri, err := ed25519.GenerateKey(rand.Reader)
	if err == nil {
		cryptowarn.Warn(cryptowarn.Ed25519, cryptowarn.KeyGeneration, 0)
	}
	return pri, errors.WithStack(err)
}

// Prikey2Der marshal private key by x509.8
func Prikey2Der(key crypto.PrivateKey) ([]byte, error) {
	switch key.(type) {
	case *rsa.PrivateKey,
		*ecdsa.PrivateKey,
		ed25519.PrivateKey:
	default:
		if asMLDSASigner(key) == nil {
			return nil, errors.New("only support rsa/ecdsa/ed25519 private key")
		}
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, errors.Wrap(err, "marshal private key to pkcs8")
	}

	return der, nil
}

// Prikey2Pubkey get public key from private key
func Prikey2Pubkey(prikey crypto.PrivateKey) (pubkey crypto.PublicKey) {
	return prikey.(interface{ Public() crypto.PublicKey }).Public() // nolint:forcetypeassert // panic if not support
}

// Prikey2Pem marshal private key to pem, tailing with line break
func Prikey2Pem(key crypto.PrivateKey) ([]byte, error) {
	der, err := Prikey2Der(key)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	return PrikeyDer2Pem(der), nil
}

// Pubkey2Der marshal public key by pkix
func Pubkey2Der(key crypto.PublicKey) ([]byte, error) {
	switch key.(type) {
	case *rsa.PublicKey,
		*ecdsa.PublicKey,
		ed25519.PublicKey:
	default:
		if !isMLDSAPublicKey(key) {
			return nil, errors.New("only support rsa/ecdsa/ed25519 public key")
		}
	}

	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, errors.Wrap(err, "marshal public key to pkix")
	}

	return der, nil
}

// Pubkey2Pem marshal public key to pem, tailing with line break
func Pubkey2Pem(key crypto.PublicKey) ([]byte, error) {
	der, err := Pubkey2Der(key)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	return PubkeyDer2Pem(der), nil
}

// Cert2Pem marshal x509 certificate to pem, tailing with line break
func Cert2Pem(certs ...*x509.Certificate) (ret []byte) {
	for i := range certs {
		ret = append(ret, CertDer2Pem(Cert2Der(certs[i]))...)
	}

	return
}

// Cert2Der marshal private key by x509.8
func Cert2Der(cert ...*x509.Certificate) (ret []byte) {
	for i := range cert {
		ret = append(ret, cert[i].Raw...)
	}

	return
}

// Der2Cert parse sigle certificate in der
func Der2Cert(certInDer []byte) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(certInDer)
	if err != nil {
		return nil, errors.Wrap(err, "parse certificate der")
	}

	return cert, nil
}

// Der2Certs parses certInDer, which holds one or more concatenated DER-encoded certificates, via
// x509.ParseCertificates. It returns the certificates in input order, or an error if any
// certificate cannot be parsed.
func Der2Certs(certInDer []byte) ([]*x509.Certificate, error) {
	certs, err := x509.ParseCertificates(certInDer)
	if err != nil {
		return nil, errors.Wrap(err, "parse certificates der")
	}

	return certs, nil
}

// Der2CSR parse crl der
func Der2CSR(csrDer []byte) (*x509.CertificateRequest, error) {
	csr, err := x509.ParseCertificateRequest(csrDer)
	if err != nil {
		return nil, errors.Wrap(err, "parse csr der")
	}

	return csr, nil
}

// CSR2Der marshal csr to der
func CSR2Der(csr *x509.CertificateRequest) []byte {
	return csr.Raw
}

// Der2CRL parse crl der
func Der2CRL(crlDer []byte) (*x509.RevocationList, error) {
	crl, err := x509.ParseRevocationList(crlDer)
	if err != nil {
		return nil, errors.Wrap(err, "parse crl der")
	}

	return crl, nil
}

// CRLDer2Pem marshal crl to pem
func CRLDer2Pem(crlDer []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDer})
}

// CRLPem2Der parse crl pem
func CRLPem2Der(crlPem []byte) ([]byte, error) {
	return Pem2Der(crlPem)
}

// Pem2CRL parse crl pem
func Pem2CRL(crlPem []byte) (*x509.RevocationList, error) {
	der, err := Pem2Der(crlPem)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	return Der2CRL(der)
}

// CRL2Der marshal crl to der
func CRL2Der(crl *x509.RevocationList) []byte {
	return crl.Raw
}

// CRL2Pem marshal crl to pem
func CRL2Pem(crl *x509.RevocationList) []byte {
	return CRLDer2Pem(CRL2Der(crl))
}

// Pem2CSR parse csr from pem
func Pem2CSR(csrInPem []byte) (*x509.CertificateRequest, error) {
	csrDer, err := Pem2Der(csrInPem)
	if err != nil {
		return nil, errors.Wrap(err, "parse csr pem")
	}

	return Der2CSR(csrDer)
}

// Pem2Cert parse single certificate in pem
func Pem2Cert(certInPem []byte) (*x509.Certificate, error) {
	der, err := Pem2Der(certInPem)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	return Der2Cert(der)
}

// Pem2Certs parse multiple certificate in pem
func Pem2Certs(certInPem []byte) ([]*x509.Certificate, error) {
	certInPem = bytes.ReplaceAll(certInPem, []byte("----------BEGIN"), []byte("-----\n-----BEGIN"))
	der, err := Pem2Der(certInPem)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	return Der2Certs(der)
}

// RSAPem2Prikey parse private key from x509 v1(rsa) pem
func RSAPem2Prikey(x509v1Pem []byte) (*rsa.PrivateKey, error) {
	der, err := Pem2Der(x509v1Pem)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	return RSADer2Prikey(der)
}

// RSADer2Prikey parse private key from x509 v1(rsa) der
func RSADer2Prikey(x509v1Der []byte) (*rsa.PrivateKey, error) {
	prikey, err := x509.ParsePKCS1PrivateKey(x509v1Der)
	if err != nil {
		return nil, errors.Wrap(err, "parse pkcs1 rsa private key")
	}

	return prikey, nil
}

// Pem2Prikey parse private key from x509 v8(general) pem
func Pem2Prikey(x509v8Pem []byte) (crypto.PrivateKey, error) {
	der, err := Pem2Der(x509v8Pem)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	return Der2Prikey(der)
}

// Pem2Pubkey parse public key from pem
func Pem2Pubkey(pubkeyPem []byte) (crypto.PublicKey, error) {
	der, err := Pem2Der(pubkeyPem)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	return Der2Pubkey(der)
}

// Der2Prikey parse private key from der in x509 v8/v1
func Der2Prikey(prikeyDer []byte) (crypto.PrivateKey, error) {
	prikey, err := x509.ParsePKCS8PrivateKey(prikeyDer)
	if err != nil {
		if strings.Contains(err.Error(), "ParsePKCS1PrivateKey") {
			if prikey, err = x509.ParsePKCS1PrivateKey(prikeyDer); err != nil {
				return nil, errors.Wrap(err, "cannot parse by pkcs1 nor pkcs8")
			}

			return prikey, nil
		}

		return nil, errors.Wrap(err, "parse by pkcs8")
	}

	return prikey, nil
}

// Der2Pubkey parse public key from der in x509 pkcs1/pkix
func Der2Pubkey(pubkeyDer []byte) (crypto.PublicKey, error) {
	rsapubkey, err := x509.ParsePKCS1PublicKey(pubkeyDer)
	if err != nil {
		if strings.Contains(err.Error(), "ParsePKIXPublicKey") {
			pubkey, err := x509.ParsePKIXPublicKey(pubkeyDer)
			if err != nil {
				return nil, errors.Wrap(err, "cannot parse by pkcs1 nor pkix")
			}

			return pubkey, nil
		}

		return nil, errors.Wrap(err, "parse by pkcs1")
	}

	return rsapubkey, nil
}

// PrikeyDer2Pem convert private key in der to pem
func PrikeyDer2Pem(prikeyInDer []byte) (prikeyInPem []byte) {
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: prikeyInDer})
}

// PubkeyDer2Pem convert public key in der to pem
func PubkeyDer2Pem(pubkeyInDer []byte) (prikeyInPem []byte) {
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubkeyInDer})
}

// CertDer2Pem convert certificate in der to pem, tailing with line break
func CertDer2Pem(certInDer []byte) (certInPem []byte) {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certInDer})
}

// CSRDer2Pem convert CSR in der to pem, tailing with line break
func CSRDer2Pem(CSRInDer []byte) (CSRInPem []byte) {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: CSRInDer})
}

// Pem2Der convert pem to der
//
// support one or more certs
func Pem2Der(pemBytes []byte) (derBytes []byte, err error) {
	pemBytes = bytes.ReplaceAll(pemBytes, []byte("----------BEGIN"), []byte("-----\n-----BEGIN"))
	pemBytes = bytes.Trim(pemBytes, " \n")
	var (
		data = pemBytes
		blk  *pem.Block
	)
	for {
		blk, data = pem.Decode(data)
		if blk == nil {
			return nil, errors.Errorf("pem format invalid")
		}

		derBytes = append(derBytes, blk.Bytes...)
		if len(data) == 0 {
			break
		}
	}

	return derBytes, errors.WithStack(err)
}

// Pem2Ders convert pem to ders
//
// support one or more certs
func Pem2Ders(pemBytes []byte) (dersBytes [][]byte, err error) {
	pemBytes = bytes.Trim(pemBytes, " \n")
	var (
		data = pemBytes
		blk  *pem.Block
	)
	for {
		blk, data = pem.Decode(data)
		if blk == nil {
			return nil, errors.Errorf("pem format invalid")
		}

		d := make([]byte, len(blk.Bytes))
		copy(d, blk.Bytes)

		dersBytes = append(dersBytes, d)
		if len(data) == 0 {
			break
		}
	}

	return dersBytes, errors.WithStack(err)
}

// VerifyCertByPrikey verify cert by prikey
func VerifyCertByPrikey(certPem []byte, prikeyPem []byte) error {
	_, err := tls.X509KeyPair(certPem, prikeyPem)
	return errors.WithStack(err)
}

// SplitCertsPemChain split pem chain to multiple pem
func SplitCertsPemChain(pemChain string) (pems []string) {
	vs := strings.Split(pemChain, "-----END CERTIFICATE-----")
	for _, v := range vs {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}

		pems = append(pems, v+"\n-----END CERTIFICATE-----")
	}

	return
}

// X509CrlOptions2Tpl marshal x509 crl options to x509.RevocationList
func X509CrlOptions2Tpl(opts ...X509CRLOption) (*x509.RevocationList, error) {
	opt, err := new(x509CRLOption).applyOpts(opts...)
	if err != nil {
		return nil, errors.Wrap(err, "apply options")
	}

	tpl := &x509.RevocationList{
		SignatureAlgorithm: opt.signatureAlgorithm,
		ThisUpdate:         opt.thisUpdate,
		NextUpdate:         opt.nextUpdate,
	}

	return tpl, nil
}
