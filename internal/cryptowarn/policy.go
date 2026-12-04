// Package cryptowarn classifies supported cryptographic operations and emits
// advisory, process-bounded diagnostics without changing cryptographic behavior.
package cryptowarn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"sync/atomic"

	"github.com/Laisky/zap"

	glog "github.com/Laisky/go-utils/v7/log"
)

// Algorithm is a closed set of observable crypto algorithm families and profiles.
type Algorithm uint8

const (
	unknown Algorithm = iota
	RSA
	ThresholdRSA
	ECDSA
	ECDH
	DH
	Ed25519
	Schnorr
	SM2
	LegacyRSAOAEP
	LegacyRSAPKCS1
	AESCTR
	SM4CBC
	MD5
	SHA1
	SM4CBCUnboundIV
	endAlgorithm
)

// Operation identifies the successful library boundary, not a caller's label.
type Operation uint8

const (
	unknownOperation Operation = iota
	KeyGeneration
	Signing
	Verification
	Encryption
	Decryption
	KeyEstablishment
	CertificateIssuance
	CSRIssuance
	CRLIssuance
	CRLVerification
	CertificateVerification
	JWTSigning
	JWTVerification
	Digest
	CSRVerification
	endOperation
)

const (
	insecure            = "insecure_algorithm"
	notQuantumResistant = "not_quantum_resistant"
)

var algorithmNames = [...]string{
	RSA: "rsa", ThresholdRSA: "threshold_rsa", ECDSA: "ecdsa", ECDH: "ecdh",
	DH: "dh", Ed25519: "ed25519", Schnorr: "schnorr", SM2: "sm2",
	LegacyRSAOAEP: "rsa_oaep_legacy_chunks", LegacyRSAPKCS1: "rsa_pkcs1v15_encryption",
	AESCTR: "aes_ctr_unauthenticated", SM4CBC: "sm4_cbc_unauthenticated",
	MD5: "md5", SHA1: "sha1", SM4CBCUnboundIV: "sm4_cbc_iv_unbound_mac",
}

var operationNames = [...]string{
	KeyGeneration: "key_generation", Signing: "signing", Verification: "verification",
	Encryption: "encryption", Decryption: "decryption", KeyEstablishment: "key_establishment",
	CertificateIssuance: "certificate_issuance", CSRIssuance: "csr_issuance",
	CRLIssuance: "crl_issuance", CRLVerification: "crl_verification",
	CertificateVerification: "certificate_verification", JWTSigning: "jwt_signing",
	JWTVerification: "jwt_verification", Digest: "digest", CSRVerification: "csr_verification",
}

var seen [endAlgorithm][endOperation][2]atomic.Bool

// Warn records a supported algorithm at a meaningful successful operation.
// Sizes are used for classification only and never logged. Common aliases
// share the same budget, claimed before invoking any logging hook.
func Warn(algorithm Algorithm, operation Operation, bits int) {
	emit(algorithm, operation, bits, false)
}

// Emit reports a fixed algorithm and operation, claiming the process budget first.
func emit(algorithm Algorithm, operation Operation, bits int, weakDigest bool) {
	if algorithm <= unknown || algorithm >= endAlgorithm ||
		operation <= unknownOperation || operation >= endOperation {
		return
	}
	reason, bucket := notQuantumResistant, 0
	switch algorithm {
	case RSA, ThresholdRSA:
		if weakDigest || (bits > 0 && bits < 2048) {
			reason, bucket = insecure, 1
		}
	case ECDSA:
		if weakDigest || (bits > 0 && bits < 224) {
			reason, bucket = insecure, 1
		}
	case LegacyRSAOAEP, LegacyRSAPKCS1, AESCTR, SM4CBC, SM4CBCUnboundIV, MD5, SHA1:
		reason, bucket = insecure, 1
	case ECDH, DH, Ed25519, Schnorr, SM2:
		// These classical families are not inherently insecure today.
	default:
		return
	}
	if !seen[algorithm][operation][bucket].CompareAndSwap(false, true) {
		return
	}
	msg := "cryptographic operation requires migration planning"
	if operation == Digest && (algorithm == MD5 || algorithm == SHA1) {
		// Preserve the existing weak hasher message and budget.
		msg = algorithmNames[algorithm] +
			" is not safe for cryptographic use; legacy compatibility only (once per process)"
	}
	glog.Shared.Warn(msg,
		zap.String("algorithm", algorithmNames[algorithm]),
		zap.String("operation", operationNames[operation]),
		zap.String("reason", reason),
		zap.String("recommendation", recommendation(algorithm, operation, reason)),
	)
}

// PublicKey warns using the actual signing or verification key. Unsupported
// key types (including native PQ types) are ignored.
func PublicKey(key crypto.PublicKey, operation Operation, signature x509.SignatureAlgorithm) {
	weak := signature == x509.MD5WithRSA || signature == x509.SHA1WithRSA || signature == x509.ECDSAWithSHA1
	switch k := key.(type) {
	case *rsa.PublicKey:
		if k != nil && k.N != nil {
			emit(RSA, operation, k.N.BitLen(), weak)
		}
	case *ecdsa.PublicKey:
		if k != nil && k.Curve != nil && k.Params() != nil {
			emit(ECDSA, operation, k.Curve.Params().BitSize, weak)
		}
	case ed25519.PublicKey:
		if len(k) == ed25519.PublicKeySize {
			Warn(Ed25519, operation, 0)
		}
	}
}

// Signer warns using the public key of a signer that completed its operation.
func Signer(key crypto.PrivateKey, operation Operation, signature x509.SignatureAlgorithm) {
	if signer, ok := key.(crypto.Signer); ok {
		PublicKey(signer.Public(), operation, signature)
	}
}

// VerifiedChains reports the actual issuers of verified links. A trust anchor's
// self-signature is not a verified link, and the subject's key is not its signer.
func VerifiedChains(chains [][]*x509.Certificate) {
	for _, chain := range chains {
		for i := 1; i < len(chain); i++ {
			PublicKey(chain[i].PublicKey, CertificateVerification, chain[i-1].SignatureAlgorithm)
		}
	}
}
