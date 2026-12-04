package cryptowarn

// recommendation returns a stable protocol-specific instruction. These strings
// are adapted to the APIs available in each supported module major.
func recommendation(algorithm Algorithm, operation Operation, reason string) string {
	switch algorithm { //nolint:exhaustive // omitted families use protocol guidance
	case MD5, SHA1:
		return "Use SHA-256 or SHA-512 for new security-sensitive digests; preserve legacy reads."
	case SM4CBC:
		return "Use EncryptBySm4CbcEnvelope for new data; authenticate historical ciphertext separately."
	case SM4CBCUnboundIV:
		return "Use EncryptBySm4CbcEnvelope for new data; " +
			"explicitly migrate historical data with independently authenticated IVs."
	case AESCTR:
		return "Use AEADEncrypt or AEADStreamEncrypt; authenticate historical ciphertext separately."
	case LegacyRSAPKCS1, LegacyRSAOAEP:
		return "Keep only for legacy interoperability; use an authenticated envelope and plan a versioned PQ migration."
	case ThresholdRSA:
		return "Plan a post-quantum protocol migration that preserves threshold quorum."
	default:
		// Continue to protocol-specific guidance.
	}
	switch operation { //nolint:exhaustive // omitted operations use signature guidance
	case JWTSigning, JWTVerification:
		return "Plan a versioned token migration with interoperable verifiers; no PQ JWT method is provided here."
	case KeyEstablishment:
		return "Use NewPQCTLSConfig for TLS or an authenticated protocol built with crypto/mlkem."
	case Encryption, Decryption:
		return "Use SealByPQCHPKE when both peers support its profile; raw ML-KEM is not ciphertext."
	case CSRVerification:
		if reason == insecure {
			return "Retire weak enrollment keys or digests and use ML-DSA PKI when enrollment peers support it."
		}
		return "Use ML-DSA CSR keys when enrollment peers support them."
	case CertificateIssuance, CSRIssuance, CRLIssuance, CRLVerification, CertificateVerification:
		return "Use ML-DSA PKI after upgrading trust stores and peers."
	case KeyGeneration:
		if algorithm == RSA || algorithm == SM2 {
			return "For new protocols, use ML-DSA signatures or an authenticated ML-KEM envelope as appropriate."
		}
		if algorithm == ECDH || algorithm == DH {
			return "Use NewPQCTLSConfig for TLS or an authenticated protocol built with crypto/mlkem."
		}
	default:
		// Continue to signature guidance.
	}
	if reason == insecure {
		return "Retire weak keys or digests; migrate to interoperable ML-DSA or SLH-DSA detached signatures."
	}
	return "Use interoperable ML-DSA or SLH-DSA detached signatures where supported."
}
