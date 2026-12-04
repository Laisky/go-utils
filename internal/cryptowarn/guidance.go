package cryptowarn

// recommendation returns a stable protocol-specific instruction. These strings
// are adapted to the APIs available in each supported module major.
func recommendation(algorithm Algorithm, operation Operation, reason string) string {
	switch algorithm { //nolint:exhaustive // omitted families use protocol guidance
	case MD5, SHA1:
		return "Use SHA-256 or SHA-512 for new security-sensitive digests; preserve legacy reads."
	case SM4CBC:
		return "Use EncryptBySm4CbcEnvelope for new data; authenticate historical ciphertext separately."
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
		return "Use an authenticated KEM envelope that both peers support; raw ML-KEM is not a ciphertext replacement."
	case CertificateIssuance, CSRIssuance, CRLIssuance, CRLVerification, CertificateVerification:
		return "Plan ML-DSA PKI in go-utils v7 after upgrading trust stores and peers."
	case KeyGeneration:
		if algorithm == RSA || algorithm == SM2 {
			return "Use v7 ML-DSA signatures or an authenticated ML-KEM protocol as appropriate."
		}
		if algorithm == ECDH || algorithm == DH {
			return "Use NewPQCTLSConfig for TLS or an authenticated protocol built with crypto/mlkem."
		}
	default:
		// Continue to signature guidance.
	}
	if reason == insecure {
		return "Retire weak keys or digests; plan interoperable ML-DSA signatures in go-utils v7."
	}
	return "Plan an interoperable post-quantum signature migration with ML-DSA in go-utils v7."
}
