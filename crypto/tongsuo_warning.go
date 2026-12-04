package crypto

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"

	"github.com/emmansun/gmsm/smx509"

	"github.com/Laisky/go-utils/v6/internal/cryptowarn"
)

// warnTongsuoKey classifies a successfully used, recognized PEM key without
// generalizing from the invoked command name. Diagnostics must not change
// support for PEM that only the external executable understands.
func warnTongsuoKey(encoded []byte, private bool, op cryptowarn.Operation) {
	for len(encoded) != 0 {
		block, rest := pem.Decode(encoded)
		if block == nil {
			return
		}
		encoded = rest
		var key any
		var err error
		if private {
			switch block.Type {
			case "PRIVATE KEY":
				key, err = smx509.ParsePKCS8PrivateKey(block.Bytes)
			case "EC PRIVATE KEY", "SM2 PRIVATE KEY":
				key, err = smx509.ParseECPrivateKey(block.Bytes)
			case "RSA PRIVATE KEY":
				key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
			default:
				continue
			}
			if signer, ok := key.(crypto.Signer); ok && err == nil {
				warnTongsuoPublicKey(signer.Public(), op, x509.UnknownSignatureAlgorithm)
			}
		} else {
			switch block.Type {
			case "PUBLIC KEY":
				key, err = smx509.ParsePKIXPublicKey(block.Bytes)
			case "RSA PUBLIC KEY":
				key, err = x509.ParsePKCS1PublicKey(block.Bytes)
			default:
				continue
			}
			if err == nil {
				warnTongsuoPublicKey(key, op, x509.UnknownSignatureAlgorithm)
			}
		}
		return
	}
}

// warnTongsuoPublicKey recognizes the distinct SM2 curve before ordinary ECDSA.
func warnTongsuoPublicKey(key any, op cryptowarn.Operation, algorithm x509.SignatureAlgorithm) {
	if key != nil && isSM2PublicKey(key) {
		cryptowarn.Warn(cryptowarn.SM2, op, 0)
		return
	}
	cryptowarn.PublicKey(key, op, algorithm)
}
