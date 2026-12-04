//go:build !go1.27

package crypto

import (
	"crypto"
	"crypto/tls"
)

// asMLDSASigner returns nil because this Go version lacks public ML-DSA signers.
func asMLDSASigner(_ crypto.PrivateKey) crypto.Signer { return nil }

// isMLDSAPublicKey returns false because this Go version lacks ML-DSA public keys.
func isMLDSAPublicKey(_ crypto.PublicKey) bool { return false }

// isPurePQCTLSGroup returns false because this Go version lacks pure-PQ TLS groups.
func isPurePQCTLSGroup(_ tls.CurveID) bool { return false }
