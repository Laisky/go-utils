// Package pqc provides opt-in implementations of standardized PQC primitives
// not available in the Go standard library. For ML-KEM-768, ML-KEM-1024 and
// ML-DSA, use Go's crypto/mlkem and crypto/mldsa packages instead.
package pqc

import (
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
)

// MLKEM512 returns the CIRCL FIPS 203 ML-KEM-512 scheme for applications
// explicitly needing this parameter set. Prefer Go's ML-KEM-768 or
// ML-KEM-1024 for new protocols. Encapsulate returns ciphertext first,
// unlike crypto/mlkem. Do not use the shared secret as a ciphertext.
func MLKEM512() kem.Scheme {
	return mlkem512.Scheme()
}
