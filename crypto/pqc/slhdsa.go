package pqc

import (
	"github.com/Laisky/errors/v2"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// SLHDSAPrivateKey holds a FIPS 205 private key. Use GenerateSLHDSA or
// ParseSLHDSAPrivateKey to construct one; the zero value is not usable.
type SLHDSAPrivateKey struct {
	key slhdsa.PrivateKey
}

// SLHDSAPublicKey holds a FIPS 205 verification key. Its zero value is not usable.
type SLHDSAPublicKey struct {
	key slhdsa.PublicKey
}

// GenerateSLHDSA generates an SLH-DSA keypair for the named FIPS 205 parameter
// set using system randomness. The private key also exposes its public key.
func GenerateSLHDSA(parameterSet slhdsa.ID) (*SLHDSAPrivateKey, error) {
	if !parameterSet.IsValid() {
		return nil, errors.New("invalid SLH-DSA parameter set")
	}
	_, key, err := slhdsa.GenerateKey(nil, parameterSet)
	if err != nil {
		return nil, errors.Wrap(err, "generate SLH-DSA key")
	}
	return &SLHDSAPrivateKey{key}, nil
}

// ParseSLHDSAPrivateKey parses a FIPS 205 raw private key under an explicitly
// supplied parameter set. Store the parameter identity alongside the bytes.
func ParseSLHDSAPrivateKey(parameterSet slhdsa.ID, raw []byte) (*SLHDSAPrivateKey, error) {
	if !parameterSet.IsValid() {
		return nil, errors.New("invalid SLH-DSA parameter set")
	}
	key := slhdsa.PrivateKey{ID: parameterSet}
	if err := key.UnmarshalBinary(raw); err != nil {
		return nil, errors.Wrap(err, "parse SLH-DSA private key")
	}
	return &SLHDSAPrivateKey{key}, nil
}

// ParseSLHDSAPublicKey parses a FIPS 205 raw verification key under an
// explicitly supplied parameter set.
func ParseSLHDSAPublicKey(parameterSet slhdsa.ID, raw []byte) (*SLHDSAPublicKey, error) {
	if !parameterSet.IsValid() {
		return nil, errors.New("invalid SLH-DSA parameter set")
	}
	key := slhdsa.PublicKey{ID: parameterSet}
	if err := key.UnmarshalBinary(raw); err != nil {
		return nil, errors.Wrap(err, "parse SLH-DSA public key")
	}
	return &SLHDSAPublicKey{key}, nil
}

// PublicKey returns the corresponding verification key, or nil for an
// uninitialized private key.
func (k *SLHDSAPrivateKey) PublicKey() *SLHDSAPublicKey {
	if k == nil || !k.key.IsValid() {
		return nil
	}
	return &SLHDSAPublicKey{k.key.PublicKey()}
}

// MarshalBinary returns the raw FIPS 205 private key. The bytes are sensitive
// and do not encode the parameter set.
func (k *SLHDSAPrivateKey) MarshalBinary() ([]byte, error) {
	if k == nil || !k.key.IsValid() {
		return nil, errors.New("invalid SLH-DSA private key")
	}
	raw, err := k.key.MarshalBinary()
	return raw, errors.WithStack(err)
}

// MarshalBinary returns the raw FIPS 205 verification key. Its parameter set
// is not encoded in the bytes.
func (k *SLHDSAPublicKey) MarshalBinary() ([]byte, error) {
	if k == nil || !k.key.IsValid() {
		return nil, errors.New("invalid SLH-DSA public key")
	}
	raw, err := k.key.MarshalBinary()
	return raw, errors.WithStack(err)
}

// Sign returns a randomized SLH-DSA signature over the message and a context
// of at most 255 bytes. Use slhdsa.NewMessage for pure signatures or the
// upstream slhdsa.PreHash helpers for standardized HashSLH-DSA.
func (k *SLHDSAPrivateKey) Sign(message *slhdsa.Message, context []byte) ([]byte, error) {
	if k == nil || !k.key.IsValid() || message == nil {
		return nil, errors.New("invalid SLH-DSA signing input")
	}
	signature, err := slhdsa.SignRandomized(&k.key, nil, message, context)
	if err != nil {
		return nil, errors.Wrap(err, "sign SLH-DSA message")
	}
	return signature, nil
}

// Verify checks the signature of message in the same context used by the
// signer. Invalid keys, messages, contexts or signatures return false.
func (k *SLHDSAPublicKey) Verify(message *slhdsa.Message, context, signature []byte) bool {
	return k != nil && k.key.IsValid() && message != nil &&
		slhdsa.Verify(&k.key, message, signature, context)
}
