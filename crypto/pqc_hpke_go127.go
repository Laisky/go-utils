//go:build go1.27

package crypto

import (
	"crypto/hpke"

	"github.com/Laisky/errors/v2"
)

// SealByPQCHPKE encrypts one message to an authenticated recipient public key
// using HPKE base mode with a post-quantum KEM, SHAKE256 and AES-256-GCM. It
// returns the encapsulated key and authenticated ciphertext as separate
// standard HPKE fields. Use info for protocol context and aad for message
// metadata; both must match on Open. Base mode does not authenticate a sender.
func SealByPQCHPKE(key hpke.PublicKey, info, aad, plaintext []byte) (enc, ciphertext []byte, err error) {
	if key == nil || !isPQCHPKEKEM(key.KEM()) {
		return nil, nil, errors.New("HPKE requires a supported post-quantum recipient key")
	}
	enc, sender, err := hpke.NewSender(key, hpke.SHAKE256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, nil, errors.Wrap(err, "initialize post-quantum HPKE sender")
	}
	ciphertext, err = sender.Seal(aad, plaintext)
	if err != nil {
		return nil, nil, errors.Wrap(err, "seal post-quantum HPKE message")
	}
	return enc, ciphertext, nil
}

// OpenByPQCHPKE decrypts an HPKE base-mode record using the recipient key,
// protocol context and associated data. It returns no plaintext on failure
// and never tries a different suite or legacy format.
func OpenByPQCHPKE(key hpke.PrivateKey, info, aad, enc, ciphertext []byte) ([]byte, error) {
	if key == nil || !isPQCHPKEKEM(key.KEM()) {
		return nil, errors.New("HPKE requires a supported post-quantum recipient key")
	}
	recipient, err := hpke.NewRecipient(enc, key, hpke.SHAKE256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, errors.Wrap(err, "initialize post-quantum HPKE recipient")
	}
	plaintext, err := recipient.Open(aad, ciphertext)
	if err != nil {
		return nil, errors.Wrap(err, "open post-quantum HPKE message")
	}
	return plaintext, nil
}

// isPQCHPKEKEM reports whether kem is one of the supported ML-KEM profiles.
func isPQCHPKEKEM(kem hpke.KEM) bool {
	switch kem.ID() {
	case hpke.MLKEM768().ID(), hpke.MLKEM1024().ID(),
		hpke.MLKEM768P256().ID(), hpke.MLKEM768X25519().ID(), hpke.MLKEM1024P384().ID():
		return true
	default:
		return false
	}
}
