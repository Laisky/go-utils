//go:build go1.27

package crypto_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"testing"

	"github.com/stretchr/testify/require"

	gcrypto "github.com/Laisky/go-utils/v6/crypto"
)

// TestPQCHPKEInterop checks all supported profiles against Go's HPKE API in
// both directions, with key import round trips and fail-closed authentication.
func TestPQCHPKEInterop(t *testing.T) {
	for name, kem := range map[string]hpke.KEM{
		"768": hpke.MLKEM768(), "1024": hpke.MLKEM1024(),
		"768-P256": hpke.MLKEM768P256(), "768-X25519": hpke.MLKEM768X25519(),
		"1024-P384": hpke.MLKEM1024P384(),
	} {
		t.Run(name, func(t *testing.T) {
			key, err := kem.GenerateKey()
			require.NoError(t, err)
			keyBytes, err := key.Bytes()
			require.NoError(t, err)
			importedKey, err := kem.NewPrivateKey(keyBytes)
			require.NoError(t, err)
			pub, err := kem.NewPublicKey(key.PublicKey().Bytes())
			require.NoError(t, err)

			info, aad, message := []byte("pqc-test/protocol/v1"), []byte("sequence=1"), []byte("test payload")
			enc, ct, err := gcrypto.SealByPQCHPKE(pub, info, aad, message)
			require.NoError(t, err)
			r, err := hpke.NewRecipient(enc, importedKey, hpke.SHAKE256(), hpke.AES256GCM(), info)
			require.NoError(t, err)
			got, err := r.Open(aad, ct)
			require.NoError(t, err)
			require.Equal(t, message, got)

			enc, sender, err := hpke.NewSender(pub, hpke.SHAKE256(), hpke.AES256GCM(), info)
			require.NoError(t, err)
			ct, err = sender.Seal(aad, message)
			require.NoError(t, err)
			got, err = gcrypto.OpenByPQCHPKE(importedKey, info, aad, enc, ct)
			require.NoError(t, err)
			require.Equal(t, message, got)

			tampered := bytes.Clone(ct)
			tampered[len(tampered)-1] ^= 1
			badEnc := bytes.Clone(enc)
			badEnc[0] ^= 1
			wrongKey, err := kem.GenerateKey()
			require.NoError(t, err)
			for name, input := range map[string]struct {
				key                hpke.PrivateKey
				info, aad, enc, ct []byte
			}{
				"wrong key":         {wrongKey, info, aad, enc, ct},
				"wrong context":     {key, []byte("other protocol"), aad, enc, ct},
				"wrong AAD":         {key, info, []byte("sequence=2"), enc, ct},
				"changed payload":   {key, info, aad, enc, tampered},
				"changed KEM field": {key, info, aad, badEnc, ct},
				"short KEM field":   {key, info, aad, enc[:len(enc)-1], ct},
			} {
				t.Run(name, func(t *testing.T) {
					got, err := gcrypto.OpenByPQCHPKE(input.key, input.info, input.aad, input.enc, input.ct)
					require.Error(t, err)
					require.Nil(t, got)
				})
			}
		})
	}
}

// TestPQCHPKERejectsClassicalKey ensures ordinary HPKE cannot silently bypass
// the post-quantum policy, even for a valid classical ciphertext.
func TestPQCHPKERejectsClassicalKey(t *testing.T) {
	key, err := hpke.DHKEM(ecdh.P256()).GenerateKey()
	require.NoError(t, err)
	_, _, err = gcrypto.SealByPQCHPKE(key.PublicKey(), nil, nil, []byte("data"))
	require.Error(t, err)
	enc, sender, err := hpke.NewSender(key.PublicKey(), hpke.SHAKE256(), hpke.AES256GCM(), nil)
	require.NoError(t, err)
	ct, err := sender.Seal(nil, []byte("data"))
	require.NoError(t, err)
	got, err := gcrypto.OpenByPQCHPKE(key, nil, nil, enc, ct)
	require.Error(t, err)
	require.Nil(t, got)
}
