package pqc_test

import (
	"bytes"
	"crypto"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v7/crypto/pqc"
)

// TestMLKEM512 validates key serialization, encapsulation and implicit rejection.
func TestMLKEM512(t *testing.T) {
	scheme := pqc.MLKEM512()
	require.Equal(t, "ML-KEM-512", scheme.Name())
	pub, priv, err := scheme.GenerateKeyPair()
	require.NoError(t, err)
	rawPub, err := pub.MarshalBinary()
	require.NoError(t, err)
	rawPriv, err := priv.MarshalBinary()
	require.NoError(t, err)
	_, err = scheme.UnmarshalBinaryPublicKey(rawPub[:len(rawPub)-1])
	require.Error(t, err)
	pub, err = scheme.UnmarshalBinaryPublicKey(rawPub)
	require.NoError(t, err)
	priv, err = scheme.UnmarshalBinaryPrivateKey(rawPriv)
	require.NoError(t, err)
	ct, secret, err := scheme.Encapsulate(pub)
	require.NoError(t, err)
	got, err := scheme.Decapsulate(priv, ct)
	require.NoError(t, err)
	require.Equal(t, secret, got)
	tampered := bytes.Clone(ct)
	tampered[0] ^= 1
	got, err = scheme.Decapsulate(priv, tampered)
	require.NoError(t, err)
	require.NotEqual(t, secret, got)
	_, err = scheme.Decapsulate(priv, ct[:len(ct)-1])
	require.Error(t, err)
}

// TestSLHDSA validates detached signatures and serialized keys for all FIPS 205 sets.
func TestSLHDSA(t *testing.T) {
	sets := []slhdsa.ID{
		slhdsa.SHA2_128s, slhdsa.SHA2_128f, slhdsa.SHAKE_128s, slhdsa.SHAKE_128f,
		slhdsa.SHA2_192s, slhdsa.SHA2_192f, slhdsa.SHAKE_192s, slhdsa.SHAKE_192f,
		slhdsa.SHA2_256s, slhdsa.SHA2_256f, slhdsa.SHAKE_256s, slhdsa.SHAKE_256f,
	}
	for _, id := range sets {
		t.Run(id.String(), func(t *testing.T) {
			priv, err := pqc.GenerateSLHDSA(id)
			require.NoError(t, err)
			rawPriv, err := priv.MarshalBinary()
			require.NoError(t, err)
			rawPub, err := priv.PublicKey().MarshalBinary()
			require.NoError(t, err)
			pub, err := pqc.ParseSLHDSAPublicKey(id, rawPub)
			require.NoError(t, err)
			priv, err = pqc.ParseSLHDSAPrivateKey(id, rawPriv)
			require.NoError(t, err)

			message := slhdsa.NewMessage([]byte("release manifest"))
			context := []byte("registry/v1")
			signature, err := priv.Sign(message, context)
			require.NoError(t, err)
			require.True(t, pub.Verify(message, context, signature))
			require.False(t, pub.Verify(message, []byte("other/v1"), signature))
			require.False(t, pub.Verify(slhdsa.NewMessage([]byte("other manifest")), context, signature))
			require.False(t, pub.Verify(message, context, signature[:len(signature)-1]))
		})
	}
}

// TestSLHDSAPrehashAndInvalidInputs checks HashSLH-DSA separation and rejects
// invalid parameter sets, raw lengths, zero keys and oversized contexts.
func TestSLHDSAPrehashAndInvalidInputs(t *testing.T) {
	_, err := pqc.GenerateSLHDSA(0)
	require.Error(t, err)
	_, err = pqc.ParseSLHDSAPrivateKey(0, nil)
	require.Error(t, err)
	_, err = pqc.ParseSLHDSAPrivateKey(slhdsa.SHA2_128f, []byte{1})
	require.Error(t, err)
	_, err = pqc.ParseSLHDSAPublicKey(slhdsa.SHA2_128f, []byte{1})
	require.Error(t, err)
	priv, err := pqc.GenerateSLHDSA(slhdsa.SHA2_128f)
	require.NoError(t, err)
	data := []byte("artifact contents")
	pre, err := slhdsa.NewPreHashWithHash(crypto.SHA512)
	require.NoError(t, err)
	_, err = pre.Write(data)
	require.NoError(t, err)
	message, err := pre.BuildMessage()
	require.NoError(t, err)
	sig, err := priv.Sign(message, nil)
	require.NoError(t, err)
	require.True(t, priv.PublicKey().Verify(message, nil, sig))
	require.False(t, priv.PublicKey().Verify(slhdsa.NewMessage(data), nil, sig))
	require.False(t, priv.PublicKey().Verify(nil, nil, sig))
	require.False(t, new(pqc.SLHDSAPublicKey).Verify(message, nil, sig))
	_, err = new(pqc.SLHDSAPrivateKey).Sign(message, nil)
	require.Error(t, err)
	_, err = priv.Sign(message, make([]byte, 256))
	require.Error(t, err)
}
