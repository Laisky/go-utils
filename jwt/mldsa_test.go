package jwt

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

// mldsaJWTTestKeys generates the private and public PEM fixtures for params.
func mldsaJWTTestKeys(t testing.TB, params mldsa.Parameters) ([]byte, []byte) {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	publicDER, err := x509.MarshalPKIXPublicKey(key.PublicKey())
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})
}

// TestRFC9964MLDSAJWT verifies compact tokens through the existing JWT interface
// with distinct signer and verifier configurations and per-call key overrides.
func TestRFC9964MLDSAJWT(t *testing.T) {
	for _, tc := range []struct {
		method mldsaSigningMethod
		params mldsa.Parameters
	}{
		{SignMethodMLDSA44, mldsa.MLDSA44()},
		{SignMethodMLDSA65, mldsa.MLDSA65()},
		{SignMethodMLDSA87, mldsa.MLDSA87()},
	} {
		t.Run(tc.method.Alg(), func(t *testing.T) {
			privatePEM, publicPEM := mldsaJWTTestKeys(t, tc.params)
			signInstance, err := New(WithSignMethod(tc.method), WithPriKeyByte(privatePEM))
			require.NoError(t, err)
			verifyInstance, err := New(WithSignMethod(tc.method), WithPubKeyByte(publicPEM))
			require.NoError(t, err)
			var signer, verifier JWT = signInstance, verifyInstance
			claims := jwtv5.RegisteredClaims{Subject: "fictional-service"}
			token, err := signer.Sign(claims)
			require.NoError(t, err)
			parsed, _, err := jwtv5.NewParser().ParseUnverified(token, &jwtv5.RegisteredClaims{})
			require.NoError(t, err)
			require.Equal(t, tc.method.Alg(), parsed.Header["alg"])
			var good jwtv5.RegisteredClaims
			require.NoError(t, verifier.ParseClaims(token, &good))
			require.Equal(t, claims.Subject, good.Subject)

			alternatePrivate, alternatePublic := mldsaJWTTestKeys(t, tc.params)
			withOverrides, err := signer.Sign(claims, WithDividePriKey(alternatePrivate))
			require.NoError(t, err)
			require.ErrorIs(t, verifier.ParseClaims(withOverrides, &jwtv5.RegisteredClaims{}), jwtv5.ErrTokenSignatureInvalid)
			require.NoError(t, verifier.ParseClaims(withOverrides, &jwtv5.RegisteredClaims{}, WithDividePubKey(alternatePublic)))
			require.Error(t, verifier.ParseClaims(token, &jwtv5.RegisteredClaims{}, WithDividePubKey(alternatePublic)))

			// A valid compact token with changed claims does not verify.
			parts := strings.Split(token, ".")
			parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"changed"}`))
			require.ErrorIs(t, verifier.ParseClaims(strings.Join(parts, "."), &jwtv5.RegisteredClaims{}), jwtv5.ErrTokenSignatureInvalid)
		})
	}
}

// TestMLDSAJWTValidation checks that selecting post-quantum verification neither
// permits other algorithms nor changes the package's validation of time claims.
func TestMLDSAJWTValidation(t *testing.T) {
	privatePEM, publicPEM := mldsaJWTTestKeys(t, mldsa.MLDSA65())
	optIn, err := New(WithSignMethod(SignMethodMLDSA65), WithPriKeyByte(privatePEM), WithPubKeyByte(publicPEM))
	require.NoError(t, err)
	now := time.Now()
	for _, tc := range []struct {
		name   string
		claims jwtv5.RegisteredClaims
		want   error
	}{
		{"expired", jwtv5.RegisteredClaims{ExpiresAt: jwtv5.NewNumericDate(now.Add(-time.Hour))}, jwtv5.ErrTokenExpired},
		{"future-issued", jwtv5.RegisteredClaims{IssuedAt: jwtv5.NewNumericDate(now.Add(time.Hour))}, jwtv5.ErrTokenUsedBeforeIssued},
		{"not-before", jwtv5.RegisteredClaims{NotBefore: jwtv5.NewNumericDate(now.Add(time.Hour))}, jwtv5.ErrTokenNotValidYet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, err := optIn.Sign(tc.claims)
			require.NoError(t, err)
			require.ErrorIs(t, optIn.ParseClaims(token, &jwtv5.RegisteredClaims{}), tc.want)
		})
	}

	classical, err := New(WithSecretByte([]byte("test-only-fixture-not-for-deploy!")))
	require.NoError(t, err)
	classicalToken, err := classical.Sign(jwtv5.RegisteredClaims{})
	require.NoError(t, err)
	require.NoError(t, classical.ParseClaims(classicalToken, &jwtv5.RegisteredClaims{}))
	require.ErrorIs(t, optIn.ParseClaims(classicalToken, &jwtv5.RegisteredClaims{}), jwtv5.ErrTokenSignatureInvalid)

	token, err := optIn.Sign(jwtv5.RegisteredClaims{})
	require.NoError(t, err)
	require.ErrorIs(t, classical.ParseClaims(token, &jwtv5.RegisteredClaims{}), jwtv5.ErrTokenSignatureInvalid)
	otherPrivate, otherPublic := mldsaJWTTestKeys(t, mldsa.MLDSA44())
	other, err := New(WithSignMethod(SignMethodMLDSA44), WithPriKeyByte(otherPrivate), WithPubKeyByte(otherPublic))
	require.NoError(t, err)
	otherToken, err := other.Sign(jwtv5.RegisteredClaims{})
	require.NoError(t, err)
	require.ErrorIs(t, optIn.ParseClaims(otherToken, &jwtv5.RegisteredClaims{}), jwtv5.ErrTokenSignatureInvalid)
	require.ErrorContains(t, optIn.ParseClaims(token, &jwtv5.RegisteredClaims{}, WithDividePubKey(otherPublic)), "does not match ML-DSA-65")
	_, err = optIn.Sign(jwtv5.RegisteredClaims{}, WithDividePriKey(otherPrivate))
	require.ErrorContains(t, err, "does not match ML-DSA-65")

	var nilClaims *jwtv5.RegisteredClaims
	require.Error(t, optIn.ParseClaims(token, nilClaims))
	_, err = optIn.Sign(nilClaims)
	require.Error(t, err)
	require.Error(t, optIn.ParseClaims(token, &jwtv5.RegisteredClaims{}, WithDividePubKey(privatePEM)))
	_, err = optIn.Sign(jwtv5.RegisteredClaims{}, WithDividePriKey(publicPEM))
	require.Error(t, err)
}

// alternateMLDSAAdapter supplies the same algorithm identifier as the package
// adapter but is a different registry implementation.
type alternateMLDSAAdapter struct{ mldsaSigningMethod }

// TestMLDSAJWTRegistryIdentity verifies that a different adapter registered under
// the same identifier does not satisfy the verifier's configured policy.
func TestMLDSAJWTRegistryIdentity(t *testing.T) {
	const method = SignMethodMLDSA65
	privatePEM, publicPEM := mldsaJWTTestKeys(t, mldsa.MLDSA65())
	instance, err := New(WithSignMethod(method), WithPriKeyByte(privatePEM), WithPubKeyByte(publicPEM))
	require.NoError(t, err)
	token, err := instance.Sign(jwtv5.RegisteredClaims{})
	require.NoError(t, err)
	require.NoError(t, instance.ParseClaims(token, &jwtv5.RegisteredClaims{}))

	original := jwtv5.GetSigningMethod(method.Alg())
	t.Cleanup(func() { jwtv5.RegisterSigningMethod(method.Alg(), func() jwtv5.SigningMethod { return original }) })
	jwtv5.RegisterSigningMethod(method.Alg(), func() jwtv5.SigningMethod { return alternateMLDSAAdapter{method} })
	require.ErrorContains(t, instance.ParseClaims(token, &jwtv5.RegisteredClaims{}), "unexpected ML-DSA signing method")
}

// TestMLDSAJWTProtectedAlgorithm verifies that a separately registered alias
// cannot change the configured algorithm in the protected header.
func TestMLDSAJWTProtectedAlgorithm(t *testing.T) {
	const method = SignMethodMLDSA65
	const alias = "go-utils-test-mldsa-alias"
	privatePEM, publicPEM := mldsaJWTTestKeys(t, mldsa.MLDSA65())
	instance, err := New(WithSignMethod(method), WithPubKeyByte(publicPEM))
	require.NoError(t, err)

	jwtv5.RegisterSigningMethod(alias, func() jwtv5.SigningMethod { return method })
	t.Cleanup(func() { jwtv5.RegisterSigningMethod(alias, func() jwtv5.SigningMethod { return nil }) })
	token := jwtv5.NewWithClaims(method, jwtv5.RegisteredClaims{})
	token.Header["alg"] = alias
	signed, err := token.SignedString(privatePEM)
	require.NoError(t, err)
	require.ErrorContains(t, instance.ParseClaims(signed, &jwtv5.RegisteredClaims{}), "unexpected ML-DSA algorithm")
}

// TestMLDSAPEMEnvelope checks the key format separately from key trust or JWT verification.
func TestMLDSAPEMEnvelope(t *testing.T) {
	for _, blockType := range []string{"PRIVATE KEY", "PUBLIC KEY"} {
		t.Run(blockType, func(t *testing.T) {
			// These are inert format fixtures, not cryptographic keys.
			fixture := []byte("fixture bytes")
			block := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: fixture})
			wrapped := "\n\t " + strings.ReplaceAll(string(block), "\n", "\r\n") + " \t\n"
			decoded, err := decodeMLDSAKey([]byte(wrapped), blockType)
			require.NoError(t, err)
			require.Equal(t, fixture, decoded)

			begin := "-----BEGIN " + blockType + "-----"
			for _, tc := range []struct {
				name  string
				input []byte
			}{
				{"extra opener", bytes.Join([][]byte{[]byte(begin), block}, []byte("\n"))},
				{"malformed first line", bytes.Join([][]byte{[]byte(begin + "junk"), block}, []byte("\n"))},
				{"duplicate envelope", bytes.Join([][]byte{block, block}, nil)},
				{"leading text", bytes.Join([][]byte{[]byte("fixture preamble"), block}, []byte("\n"))},
				{"trailing text", bytes.Join([][]byte{block, []byte("fixture epilogue")}, nil)},
				{"headers", pem.EncodeToMemory(&pem.Block{
					Type: blockType, Bytes: fixture, Headers: map[string]string{"Info": "fixture"},
				})},
			} {
				t.Run(tc.name, func(t *testing.T) {
					decoded, err := decodeMLDSAKey(tc.input, blockType)
					require.ErrorContains(t, err, "expected one unencrypted "+blockType+" PEM block")
					require.Nil(t, decoded)
				})
			}
		})
	}
}
