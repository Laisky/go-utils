package jwt

import (
	"crypto/mldsa"
	"testing"

	jwtv5 "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

// BenchmarkMLDSAJWT measures repeated issuance and verification with configured keys and overrides.
func BenchmarkMLDSAJWT(b *testing.B) {
	for _, profile := range []struct {
		method mldsaSigningMethod
		params mldsa.Parameters
	}{
		{SignMethodMLDSA44, mldsa.MLDSA44()},
		{SignMethodMLDSA65, mldsa.MLDSA65()},
		{SignMethodMLDSA87, mldsa.MLDSA87()},
	} {
		b.Run(profile.method.Alg(), func(b *testing.B) {
			pri, pub := mldsaJWTTestKeys(b, profile.params)
			otherPri, otherPub := mldsaJWTTestKeys(b, profile.params)
			instance, err := New(WithSignMethod(profile.method), WithPriKeyByte(pri), WithPubKeyByte(pub))
			require.NoError(b, err)
			claims := jwtv5.RegisteredClaims{Subject: "benchmark"}
			token, err := instance.Sign(claims)
			require.NoError(b, err)
			overridePrivate := WithDividePriKey(otherPri)
			overridePublic := WithDividePubKey(otherPub)
			otherToken, err := instance.Sign(claims, overridePrivate)
			require.NoError(b, err)
			b.Run("sign-configured", func(b *testing.B) {
				for b.Loop() {
					if _, err := instance.Sign(claims); err != nil {
						b.Fatal(err)
					}
				}
			})
			for _, c := range []struct {
				name, token string
				wantError   bool
				opts        []DivideOption
			}{
				{"verify-configured", token, false, nil},
				{"verify-wrong-signature", otherToken, true, nil},
				{"verify-override", otherToken, false, []DivideOption{overridePublic}},
			} {
				b.Run(c.name, func(b *testing.B) {
					for b.Loop() {
						var dest jwtv5.RegisteredClaims
						if err := instance.ParseClaims(c.token, &dest, c.opts...); (err != nil) != c.wantError {
							b.Fatalf("unexpected result: %v", err)
						}
					}
				})
			}
			b.Run("sign-override", func(b *testing.B) {
				for b.Loop() {
					if _, err := instance.Sign(claims, overridePrivate); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}
