package jwt

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"os"
	"os/exec"
	"sync"
	"testing"

	jwtv5 "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

// TestMLDSAProcessLifecycle verifies recognition before New and registration conflicts in separate processes.
func TestMLDSAProcessLifecycle(t *testing.T) {
	const childMode = "GO_UTILS_MLDSA_TEST_MODE"
	switch os.Getenv(childMode) {
	case "decode":
		var tokens []string
		require.NoError(t, json.NewDecoder(os.Stdin).Decode(&tokens))
		for _, token := range tokens {
			var claims jwtv5.RegisteredClaims
			require.NoError(t, ParseTokenWithoutValidate(token, &claims))
			require.Equal(t, "fixture", claims.Subject)
		}
		require.Error(t, ParseTokenWithoutValidate("invalid", &jwtv5.RegisteredClaims{}))
		return
	case "conflict":
		const method = SignMethodMLDSA65
		jwtv5.RegisterSigningMethod(method.Alg(), func() jwtv5.SigningMethod { return alternateMLDSAAdapter{method} })
		pri, pub := mldsaJWTTestKeys(t, mldsa.MLDSA65())
		other, err := New(WithSignMethod(method), WithSignMethod(SignMethodHS256), WithSecretByte(make([]byte, 32)))
		require.NoError(t, err)
		token, err := other.Sign(jwtv5.RegisteredClaims{})
		require.NoError(t, err)
		require.NoError(t, other.ParseClaims(token, &jwtv5.RegisteredClaims{}))

		instance, err := New(WithSignMethod(method), WithPriKeyByte(pri), WithPubKeyByte(pub))
		if err == nil {
			token, signErr := instance.Sign(jwtv5.RegisteredClaims{})
			require.NoError(t, signErr)
			t.Fatalf("construction and signing unexpectedly succeeded; verification: %v",
				instance.ParseClaims(token, &jwtv5.RegisteredClaims{}))
		}
		require.ErrorContains(t, err, "ML-DSA-65 signing method registry")
		return
	}

	fixtures := []struct {
		method mldsaSigningMethod
		params mldsa.Parameters
	}{
		{SignMethodMLDSA44, mldsa.MLDSA44()},
		{SignMethodMLDSA65, mldsa.MLDSA65()},
		{SignMethodMLDSA87, mldsa.MLDSA87()},
	}
	t.Run("without-construction", func(t *testing.T) {
		var tokens []string
		for _, fixture := range fixtures {
			privatePEM, _ := mldsaJWTTestKeys(t, fixture.params)
			token, err := jwtv5.NewWithClaims(fixture.method, jwtv5.RegisteredClaims{Subject: "fixture"}).
				SignedString(privatePEM)
			require.NoError(t, err)
			tokens = append(tokens, token)
		}
		payload, err := json.Marshal(tokens)
		require.NoError(t, err)
		cmd := exec.Command(os.Args[0], "-test.run=^TestMLDSAProcessLifecycle$")
		cmd.Env = append(os.Environ(), childMode+"=decode")
		cmd.Stdin = bytes.NewReader(payload)
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
	})
	t.Run("registry-conflict", func(t *testing.T) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestMLDSAProcessLifecycle$")
		cmd.Env = append(os.Environ(), childMode+"=conflict")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
	})
}

// TestMLDSANilClaims verifies error behavior for nil signing claims and invalid parse destinations.
func TestMLDSANilClaims(t *testing.T) {
	pri, pub := mldsaJWTTestKeys(t, mldsa.MLDSA65())
	pq, err := New(WithSignMethod(SignMethodMLDSA65), WithPriKeyByte(pri), WithPubKeyByte(pub))
	require.NoError(t, err)
	hmac, err := New(WithSecretByte(make([]byte, 32)))
	require.NoError(t, err)
	es, err := New(WithSignMethod(SignMethodES256), WithPriKeyByte(es256PriByte), WithPubKeyByte(es256PubByte))
	require.NoError(t, err)

	for _, input := range []struct {
		name   string
		claims jwtv5.Claims
	}{
		{"untyped-nil", nil},
		{"typed-nil-pointer", (*jwtv5.RegisteredClaims)(nil)},
		{"nil-map", jwtv5.MapClaims(nil)},
	} {
		t.Run("sign/"+input.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				token, err := pq.Sign(input.claims)
				require.Error(t, err)
				require.Empty(t, token)
			})
		})
	}
	for _, profile := range []struct {
		name string
		impl *Type
	}{{"pq", pq}, {"hmac", hmac}, {"ecdsa", es}} {
		token, err := profile.impl.Sign(jwtv5.RegisteredClaims{Subject: "fixture"})
		require.NoError(t, err)
		for _, dest := range []struct {
			name   string
			claims jwtv5.Claims
		}{{"nil", nil}, {"typed-nil", (*jwtv5.RegisteredClaims)(nil)}, {"value", jwtv5.RegisteredClaims{}}} {
			t.Run("parse/"+profile.name+"/"+dest.name, func(t *testing.T) {
				require.NotPanics(t, func() { require.Error(t, profile.impl.ParseClaims(token, dest.claims)) })
			})
		}
		var good jwtv5.RegisteredClaims
		require.NoError(t, profile.impl.ParseClaims(token, &good))
		require.Equal(t, "fixture", good.Subject)
	}
	token, err := pq.Sign(jwtv5.MapClaims{"sub": "map-fixture"})
	require.NoError(t, err)
	var claims jwtv5.MapClaims
	require.NoError(t, pq.ParseClaims(token, &claims))
	require.Equal(t, "map-fixture", claims["sub"])
}

// TestMLDSAConcurrentOverrides checks configured keys and independent override keys on the same instance.
func TestMLDSAConcurrentOverrides(t *testing.T) {
	const method = SignMethodMLDSA65
	pri, pub := mldsaJWTTestKeys(t, mldsa.MLDSA65())
	otherPri, otherPub := mldsaJWTTestKeys(t, mldsa.MLDSA65())
	instance, err := New(WithSignMethod(method), WithPriKeyByte(pri), WithPubKeyByte(pub))
	require.NoError(t, err)
	keyless, err := New(WithSignMethod(method))
	require.NoError(t, err)
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			impl := instance
			if i%3 == 0 {
				created, err := New(WithSignMethod(method), WithPriKeyByte(pri), WithPubKeyByte(pub))
				if err != nil {
					t.Error(err)
					return
				}
				impl = created
			}
			var privateOpts, publicOpts []DivideOption
			if i%2 == 0 {
				privateOpts = []DivideOption{WithDividePriKey(otherPri)}
				publicOpts = []DivideOption{WithDividePubKey(otherPub)}
				if i%4 == 0 {
					impl = keyless
				}
			}
			token, err := impl.Sign(jwtv5.RegisteredClaims{Subject: "fixture"}, privateOpts...)
			if err != nil {
				t.Error(err)
				return
			}
			var got jwtv5.RegisteredClaims
			if err := impl.ParseClaims(token, &got, publicOpts...); err != nil || got.Subject != "fixture" {
				t.Errorf("unexpected verification result: %v, subject %q", err, got.Subject)
			}
		})
	}
	wg.Wait()
}

// TestMLDSACompactHeaderPolicy checks the verified compact profile using signed synthetic fixtures.
func TestMLDSACompactHeaderPolicy(t *testing.T) {
	const method = SignMethodMLDSA65
	pri, pub := mldsaJWTTestKeys(t, mldsa.MLDSA65())
	instance, err := New(WithSignMethod(method), WithPubKeyByte(pub))
	require.NoError(t, err)
	for _, test := range []struct {
		name      string
		headers   map[string]any
		rejection string
	}{
		{"known-metadata", map[string]any{"kid": "fixture", "b64": true}, ""},
		{"unknown-extension", map[string]any{"crit": []string{"example"}, "example": true}, "crit"},
		{"missing-extension-member", map[string]any{"crit": []string{"example"}}, "crit"},
		{"empty-crit", map[string]any{"crit": []string{}}, "crit"},
		{"malformed-crit", map[string]any{"crit": 1}, "crit"},
		{"null-crit", map[string]any{"crit": nil}, "crit"},
		{"unencoded-payload-mode", map[string]any{"b64": false}, "b64"},
		{"malformed-b64", map[string]any{"b64": "true"}, "b64"},
	} {
		t.Run(test.name, func(t *testing.T) {
			token := jwtv5.NewWithClaims(method, jwtv5.RegisteredClaims{Subject: "fixture"})
			for name, value := range test.headers {
				token.Header[name] = value
			}
			signed, err := token.SignedString(pri)
			require.NoError(t, err)
			var got jwtv5.RegisteredClaims
			err = instance.ParseClaims(signed, &got)
			if test.rejection == "" {
				require.NoError(t, err)
				require.Equal(t, "fixture", got.Subject)
				return
			}
			require.ErrorContains(t, err, "unsupported ML-DSA JOSE header: "+test.rejection)
		})
	}
}

// TestMLDSAConfiguredPEMReplacement preserves callers' sequential key replacement contract.
func TestMLDSAConfiguredPEMReplacement(t *testing.T) {
	pri, pub := mldsaJWTTestKeys(t, mldsa.MLDSA65())
	newPri, newPub := mldsaJWTTestKeys(t, mldsa.MLDSA65())
	require.Len(t, newPri, len(pri))
	require.Len(t, newPub, len(pub))
	instance, err := New(WithSignMethod(SignMethodMLDSA65), WithPriKeyByte(pri), WithPubKeyByte(pub))
	require.NoError(t, err)
	token, err := instance.Sign(jwtv5.RegisteredClaims{})
	require.NoError(t, err)
	require.NoError(t, instance.ParseClaims(token, &jwtv5.RegisteredClaims{}))
	copy(pri, newPri)
	copy(pub, newPub)
	require.ErrorIs(t, instance.ParseClaims(token, &jwtv5.RegisteredClaims{}), jwtv5.ErrTokenSignatureInvalid)
	replacement, err := instance.Sign(jwtv5.RegisteredClaims{})
	require.NoError(t, err)
	require.NoError(t, instance.ParseClaims(replacement, &jwtv5.RegisteredClaims{}))
}
