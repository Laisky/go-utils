package interop

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"testing"

	gu "github.com/Laisky/go-utils/v7/jwt"
	jose "github.com/go-jose/go-jose/v4"
	jwt "github.com/golang-jwt/jwt/v5"
)

// TestBothDirections checks RFC 9964 JWT interoperability with go-jose v4.1.9.
func TestBothDirections(t *testing.T) {
	for _, tc := range []struct {
		method    jwt.SigningMethod
		algorithm jose.SignatureAlgorithm
		params    mldsa.Parameters
	}{
		{gu.SignMethodMLDSA44, jose.MLDSA44, mldsa.MLDSA44()},
		{gu.SignMethodMLDSA65, jose.MLDSA65, mldsa.MLDSA65()},
		{gu.SignMethodMLDSA87, jose.MLDSA87, mldsa.MLDSA87()},
	} {
		t.Run(tc.method.Alg(), func(t *testing.T) {
			priv, err := mldsa.GenerateKey(tc.params)
			if err != nil {
				t.Fatal(err)
			}
			pub := priv.PublicKey()
			privDER, err := x509.MarshalPKCS8PrivateKey(priv)
			if err != nil {
				t.Fatal(err)
			}
			pubDER, err := x509.MarshalPKIXPublicKey(pub)
			if err != nil {
				t.Fatal(err)
			}
			g, err := gu.New(gu.WithSignMethod(tc.method), gu.WithPriKeyByte(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})), gu.WithPubKeyByte(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})))
			if err != nil {
				t.Fatal(err)
			}
			compact, err := g.Sign(jwt.RegisteredClaims{Subject: "from-go-utils"})
			if err != nil {
				t.Fatal(err)
			}
			jws, err := jose.ParseSigned(compact, []jose.SignatureAlgorithm{tc.algorithm})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := jws.Verify(pub)
			if err != nil {
				t.Fatal(err)
			}
			if string(raw) != `{"sub":"from-go-utils"}` {
				t.Fatalf("wrong payload: %s", raw)
			}
			js, err := jose.NewSigner(jose.SigningKey{Algorithm: tc.algorithm, Key: priv}, nil)
			if err != nil {
				t.Fatal(err)
			}
			obj, err := js.Sign([]byte(`{"sub":"from-go-jose"}`))
			if err != nil {
				t.Fatal(err)
			}
			compact, err = obj.CompactSerialize()
			if err != nil {
				t.Fatal(err)
			}
			var claims jwt.RegisteredClaims
			if err := g.ParseClaims(compact, &claims); err != nil {
				t.Fatal(err)
			}
			if claims.Subject != "from-go-jose" {
				t.Fatalf("wrong subject: %s", claims.Subject)
			}
		})
	}
}
