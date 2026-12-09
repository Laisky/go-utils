# Post-quantum JWT signatures

Use Go 1.27 and select `SignMethodMLDSA44`, `SignMethodMLDSA65`, or
`SignMethodMLDSA87` with `WithSignMethod`. These are pure ML-DSA compact JWT
signatures defined by [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html);
they do not encrypt claims. HS256 remains the default, and legacy algorithms
and the existing `JWT` interface are unchanged.

Use only the private key at issuance and only the trusted public key at
verification. Create keys with `crypto/mldsa.GenerateKey`; serialize the private
key using `x509.MarshalPKCS8PrivateKey` in a `PRIVATE KEY` PEM block and the public
key using `x509.MarshalPKIXPublicKey` in a `PUBLIC KEY` PEM block. The parameter
set of each key must match the selected algorithm. Configure a different key
per call with `WithDividePriKey` or `WithDividePubKey`, if needed.

```go
import (
	"time"

	gjwt "github.com/Laisky/go-utils/v7/jwt"
	"github.com/golang-jwt/jwt/v5"
)

// privatePEM and publicPEM are provisioned by the application.
issuer, err := gjwt.New(gjwt.WithSignMethod(gjwt.SignMethodMLDSA65), gjwt.WithPriKeyByte(privatePEM))
if err != nil {
	return err
}
token, err := issuer.Sign(jwt.RegisteredClaims{
	Subject:   "service-a",
	ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
})
if err != nil {
	return err
}
verifier, err := gjwt.New(gjwt.WithSignMethod(gjwt.SignMethodMLDSA65), gjwt.WithPubKeyByte(publicPEM))
if err != nil {
	return err
}
var claims jwt.RegisteredClaims
if err := verifier.ParseClaims(token, &claims); err != nil {
	return err
}
// Validate the issuer, audience and application authorization for this use.
```

Provision trusted verification keys and upgrade readers before issuing ML-DSA
tokens. A verifier configured for ML-DSA does not fall back to a classical
algorithm. This package does not look up keys from an untrusted JWT header;
issuer/audience policy and JWKS distribution remain the caller's responsibility.
The first explicit ML-DSA configuration registers its JOSE adapters with
golang-jwt without replacing existing registrations. Verification rejects other
adapters registered under the same identifiers rather than silently accepting
their behavior.

The signature segment alone is 3,227, 4,412, or 6,170 base64url characters for
ML-DSA-44, -65, or -87 respectively. Measure the full token against your HTTP
proxy and application header limits before enabling it. For browser sessions,
prefer a small opaque session ID over carrying these signed tokens in cookies.
