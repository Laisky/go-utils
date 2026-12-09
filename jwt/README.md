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
set of each key must match the selected algorithm. Go uses seed-only ML-DSA
PKCS#8; see the [key-conversion guidance](../docs/post-quantum.md#tls-and-certificates)
for formats emitted by external tools. Configure a different key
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
Importing this package registers its adapters for the three identifiers in the
process-global golang-jwt registry, without replacing an incompatible adapter
already present. This does not change the HS256 default or authorize any new
algorithm. `New` rejects a registry conflict for the selected ML-DSA method.
Do not mutate the registry afterward: verification fails closed if an adapter
changes. The golang-jwt registry does not guarantee exclusive ownership.

The verified ML-DSA profile is compact JWT with a base64url-encoded payload.
It rejects any `crit` member and any `b64` value other than true. Noncritical
metadata such as `kid` does not select a key. `ParseTokenWithoutValidate`
can decode known ML-DSA tokens without keys or configuring an instance, but
it authenticates neither the signature nor the claims. Never use its output
to make authorization decisions.

The signature segment alone is 3,227, 4,412, or 6,170 base64url characters for
ML-DSA-44, -65, or -87 respectively. Measure the full token against your HTTP
proxy and application header limits before enabling it. For browser sessions,
prefer a small opaque session ID over carrying these signed tokens in cookies.

## Verify interoperability

The [independent JOSE test harness](testdata/interop_test.go) signs and verifies
in both directions with go-jose v4.1.9 using generated fixture keys. Run it in a
temporary module so it does not add dependencies to this repository. From the
repository root with Go 1.27 installed:

```sh
repo="$(pwd)"
scratch="$(mktemp -d)"
cp jwt/testdata/interop_test.go "$scratch/"
cd "$scratch"
GOTOOLCHAIN=local go mod init example.test/go-utils-jwt-interop
go mod edit -go=1.27.0 \
  -require=github.com/go-jose/go-jose/v4@v4.1.9 \
  -require=github.com/Laisky/go-utils/v7@v7.0.0 \
  "-replace=github.com/Laisky/go-utils/v7=$repo"
GOTOOLCHAIN=local go test -mod=mod -v
```
