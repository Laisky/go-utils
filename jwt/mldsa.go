package jwt

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"reflect"

	"github.com/Laisky/errors/v2"
	"github.com/golang-jwt/jwt/v5"
)

// mldsaSigningMethod adapts pure ML-DSA to golang-jwt using RFC 9964 identifiers.
type mldsaSigningMethod string

const (
	// SignMethodMLDSA44 selects the RFC 9964 ML-DSA-44 signature algorithm.
	SignMethodMLDSA44 mldsaSigningMethod = "ML-DSA-44"
	// SignMethodMLDSA65 selects the RFC 9964 ML-DSA-65 signature algorithm.
	SignMethodMLDSA65 mldsaSigningMethod = "ML-DSA-65"
	// SignMethodMLDSA87 selects the RFC 9964 ML-DSA-87 signature algorithm.
	SignMethodMLDSA87 mldsaSigningMethod = "ML-DSA-87"
)

// init enables compact JWT decoding for the three RFC 9964 methods.
// Leave any existing adapter registered by another package.
func init() {
	for _, method := range []mldsaSigningMethod{SignMethodMLDSA44, SignMethodMLDSA65, SignMethodMLDSA87} {
		if jwt.GetSigningMethod(method.Alg()) == nil {
			jwt.RegisterSigningMethod(method.Alg(), func() jwt.SigningMethod { return method })
		}
	}
}

// Alg returns the JOSE algorithm identifier for method.
func (method mldsaSigningMethod) Alg() string {
	return string(method)
}

// parameters returns the Go parameter set associated with method.
func (method mldsaSigningMethod) parameters() mldsa.Parameters {
	switch method {
	case SignMethodMLDSA44:
		return mldsa.MLDSA44()
	case SignMethodMLDSA65:
		return mldsa.MLDSA65()
	case SignMethodMLDSA87:
		return mldsa.MLDSA87()
	default:
		return mldsa.Parameters{}
	}
}

// Sign signs input using a PKCS#8 private key in a PRIVATE KEY PEM block and
// returns the raw signature.
func (method mldsaSigningMethod) Sign(input string, key any) ([]byte, error) {
	der, err := decodeMLDSAKey(key, "PRIVATE KEY")
	if err != nil {
		return nil, errors.Wrap(err, "decode ML-DSA private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.Wrap(err, "parse ML-DSA private key")
	}
	privateKey, ok := parsed.(*mldsa.PrivateKey)
	if !ok || privateKey.PublicKey().Parameters() != method.parameters() {
		return nil, errors.Errorf("private key does not match %s", method.Alg())
	}

	// RFC 9964 signs the entire JWS signing input using pure ML-DSA, with
	// no prehash and an empty context.
	signature, err := privateKey.Sign(nil, []byte(input), &mldsa.Options{})
	if err != nil {
		return nil, errors.Wrapf(err, "sign input with %s", method.Alg())
	}
	return signature, nil
}

// Verify verifies input and signature using an SPKI public key in a PUBLIC KEY
// PEM block and returns an error if either the key or signature is invalid.
func (method mldsaSigningMethod) Verify(input string, signature []byte, key any) error {
	der, err := decodeMLDSAKey(key, "PUBLIC KEY")
	if err != nil {
		return errors.Wrap(err, "decode ML-DSA public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return errors.Wrap(err, "parse ML-DSA public key")
	}
	publicKey, ok := parsed.(*mldsa.PublicKey)
	if !ok || publicKey.Parameters() != method.parameters() {
		return errors.Errorf("public key does not match %s", method.Alg())
	}
	if err := mldsa.Verify(publicKey, []byte(input), signature, &mldsa.Options{}); err != nil {
		return errors.Wrapf(err, "verify input with %s", method.Alg())
	}
	return nil
}

// decodeMLDSAKey extracts the DER key from a single PEM block of the given type.
func decodeMLDSAKey(key any, blockType string) ([]byte, error) {
	data, ok := key.([]byte)
	if !ok {
		return nil, errors.Errorf("expected a %s PEM byte slice", blockType)
	}
	data = bytes.TrimSpace(data)
	// pem.Decode searches for a valid block and may skip a malformed one.
	begin, body, _ := bytes.Cut(data, []byte("\n"))
	if !bytes.Equal(bytes.TrimRight(begin, "\r \t"), []byte("-----BEGIN "+blockType+"-----")) ||
		bytes.Contains(body, []byte("-----BEGIN ")) {
		return nil, errors.Errorf("expected one unencrypted %s PEM block", blockType)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != blockType || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.Errorf("expected one unencrypted %s PEM block", blockType)
	}
	return block.Bytes, nil
}

// mldsaKeyOptions applies opts on top of the configured PEM keys.
func (e *Type) mldsaKeyOptions(opts []DivideOption) (*divideOpt, error) {
	opt := &divideOpt{priKey: e.priKey, pubKey: e.pubKey}
	for _, apply := range opts {
		if err := apply(opt); err != nil {
			return nil, errors.Wrap(err, "apply ML-DSA key option")
		}
	}
	return opt, nil
}

// nilMLDSAClaims checks whether claims is nil, including concrete nil-capable values.
func nilMLDSAClaims(claims jwt.Claims) bool {
	if claims == nil {
		return true
	}
	value := reflect.ValueOf(claims)
	switch value.Kind() { //nolint:exhaustive // IsNil only supports nil-capable kinds.
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

// signMLDSA signs claims with method and the configured or per-call private key.
func (e *Type) signMLDSA(method mldsaSigningMethod, claims jwt.Claims, opts []DivideOption) (string, error) {
	if nilMLDSAClaims(claims) {
		return "", errors.New("ML-DSA claims must not be nil")
	}
	opt, err := e.mldsaKeyOptions(opts)
	if err != nil {
		return "", errors.Wrap(err, "configure ML-DSA signing")
	}
	signed, err := jwt.NewWithClaims(method, claims).SignedString(opt.priKey)
	if err != nil {
		return "", errors.Wrapf(err, "sign JWT with %s", method.Alg())
	}
	return signed, nil
}

// parseMLDSA parses token into claims using only method and the configured or
// per-call public key.
func (e *Type) parseMLDSA(method mldsaSigningMethod, token string, claims jwt.Claims, opts []DivideOption) error {
	opt, err := e.mldsaKeyOptions(opts)
	if err != nil {
		return errors.Wrap(err, "configure ML-DSA verification")
	}
	_, err = jwt.ParseWithClaims(token, claims, func(parsed *jwt.Token) (any, error) {
		// WithValidMethods pins the adapter's identifier. Also pin the actual
		// protected header and the adapter type independently of the registry.
		if algorithm, ok := parsed.Header["alg"].(string); !ok || algorithm != method.Alg() {
			return nil, errors.New("unexpected ML-DSA algorithm")
		}
		if registered, ok := parsed.Method.(mldsaSigningMethod); !ok || registered != method {
			return nil, errors.New("unexpected ML-DSA signing method")
		}
		if _, present := parsed.Header["crit"]; present {
			return nil, errors.New("unsupported ML-DSA JOSE header: crit")
		}
		if value, present := parsed.Header["b64"]; present {
			if encoded, ok := value.(bool); !ok || !encoded {
				return nil, errors.New("unsupported ML-DSA JOSE header: b64 must be true when present")
			}
		}
		return opt.pubKey, nil
	}, issuedAtValidationOptions(method)...)
	if err != nil {
		return errors.Wrapf(err, "parse JWT with %s", method.Alg())
	}
	return nil
}
