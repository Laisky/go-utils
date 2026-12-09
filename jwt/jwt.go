// Package jwt all in one JWT sdk
package jwt

import (
	"reflect"

	"github.com/Laisky/errors/v2"
	"github.com/golang-jwt/jwt/v5"

	"github.com/Laisky/go-utils/v7/internal/cryptowarn"
)

var (
	// SignMethodHS256 use HS256 for jwt
	SignMethodHS256 = jwt.SigningMethodHS256
	// SignMethodES256 use ES256 for jwt
	SignMethodES256 = jwt.SigningMethodES256
	// SignMethodRS256 use RSA-256 for jwt
	SignMethodRS256 = jwt.SigningMethodRS256

	defaultSignMethod = SignMethodHS256
)

const (
	// MinHS256SecretLen is the minimum secret length for HS256 signing.
	// Per RFC 7518 Section 3.2, the key MUST be at least 256 bits (32 bytes).
	MinHS256SecretLen = 32
)

// validateHS256Secret enforces the RFC 7518 minimum key length for HMAC JWTs.
//
// Args:
//   - secret: Symmetric key used for HS256 signing or verification.
//
// Returns:
//   - error: Validation error when the key is empty or shorter than 32 bytes.
func validateHS256Secret(secret []byte) error {
	if len(secret) == 0 {
		return errors.New("secret cannot be empty")
	}

	if len(secret) < MinHS256SecretLen {
		return errors.Errorf("secret must be at least %d bytes for HS256", MinHS256SecretLen)
	}

	return nil
}

// JWT jwt tool to sign & parse(with/without verify) token
type JWT interface {
	Sign(claims jwt.Claims, opts ...DivideOption) (string, error)
	SignByHS256(claims jwt.Claims, opts ...DivideOption) (string, error)
	SignByES256(claims jwt.Claims, opts ...DivideOption) (string, error)
	ParseClaims(token string, claimsPtr jwt.Claims, opts ...DivideOption) error
	ParseClaimsByHS256(token string, claimsPtr jwt.Claims, opts ...DivideOption) error
	ParseClaimsByES256(token string, claimsPtr jwt.Claims, opts ...DivideOption) error
	ParseClaimsByRS256(token string, claimsPtr jwt.Claims, opts ...DivideOption) error
}

// ParseTokenWithoutValidate decodes token into payload without verifying its
// signature or validating claims. Never use the result for authentication or authorization.
func ParseTokenWithoutValidate(token string, payload jwt.Claims) (err error) {
	_, _, err = new(jwt.Parser).ParseUnverified(token, payload)
	if err != nil {
		return errors.Wrap(err, "parse jwt token without validation")
	}
	return nil
}

// Type signs and verifies JWTs using the configured algorithm and keys.
type Type struct {
	secret,
	priKey, pubKey []byte
	signingMethod jwt.SigningMethod
}

// Option options to setup JWT
type Option func(*Type) error

// WithSignMethod set jwt signing method
func WithSignMethod(method jwt.SigningMethod) Option {
	return func(e *Type) error {
		e.signingMethod = method
		return nil
	}
}

// WithSecretByte set jwt symmetric signning key
func WithSecretByte(secret []byte) Option {
	return func(e *Type) error {
		if err := validateHS256Secret(secret); err != nil {
			return err
		}
		e.secret = secret
		return nil
	}
}

// WithPriKeyByte set jwt asymmetrical private key
func WithPriKeyByte(prikey []byte) Option {
	return func(e *Type) error {
		if len(prikey) == 0 {
			return errors.New("private key cannot be empty")
		}
		e.priKey = prikey
		return nil
	}
}

// WithPubKeyByte set jwt asymmetrical public key
func WithPubKeyByte(pubkey []byte) Option {
	return func(e *Type) error {
		if len(pubkey) == 0 {
			return errors.New("public key cannot be empty")
		}
		e.pubKey = pubkey
		return nil
	}
}

type divideOpt struct {
	priKey, pubKey,
	secret []byte
}

// DivideOption options to use separate secret for every user in parsing/signing
type DivideOption func(*divideOpt) error

// issuedAtValidationOptions preserves the existing package behavior of
// rejecting tokens whose iat is in the future, even though jwt/v5 no longer
// validates iat by default.
func issuedAtValidationOptions(signingMethod jwt.SigningMethod) []jwt.ParserOption {
	return []jwt.ParserOption{
		jwt.WithIssuedAt(),
		jwt.WithValidMethods([]string{signingMethod.Alg()}),
	}
}

// WithDivideSecret set symmetric key for each signning/verify
func WithDivideSecret(secret []byte) DivideOption {
	return func(opt *divideOpt) error {
		if len(secret) == 0 {
			return errors.New("divide secret cannot be empty")
		}
		if len(secret) < MinHS256SecretLen {
			return errors.Errorf("divide secret must be at least %d bytes for HS256", MinHS256SecretLen)
		}
		opt.secret = secret
		return nil
	}
}

// WithDividePriKey set asymmetrical private key for each signning/verify
func WithDividePriKey(priKey []byte) DivideOption {
	return func(opt *divideOpt) error {
		if len(priKey) == 0 {
			return errors.New("divide private key cannot be empty")
		}
		opt.priKey = priKey
		return nil
	}
}

// WithDividePubKey set asymmetrical public key for each signning/verify
func WithDividePubKey(pubKey []byte) DivideOption {
	return func(opt *divideOpt) error {
		if len(pubKey) == 0 {
			return errors.New("divide public key cannot be empty")
		}
		opt.pubKey = pubKey
		return nil
	}
}

// New create new JWT utils
func New(opts ...Option) (*Type, error) {
	e := &Type{
		signingMethod: defaultSignMethod,
	}

	for _, optf := range opts {
		if err := optf(e); err != nil {
			return nil, errors.Wrap(err, "apply option")
		}
	}

	if method, ok := e.signingMethod.(mldsaSigningMethod); ok {
		if registered, ok := jwt.GetSigningMethod(method.Alg()).(mldsaSigningMethod); !ok || registered != method {
			return nil, errors.Errorf("%s signing method registry conflict; use the go-utils adapter", method.Alg())
		}
	}
	return e, nil
}

// Sign sign claims to token
func (e *Type) Sign(claims jwt.Claims, opts ...DivideOption) (string, error) {
	switch e.signingMethod {
	case SignMethodHS256:
		return e.SignByHS256(claims, opts...)
	case SignMethodES256:
		return e.SignByES256(claims, opts...)
	}
	if method, ok := e.signingMethod.(mldsaSigningMethod); ok {
		return e.signMLDSA(method, claims, opts)
	}

	return "", errors.Errorf("unknown signmethod `%s`", e.signingMethod)
}

// SignByHS256 signing claims by HS256
func (e *Type) SignByHS256(claims jwt.Claims, opts ...DivideOption) (string, error) {
	opt := &divideOpt{
		secret: e.secret,
	}
	for _, optf := range opts {
		if err := optf(opt); err != nil {
			return "", errors.Wrap(err, "apply optf")
		}
	}

	if len(opt.secret) == 0 {
		return "", errors.New("HS256 secret must not be empty")
	}

	token := jwt.NewWithClaims(SignMethodHS256, claims)
	signed, err := token.SignedString(opt.secret)
	if err != nil {
		return "", errors.Wrap(err, "sign token by HS256")
	}
	return signed, nil
}

// SignByES256 signing claims by ES256
func (e *Type) SignByES256(claims jwt.Claims, opts ...DivideOption) (string, error) {
	opt := &divideOpt{
		pubKey: e.pubKey,
		priKey: e.priKey,
	}
	for _, optf := range opts {
		if err := optf(opt); err != nil {
			return "", errors.Wrap(err, "apply optf")
		}
	}

	token := jwt.NewWithClaims(SignMethodES256, claims)
	priKey, err := jwt.ParseECPrivateKeyFromPEM(opt.priKey)
	if err != nil {
		return "", errors.Wrap(err, "parse private key")
	}

	signed, err := token.SignedString(priKey)
	if err != nil {
		return "", errors.Wrap(err, "sign token by ES256")
	}
	cryptowarn.PublicKey(&priKey.PublicKey, cryptowarn.JWTSigning, 0)
	return signed, nil
}

// ParseClaims parse token to claims
func (e *Type) ParseClaims(token string, claimsPtr jwt.Claims, opts ...DivideOption) error {
	if dest := reflect.ValueOf(claimsPtr); dest.Kind() != reflect.Pointer || dest.IsNil() {
		return errors.New("claimsPtr must be a non-nil pointer")
	}

	switch e.signingMethod {
	case SignMethodHS256:
		return e.ParseClaimsByHS256(token, claimsPtr, opts...)
	case SignMethodES256:
		return e.ParseClaimsByES256(token, claimsPtr, opts...)
	default:
		if method, ok := e.signingMethod.(mldsaSigningMethod); ok {
			return e.parseMLDSA(method, token, claimsPtr, opts)
		}
		return errors.Errorf("unknown sign method `%s`", e.signingMethod)
	}
}

// ParseClaimsByHS256 parse token to claims by HS256
func (e *Type) ParseClaimsByHS256(token string, claimsPtr jwt.Claims, opts ...DivideOption) error {
	opt := &divideOpt{
		secret: e.secret,
	}
	for _, optf := range opts {
		if err := optf(opt); err != nil {
			return errors.Wrap(err, "apply optf")
		}
	}

	if len(opt.secret) == 0 {
		return errors.New("HS256 secret must not be empty")
	}

	if _, err := jwt.ParseWithClaims(token, claimsPtr, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return opt.secret, nil
	}, issuedAtValidationOptions(SignMethodHS256)...); err != nil {
		return errors.Wrap(err, "parse token by hs256")
	}

	return nil
}

// ParseClaimsByES256 parse token to claims by ES256
func (e *Type) ParseClaimsByES256(token string, claimsPtr jwt.Claims, opts ...DivideOption) error {
	opt := &divideOpt{
		pubKey: e.pubKey,
		priKey: e.priKey,
	}
	for _, optf := range opts {
		if err := optf(opt); err != nil {
			return errors.Wrap(err, "apply optf")
		}
	}

	pubKey, err := jwt.ParseECPublicKeyFromPEM(opt.pubKey)
	if err != nil {
		return errors.Wrap(err, "parse es256 public key")
	}

	if _, err = jwt.ParseWithClaims(token, claimsPtr, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodECDSA); !ok {
			return nil, errors.New("unexpected signing method")
		}

		return pubKey, nil
	}, issuedAtValidationOptions(SignMethodES256)...); err != nil {
		return errors.Wrap(err, "parse token by es256")
	}

	cryptowarn.PublicKey(pubKey, cryptowarn.JWTVerification, 0)
	return nil
}

// ParseClaimsByRS256 parse token to claims by rs256
func (e *Type) ParseClaimsByRS256(token string, claimsPtr jwt.Claims, opts ...DivideOption) error {
	opt := &divideOpt{
		pubKey: e.pubKey,
		priKey: e.priKey,
	}
	for _, optf := range opts {
		if err := optf(opt); err != nil {
			return errors.Wrap(err, "apply optf")
		}
	}

	pubKey, err := jwt.ParseRSAPublicKeyFromPEM(opt.pubKey)
	if err != nil {
		return errors.Wrap(err, "parse rs256 public key")
	}

	if _, err = jwt.ParseWithClaims(token, claimsPtr, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, errors.New("unexpected signing method")
		}

		return pubKey, nil
	}, issuedAtValidationOptions(SignMethodRS256)...); err != nil {
		return errors.Wrap(err, "parse token by rs256")
	}

	cryptowarn.PublicKey(pubKey, cryptowarn.JWTVerification, 0)
	return nil
}
