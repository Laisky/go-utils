package crypto

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/asn1"

	"github.com/Laisky/errors/v2"
	"golang.org/x/crypto/cryptobyte"
	cryptobyteasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

const mldsaAllowedKeyUsage = x509.KeyUsageDigitalSignature |
	x509.KeyUsageContentCommitment | x509.KeyUsageCertSign | x509.KeyUsageCRLSign

// addExplicitKeyUsage preserves caller intent separately from legacy defaults.
func (o *signCSROption) addExplicitKeyUsage(usage x509.KeyUsage) {
	o.keyUsage |= usage
	o.explicitKeyUsage |= usage
}

// applyX509SubjectKeyUsage enforces RFC 9881 section 5 before signing. It uses
// the subject's actual public key, not the algorithm of the issuing CA.
func applyX509SubjectKeyUsage(tpl *x509.Certificate, subject crypto.PublicKey, explicit x509.KeyUsage) error {
	if _, ok := subject.(*mldsa.PublicKey); !ok {
		return nil
	}
	if explicit&^mldsaAllowedKeyUsage != 0 {
		return errors.New("ML-DSA subject explicitly requested unsupported X.509 KeyUsage")
	}
	// Only this inherited, incompatible default needs to be removed.
	tpl.KeyUsage &^= x509.KeyUsageKeyEncipherment
	usage := tpl.KeyUsage
	rawUsage := false
	for _, ext := range tpl.ExtraExtensions {
		// Go serializes the raw extension instead of the template's KeyUsage.
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}) {
			continue
		}
		if rawUsage {
			return errors.New("ML-DSA subject has duplicate X.509 KeyUsage extensions")
		}
		rawUsage = true

		var bits asn1.BitString
		trailing, err := asn1.Unmarshal(ext.Value, &bits)
		// KeyUsage is a named bit list: DER omits trailing zero bits. Detect
		// unsupported bits beyond Go's x509.KeyUsage parser's supported range.
		if err != nil || len(trailing) != 0 || bits.BitLength == 0 ||
			bits.BitLength > 9 || bits.At(bits.BitLength-1) == 0 {
			return errors.New("ML-DSA subject has malformed X.509 KeyUsage extension")
		}
		usage = 0
		for i := 0; i < bits.BitLength; i++ {
			usage |= x509.KeyUsage(bits.At(i)) << i
		}
	}
	if usage == 0 || usage&^mldsaAllowedKeyUsage != 0 {
		return errors.New("ML-DSA subject requires a signature-only X.509 KeyUsage")
	}
	if usage&x509.KeyUsageCertSign != 0 {
		return validateMLDSACertSignConstraints(tpl)
	}
	return nil
}

// validateMLDSACertSignConstraints checks the effective CA bit, including any
// raw override, per RFC 5280 section 4.2.1.3.
func validateMLDSACertSignConstraints(tpl *x509.Certificate) error {
	isCA := tpl.BasicConstraintsValid && tpl.IsCA
	rawConstraints := false
	for _, ext := range tpl.ExtraExtensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 19}) {
			continue
		}
		if rawConstraints {
			return errors.New("ML-DSA subject has duplicate X.509 BasicConstraints extensions")
		}
		rawConstraints = true
		value := cryptobyte.String(ext.Value)
		var sequence cryptobyte.String
		isCA = false
		if !value.ReadASN1(&sequence, cryptobyteasn1.SEQUENCE) || !value.Empty() ||
			(sequence.PeekASN1Tag(cryptobyteasn1.BOOLEAN) && !sequence.ReadASN1Boolean(&isCA)) {
			return errors.New("ML-DSA subject has malformed X.509 BasicConstraints extension")
		}
		if !sequence.Empty() {
			var pathLen int
			if !sequence.ReadASN1Integer(&pathLen) || pathLen < 0 || !sequence.Empty() {
				return errors.New("ML-DSA subject has malformed X.509 BasicConstraints path length")
			}
		}
	}
	if !isCA {
		return errors.New("ML-DSA subject with X.509 keyCertSign requires CA BasicConstraints")
	}
	return nil
}
