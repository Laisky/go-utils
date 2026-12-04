package crypto

import (
	"crypto/tls"

	"github.com/Laisky/errors/v2"
)

// NewPQCTLSConfig returns a copy of base restricted to TLS 1.3 and the
// supplied post-quantum key-exchange groups. A nil base starts with Go's
// defaults; at least one group is required and classical fallback is not
// allowed. Configure certificate verification normally: PQ key exchange
// does not by itself require a post-quantum peer certificate.
//
// A base with GetConfigForClient is rejected because that callback could
// replace the restricted server configuration. Do not add such a callback
// to the returned config unless every replacement is independently restricted.
func NewPQCTLSConfig(base *tls.Config, groups ...tls.CurveID) (*tls.Config, error) {
	if len(groups) == 0 {
		return nil, errors.New("at least one post-quantum TLS key-exchange group is required")
	}
	for _, group := range groups {
		switch group {
		case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		default:
			if !isPurePQCTLSGroup(group) {
				return nil, errors.Errorf("unsupported post-quantum TLS key-exchange group: %v", group)
			}
		}
	}

	cfg := new(tls.Config)
	if base != nil {
		if base.GetConfigForClient != nil {
			return nil, errors.New("post-quantum TLS config cannot use GetConfigForClient")
		}
		if base.MinVersion > tls.VersionTLS13 ||
			(base.MaxVersion != 0 && base.MaxVersion < tls.VersionTLS13) {
			return nil, errors.New("base TLS config does not allow TLS 1.3")
		}
		cfg = base.Clone()
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.CurvePreferences = append([]tls.CurveID(nil), groups...)
	return cfg, nil
}
