# Hybrid post-quantum TLS on go-utils v6

The v6 module continues to build on Go 1.26.0 and later, with the same
classical crypto APIs, defaults, key encodings and ciphertext formats. Its
optional hybrid TLS helper uses only Go 1.26 APIs. Native ML-DSA signatures,
post-quantum PKI and HPKE are not part of the v6 API.

Call `NewPQCTLSConfig` with an explicit [RFC 10024][rfc] hybrid group:
`tls.X25519MLKEM768`, `tls.SecP256r1MLKEM768`, or
`tls.SecP384r1MLKEM1024`. Configure trust roots, peer names, and other
verification as usual. The helper clones the supplied config, requires
TLS 1.3, and does not allow classical-only key exchange. It rejects
`GetConfigForClient` because the callback could override the strict profile.

Hybrid key exchange does not change certificate signature algorithms or
assert [CNSA 2.0 compliance][advisory]. Upgrade and test every peer and
proxy before enabling strict mode; old or misconfigured peers may not
negotiate the chosen group. For raw key establishment, Go 1.26 already
provides ML-KEM-768 and ML-KEM-1024 via `crypto/mlkem`; prefer a complete
protocol such as TLS to constructing your own from raw key material.

[rfc]: https://www.rfc-editor.org/rfc/rfc10024
[advisory]: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
