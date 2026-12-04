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
## Crypto migration warnings

The library emits advisory structured WARNs for successful insecure or
classical public-key operations. Each algorithm family/profile, operation,
and reason can warn at most once per process, including concurrent calls
through aliases. Fields are `algorithm`, `operation`, `reason`, and
`recommendation`; they contain no caller-supplied or cryptographic data.
Warnings do not change accepted keys, defaults, algorithms, wire formats,
or error behavior. Existing historical formats remain readable.

| Classification | Runtime scope | Guidance |
| --- | --- | --- |
| `insecure_algorithm` | MD5/SHA-1 generic hash compatibility paths; RSA below 2048 bits where accepted; accepted legacy ECDSA/RSA signature digests where applicable; PKCS #1 v1.5 encryption and old unbound RSA-OAEP chunk formats; AES-CTR streams and SM4-CBC without authentication. | Retire weak hashes/keys for new writes and use authenticated envelopes or AEAD. Permit only explicitly selected legacy reads. |
| `not_quantum_resistant` | RSA (including OAEP envelopes and threshold RSA), ECDSA/ECDH, DH, Ed25519, Schnorr, and observed SM2 public-key operations. | Use a protocol-appropriate PQ migration, not larger classical keys. |
| No PQ migration warning | AES-GCM, authenticated SM4 envelopes, HMAC (including TOTP compatibility), HKDF, SHA-2/SHA-3, Argon2id, and symmetric KMS storage. | Keep using the appropriate authenticated or domain-separated construction. |

The policy is integrated at successful key generation, signing and
verification, encryption/decryption, and key-agreement use. This includes
Go PKI issuance/verification and supported Tongsuo SM2/PKI operations where
the key or result identifies the algorithm, threshold RSA, and asymmetric
JWT operations. The existing hash compatibility warnings are shared with
the legacy SHA-1 digest helper; passive parsing/serialization and non-crypto
checksums remain unchanged. External tool formats that cannot be classified
without running new commands are not guessed. TLS configuration is not a
negotiated session: this policy never infers negotiated algorithms from
configuration or flags a hybrid group for its classical component.
Certificate issuance reports the issuer's signing key, not the subject's
key; no warning asserts an entire chain is post-quantum authenticated.

For TLS, use `NewPQCTLSConfig` with a qualified peer. For application
encryption, use an authenticated protocol built around ML-KEM, never raw
ML-KEM as a replacement ciphertext. Plan native ML-DSA signatures and PKI
on [go-utils v7](https://github.com/Laisky/go-utils/pull/159); v6 itself
does not provide those APIs. JWT and threshold signatures need independent
protocol/consumer migration; the warnings do not switch their algorithms.
