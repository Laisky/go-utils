# Post-quantum cryptography

Use this guide to inventory asymmetric cryptography and move one protocol at
a time. The NSA's [Immediate Actions advisory][advisory] is guidance for US
National Security Systems (NSS). These APIs support migration; using them does
not, by itself, establish CNSA 2.0 or FIPS 140-3 compliance. Use a deployment
profile approved for your environment and a currently patched Go release.

| Surface | Go toolchain | What to use |
| --- | --- | --- |
| TLS 1.3 key exchange | 1.27+ | `NewPQCTLSConfig` with any of the three [RFC 10024][tls-hybrid] hybrid groups. Also supports pure `tls.MLKEM1024`. |
| Detached signatures | 1.27+ | Standard `crypto/mldsa`, with FIPS 204 parameter sets ML-DSA-44, -65, or -87 and optional application context. Sign the actual message, not an ad-hoc hash. |
| Signed JWTs | 1.27+ | [Opt-in RFC 9964 compact ML-DSA JWTs](../jwt/README.md), using trusted PEM keys and explicit algorithm selection. Signatures do not encrypt claims. |
| PKI | 1.27+ | ML-DSA keys in the existing PKCS#8/PKIX PEM and DER helpers, certificate and CSR creation, authenticated CSR issuance, CRL creation and verification, and TLS authentication. Uses Go X.509 and [RFC 9881][mldsa-x509] encodings. |
| Asymmetric encryption | 1.27+ | `SealByPQCHPKE` / `OpenByPQCHPKE` with an explicit Go `crypto/hpke` recipient key. Supported KEMs: ML-KEM-768, ML-KEM-1024, and their Go-supported P-256, X25519 and P-384 hybrid profiles. |
| Raw key establishment | 1.27+ | Standard `crypto/mlkem` ML-KEM-768/-1024, and opt-in `crypto/pqc.MLKEM512` via CIRCL ([FIPS 203][mlkem]). Prefer TLS or HPKE when the protocol supports it. |
| Stateless hash-based detached signatures | 1.27+ | Opt-in `crypto/pqc` SLH-DSA via CIRCL ([FIPS 205][slhdsa]), all 12 SHA2/SHAKE parameter sets, pure and HashSLH-DSA. Not a TLS or X.509 signature option here. |
| Symmetric and password primitives | Unchanged | For policies requiring AES-256, give the existing AEAD helper a uniformly random 32-byte key; keep existing encrypted records and password hashes readable. This PR does not change their formats or defaults. |

Go 1.27 is the v7 minimum; mixed module majors must update imports to
`github.com/Laisky/go-utils/v7` together. Consumers on Go 1.26 should stay
on v6. PQC is opt-in. Classical RSA, ECDSA, Ed25519 and SM2 deployments keep
their existing APIs and formats. The library implements no cryptographic
primitive itself: Go supplies the native profiles and the optional
`crypto/pqc` package delegates the remaining FIPS profiles to CIRCL.

## TLS and certificates

For a general-purpose hybrid deployment, explicitly opt in at both ends:

```go
cfg, err := gcrypto.NewPQCTLSConfig(base, tls.X25519MLKEM768)
if err != nil {
    return err
}
```

Use your usual trusted roots and name verification in `base`. The helper
clones the configuration, restricts it to TLS 1.3 and the supplied
post-quantum groups, and fails the handshake with a classical-only peer.
On Go 1.27, `tls.MLKEM1024` is the pure ML-KEM option; use
`tls.SecP384r1MLKEM1024` if the deployment policy allows that hybrid instead.
The helper controls key exchange, not the certificate signature algorithms
or TLS 1.3 cipher suite. A classical certificate remains valid under its
existing trust policy. Use an ML-DSA certificate chain where post-quantum
authentication is required and qualify the peer and trust store separately.

Generate an ML-DSA CA or endpoint certificate with
`NewMLDSAPrikeyAndCert(mldsa.MLDSA87(), ...)`, or pass Go-generated ML-DSA
keys into the existing certificate and CSR helpers. For release/artifact
signing, use `key.Sign(nil, message, &mldsa.Options{Context: "release-v1"})`
and verify against the expected public key with the same context. Adopt
ML-DSA only after artifact consumers support the new algorithm. A runtime
pinned to an older Go FIPS module may not provide ML-DSA; check the
[Go 1.27 release notes][go] and your crypto-module policy.

New certificates with an ML-DSA subject key enforce [RFC 9881 §5][mldsa-usage]
regardless of the issuer's signing algorithm. If present, KeyUsage must
permit at least one signing use; encryption and key-agreement usages
are not valid for an ML-DSA subject. An incompatible implicit default
is omitted; explicitly incompatible usages or raw overrides are rejected.
Classical subject defaults and certificate readers are unchanged. Reissue
previously issued noncompliant certificates explicitly after checking their
deployment requirements.

Go uses the seed-only PKCS#8 form for ML-DSA private keys. If an external
tool outputs a combined seed and expanded key, convert it in a protected
workspace before import, for example:
`openssl pkey -in input.pem -provparam ml-dsa.output_formats=seed-only -out seed-only.pem`.
Go does not import expanded-only keys; arrange a supported export or reissue
with a new key if the original seed is unavailable.

## Public-key encryption

Pass a trusted recipient public key from the selected HPKE KEM, for example
`hpke.MLKEM768X25519()` or `hpke.MLKEM1024()`. The helpers use [HPKE base
mode][hpke] with SHAKE256 and AES-256-GCM and return the standard HPKE
encapsulation and ciphertext as separate fields. The PQ KEM definitions
are from the [IETF post-quantum HPKE draft][hpke-pq], not a final RFC.
Pin the KEM and protocol version in the application's record schema and
qualify cross-implementation interoperability before using it on a durable
external wire. Do not reuse the RSA envelope format for HPKE.

Use distinct `info` across protocols/envelope versions and authenticate
record metadata as AAD. Opening requires the same values and the recipient
private key. A failed authentication returns no plaintext and does not retry
with another algorithm. HPKE base mode does not identify the sender:
authenticate senders separately where required.

## Additional FIPS parameter sets

Use `crypto/pqc.MLKEM512()` only when a protocol requests ML-KEM-512.
Its CIRCL `Encapsulate` return order is ciphertext, shared secret, error.
A same-length invalid ciphertext produces an implicit-rejection secret,
not a validity indicator. Use an authenticated protocol around the KEM.

Use `crypto/pqc.GenerateSLHDSA(slhdsa.SHA2_128f)` (or any supported
`slhdsa.ID`) for stateless hash-based signatures. Pass
`slhdsa.NewMessage(data)` or a message produced by `slhdsa.PreHash`; never
substitute an ad hoc hash. Retain the parameter set, whether the signature
is pure or prehashed, and the applicable context as part of the protocol's
authenticated metadata. Keep raw private key exports protected.

## Migration boundaries

1. Inventory keys, certificates, signers, and ciphertext readers, including
   backup/rollback consumers. Prioritize long-lived confidential data and
   TLS endpoints; test certificate renewal, revocation and verifier support.
2. Upgrade readers and peers before enabling PQ writes or strict TLS. Old
   classical readers cannot read newly written ML-DSA or HPKE artifacts.
   Keep classical and PQ artifacts explicitly identified during migration.
3. Keep classical artifact readers available for authorized historical
   recovery. Do not route a failed PQ authentication to a classical path.
   Reissue certificates and re-encrypt or re-sign historical data as a
   separate authorized operation, not as part of a library upgrade.

ML-DSA JWT readers must be deployed before switching issuance. Keep the
issuer and trusted verification keys separated; never fall back after failed
verification. [The JWT guide](../jwt/README.md) describes process-global
recognition, strict verification, PEM provisioning and header size limits.
JWK/JWKS discovery and downstream migration are not included. No SSH,
threshold-RSA, SM-family, KMS format, platform code-signing, or HSM migration
is implied. Stateful LMS/XMSS schemes are outside this change.

[advisory]: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
[tls-hybrid]: https://www.rfc-editor.org/rfc/rfc10024
[mldsa-x509]: https://www.rfc-editor.org/rfc/rfc9881
[mldsa-usage]: https://www.rfc-editor.org/rfc/rfc9881.html#section-5
[hpke]: https://www.rfc-editor.org/rfc/rfc9180
[hpke-pq]: https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05
[mlkem]: https://doi.org/10.6028/NIST.FIPS.203
[slhdsa]: https://doi.org/10.6028/NIST.FIPS.205
[go]: https://go.dev/doc/go1.27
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
| `insecure_algorithm` | MD5/SHA-1 generic hash compatibility paths; RSA below 2048 bits where accepted; accepted legacy ECDSA/RSA signature digests where applicable; PKCS #1 v1.5 encryption and old unbound RSA-OAEP chunk formats; AES-CTR streams, SM4-CBC without authentication, and legacy SM4-CBC with a ciphertext-only MAC that does not authenticate the IV. | Retire weak hashes/keys for new writes and use authenticated envelopes or AEAD. Permit only explicitly selected legacy reads. |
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
Accepted external CSRs are classified independently at `csr_verification`
using the actual request key and signature, not the issuing CA. A classical
CSR accepted by a PQ issuer may therefore warn even when certificate
issuance is quiet. Rejected enrollment and passive CSR parsing are not
successful verifications.

Use `EncryptBySm4CbcEnvelope` for new SM4 writes and explicitly migrate
historical data. Authenticated BasicV1 with an IV-bound MAC and
authenticated envelopes do not warn. The warnings do not change historical
ciphertext, tag semantics, or how existing readers verify and decrypt.

For TLS, use `NewPQCTLSConfig` with a qualified peer. For application
encryption, consider `SealByPQCHPKE` for supported recipients, never raw
ML-KEM as a replacement ciphertext. Use ML-DSA for interoperable signatures
and PKI, or SLH-DSA for supported detached signatures. The supported
ML-DSA, SLH-DSA, ML-KEM, HPKE and hybrid/pure PQ TLS paths remain
warning-free for the non-PQ reason. The package does not provide SLH-DSA
TLS/X.509 or PQ JWT and does not migrate threshold signature formats.
