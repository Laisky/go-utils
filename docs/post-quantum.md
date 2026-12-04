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

No JOSE/JWT algorithm is registered, and no SSH, threshold-RSA, SM-family,
KMS format, platform code-signing, or HSM migration is implied. Stateful LMS/XMSS schemes are outside this change.

[advisory]: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
[tls-hybrid]: https://www.rfc-editor.org/rfc/rfc10024
[mldsa-x509]: https://www.rfc-editor.org/rfc/rfc9881
[hpke]: https://www.rfc-editor.org/rfc/rfc9180
[hpke-pq]: https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05
[mlkem]: https://doi.org/10.6028/NIST.FIPS.203
[slhdsa]: https://doi.org/10.6028/NIST.FIPS.205
[go]: https://go.dev/doc/go1.27
