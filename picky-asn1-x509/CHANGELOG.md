# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [[0.16.0](https://github.com/Devolutions/picky-rs/compare/picky-asn1-x509-v0.15.6...picky-asn1-x509-v0.16.0)] - 2026-12-09

### <!-- 1 -->Features

- Parse composite ML-DSA certificates ([#619](https://github.com/Devolutions/picky-rs/issues/619)) ([78756f3a54](https://github.com/Devolutions/picky-rs/commit/78756f3a54362ac0b0358fe583a5328a7a3fb4f2)) 

  Certificates signed with, or carrying keys for, the composite ML-DSA
  algorithms of RFC 10073 failed to deserialize because their algorithm
  OIDs (`1.3.6.1.5.5.7.6.37` to `.54`) were unknown to
  `AlgorithmIdentifier` and `SubjectPublicKeyInfo`.
  
  Add the 18 composite OIDs to `oids` with an `is_composite_mldsa` helper.
  `AlgorithmIdentifier` deserializes them with absent parameters, as RFC
  10073 §7 requires. `SubjectPublicKeyInfo` carries a composite key as
  `PublicKey::Mldsa` holding the raw `mldsaPK || tradPK` bytes of RFC
  10073 §5.1; the algorithm OID tells it apart from a pure ML-DSA key, so
  the public enum is unchanged.
  
  Tests parse and re-encode three RFC 10073 Appendix E self-signed
  certificates (ML-DSA-44 with RSA-PSS, ML-DSA-65 with Ed25519, and
  ML-DSA-87 with ECDSA P-521), added to picky-test-data.

### <!-- 4 -->Bug Fixes

- Use implicit [1] tag for publicKey ([#617](https://github.com/Devolutions/picky-rs/issues/617)) ([941eb8a2de](https://github.com/Devolutions/picky-rs/commit/941eb8a2de05fcf6183ccea2a7596a9431d40714)) 

  RFC 5958 §2 and RFC 8410 §7 define `OneAsymmetricKey.publicKey` as `[1]
  IMPLICIT PublicKey OPTIONAL` (`0x81`), whereas `PrivateKeyInfo`
  previously serialized `ExplicitContextTag1` and emitted `[1] EXPLICIT`
  (`0xA1`).
  
  Serialize `PrivateKeyInfo::public_key` with a field-level
  `serialize_with` helper using `ImplicitContextTag1` (`0x81`) while
  keeping the public field type and derived Serde struct representation
  unchanged for backwards compatibility. Accept both `[1] IMPLICIT`
  (`0x81`) and legacy `[1] EXPLICIT` (`0xA1`) during deserialization,
  reject `v1(0)` keys that carry `publicKey` per RFC 5958 §2 (previously
  accepted on decode), validate decoded `publicKey` `BIT STRING` contents
  per ITU-T X.690 §8.6 and §11.2, and consume skipped `[0]` `attributes`
  with `de::IgnoredAny` so a following `publicKey` is not dropped.
  
  Also harden `picky-asn1-der`'s `Deserializer` so all sequence-scoped
  read and lookahead helpers stop at the enclosing `SEQUENCE` boundary,
  and `deserialize_ignored_any` enforces `max_len` while discarding
  skipped bytes through a fixed stack buffer rather than resizing
  `self.buf` to an untrusted declared length.

- Reject mismatched Ed PKCS#8 public keys ([#620](https://github.com/Devolutions/picky-rs/issues/620)) ([9b4b071b8d](https://github.com/Devolutions/picky-rs/commit/9b4b071b8d96a86644a1116d5090ceda4a9c023e)) 

### <!-- 7 -->Build

- [**breaking**] Check MSRV on fresh resolution and pin Rust 1.89 ([#608](https://github.com/Devolutions/picky-rs/issues/608)) ([d8135471bc](https://github.com/Devolutions/picky-rs/commit/d8135471bca2e79032d9cbc5358371ca22e02d17)) 

  Every crypto-bigint 0.7 release that builds on Rust 1.85 is yanked. The
  MSRV jobs still passed because they built against the committed lock,
  which held the yanked 0.7.5, and checked only default features. They now
  generate a fresh MSRV-aware lock and check all features, so release PRs
  can keep updating every dependency while MSRV regressions still surface.
  picky-krb is now checked as well.
  
  picky-asn1-x509 now declares Rust 1.87, since its `legacy` feature pulls
  in crypto-bigint.
  
  Both lock files are refreshed to the latest versions. aes 0.9.4 and uuid
  1.29.3 need Rust 1.89, so the pinned toolchain moves from 1.88 to 1.89.
  The new 1.89 lints are fixed in picky and picky-crypto-testsuite, and
  the contract module expects rustdoc's redundant explicit link lint,
  since CONTRACT.md is frozen.



## [[0.15.6](https://github.com/Devolutions/picky-rs/compare/picky-asn1-x509-v0.15.5...picky-asn1-x509-v0.15.6)] - 2026-10-26

### <!-- 6 -->Documentation

- Fix the `BmpString` link in the `Pkcs12Attribute::FriendlyName` documentation ([cbc3b5e76b](https://github.com/Devolutions/picky-rs/commit/cbc3b5e76bdf7ae4d1aea58a63489486891617e9))

## [[0.15.5](https://github.com/Devolutions/picky-rs/compare/picky-asn1-x509-v0.15.4...picky-asn1-x509-v0.15.5)] - 2026-09-29

### <!-- 1 -->Features

- Add the `IAKERB5` OID and its `iakerb5()` helper to `picky_asn1_x509::oids` ([#531](https://github.com/Devolutions/picky-rs/issues/531)) ([6f980446a3](https://github.com/Devolutions/picky-rs/commit/6f980446a350835f238c69c3189f831e75457279)) 

### <!-- 7 -->Build

- Bump base64 from 0.22.1 to 0.23.0 ([#520](https://github.com/Devolutions/picky-rs/issues/520)) ([0e921e41d0](https://github.com/Devolutions/picky-rs/commit/0e921e41d0d08523748254c4a9a234c4cc28424f)) 



## [[0.15.4](https://github.com/Devolutions/picky-rs/compare/picky-asn1-x509-v0.15.3...picky-asn1-x509-v0.15.4)] - 2026-04-21

### <!-- 7 -->Build

- Upgrade RustCrypto dependencies ([#476](https://github.com/Devolutions/picky-rs/issues/476)) ([8ce838e347](https://github.com/Devolutions/picky-rs/commit/8ce838e3470ac605c912f61dc67c1c6d388b140d)) 

## [[0.15.3](https://github.com/Devolutions/picky-rs/compare/picky-asn1-x509-v0.15.2...picky-asn1-x509-v0.15.3)] - 2026-02-02

### <!-- 7 -->Build

- Update crypto dependencies ([#448](https://github.com/Devolutions/picky-rs/issues/448)) ([0bf42c1c4b](https://github.com/Devolutions/picky-rs/commit/0bf42c1c4bd727eaf5b4b0a877e8698986e0bd37)) 

## [[0.15.2](https://github.com/Devolutions/picky-rs/compare/picky-asn1-x509-v0.15.1...picky-asn1-x509-v0.15.2)] - 2025-10-21

### <!-- 7 -->Build

- Remove num-bigint-dig ([#425](https://github.com/Devolutions/picky-rs/issues/425)) ([9081890c3c](https://github.com/Devolutions/picky-rs/commit/9081890c3c4a4b26bb1827b983f40d1c2991550e)) 

## [[0.15.1](https://github.com/Devolutions/picky-rs/compare/picky-asn1-x509-v0.15.0...picky-asn1-x509-v0.15.1)] - 2025-10-10

### <!-- 1 -->Features

- Support parsing certs with MLDSA public keys ([#411](https://github.com/Devolutions/picky-rs/issues/411)) ([abc63dde88](https://github.com/Devolutions/picky-rs/commit/abc63dde88360e35ef225cfd1c279958f47c3abc)) 

## [[0.15.0](https://github.com/Devolutions/picky-rs/compare/picky-asn1-x509-v0.14.6...picky-asn1-x509-v0.15.0)] - 2025-09-26

### <!-- 1 -->Features

- Improve support for SHA3 digests within EC and RSA certificates (#397) ([c898c1a65a](https://github.com/Devolutions/picky-rs/commit/c898c1a65a3a368047354d92cbfd3a6b3aa4f694))

### Changed

- Bump minimal rustc version to 1.85.

## [[0.14.6](https://github.com/Devolutions/picky-rs/compare/picky-asn1-x509-v0.14.5...picky-asn1-x509-v0.14.6)] - 2025-08-18

### <!-- 1 -->Features

- Add smart card logon oid (#394) ([df9a35283f](https://github.com/Devolutions/picky-rs/commit/df9a35283f757bb46d2671e79caeb7b3023ee5e4)) 

## [[0.14.5](https://github.com/Devolutions/picky-rs/compare/picky-asn1-x509-v0.14.4...picky-asn1-x509-v0.14.5)] - 2025-07-15

### <!-- 0 -->Security

- Properly zeroize RsaPrivateKey (#386) ([ace208d604](https://github.com/Devolutions/picky-rs/commit/ace208d604a30f0eb244da1a6408caf145be9d18)) 

  The Drop implementation of the RsaPrivateKey struct was only partially
  zeroizing the secrets.

## [[0.14.4](https://github.com/Devolutions/picky-rs/compare/picky-asn1-x509-v0.14.3...picky-asn1-x509-v0.14.4)] - 2025-06-24

### <!-- 4 -->Bug Fixes

- Invalid parameters for ecdsa with sha512 serialization (#377) ([ee3ed749e6](https://github.com/Devolutions/picky-rs/commit/ee3ed749e6b3d37337be688f8e71e3c799102073)) 

## [[0.14.3](https://github.com/Devolutions/picky-rs/compare/picky-asn1-x509-v0.14.2...picky-asn1-x509-v0.14.3)] - 2025-01-16

### <!-- 4 -->Bug Fixes

- Symlinks to license files in packages (#339) ([1834c04f39](https://github.com/Devolutions/picky-rs/commit/1834c04f3930fb1bbf040deb6525b166e378b8aa)) 

  Use symlinks instead of copying files to avoid a “dirty” state during
  cargo publish and preserve VCS info. With #337 merged, CI handles
  publishing consistently, so developer environments no longer matter.



## [[0.14.2](https://github.com/Devolutions/picky-rs/compare/picky-asn1-x509-v0.14.1...picky-asn1-x509-v0.14.2)] - 2025-01-13

### <!-- 1 -->Features

- `AesAuthEncParams::new` method (#336) ([c33cf22bac](https://github.com/Devolutions/picky-rs/commit/c33cf22bac97a3147d5f99fb74028105b18f0f77)) 

- Add enveloped-data oid (#335) ([c077c72ee9](https://github.com/Devolutions/picky-rs/commit/c077c72ee99caa2c8cf04162c1cccbaced0dc0f5)) 

- Add `ContentInfo` in `pkcs7` module (#334) ([eaa43c36f6](https://github.com/Devolutions/picky-rs/commit/eaa43c36f6976aa8f54e51ee4a64fbe626d6938f)) 


## [0.14.1] 2024-11-26

### Changed

- `picky-test-data` is a new dev-dependency.
- Update dependencies.

## [0.14.0] 2024-11-19

### Added

- `EnvelopedData` and related structures
- API to query and set MAC algorithm for PFX
- Protection descriptors OIDs

### Fixed

- Better algorithm identifier parsing

## [0.13.0] 2024-07-12

### Changed

- Bump minimal rustc version to 1.61
- Update dependencies

## [0.12.0] 2023-08-24

### Added

- PKCS12 ASN.1 structures
- USER_PRINCIPAL_NAME oid

### Fixed

- License files are now correctly included in the published package

### Changed

- Update dependencies

## [0.11.0] 2023-08-03

### Added

- PKCS12 module

### Changed

- Renamed `oids::pkcs7` to correct `oids::content_info_type_data`

## [0.10.0] 2023-06-15

### Fixed

- Fixed `AlgorithmIdentifier` parsing: made `ECParameters` non-optional for EC keys
- Fixed `ECParameters` - `public_key` now allowed to be optional
- Fixed broken wasm compilation

### Added

- `oid` is now added as re-export
- New API methods:
    - `EcParameters::curve_oid`
    - `PrivateKeyInfo::new_ec_encryption`
    - `signature::EcdsaSignatureValue`
    - `AlgorithmIdentifier::is_one_of`
    - `AlgorithmIdentifier::new_x25519`
    - `AlgorithmIdentifier::new_ed448`
    - `AlgorithmIdentifier::new_x448`
    - `PrivateKeyInfo::new_ed_encryption`
    - `SubjectPublicKeyInfo::new_ed_key`
- New constants:
    - `private_key_info::PRIVATE_KEY_INFO_VERSION_1`
    - `private_key_info::PRIVATE_KEY_INFO_VERSION_2`
- Support of Ed25519/X25519/Ed448/X448 key structures

### Changed

- (Breaking) `AlgorithmIdentifier::new_elliptic_curve` now accepts `EcParameters` instead of `impl Into<Option<EcParameters>>`
- (Breaking) `AlgorithmIdentifierParameters::Ec` now have `EcParameters` instead of `Option<EcParameters>`
- (Breaking) `SubjectPublicKeyInfo::new_ec_key` now accepts curve's `ObjectIdentifier` and point as `BitString`
- `PrivateKeyInfo` structure now also could represent newer `OneAsymmetricKey` structure
  (structures are backward-compatible). This allows to represent Ed keys with public key field set

## [0.9.0] 2022-11-07

### Added

- More OIDs such as PKINIT_AUTH_DATA and PKINIT_DH_KEY_DATA
- Support for BMPString

## [0.8.0] 2022-08-01

### Added

- Implement `Zeroize` on `ECPrivateKey` and `RsaPrivateKey` (behind feature `zeroize`)

### Changed

- Bump minimal rustc version to 1.60

## [0.7.1] 2022-05-20

### Added

- OIDs used by NLA protocols

## [0.7.0] 2022-03-04

### Added

- Support for Authenticode timestamp deserialization/serialization
- CTL implementation behind `ctl` feature
- New `SpcSipInfo` struct
- Add serialization/deserialization of Authenticode `TimestampRequest`
- Add timestamp request OID
- Add a few methods for creating an Attribute without usage low-level API:
  - `Attribute::new_content_type_pkcs7`
  - `Attribute::new_signing_time`
  - `Attribute::new_message_digest`
- Add `EncapsulatedContentInfo::new_pkcs7_data` method

### Changed

- (Breaking) `ShaVariant` enum is extended for MD5 and SH1 algorithms
- (Breaking) Add `SpcStatementType` variant in `AttributeValues` enum
- (Breaking) Add `SigningTime` variant in `AttributeValues` enum
- `SpcAttributeAndOptionalValue` now supports both `SpcPeImageData` and `SpcSipInfo` values
- Bump minimal rustc version to 1.56

### Fixed

- SignedData:
  - (Breaking) `RevocationInfoChoice` field is now optional as specified by the RFC
  - (Breaking) `CertificateSet` is now a `Vec<CertificateChoices>` which can accept both a normal `Certificate` and an `other` kind of certificate as specified by the RFC

## [0.6.1] 2021-06-02

### Added

- More ECC OIDs ([#87](https://github.com/Devolutions/picky-rs/pull/87))

## [0.6.0] 2021-05-27

### Added

- Support for V1 and V2 X509 certificates ([#83](https://github.com/Devolutions/picky-rs/pull/83))
- Support for `CrlNumber` extension ([#83](https://github.com/Devolutions/picky-rs/pull/83))
- PKCS7 implementation behind `pkcs7` feature ([#83](https://github.com/Devolutions/picky-rs/pull/83))

### Changed

- More supported attribute values: `ContentType`, `MessageDigest` and `SpcSpOpusInfo` ([#83](https://github.com/Devolutions/picky-rs/pull/83))
- Fix clippy upper case acronyms warning in a few places ([#85](https://github.com/Devolutions/picky-rs/pull/85))

### Removed

- Remove `ImplicitCurve` from `EcParameters` enum ([#85](https://github.com/Devolutions/picky-rs/pull/85))

## [0.5.0] 2021-03-04

### Added

- Support for attributes in `CertificationRequestInfo` ([#78](https://github.com/Devolutions/picky-rs/pull/78))

## [0.4.0] 2020-11-20

### Added

- OIDs from RFC8410 ([#72](https://github.com/Devolutions/picky-rs/pull/72))
- Support for Ed25519 `AlgorithmIdentifier` and `PublicKey` ([#72](https://github.com/Devolutions/picky-rs/pull/72))

## [0.3.4] 2020-10-21

### Changed

- `AlgorithmIdentifier` parser has been made more lenient.
  For instance, `rsa-export-0.1.1` crate does not serialize the "NULL" parameter with rsa encryption OID.
  Such input is not rejected anymore.

## [0.3.3] 2020-10-13

### Added

- Documentation on `oids` module.

## [0.3.2] 2020-09-04

### Added

- `legacy` feature to support previously valid `RSAPrivateKey` with 6 components instead of 9 as specified by the RFC.
  Missing components are instead computed on the fly as required.

## [0.3.1] 2020-08-31

### Changed

- Update dependencies

## [0.3.0] 2020-08-21

### Added

- `DigestInfo` from RFC8017

### Changed

- `RSAPrivateKey` fields are now `pub`
- `PrivateKeyInfo::new_rsa_encryption` takes 6 arguments instead of 8

### Deprecated

- `RSAPrivateKey` getters are deprecated in favor of direct access of public fields

## [0.2.0] 2020-08-20

### Added

- NIST signature related OIDs
- `AlgorithmIdentifier::new_sha3_384_with_rsa_encryption` constructor
- `AlgorithmIdentifier::new_sha3_512_with_rsa_encryption` constructor
- Support for email attribute in certificate subject

### Changed

- Rename "organisation" to "organization"
- Change attribute structure in directory names to follow common practices

### Fixed

- `RSAPrivateKey` is now RFC8017 compliant
