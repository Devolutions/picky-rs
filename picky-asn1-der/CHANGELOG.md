# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [[0.5.9](https://github.com/Devolutions/picky-rs/compare/picky-asn1-der-v0.5.8...picky-asn1-der-v0.5.9)] - 2026-12-09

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



## [[0.5.8](https://github.com/Devolutions/picky-rs/compare/picky-asn1-der-v0.5.7...picky-asn1-der-v0.5.8)] - 2026-12-01

### <!-- 4 -->Bug Fixes

- Stop an absent `Optional` field from leaking raw-DER and header-only decoding modes into the next field, which made an OCTET STRING following an `Asn1RawDer` field decode with its tag and length still attached ([#592](https://github.com/Devolutions/picky-rs/issues/592)) ([d38503efa9](https://github.com/Devolutions/picky-rs/commit/d38503efa9f6a756c4e2b8c94640f55d3d94b7a6))


## [[0.5.7](https://github.com/Devolutions/picky-rs/compare/picky-asn1-der-v0.5.6...picky-asn1-der-v0.5.7)] - 2026-09-29

### <!-- 1 -->Features

- Re-export the ASN.1 DER `Length` helper as `picky_asn1_der::Length` ([#531](https://github.com/Devolutions/picky-rs/issues/531)) ([6f980446a3](https://github.com/Devolutions/picky-rs/commit/6f980446a350835f238c69c3189f831e75457279)) 

### <!-- 7 -->Build

- Bump base64 from 0.22.1 to 0.23.0 ([#520](https://github.com/Devolutions/picky-rs/issues/520)) ([0e921e41d0](https://github.com/Devolutions/picky-rs/commit/0e921e41d0d08523748254c4a9a234c4cc28424f)) 



## [[0.5.6](https://github.com/Devolutions/picky-rs/compare/picky-asn1-der-v0.5.5...picky-asn1-der-v0.5.6)] - 2026-04-21

### <!-- 7 -->Build

- Upgrade RustCrypto dependencies ([#476](https://github.com/Devolutions/picky-rs/issues/476)) ([8ce838e347](https://github.com/Devolutions/picky-rs/commit/8ce838e3470ac605c912f61dc67c1c6d388b140d)) 

## [[0.5.5](https://github.com/Devolutions/picky-rs/compare/picky-asn1-der-v0.5.4...picky-asn1-der-v0.5.5)] - 2026-02-02

### <!-- 7 -->Build

- Update crypto dependencies ([#448](https://github.com/Devolutions/picky-rs/issues/448)) ([0bf42c1c4b](https://github.com/Devolutions/picky-rs/commit/0bf42c1c4bd727eaf5b4b0a877e8698986e0bd37)) 


## [[0.5.4](https://github.com/Devolutions/picky-rs/compare/picky-asn1-der-v0.5.3...picky-asn1-der-v0.5.4)] - 2025-10-21

### <!-- 7 -->Build

- Remove lazy_static ([#424](https://github.com/Devolutions/picky-rs/issues/424)) ([d96e761fba](https://github.com/Devolutions/picky-rs/commit/d96e761fbaf7e4061a9488240e3f6426a53cc6b1)) 

### Changed

- Bump minimal rustc version to 1.85.

## [[0.5.3](https://github.com/Devolutions/picky-rs/compare/picky-asn1-der-v0.5.2...picky-asn1-der-v0.5.3)] - 2025-09-26

### <!-- 7 -->Build

- Bump the crypto group across 1 directory with 3 updates (#388) ([58d179a0c3](https://github.com/Devolutions/picky-rs/commit/58d179a0c39d701025a363c3f294912c2881a8f5)) 

## [[0.5.2](https://github.com/Devolutions/picky-rs/compare/picky-asn1-der-v0.5.1...picky-asn1-der-v0.5.2)] - 2025-01-16

### <!-- 4 -->Bug Fixes

- Symlinks to license files in packages (#339) ([1834c04f39](https://github.com/Devolutions/picky-rs/commit/1834c04f3930fb1bbf040deb6525b166e378b8aa)) 

  Use symlinks instead of copying files to avoid a “dirty” state during
  cargo publish and preserve VCS info. With #337 merged, CI handles
  publishing consistently, so developer environments no longer matter.

## [0.5.1] 2024-11-26

### Changed

- Update dependencies

## [0.5.0] 2024-07-12

### Changed

- Bump minimal rustc version to 1.61
- Update dependencies

## [0.4.1] 2023-08-23

### Fixed

- License files are now correctly included in the published package

### Changed

- Update dependencies

## [0.4.0] 2022-11-07

### Added

- Derive additional traits for some types ([#171](https://github.com/Devolutions/picky-rs/pull/171))

## [0.3.1] 2022-05-19

### Changed

- Make `ApplicationTag`’s inner value public
- Update dependencies

## [0.3.0] 2022-02-02

### Added

- Support for `GeneralString`
- `ApplicationTag` to encode ASN.1 application tags

### Changed

- Bump minimal rustc version to 1.56

## [0.2.5] 2021-05-27

### Added

- Support for `BMP_STRING` type

## [0.2.4] 2020-08-31

### Changed

- Update dependencies

## [0.2.3] 2020-07-07

### Changed

- Dependencies clean up

## [0.2.2] 2020-01-14

### Fixed

- Fix `Asn1RawDer` behind Application/Context tags issue [#14](https://github.com/Devolutions/picky-rs/issues/14).

## [0.2.1] 2020-01-10

### Added

- `Asn1RawDer` wrapper for user-provided raw DER.

## [0.2.0] 2019-12-23

### Added

- Add `from_reader_with_max_len` deserialization function to limit how many bytes can be read at most.

### Changed

- `from_reader` function has a default limit of 10240 bytes before returning a truncated data error.
    Uses `from_reader_with_max_len` to change the limit.

### Fixed

- Fix various crash found by fuzzing.
