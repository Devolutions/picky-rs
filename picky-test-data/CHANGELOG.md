# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [[0.1.3](https://github.com/Devolutions/picky-rs/compare/picky-test-data-v0.1.2...picky-test-data-v0.1.3)] - 2026-12-09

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

### <!-- 7 -->Build

- Move to rsa 0.10.0 and pkcs1 0.8.0 ([#601](https://github.com/Devolutions/picky-rs/issues/601)) ([9816dc5483](https://github.com/Devolutions/picky-rs/commit/9816dc5483709507898fe5d257386cb9eef8ce7c)) 

  Moves picky and picky-crypto-rustcrypto from the exact `rsa =
  "=0.10.0-rc.18"` / `pkcs1 = "=0.8.0-rc.4"` pins to `0.10` / `0.8`. rsa
  0.10.0 is the first release outside
  [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071).
  Based on #598.
  
  - `picky-crypto` contract, section 7: RSA decryption may use implicit
  rejection for PKCS#1 v1.5 and may skip the OAEP leading-octet check, as
  rsa 0.10.0 does.
  - Minimum Rust version 1.87 for picky, picky-krb and
  picky-crypto-rustcrypto, required by rsa 0.10.0 and crypto-bigint
  0.7.11.
  
  ---------



## [[0.1.2](https://github.com/Devolutions/picky-rs/compare/picky-test-data-v0.1.1...picky-test-data-v0.1.2)] - 2026-10-26

### <!-- 4 -->Bug Fixes

- Expose the Authenticode signature fixture as `PSDIAG_SIGNATURE` ([#534](https://github.com/Devolutions/picky-rs/issues/534)) ([76881c4ee7](https://github.com/Devolutions/picky-rs/commit/76881c4ee70089accab4c84fb26c37cf3ff12b97))
- Add `SSH_PRIVATE_KEY_EC_P256_LEADING_ZERO` and `SSH_PRIVATE_KEY_ED25519_LEADING_ZERO` fixtures ([#557](https://github.com/Devolutions/picky-rs/issues/557)) ([122303e05e](https://github.com/Devolutions/picky-rs/commit/122303e05e692b083e01834805fe5fdab87cdac3))
- Add `PUTTY_KEY_EC_P256_LEADING_ZERO`, `PUTTY_KEY_ED25519_LEADING_ZERO` and `PUTTY_KEY_ED25519_V2_SHORT_SECRET` fixtures ([#557](https://github.com/Devolutions/picky-rs/issues/557)) ([122303e05e](https://github.com/Devolutions/picky-rs/commit/122303e05e692b083e01834805fe5fdab87cdac3))

### <!-- 6 -->Documentation

- Make test-data source URLs clickable in the API documentation ([a50971d365](https://github.com/Devolutions/picky-rs/commit/a50971d3651368bdefeed607708bad81bdad97a6))

### Changed

- Bump minimal rustc version to 1.85.

## [[0.1.1](https://github.com/Devolutions/picky-rs/compare/picky-test-data-v0.1.0...picky-test-data-v0.1.1)] - 2025-01-16

### <!-- 4 -->Bug Fixes

- Symlinks to license files in packages (#339) ([1834c04f39](https://github.com/Devolutions/picky-rs/commit/1834c04f3930fb1bbf040deb6525b166e378b8aa)) 

  Use symlinks instead of copying files to avoid a “dirty” state during
  cargo publish and preserve VCS info. With #337 merged, CI handles
  publishing consistently, so developer environments no longer matter.


