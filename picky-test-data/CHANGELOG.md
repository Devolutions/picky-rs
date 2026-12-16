# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [[0.2.0](https://github.com/Devolutions/picky-rs/compare/picky-test-data-v0.1.3...picky-test-data-v0.2.0)] - 2026-12-16

### <!-- 1 -->Features

- [**breaking**] Support ssh-mldsa44-ed25519 SSH keys ([#626](https://github.com/Devolutions/picky-rs/issues/626)) ([b535db684f](https://github.com/Devolutions/picky-rs/commit/b535db684fef456f07cbb8767021a66c59a63950)) 

  OpenSSH 10.6 accepts hybrid post-quantum `ssh-mldsa44-ed25519` keys,
  which pair ML-DSA-44 (FIPS 204) with Ed25519. picky could neither read
  nor generate them, so products generating SSH keys through picky could
  not offer them.
  
  picky now parses and encodes these public keys and OpenSSH private keys,
  encrypted or not, computes their fingerprints, and generates them with
  `SshPrivateKey::generate_mldsa44_ed25519`. The public key is the RFC
  10073 `id-MLDSA44-Ed25519-SHA512` composite key, built with the new
  `SubjectPublicKeyInfo::new_mldsa_key`; the private key is the two
  32-byte seeds OpenSSH stores. Reading or writing a key whose public key
  does not derive from its seeds fails with `PublicKeyMismatch`, and the
  fixed-length fields are checked before anything is allocated for them.
  ML-DSA comes from RustCrypto `ml-dsa`, enabled by the `ssh` feature.
  
  The .NET and WASM bindings expose the generator. Signing with these
  keys, certificates for them, and PuTTY PPK files are not supported and
  return errors.
  
  picky-asn1-x509 becomes 0.16.1 for
  `SubjectPublicKeyInfo::new_mldsa_key`, and picky requires that version.



## [[0.1.3](https://github.com/Devolutions/picky-rs/compare/picky-test-data-v0.1.2...picky-test-data-v0.1.3)] - 2026-12-09

### <!-- 1 -->Features

- Export composite ML-DSA certificate fixtures from RFC 10073 Appendix E. ([#619](https://github.com/Devolutions/picky-rs/issues/619)) ([78756f3a54](https://github.com/Devolutions/picky-rs/commit/78756f3a54362ac0b0358fe583a5328a7a3fb4f2))
- Export the corresponding base64-encoded composite ML-DSA public key fixtures. ([#619](https://github.com/Devolutions/picky-rs/issues/619)) ([78756f3a54](https://github.com/Devolutions/picky-rs/commit/78756f3a54362ac0b0358fe583a5328a7a3fb4f2))

### <!-- 7 -->Build

- Export `RSA_2048_UNBALANCED_PK` and `SSH_PRIVATE_KEY_RSA_2048_UNBALANCED` for testing keys with unbalanced primes. ([#601](https://github.com/Devolutions/picky-rs/issues/601)) ([9816dc5483](https://github.com/Devolutions/picky-rs/commit/9816dc5483709507898fe5d257386cb9eef8ce7c))
- Export `SSH_PRIVATE_KEY_RSA_2049` for testing a key with a 2049-bit modulus. ([#601](https://github.com/Devolutions/picky-rs/issues/601)) ([9816dc5483](https://github.com/Devolutions/picky-rs/commit/9816dc5483709507898fe5d257386cb9eef8ce7c))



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


