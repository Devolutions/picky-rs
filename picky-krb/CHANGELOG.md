# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [[0.14.1](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.14.0...picky-krb-v0.14.1)] - 2026-12-18

### <!-- 1 -->Features

- Add Kerberos FAST primitives ([#632](https://github.com/Devolutions/picky-rs/issues/632)) ([958aa63f55](https://github.com/Devolutions/picky-rs/commit/958aa63f5522cc236c2be7a0f10ff7a59ccd0c6c)) 

  Expose the RFC 6113 wire types and assigned numbers so callers can
  encode armored requests and decode the corresponding replies.
  
  Derive armor, challenge and strengthened reply keys with the RFC 3961
  AES PRF, PRF+ and KRB-FX-CF2. Each input key can use its own AES suite.



## [[0.14.0](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.13.3...picky-krb-v0.14.0)] - 2026-12-16

### <!-- 1 -->Features

- [**breaking**] Remove Triple DES support from the cipher and checksum suites ([#622](https://github.com/Devolutions/picky-rs/issues/622)) ([a89266d28e](https://github.com/Devolutions/picky-rs/commit/a89266d28e6fa86e3d0b9dd7d0b5ff0b9b007460))
- [**breaking**] Replace `CipherSuite::cipher` and the `Cipher` trait with `CipherSuite::encryptor` and `CipherSuite::decryptor` bound to a key and usage ([#622](https://github.com/Devolutions/picky-rs/issues/622)) ([a89266d28e](https://github.com/Devolutions/picky-rs/commit/a89266d28e6fa86e3d0b9dd7d0b5ff0b9b007460))
- [**breaking**] Move key generation to `CipherSuite::key_generator` ([#622](https://github.com/Devolutions/picky-rs/issues/622)) ([a89266d28e](https://github.com/Devolutions/picky-rs/commit/a89266d28e6fa86e3d0b9dd7d0b5ff0b9b007460))
- [**breaking**] Replace the `Checksum` trait with `HmacSha196Aes`. Pass the key and usage to `ChecksumSuite::hasher` ([#622](https://github.com/Devolutions/picky-rs/issues/622)) ([a89266d28e](https://github.com/Devolutions/picky-rs/commit/a89266d28e6fa86e3d0b9dd7d0b5ff0b9b007460))
- [**breaking**] Change key usage constants and arguments from `i32` to `NonZeroU32` ([#622](https://github.com/Devolutions/picky-rs/issues/622)) ([a89266d28e](https://github.com/Devolutions/picky-rs/commit/a89266d28e6fa86e3d0b9dd7d0b5ff0b9b007460))
- [**breaking**] Replace `EncryptWithoutChecksum` with `EncryptedMessage`, which exposes `ciphertext` and a fixed-size checksum ([#622](https://github.com/Devolutions/picky-rs/issues/622)) ([a89266d28e](https://github.com/Devolutions/picky-rs/commit/a89266d28e6fa86e3d0b9dd7d0b5ff0b9b007460))
- [**breaking**] Borrow plaintext from the input buffer in `DecryptWithoutChecksum` and remove the `ki` and `confounder` fields ([#622](https://github.com/Devolutions/picky-rs/issues/622)) ([a89266d28e](https://github.com/Devolutions/picky-rs/commit/a89266d28e6fa86e3d0b9dd7d0b5ff0b9b007460))
- [**breaking**] Update matches on `KerberosCryptoError` for the single-field `KeyLength` variant and `MessageSmallerThanCipherBlock` in place of padding errors ([#622](https://github.com/Devolutions/picky-rs/issues/622)) ([a89266d28e](https://github.com/Devolutions/picky-rs/commit/a89266d28e6fa86e3d0b9dd7d0b5ff0b9b007460))
- Support incremental encryption with `encrypt_update` and `finalize` ([#622](https://github.com/Devolutions/picky-rs/issues/622)) ([a89266d28e](https://github.com/Devolutions/picky-rs/commit/a89266d28e6fa86e3d0b9dd7d0b5ff0b9b007460))

## [[0.13.3](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.13.2...picky-krb-v0.13.3)] - 2026-12-09

### <!-- 7 -->Build

- [**breaking**] Raise the minimum supported Rust version from 1.85 to 1.87. ([#601](https://github.com/Devolutions/picky-rs/issues/601)) ([9816dc5483](https://github.com/Devolutions/picky-rs/commit/9816dc5483709507898fe5d257386cb9eef8ce7c))
- Require `crypto-bigint` 0.7.11 or later within the 0.7 series. ([#601](https://github.com/Devolutions/picky-rs/issues/601)) ([9816dc5483](https://github.com/Devolutions/picky-rs/commit/9816dc5483709507898fe5d257386cb9eef8ce7c))



## [[0.13.2](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.13.1...picky-krb-v0.13.2)] - 2026-12-01

### <!-- 1 -->Features

- Add the RFC 4556 PKINIT error codes 77 to 81 (`KDC_ERR_INCONSISTENT_KEY_PURPOSE` through `KDC_ERR_PUBLIC_KEY_ENCRYPTION_NOT_SUPPORTED`) to `constants::error_codes` ([#596](https://github.com/Devolutions/picky-rs/issues/596)) ([94ff828baf](https://github.com/Devolutions/picky-rs/commit/94ff828baf480fd78b1758d5f1af24a45c936aa8))

### <!-- 4 -->Bug Fixes

- Decode SPNEGO `NegTokenTarg` tokens that omit `negState` without leaving the OCTET STRING tag and length in `responseToken` (fixed in picky-asn1-der 0.5.8) ([#592](https://github.com/Devolutions/picky-rs/issues/592)) ([d38503efa9](https://github.com/Devolutions/picky-rs/commit/d38503efa9f6a756c4e2b8c94640f55d3d94b7a6))


## [[0.13.1](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.13.0...picky-krb-v0.13.1)] - 2026-10-26

### <!-- 1 -->Features

- Add `KrbCred`, `KrbCredInner`, `KrbCredInfo`, `EncKrbCredPart` and `EncKrbCredPartInner` for RFC 4120 credential forwarding ([ec10d41fbe](https://github.com/Devolutions/picky-rs/commit/ec10d41fbeeb7c1774079cacde1e8de0f04bffa0))
- Expose the `KRB_CRED_MSG_TYPE`, `ENC_KRB_CRED_PART_TYPE` and `KRB_CRED_ENC_PART` constants ([ec10d41fbe](https://github.com/Devolutions/picky-rs/commit/ec10d41fbeeb7c1774079cacde1e8de0f04bffa0))
- Add `TsRemoteGuardCreds` and `TsRemoteGuardPackageCred` for MS-CSSP Remote Guard credentials ([ec10d41fbe](https://github.com/Devolutions/picky-rs/commit/ec10d41fbeeb7c1774079cacde1e8de0f04bffa0))
- [**breaking**] Make `pkinit::AuthPack` generic over its client public value; use `DhAuthPack` or `AuthPack<DhReqInfo>` for the previous DH representation ([#581](https://github.com/Devolutions/picky-rs/issues/581)) ([6ea8a21df2](https://github.com/Devolutions/picky-rs/commit/6ea8a21df298ede33f7f699812afdddf16312632))
- Add `pkinit::EcAuthPack` for ECDH parameters using `SubjectPublicKeyInfo` ([#581](https://github.com/Devolutions/picky-rs/issues/581)) ([6ea8a21df2](https://github.com/Devolutions/picky-rs/commit/6ea8a21df298ede33f7f699812afdddf16312632))

### <!-- 6 -->Documentation

- Fix links to `Checksum::checksum`, `ApplicationTag` and RFC 3962 ([452923848c](https://github.com/Devolutions/picky-rs/commit/452923848c7534dd2e75df34a15de8251f16ee7d))

## [[0.13.0](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.12.5...picky-krb-v0.13.0)] - 2026-10-07

This release has the same code as 0.12.5, re-released as 0.13.0.
Version 0.12.5 is yanked because adding the `GssApiMessageError::InvalidMechanismOid` variant to the exhaustive `GssApiMessageError` enum is a breaking change, which broke the build of crates matching exhaustively on it (e.g., `sspi`).
See the 0.12.5 entry below for the full list of changes.



## [[0.12.5](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.12.4...picky-krb-v0.12.5)] - 2026-09-29 [YANKED]

### <!-- 1 -->Features

- Add `IAKerbProxyMessage`, with `encode` and `decode_application_iakerb_proxy_message`, to encode and decode IAKerb proxy tokens ([#531](https://github.com/Devolutions/picky-rs/issues/531)) ([6f980446a3](https://github.com/Devolutions/picky-rs/commit/6f980446a350835f238c69c3189f831e75457279)) 
- Add `IAKerbHeader` and the `IAKerbCookie` alias describing the IAKerb proxy token header ([#531](https://github.com/Devolutions/picky-rs/issues/531)) ([6f980446a3](https://github.com/Devolutions/picky-rs/commit/6f980446a350835f238c69c3189f831e75457279)) 
- Add the `IAKERB_PROXY_TOKEN_ID` constant and the `KRB_AP_ERR_IAKERB_KDC_NOT_FOUND` and `KRB_AP_ERR_IAKERB_KDC_NO_RESPONSE` error codes ([#531](https://github.com/Devolutions/picky-rs/issues/531)) ([6f980446a3](https://github.com/Devolutions/picky-rs/commit/6f980446a350835f238c69c3189f831e75457279)) 
- [**breaking**] Add the `GssApiMessageError::InvalidMechanismOid` variant, which breaks exhaustive matches on `GssApiMessageError` ([#531](https://github.com/Devolutions/picky-rs/issues/531)) ([6f980446a3](https://github.com/Devolutions/picky-rs/commit/6f980446a350835f238c69c3189f831e75457279)) 
- Make `KrbMessage::decode_application_krb_message` reject trailing bytes instead of ignoring them ([#531](https://github.com/Devolutions/picky-rs/issues/531)) ([6f980446a3](https://github.com/Devolutions/picky-rs/commit/6f980446a350835f238c69c3189f831e75457279)) 



## [[0.12.4](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.12.3...picky-krb-v0.12.4)] - 2026-06-19

### <!-- 7 -->Build

- Bump the patch group across 2 directories with 8 updates ([#486](https://github.com/Devolutions/picky-rs/issues/486)) ([cea4919f7b](https://github.com/Devolutions/picky-rs/commit/cea4919f7b4ae5bddceb38ae07ad03b8b5882143)) 



## [[0.12.3](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.12.2...picky-krb-v0.12.3)] - 2026-04-21

### <!-- 7 -->Build

- Upgrade RustCrypto dependencies ([#476](https://github.com/Devolutions/picky-rs/issues/476)) ([8ce838e347](https://github.com/Devolutions/picky-rs/commit/8ce838e3470ac605c912f61dc67c1c6d388b140d)) 

## [[0.12.2](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.12.1...picky-krb-v0.12.2)] - 2026-02-27

### <!-- 4 -->Bug Fixes

- Bump `sha1` to v0.11.0-rc.3 ([#463](https://github.com/Devolutions/picky-rs/issues/463)) ([e40aee72bd](https://github.com/Devolutions/picky-rs/commit/e40aee72bd248bda84e6fe9e84a648784a6374ed)) 

## [[0.12.1](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.12.0...picky-krb-v0.12.1)] - 2026-02-02

### <!-- 7 -->Build

- Update crypto dependencies ([#448](https://github.com/Devolutions/picky-rs/issues/448)) ([0bf42c1c4b](https://github.com/Devolutions/picky-rs/commit/0bf42c1c4bd727eaf5b4b0a877e8698986e0bd37)) 

## [[0.12.0](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.11.3...picky-krb-v0.12.0)] - 2025-10-20

### <!-- 7 -->Fix

- [**breaking**] Fix typo in field name of `EncKdcRepPart` ([#434](https://github.com/Devolutions/picky-rs/pull/434))

## [[0.11.3](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.11.2...picky-krb-v0.11.3)] - 2025-10-10

### <!-- 7 -->Build

- Pin RustCrypto release candidate crates ([#417](https://github.com/Devolutions/picky-rs/issues/417)) ([8a79282bbc](https://github.com/Devolutions/picky-rs/commit/8a79282bbc0dae9df222f16d261b7dd1f03cd66f)) 

## [[0.11.2](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.11.1...picky-krb-v0.11.2)] - 2025-09-26

### <!-- 7 -->Build

- Bump the crypto group across 1 directory with 3 updates (#388) ([58d179a0c3](https://github.com/Devolutions/picky-rs/commit/58d179a0c39d701025a363c3f294912c2881a8f5)) 

### Changed

- Bump minimal rustc version to 1.85.

## [[0.11.1](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.11.0...picky-krb-v0.11.1)] - 2025-08-18

### <!-- 7 -->Build

- Bump uuid from 1.17.0 to 1.18.0 (#393) ([c4c6280a2c](https://github.com/Devolutions/picky-rs/commit/c4c6280a2c51bef81a509edd06a96c165345f88d)) 

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [[0.11.0](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.10.0...picky-krb-v0.11.0)] - 2025-06-24

### <!-- 4 -->Bug Fixes

- `EncTicketPart` structure; (#381) ([79ed323732](https://github.com/Devolutions/picky-rs/commit/79ed323732efbbef18030011ec1926239d8f6175)) 

## [[0.10.0](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.9.6...picky-krb-v0.10.0)] - 2025-06-04

### <!-- 4 -->Bug Fixes

- **[breaking]** Fix typo in field name `AuthenticatorInner::authenticator_vno` (#373) ([b3ae4ab263](https://github.com/Devolutions/picky-rs/commit/b3ae4ab263234925b42e91d47ae36d52eeae1693)) 

## [[0.9.6](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.9.5...picky-krb-v0.9.6)] - 2025-05-26

### <!-- 1 -->Features

- Deserialize for `KrbMessage/ApplicationTag0` (#369) ([6eac340241](https://github.com/Devolutions/picky-rs/commit/6eac3402416981409bf1d211bed1ff3b99eaebcf)) 

### <!-- 7 -->Build

- Bump uuid from 1.16.0 to 1.17.0 (#370) ([af8ac1be76](https://github.com/Devolutions/picky-rs/commit/af8ac1be7654fd5b54deb80bb816c7865883bc41)) 

## [[0.9.5](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.9.4...picky-krb-v0.9.5)] - 2025-05-14

### <!-- 1 -->Features

- Implement `EncTicketPart` (#366) ([bcf71a1688](https://github.com/Devolutions/picky-rs/commit/bcf71a1688a74d2b9c6475c987b48b80b077d361)) 


# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [[0.9.4](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.9.3...picky-krb-v0.9.4)] - 2025-02-21

### <!-- 1 -->Features

- `encryption_checksum` for krb ciphers ([#344](https://github.com/Devolutions/picky-rs/pull/344)) ([a75f0cdc50](https://github.com/Devolutions/picky-rs/commit/a75f0cdc5003d12ba0e6e64fe2385de34da1b32f)) 

## [[0.9.3](https://github.com/Devolutions/picky-rs/compare/picky-krb-v0.9.2...picky-krb-v0.9.3)] - 2025-02-04

### <!-- 0 -->Security

- Implement Kerberos encryption without a checksum ([#342](https://github.com/Devolutions/picky-rs/pull/342)) ([90eab0150a](https://github.com/Devolutions/picky-rs/commit/90eab0150a6645b667ad2eb49085f0de5556ebd2)) 

  Added the possibility of Kerberos encryption but without a checksum.
  This functionality is needed to support `SECBUFFER_READONLY` and
  `SECBUFFER_READONLY_WITH_CHECKSUM` flags for security buffers in `sspi-rs`.

### <!-- 4 -->Bug Fixes

- Symlinks to license files in packages ([#339](https://github.com/Devolutions/picky-rs/pull/339)) ([1834c04f39](https://github.com/Devolutions/picky-rs/commit/1834c04f3930fb1bbf040deb6525b166e378b8aa)) 

  Use symlinks instead of copying files to avoid a “dirty” state during
  cargo publish and preserve VCS info. With #337 merged, CI handles
  publishing consistently, so developer environments no longer matter.


## [0.9.2] 2024-11-26

### Changed

- Update dependencies

## [0.9.1] 2024-11-19

### Changed

- Update dependencies

## [0.9.0] 2024-07-12

### Changed

- Bump minimal rustc version to 1.61
- Update dependencies

## [0.8.0] 2023-08-24

### Fixed

- License files are now correctly included in the published package
- Creds and key spec constants
- Credssp password and smartcard structs

### Changed

- Update dependencies

## [0.7.1]

### Changed

- Update dependencies

## [0.7.0]

### Improvement

- Pretty string representation and description for error codes

## [0.6.0] 2023-02-14

### Added

- Add Kerberos error codes([#199](https://github.com/Devolutions/picky-rs/pull/199))
- Fix ToString impl for KrbErrorInner ([#194](https://github.com/Devolutions/picky-rs/pull/194))

## [0.5.0] 2022-11-07

### Added

- Useful features for PKU2U support in sspi-rs ([#186](https://github.com/Devolutions/picky-rs/pull/186))

## [0.4.0] 2022-09-01

### Added

-  Kerberos crypto algorithms([#173](https://github.com/Devolutions/picky-rs/pull/173))

## [0.3.1] 2022-07-28

### Added

- Add constants related to SECBUFFER_CHANNEL_BINDINGS([#163](https://github.com/Devolutions/picky-rs/pull/163))

## [0.3.0] 2022-07-18

### Added

- Kerberos "Change password" protocol ([#155](https://github.com/Devolutions/picky-rs/pull/155))

## [0.2.0] 2022-05-27

### Added

- Missing Kerberos name type constants ([#150](https://github.com/Devolutions/picky-rs/pull/150))

## [0.1.0] 2022-05-19

Initial version

