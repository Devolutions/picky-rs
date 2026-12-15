//! Test data shared between various picky crates.

pub const RSA_2048_PK_1: &str = include_str!("../test_assets/private_keys/rsa-2048-pk_1.key");
pub const RSA_2048_PK_5: &str = include_str!("../test_assets/private_keys/rsa-2048-pk_5.key");
pub const RSA_2048_PK_6: &str = include_str!("../test_assets/private_keys/rsa-2048-pk_6.key");
pub const RSA_2048_PK_7: &str = include_str!("../test_assets/private_keys/rsa-2048-pk_7.key");
pub const RSA_4096_PK_1: &str = include_str!("../test_assets/private_keys/rsa-4096-pk_1.key");
pub const RSA_4096_PK_2: &str = include_str!("../test_assets/private_keys/rsa-4096-pk_2.key");
pub const RSA_4096_PK_3: &str = include_str!("../test_assets/private_keys/rsa-4096-pk_3.key");

// Two-prime RSA key built with Python's `cryptography` package from a 1032-bit and a 1016-bit prime.
pub const RSA_2048_UNBALANCED_PK: &str = include_str!("../test_assets/private_keys/rsa-2048-unbalanced-pk.key");

pub const EC_NIST256_PK_1: &str = include_str!("../test_assets/private_keys/ec-nist256-pk_1.key");

// openssl ec -in ec-secp256r1-priv-key.pem -no_public -out ec-secp256r1-nopublic-priv-key.pem
pub const EC_NIST256_NOPUBLIC_DER_PK_1: &str =
    include_str!("../test_assets/private_keys/ec-nist256-nopublic-der-pk_1.key");

// openssl ec -in ec-secp384r1-priv-key.pem -no_public -out ec-secp384r1-nopublic-priv-key.pem
pub const EC_NIST384_NOPUBLIC_DER_PK_1: &str =
    include_str!("../test_assets/private_keys/ec-nist384-nopublic-der-pk_1.key");

// openssl ec -in ec-secp521r1-priv-key.pem -no_public -out ec-secp521r1-nopublic-priv-key.pem
pub const EC_NIST521_NOPUBLIC_DER_PK_1: &str =
    include_str!("../test_assets/private_keys/ec-nist521-nopublic-der-pk_1.key");

pub const EC_NIST256_DER_PK_1: &str = include_str!("../test_assets/private_keys/ec-nist256-der-pk_1.key");

pub const EC_NIST384_DER_PK_1: &str = include_str!("../test_assets/private_keys/ec-nist384-der-pk_1.key");

pub const EC_NIST521_DER_PK_1: &str = include_str!("../test_assets/private_keys/ec-nist521-der-pk_1.key");

// openssl ecparam -name secp256r1 -genkey -noout -out ec-secp256r1-priv-key.pem
// openssl ec -in ec-secp256r1-priv-key.pem -pubout > ec-secp256r1-pub-key.pem
pub const EC_NIST256_PK_1_PUB: &str = include_str!("../test_assets/public_keys/ec-nist256-pk_1.key");

// openssl ecparam -name secp384r1 -genkey -noout -out ec-secp384r1-priv-key.pem
// openssl ec -in ec-secp384r1-priv-key.pem -pubout > ec-secp384r1-pub-key.pem
pub const EC_NIST384_PK_1_PUB: &str = include_str!("../test_assets/public_keys/ec-nist384-pk_1.key");

// openssl ecparam -name secp521r1 -genkey -noout -out ec-secp521r1-priv-key.pem
// openssl ec -in ec-secp521r1-priv-key.pem -pubout > ec-secp521r1-pub-key.pem
pub const EC_NIST521_PK_1_PUB: &str = include_str!("../test_assets/public_keys/ec-nist521-pk_1.key");

// openssl ecparam -name secp256k1 -genkey -noout -out ec-secp256k1-priv-key.pem
// openssl ec -in ec-secp256k1-priv-key.pem -pubout > ec-secp256k1-pub-key.pem
pub const EC_PUBLIC_KEY_SECP256K1_PEM: &str = include_str!("../test_assets/public_keys/ec-secp256k1-pk_1.key");

// openssl genpkey -algorithm ed25519 -outform PEM -out ed25519.pem
// openssl pkey -in ed25519.pem -outform PEM > ed25519.pub
pub const ED25519_PEM_PK_1: &str = include_str!("../test_assets/private_keys/ed25519-pem-pk_1.key");
pub const ED25519_PEM_PK_1_PUB: &str = include_str!("../test_assets/public_keys/ed25519-pem-pk_1.key");

// openssl genpkey -algorithm x25519 -outform PEM -out x25519.pem
pub const X25519_PEM_PK_1: &str = include_str!("../test_assets/private_keys/x25519-pem-pk_1.key");
pub const X25519_PEM_PK_1_PUB: &str = include_str!("../test_assets/public_keys/x25519-pem-pk_1.key");

// openssl genpkey -algorithm ed448 -outform PEM -out ed448.pem
pub const ED448_PEM_PK_1: &str = include_str!("../test_assets/private_keys/ed448-pem-pk_1.key");
pub const ED448_PEM_PK_1_PUB: &str = include_str!("../test_assets/public_keys/ed448-pem-pk_1.key");

// openssl genpkey -algorithm x448 -outform PEM -out x448.pem
pub const X448_PEM_PK_1: &str = include_str!("../test_assets/private_keys/x448-pem-pk_1.key");
pub const X448_PEM_PK_1_PUB: &str = include_str!("../test_assets/public_keys/x448-pem-pk_1.key");

// cfg_if::cfg_if! { if  #[cfg(feature = "pkcs7")]  {
pub const PKCS7: &str = include_str!("../test_assets/pkcs7.p7b");
// }}

// cfg_if::cfg_if! { if #[cfg(feature = "ctl")] {
pub const CERTIFICATE_TRUST_LIST: &[u8] = include_bytes!("../test_assets/authroot.stl");
// }}

// cfg_if::cfg_if! { if #[cfg(feature = "x509")] {
pub const RSA_2048_PK_2: &str = include_str!("../test_assets/private_keys/rsa-2048-pk_2.key");
pub const RSA_2048_PK_3: &str = include_str!("../test_assets/private_keys/rsa-2048-pk_3.key");
pub const RSA_2048_PK_4: &str = include_str!("../test_assets/private_keys/rsa-2048-pk_4.key");

pub const EC_NIST256_PK_2: &str = include_str!("../test_assets/private_keys/ec-nist256-pk_2.key");

pub const ED25519_PEM_PK_2: &str = include_str!("../test_assets/private_keys/ed25519-pem-pk_2.key");
pub const ED25519_PEM_PK_3: &str = include_str!("../test_assets/private_keys/ed25519-pem-pk_3.key");

pub const INTERMEDIATE_CA: &str = include_str!("../test_assets/intermediate_ca.crt");
pub const ROOT_CA: &str = include_str!("../test_assets/root_ca.crt");

pub const PSDIAG_ROOT: &str = include_str!("../test_assets/authenticode-psdiagnostics/1_psdiag_root.pem");
pub const PSDIAG_INTER: &str = include_str!("../test_assets/authenticode-psdiagnostics/2_psdiag_inter.pem");
pub const PSDIAG_LEAF: &str = include_str!("../test_assets/authenticode-psdiagnostics/3_psdiag_leaf.pem");
pub const PSDIAG_SIGNATURE: &str = include_str!("../test_assets/authenticode-psdiagnostics/psdiag_signature.p7b");

// RFC 10073 Appendix E composite ML-DSA test vectors: self-signed certificates and raw public keys (base64).
pub const COMPOSITE_MLDSA44_RSA2048_PSS_SHA256_CERT: &str =
    include_str!("../test_assets/composite_mldsa/mldsa44-rsa2048-pss-sha256.crt");
pub const COMPOSITE_MLDSA44_RSA2048_PSS_SHA256_PK: &str =
    include_str!("../test_assets/composite_mldsa/mldsa44-rsa2048-pss-sha256.pk");
pub const COMPOSITE_MLDSA65_ED25519_SHA512_CERT: &str =
    include_str!("../test_assets/composite_mldsa/mldsa65-ed25519-sha512.crt");
pub const COMPOSITE_MLDSA65_ED25519_SHA512_PK: &str =
    include_str!("../test_assets/composite_mldsa/mldsa65-ed25519-sha512.pk");
pub const COMPOSITE_MLDSA87_ECDSA_P521_SHA512_CERT: &str =
    include_str!("../test_assets/composite_mldsa/mldsa87-ecdsa-p521-sha512.crt");
pub const COMPOSITE_MLDSA87_ECDSA_P521_SHA512_PK: &str =
    include_str!("../test_assets/composite_mldsa/mldsa87-ecdsa-p521-sha512.pk");
// }}

// cfg_if::cfg_if! { if #[cfg(feature = "jose")] {
pub const EC_NIST521_PK_1: &str = include_str!("../test_assets/private_keys/ec-nist521-pk_1.key");

pub const JOSE_JWT_SIG_EXAMPLE: &str = include_str!("../test_assets/jose/jwt_sig_example.txt");
pub const JOSE_JWT_SIG_WITH_EXP: &str = include_str!("../test_assets/jose/jwt_sig_with_exp.txt");
pub const JOSE_JWK_SET: &str = include_str!("../test_assets/jose/jwk_set.json");

pub const JOSE_JWK_EC_P256_JSON: &str = include_str!("../test_assets/jose/jwk_ec_p256.json");
pub const JOSE_JWK_EC_P384_JSON: &str = include_str!("../test_assets/jose/jwk_ec_p384.json");
pub const JOSE_JWK_EC_P521_JSON: &str = include_str!("../test_assets/jose/jwk_ec_p521.json");
pub const JOSE_JWK_ED25519_JSON: &str = include_str!("../test_assets/jose/jwk_ed25519.json");
pub const JOSE_JWK_X25519_JSON: &str = include_str!("../test_assets/jose/jwk_x25519.json");

pub const JOSE_JWT_SIG_ES256: &str = include_str!("../test_assets/jose/jwt_sig_es256.txt");
pub const JOSE_JWT_SIG_ES384: &str = include_str!("../test_assets/jose/jwt_sig_es384.txt");
pub const JOSE_JWT_SIG_ES512: &str = include_str!("../test_assets/jose/jwt_sig_es512.txt");

/// Test data was gathered from <https://github.com/golang-jwt/jwt>.
pub const JOSE_JWT_SIG_ED25519_GO: &str = include_str!("../test_assets/jose/jwt_sig_ed25519_go.txt");
pub const JOSE_JWT_SIG_ED25519_GO_PRIVATE_KEY: &str =
    include_str!("../test_assets/jose/jwt_sig_ed25519_go_private.pem");

/// Test data was gathered from <https://github.com/kataras/jwt>.
pub const JOSE_JWT_SIG_ED25519: &str = include_str!("../test_assets/jose/jwt_sig_ed25519.txt");
pub const JOSE_JWT_SIG_ED25519_PRIVATE_KEY: &str = include_str!("../test_assets/jose/jwt_sig_ed25519_private.pem");

/// Genereated via `jwcrypto` python library
pub const JOSE_JWE_GCM256_EC_P256_ECDH: &str = include_str!("../test_assets/jose/jwe_gcm256_ec_p256_ecdh.txt");
pub const JOSE_JWE_GCM128_EC_P384_ECDH_KW192: &str =
    include_str!("../test_assets/jose/jwe_gcm128_ec_p384_ecdh_kw192.txt");
// }}

// cfg_if::cfg_if! { if #[cfg(feature = "ssh")] {
// ssh-keygen -t ecdsa -b 256 -C "test_ecdsa@picky.com"
pub const SSH_PRIVATE_KEY_EC_P256: &str = include_str!("../test_assets/ssh/ssh_key_p256");

// ssh-keygen -t ecdsa -b 384 -C "test_ecdsa@picky.com"
pub const SSH_PRIVATE_KEY_EC_P384: &str = include_str!("../test_assets/ssh/ssh_key_p384");

// ssh-keygen -t ecdsa -b 521 -C "test_ecdsa@picky.com"
pub const SSH_PRIVATE_KEY_EC_P521: &str = include_str!("../test_assets/ssh/ssh_key_p521");

// ssh-keygen -t ecdsa -b 256 -C "test_ecdsa@picky.com"
pub const SSH_PRIVATE_KEY_EC_P256_ENCRYPTED: &str = include_str!("../test_assets/ssh/ssh_encrypted_key_p256");

// ssh-keygen -t ed25519 -C "test_ecdsa@picky.com"
pub const SSH_PRIVATE_KEY_ED25519: &str = include_str!("../test_assets/ssh/ssh_key_ed25519");

// ssh-keygen -t ecdsa -b 256 -C "test_ecdsa@picky.com"
pub const SSH_PRIVATE_KEY_ED25519_ENCRYPTED: &str = include_str!("../test_assets/ssh/ssh_encrypted_key_ed25519");

// Two-prime RSA key built with Python's `cryptography` package from a 1032-bit and a 1016-bit prime.
pub const SSH_PRIVATE_KEY_RSA_2048_UNBALANCED: &str = include_str!("../test_assets/ssh/ssh_key_rsa_2048_unbalanced");

// Two-prime 2049-bit RSA key built with Python's `cryptography` package from a 1025-bit and a 1024-bit prime.
pub const SSH_PRIVATE_KEY_RSA_2049: &str = include_str!("../test_assets/ssh/ssh_key_rsa_2049");

// ssh-keygen -t sk-ed25519 -C "test_ed25519@picky.com"
pub const SSH_PRIVATE_KEY_SK_ED25519: &str = include_str!("../test_assets/ssh/ssh_key_sk_ed25519");

// ssh-keygen -t sk-ed25519 -C "test_ed25519@picky.com"
pub const SSH_PRIVATE_KEY_SK_ED25519_ENCRYPTED: &str = include_str!("../test_assets/ssh/ssh_key_sk_ed25519_enc");

// ssh-keygen -t sk-ecdsa -C "test_ecdsa@picky.com"
pub const SSH_PRIVATE_KEY_SK_ECDSA: &str = include_str!("../test_assets/ssh/ssh_key_sk_ecdsa");

// ssh-keygen -t sk-ecdsa -C "test_ecdsa@picky.com"
pub const SSH_PRIVATE_KEY_SK_ECDSA_ENCRYPTED: &str = include_str!("../test_assets/ssh/ssh_key_sk_ecdsa_enc");

// ssh-keygen -t rsa -C "test_rsa"
pub const SSH_PRIVATE_KEY_RSA: &str = include_str!("../test_assets/ssh/ssh_key_rsa");

pub const SSH_PUBLIC_KEY_EC_P256: &str = include_str!("../test_assets/ssh/ssh_key_p256.pub");
pub const SSH_PUBLIC_KEY_EC_P384: &str = include_str!("../test_assets/ssh/ssh_key_p384.pub");
pub const SSH_PUBLIC_KEY_EC_P521: &str = include_str!("../test_assets/ssh/ssh_key_p521.pub");

pub const SSH_PUBLIC_KEY_ED25519: &str = include_str!("../test_assets/ssh/ssh_key_ed25519.pub");

pub const SSH_PUBLIC_KEY_SK_ECDSA: &str = include_str!("../test_assets/ssh/ssh_key_sk_ecdsa.pub");
pub const SSH_PUBLIC_KEY_SK_ED25519: &str = include_str!("../test_assets/ssh/ssh_key_sk_ed25519.pub");

pub const SSH_PUBLIC_KEY_RSA: &str = include_str!("../test_assets/ssh/ssh_key_rsa.pub");

// Hybrid post-quantum keys from OpenSSH 10.6; see test_assets/ssh/README.md.
// ssh-keygen -t mldsa44-ed25519 -N "" -C picky-test-plain
pub const SSH_PRIVATE_KEY_MLDSA44_ED25519: &str = include_str!("../test_assets/ssh/ssh_key_mldsa44_ed25519");
pub const SSH_PUBLIC_KEY_MLDSA44_ED25519: &str = include_str!("../test_assets/ssh/ssh_key_mldsa44_ed25519.pub");
// ssh-keygen -t mldsa44-ed25519 -N "picky-test-passphrase" -C picky-test-encrypted
pub const SSH_PRIVATE_KEY_MLDSA44_ED25519_ENCRYPTED: &str =
    include_str!("../test_assets/ssh/ssh_encrypted_key_mldsa44_ed25519");
pub const SSH_PUBLIC_KEY_MLDSA44_ED25519_ENCRYPTED: &str =
    include_str!("../test_assets/ssh/ssh_encrypted_key_mldsa44_ed25519.pub");

// Secrets with a leading zero byte; see test_assets/ssh/README.md.
pub const SSH_PRIVATE_KEY_EC_P256_LEADING_ZERO: &str = include_str!("../test_assets/ssh/ssh_key_p256_leading_zero");
pub const SSH_PRIVATE_KEY_ED25519_LEADING_ZERO: &str = include_str!("../test_assets/ssh/ssh_key_ed25519_leading_zero");

// ssh-keygen -h -s ./ssh_ca_key -V '+1000w' -I abcd -z 00001 -n server.example.com ./ssh_key_p256.pub
pub const SSH_CERT_EC_P256: &str = include_str!("../test_assets/ssh/ssh_cert_p256.crt");
// ssh-keygen -h -s ./ssh_ca_key -V '+1000w' -I abcd -z 00001 -n server.example.com ./ssh_key_p384.pub
pub const SSH_CERT_EC_P384: &str = include_str!("../test_assets/ssh/ssh_cert_p384.crt");
// ssh-keygen -h -s ./ssh_ca_key -V '+1000w' -I abcd -z 00001 -n server.example.com ./ssh_key_ed25519.pub
pub const SSH_CERT_ED25519: &str = include_str!("../test_assets/ssh/ssh_cert_ed25519.crt");

// ssh-keygen -h  -s ./sk_ed25519 -V '+1000w' -I abcd -z 00001 -n server.example.com ./ssh_key_p256.pub
pub const SSH_CERT_SK_ED25519: &str = include_str!("../test_assets/ssh/ssh_sk_ed25519_key_p256-cert.pub");
// ssh-keygen -h  -s ./sk_ecdsa -V '+1000w' -I abcd -z 00001 -n server.example.com ./ssh_key_p256.pub
pub const SSH_CERT_SK_ECDSA: &str = include_str!("../test_assets/ssh/ssh_sk_ecdsa_key_p256-cert.pub");

// ssh-keygen -h  -s ./ssh_key_p256 -V '+1000w' -I abcd -z 00001 -n server.example.com ./sk_ecdsa.pub
pub const SSH_CERT_SK_ECDSA_SIG_EC: &str = include_str!("../test_assets/ssh/ssh_p256_key_sk_ecdsa-cert.pub");
// ssh-keygen -h  -s ./ssh_key_p256 -V '+1000w' -I abcd -z 00001 -n server.example.com ./sk_ecdsa.pub
pub const SSH_CERT_SK_ED25519_SIG_EC: &str = include_str!("../test_assets/ssh/ssh_p256_key_sk_ed25519-cert.pub");
// }}

// cfg_if::cfg_if! { if #[cfg(any(feature = "jose", feature = "x509"))] {
pub const EC_NIST384_PK_1: &str = include_str!("../test_assets/private_keys/ec-nist384-pk_1.key");
// }}

// cfg_if::cfg_if! { if #[cfg(feature = "putty")] {
pub const PUTTY_KEY_ED25519: &str = include_str!("../test_assets/putty/ed25519.ppk");
pub const PUTTY_KEY_ED25519_ENCRYPTED: &str = include_str!("../test_assets/putty/ed25519_encrypted.ppk");
pub const PUTTY_KEY_ED25519_PUBLIC: &str = include_str!("../test_assets/putty/ed25519");

pub const PUTTY_KEY_ED25519_V2: &str = include_str!("../test_assets/putty/ed25519_v2.ppk");
pub const PUTTY_KEY_ED25519_V2_ENCRYPTED: &str = include_str!("../test_assets/putty/ed25519_v2_encrypted.ppk");

pub const PUTTY_KEY_RSA_PUBLIC_EMPTY_COMMENT: &str = include_str!("../test_assets/putty/rsa_pub_empty_comment");
pub const PUTTY_KEY_RSA_PUBLIC_ESCAPED_COMMENT: &str = include_str!("../test_assets/putty/rsa_pub_escaped_conmment");

// Secrets with a zero byte that a minimal encoding drops; see test_assets/ssh/README.md.
pub const PUTTY_KEY_EC_P256_LEADING_ZERO: &str = include_str!("../test_assets/putty/p256_leading_zero.ppk");
pub const PUTTY_KEY_ED25519_LEADING_ZERO: &str = include_str!("../test_assets/putty/ed25519_leading_zero.ppk");
pub const PUTTY_KEY_ED25519_V2_SHORT_SECRET: &str = include_str!("../test_assets/putty/ed25519_v2_short_secret.ppk");
// }}

pub const PEM_BYTES: &[u8] = include_bytes!("../test_assets/intermediate_ca.crt");
pub const PEM_STR: &str = include_str!("../test_assets/intermediate_ca.crt");

pub const MISSING_AUTH_KEY_ID: &[u8] = include_bytes!("../test_assets/missing_authority_key_identifier_field.crt");
pub const CERTMGR_AES256: &[u8] = include_bytes!("../test_assets/pkcs12/certmgr_aes256.pfx");
pub const CERTMGR_3DES: &[u8] = include_bytes!("../test_assets/pkcs12/certmgr_3des.pfx");
pub const LEAF_PASSWORD_IS_ABC: &[u8] = include_bytes!("../test_assets/pkcs12/leaf_password_is_abc.pfx");
pub const LEAF_EMPTY_PASSWORD: &[u8] = include_bytes!("../test_assets/pkcs12/leaf_empty_password.pfx");
pub const OPENSSL_NOCRYPT: &[u8] = include_bytes!("../test_assets/pkcs12/openssl_nocrypt.pfx");
pub const ASSERT_LEAF: &[u8] = include_bytes!("../test_assets/pkcs12/asset_leaf.crt");
pub const ASSERT_INTERMEDIATE: &[u8] = include_bytes!("../test_assets/pkcs12/asset_intermediate.crt");
pub const ASSERT_ROOT: &[u8] = include_bytes!("../test_assets/pkcs12/asset_root.crt");

pub const ALL_STARS: &str = include_str!("../test_assets/mkcert_all_root_ca_2019_10.txt");
