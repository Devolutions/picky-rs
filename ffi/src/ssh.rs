use picky::ssh;

impl From<ffi::SshCertKeyType> for ssh::SshCertKeyType {
    fn from(ty: ffi::SshCertKeyType) -> Self {
        match ty {
            ffi::SshCertKeyType::SshRsaV01 => ssh::SshCertKeyType::SshRsaV01,
            ffi::SshCertKeyType::SshDssV01 => ssh::SshCertKeyType::SshDssV01,
            ffi::SshCertKeyType::RsaSha2_256V01 => ssh::SshCertKeyType::RsaSha2_256V01,
            ffi::SshCertKeyType::RsaSha2_512v01 => ssh::SshCertKeyType::RsaSha2_512v01,
            ffi::SshCertKeyType::EcdsaSha2Nistp256V01 => ssh::SshCertKeyType::EcdsaSha2Nistp256V01,
            ffi::SshCertKeyType::EcdsaSha2Nistp384V01 => ssh::SshCertKeyType::EcdsaSha2Nistp384V01,
            ffi::SshCertKeyType::EcdsaSha2Nistp521V01 => ssh::SshCertKeyType::EcdsaSha2Nistp521V01,
            ffi::SshCertKeyType::SshEd25519V01 => ssh::SshCertKeyType::SshEd25519V01,
            ffi::SshCertKeyType::SkSshSha2Nistp256V01 => ssh::SshCertKeyType::SkSshSha2Nistp256V01,
            ffi::SshCertKeyType::SkSshEd25519V01 => ssh::SshCertKeyType::SkSshEd25519V01,
        }
    }
}

impl From<ssh::SshCertKeyType> for ffi::SshCertKeyType {
    fn from(ty: ssh::SshCertKeyType) -> Self {
        match ty {
            ssh::SshCertKeyType::SshRsaV01 => ffi::SshCertKeyType::SshRsaV01,
            ssh::SshCertKeyType::SshDssV01 => ffi::SshCertKeyType::SshDssV01,
            ssh::SshCertKeyType::RsaSha2_256V01 => ffi::SshCertKeyType::RsaSha2_256V01,
            ssh::SshCertKeyType::RsaSha2_512v01 => ffi::SshCertKeyType::RsaSha2_512v01,
            ssh::SshCertKeyType::EcdsaSha2Nistp256V01 => ffi::SshCertKeyType::EcdsaSha2Nistp256V01,
            ssh::SshCertKeyType::EcdsaSha2Nistp384V01 => ffi::SshCertKeyType::EcdsaSha2Nistp384V01,
            ssh::SshCertKeyType::EcdsaSha2Nistp521V01 => ffi::SshCertKeyType::EcdsaSha2Nistp521V01,
            ssh::SshCertKeyType::SshEd25519V01 => ffi::SshCertKeyType::SshEd25519V01,
            ssh::SshCertKeyType::SkSshSha2Nistp256V01 => ffi::SshCertKeyType::SkSshSha2Nistp256V01,
            ssh::SshCertKeyType::SkSshEd25519V01 => ffi::SshCertKeyType::SkSshEd25519V01,
        }
    }
}

impl From<ffi::SshCertType> for ssh::SshCertType {
    fn from(ty: ffi::SshCertType) -> Self {
        match ty {
            ffi::SshCertType::Client => ssh::SshCertType::Client,
            ffi::SshCertType::Host => ssh::SshCertType::Host,
        }
    }
}

impl From<ssh::SshCertType> for ffi::SshCertType {
    fn from(ty: ssh::SshCertType) -> Self {
        match ty {
            ssh::SshCertType::Client => ffi::SshCertType::Client,
            ssh::SshCertType::Host => ffi::SshCertType::Host,
        }
    }
}

#[diplomat::bridge]
pub mod ffi {
    use crate::error::ffi::PickyError;
    use crate::key::ffi::{EcCurve, PrivateKey};
    use crate::pem::ffi::Pem;
    use crate::signature::ffi::SignatureAlgorithm;
    use crate::utils::ffi::VecU8;
    use diplomat_runtime::DiplomatWrite;
    use picky::ssh;
    use std::borrow::ToOwned;
    use std::fmt::Write as _;
    use std::str::FromStr;

    /// SSH Public Key.
    #[diplomat::opaque]
    pub struct SshPublicKey(pub ssh::SshPublicKey);

    impl SshPublicKey {
        /// Parses string representation of a SSH Public Key.
        pub fn parse(repr: &str) -> Result<Box<SshPublicKey>, Box<PickyError>> {
            let key = ssh::SshPublicKey::from_str(repr)?;
            Ok(Box::new(SshPublicKey(key)))
        }

        /// Returns the SSH Public Key string representation.
        ///
        /// It is generally represented as:
        /// "(algorithm) (der for the key) (comment)"
        /// where (comment) is usually an email address.
        pub fn to_repr(&self, writeable: &mut DiplomatWrite) -> Result<(), Box<PickyError>> {
            let repr = self.0.to_string()?;
            writeable.write_str(&repr)?;
            Ok(())
        }

        #[diplomat::attr(auto, getter = "comment")]
        pub fn get_comment(&self, writeable: &mut DiplomatWrite) -> Result<(), Box<PickyError>> {
            writeable.write_str(&self.0.comment)?;
            Ok(())
        }

        pub fn fingerprint_md5(&self) -> Result<Box<VecU8>, Box<PickyError>> {
            let md5 = self.0.fingerprint_md5()?;
            Ok(Box::new(VecU8(md5.to_vec())))
        }

        pub fn fingerprint_sha1(&self) -> Result<Box<VecU8>, Box<PickyError>> {
            let sha1 = self.0.fingerprint_sha1()?;
            Ok(Box::new(VecU8(sha1.to_vec())))
        }

        pub fn fingerprint_sha256(&self) -> Result<Box<VecU8>, Box<PickyError>> {
            let sha256 = self.0.fingerprint_sha256()?;
            Ok(Box::new(VecU8(sha256.to_vec())))
        }
    }

    /// SSH Private Key.
    // Holds a private key and its passphrase: free them promptly, don't wait on the GC.
    #[diplomat::opaque]
    #[diplomat::attr(dotnet, manually_disposable)]
    pub struct SshPrivateKey(pub ssh::SshPrivateKey);

    impl SshPrivateKey {
        /// Generates a new SSH RSA Private Key.
        ///
        /// No passphrase is set if `passphrase` is empty.
        ///
        /// No comment is set if `comment` is empty.
        ///
        /// This is slow in debug builds.
        pub fn generate_rsa(
            bits: usize,
            passphrase: &str,
            comment: &str,
        ) -> Result<Box<SshPrivateKey>, Box<PickyError>> {
            let passphrase = if passphrase.is_empty() {
                None
            } else {
                Some(passphrase.to_owned())
            };

            let comment = if comment.is_empty() {
                None
            } else {
                Some(comment.to_owned())
            };

            let key = ssh::SshPrivateKey::generate_rsa(bits, passphrase, comment)?;
            Ok(Box::new(SshPrivateKey(key)))
        }

        /// Generates a new SSH EC Private Key.
        ///
        /// No passphrase is set if `passphrase` is empty.
        ///
        /// No comment is set if `comment` is empty.
        pub fn generate_ec(
            curve: EcCurve,
            passphrase: &str,
            comment: &str,
        ) -> Result<Box<SshPrivateKey>, Box<PickyError>> {
            let passphrase = if passphrase.is_empty() {
                None
            } else {
                Some(passphrase.to_owned())
            };

            let comment = if comment.is_empty() {
                None
            } else {
                Some(comment.to_owned())
            };

            let key = ssh::SshPrivateKey::generate_ec(curve.into(), passphrase, comment)?;
            Ok(Box::new(SshPrivateKey(key)))
        }

        /// Generates a new SSH ed25519 Private Key.
        ///
        /// No passphrase is set if `passphrase` is empty.
        ///
        /// No comment is set if `comment` is empty.
        pub fn generate_ed25519(passphrase: &str, comment: &str) -> Result<Box<SshPrivateKey>, Box<PickyError>> {
            let passphrase = if passphrase.is_empty() {
                None
            } else {
                Some(passphrase.to_owned())
            };

            let comment = if comment.is_empty() {
                None
            } else {
                Some(comment.to_owned())
            };

            let key = ssh::SshPrivateKey::generate_ed25519(passphrase, comment)?;
            Ok(Box::new(SshPrivateKey(key)))
        }

        /// Generates a new hybrid post-quantum `ssh-mldsa44-ed25519` SSH Private Key, which OpenSSH accepts from
        /// version 10.6.
        ///
        /// No passphrase is set if `passphrase` is empty.
        ///
        /// No comment is set if `comment` is empty.
        pub fn generate_mldsa44_ed25519(
            passphrase: &str,
            comment: &str,
        ) -> Result<Box<SshPrivateKey>, Box<PickyError>> {
            let passphrase = if passphrase.is_empty() {
                None
            } else {
                Some(passphrase.to_owned())
            };

            let comment = if comment.is_empty() {
                None
            } else {
                Some(comment.to_owned())
            };

            let key = ssh::SshPrivateKey::generate_mldsa44_ed25519(passphrase, comment)?;
            Ok(Box::new(SshPrivateKey(key)))
        }

        /// Extracts SSH Private Key from PEM object.
        ///
        /// No passphrase is set if `passphrase` is empty.
        pub fn from_pem(pem: &Pem, passphrase: &str) -> Result<Box<SshPrivateKey>, Box<PickyError>> {
            let passphrase = if passphrase.is_empty() {
                None
            } else {
                Some(passphrase.to_owned())
            };

            let key = ssh::SshPrivateKey::from_pem(&pem.0, passphrase)?;
            Ok(Box::new(SshPrivateKey(key)))
        }

        pub fn from_key(key: &PrivateKey) -> Result<Box<SshPrivateKey>, Box<PickyError>> {
            let key = ssh::SshPrivateKey::try_from(key.0.clone())?;
            Ok(Box::new(SshPrivateKey(key)))
        }

        pub fn inner_key(&self) -> Option<Box<PrivateKey>> {
            self.0.inner_key().cloned().map(PrivateKey).map(Box::new)
        }

        /// Exports the SSH Private Key into a PEM object
        pub fn to_pem(&self) -> Result<Box<Pem>, Box<PickyError>> {
            let pem = self.0.to_pem()?;
            Ok(Box::new(Pem(pem)))
        }

        /// Returns the SSH Private Key string representation.
        pub fn to_repr(&self, writeable: &mut DiplomatWrite) -> Result<(), Box<PickyError>> {
            let repr = zeroize::Zeroizing::new(self.0.to_string()?);
            writeable.write_str(&repr)?;
            Ok(())
        }

        #[diplomat::attr(auto, getter = "cipher_name")]
        pub fn get_cipher_name(&self, writeable: &mut DiplomatWrite) -> Result<(), Box<PickyError>> {
            writeable.write_str(&self.0.cipher_name)?;
            Ok(())
        }

        #[diplomat::attr(auto, getter = "comment")]
        pub fn get_comment(&self, writeable: &mut DiplomatWrite) -> Result<(), Box<PickyError>> {
            writeable.write_str(&self.0.comment)?;
            Ok(())
        }

        /// Extracts the public part of this private key
        pub fn to_public_key(&self) -> Box<SshPublicKey> {
            Box::new(SshPublicKey(self.0.public_key().clone()))
        }
    }

    /// SSH key type.
    pub enum SshCertKeyType {
        SshRsaV01,
        SshDssV01,
        RsaSha2_256V01,
        RsaSha2_512v01,
        EcdsaSha2Nistp256V01,
        EcdsaSha2Nistp384V01,
        EcdsaSha2Nistp521V01,
        SshEd25519V01,
        SkSshSha2Nistp256V01,
        SkSshEd25519V01,
    }

    /// SSH certificate type.
    pub enum SshCertType {
        Client,
        Host,
    }

    /// SSH Certificate Builder.
    // Holds the signing private key: free it promptly, don't wait on the GC.
    #[diplomat::opaque]
    #[diplomat::attr(dotnet, manually_disposable)]
    pub struct SshCertBuilder(pub ssh::SshCertificateBuilder);

    impl SshCertBuilder {
        pub fn init() -> Box<SshCertBuilder> {
            Box::new(Self(ssh::SshCertificateBuilder::init()))
        }

        /// Required
        #[diplomat::attr(auto, setter = "cert_key_type")]
        pub fn set_cert_key_type(&self, key_type: SshCertKeyType) {
            self.0.cert_key_type(key_type.into());
        }

        /// Required
        #[diplomat::attr(auto, setter = "key")]
        pub fn set_key(&self, key: &SshPublicKey) {
            self.0.key(key.0.clone());
        }

        /// Optional (set to 0 by default)
        #[diplomat::attr(auto, setter = "serial")]
        pub fn set_serial(&self, serial: u64) {
            self.0.serial(serial);
        }

        /// Required
        #[diplomat::attr(auto, setter = "cert_type")]
        pub fn set_cert_type(&self, cert_type: SshCertType) {
            self.0.cert_type(cert_type.into());
        }

        /// Optional
        #[diplomat::attr(auto, setter = "key_id")]
        pub fn set_key_id(&self, key_id: &str) {
            self.0.key_id(key_id.to_owned());
        }

        /// Required
        #[diplomat::attr(auto, setter = "valid_before")]
        pub fn set_valid_before(&self, valid_before: u64) {
            self.0.valid_before(valid_before);
        }

        /// Required
        #[diplomat::attr(auto, setter = "valid_after")]
        pub fn set_valid_after(&self, valid_after: u64) {
            self.0.valid_after(valid_after);
        }

        /// Required
        #[diplomat::attr(auto, setter = "signature_key")]
        pub fn set_signature_key(&self, signature_key: &SshPrivateKey) {
            self.0.signature_key(signature_key.0.clone());
        }

        /// Optional. RsaPkcs1v15 with SHA256 is used by default.
        #[diplomat::attr(auto, setter = "signature_algo")]
        pub fn set_signature_algo(&self, signature_algo: &SignatureAlgorithm) {
            self.0.signature_algo(signature_algo.0);
        }

        /// Optional
        #[diplomat::attr(auto, setter = "comment")]
        pub fn set_comment(&self, comment: &str) {
            self.0.comment(comment.to_owned());
        }

        pub fn build(&self) -> Result<Box<SshCert>, Box<PickyError>> {
            let cert = self.0.build()?;
            Ok(Box::new(SshCert(cert)))
        }
    }

    #[diplomat::opaque]
    pub struct SshCert(pub ssh::SshCertificate);

    impl SshCert {
        pub fn builder() -> Box<SshCertBuilder> {
            SshCertBuilder::init()
        }

        /// Parses string representation of a SSH Certificate.
        pub fn parse(repr: &str) -> Result<Box<SshCert>, Box<PickyError>> {
            let cert = ssh::SshCertificate::from_str(repr)?;
            Ok(Box::new(SshCert(cert)))
        }

        /// Returns the SSH Certificate string representation.
        pub fn to_repr(&self, writeable: &mut DiplomatWrite) -> Result<(), Box<PickyError>> {
            let repr = self.0.to_string()?;
            writeable.write_str(&repr)?;
            Ok(())
        }

        #[diplomat::attr(auto, getter = "public_key")]
        pub fn get_public_key(&self) -> Box<SshPublicKey> {
            Box::new(SshPublicKey(self.0.public_key.clone()))
        }

        #[diplomat::attr(auto, getter = "ssh_key_type")]
        pub fn get_ssh_key_type(&self) -> SshCertKeyType {
            self.0.cert_key_type.into()
        }

        #[diplomat::attr(auto, getter = "cert_type")]
        pub fn get_cert_type(&self) -> SshCertType {
            self.0.cert_type.into()
        }

        #[diplomat::attr(auto, getter = "valid_after")]
        pub fn get_valid_after(&self) -> u64 {
            self.0.valid_after.0
        }

        #[diplomat::attr(auto, getter = "valid_before")]
        pub fn get_valid_before(&self) -> u64 {
            self.0.valid_before.0
        }

        #[diplomat::attr(auto, getter = "signature_key")]
        pub fn get_signature_key(&self) -> Box<SshPublicKey> {
            Box::new(SshPublicKey(self.0.signature_key.clone()))
        }

        #[diplomat::attr(auto, getter = "key_id")]
        pub fn get_key_id(&self, writeable: &mut DiplomatWrite) -> Result<(), Box<PickyError>> {
            writeable.write_str(&self.0.key_id)?;
            Ok(())
        }

        #[diplomat::attr(auto, getter = "comment")]
        pub fn get_comment(&self, writeable: &mut DiplomatWrite) -> Result<(), Box<PickyError>> {
            writeable.write_str(&self.0.comment)?;
            Ok(())
        }
    }
}

// UNTESTED: the passphrase is zeroed before it is freed.
// picky wipes the key material itself, but keeps the passphrase in a plain `String`.
// When changing this, keep zeroizing `passphrase` in place.
impl Drop for ffi::SshPrivateKey {
    fn drop(&mut self) {
        if let Some(passphrase) = self.0.passphrase.as_mut() {
            zeroize::Zeroize::zeroize(passphrase);
        }
    }
}
