use error::InvalidCertificate;
use error::InvalidDigest;
use error::InvalidIdentity;
use error::PemLoadError;
use pem::encode as pem_encode;
use pem::Pem;
use rustls::crypto::CryptoProvider;
use rustls::sign::CertifiedKey;
use rustls::InconsistentKeys;
use rustls::RootCertStore;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::PrivateKeyDer;
use rustls_pki_types::PrivatePkcs8KeyDer;
use sha2::Digest;
use sha2::Sha256;
use std::fmt::Debug;
use std::fmt::Display;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

pub use wtransport_proto::WEBTRANSPORT_ALPN;

/// Represents an X.509 certificate.
#[derive(Clone)]
pub struct Certificate(CertificateDer<'static>);

impl Certificate {
    pub(crate) fn from_rustls_pki(cert: CertificateDer<'static>) -> Self {
        Self(cert)
    }

    /// Constructs a new `Certificate` from DER-encoded binary data.
    pub fn from_der(der: Vec<u8>) -> Result<Self, InvalidCertificate> {
        X509Certificate::from_der(&der).map_err(|error| InvalidCertificate(error.to_string()))?;
        Ok(Self(CertificateDer::from(der)))
    }

    /// Loads the *first* certificate found in a PEM-encoded file.
    ///
    /// Filters out any PEM sections that are not certificate.
    ///
    /// Returns a [`PemLoadError::NoCertificateSection`] if no certificate is found in the file.
    pub async fn load_pemfile(filepath: impl AsRef<Path>) -> Result<Self, PemLoadError> {
        let file_data = tokio::fs::read(filepath.as_ref())
            .await
            .map_err(|io_error| PemLoadError::FileError {
                file: filepath.as_ref().to_path_buf(),
                error: io_error,
            })?;

        let der = CertificateDer::from_pem_slice(&file_data).map_err(|error| {
            if let rustls_pki_types::pem::Error::NoItemsFound = error {
                PemLoadError::NoCertificateSection
            } else {
                PemLoadError::FileError {
                    file: filepath.as_ref().to_path_buf(),
                    error: std::io::Error::other(error),
                }
            }
        })?;

        Self::from_der(der.to_vec()).map_err(|invalid_certificate| {
            PemLoadError::InvalidCertificateChain {
                index: 0,
                error: invalid_certificate,
            }
        })
    }

    /// Stores the certificate in PEM format into a file asynchronously.
    ///
    /// If the file does not exist, it will be created. If the file exists, it is replaced
    /// as described in [`CertificateChain::store_pemfile`].
    pub async fn store_pemfile(&self, filepath: impl AsRef<Path>) -> std::io::Result<()> {
        store_file(filepath.as_ref(), self.to_pem(), NewFileMode::Default).await
    }

    /// Returns a reference to the DER-encoded binary data of the certificate.
    pub fn der(&self) -> &[u8] {
        &self.0
    }

    /// Retrieves the serial number of the certificate as a string.
    ///
    /// Returns `None` if the certificate cannot be parsed as X.509. This can happen for a
    /// certificate presented by a peer (see
    /// [`Connection::peer_identity`](crate::Connection::peer_identity)): those are accepted
    /// by the TLS stack without going through the stricter parser used here.
    pub fn serial(&self) -> Option<String> {
        X509Certificate::from_der(&self.0)
            .ok()
            .map(|(_, certificate)| certificate.raw_serial_as_string())
    }

    /// Converts the X.509 certificate to the PEM (Privacy-Enhanced Mail) format.
    ///
    /// # Returns
    /// A `String` containing the PEM-encoded representation of the certificate.
    pub fn to_pem(&self) -> String {
        pem_encode(&Pem::new("CERTIFICATE", self.der()))
    }

    /// Computes certificate's *hash*.
    ///
    /// The hash is the *SHA-256* of the DER encoding of the certificate.
    ///
    /// This function can be used to make a *web* client accept a self-signed
    /// certificate by using the [`WebTransportOptions.serverCertificateHashes`] W3C API.
    ///
    /// [`WebTransportOptions.serverCertificateHashes`]: https://www.w3.org/TR/webtransport/#dom-webtransportoptions-servercertificatehashes
    pub fn hash(&self) -> Sha256Digest {
        // TODO(biagio): you might consider use crypto provider from new rustls version
        Sha256Digest(Sha256::digest(self.der()).into())
    }
}

impl Debug for Certificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificate")
            .field("serial", &self.serial())
            .finish()
    }
}

/// Represents a private key.
#[derive(Debug)]
pub struct PrivateKey(PrivateKeyDer<'static>);

impl PrivateKey {
    /// Constructs a new `PrivateKey` from DER-encoded PKCS#8 binary data.
    pub fn from_der_pkcs8(der: Vec<u8>) -> Self {
        PrivateKey(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)))
    }

    /// Loads the *first* private key found in a PEM-encoded file.
    ///
    /// Filters out any PEM sections that are not private key.
    ///
    /// Returns a [`PemLoadError::NoPrivateKeySection`] if no private key is found in the file.
    pub async fn load_pemfile(filepath: impl AsRef<Path>) -> Result<Self, PemLoadError> {
        let file_data = tokio::fs::read(filepath.as_ref())
            .await
            .map_err(|io_error| PemLoadError::FileError {
                file: filepath.as_ref().to_path_buf(),
                error: io_error,
            })?;

        let private_key = PrivateKeyDer::from_pem_slice(&file_data).map_err(|error| {
            if let rustls_pki_types::pem::Error::NoItemsFound = error {
                PemLoadError::NoPrivateKeySection
            } else {
                PemLoadError::FileError {
                    file: filepath.as_ref().to_path_buf(),
                    error: std::io::Error::other(error),
                }
            }
        })?;

        Ok(Self(private_key))
    }

    /// Stores the private key in PEM format into a file asynchronously.
    ///
    /// If the file does not exist, it will be created. If the file exists, it is replaced.
    ///
    /// On Unix the key is never in a file whose mode bits let others read it, and `filepath`
    /// names either its previous file or the complete key, even if the process or the system
    /// stops midway. The key is written to a new file in the same directory, created
    /// readable and writable by its owner only and synced to disk, which is then renamed
    /// over `filepath`.
    ///
    /// If `filepath` is a regular file, the new file takes its owner's read and write bits,
    /// so that a key kept read-only (mode `0400`) stays so, and none of its other bits: the
    /// group and others get no permission, whatever the file it replaces allowed. The new
    /// file also takes that file's group where the process is allowed to give it, as a
    /// member of the group or with the privilege to; otherwise it has the group a new file
    /// gets in the directory. If `filepath` names no regular file, the new file has mode
    /// `0600` (readable and writable by its owner only), whatever the umask.
    ///
    /// Unlike a write into the file in place:
    ///
    /// - the directory has to be writable, and a file the calling user cannot write is
    ///   replaced all the same;
    /// - the new file belongs to the calling user, whatever the owner of the file it
    ///   replaces, and does not take that file's access control list entries or extended
    ///   attributes;
    /// - a handle already open on the previous file, and any hard link to it, keep the
    ///   previous contents;
    /// - if `filepath` is a symbolic link, the link itself is replaced and the file it
    ///   points to is not written;
    /// - if `filepath` is a mount point, such as a single file bind-mounted into a container,
    ///   it cannot be renamed over, and an error is returned.
    ///
    /// The mode bits are the only permissions this sets. Access control list entries that the
    /// new file inherits from its directory, on macOS for example, are not removed, and an
    /// entry that allows reading lets other users read the key whatever the mode. Since the
    /// file is replaced, such an entry applies even if the file it replaces had none. Keep the
    /// key in a directory whose own mode and access control list exclude other users.
    ///
    /// If any step fails, the new file is removed and `filepath` is left as it was. The steps
    /// run on a blocking thread that dropping the returned future does not stop, so a
    /// cancelled call still either completes the replacement or leaves `filepath` as it was.
    ///
    /// On other platforms the file is truncated and written in place, and who may read it is
    /// left to the platform: on Windows, for example, a new file takes the access control
    /// list its directory passes on.
    pub async fn store_secret_pemfile(&self, filepath: impl AsRef<Path>) -> std::io::Result<()> {
        store_file(
            filepath.as_ref(),
            self.to_secret_pem(),
            NewFileMode::OwnerOnly,
        )
        .await
    }

    /// Returns a reference to the DER-encoded binary data of the private key.
    pub fn secret_der(&self) -> &[u8] {
        self.0.secret_der()
    }

    /// Converts the private key to PEM format.
    ///
    /// The PEM label names the key's encoding: `PRIVATE KEY` for PKCS#8,
    /// `RSA PRIVATE KEY` for PKCS#1 and `EC PRIVATE KEY` for SEC1, so that
    /// [`PrivateKey::load_pemfile`] reads the key back in the same encoding.
    pub fn to_secret_pem(&self) -> String {
        let label = match &self.0 {
            PrivateKeyDer::Pkcs8(_) => "PRIVATE KEY",
            PrivateKeyDer::Pkcs1(_) => "RSA PRIVATE KEY",
            PrivateKeyDer::Sec1(_) => "EC PRIVATE KEY",
            // `PrivateKeyDer` is non-exhaustive. A `PrivateKey` holds PKCS#8 DER or the
            // result of `PrivateKeyDer::from_pem_slice`, which yields only the variants above.
            _ => "PRIVATE KEY",
        };

        pem_encode(&Pem::new(label, self.secret_der()))
    }

    /// Clones this private key.
    ///
    /// # Note
    /// `PrivateKey` does not implement `Clone` directly to ensure that sensitive information
    /// is not cloned inadvertently.
    /// Implementing `Clone` directly could potentially lead to unintended cloning of sensitive data.
    pub fn clone_key(&self) -> Self {
        Self(self.0.clone_key())
    }
}

/// The permissions of a file written by [`store_file`].
#[derive(Clone, Copy, Debug)]
enum NewFileMode {
    /// Readable and writable by its owner only, whatever the umask. A file that replaces a
    /// regular file takes its owner's read and write bits only.
    OwnerOnly,
    /// The permissions [`std::fs::File::create`] gives a new file. A file that replaces a
    /// regular file takes its permission bits.
    Default,
}

#[cfg(unix)]
impl NewFileMode {
    /// The permission bits of a file that replaces a regular file of mode `replaced`, or of
    /// a new file if `replaced` is `None`. `None` stands for the bits
    /// [`std::fs::File::create`] gives a new file, that is `0o666` narrowed by the umask.
    fn permissions(self, replaced: Option<u32>) -> Option<u32> {
        match self {
            Self::OwnerOnly => Some(replaced.map_or(0o600, |mode| mode & 0o600)),
            Self::Default => replaced.map(|mode| mode & 0o777),
        }
    }
}

/// The mode a file is created with, before the umask applies, given the permission bits it
/// is then set to, if any.
///
/// A file whose bits are set after it is created is created readable and writable by its
/// owner only: another user who opened it in between would keep the access the creation
/// mode gave, whatever the bits are set to.
#[cfg(unix)]
fn creation_mode(permissions: Option<u32>) -> u32 {
    match permissions {
        Some(_) => 0o600,
        None => 0o666,
    }
}

/// Writes `contents` into the file at `filepath`, as described in
/// [`CertificateChain::store_pemfile`] and, for the mode, [`PrivateKey::store_secret_pemfile`].
async fn store_file(filepath: &Path, contents: String, mode: NewFileMode) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let filepath = filepath.to_path_buf();

        tokio::task::spawn_blocking(move || replace_file(&filepath, contents.as_bytes(), mode))
            .await
            .map_err(std::io::Error::other)?
    }

    #[cfg(not(unix))]
    {
        let _ = mode;
        tokio::fs::write(filepath, contents).await
    }
}

/// Replaces the file at `filepath` with a new file holding `contents` and the permissions
/// `mode` describes.
#[cfg(unix)]
fn replace_file(filepath: &Path, contents: &[u8], mode: NewFileMode) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    // A symbolic link is replaced by the new file, so the file it points to is not looked at.
    let replaced = std::fs::symlink_metadata(filepath)
        .ok()
        .filter(std::fs::Metadata::is_file);
    let permissions = mode.permissions(replaced.as_ref().map(MetadataExt::mode));

    let (path, mut file) = create_sibling(filepath, creation_mode(permissions))?;
    let mut pending = PendingFile { path, kept: false };

    set_attributes(&file, replaced.as_ref().map(MetadataExt::gid), permissions)?;
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);

    std::fs::rename(&pending.path, filepath)?;
    pending.kept = true;

    Ok(())
}

/// Gives `file` the group `gid`, if the process is allowed to, then the permission bits
/// `permissions`.
///
/// The group is set first, so that the group bits never apply to another group.
#[cfg(unix)]
fn set_attributes(
    file: &std::fs::File,
    gid: Option<u32>,
    permissions: Option<u32>,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;

    let created = file.metadata()?;

    if let Some(gid) = gid.filter(|&gid| gid != created.gid()) {
        match std::os::unix::fs::fchown(file, None, Some(gid)) {
            // Only a member of the group, or a privileged process, may give a file to it.
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {}
            result => result?,
        }
    }

    // `fchmod` is not narrowed by the umask, unlike the creation mode.
    if let Some(permissions) = permissions.filter(|&bits| bits != created.mode() & 0o777) {
        file.set_permissions(std::fs::Permissions::from_mode(permissions))?;
    }

    Ok(())
}

/// A file being written that is removed when this is dropped unless `kept` is set, so that
/// an error or a panic does not leave a partial copy of the contents behind.
#[cfg(unix)]
struct PendingFile {
    path: std::path::PathBuf,
    kept: bool,
}

#[cfg(unix)]
impl Drop for PendingFile {
    fn drop(&mut self) {
        if !self.kept {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Creates a new file with `mode`, narrowed by the umask, in the directory of `filepath`,
/// under a name that no existing file has, and returns its path and a handle open for
/// writing.
///
/// The file is created exclusively, so neither an existing file nor a symbolic link
/// planted under the chosen name is opened.
#[cfg(unix)]
fn create_sibling(
    filepath: &Path,
    mode: u32,
) -> std::io::Result<(std::path::PathBuf, std::fs::File)> {
    use std::hash::BuildHasher;
    use std::io::ErrorKind;
    use std::os::unix::fs::OpenOptionsExt;

    const ATTEMPTS: usize = 16;
    // The temporary name starts with at most this many bytes of the target's name, which
    // tells an operator what a leftover temporary file was for. The whole temporary name is
    // then at most 54 bytes whatever the length of the target's name, well within the
    // 255-byte limit of common file systems.
    const NAME_PREFIX_MAX: usize = 32;

    let file_name = filepath.file_name().ok_or_else(|| {
        std::io::Error::new(ErrorKind::InvalidInput, "the path does not name a file")
    })?;
    let directory = filepath.parent().unwrap_or(Path::new(""));

    // Some file systems refuse names that are not UTF-8, so the prefix is cut at a
    // character boundary of a UTF-8 rendering of the name.
    let file_name = file_name.to_string_lossy();
    let mut prefix_len = file_name.len().min(NAME_PREFIX_MAX);
    while !file_name.is_char_boundary(prefix_len) {
        prefix_len -= 1;
    }
    let prefix = &file_name[..prefix_len];

    let mut attempt = 1;
    loop {
        // `RandomState` keys are seeded from the operating system's random source and differ
        // for each instance, so concurrent writers, in this process or another, pick
        // different names.
        let suffix = std::collections::hash_map::RandomState::new().hash_one(attempt);
        let temp_path = directory.join(format!(".{prefix}.{suffix:016x}.tmp"));

        let created = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&temp_path);

        match created {
            Ok(file) => return Ok((temp_path, file)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists && attempt < ATTEMPTS => {
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

/// A collection of [`Certificate`].
#[derive(Clone, Debug)]
pub struct CertificateChain(Vec<Certificate>);

impl CertificateChain {
    /// Constructs a new `CertificateChain` from a vector of certificates.
    pub fn new(certificates: Vec<Certificate>) -> Self {
        Self(certificates)
    }

    /// Constructs a new `CertificateChain` with a single certificate.
    pub fn single(certificate: Certificate) -> Self {
        Self::new(vec![certificate])
    }

    /// Loads a certificate chain from a PEM-encoded file.
    ///
    /// Filters out any PEM sections that are not certificates and yields error
    /// if a problem occurs while trying to parse any certificate.
    ///
    /// *Note*: if the PEM file does not contain any certificate section this
    /// will return an empty chain.
    pub async fn load_pemfile(filepath: impl AsRef<Path>) -> Result<Self, PemLoadError> {
        let file_data = tokio::fs::read(filepath.as_ref())
            .await
            .map_err(|io_error| PemLoadError::FileError {
                file: filepath.as_ref().to_path_buf(),
                error: io_error,
            })?;

        let certificates = CertificateDer::pem_slice_iter(&file_data)
            .enumerate()
            .map(|(index, maybe_der)| match maybe_der {
                Ok(der) => Certificate::from_der(der.to_vec()).map_err(|invalid_certificate| {
                    PemLoadError::InvalidCertificateChain {
                        index,
                        error: invalid_certificate,
                    }
                }),
                Err(error) => Err(PemLoadError::FileError {
                    file: filepath.as_ref().to_path_buf(),
                    error: std::io::Error::other(error),
                }),
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self(certificates))
    }

    /// Stores the certificate chain in PEM format into a file asynchronously.
    ///
    /// If the file does not exist, it will be created. If the file exists, it is replaced.
    ///
    /// On Unix `filepath` names either its previous file or the complete chain, even if the
    /// process or the system stops midway, so a concurrent reader never loads part of the
    /// chain. The chain is written to a new file in the same directory and synced to disk,
    /// which is then renamed over `filepath`.
    ///
    /// If `filepath` is a regular file, the new file takes its permission bits (read, write
    /// and execute for the owner, the group and others), and its group where the process is
    /// allowed to give it, as a member of the group or with the privilege to; otherwise it
    /// has the group a new file gets in the directory. Until those bits are set, before
    /// anything is written, the new file is readable and writable by its owner only. If
    /// `filepath` names no regular file, the new file has the permissions
    /// [`std::fs::File::create`] gives a new file: mode `0666` narrowed by the umask.
    ///
    /// Unlike a write into the file in place:
    ///
    /// - the directory has to be writable, and a file the calling user cannot write is
    ///   replaced all the same;
    /// - the new file belongs to the calling user, whatever the owner of the file it
    ///   replaces, and does not take that file's setuid, setgid and sticky bits, access
    ///   control list entries or extended attributes;
    /// - a handle already open on the previous file, and any hard link to it, keep the
    ///   previous contents;
    /// - if `filepath` is a symbolic link, the link itself is replaced and the file it
    ///   points to is not written;
    /// - if `filepath` is a mount point, such as a single file bind-mounted into a container,
    ///   it cannot be renamed over, and an error is returned.
    ///
    /// If any step fails, the new file is removed and `filepath` is left as it was. The steps
    /// run on a blocking thread that dropping the returned future does not stop, so a
    /// cancelled call still either completes the replacement or leaves `filepath` as it was.
    ///
    /// On other platforms the file is truncated and written in place.
    ///
    /// On every platform the call returns once the whole chain is written, and reports an
    /// error if any part of it could not be.
    pub async fn store_pemfile(&self, filepath: impl AsRef<Path>) -> std::io::Result<()> {
        let pem = self.0.iter().map(Certificate::to_pem).collect::<String>();

        store_file(filepath.as_ref(), pem, NewFileMode::Default).await
    }

    /// Returns a slice containing references to the certificates in the chain.
    pub fn as_slice(&self) -> &[Certificate] {
        &self.0
    }
}

impl AsRef<[Certificate]> for CertificateChain {
    fn as_ref(&self) -> &[Certificate] {
        self.as_slice()
    }
}

impl FromIterator<Certificate> for CertificateChain {
    fn from_iter<T: IntoIterator<Item = Certificate>>(iter: T) -> Self {
        Self(iter.into_iter().collect())
    }
}

/// Represents an TLS identity consisting of a certificate chain and a private key.
#[derive(Debug)]
pub struct Identity {
    certificate_chain: CertificateChain,
    private_key: PrivateKey,
}

impl Identity {
    /// Constructs a new `Identity` with the given certificate chain and private key.
    ///
    /// The first certificate of the chain is the end-entity certificate, the one whose
    /// public key `private_key` belongs to.
    ///
    /// Returns an [`InvalidIdentity`] error if the chain is empty, if the crypto provider of
    /// this crate cannot load the private key, or if the private key does not match the
    /// end-entity certificate. This is the check rustls applies when it installs a single
    /// certificate chain and private key, so a server configuration can always be built from
    /// the returned identity (see
    /// [`ServerConfigBuilder::with_identity`](crate::config::ServerConfigBuilder::with_identity)).
    pub fn new(
        certificate_chain: CertificateChain,
        private_key: PrivateKey,
    ) -> Result<Self, InvalidIdentity> {
        let identity = Self::new_unchecked(certificate_chain, private_key);
        identity.certified_key(&default_crypto_provider())?;
        Ok(identity)
    }

    /// Constructs an `Identity` from a certificate chain and private key already known to
    /// pass the checks of [`Identity::new`].
    fn new_unchecked(certificate_chain: CertificateChain, private_key: PrivateKey) -> Self {
        Self {
            certificate_chain,
            private_key,
        }
    }

    /// Pairs the certificate chain with the private key as `provider` loads it.
    ///
    /// This is what [`CertifiedKey::from_der`] checks, which rustls runs to install a single
    /// certificate chain and key, except that an empty chain is refused even when `provider`
    /// cannot derive the public key of the private key to compare.
    fn certified_key(&self, provider: &CryptoProvider) -> Result<CertifiedKey, InvalidIdentity> {
        if self.certificate_chain.0.is_empty() {
            return Err(InvalidIdentity::EmptyChain);
        }

        let signing_key = provider
            .key_provider
            .load_private_key(self.private_key.0.clone_key())
            .map_err(|error| InvalidIdentity::InvalidPrivateKey(error.to_string()))?;

        let certified_key = CertifiedKey::new(
            self.certificate_chain
                .0
                .iter()
                .map(|certificate| certificate.0.clone())
                .collect(),
            signing_key,
        );

        match certified_key.keys_match() {
            Ok(()) | Err(rustls::Error::InconsistentKeys(InconsistentKeys::Unknown)) => {
                Ok(certified_key)
            }
            Err(rustls::Error::InconsistentKeys(InconsistentKeys::KeyMismatch)) => {
                Err(InvalidIdentity::KeyMismatch)
            }
            Err(error) => Err(InvalidIdentity::InvalidEndEntityCertificate(
                InvalidCertificate(error.to_string()),
            )),
        }
    }

    /// Loads an identity from PEM-encoded certificate and private key files.
    ///
    /// The certificate chain and private key are checked as by [`Identity::new`]: if they do
    /// not form a valid identity, [`PemLoadError::InvalidIdentity`] is returned. A
    /// certificate file with no certificate section yields an empty chain, which is refused
    /// with [`InvalidIdentity::EmptyChain`].
    pub async fn load_pemfiles(
        cert_pemfile: impl AsRef<Path>,
        private_key_pemfile: impl AsRef<Path>,
    ) -> Result<Self, PemLoadError> {
        let certificate_chain = CertificateChain::load_pemfile(cert_pemfile).await?;
        let private_key = PrivateKey::load_pemfile(private_key_pemfile).await?;

        Ok(Self::new(certificate_chain, private_key)?)
    }

    /// Generates a self-signed certificate and private key for new identity.
    ///
    /// The certificate conforms to the W3C WebTransport specifications as follows:
    ///
    /// - The certificate MUST be an *X.509v3* certificate as defined in *RFC5280*.
    /// - The key used in the Subject Public Key field MUST be one of the allowed public key algorithms.
    ///   This function uses the `ECDSA P-256` algorithm.
    /// - The current time MUST be within the validity period of the certificate as defined
    ///   in Section 4.1.2.5 of *RFC5280*.
    /// - The total length of the validity period MUST NOT exceed two weeks.
    ///
    /// # Arguments
    ///
    /// * `subject_alt_names` - An iterator of strings representing subject alternative names (SANs).
    ///   They can be both hostnames or IP addresses. An error is returned
    ///   if DNS are not valid ASN.1 strings.
    ///
    /// # Examples
    ///
    /// ```
    /// use wtransport::Identity;
    ///
    /// let identity = Identity::self_signed(&["localhost", "127.0.0.1", "::1"]).unwrap();
    /// ```
    ///
    /// The following example will return an error as *subject alternative name* is an invalid
    /// string.
    /// ```should_panic
    /// use wtransport::Identity;
    ///
    /// Identity::self_signed(&["❤️"]).unwrap();
    /// ```
    ///
    /// # Features
    ///
    /// This function is only available when the `self-signed` feature is enabled.
    #[cfg(feature = "self-signed")]
    #[cfg_attr(docsrs, doc(cfg(feature = "self-signed")))]
    pub fn self_signed<I, S>(subject_alt_names: I) -> Result<Self, error::InvalidSan>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self_signed::SelfSignedIdentityBuilder::new()
            .subject_alt_names(subject_alt_names)
            .from_now_utc()
            .validity_days(14)
            .build()
    }

    /// Creates a new [`SelfSignedIdentityBuilder`][1] instance.
    ///
    /// This function provides a convenient way to create a self-signed identity
    /// builder, and thus generate a custom self-signed identity.
    ///
    /// # Example
    ///
    /// ```
    /// use wtransport::Identity;
    ///
    /// let identity = Identity::self_signed_builder()
    ///     .subject_alt_names(&["localhost", "127.0.0.1", "::1"])
    ///     .from_now_utc()
    ///     .validity_days(14)
    ///     .build()
    ///     .unwrap();
    /// ```
    ///
    /// # Features
    ///
    /// This function is only available when the `self-signed` feature is enabled.
    ///
    /// [1]: self_signed::SelfSignedIdentityBuilder
    #[cfg(feature = "self-signed")]
    #[cfg_attr(docsrs, doc(cfg(feature = "self-signed")))]
    pub fn self_signed_builder(
    ) -> self_signed::SelfSignedIdentityBuilder<self_signed::states::WantsSans> {
        self_signed::SelfSignedIdentityBuilder::new()
    }

    /// Returns a reference to the certificate chain associated with the identity.
    pub fn certificate_chain(&self) -> &CertificateChain {
        &self.certificate_chain
    }

    /// Returns a reference to the private key associated with the identity.
    pub fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    /// Clones this identity.
    ///
    /// # Note
    /// `Identity` does not implement `Clone` directly to ensure that sensitive information,
    /// specifically the inner *private key*, is not cloned inadvertently.
    /// Implementing `Clone` directly could potentially lead to unintended cloning of sensitive data.
    pub fn clone_identity(&self) -> Self {
        Self::new_unchecked(self.certificate_chain.clone(), self.private_key.clone_key())
    }
}

/// Represents the formatting options for displaying a SHA-256 digest.
#[derive(Debug, Copy, Clone)]
pub enum Sha256DigestFmt {
    /// Represents the SHA-256 digest as an array of bytes.
    ///
    /// The string-format is as follows: `"[b0, b1, b2, ..., b31]"`,
    /// where `b` is the byte represented as a *decimal* integer.
    BytesArray,

    /// Represents the SHA-256 digest as a dotted hexadecimal string.
    ///
    /// The string-format is as follows: `"x0:x1:x2:...:x31"` where `x`
    /// is the byte represented as a *hexadecimal* integer.
    DottedHex,
}

/// Represents a *SHA-256* digest, which is a fixed-size array of 32 bytes.
///
/// For example, you can obtain the certificate digest with [`Certificate::hash`].
#[derive(Debug, Clone, Eq, Hash, PartialEq, PartialOrd, Ord)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Creates a new instance from a given array of 32 bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use wtransport::tls::Sha256Digest;
    ///
    /// // Create a new SHA-256 digest instance.
    /// let digest = Sha256Digest::new([97; 32]);
    /// ```
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Attempts to create a new instance from a string representation.
    ///
    /// This method parses the string representation of the digest according to the provided
    /// format (`fmt`) and constructs a new `Sha256Digest` instance if the parsing is successful.
    ///
    /// # Examples
    ///
    /// ```
    /// use wtransport::tls::Sha256Digest;
    /// use wtransport::tls::Sha256DigestFmt;
    ///
    /// const HASH_ARRAY: &str = "[234, 204, 110, 153, 82, 177, 87, 232, 180, 125, \
    ///                           234, 158, 66, 129, 212, 250, 217, 48, 47, 32, 83, \
    ///                           133, 23, 44, 79, 198, 70, 118, 25, 153, 146, 142]";
    ///
    /// let digest_bytes_array = Sha256Digest::from_str_fmt(HASH_ARRAY, Sha256DigestFmt::BytesArray);
    /// assert!(digest_bytes_array.is_ok());
    ///
    /// const HASH_HEX: &str = "e3:4e:c7:de:b8:da:2d:b8:3c:86:a0:11:76:40:75:b3:\
    ///                         b9:ba:9d:00:e0:04:b3:38:72:cd:a1:af:4e:e3:11:26";
    ///
    /// let digest_dotted_hex = Sha256Digest::from_str_fmt(HASH_HEX, Sha256DigestFmt::DottedHex);
    /// assert!(digest_dotted_hex.is_ok());
    ///
    /// let invalid_digest = Sha256Digest::from_str_fmt("invalid_digest", Sha256DigestFmt::BytesArray);
    /// assert!(invalid_digest.is_err());
    /// ```
    pub fn from_str_fmt<S>(s: S, fmt: Sha256DigestFmt) -> Result<Self, InvalidDigest>
    where
        S: AsRef<str>,
    {
        let bytes = match fmt {
            Sha256DigestFmt::BytesArray => s
                .as_ref()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .split(',')
                .map(|byte| byte.trim().parse::<u8>().map_err(|_| InvalidDigest))
                .collect::<Result<Vec<u8>, _>>()?,

            Sha256DigestFmt::DottedHex => s
                .as_ref()
                .split(':')
                .map(|hex| u8::from_str_radix(hex.trim(), 16).map_err(|_| InvalidDigest))
                .collect::<Result<Vec<u8>, _>>()?,
        };

        Ok(Self(bytes.try_into().map_err(|_| InvalidDigest)?))
    }

    /// Formats the digest into a human-readable representation based on the specified format.
    ///
    /// # Examples
    ///
    /// ```
    /// use wtransport::tls::Sha256Digest;
    /// use wtransport::tls::Sha256DigestFmt;
    ///
    /// let digest = Sha256Digest::new([
    ///     97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115,
    ///     116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 64,
    /// ]);
    ///
    /// // Represent the digest as a byte array string.
    /// let bytes_array_fmt = digest.fmt(Sha256DigestFmt::BytesArray);
    /// assert_eq!(
    ///     bytes_array_fmt,
    ///     "[97, 98, 99, 100, 101, 102, 103, 104, 105, 106, \
    ///       107, 108, 109, 110, 111, 112, 113, 114, 115, 116, \
    ///       117, 118, 119, 120, 121, 122, 123, 124, 125, 126, \
    ///       127, 64]"
    /// );
    ///
    /// // Represent the digest as a dotted hexadecimal string.
    /// let dotted_hex_fmt = digest.fmt(Sha256DigestFmt::DottedHex);
    /// assert_eq!(
    ///     dotted_hex_fmt,
    ///     "61:62:63:64:65:66:67:68:69:6a:6b:6c:6d:6e:6f:70:\
    ///      71:72:73:74:75:76:77:78:79:7a:7b:7c:7d:7e:7f:40"
    /// );
    /// ```
    pub fn fmt(&self, fmt: Sha256DigestFmt) -> String {
        match fmt {
            Sha256DigestFmt::BytesArray => {
                format!("{:?}", self.0)
            }
            Sha256DigestFmt::DottedHex => self
                .0
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(":"),
        }
    }
}

impl From<[u8; 32]> for Sha256Digest {
    fn from(value: [u8; 32]) -> Self {
        Self::new(value)
    }
}

impl AsRef<[u8; 32]> for Sha256Digest {
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Display for Sha256Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&self.fmt(Sha256DigestFmt::DottedHex), f)
    }
}

/// Represents data related to a TLS handshake process.
#[derive(Clone, Debug)]
pub struct HandshakeData {
    pub(crate) alpn: Option<Vec<u8>>,
    pub(crate) server_name: Option<String>,
}

impl HandshakeData {
    /// Application-Layer Protocol Negotiation (ALPN) data.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// The server name associated with the handshake data.
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }
}

impl FromStr for Sha256Digest {
    type Err = InvalidDigest;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Sha256Digest::from_str_fmt(s, Sha256DigestFmt::BytesArray)
            .or_else(|_| Sha256Digest::from_str_fmt(s, Sha256DigestFmt::DottedHex))
    }
}

/// Builds [`rustls::RootCertStore`] by using platform’s native certificate store.
///
/// This function works on a *best-effort* basis, attempting to load every possible
/// root certificate found on the platform. It skips anchors that produce errors during loading.
/// Therefore, it might produce an *empty* root store.
///
/// It's important to note that this function can be expensive, as it might involve loading
/// all root certificates from the filesystem platform. Therefore, it's advisable to use it
/// sporadically and judiciously.
///
/// # Environment variables
///
/// As in other rustls clients, the `SSL_CERT_FILE` and `SSL_CERT_DIR` environment variables
/// are an operator override: if either is set, root certificates are loaded *only* from
/// the PEM file and the directories they name, and the platform's store is not consulted.
/// See [`rustls_native_certs::load_native_certs`] for the exact format.
///
/// The override holds even when it yields no certificate, for example because the file is
/// missing, unreadable or holds no certificate, or because `SSL_CERT_FILE` is set to an
/// empty string. The store is then empty, and a client configured with it refuses every
/// server certificate.
///
/// Each directory in `SSL_CERT_DIR` is listed, without descending into its subdirectories,
/// and its entries are read in the order of their names. An entry that is a directory, or a
/// symbolic link that leads nowhere, is passed over; every other entry is taken as a PEM
/// file, under the rules below. On Unix, a file met more than once, through symbolic links
/// or as both `SSL_CERT_FILE` and an entry, is read once. A certificate found more than once
/// is kept once.
///
/// `SSL_CERT_FILE`, and each entry of a `SSL_CERT_DIR` directory, is read only if it is a
/// regular file, directly or through symbolic links. Anything else, such as a FIFO or a
/// device, or a directory named by `SSL_CERT_FILE`, is refused without being read, and
/// opening it does not wait for a writer, so it cannot block the call. At most the first 16
/// MiB of each file are read, and certificates past that point are not loaded.
///
/// This function reads these variables and never changes the environment.
///
/// # Logging
///
/// Each of these is logged as a warning naming the file it concerns, which for an entry of a
/// `SSL_CERT_DIR` directory holds the directory's path: a file that cannot be opened or read,
/// one refused for not being a regular file, one longer than 16 MiB, and each PEM section of
/// a file that cannot be decoded. A `SSL_CERT_DIR` directory that cannot be listed, or not
/// to its end, is logged as a warning naming it. A directory or a dangling symbolic link in
/// a `SSL_CERT_DIR` directory is passed over without a warning. A warning met more than once
/// is logged once, with the number of times it was met.
///
/// An empty store is logged as a warning, naming the environment variables in effect, if
/// any, and the number of certificates found that cannot be parsed. Certificates from
/// `SSL_CERT_FILE` or `SSL_CERT_DIR` that cannot be parsed are logged as a warning even when
/// others are loaded.
pub fn build_native_cert_store() -> RootCertStore {
    let overrides = NativeCertOverrides::from_env();
    let mut warnings = Warnings::default();

    let certs = if overrides.is_empty() {
        let rustls_native_certs::CertificateResult { certs, errors, .. } =
            rustls_native_certs::load_native_certs();
        for error in errors {
            warnings.add(format!("cannot load root certificates: {error}"));
        }
        certs
    } else {
        overrides.load(&mut warnings)
    };

    warnings.log();

    let found = certs.len();
    let mut root_store = RootCertStore::empty();
    let (_, unparsable) = root_store.add_parsable_certificates(certs);

    if root_store.is_empty() {
        let reason = match unparsable {
            0 => String::new(),
            1 => ": the only certificate found cannot be parsed".to_owned(),
            n => format!(": none of the {n} certificates found can be parsed"),
        };

        if overrides.is_empty() {
            tracing::warn!(
                "no root certificate was loaded from the platform's certificate \
                 store{reason}, so no server certificate can be verified"
            );
        } else {
            tracing::warn!(
                "no root certificate was loaded from {}{reason}; while SSL_CERT_FILE or \
                 SSL_CERT_DIR is set the platform's certificate store is not used, so no \
                 server certificate can be verified",
                overrides.describe()
            );
        }
    } else if unparsable > 0 {
        if overrides.is_empty() {
            tracing::debug!(
                "{unparsable} of the {found} root certificates found in the platform's \
                 certificate store cannot be parsed and are not trusted"
            );
        } else {
            tracing::warn!(
                "{unparsable} of the {found} certificates found in {} cannot be parsed and \
                 are not trusted",
                overrides.describe()
            );
        }
    }

    root_store
}

/// The most bytes read from the file `SSL_CERT_FILE` names, and from each file of a
/// directory `SSL_CERT_DIR` names.
const CERT_FILE_MAX_LEN: u64 = 16 * 1024 * 1024;

/// The settings of `SSL_CERT_FILE` and `SSL_CERT_DIR` that make
/// [`rustls_native_certs::load_native_certs`] pass over the platform's store.
struct NativeCertOverrides {
    file: Option<std::ffi::OsString>,
    /// `SSL_CERT_DIR`, if it names at least one directory.
    dirs: Option<std::ffi::OsString>,
}

impl NativeCertOverrides {
    fn from_env() -> Self {
        // `rustls_native_certs` takes a set `SSL_CERT_FILE` even if it is empty, but ignores
        // empty entries of `SSL_CERT_DIR`.
        Self {
            file: std::env::var_os("SSL_CERT_FILE"),
            dirs: std::env::var_os("SSL_CERT_DIR")
                .filter(|dirs| std::env::split_paths(dirs).any(|dir| !dir.as_os_str().is_empty())),
        }
    }

    fn is_empty(&self) -> bool {
        self.file.is_none() && self.dirs.is_none()
    }

    /// The settings, formatted for a log.
    fn describe(&self) -> String {
        let file = self
            .file
            .as_ref()
            .map(|file| format!("SSL_CERT_FILE={file:?}"));
        let dirs = self
            .dirs
            .as_ref()
            .map(|dirs| format!("SSL_CERT_DIR={dirs:?}"));

        file.into_iter()
            .chain(dirs)
            .collect::<Vec<_>>()
            .join(" and ")
    }

    /// Loads the certificates of the file and of every directory, adding each error met to
    /// `warnings`.
    ///
    /// The files read from a directory are those `rustls_native_certs` reads, each through
    /// [`read_cert_file`], as the file is. An entry it passes over silently for not being a
    /// regular file, such as a FIFO, is refused there with a warning.
    fn load(&self, warnings: &mut Warnings) -> Vec<CertificateDer<'static>> {
        let mut loader = CertFileLoader {
            warnings,
            seen: SeenFiles::default(),
            certs: Vec::new(),
        };

        if let Some(file) = &self.file {
            loader.load_file(Path::new(file), format!("SSL_CERT_FILE={file:?}"));
        }

        let dirs = self.dirs.iter().flat_map(std::env::split_paths);
        for dir in dirs.filter(|dir| !dir.as_os_str().is_empty()) {
            loader.load_dir(&dir);
        }

        // As `rustls_native_certs` does for the paths it reads, a certificate found in more
        // than one of them is kept once.
        let mut certs = loader.certs;
        certs.sort_unstable_by(|a, b| a.as_ref().cmp(b.as_ref()));
        certs.dedup();
        certs
    }
}

/// Loads root certificates from the PEM files `SSL_CERT_FILE` and `SSL_CERT_DIR` name.
struct CertFileLoader<'a> {
    warnings: &'a mut Warnings,
    seen: SeenFiles,
    certs: Vec<CertificateDer<'static>>,
}

impl CertFileLoader<'_> {
    /// Loads the certificates of each entry of `dir`, in the order of their names.
    ///
    /// Subdirectories and dangling symbolic links are passed over without a warning.
    fn load_dir(&mut self, dir: &Path) {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) => {
                self.warnings.add(format!(
                    "cannot list the directory {dir:?} in SSL_CERT_DIR, so the root \
                     certificates in it are not loaded: {error}"
                ));
                return;
            }
        };

        let mut paths = Vec::new();
        for entry in entries {
            match entry {
                Ok(entry) => paths.push(entry.path()),
                // Stops there: an error that lasts could otherwise be met without end.
                Err(error) => {
                    self.warnings.add(format!(
                        "cannot list every entry of the directory {dir:?} in SSL_CERT_DIR, \
                         so root certificates may be missing: {error}"
                    ));
                    break;
                }
            }
        }
        paths.sort_unstable();

        for path in paths {
            let name = format!("{path:?} in SSL_CERT_DIR");
            // Symbolic links are followed, as `openssl rehash` makes one for each certificate.
            // The entry can be replaced after this check, so `read_cert_file` judges it again
            // on the handle it opens.
            match std::fs::metadata(&path) {
                Ok(metadata) if metadata.is_dir() => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Ok(_) => self.load_file(&path, name),
                Err(error) => self.warnings.add(format!(
                    "cannot load root certificates from {name}: {error}"
                )),
            }
        }
    }

    /// Loads the certificates of the PEM file at `path`, which `name` describes in a warning,
    /// unless it was read already.
    fn load_file(&mut self, path: &Path, name: String) {
        let (contents, whole) = match read_cert_file(path, &mut self.seen) {
            Ok(Some(read)) => read,
            Ok(None) => return,
            Err(error) => {
                self.warnings.add(format!(
                    "cannot load root certificates from {name}: {error}"
                ));
                return;
            }
        };

        if !whole {
            self.warnings.add(format!(
                "{name} is longer than {} MiB, the most read from it, so the root certificates \
                 past that point are not loaded",
                CERT_FILE_MAX_LEN >> 20
            ));
        }

        for item in CertificateDer::pem_slice_iter(&contents) {
            match item {
                Ok(cert) => self.certs.push(cert),
                Err(error) => self.warnings.add(format!(
                    "cannot load a root certificate from {name}: {error}"
                )),
            }
        }
    }
}

/// The files read already, by identity, so that one met again through another name, such
/// as the symbolic links `openssl rehash` makes, is not read again.
#[derive(Default)]
struct SeenFiles {
    /// `(device, inode)` of each file read.
    #[cfg(unix)]
    ids: std::collections::HashSet<(u64, u64)>,
}

impl SeenFiles {
    /// Records the file and tells whether it was not seen before. Always `true` where the
    /// standard library exposes no stable identity of a file.
    fn first_visit(&mut self, metadata: &std::fs::Metadata) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            self.ids.insert((metadata.dev(), metadata.ino()))
        }

        #[cfg(not(unix))]
        {
            let _ = metadata;
            true
        }
    }
}

/// Warnings logged once each, however many times they are added.
#[derive(Default)]
struct Warnings(std::collections::HashMap<String, Added>);

/// When a warning was first added to [`Warnings`], and how many times.
struct Added {
    order: usize,
    count: usize,
}

impl Warnings {
    fn add(&mut self, message: String) {
        let order = self.0.len();
        self.0
            .entry(message)
            .or_insert(Added { order, count: 0 })
            .count += 1;
    }

    /// Logs each warning, in the order they were first added.
    fn log(self) {
        let mut warnings = self.0.into_iter().collect::<Vec<_>>();
        warnings.sort_unstable_by_key(|(_, added)| added.order);

        for (message, Added { count, .. }) in warnings {
            if count == 1 {
                tracing::warn!("{message}");
            } else {
                tracing::warn!("{message} ({count} times)");
            }
        }
    }
}

/// Reads the first [`CERT_FILE_MAX_LEN`] bytes of the regular file at `path`, and tells
/// whether they are the whole file. Gives `None`, without reading, if `seen` holds the
/// file already, and records it otherwise.
///
/// Anything else at `path` is refused without reading from it: a FIFO would block the
/// caller, and a device such as `/dev/zero` would never end.
fn read_cert_file(path: &Path, seen: &mut SeenFiles) -> std::io::Result<Option<(Vec<u8>, bool)>> {
    use std::io::Read;

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // Without `O_NONBLOCK`, opening a FIFO to read blocks until a writer opens it; reads
    // from a regular file do not depend on it. `O_NOCTTY` keeps a terminal from becoming
    // the process's controlling terminal.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(
        &mut options,
        libc::O_NONBLOCK | libc::O_NOCTTY,
    );

    let file = options.open(path)?;
    // The open handle is checked, not the path, which can be replaced in between.
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "it is not a regular file, so it is not read",
        ));
    }
    if !seen.first_visit(&metadata) {
        return Ok(None);
    }

    let mut contents = Vec::with_capacity(metadata.len().min(CERT_FILE_MAX_LEN) as usize + 1);
    file.take(CERT_FILE_MAX_LEN + 1)
        .read_to_end(&mut contents)?;
    let whole = contents.len() as u64 <= CERT_FILE_MAX_LEN;
    contents.truncate(CERT_FILE_MAX_LEN as usize);

    Ok(Some((contents, whole)))
}

/// The aws-lc-rs provider, whose first key exchange group is the hybrid post-quantum
/// X25519MLKEM768 because the manifest enables rustls's `prefer-post-quantum` feature.
/// The order matters on the client: a rustls server takes the first group in the client's
/// list that it supports.
fn default_crypto_provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// TLS configurations and utilities server-side.
pub mod server {
    use super::*;
    use rustls::sign::SingleCertAndKey;
    use rustls::ServerConfig as TlsServerConfig;

    /// Builds a default TLS server configuration with safe defaults.
    ///
    /// This function constructs a TLS server configuration with safe defaults.
    /// The configuration utilizes the identity (certificate and private key) specified
    /// in the input argument of the function.
    ///
    /// Client authentication is not required in this configuration.
    ///
    /// # Key exchange
    ///
    /// The server accepts the hybrid post-quantum group X25519MLKEM768 and the classical
    /// groups X25519, P-256 and P-384 (X25519 is left out with the `fips` feature). A
    /// connection uses the first of them in the client's list, so a client that puts
    /// X25519MLKEM768 first, as this crate's client does, gets it.
    ///
    /// # Arguments
    ///
    /// - `identity`: The identity containing the certificate chain and private key.
    ///
    /// # Errors
    ///
    /// Returns an [`InvalidIdentity`] error if the certificate chain and private key of
    /// `identity` fail the checks described in [`Identity::new`].
    pub fn build_default_tls_config(
        identity: Identity,
    ) -> Result<TlsServerConfig, InvalidIdentity> {
        let provider = Arc::new(default_crypto_provider());
        let certified_key = identity.certified_key(&provider)?;

        let mut tls_config = TlsServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("valid version")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified_key)));

        tls_config.alpn_protocols = [WEBTRANSPORT_ALPN.to_vec()].to_vec();

        Ok(tls_config)
    }
}

/// TLS configurations and utilities client-side.
pub mod client {
    use super::*;
    use rustls::client::danger::ServerCertVerified;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::crypto::WebPkiSupportedAlgorithms;
    use rustls::ClientConfig as TlsClientConfig;

    /// Builds a default TLS client configuration with safe defaults.
    ///
    /// This function constructs a TLS client configuration with safe defaults.
    /// It utilizes the provided `RootCertStore` to validate server certificates during the TLS handshake.
    ///
    /// If a custom [`ServerCertVerifier`] is provided, it will be used for certificate validation; otherwise,
    /// it will use the standard safe default mechanism (using the Web PKI mechanism).
    ///
    /// Client authentication is not required in this configuration.
    ///
    /// # Key exchange
    ///
    /// The client offers the hybrid post-quantum group X25519MLKEM768 first, then the
    /// classical groups X25519, P-256 and P-384. Its first message also carries the X25519
    /// half of the hybrid share on its own, so a server without ML-KEM can pick X25519
    /// without another round trip. With the `fips` feature X25519 is left out, and such a
    /// server has to ask for a P-256 or P-384 share.
    ///
    /// # Arguments
    ///
    /// - `root_store`: An `Arc` containing the [`RootCertStore`] with trusted root certificates.
    ///   To obtain a `RootCertStore`, one can use the [`build_native_cert_store`]
    ///   function, which loads the platform's certificate authorities (CAs).
    /// - `custom_verifier`: An optional `Arc` containing a custom implementation of the [`ServerCertVerifier`]
    ///   trait for custom certificate verification. If `None` is provided, the default
    ///   Web PKI mechanism will be used.
    ///
    /// # Note
    ///
    /// If a custom `ServerCertVerifier` is provided, exercise caution as it could potentially compromise the
    /// certificate validation process if not implemented correctly.
    pub fn build_default_tls_config(
        root_store: Arc<RootCertStore>,
        custom_verifier: Option<Arc<dyn ServerCertVerifier>>,
    ) -> TlsClientConfig {
        let provider = Arc::new(default_crypto_provider());

        let mut config = TlsClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("valid version")
            .with_root_certificates(root_store)
            .with_no_client_auth();

        if let Some(custom_verifier) = custom_verifier {
            config.dangerous().set_certificate_verifier(custom_verifier);
        }

        config.alpn_protocols = [WEBTRANSPORT_ALPN.to_vec()].to_vec();
        config
    }

    /// Without the `dangerous-configuration` feature, `NoServerVerification`, which turns
    /// certificate verification off, does not exist:
    ///
    /// ```compile_fail,E0432
    /// use wtransport::tls::client::NoServerVerification;
    /// ```
    ///
    /// This test exists only in runs without the feature, such as `cargo test` with the
    /// default features.
    #[cfg(all(doctest, not(feature = "dangerous-configuration")))]
    pub struct NoServerVerificationNeedsTheFeature;

    /// A custom **insecure** [`ServerCertVerifier`] implementation.
    ///
    /// This verifier is configured to skip all server's certificate validation.
    ///
    /// Therefore, it's advisable to use it judiciously, and avoid using it in
    /// production environments.
    ///
    /// # Features
    ///
    /// This type is only available when the `dangerous-configuration` feature is enabled.
    #[cfg(feature = "dangerous-configuration")]
    #[cfg_attr(docsrs, doc(cfg(feature = "dangerous-configuration")))]
    #[derive(Debug)]
    pub struct NoServerVerification {
        supported_algorithms: WebPkiSupportedAlgorithms,
    }

    #[cfg(feature = "dangerous-configuration")]
    impl Default for NoServerVerification {
        fn default() -> Self {
            Self::new()
        }
    }

    #[cfg(feature = "dangerous-configuration")]
    impl NoServerVerification {
        /// Creates a new instance of `NoServerVerification`.
        pub fn new() -> NoServerVerification {
            NoServerVerification {
                supported_algorithms: default_crypto_provider().signature_verification_algorithms,
            }
        }
    }

    #[cfg(feature = "dangerous-configuration")]
    impl ServerCertVerifier for NoServerVerification {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer,
            _intermediates: &[CertificateDer],
            _server_name: &rustls_pki_types::ServerName,
            _ocsp_response: &[u8],
            _now: rustls_pki_types::UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.supported_algorithms.supported_schemes()
        }
    }

    /// A custom [`ServerCertVerifier`] implementation.
    ///
    /// Configures the client to skip *some* server certificates validation.
    ///
    /// This verifier is configured to accept server certificates
    /// whose digests match the specified *SHA-256* hashes and fulfill
    /// some additional constraints (*see notes below*).
    ///
    /// This is useful for scenarios where clients need to accept known
    /// self-signed certificates or certificates from non-standard authorities.
    ///
    /// # Notes
    ///
    /// - The current time MUST be within the validity period of the certificate.
    /// - The total length of the validity period MUST NOT exceed *two* weeks.
    /// - Only certificates for which the public key algorithm is *ECDSA* with the *secp256r1* are accepted.
    #[derive(Debug)]
    pub struct ServerHashVerification {
        hashes: std::collections::BTreeSet<Sha256Digest>,
        supported_algorithms: WebPkiSupportedAlgorithms,
    }

    impl ServerHashVerification {
        const SELF_MAX_VALIDITY: time::Duration = time::Duration::days(14);

        /// Creates a new instance of `ServerHashVerification`.
        ///
        /// # Arguments
        ///
        /// - `hashes`: An iterator yielding `Sha256Digest` instances representing the
        ///   accepted certificate hashes.
        pub fn new<H>(hashes: H) -> Self
        where
            H: IntoIterator<Item = Sha256Digest>,
        {
            use std::collections::BTreeSet;

            Self {
                hashes: BTreeSet::from_iter(hashes),
                supported_algorithms: default_crypto_provider().signature_verification_algorithms,
            }
        }

        /// Adds a `digest` to the list of accepted certificates.
        pub fn add(&mut self, digest: Sha256Digest) {
            self.hashes.insert(digest);
        }
    }

    impl FromIterator<Sha256Digest> for ServerHashVerification {
        fn from_iter<T: IntoIterator<Item = Sha256Digest>>(iter: T) -> Self {
            Self::new(iter)
        }
    }

    impl ServerCertVerifier for ServerHashVerification {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer,
            _intermediates: &[CertificateDer],
            _server_name: &rustls_pki_types::ServerName,
            _ocsp_response: &[u8],
            now: rustls_pki_types::UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            use time::OffsetDateTime;
            use x509_parser::oid_registry::OID_EC_P256;
            use x509_parser::oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY;
            use x509_parser::time::ASN1Time;

            let now = ASN1Time::new(
                now.as_secs()
                    .try_into()
                    .ok()
                    .and_then(|time| OffsetDateTime::from_unix_timestamp(time).ok())
                    .expect("time overflow"),
            );

            let x509 = X509Certificate::from_der(end_entity.as_ref())
                .map_err(|_| rustls::CertificateError::BadEncoding)?
                .1;

            match x509.validity() {
                x if now < x.not_before => {
                    return Err(rustls::CertificateError::NotValidYet.into());
                }
                x if now > x.not_after => {
                    return Err(rustls::CertificateError::Expired.into());
                }
                _ => {}
            }

            let validity_period = x509.validity().not_after - x509.validity.not_before;
            if !matches!(validity_period, Some(x) if x <= Self::SELF_MAX_VALIDITY) {
                return Err(rustls::CertificateError::UnknownIssuer.into());
            }

            if x509.public_key().algorithm.algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY {
                return Err(rustls::CertificateError::UnknownIssuer.into());
            }

            if !matches!(x509.public_key().algorithm.parameters.as_ref().map(|any| any.as_oid()),
                         Some(Ok(oid)) if oid == OID_EC_P256)
            {
                return Err(rustls::CertificateError::UnknownIssuer.into());
            }

            // TODO: Duplicates logic in `Certificate::from_der`, to avoid allocating
            X509Certificate::from_der(end_entity.as_ref())
                .map_err(|_| rustls::CertificateError::BadEncoding)?;
            // TODO: Duplicates logic in `Certificate::hash`, to avoid allocating
            let end_entity_hash = Sha256Digest(Sha256::digest(end_entity.as_ref()).into());

            if self.hashes.contains(&end_entity_hash) {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::CertificateError::UnknownIssuer.into())
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.supported_algorithms.supported_schemes()
        }
    }
}

/// TLS errors definitions module.
pub mod error {
    use std::path::PathBuf;

    /// Represents an error indicating an invalid certificate parsing.
    #[derive(Debug, thiserror::Error)]
    #[error("invalid certificate: {0}")]
    pub struct InvalidCertificate(pub(super) String);

    /// Represents an error failure to parse a string as a [`Sha256Digest`](super::Sha256Digest).
    ///
    /// See [`Sha256Digest::from_str_fmt`](super::Sha256Digest::from_str_fmt).
    #[derive(Debug, thiserror::Error)]
    #[error("cannot parse string as sha256 digest")]
    pub struct InvalidDigest;

    /// A certificate chain and private key that do not form a usable TLS identity.
    ///
    /// See [`Identity::new`](super::Identity::new).
    #[derive(Debug, thiserror::Error)]
    #[non_exhaustive]
    pub enum InvalidIdentity {
        /// The certificate chain holds no certificate.
        #[error("the certificate chain holds no certificate")]
        EmptyChain,

        /// The crypto provider cannot load the private key: its encoding is malformed, or
        /// it uses an algorithm the provider does not support.
        #[error("the private key cannot be loaded: {0}")]
        InvalidPrivateKey(String),

        /// The private key does not belong to the public key of the end-entity certificate,
        /// the first certificate of the chain.
        #[error("the private key does not match the end-entity certificate")]
        KeyMismatch,

        /// The end-entity certificate cannot be parsed, so its public key cannot be compared
        /// with the private key.
        #[error("invalid end-entity certificate: {0}")]
        InvalidEndEntityCertificate(InvalidCertificate),
    }

    /// Error during PEM load operation.
    #[derive(Debug, thiserror::Error)]
    pub enum PemLoadError {
        /// Invalid certificate during chain load.
        #[error("invalid certificate in the PEM chain (index: {}): {}", .index, .error)]
        InvalidCertificateChain {
            /// The index of the certificate in the PEM file.
            index: usize,
            /// Additional error information.
            error: InvalidCertificate,
        },

        /// Cannot load the private key as the PEM file does not contain it.
        #[error("no private key section found in PEM file")]
        NoPrivateKeySection,

        /// Cannot load the certificate as the PEM file does not contain it.
        #[error("no certificate section found in PEM file")]
        NoCertificateSection,

        /// The certificate chain and private key loaded do not form a usable identity.
        ///
        /// See [`Identity::load_pemfiles`](super::Identity::load_pemfiles).
        #[error("invalid identity: {0}")]
        InvalidIdentity(#[from] InvalidIdentity),

        /// I/O operation encoding/decoding PEM file failed.
        #[error("error on file '{}': {}", .file.display(), error)]
        FileError {
            /// Filename of the operation.
            file: PathBuf,

            /// io error details.
            error: std::io::Error,
        },
    }

    /// Certificate SANs are not valid DNS.
    ///
    /// This error might happen during self signed certificate generation
    /// [`Identity::self_signed`](super::Identity::self_signed).
    /// In particular, *Subject Alternative Names* passed for the generation of the
    /// certificate are not valid DNS *IA5* strings.
    ///
    /// DNS strings support the [International Alphabet No. 5 (IA5)] character encoding, i.e.
    /// the 128 characters of the ASCII alphabet.
    ///
    /// [International Alphabet No. 5 (IA5)]: https://en.wikipedia.org/wiki/T.50_(standard)
    #[cfg(feature = "self-signed")]
    #[cfg_attr(docsrs, doc(cfg(feature = "self-signed")))]
    #[derive(Debug, thiserror::Error)]
    #[error("invalid SANs for the self certificate")]
    pub struct InvalidSan;
}

/// Module for generating self-signed [`Identity`].
///
/// This module provides a builder pattern for constructing self-signed
/// identities. These certificates are primarily used for local testing or
/// development where a full certificate authority (CA) infrastructure isn't
/// necessary.
///
/// The feature is enabled when the `self-signed` feature flag is active.
#[cfg(feature = "self-signed")]
#[cfg_attr(docsrs, doc(cfg(feature = "self-signed")))]
pub mod self_signed {
    use super::*;
    use error::InvalidSan;
    use rcgen::CertificateParams;
    use rcgen::DistinguishedName;
    use rcgen::DnType;
    use rcgen::KeyPair;
    use rcgen::PKCS_ECDSA_P256_SHA256;
    use time::OffsetDateTime;

    /// The builder for creating self-signed [`Identity`].
    ///
    /// This struct uses state-based typing to enforce that the appropriate methods
    /// are called in the right order.
    pub struct SelfSignedIdentityBuilder<State>(State);

    impl SelfSignedIdentityBuilder<states::WantsSans> {
        /// Creates a new `SelfSignedIdentityBuilder` instance.
        ///
        /// The builder starts in the `WantsSans` state, meaning it requires subject
        /// alternative names (SANs) to be specified before continuing.
        ///
        /// # Example
        ///
        /// ```
        /// use wtransport::tls::self_signed::SelfSignedIdentityBuilder;
        ///
        /// let builder = SelfSignedIdentityBuilder::new();
        /// ```
        ///
        /// **Note**: You can conveniently create a new builder with [`Identity::self_signed_builder()`].
        ///
        /// # Example
        ///
        /// ```
        /// use wtransport::Identity;
        ///
        /// let builder = Identity::self_signed_builder();
        /// ```
        pub fn new() -> Self {
            Self(states::WantsSans {})
        }

        /// Specifies the subject alternative names (SANs) for the certificate.
        ///
        /// The SANs can be provided as a collection of strings, such as hostnames or IP addresses.
        ///
        /// # Arguments
        ///
        /// * `subject_alt_names` - An iterator of strings representing subject alternative names (SANs).
        ///   They can be both hostnames or IP addresses.
        ///
        /// # Example
        ///
        /// ```
        /// use wtransport::tls::self_signed::SelfSignedIdentityBuilder;
        ///
        /// let builder =
        ///     SelfSignedIdentityBuilder::new().subject_alt_names(&["localhost", "127.0.0.1", "::1"]);
        /// ```
        pub fn subject_alt_names<I, S>(
            self,
            subject_alt_names: I,
        ) -> SelfSignedIdentityBuilder<states::WantsValidityPeriod>
        where
            I: IntoIterator<Item = S>,
            S: AsRef<str>,
        {
            let sans = subject_alt_names
                .into_iter()
                .map(|s| s.as_ref().to_string())
                .collect();

            SelfSignedIdentityBuilder(states::WantsValidityPeriod { sans })
        }
    }

    impl SelfSignedIdentityBuilder<states::WantsValidityPeriod> {
        /// Sets the certificate's `not_before` time to the current UTC time.
        ///
        /// After this, the builder is in the `WantsNotAfter` state, requiring a `not_after` time to be set.
        #[allow(clippy::wrong_self_convention)]
        pub fn from_now_utc(self) -> SelfSignedIdentityBuilder<states::WantsNotAfter> {
            let not_before = OffsetDateTime::now_utc();
            self.not_before(not_before)
        }

        /// Sets the `not_before` time of the certificate.
        ///
        /// # Parameters
        ///
        /// - `not_before`: The starting time of the certificate's validity period.
        ///
        /// After this, the builder is in the `WantsNotAfter` state, requiring a `not_after` time to be set.
        pub fn not_before(
            self,
            not_before: OffsetDateTime,
        ) -> SelfSignedIdentityBuilder<states::WantsNotAfter> {
            SelfSignedIdentityBuilder(states::WantsNotAfter {
                sans: self.0.sans,
                not_before,
            })
        }

        /// Specifies the validity period for the certificate.
        ///
        /// # Parameters
        ///
        /// - `not_before`: The starting time of the certificate's validity period.
        /// - `not_after`: The ending time of the certificate's validity period.
        ///
        /// # Example
        ///
        /// ```
        /// use wtransport::tls::self_signed::time::OffsetDateTime;
        /// use wtransport::tls::self_signed::SelfSignedIdentityBuilder;
        ///
        /// let builder = SelfSignedIdentityBuilder::new()
        ///     .subject_alt_names(&["localhost"])
        ///     .validity_period(
        ///         OffsetDateTime::now_utc(),
        ///         OffsetDateTime::now_utc() + time::Duration::days(7),
        ///     );
        /// ```
        pub fn validity_period(
            self,
            not_before: OffsetDateTime,
            not_after: OffsetDateTime,
        ) -> SelfSignedIdentityBuilder<states::ReadyToBuild> {
            self.not_before(not_before).not_after(not_after)
        }
    }

    impl SelfSignedIdentityBuilder<states::WantsNotAfter> {
        /// Specifies the `not_after` time of the certificate.
        ///
        /// # Parameters
        ///
        /// - `not_after`: The ending time of the certificate's validity.
        pub fn not_after(
            self,
            not_after: OffsetDateTime,
        ) -> SelfSignedIdentityBuilder<states::ReadyToBuild> {
            SelfSignedIdentityBuilder(states::ReadyToBuild {
                sans: self.0.sans,
                not_before: self.0.not_before,
                not_after,
            })
        }

        /// Sets the `not_after` time of the certificate to an offset from the `not_before` time.
        ///
        /// # Parameters
        ///
        /// - `offset`: A time duration that specifies how far `not_after` should be from `not_before`.
        ///
        /// # Example
        ///
        /// ```
        /// use wtransport::tls::self_signed::time::OffsetDateTime;
        /// use wtransport::tls::self_signed::SelfSignedIdentityBuilder;
        ///
        /// let builder = SelfSignedIdentityBuilder::new()
        ///     .subject_alt_names(&["localhost"])
        ///     .not_before(OffsetDateTime::now_utc())
        ///     .offset_from_not_before(time::Duration::days(7)); // now + 7 days
        /// ```
        pub fn offset_from_not_before(
            self,
            offset: time::Duration,
        ) -> SelfSignedIdentityBuilder<states::ReadyToBuild> {
            let not_after = self.0.not_before + offset;
            self.not_after(not_after)
        }

        /// Sets the certificate's validity to a specified number of days from `not_before`.
        ///
        /// # Parameters
        ///
        /// - `days`: The number of days for which the certificate should be valid.
        ///
        /// # Example
        ///
        /// ```
        /// use wtransport::tls::self_signed::SelfSignedIdentityBuilder;
        ///
        /// let builder = SelfSignedIdentityBuilder::new()
        ///     .subject_alt_names(&["localhost"])
        ///     .from_now_utc()
        ///     .validity_days(14);
        /// ```
        pub fn validity_days(self, days: u32) -> SelfSignedIdentityBuilder<states::ReadyToBuild> {
            self.offset_from_not_before(time::Duration::days(days as i64))
        }
    }

    impl SelfSignedIdentityBuilder<states::ReadyToBuild> {
        /// Generates a self-signed certificate and private key for new identity.
        ///
        /// # Returns
        ///
        /// Returns an [`Identity`] containing the certificate and private key,
        /// or an error if the SANs are invalid (they are not valid *ASN.1* strings).
        ///
        /// # Specifications
        ///
        /// The certificate will be conforms to the following specifications:
        ///
        /// - The certificate is an *X.509v3* certificate as defined in *RFC5280*.
        /// - The key used in the Subject Public Key field uses `ECDSA P-256` algorithm.
        ///
        /// # Example
        ///
        /// ```
        /// use wtransport::tls::self_signed::SelfSignedIdentityBuilder;
        ///
        /// let identity = SelfSignedIdentityBuilder::new()
        ///     .subject_alt_names(&["localhost", "127.0.0.1"])
        ///     .from_now_utc()
        ///     .validity_days(7)
        ///     .build()
        ///     .unwrap();
        /// ```
        pub fn build(self) -> Result<Identity, InvalidSan> {
            let mut dname = DistinguishedName::new();
            dname.push(DnType::CommonName, "wtransport self-signed");

            let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
                .expect("algorithm for key pair is supported");

            let mut cert_params = CertificateParams::new(self.0.sans).map_err(|_| InvalidSan)?;
            cert_params.distinguished_name = dname;
            cert_params.not_before = self.0.not_before;
            cert_params.not_after = self.0.not_after;
            let cert = cert_params
                .self_signed(&key_pair)
                .expect("inner params are valid");

            Ok(Identity::new_unchecked(
                CertificateChain::single(Certificate(cert.der().clone())),
                PrivateKey::from_der_pkcs8(key_pair.serialize_der()),
            ))
        }
    }

    impl Default for SelfSignedIdentityBuilder<states::WantsSans> {
        fn default() -> Self {
            Self::new()
        }
    }

    /// State-types for [`SelfSignedIdentityBuilder`] builder.
    pub mod states {
        use super::*;

        /// Initial state, requiring subject alternative names (SANs).
        pub struct WantsSans {}

        /// State after SANs have been set, requiring a validity period.
        pub struct WantsValidityPeriod {
            pub(super) sans: Vec<String>,
        }

        /// State after `not_before` is set, requiring `not_after` to be specified.
        pub struct WantsNotAfter {
            pub(super) sans: Vec<String>,
            pub(super) not_before: OffsetDateTime,
        }

        /// Final state where all data is ready and the certificate can be built.
        pub struct ReadyToBuild {
            pub(super) sans: Vec<String>,
            pub(super) not_before: OffsetDateTime,
            pub(super) not_after: OffsetDateTime,
        }
    }

    pub use time;
}

pub use rustls;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_pem_label_matches_key_encoding() {
        use rustls_pki_types::PrivatePkcs1KeyDer;
        use rustls_pki_types::PrivateSec1KeyDer;

        let der = b"not-a-real-key".to_vec();
        let keys = [
            (
                "PRIVATE KEY",
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.clone())),
            ),
            (
                "RSA PRIVATE KEY",
                PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der.clone())),
            ),
            (
                "EC PRIVATE KEY",
                PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der.clone())),
            ),
        ];

        for (label, key_der) in keys {
            let pem = PrivateKey(key_der.clone_key()).to_secret_pem();

            assert!(
                pem.starts_with(&format!("-----BEGIN {label}-----")),
                "{pem}"
            );
            assert_eq!(
                PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap(),
                key_der
            );
        }
    }

    #[test]
    fn unparseable_peer_certificate_has_no_serial() {
        let certificate =
            Certificate::from_rustls_pki(CertificateDer::from(b"not-a-certificate".to_vec()));

        assert_eq!(certificate.serial(), None);
        assert_eq!(format!("{certificate:?}"), "Certificate { serial: None }");

        let chain = CertificateChain::single(certificate);
        assert!(format!("{chain:?}").contains("serial: None"));
    }

    #[cfg(feature = "self-signed")]
    #[test]
    fn parseable_certificate_has_serial() {
        let identity = Identity::self_signed(["localhost"]).unwrap();
        let certificate = &identity.certificate_chain().as_slice()[0];

        let serial = certificate.serial().unwrap();
        assert!(!serial.is_empty());
        assert!(format!("{certificate:?}").contains(&serial));
    }

    #[test]
    fn invalid_certificate() {
        assert!(matches!(
            Certificate::from_der(b"invalid-certificate".to_vec()),
            Err(InvalidCertificate(_))
        ));
    }

    #[test]
    fn idempotence_digest() {
        let digest = Sha256Digest::new([
            97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114,
            115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 64,
        ]);

        let d = Sha256Digest::from_str_fmt(
            digest.fmt(Sha256DigestFmt::BytesArray),
            Sha256DigestFmt::BytesArray,
        )
        .unwrap();

        assert_eq!(d, digest);

        let d = Sha256Digest::from_str_fmt(
            digest.fmt(Sha256DigestFmt::DottedHex),
            Sha256DigestFmt::DottedHex,
        )
        .unwrap();

        assert_eq!(d, digest);
    }

    #[test]
    fn digest_from_str() {
        assert!(matches!(
            "invalid".parse::<Sha256Digest>(),
            Err(InvalidDigest)
        ));

        assert!(matches!(
        "[97, 98, 99, 100, 101, 102, 103, 104, 105, 106, \
         107, 108, 109, 110, 111, 112, 113, 114, 115, 116, \
         117, 118, 119, 120, 121, 122, 123, 124, 125, 126, \
         127, 64]"
            .parse::<Sha256Digest>(),

        Ok(digest) if digest == Sha256Digest::new([
            97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113,
            114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 64
        ])));

        assert!(matches!(
            "61:62:63:64:65:66:67:68:69:6a:6b:6c:6d:6e:6f:70: \
          71:72:73:74:75:76:77:78:79:7a:7b:7c:7d:7e:7f:40"
                .parse::<Sha256Digest>(),

        Ok(digest) if digest == Sha256Digest::new([
            97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113,
            114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 64
        ])));
    }

    /// A path under the system temporary directory that no other test uses. The file is
    /// removed when this is dropped.
    struct TempPath(std::path::PathBuf);

    impl TempPath {
        fn new(name: &str) -> Self {
            use std::sync::atomic::AtomicUsize;
            use std::sync::atomic::Ordering;

            static NEXT: AtomicUsize = AtomicUsize::new(0);

            let path = std::env::temp_dir().join(format!(
                "wtransport-tls-{}-{}-{}-{name}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            let _ = std::fs::remove_file(&path);
            Self(path)
        }
    }

    impl Drop for TempPath {
        fn drop(&mut self) {
            match std::fs::symlink_metadata(&self.0) {
                Ok(metadata) if metadata.is_dir() => {
                    let _ = std::fs::remove_dir_all(&self.0);
                }
                _ => {
                    let _ = std::fs::remove_file(&self.0);
                }
            }
        }
    }

    #[cfg(feature = "self-signed")]
    mod key_exchange {
        use super::*;
        use rustls::crypto::aws_lc_rs::kx_group;
        use rustls::crypto::SupportedKxGroup;
        use rustls::quic::Connection;
        use rustls::quic::KeyChange;
        use rustls::quic::Space;
        use rustls::sign::SingleCertAndKey;
        use rustls::HandshakeKind;
        use rustls::NamedGroup;

        fn identity() -> Identity {
            Identity::self_signed(["localhost"]).unwrap()
        }

        fn roots(identity: &Identity) -> Arc<RootCertStore> {
            let mut roots = RootCertStore::empty();
            roots
                .add(CertificateDer::from(
                    identity.certificate_chain().as_slice()[0].der().to_vec(),
                ))
                .unwrap();
            Arc::new(roots)
        }

        fn provider_with(kx_groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
            Arc::new(CryptoProvider {
                kx_groups: kx_groups.to_vec(),
                ..default_crypto_provider()
            })
        }

        fn server_with(identity: &Identity, provider: Arc<CryptoProvider>) -> rustls::ServerConfig {
            let certified_key = identity.certified_key(&provider).unwrap();
            let mut config = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified_key)));
            config.alpn_protocols = vec![WEBTRANSPORT_ALPN.to_vec()];
            config
        }

        fn client_with(identity: &Identity, provider: Arc<CryptoProvider>) -> rustls::ClientConfig {
            let mut config = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots(identity))
                .with_no_client_auth();
            config.alpn_protocols = vec![WEBTRANSPORT_ALPN.to_vec()];
            config
        }

        /// One end of an in-memory QUIC handshake and the packet number space its next
        /// handshake messages belong to.
        struct Peer {
            connection: Connection,
            space: Space,
        }

        impl Peer {
            fn new(connection: impl Into<Connection>) -> Self {
                Self {
                    connection: connection.into(),
                    space: Space::Initial,
                }
            }
        }

        /// Passes every handshake message `from` has to send to `to`, one packet number
        /// space at a time, as QUIC would.
        fn deliver(from: &mut Peer, to: &mut Peer) {
            loop {
                let mut messages = Vec::new();
                let key_change = from.connection.write_hs(&mut messages);
                if !messages.is_empty() {
                    to.connection
                        .read_hs_in_space(&messages, from.space)
                        .unwrap();
                }
                match key_change {
                    Some(KeyChange::Handshake { .. }) => from.space = Space::Handshake,
                    Some(KeyChange::OneRtt { .. }) => from.space = Space::ApplicationData,
                    None if messages.is_empty() => break,
                    None => {}
                }
            }
        }

        /// Runs a QUIC handshake in memory and returns the group each side negotiated and
        /// the kind of handshake the server saw.
        fn handshake(
            client: rustls::ClientConfig,
            server: rustls::ServerConfig,
        ) -> (NamedGroup, NamedGroup, HandshakeKind) {
            let mut client = Peer::new(
                rustls::quic::ClientConnection::new(
                    Arc::new(client),
                    rustls::quic::Version::V1,
                    "localhost".try_into().unwrap(),
                    b"client transport parameters".to_vec(),
                )
                .unwrap(),
            );
            let mut server = Peer::new(
                rustls::quic::ServerConnection::new(
                    Arc::new(server),
                    rustls::quic::Version::V1,
                    b"server transport parameters".to_vec(),
                )
                .unwrap(),
            );

            for _ in 0..4 {
                deliver(&mut client, &mut server);
                deliver(&mut server, &mut client);
            }
            let (client, server) = (client.connection, server.connection);
            assert!(!client.is_handshaking() && !server.is_handshaking());

            (
                client.negotiated_key_exchange_group().unwrap().name(),
                server.negotiated_key_exchange_group().unwrap().name(),
                server.handshake_kind().unwrap(),
            )
        }

        #[test]
        fn crate_configurations_prefer_hybrid_post_quantum_group() {
            let identity = identity();
            let server = server::build_default_tls_config(identity.clone_identity()).unwrap();
            let client = client::build_default_tls_config(roots(&identity), None);

            for provider in [server.crypto_provider(), client.crypto_provider()] {
                assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
            }
        }

        #[test]
        fn crate_client_and_server_agree_on_hybrid_post_quantum_group() {
            let identity = identity();
            let server = server::build_default_tls_config(identity.clone_identity()).unwrap();
            let client = client::build_default_tls_config(roots(&identity), None);

            assert_eq!(
                handshake(client, server),
                (
                    NamedGroup::X25519MLKEM768,
                    NamedGroup::X25519MLKEM768,
                    HandshakeKind::Full
                )
            );
        }

        /// The first classical group of the crate's configurations, and the handshake the
        /// crate's client has with a server that supports only that group. The client sends
        /// the X25519 half of its hybrid share on its own as well, so such a server answers
        /// at once; FIPS builds have no X25519, so the server must ask for a P-256 share.
        fn classical() -> (&'static dyn SupportedKxGroup, HandshakeKind) {
            if cfg!(feature = "aws-lc-rs-fips") {
                (
                    kx_group::SECP256R1,
                    HandshakeKind::FullWithHelloRetryRequest,
                )
            } else {
                (kx_group::X25519, HandshakeKind::Full)
            }
        }

        #[test]
        fn crate_server_accepts_client_without_post_quantum_group() {
            let (group, _) = classical();
            let identity = identity();
            let server = server::build_default_tls_config(identity.clone_identity()).unwrap();
            let client = client_with(&identity, provider_with(&[group]));

            assert_eq!(
                handshake(client, server),
                (group.name(), group.name(), HandshakeKind::Full)
            );
        }

        #[test]
        fn crate_client_reaches_server_without_post_quantum_group() {
            let (group, kind) = classical();
            let identity = identity();
            let server = server_with(&identity, provider_with(&[group]));
            let client = client::build_default_tls_config(roots(&identity), None);

            assert_eq!(
                handshake(client, server),
                (group.name(), group.name(), kind)
            );
        }
    }

    #[cfg(feature = "self-signed")]
    mod identity {
        use super::*;
        use crate::config::ServerConfig;
        use std::net::SocketAddr;

        /// The certificate chain of one self-signed identity with the private key of another.
        fn mismatched() -> (CertificateChain, PrivateKey) {
            let first = Identity::self_signed(["localhost"]).unwrap();
            let second = Identity::self_signed(["localhost"]).unwrap();
            (
                first.certificate_chain().clone(),
                second.private_key().clone_key(),
            )
        }

        /// Stores `certificate_chain` and `private_key` into PEM files and loads them back
        /// with [`Identity::load_pemfiles`].
        async fn store_and_load(
            certificate_chain: &CertificateChain,
            private_key: &PrivateKey,
        ) -> Result<Identity, PemLoadError> {
            let cert_file = TempPath::new("identity-cert.pem");
            let key_file = TempPath::new("identity-key.pem");
            certificate_chain.store_pemfile(&cert_file.0).await.unwrap();
            private_key.store_secret_pemfile(&key_file.0).await.unwrap();

            Identity::load_pemfiles(&cert_file.0, &key_file.0).await
        }

        #[test]
        fn mismatched_key_is_refused() {
            let (certificate_chain, private_key) = mismatched();

            assert!(matches!(
                Identity::new(certificate_chain, private_key),
                Err(InvalidIdentity::KeyMismatch)
            ));
        }

        #[test]
        fn empty_chain_is_refused() {
            let identity = Identity::self_signed(["localhost"]).unwrap();

            assert!(matches!(
                Identity::new(
                    CertificateChain::new(Vec::new()),
                    identity.private_key.clone_key()
                ),
                Err(InvalidIdentity::EmptyChain)
            ));
        }

        #[test]
        fn key_the_provider_cannot_load_is_refused() {
            let identity = Identity::self_signed(["localhost"]).unwrap();

            assert!(matches!(
                Identity::new(
                    identity.certificate_chain.clone(),
                    PrivateKey::from_der_pkcs8(b"not-a-real-key".to_vec()),
                ),
                Err(InvalidIdentity::InvalidPrivateKey(_))
            ));
        }

        #[test]
        fn unparseable_end_entity_certificate_is_refused() {
            let identity = Identity::self_signed(["localhost"]).unwrap();
            let certificate =
                Certificate::from_rustls_pki(CertificateDer::from(b"not-a-certificate".to_vec()));

            assert!(matches!(
                Identity::new(
                    CertificateChain::single(certificate),
                    identity.private_key.clone_key(),
                ),
                Err(InvalidIdentity::InvalidEndEntityCertificate(_))
            ));
        }

        #[test]
        fn matching_pair_builds_a_server_config() {
            let generated = Identity::self_signed(["localhost"]).unwrap();
            let identity = Identity::new(
                generated.certificate_chain.clone(),
                generated.private_key.clone_key(),
            )
            .unwrap();

            let _config = ServerConfig::builder()
                .with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)))
                .with_identity(identity)
                .unwrap()
                .build();
        }

        #[test]
        fn server_config_from_invalid_identity_is_an_error() {
            let (certificate_chain, private_key) = mismatched();
            let invalid =
                || Identity::new_unchecked(certificate_chain.clone(), private_key.clone_key());
            let builder =
                || ServerConfig::builder().with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)));

            assert!(matches!(
                server::build_default_tls_config(invalid()),
                Err(InvalidIdentity::KeyMismatch)
            ));
            assert!(matches!(
                builder().with_identity(invalid()),
                Err(InvalidIdentity::KeyMismatch)
            ));
            #[cfg(feature = "quinn")]
            assert!(matches!(
                builder().with_custom_transport(invalid(), quinn::TransportConfig::default()),
                Err(InvalidIdentity::KeyMismatch)
            ));

            let empty = Identity::new_unchecked(CertificateChain::new(Vec::new()), private_key);
            assert!(matches!(
                builder().with_identity(empty),
                Err(InvalidIdentity::EmptyChain)
            ));
        }

        #[tokio::test]
        async fn load_pemfiles_refuses_mismatched_key() {
            let (certificate_chain, private_key) = mismatched();

            assert!(matches!(
                store_and_load(&certificate_chain, &private_key).await,
                Err(PemLoadError::InvalidIdentity(InvalidIdentity::KeyMismatch))
            ));
        }

        #[tokio::test]
        async fn load_pemfiles_refuses_file_without_certificate() {
            let identity = Identity::self_signed(["localhost"]).unwrap();

            assert!(matches!(
                store_and_load(&CertificateChain::new(Vec::new()), identity.private_key()).await,
                Err(PemLoadError::InvalidIdentity(InvalidIdentity::EmptyChain))
            ));
        }

        #[tokio::test]
        async fn load_pemfiles_takes_matching_pair() {
            let identity = Identity::self_signed(["localhost"]).unwrap();

            let loaded = store_and_load(identity.certificate_chain(), identity.private_key())
                .await
                .unwrap();

            assert_eq!(
                loaded.certificate_chain().as_slice()[0].der(),
                identity.certificate_chain().as_slice()[0].der()
            );
            assert_eq!(
                loaded.private_key().secret_der(),
                identity.private_key().secret_der()
            );
        }
    }

    /// [`build_native_cert_store`] reads `SSL_CERT_FILE` and `SSL_CERT_DIR`. Setting them in
    /// this process would race with every other test that reads the environment, so each
    /// case runs [`probe`](native_cert_store::probe) in a child process of this test binary,
    /// given the case's variables.
    #[cfg(feature = "self-signed")]
    mod native_cert_store {
        use super::*;
        use std::ffi::OsStr;
        use std::ffi::OsString;

        const PROBE: &str = "tls::tests::native_cert_store::probe";
        const PROBE_MARKER: &str = "WTRANSPORT_TEST_NATIVE_CERT_STORE_PROBE";
        const REPORT_PREFIX: &str = "native-cert-store-probe: ";
        const FILE_VAR: &str = "SSL_CERT_FILE";
        const DIR_VAR: &str = "SSL_CERT_DIR";
        const PROBE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

        /// What [`probe`] saw in the child process.
        #[derive(Debug)]
        struct Report {
            roots: usize,
            environment_changed: bool,
            /// The events of level warning or above logged while building the store.
            warnings: Vec<String>,
        }

        impl Report {
            /// Whether a warning holds every one of `parts`.
            fn warns(&self, parts: &[&str]) -> bool {
                self.warnings
                    .iter()
                    .any(|warning| parts.iter().all(|part| warning.contains(part)))
            }
        }

        /// Runs [`probe`] in a child process whose `SSL_CERT_FILE` and `SSL_CERT_DIR` are
        /// `file` and `dir`, or unset for `None`.
        fn run_probe(file: Option<&OsStr>, dir: Option<&OsStr>) -> Report {
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args([PROBE, "--exact", "--ignored", "--nocapture"])
                .env(PROBE_MARKER, "1")
                .env_remove(FILE_VAR)
                .env_remove(DIR_VAR);
            if let Some(file) = file {
                command.env(FILE_VAR, file);
            }
            if let Some(dir) = dir {
                command.env(DIR_VAR, dir);
            }

            let output = command.output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{stdout}\n{stderr}");

            let lines = stdout
                .lines()
                .filter_map(|line| line.strip_prefix(REPORT_PREFIX))
                .collect::<Vec<_>>();
            let value = |key: &str| {
                lines
                    .iter()
                    .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
                    .unwrap_or_else(|| panic!("the probe did not report {key}:\n{stdout}"))
            };

            Report {
                roots: value("roots").parse().unwrap(),
                environment_changed: value("environment-changed").parse().unwrap(),
                warnings: lines
                    .iter()
                    .filter_map(|line| line.strip_prefix("warning="))
                    .map(str::to_owned)
                    .collect(),
            }
        }

        /// A writer that keeps what is written to it.
        #[derive(Clone, Default)]
        struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

        impl std::io::Write for Captured {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        /// Builds the native certificate store with the environment the parent test set, and
        /// prints what it saw for [`run_probe`].
        #[test]
        #[ignore = "run in a child process by the other tests of this module"]
        fn probe() {
            use std::sync::atomic::AtomicBool;
            use std::sync::atomic::Ordering;

            if std::env::var_os(PROBE_MARKER).is_none() {
                return;
            }

            fn variables() -> [Option<OsString>; 2] {
                [std::env::var_os(FILE_VAR), std::env::var_os(DIR_VAR)]
            }

            fn environment() -> Vec<(OsString, OsString)> {
                let mut variables = std::env::vars_os().collect::<Vec<_>>();
                variables.sort();
                variables
            }

            let before = environment();
            let watched = variables();

            // Catches a change that is undone before the call returns.
            let done = Arc::new(AtomicBool::new(false));
            let watcher = std::thread::spawn({
                let done = done.clone();
                let watched = watched.clone();
                move || {
                    let mut changed = false;
                    while !done.load(Ordering::Relaxed) {
                        changed |= variables() != watched;
                    }
                    changed
                }
            });

            let log = Captured::default();
            let subscriber = tracing_subscriber::fmt()
                .with_writer({
                    let log = log.clone();
                    move || log.clone()
                })
                .with_max_level(tracing::Level::WARN)
                .with_ansi(false)
                .without_time()
                .with_target(false)
                .finish();

            let print_warnings = || {
                for warning in String::from_utf8_lossy(&log.0.lock().unwrap()).lines() {
                    println!("{REPORT_PREFIX}warning={}", warning.trim());
                }
            };

            // A call that hangs fails the parent test rather than stalling it: the process
            // exits once the deadline passes, whatever the thread building the store is doing.
            let (sender, receiver) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let store = tracing::subscriber::with_default(subscriber, build_native_cert_store);
                let _ = sender.send(store.len());
            });
            let Ok(roots) = receiver.recv_timeout(PROBE_DEADLINE) else {
                println!("{REPORT_PREFIX}timed-out after {PROBE_DEADLINE:?}");
                print_warnings();
                std::process::exit(1);
            };

            done.store(true, Ordering::Relaxed);
            let changed_during = watcher.join().unwrap();
            let changed = changed_during || environment() != before;

            println!("{REPORT_PREFIX}roots={roots}");
            println!("{REPORT_PREFIX}environment-changed={changed}");
            print_warnings();
        }

        /// Writes a self-signed certificate in PEM format to `path`.
        fn write_certificate(path: &Path) {
            let identity = Identity::self_signed(["localhost"]).unwrap();
            std::fs::write(path, identity.certificate_chain().as_slice()[0].to_pem()).unwrap();
        }

        #[test]
        fn certificate_file_replaces_the_platform_store() {
            let directory = temp_dir("native-file");
            let file = directory.0.join("roots.pem");
            write_certificate(&file);

            let report = run_probe(Some(file.as_os_str()), None);

            assert_eq!(report.roots, 1, "{report:?}");
            assert!(!report.environment_changed, "{report:?}");
            assert!(report.warnings.is_empty(), "{report:?}");
        }

        #[test]
        fn certificate_directory_replaces_the_platform_store() {
            let directory = temp_dir("native-dir");
            // The name `openssl rehash` gives a certificate.
            write_certificate(&directory.0.join("01234567.0"));

            let report = run_probe(None, Some(directory.0.as_os_str()));

            assert_eq!(report.roots, 1, "{report:?}");
            assert!(!report.environment_changed, "{report:?}");
        }

        #[test]
        fn certificate_file_and_directory_are_both_read() {
            let directory = temp_dir("native-both");
            let file = directory.0.join("roots.pem");
            write_certificate(&file);
            let certificates = directory.0.join("certificates");
            std::fs::create_dir(&certificates).unwrap();
            write_certificate(&certificates.join("01234567.0"));

            let report = run_probe(Some(file.as_os_str()), Some(certificates.as_os_str()));

            assert_eq!(report.roots, 2, "{report:?}");
            assert!(!report.environment_changed, "{report:?}");
        }

        #[test]
        fn missing_certificate_file_is_reported() {
            let directory = temp_dir("native-missing-file");
            let file = directory.0.join("missing.pem");

            let report = run_probe(Some(file.as_os_str()), None);

            assert_eq!(report.roots, 0, "{report:?}");
            let path = file.display().to_string();
            assert!(report.warns(&[&path, "No such file"]), "{report:?}");
            assert!(
                report.warns(&["no root certificate", "SSL_CERT_FILE", &path]),
                "{report:?}"
            );
        }

        #[test]
        fn certificate_file_without_certificate_is_reported() {
            let directory = temp_dir("native-empty-file");
            let file = directory.0.join("roots.pem");
            std::fs::write(&file, "not a certificate\n").unwrap();

            let report = run_probe(Some(file.as_os_str()), None);

            assert_eq!(report.roots, 0, "{report:?}");
            assert!(
                report.warns(&[
                    "no root certificate",
                    "SSL_CERT_FILE",
                    &file.display().to_string()
                ]),
                "{report:?}"
            );
        }

        #[test]
        fn empty_certificate_file_variable_is_reported() {
            let report = run_probe(Some(OsStr::new("")), None);

            assert_eq!(report.roots, 0, "{report:?}");
            assert!(
                report.warns(&["no root certificate", "SSL_CERT_FILE=\"\""]),
                "{report:?}"
            );
        }

        #[test]
        fn missing_certificate_directory_is_reported() {
            let directory = temp_dir("native-missing-dir");
            let missing = directory.0.join("missing");

            let report = run_probe(None, Some(missing.as_os_str()));

            assert_eq!(report.roots, 0, "{report:?}");
            let path = missing.display().to_string();
            assert!(report.warns(&[&path, "No such file"]), "{report:?}");
            assert!(
                report.warns(&["no root certificate", "SSL_CERT_DIR", &path]),
                "{report:?}"
            );
        }

        #[test]
        fn errors_are_reported_even_when_roots_are_loaded() {
            let directory = temp_dir("native-partial");
            let file = directory.0.join("roots.pem");
            write_certificate(&file);
            let missing = directory.0.join("missing");

            let report = run_probe(Some(file.as_os_str()), Some(missing.as_os_str()));

            assert_eq!(report.roots, 1, "{report:?}");
            assert!(
                report.warns(&[&missing.display().to_string(), "No such file"]),
                "{report:?}"
            );
            assert!(!report.warns(&["no root certificate"]), "{report:?}");
        }

        #[cfg(unix)]
        #[test]
        fn certificate_file_naming_a_fifo_is_not_read() {
            let directory = temp_dir("native-fifo");
            let fifo = directory.0.join("roots.pem");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap();
            assert!(status.success());

            // Nothing ever opens the FIFO for writing, so opening it to read would block.
            let report = run_probe(Some(fifo.as_os_str()), None);

            assert_eq!(report.roots, 0, "{report:?}");
            let path = fifo.display().to_string();
            assert!(
                report.warns(&["SSL_CERT_FILE", &path, "not a regular file"]),
                "{report:?}"
            );
            assert!(
                report.warns(&["no root certificate", "SSL_CERT_FILE", &path]),
                "{report:?}"
            );
        }

        #[cfg(unix)]
        #[test]
        fn certificate_file_naming_a_device_is_not_read() {
            let report = run_probe(Some(OsStr::new("/dev/null")), None);

            assert_eq!(report.roots, 0, "{report:?}");
            assert!(
                report.warns(&["SSL_CERT_FILE", "/dev/null", "not a regular file"]),
                "{report:?}"
            );
        }

        /// Writes a file of `len` bytes to `path`: a certificate at its start and another
        /// that ends at its end, with zero bytes and no line break between them.
        fn write_certificates_apart(path: &Path, len: u64) {
            use std::io::Seek;
            use std::io::Write;

            let first = Identity::self_signed(["localhost"]).unwrap();
            let last = Identity::self_signed(["localhost"]).unwrap();
            let last = format!("\n{}", last.certificate_chain().as_slice()[0].to_pem());

            let mut file = std::fs::File::create(path).unwrap();
            file.write_all(first.certificate_chain().as_slice()[0].to_pem().as_bytes())
                .unwrap();
            file.set_len(len - last.len() as u64).unwrap();
            file.seek(std::io::SeekFrom::End(0)).unwrap();
            file.write_all(last.as_bytes()).unwrap();
            assert_eq!(file.metadata().unwrap().len(), len);
        }

        #[test]
        fn certificate_file_is_read_up_to_the_limit() {
            let directory = temp_dir("native-large-file");
            let file = directory.0.join("roots.pem");
            write_certificates_apart(&file, CERT_FILE_MAX_LEN + 4096);

            let report = run_probe(Some(file.as_os_str()), None);

            assert_eq!(report.roots, 1, "{report:?}");
            assert!(
                report.warns(&["SSL_CERT_FILE", &file.display().to_string(), "16 MiB"]),
                "{report:?}"
            );
        }

        #[test]
        fn certificate_file_at_the_limit_is_read_whole() {
            let directory = temp_dir("native-limit-file");
            let file = directory.0.join("roots.pem");
            write_certificates_apart(&file, CERT_FILE_MAX_LEN);

            let report = run_probe(Some(file.as_os_str()), None);

            assert_eq!(report.roots, 2, "{report:?}");
            assert!(report.warnings.is_empty(), "{report:?}");
        }

        #[test]
        fn pem_error_in_certificate_file_names_the_file() {
            let directory = temp_dir("native-bad-pem");
            let file = directory.0.join("roots.pem");
            std::fs::write(
                &file,
                "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
            )
            .unwrap();

            let report = run_probe(Some(file.as_os_str()), None);

            assert_eq!(report.roots, 0, "{report:?}");
            assert!(
                report.warns(&["SSL_CERT_FILE", &file.display().to_string(), "base64"]),
                "{report:?}"
            );
        }

        /// PEM certificate sections whose bodies are valid base64 but not certificates. They
        /// differ, so that they are not taken for copies of one certificate.
        const UNPARSABLE_CERTIFICATES: [&str; 2] = [
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nAAEC\n-----END CERTIFICATE-----\n",
        ];

        #[test]
        fn certificate_file_of_unparsable_certificates_is_reported() {
            let directory = temp_dir("native-unparsable");
            let file = directory.0.join("roots.pem");
            std::fs::write(&file, UNPARSABLE_CERTIFICATES.concat()).unwrap();

            let report = run_probe(Some(file.as_os_str()), None);

            assert_eq!(report.roots, 0, "{report:?}");
            assert!(
                report.warns(&[
                    "no root certificate",
                    &file.display().to_string(),
                    "none of the 2 certificates found",
                    "can be parsed"
                ]),
                "{report:?}"
            );
        }

        #[test]
        fn unparsable_certificates_beside_parsable_ones_are_reported() {
            let directory = temp_dir("native-partly-unparsable");
            let file = directory.0.join("roots.pem");
            let identity = Identity::self_signed(["localhost"]).unwrap();
            let certificate = identity.certificate_chain().as_slice()[0].to_pem();
            std::fs::write(&file, certificate + UNPARSABLE_CERTIFICATES[0]).unwrap();

            let report = run_probe(Some(file.as_os_str()), None);

            assert_eq!(report.roots, 1, "{report:?}");
            assert!(
                report.warns(&[
                    "1 of the 2 certificates found",
                    &file.display().to_string(),
                    "cannot be parsed"
                ]),
                "{report:?}"
            );
        }

        #[test]
        fn identical_errors_are_reported_once_with_their_count() {
            let directory = temp_dir("native-repeated-errors");
            let file = directory.0.join("01234567.0");
            std::fs::write(
                &file,
                "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n".repeat(5),
            )
            .unwrap();

            let report = run_probe(None, Some(directory.0.as_os_str()));

            assert_eq!(report.roots, 0, "{report:?}");
            let errors = report
                .warnings
                .iter()
                .filter(|warning| warning.contains("base64"))
                .collect::<Vec<_>>();
            assert_eq!(errors.len(), 1, "{report:?}");
            assert!(errors[0].contains("(5 times)"), "{report:?}");
            assert!(errors[0].contains("SSL_CERT_DIR"), "{report:?}");
            assert!(
                errors[0].contains(&file.display().to_string()),
                "{report:?}"
            );
        }

        #[test]
        fn certificate_directory_entries_are_read_as_the_file_is() {
            let directory = temp_dir("native-dir-entries");
            write_certificate(&directory.0.join("a.pem"));
            write_certificate(&directory.0.join("b.pem"));
            // Not searched: its certificate would be a third.
            let subdirectory = directory.0.join("c");
            std::fs::create_dir(&subdirectory).unwrap();
            write_certificate(&subdirectory.join("d.pem"));
            // Sparse, so that the test stays fast. A certificate past the limit would be a
            // third too.
            let long = directory.0.join("e.pem");
            {
                use std::io::Seek;
                use std::io::Write;

                let identity = Identity::self_signed(["localhost"]).unwrap();
                let mut file = std::fs::File::create(&long).unwrap();
                file.set_len(CERT_FILE_MAX_LEN).unwrap();
                file.seek(std::io::SeekFrom::End(0)).unwrap();
                file.write_all(
                    format!("\n{}", identity.certificate_chain().as_slice()[0].to_pem()).as_bytes(),
                )
                .unwrap();
            }

            let mut expected = vec![(long.display().to_string(), "16 MiB")];

            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(directory.0.join("a.pem"), directory.0.join("f.pem"))
                    .unwrap();
                std::os::unix::fs::symlink(
                    directory.0.join("missing.pem"),
                    directory.0.join("g.pem"),
                )
                .unwrap();
                // Nothing ever opens it for writing, so opening it to read would block.
                let fifo = directory.0.join("h.pem");
                let status = std::process::Command::new("mkfifo")
                    .arg(&fifo)
                    .status()
                    .unwrap();
                assert!(status.success());
                expected.push((fifo.display().to_string(), "not a regular file"));
                // Read once, under the name met first, so it is warned about once.
                std::os::unix::fs::symlink(&long, directory.0.join("i.pem")).unwrap();
            }

            let report = run_probe(None, Some(directory.0.as_os_str()));

            assert_eq!(report.roots, 2, "{report:?}");
            assert!(!report.environment_changed, "{report:?}");
            for (path, reason) in &expected {
                assert!(
                    report.warns(&["SSL_CERT_DIR", path, reason]),
                    "{path}: {report:?}"
                );
            }
            assert_eq!(report.warnings.len(), expected.len(), "{report:?}");
        }
    }

    /// Creates a directory of its own under the system temporary directory.
    #[cfg(any(unix, feature = "self-signed"))]
    fn temp_dir(name: &str) -> TempPath {
        let directory = TempPath::new(name);
        std::fs::create_dir(&directory.0).unwrap();
        directory
    }

    #[cfg(unix)]
    fn entries(directory: &Path) -> Vec<String> {
        let mut names = std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        names.sort();
        names
    }

    #[cfg(unix)]
    fn file_mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;

        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn names_up_to_the_file_name_limit_are_stored() {
        let directory = temp_dir("long-names");
        let key = PrivateKey::from_der_pkcs8(b"not-a-real-key".to_vec());
        let certificate = Certificate::from_rustls_pki(CertificateDer::from(vec![1; 600]));
        let chain = CertificateChain::single(certificate);

        let mut names = Vec::new();
        // A three-byte character, so that cutting the name at a byte count can split one.
        for stem in ["k".repeat(251), "€".repeat(83)] {
            let key_name = format!("{stem}.key");
            let chain_name = format!("{stem}.crt");
            assert!(key_name.len() <= 255 && chain_name.len() <= 255);

            key.store_secret_pemfile(directory.0.join(&key_name))
                .await
                .unwrap();
            chain
                .store_pemfile(directory.0.join(&chain_name))
                .await
                .unwrap();

            assert_eq!(
                std::fs::read_to_string(directory.0.join(&key_name)).unwrap(),
                key.to_secret_pem()
            );
            assert_eq!(
                std::fs::read_to_string(directory.0.join(&chain_name)).unwrap(),
                chain.as_slice()[0].to_pem()
            );
            names.extend([key_name, chain_name]);
        }

        names.sort();
        assert_eq!(entries(&directory.0), names);
    }

    /// What a stored file takes from the file it replaces. The umask is the same for every
    /// thread of a process, so the cases that depend on it run
    /// [`probe`](replaced_file_attributes::probe) in a child process of this test binary,
    /// which sets the umask of the case before it stores anything.
    #[cfg(unix)]
    mod replaced_file_attributes {
        use super::*;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::fs::PermissionsExt;

        const PROBE: &str = "tls::tests::replaced_file_attributes::probe";
        /// Set to the umask of the child process, in octal.
        const PROBE_UMASK: &str = "WTRANSPORT_TEST_REPLACED_FILE_PROBE_UMASK";
        const PROBE_DONE: &str = "replaced-file-probe: done";

        /// Runs [`probe`] in a child process whose umask is `umask`.
        ///
        /// The test binary is started directly, not through a shell: on macOS a shell from
        /// `/bin` drops the `DYLD_` variables that let the binary find the libraries cargo
        /// built, such as those of the `fips` feature.
        fn run_probe(umask: u32) {
            let umask = format!("{umask:03o}");
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([PROBE, "--exact", "--ignored", "--nocapture"])
                .env(PROBE_UMASK, &umask)
                .output()
                .unwrap();

            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{stdout}\n{stderr}");
            assert!(stdout.contains(PROBE_DONE), "{stdout}\n{stderr}");
        }

        /// Sets the umask the parent test gives, then stores certificates and keys over files
        /// of various modes and checks the modes they end up with.
        #[tokio::test]
        #[ignore = "run in a child process by the other tests of this module"]
        async fn probe() {
            let Some(umask) = std::env::var_os(PROBE_UMASK) else {
                return;
            };
            let umask = umask.to_str().unwrap();
            // `mode_t` is narrower than `u32` on some targets, so it is parsed on its own.
            let mode_mask = libc::mode_t::from_str_radix(umask, 8).unwrap();
            let umask = u32::from_str_radix(umask, 8).unwrap();
            // SAFETY: `umask` only swaps the process's file mode creation mask, and this
            // process runs this test alone.
            unsafe { libc::umask(mode_mask) };
            let mode = |path: &Path| format!("{:03o}", file_mode(path));
            let octal = |mode: u32| format!("{mode:03o}");

            let directory = temp_dir("replaced-modes");
            let chain = CertificateChain::single(Certificate::from_rustls_pki(
                CertificateDer::from(vec![1; 600]),
            ));
            let key = PrivateKey::from_der_pkcs8(b"not-a-real-key".to_vec());

            let new_chain = directory.0.join("new-chain.pem");
            chain.store_pemfile(&new_chain).await.unwrap();
            assert_eq!(mode(&new_chain), octal(0o666 & !umask), "new chain");

            let new_key = directory.0.join("new-key.pem");
            key.store_secret_pemfile(&new_key).await.unwrap();
            assert_eq!(mode(&new_key), "600", "new key");

            for previous in [0o644, 0o640, 0o600, 0o664, 0o444, 0o666] {
                let path = directory.0.join(format!("chain-{previous:03o}.pem"));
                std::fs::write(&path, "previous").unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(previous)).unwrap();

                chain.store_pemfile(&path).await.unwrap();

                assert_eq!(mode(&path), octal(previous), "chain over {previous:03o}");
                assert_eq!(
                    std::fs::read_to_string(&path).unwrap(),
                    chain.as_slice()[0].to_pem()
                );
            }

            for (previous, stored) in [
                (0o600, 0o600),
                (0o400, 0o400),
                (0o640, 0o600),
                (0o644, 0o600),
                (0o700, 0o600),
                (0o666, 0o600),
            ] {
                let path = directory.0.join(format!("key-{previous:03o}.pem"));
                std::fs::write(&path, "previous").unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(previous)).unwrap();

                key.store_secret_pemfile(&path).await.unwrap();

                assert_eq!(mode(&path), octal(stored), "key over {previous:03o}");
                assert_eq!(std::fs::read_to_string(&path).unwrap(), key.to_secret_pem());
            }

            assert!(
                entries(&directory.0)
                    .iter()
                    .all(|name| !name.starts_with('.')),
                "{:?}",
                entries(&directory.0)
            );

            println!("{PROBE_DONE}");
        }

        #[test]
        fn permissions_are_kept_with_umask_000() {
            run_probe(0o000);
        }

        #[test]
        fn permissions_are_kept_with_umask_077() {
            run_probe(0o077);
        }

        /// The groups of the user running the tests.
        fn groups() -> Vec<u32> {
            let output = std::process::Command::new("id").arg("-G").output().unwrap();
            assert!(output.status.success());
            String::from_utf8(output.stdout)
                .unwrap()
                .split_whitespace()
                .map(|gid| gid.parse().unwrap())
                .collect()
        }

        #[tokio::test]
        async fn group_is_kept() {
            let directory = temp_dir("replaced-group");
            let chain_path = directory.0.join("chain.pem");
            let key_path = directory.0.join("key.pem");
            std::fs::write(&chain_path, "previous").unwrap();
            std::fs::write(&key_path, "previous").unwrap();

            let default_gid = std::fs::metadata(&chain_path).unwrap().gid();
            let Some(gid) = groups().into_iter().find(|&gid| gid != default_gid) else {
                eprintln!("the user has a single group: the group of a file cannot be changed");
                return;
            };
            std::os::unix::fs::chown(&chain_path, None, Some(gid)).unwrap();
            std::os::unix::fs::chown(&key_path, None, Some(gid)).unwrap();

            let chain = CertificateChain::single(Certificate::from_rustls_pki(
                CertificateDer::from(vec![1; 600]),
            ));
            chain.store_pemfile(&chain_path).await.unwrap();
            PrivateKey::from_der_pkcs8(b"not-a-real-key".to_vec())
                .store_secret_pemfile(&key_path)
                .await
                .unwrap();

            assert_eq!(std::fs::metadata(&chain_path).unwrap().gid(), gid);
            assert_eq!(std::fs::metadata(&key_path).unwrap().gid(), gid);
        }

        #[test]
        fn group_the_process_cannot_give_is_not_an_error() {
            let directory = temp_dir("foreign-group");
            let (_path, file) = create_sibling(&directory.0.join("cert.pem"), 0o600).unwrap();
            let groups = groups();
            let foreign = (1..).find(|gid| !groups.contains(gid)).unwrap();

            set_attributes(&file, Some(foreign), Some(0o640)).unwrap();

            let mode = file.metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o640, "mode {mode:o}");
        }

        /// The other tests see a stored file only after `replace_file` has set its mode,
        /// which hides the mode it was created with. A wider creation mode would let another
        /// user open the empty file before the mode is set and, through that handle, read the
        /// key or change the certificate once it is written.
        #[test]
        fn temporary_file_is_created_owner_only_when_its_mode_is_set_after() {
            let directory = temp_dir("created");

            for (mode, replaced) in [
                (NewFileMode::OwnerOnly, None),
                (NewFileMode::OwnerOnly, Some(0o644)),
                (NewFileMode::Default, Some(0o666)),
            ] {
                let case = format!("{mode:?} over {:o}", replaced.unwrap_or(0));
                let permissions = mode.permissions(replaced);
                assert!(permissions.is_some(), "{case}");

                let (path, file) =
                    create_sibling(&directory.0.join("file.pem"), creation_mode(permissions))
                        .unwrap();

                // The umask can narrow the mode below `0600`, never widen it.
                let created = file.metadata().unwrap().permissions().mode() & 0o777;
                assert_eq!(created & 0o077, 0, "{case}: mode {created:o}");
                std::fs::remove_file(path).unwrap();
            }
        }
    }

    #[cfg(unix)]
    mod certificate_pemfile {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        /// A certificate whose DER encoding is `byte` repeated. Storing a certificate does not
        /// parse it.
        fn certificate(byte: u8) -> Certificate {
            Certificate::from_rustls_pki(CertificateDer::from(vec![byte; 600]))
        }

        fn chain(bytes: &[u8]) -> CertificateChain {
            bytes.iter().map(|&byte| certificate(byte)).collect()
        }

        fn pem(chain: &CertificateChain) -> String {
            chain.as_slice().iter().map(Certificate::to_pem).collect()
        }

        /// The mode [`std::fs::File::create`] gives a new file in `directory`.
        fn default_mode(directory: &Path) -> u32 {
            let reference = directory.join("reference");
            std::fs::File::create(&reference).unwrap();
            let mode = file_mode(&reference);
            std::fs::remove_file(&reference).unwrap();
            mode
        }

        #[tokio::test]
        async fn handle_on_existing_file_keeps_previous_contents() {
            use std::io::Read;

            let directory = temp_dir("cert-replaced");
            let path = directory.0.join("cert.pem");
            let previous = "x".repeat(4096);
            std::fs::write(&path, &previous).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let mut previous_handle = std::fs::File::open(&path).unwrap();

            let stored = chain(&[1, 2]);
            stored.store_pemfile(&path).await.unwrap();

            let mut through_previous_handle = String::new();
            previous_handle
                .read_to_string(&mut through_previous_handle)
                .unwrap();
            assert_eq!(through_previous_handle, previous);

            assert_eq!(std::fs::read_to_string(&path).unwrap(), pem(&stored));
            assert_eq!(file_mode(&path), 0o600);
            assert_eq!(entries(&directory.0), ["cert.pem"]);
        }

        #[tokio::test]
        async fn symbolic_link_is_replaced_not_written_through() {
            let directory = temp_dir("cert-symlink");
            let target = directory.0.join("target.pem");
            std::fs::write(&target, "previous").unwrap();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o400)).unwrap();
            let chain_link = directory.0.join("chain.pem");
            std::os::unix::fs::symlink(&target, &chain_link).unwrap();
            let certificate_link = directory.0.join("certificate.pem");
            std::os::unix::fs::symlink(&target, &certificate_link).unwrap();

            let stored = chain(&[1, 2]);
            stored.store_pemfile(&chain_link).await.unwrap();
            stored.as_slice()[0]
                .store_pemfile(&certificate_link)
                .await
                .unwrap();

            assert_eq!(std::fs::read_to_string(&target).unwrap(), "previous");
            assert!(std::fs::symlink_metadata(&chain_link).unwrap().is_file());
            assert!(std::fs::symlink_metadata(&certificate_link)
                .unwrap()
                .is_file());
            assert_eq!(std::fs::read_to_string(&chain_link).unwrap(), pem(&stored));
            assert_eq!(
                std::fs::read_to_string(&certificate_link).unwrap(),
                stored.as_slice()[0].to_pem()
            );
            // The new files do not take the mode of the file the links pointed to.
            let default_mode = default_mode(&directory.0);
            assert_eq!(file_mode(&chain_link), default_mode);
            assert_eq!(file_mode(&certificate_link), default_mode);
            assert_eq!(
                entries(&directory.0),
                ["certificate.pem", "chain.pem", "target.pem"]
            );
        }

        #[tokio::test]
        async fn readers_see_the_previous_or_the_complete_chain() {
            use std::sync::atomic::AtomicBool;
            use std::sync::atomic::Ordering;

            let directory = temp_dir("cert-readers");
            let path = directory.0.join("cert.pem");
            let chains = [chain(&[1, 2]), chain(&[3, 4, 5])];
            let pems = [pem(&chains[0]), pem(&chains[1])];
            chains[0].store_pemfile(&path).await.unwrap();

            let stop = Arc::new(AtomicBool::new(false));
            let reader = std::thread::spawn({
                let path = path.clone();
                let pems = pems.clone();
                let stop = stop.clone();
                move || {
                    let mut partial_lengths = Vec::new();
                    loop {
                        let contents = std::fs::read_to_string(&path).unwrap();
                        if !pems.contains(&contents) {
                            partial_lengths.push(contents.len());
                        }
                        if stop.load(Ordering::Relaxed) {
                            return partial_lengths;
                        }
                    }
                }
            });

            for round in 0..40 {
                let index = round % 2;
                chains[index].store_pemfile(&path).await.unwrap();
                assert_eq!(
                    std::fs::read_to_string(&path).unwrap(),
                    pems[index],
                    "round {round}"
                );
            }

            stop.store(true, Ordering::Relaxed);
            let partial_lengths = reader.join().unwrap();
            assert!(
                partial_lengths.is_empty(),
                "lengths of partial chains read: {partial_lengths:?}"
            );
        }

        #[tokio::test]
        async fn failed_replace_removes_the_new_file() {
            let directory = temp_dir("cert-failed");
            // A file cannot be renamed over a directory.
            let path = directory.0.join("cert.pem");
            std::fs::create_dir(&path).unwrap();
            std::fs::write(path.join("inside"), "kept").unwrap();

            assert!(chain(&[1]).store_pemfile(&path).await.is_err());

            assert_eq!(entries(&directory.0), ["cert.pem"]);
            assert_eq!(
                std::fs::read_to_string(path.join("inside")).unwrap(),
                "kept"
            );
        }
    }

    #[cfg(unix)]
    mod secret_pemfile {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        #[tokio::test]
        async fn new_file_is_owner_only() {
            let path = TempPath::new("new-key.pem");
            let key = PrivateKey::from_der_pkcs8(b"not-a-real-key".to_vec());

            key.store_secret_pemfile(&path.0).await.unwrap();

            let mode = file_mode(&path.0);
            assert_eq!(mode, 0o600, "mode {mode:o}");
            assert_eq!(
                std::fs::read_to_string(&path.0).unwrap(),
                key.to_secret_pem()
            );
        }

        #[tokio::test]
        async fn existing_file_is_narrowed_to_owner_only() {
            let path = TempPath::new("existing-key.pem");
            std::fs::write(&path.0, "x".repeat(4096)).unwrap();
            std::fs::set_permissions(&path.0, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(file_mode(&path.0), 0o644);

            let key = PrivateKey::from_der_pkcs8(b"not-a-real-key".to_vec());
            key.store_secret_pemfile(&path.0).await.unwrap();

            let mode = file_mode(&path.0);
            assert_eq!(mode, 0o600, "mode {mode:o}");
            assert_eq!(
                std::fs::read_to_string(&path.0).unwrap(),
                key.to_secret_pem()
            );
        }

        #[tokio::test]
        async fn handle_on_existing_file_keeps_previous_contents() {
            use std::io::Read;

            let directory = temp_dir("replaced");
            let path = directory.0.join("key.pem");
            let previous = "x".repeat(4096);
            std::fs::write(&path, &previous).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let mut previous_handle = std::fs::File::open(&path).unwrap();

            let key = PrivateKey::from_der_pkcs8(b"not-a-real-key".to_vec());
            key.store_secret_pemfile(&path).await.unwrap();

            let mut through_previous_handle = String::new();
            previous_handle
                .read_to_string(&mut through_previous_handle)
                .unwrap();
            assert_eq!(through_previous_handle, previous);

            let mode = file_mode(&path);
            assert_eq!(mode, 0o600, "mode {mode:o}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), key.to_secret_pem());
            assert_eq!(entries(&directory.0), ["key.pem"]);
        }

        #[tokio::test]
        async fn symbolic_link_is_replaced_not_written_through() {
            let directory = temp_dir("symlink");
            let target = directory.0.join("target.pem");
            std::fs::write(&target, "previous").unwrap();
            let link = directory.0.join("key.pem");
            std::os::unix::fs::symlink(&target, &link).unwrap();

            let key = PrivateKey::from_der_pkcs8(b"not-a-real-key".to_vec());
            key.store_secret_pemfile(&link).await.unwrap();

            assert_eq!(std::fs::read_to_string(&target).unwrap(), "previous");
            assert!(std::fs::symlink_metadata(&link).unwrap().is_file());
            let mode = file_mode(&link);
            assert_eq!(mode, 0o600, "mode {mode:o}");
            assert_eq!(std::fs::read_to_string(&link).unwrap(), key.to_secret_pem());
            assert_eq!(entries(&directory.0), ["key.pem", "target.pem"]);
        }

        #[tokio::test]
        async fn failed_replace_removes_the_new_file() {
            let directory = temp_dir("failed");
            // A file cannot be renamed over a directory.
            let path = directory.0.join("key.pem");
            std::fs::create_dir(&path).unwrap();
            std::fs::write(path.join("inside"), "kept").unwrap();

            let key = PrivateKey::from_der_pkcs8(b"not-a-real-key".to_vec());
            assert!(key.store_secret_pemfile(&path).await.is_err());

            assert_eq!(entries(&directory.0), ["key.pem"]);
            assert_eq!(
                std::fs::read_to_string(path.join("inside")).unwrap(),
                "kept"
            );
        }
    }
}
