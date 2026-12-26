//! Local Ed25519 device keypair generation, `0600` POSIX persistence, and pairing helpers.
//!
//! Security invariants:
//! - Private key material is NEVER logged or formatted in `Debug` / `Display` output.
//! - Private key files are created with strict `0600` (`rw-------`) POSIX permissions and their
//!   parent directory is created with `0700` permissions on Unix.
//! - Loading a keyfile whose POSIX mode allows group or world access fails closed.

use std::fmt;
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

use chrono::{DateTime, Utc};
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ed25519_dalek::{SigningKey, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use icy_store_sqlite::AuditHmacKey;
use icy_vault::RedactionKey;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

use crate::error::{LocalError, LocalResult};

/// Default filename for the PKCS#8 PEM Ed25519 private key inside a key directory.
pub const DEVICE_KEY_FILENAME: &str = "device.key.pem";

/// Default filename for public device identity metadata inside a key directory.
pub const DEVICE_META_FILENAME: &str = "device.json";

/// Default filename for the admin password that icy creates when none is set.
pub const ADMIN_TOKEN_FILENAME: &str = "admin.token";

/// Default filename for the dedicated `0600` 256-bit HMAC-SHA256 key used to key
/// `audit_log.canonical_args_sha256`, `events.metadata_json.target_hmacs`,
/// `erasure_log.subject_hmac`, and the out-of-band erasure ledger.
pub const AUDIT_HMAC_KEY_FILENAME: &str = "audit-hmac.key";

/// Keyed hash for the argument digests in audit rows that leave this device.
///
/// A plain SHA-256 of arguments with a short hidden field can be guessed. This one can't be
/// checked without the device key, and equal arguments still give equal values.
#[derive(Clone)]
pub struct ArgsHashKey([u8; 32]);

impl fmt::Debug for ArgsHashKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ArgsHashKey(<REDACTED>)")
    }
}

impl ArgsHashKey {
    /// Returns the key for the hashes shown in place of single hidden fields.
    #[must_use]
    pub fn redaction_key(&self) -> RedactionKey {
        RedactionKey::new(hmac_sha256(&self.0, b"icy redacted field v1"))
    }

    /// Returns the value to send in place of `args_sha256`.
    #[must_use]
    pub fn hide(&self, args_sha256: &[u8; 32]) -> [u8; 32] {
        hmac_sha256(&self.0, args_sha256)
    }

    /// Returns a seal for a held action whose content hashes to `digest`. Only this device's key
    /// makes it.
    #[must_use]
    pub fn seal_held_action(&self, digest: &[u8; 32]) -> [u8; 32] {
        let key = hmac_sha256(&self.0, b"icy held action v1");
        hmac_sha256(&key, digest)
    }
}

fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Loads the admin password that icy created in `dir`, or `None` if there isn't one.
pub fn load_admin_token(dir: &Path) -> LocalResult<Option<String>> {
    let path = dir.join(ADMIN_TOKEN_FILENAME);
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
        Ok(_) => {}
    }
    let token = read_secret_file_0600(&path)?.trim().to_owned();
    if token.is_empty() {
        return Err(LocalError::Key(format!(
            "{} is empty; delete it and restart icy to create a new one",
            path.display()
        )));
    }
    Ok(Some(token))
}

/// Loads the admin password from `dir`, creating one that only this user can read if needed.
pub fn load_or_create_admin_token(dir: &Path) -> LocalResult<String> {
    if let Some(token) = load_admin_token(dir)? {
        return Ok(token);
    }
    create_private_dir(dir)?;
    let mut secret = [0u8; 32];
    rand::rng().fill_bytes(&mut secret);
    let token = encode_hex(&secret);
    write_secret_file_0600(&dir.join(ADMIN_TOKEN_FILENAME), token.as_bytes())?;
    Ok(token)
}

/// Generates a fresh 256-bit [`AuditHmacKey`] from the OS CSPRNG.
#[must_use]
pub fn generate_audit_hmac_key() -> AuditHmacKey {
    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    AuditHmacKey::from_bytes(raw)
}

/// Loads the `0600` (owner-only) local [`AuditHmacKey`] from `dir/audit-hmac.key`, or `None` if
/// absent.
///
/// Fails closed if the file is a symlink, has permissive permissions (`mode & 0o077 != 0` on Unix,
/// or non-owner access on Windows), experiences a TOCTOU swap, or does not contain 64 valid hex
/// characters.
pub fn load_audit_hmac_key(dir: &Path) -> LocalResult<Option<AuditHmacKey>> {
    let path = dir.join(AUDIT_HMAC_KEY_FILENAME);
    match fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(LocalError::Io(e)),
    }
    let raw = read_secret_file_0600(&path)?;
    let key = AuditHmacKey::from_hex(&raw)
        .map_err(|e| LocalError::Key(format!("invalid audit HMAC key {}: {e}", path.display())))?;
    Ok(Some(key))
}

/// Loads `dir/audit-hmac.key` if present, or atomically generates and persists a fresh `0600`
/// (owner-only) 256-bit key inside `dir` (`0700`) without ever overwriting a concurrently created
/// key.
///
/// Uses a `0600` (`O_CREAT | O_EXCL`) temp file + fsync + `fs::hard_link` (with `create_private_file`
/// `O_CREAT | O_EXCL` fallback if a filesystem refuses hard links): if another process creates
/// `audit-hmac.key` concurrently, `AlreadyExists` triggers a validated reload of the winner's key
/// rather than silently replacing it.
pub fn load_or_generate_audit_hmac_key(dir: &Path) -> LocalResult<AuditHmacKey> {
    if let Some(key) = load_audit_hmac_key(dir)? {
        return Ok(key);
    }
    create_private_dir(dir)?;
    let path = dir.join(AUDIT_HMAC_KEY_FILENAME);
    let key = generate_audit_hmac_key();
    let mut hex_line = format!("{}\n", key.to_hex());

    let publish_res = create_secret_file_0600_exclusive(&path, hex_line.as_bytes());
    zeroize::Zeroize::zeroize(&mut hex_line);

    match publish_res {
        Ok(true) => Ok(key),
        Ok(false) => load_audit_hmac_key(dir)?.ok_or_else(|| {
            LocalError::Key(format!(
                "concurrent audit HMAC key creation at {} vanished before reload",
                path.display()
            ))
        }),
        Err(err) => Err(err),
    }
}

/// Atomically creates `path` with owner-only permissions (`0600` on Unix, owner-only ACL on
/// Windows) WITHOUT overwriting an existing file or following a symlink.
///
/// Returns `Ok(true)` if this call created `path`, or `Ok(false)` if `path` already existed
/// (including a concurrent racer creating it).
fn create_secret_file_0600_exclusive(path: &Path, contents: &[u8]) -> LocalResult<bool> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(LocalError::Key(format!(
                "refusing to write secret file over symlink {}",
                path.display()
            )));
        }
        return Ok(false);
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(".icy_hmac_key.{}.tmp", Uuid::now_v7()));

    let mut file = create_private_file(&tmp_path)?;
    if let Err(err) = (|| -> std::io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()
    })() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(LocalError::Io(err));
    }
    drop(file);

    // Atomic `link` (never overwrites an existing target and never follows a target symlink).
    match fs::hard_link(&tmp_path, path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            Ok(false)
        }
        Err(err) if err.kind() == std::io::ErrorKind::Unsupported => {
            let _ = fs::remove_file(&tmp_path);
            // Fallback for filesystems without hard links: `create_private_file` uses
            // `O_CREAT | O_EXCL`, which also refuses to overwrite or follow symlinks.
            match create_private_file(path) {
                Ok(mut f) => {
                    f.write_all(contents)?;
                    f.sync_all()?;
                    Ok(true)
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                Err(e) => Err(LocalError::Io(e)),
            }
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(LocalError::Io(err))
        }
    }
}

/// Public (non-secret) metadata persisted alongside the device private key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceIdentityMetadata {
    /// Stable device identifier sent in relay authentication and heartbeats.
    pub device_id: String,
    /// 64-character lowercase hex Ed25519 public verifying key.
    pub public_key_hex: String,
    /// Lowercase SHA-256 fingerprint of the raw 32-byte Ed25519 public key.
    pub fingerprint_sha256: String,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Local device Ed25519 identity used to authenticate against `icy-cloud`.
///
/// `Debug` intentionally redacts private key bytes.
#[derive(Clone)]
pub struct DeviceKeyPair {
    device_id: String,
    signing_key: SigningKey,
    created_at: DateTime<Utc>,
}

impl fmt::Debug for DeviceKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKeyPair")
            .field("device_id", &self.device_id)
            .field("public_key_hex", &self.public_key_hex())
            .field("fingerprint_sha256", &self.fingerprint_sha256())
            .field("signing_key", &"<REDACTED>")
            .finish()
    }
}

impl DeviceKeyPair {
    /// Generates a fresh Ed25519 device keypair using the OS-backed CSPRNG.
    #[must_use]
    pub fn generate(device_id: impl Into<String>) -> Self {
        let mut rng = rand::rng();
        let signing_key = SigningKey::generate(&mut rng);
        let id = device_id.into();
        let device_id = if id.trim().is_empty() {
            format!("icy-dev-{}", Uuid::now_v7())
        } else {
            id
        };
        Self {
            device_id,
            signing_key,
            created_at: Utc::now(),
        }
    }

    /// Constructs a [`DeviceKeyPair`] from an existing [`SigningKey`] (primarily for tests).
    #[must_use]
    pub fn from_signing_key(device_id: impl Into<String>, signing_key: SigningKey) -> Self {
        Self {
            device_id: device_id.into(),
            signing_key,
            created_at: Utc::now(),
        }
    }

    /// Returns the device identifier.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Returns a reference to the private [`SigningKey`].
    #[must_use]
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// Returns the key that hides argument digests in audit rows leaving this device.
    #[must_use]
    pub fn args_hash_key(&self) -> ArgsHashKey {
        ArgsHashKey(hmac_sha256(
            &self.signing_key.to_bytes(),
            b"icy audit args hash v1",
        ))
    }

    /// Returns the derived Ed25519 [`VerifyingKey`].
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Returns the 64-character lowercase hex public key.
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        encode_hex(self.verifying_key().as_bytes())
    }

    /// Returns the lowercase hex SHA-256 fingerprint of the 32-byte public key.
    #[must_use]
    pub fn fingerprint_sha256(&self) -> String {
        let digest: [u8; 32] = Sha256::digest(self.verifying_key().as_bytes()).into();
        encode_hex(&digest)
    }

    /// Returns the public metadata struct describing this identity.
    #[must_use]
    pub fn metadata(&self) -> DeviceIdentityMetadata {
        DeviceIdentityMetadata {
            device_id: self.device_id.clone(),
            public_key_hex: self.public_key_hex(),
            fingerprint_sha256: self.fingerprint_sha256(),
            created_at: self.created_at,
        }
    }

    /// Persists the PKCS#8 PEM private key with `0600` POSIX permissions and writes the companion
    /// public metadata file into `dir`.
    ///
    /// Returns the path to the saved private key file.
    pub fn save_to_dir(&self, dir: &Path) -> LocalResult<PathBuf> {
        create_private_dir(dir)?;

        let key_path = dir.join(DEVICE_KEY_FILENAME);
        let pem = self
            .signing_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| LocalError::Key(format!("failed to encode Ed25519 PKCS#8 PEM: {e}")))?;

        write_secret_file_0600(&key_path, pem.as_bytes())?;

        let meta_path = dir.join(DEVICE_META_FILENAME);
        let meta_json = serde_json::to_string_pretty(&self.metadata())?;
        write_secret_file_0600(&meta_path, meta_json.as_bytes())?;

        tracing::info!(
            device_id = %self.device_id,
            fingerprint = %self.fingerprint_sha256(),
            key_path = %key_path.display(),
            "saved local Ed25519 device keypair with 0600 permissions"
        );

        Ok(key_path)
    }

    /// Loads an existing [`DeviceKeyPair`] from `dir`, failing closed if the private key file is a
    /// symlink, has overly permissive POSIX permissions (`mode & 0o077 != 0`), experiences a
    /// `(dev, ino)` TOCTOU swap, or mismatches `device.json`.
    pub fn load_from_dir(dir: &Path) -> LocalResult<Self> {
        let key_path = dir.join(DEVICE_KEY_FILENAME);
        let pem = read_secret_file_0600(&key_path)?;
        let signing_key = SigningKey::from_pkcs8_pem(&pem)
            .map_err(|e| LocalError::Key(format!("failed to parse Ed25519 PKCS#8 PEM: {e}")))?;
        let derived_hex = encode_hex(signing_key.verifying_key().as_bytes());

        let meta_path = dir.join(DEVICE_META_FILENAME);
        let (device_id, created_at) = if fs::symlink_metadata(&meta_path).is_ok() {
            let meta_raw = read_regular_non_symlink_file(&meta_path)?;
            let meta: DeviceIdentityMetadata = serde_json::from_str(&meta_raw).map_err(|e| {
                LocalError::Key(format!(
                    "invalid device metadata {}: {e}",
                    meta_path.display()
                ))
            })?;
            if meta.public_key_hex != derived_hex {
                return Err(LocalError::Key(
                    "device.json public_key_hex does not match device.key.pem (fail-closed)"
                        .to_owned(),
                ));
            }
            (meta.device_id, meta.created_at)
        } else {
            let digest: [u8; 32] = Sha256::digest(signing_key.verifying_key().as_bytes()).into();
            (
                format!("icy-dev-{}", &encode_hex(&digest)[..12]),
                Utc::now(),
            )
        };

        Ok(Self {
            device_id,
            signing_key,
            created_at,
        })
    }

    /// Loads an existing device keypair from `dir`, or generates and persists a new `0600` keypair
    /// if none exists. Returns `(keypair, created_new)`.
    pub fn load_or_generate(dir: &Path, device_id: Option<&str>) -> LocalResult<(Self, bool)> {
        let key_path = dir.join(DEVICE_KEY_FILENAME);
        if fs::symlink_metadata(&key_path).is_ok() {
            Ok((Self::load_from_dir(dir)?, false))
        } else {
            let id = device_id
                .map(str::to_owned)
                .unwrap_or_else(|| format!("icy-dev-{}", Uuid::now_v7()));
            let kp = Self::generate(id);
            kp.save_to_dir(dir)?;
            Ok((kp, true))
        }
    }
}

/// Builds the browser device-pairing URL for `icy login`.
///
/// Contains ONLY public device metadata (`device_id`, public key hex, SHA-256 fingerprint) —
/// NEVER any private key bytes.
pub fn build_pairing_url(
    cloud_base_url: &str,
    identity: &DeviceIdentityMetadata,
) -> LocalResult<String> {
    let mut url = Url::parse(cloud_base_url)?;
    match url.scheme() {
        "https" => {}
        "http" if is_loopback_host(&url) => {}
        other => {
            return Err(LocalError::Key(format!(
                "cloud pairing URL must use https:// (or loopback http:// for local testing), got '{other}'"
            )));
        }
    }
    url.set_path("/devices/pair");
    url.query_pairs_mut()
        .clear()
        .append_pair("device_id", &identity.device_id)
        .append_pair("pubkey", &identity.public_key_hex)
        .append_pair("fingerprint", &identity.fingerprint_sha256);
    Ok(url.to_string())
}

/// Parses a 64-character hex string into an Ed25519 [`VerifyingKey`].
pub fn parse_verifying_key_hex(hex_str: &str) -> LocalResult<VerifyingKey> {
    let bytes = decode_hex_32(hex_str)?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| LocalError::Key(format!("invalid Ed25519 public key: {e}")))
}

/// Encodes arbitrary bytes as lowercase hexadecimal.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a 64-character hexadecimal string into a 32-byte array.
pub fn decode_hex_32(hex_str: &str) -> LocalResult<[u8; 32]> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return Err(LocalError::Key(format!(
            "expected 64 hex characters for 32-byte key/digest, got {}",
            trimmed.len()
        )));
    }
    let mut out = [0u8; 32];
    let raw = trimmed.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(raw[i * 2])?;
        let lo = hex_nibble(raw[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Returns the default directory for local `icy` keys and state (`$HOME/.icy` or `./.icy`).
#[must_use]
pub fn default_icy_home_dir() -> PathBuf {
    user_home_dir().map_or_else(|| PathBuf::from(".icy"), |home| home.join(".icy"))
}

/// Returns the user's home directory: `$HOME`, or on Windows `%USERPROFILE%` if that is not set.
pub(crate) fn user_home_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|home| !home.is_empty());
    #[cfg(windows)]
    let home = home.or_else(|| std::env::var_os("USERPROFILE").filter(|home| !home.is_empty()));
    home.map(PathBuf::from)
}

/// Creates a new file that only the current user can read and write.
pub(crate) fn create_private_file(path: &Path) -> std::io::Result<File> {
    #[cfg(windows)]
    return icy_sandbox::win_handle::create_private_file(path);
    #[cfg(not(windows))]
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let file = opts.open(path)?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
}

fn hex_nibble(byte: u8) -> LocalResult<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(LocalError::Key(format!(
            "invalid hexadecimal character 0x{byte:02x}"
        ))),
    }
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        _ => false,
    }
}

pub(crate) fn create_private_dir(dir: &Path) -> LocalResult<()> {
    if !dir.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(dir)?;
    }
    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

pub(crate) fn write_secret_file_0600(path: &Path, contents: &[u8]) -> LocalResult<()> {
    // Reject writing over an existing symlink fail-closed.
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(LocalError::Key(format!(
            "refusing to write secret file over symlink {}",
            path.display()
        )));
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(".icy_secret.{}.tmp", Uuid::now_v7()));

    let mut file = create_private_file(&tmp_path)?;

    if let Err(err) = (|| -> std::io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()
    })() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(LocalError::Io(err));
    }
    drop(file);

    // Atomically swap the brand-new 0600 inode into `path` so a pre-existing 0644 file never
    // receives private key bytes even momentarily.
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(LocalError::Io(err));
    }
    Ok(())
}

fn read_secret_file_0600(path: &Path) -> LocalResult<String> {
    let lstat = fs::symlink_metadata(path)?;
    if lstat.file_type().is_symlink() || !lstat.file_type().is_file() {
        return Err(LocalError::Key(format!(
            "refusing to load private key {}: must be a regular non-symlink file",
            path.display()
        )));
    }

    let mut file = File::open(path)?;
    let fstat = file.metadata()?;
    if !fstat.file_type().is_file() {
        return Err(LocalError::Key(format!(
            "refusing to load private key {}: opened handle is not a regular file",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        if lstat.dev() != fstat.dev() || lstat.ino() != fstat.ino() {
            return Err(LocalError::Key(format!(
                "refusing to load private key {}: concurrent TOCTOU swap detected",
                path.display()
            )));
        }
        let mode = fstat.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(LocalError::Key(format!(
                "refusing to load private key {} with permissive mode {:04o}; expected 0600",
                path.display(),
                mode
            )));
        }
    }

    #[cfg(windows)]
    if !icy_sandbox::win_handle::is_restricted_to_owner(&file)? {
        return Err(LocalError::Key(format!(
            "refusing to load private key {}: other users can open it",
            path.display()
        )));
    }

    let mut contents = String::new();
    file.read_to_string(&mut contents)?;
    Ok(contents)
}

fn read_regular_non_symlink_file(path: &Path) -> LocalResult<String> {
    let lstat = fs::symlink_metadata(path)?;
    if lstat.file_type().is_symlink() || !lstat.file_type().is_file() {
        return Err(LocalError::Key(format!(
            "refusing to read metadata file {}: must be a regular non-symlink file",
            path.display()
        )));
    }
    let mut file = File::open(path)?;
    let fstat = file.metadata()?;
    #[cfg(unix)]
    if !fstat.file_type().is_file() || lstat.dev() != fstat.dev() || lstat.ino() != fstat.ino() {
        return Err(LocalError::Key(format!(
            "refusing to read metadata file {}: concurrent TOCTOU swap detected",
            path.display()
        )));
    }
    #[cfg(not(unix))]
    if !fstat.file_type().is_file() {
        return Err(LocalError::Key(format!(
            "refusing to read metadata file {}: not a regular file",
            path.display()
        )));
    }
    let mut contents = String::new();
    file.read_to_string(&mut contents)?;
    Ok(contents)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_admin_password_is_created_once_and_kept() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(load_admin_token(dir.path()).expect("none yet"), None);
        let token = load_or_create_admin_token(dir.path()).expect("create");
        assert_eq!(token.len(), 64);
        assert_eq!(load_or_create_admin_token(dir.path()).expect("keep"), token);
        assert_eq!(load_admin_token(dir.path()).expect("load"), Some(token));

        // An empty file is an error, not a missing password.
        fs::write(dir.path().join(ADMIN_TOKEN_FILENAME), "").expect("empty it");
        assert!(load_admin_token(dir.path()).is_err());
    }

    #[test]
    fn hidden_args_hashes_need_the_device_key() {
        let device = DeviceKeyPair::generate("dev-a");
        let plain: [u8; 32] = Sha256::digest(b"{\"pin\":\"1234\"}").into();
        let hidden = device.args_hash_key().hide(&plain);
        assert_ne!(hidden, plain);
        assert_eq!(hidden, device.args_hash_key().hide(&plain));
        assert_ne!(
            hidden,
            DeviceKeyPair::generate("dev-b")
                .args_hash_key()
                .hide(&plain)
        );
    }
    use tempfile::tempdir;

    #[test]
    fn keygen_saves_with_0600_permissions_and_roundtrips() {
        let dir = tempdir().expect("tempdir");
        let kp = DeviceKeyPair::generate("dev-unit-1");
        let key_path = kp.save_to_dir(dir.path()).expect("save keypair");
        assert!(key_path.is_file());

        #[cfg(unix)]
        {
            let mode = fs::metadata(&key_path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "private key must have strict 0600 permissions");
        }

        // Debug must never reveal private key bytes.
        let dbg = format!("{kp:?}");
        assert!(dbg.contains("<REDACTED>"));
        assert!(!dbg.contains("BEGIN PRIVATE KEY"));

        let loaded = DeviceKeyPair::load_from_dir(dir.path()).expect("load keypair");
        assert_eq!(loaded.device_id(), kp.device_id());
        assert_eq!(loaded.public_key_hex(), kp.public_key_hex());
        assert_eq!(loaded.fingerprint_sha256(), kp.fingerprint_sha256());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_permissive_keyfile_fail_closed() {
        let dir = tempdir().expect("tempdir");
        let kp = DeviceKeyPair::generate("dev-perm");
        let key_path = kp.save_to_dir(dir.path()).expect("save keypair");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).expect("chmod");

        let err = DeviceKeyPair::load_from_dir(dir.path())
            .expect_err("0644 private key must be rejected fail-closed");
        assert!(err.to_string().contains("0600"));
    }

    #[cfg(unix)]
    #[test]
    fn atomic_save_replaces_preexisting_0644_inode_and_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().expect("tempdir");
        let key_path = dir.path().join(DEVICE_KEY_FILENAME);

        // Pre-create a world-readable 0644 file at key_path and keep its inode number.
        fs::write(&key_path, "decoy").expect("write decoy");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        let old_ino = fs::symlink_metadata(&key_path).expect("old stat").ino();

        // Atomic save must replace the inode with a fresh 0600 file rather than writing to the 0644 inode.
        let kp = DeviceKeyPair::generate("dev-atomic");
        kp.save_to_dir(dir.path()).expect("atomic save");
        let new_stat = fs::symlink_metadata(&key_path).expect("new stat");
        assert_ne!(
            new_stat.ino(),
            old_ino,
            "atomic rename must replace pre-existing 0644 inode"
        );
        assert_eq!(new_stat.permissions().mode() & 0o777, 0o600);

        // Symlink at device.key.pem must be rejected by BOTH save_to_dir and load_from_dir.
        let sym_dir = tempdir().expect("sym tempdir");
        let target_file = sym_dir.path().join("target.pem");
        fs::write(&target_file, "placeholder").expect("write target");
        fs::set_permissions(&target_file, fs::Permissions::from_mode(0o600)).expect("chmod target");
        let symkey_path = sym_dir.path().join(DEVICE_KEY_FILENAME);
        symlink(&target_file, &symkey_path).expect("create symlink");

        let save_err = kp
            .save_to_dir(sym_dir.path())
            .expect_err("save_to_dir must reject symlink");
        assert!(save_err.to_string().contains("symlink"));

        let load_err = DeviceKeyPair::load_from_dir(sym_dir.path())
            .expect_err("load_from_dir must reject symlink");
        assert!(load_err.to_string().contains("symlink"));
    }

    #[test]
    fn pairing_url_contains_public_fields_only() {
        let kp = DeviceKeyPair::generate("dev-pair");
        let url = build_pairing_url("https://app.icy.run", &kp.metadata()).expect("pairing url");
        assert!(url.starts_with("https://app.icy.run/devices/pair?"));
        assert!(url.contains(&kp.public_key_hex()));
        assert!(url.contains(&kp.fingerprint_sha256()));
        assert!(!url.contains("PRIVATE"));
    }
}
