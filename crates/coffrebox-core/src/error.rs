use thiserror::Error;

pub type Result<T> = core::result::Result<T, CoreError>;

/// Errors of the cryptographic core (`coffrebox-core`).
///
/// No variant stores or formats secret values, keys or tokens.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    #[error("invalid envelope format or version: {0}")]
    InvalidFormat(&'static str),

    #[error("invalid token CRC32 checksum (copy error or truncation)")]
    ChecksumMismatch,

    #[error("KDF parameters below the minimum security policy")]
    WeakKdfParams,

    #[error("failed to get cryptographic entropy from the system")]
    Entropy,

    #[error("invalid Ed25519 signature, or signed by an unauthorized key")]
    InvalidSignature,

    #[error("authenticated decryption failed (wrong key or tampered AAD)")]
    DecryptionFailed,

    #[error("HPKE encapsulation/opening failed")]
    HpkeFailed,

    #[error("manifest revision lower than the known revision (rollback attempt)")]
    RollbackDetected,

    #[error("manifest integrity violated: {0}")]
    ManifestTampered(&'static str),

    /// The owner key of an already pinned vault changed, or the fingerprint typed to accept the
    /// change did not match. Nothing was read or written. `pinned` is the fingerprint pinned on
    /// this device (already verified). The presented one is never carried: the person must type
    /// the new fingerprint received from the owner, not copy one the server sent.
    #[error("the vault owner key changed (pinned fingerprint: {pinned})")]
    OwnerKeyChanged { pinned: String },

    /// Shared vault with no owner key pinned on this device (new device or erased state), or the
    /// fingerprint typed to verify it did not match. Nothing was decrypted. The vault opens only
    /// after the person types the owner's **whole** fingerprint, received through another
    /// channel. The fingerprint the server presents is never carried, so no client can show it or
    /// pass it back by mistake.
    #[error("shared vault not verified on this device yet (owner {owner_user_id})")]
    TrustRequired { owner_user_id: uuid::Uuid },

    #[error("only the vault owner can change the signed member list")]
    NotVaultOwner,

    /// File content above the item limit. Sizes in bytes.
    #[error("file of {size} bytes is above the {max}-byte limit for a file item")]
    FileTooLarge { size: usize, max: usize },

    /// A file item whose mark, base64 or size do not match. Affects that item only.
    #[error("invalid file item: {0}")]
    InvalidFileItem(&'static str),
}
