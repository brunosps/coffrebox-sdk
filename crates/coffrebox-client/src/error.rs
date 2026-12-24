use coffrebox_core::error::CoreError;
use thiserror::Error;

/// Errors returned by the SDK. Messages never contain secret values, tokens or access tokens.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The secret does not exist in the vault.
    #[error("secret '{key}' was not found in the vault")]
    NotFound { key: String },

    /// The server rejected this application (revoked, unknown or unauthorized). The disk cache is wiped.
    #[error("the application access was revoked or is not authorized by the server")]
    Revoked,

    /// The plan of the vault's owner is not active, so the server does not let applications read the
    /// vault. The disk cache is wiped. A new credential does not help: reads come back when the owner
    /// subscribes again.
    #[error("the plan of this vault's owner is not active, so applications cannot read it")]
    PlanInactive,

    /// The plan of the vault's owner reached its limit. The disk cache is wiped.
    #[error("the plan limit of this vault's owner was reached")]
    PlanLimit,

    /// The server is unreachable and no usable cache is available (or [`crate::OfflineMode::Fail`]).
    #[error("the server is unreachable and no offline cache is available: {detail}")]
    Offline { detail: String },

    /// A signature, integrity or rollback check failed. Nothing from that response is used.
    #[error("snapshot integrity check failed: {reason}")]
    Tampered { reason: String },

    /// The server is unreachable and the encrypted disk cache is older than `max_stale`.
    #[error("the server is unreachable and the encrypted disk cache is older than max_stale")]
    StaleCache,

    /// Invalid or missing configuration (URL, token, options) or an I/O problem with the cache dir.
    #[error("invalid Coffrebox configuration: {0}")]
    InvalidConfig(String),

    /// [`crate::Client::file`] was asked for a text secret.
    #[error("secret '{key}' is not a file item")]
    NotAFile { key: String },

    /// A file item whose stored content does not match its declared size or is not valid base64.
    #[error("file item '{key}' is damaged: its content does not match its declared size")]
    InvalidFile { key: String },
}

impl Error {
    /// Stable machine-readable code, identical to the `code` of the npm SDK errors.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound { .. } => "COFFREBOX_NOT_FOUND",
            Self::Revoked => "COFFREBOX_REVOKED",
            Self::PlanInactive => "COFFREBOX_PLAN_INACTIVE",
            Self::PlanLimit => "COFFREBOX_PLAN_LIMIT",
            Self::Offline { .. } => "COFFREBOX_OFFLINE",
            Self::Tampered { .. } => "COFFREBOX_TAMPERED",
            Self::StaleCache => "COFFREBOX_STALE_CACHE",
            Self::InvalidConfig(_) => "COFFREBOX_INVALID_CONFIG",
            // File items exist only in the Rust SDK so far.
            Self::NotAFile { .. } => "COFFREBOX_NOT_A_FILE",
            Self::InvalidFile { .. } => "COFFREBOX_INVALID_FILE",
        }
    }

    /// A `401` or `403` from the server, by the `error.code` of its body. Anything that is not a plan
    /// refusal (another code, no body, a `401`) is [`Error::Revoked`].
    pub(crate) fn refused(status: u16, body: &[u8]) -> Self {
        #[derive(serde::Deserialize)]
        struct Body {
            error: Detail,
        }
        #[derive(serde::Deserialize)]
        struct Detail {
            code: String,
        }
        if status != 403 {
            return Self::Revoked;
        }
        match serde_json::from_slice::<Body>(body) {
            Ok(b) if b.error.code == "read_only" => Self::PlanInactive,
            Ok(b) if b.error.code == "plan_limit" => Self::PlanLimit,
            _ => Self::Revoked,
        }
    }

    /// The server refused this application: the disk cache and the secrets in memory are wiped.
    pub(crate) fn wipes_cache(&self) -> bool {
        matches!(self, Self::Revoked | Self::PlanInactive | Self::PlanLimit)
    }

    pub(crate) fn offline(detail: impl Into<String>) -> Self {
        Self::Offline {
            detail: detail.into(),
        }
    }

    pub(crate) fn tampered(reason: impl Into<String>) -> Self {
        Self::Tampered {
            reason: reason.into(),
        }
    }

    pub(crate) fn config(message: impl Into<String>) -> Self {
        Self::InvalidConfig(message.into())
    }

    /// Error from the core while parsing the application token.
    pub(crate) fn from_token(err: CoreError) -> Self {
        match err {
            CoreError::ChecksumMismatch => Self::config(
                "COFFREBOX_TOKEN is malformed (checksum mismatch, probably a copy error)",
            ),
            _ => Self::config("COFFREBOX_TOKEN is malformed"),
        }
    }
}

/// Error from the core while verifying a snapshot.
impl From<CoreError> for Error {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::RollbackDetected => {
                Self::tampered("the snapshot revision is older than one already seen (rollback)")
            }
            CoreError::InvalidFormat(_) => Self::tampered("the snapshot format is invalid"),
            _ => Self::tampered("a signature or integrity check did not match"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_name_the_secret_without_values() {
        let err = Error::NotFound {
            key: "DATABASE_URL".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "secret 'DATABASE_URL' was not found in the vault"
        );
        assert_eq!(err.code(), "COFFREBOX_NOT_FOUND");
    }

    #[test]
    fn codes_match_the_npm_sdk() {
        assert_eq!(Error::Revoked.code(), "COFFREBOX_REVOKED");
        assert_eq!(Error::PlanInactive.code(), "COFFREBOX_PLAN_INACTIVE");
        assert_eq!(Error::PlanLimit.code(), "COFFREBOX_PLAN_LIMIT");
        assert_eq!(Error::offline("x").code(), "COFFREBOX_OFFLINE");
        assert_eq!(Error::tampered("x").code(), "COFFREBOX_TAMPERED");
        assert_eq!(Error::StaleCache.code(), "COFFREBOX_STALE_CACHE");
        assert_eq!(Error::config("x").code(), "COFFREBOX_INVALID_CONFIG");
        assert_eq!(
            Error::from(CoreError::RollbackDetected).code(),
            "COFFREBOX_TAMPERED"
        );
    }

    #[test]
    fn only_a_403_with_a_plan_code_is_a_plan_refusal() {
        let body = |code: &str| format!(r#"{{"error":{{"code":"{code}","message":"x"}}}}"#);
        let cases = [
            (403, body("read_only"), Error::PlanInactive),
            (403, body("plan_limit"), Error::PlanLimit),
            (403, body("forbidden"), Error::Revoked),
            (403, String::new(), Error::Revoked),
            (403, "<html>proxy</html>".into(), Error::Revoked),
            (403, r#"{"error":"read_only"}"#.into(), Error::Revoked),
            (401, body("read_only"), Error::Revoked),
            (401, body("app_expired"), Error::Revoked),
        ];
        for (status, body, expected) in cases {
            let err = Error::refused(status, body.as_bytes());
            assert_eq!(err, expected, "{status} {body}");
            assert!(err.wipes_cache());
        }
        assert!(!Error::offline("x").wipes_cache());
    }
}
