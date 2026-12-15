use std::{io, path::PathBuf};

/// A configuration, serialization, or nonce error from the Rust equivalent of PHP `SecureHeaders`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SecureHeadersError {
    /// The JSON path did not exist, equivalent to PHP `SecureHeaders::fromFile` with a missing file.
    #[error("{path} does not exist.")]
    ConfigFileNotFound {
        /// The path passed to `from_file`.
        path: PathBuf,
    },

    /// PHP `SecureHeaders::fromFile` could not load the configuration.
    #[error("could not read configuration at {path}: {source}")]
    ConfigIo {
        /// The path passed to `from_file`.
        path: PathBuf,
        /// The underlying file system error.
        source: io::Error,
    },

    /// The JSON could not be decoded as configuration for PHP `SecureHeaders`.
    #[error("could not parse configuration: {source}")]
    ConfigParse {
        /// The underlying JSON decoding error.
        source: serde_json::Error,
    },

    /// A configured value was unsafe to serialize as an HTTP header.
    #[error("invalid {header} header value in {field}")]
    InvalidHeaderValue {
        /// The affected HTTP header, for example `Content-Security-Policy`.
        header: &'static str,
        /// The affected configuration field, for example `report-to`.
        field: &'static str,
    },

    /// An explicit nonce failed the base64 validation used by the CSP builder.
    #[error("nonce must be non-empty standard base64")]
    InvalidNonce,

    /// The operating system could not supply randomness for PHP `SecureHeaders::nonce` equivalent.
    #[error("could not generate nonce: {0}")]
    Random(getrandom::Error),

    /// HSTS settings failed the preload checks.
    #[error("HSTS preload requires max-age of at least 31536000, includeSubDomains, and preload")]
    HstsPreloadIneligible,
}
