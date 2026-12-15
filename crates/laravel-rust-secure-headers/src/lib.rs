//! Rust port of bepsvpt/secure-headers: HTTP security headers and Laravel middleware.
//!
//! Upstream: <https://github.com/bepsvpt/secure-headers>
//!
//! ```
//! assert_eq!(laravel_rust_secure_headers::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod config;
mod middleware;
mod nonces;
mod provider;

#[cfg(feature = "oxblade")]
pub mod blade;
#[cfg(feature = "minijinja")]
pub mod minijinja;

pub use config::SecureHeadersSection;
pub use laravel_rust_secure_headers_core::{
    ClearSiteDataBuilder, ClearSiteDataConfig, ContentSecurityPolicyBuilder, CspConfig, CspDirective,
    CsprngNonceGenerator, ExpectCertificateTransparencyBuilder, ExpectCtConfig, FixedNonceGenerator,
    FnNonceGenerator, Headers, HstsConfig, MAX_CONFIG_FILE_BYTES, NelConfig, NonceGenerator, NonceStore,
    NonceTarget, PermissionDirective, PermissionsPolicyBuilder, PermissionsPolicyConfig,
    RequireTrustedTypesForConfig, SandboxConfig, SecureHeaders, SecureHeadersConfig, SecureHeadersError,
    StrictTransportSecurityBuilder, TrustedTypesConfig,
};
pub use middleware::SecureHeadersMiddleware;
pub use nonces::{CspNonces, csp_nonce, csp_nonce_script, csp_nonce_style, remove_csp_nonce, scope_nonces};
pub use provider::SecureHeadersServiceProvider;

/// Errors from adapting PHP `SecureHeaders` to Laravel for Rust.
///
/// ```
/// use laravel_rust_secure_headers::{AdapterError, csp_nonce_script};
/// assert!(matches!(csp_nonce_script(), Err(AdapterError::MissingRequestNonceScope)));
/// ```
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AdapterError {
    /// The PHP-equivalent configuration, serializer, or nonce store rejected an input.
    #[error(transparent)]
    Core(#[from] SecureHeadersError),
    /// The request-local PHP `csp_nonce()` equivalent is unavailable.
    #[error("csp_nonce requires SecureHeadersMiddleware or scope_nonces")]
    MissingRequestNonceScope,
    /// The PHP `csp_nonce()` template helper accepts only script and style targets.
    #[error("invalid CSP nonce target {0:?}, expected script or style")]
    InvalidNonceTarget(String),
    /// An emitted header name could not be represented in the response.
    #[error("invalid HTTP header name {0:?}")]
    InvalidHeaderName(String),
    /// An emitted header value could not be represented in the response.
    #[error("invalid HTTP value for {0}")]
    InvalidHeaderValue(String),
}

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_secure_headers::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
