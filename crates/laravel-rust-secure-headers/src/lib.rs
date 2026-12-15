//! Rust port of bepsvpt/secure-headers: HTTP security headers and Laravel middleware.
//!
//! Upstream: <https://github.com/bepsvpt/secure-headers>
//!
//! ```
//! assert_eq!(laravel_rust_secure_headers::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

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
