use std::{future::Future, sync::Arc};

use crate::{AdapterError, NonceStore, NonceTarget};

tokio::task_local! {
    static REQUEST_NONCES: Arc<NonceStore>;
}

/// Request extension for PHP `SecureHeaders` nonce operations.
///
/// ```
/// use laravel::http::Request;
/// use laravel_rust_secure_headers::CspNonces;
/// fn script_nonce(request: &Request) -> Option<String> {
///     request.extension::<CspNonces>()?.script().ok()
/// }
/// ```
#[derive(Clone, Debug)]
pub struct CspNonces(pub(crate) Arc<NonceStore>);

impl CspNonces {
    /// Generate and store a nonce as in PHP `SecureHeaders::nonce($target)`.
    ///
    /// For example, `nonces.generate(NonceTarget::Script)?`.
    pub fn generate(&self, target: NonceTarget) -> Result<String, AdapterError> {
        Ok(self.0.generate(target)?)
    }

    /// Generate a script nonce as in PHP `csp_nonce()`, for example `nonces.script()?`.
    pub fn script(&self) -> Result<String, AdapterError> {
        self.generate(NonceTarget::Script)
    }

    /// Generate a style nonce as in PHP `csp_nonce('style')`, for example `nonces.style()?`.
    pub fn style(&self) -> Result<String, AdapterError> {
        self.generate(NonceTarget::Style)
    }

    /// Add a nonce to the list used by PHP `SecureHeaders::nonce`.
    ///
    /// For example, `nonces.add(NonceTarget::Style, "dGVzdA==")?`.
    pub fn add(&self, target: NonceTarget, nonce: impl AsRef<str>) -> Result<(), AdapterError> {
        Ok(self.0.add(target, nonce)?)
    }

    /// Remove matching nonces as in PHP `SecureHeaders::removeNonce`.
    ///
    /// For example, `nonces.remove(Some(NonceTarget::Style), None)` clears style nonces.
    pub fn remove(&self, target: Option<NonceTarget>, nonce: Option<&str>) {
        self.0.remove(target, nonce);
    }

    /// List nonces registered through the equivalent of PHP `SecureHeaders::nonce`.
    ///
    /// For example, `nonces.nonces(NonceTarget::Style)` lists style nonces in insertion order.
    pub fn nonces(&self, target: NonceTarget) -> Vec<String> {
        self.0.nonces(target)
    }

    /// Borrow the PHP-equivalent request store, for example `serializer.headers_with_nonces(nonces.store())?`.
    pub fn store(&self) -> &NonceStore {
        &self.0
    }

    /// Share the request store backing PHP's `csp_nonce()` equivalent.
    ///
    /// For example, pass `nonces.store_arc()` to `scope_nonces` in a custom renderer.
    pub fn store_arc(&self) -> Arc<NonceStore> {
        Arc::clone(&self.0)
    }

    /// Make the PHP `csp_nonce()` equivalent available while polling a future.
    ///
    /// For example, call `nonces.scope(async { csp_nonce_script() }).await?` in a spawned task.
    pub async fn scope<F: Future>(&self, future: F) -> F::Output {
        scope_nonces(self.store_arc(), future).await
    }
}

/// Generate a nonce in the current request, like PHP `csp_nonce($target)`.
///
/// For example, `csp_nonce(NonceTarget::Style)?` adds a style nonce to the response CSP.
pub fn csp_nonce(target: NonceTarget) -> Result<String, AdapterError> {
    Ok(REQUEST_NONCES
        .try_with(|store| store.generate(target))
        .map_err(|_| AdapterError::MissingRequestNonceScope)??)
}

/// Generate a script nonce, like PHP `csp_nonce()`.
///
/// For example, use `csp_nonce_script()?` as the value of a script tag's `nonce` attribute.
pub fn csp_nonce_script() -> Result<String, AdapterError> {
    csp_nonce(NonceTarget::Script)
}

/// Generate a style nonce, like PHP `csp_nonce('style')`.
///
/// For example, use `csp_nonce_style()?` as the value of a style tag's `nonce` attribute.
pub fn csp_nonce_style() -> Result<String, AdapterError> {
    csp_nonce(NonceTarget::Style)
}

/// Remove matching nonces in the current request, like PHP `SecureHeaders::removeNonce`.
///
/// For example, `remove_csp_nonce(None, None)?` clears every nonce in the request.
pub fn remove_csp_nonce(target: Option<NonceTarget>, nonce: Option<&str>) -> Result<(), AdapterError> {
    REQUEST_NONCES
        .try_with(|store| store.remove(target, nonce))
        .map_err(|_| AdapterError::MissingRequestNonceScope)
}

/// Make the PHP `csp_nonce()` equivalent available while polling a future.
///
/// For example, call `scope_nonces(store, async { csp_nonce_script() }).await?`
/// to generate a nonce in a custom rendering scope. Spawned tasks need their own scope.
pub async fn scope_nonces<F: Future>(store: Arc<NonceStore>, future: F) -> F::Output {
    REQUEST_NONCES.scope(store, future).await
}

#[cfg(any(feature = "oxblade", feature = "minijinja"))]
pub(crate) fn template_nonce(target: Option<&str>) -> Result<String, AdapterError> {
    let target = match target {
        None | Some("script") => NonceTarget::Script,
        Some("style") => NonceTarget::Style,
        Some(target) => return Err(AdapterError::InvalidNonceTarget(target.to_owned())),
    };
    csp_nonce(target)
}
