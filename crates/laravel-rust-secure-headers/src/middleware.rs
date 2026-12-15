use std::sync::Arc;

use laravel::axum::http::header::{HeaderName, HeaderValue};
use laravel::context::Context;
use laravel::http::{Middleware, Next, Request, Response};

use crate::{
    AdapterError, CspNonces, CsprngNonceGenerator, FnNonceGenerator, Headers, NonceGenerator, NonceStore,
    SecureHeaders, SecureHeadersConfig, SecureHeadersSection, provider::ProviderRegistered, scope_nonces,
};

/// Applies headers after the downstream handler, like PHP's `SecureHeadersMiddleware`.
///
/// ```
/// use laravel_rust_secure_headers::SecureHeadersMiddleware;
/// let middleware = SecureHeadersMiddleware::new().preserve_existing(true);
/// ```
#[derive(Clone)]
pub struct SecureHeadersMiddleware {
    serializer: Option<Arc<SecureHeaders>>,
    generator: Arc<dyn NonceGenerator>,
    preserve_existing: Option<bool>,
}

impl Default for SecureHeadersMiddleware {
    fn default() -> Self {
        Self::new()
    }
}

impl SecureHeadersMiddleware {
    /// Use the application's PHP-equivalent configuration or the shipped defaults.
    ///
    /// ```
    /// let middleware = laravel_rust_secure_headers::SecureHeadersMiddleware::new();
    /// ```
    pub fn new() -> Self {
        Self {
            serializer: None,
            generator: Arc::new(CsprngNonceGenerator),
            preserve_existing: None,
        }
    }

    /// Supply the configuration passed to PHP `SecureHeaders::__construct` directly.
    ///
    /// ```
    /// use laravel_rust_secure_headers::{SecureHeadersConfig, SecureHeadersMiddleware};
    /// let middleware = SecureHeadersMiddleware::with_config(SecureHeadersConfig::default());
    /// ```
    pub fn with_config(config: SecureHeadersConfig) -> Self {
        Self::from_serializer(Arc::new(SecureHeaders::new(config)))
    }

    /// Apply a shared serializer with a fresh request store, as in PHP `SecureHeadersMiddleware`.
    ///
    /// ```
    /// use std::sync::Arc;
    /// use laravel_rust_secure_headers::{SecureHeaders, SecureHeadersMiddleware};
    /// let middleware = SecureHeadersMiddleware::from_serializer(Arc::new(SecureHeaders::default()));
    /// ```
    pub fn from_serializer(serializer: Arc<SecureHeaders>) -> Self {
        Self {
            serializer: Some(serializer),
            ..Self::new()
        }
    }

    /// Supply a generator for the PHP `SecureHeaders::nonce` equivalent in tests.
    ///
    /// ```
    /// use laravel_rust_secure_headers::{FixedNonceGenerator, SecureHeadersMiddleware};
    /// let middleware = SecureHeadersMiddleware::new()
    ///     .with_nonce_generator(FixedNonceGenerator::new("dGVzdA=="));
    /// ```
    pub fn with_nonce_generator(mut self, generator: impl NonceGenerator + 'static) -> Self {
        self.generator = Arc::new(generator);
        self
    }

    /// Override whether to keep existing emitted headers. PHP middleware replaces them by default.
    ///
    /// ```
    /// use laravel_rust_secure_headers::SecureHeadersMiddleware;
    /// let middleware = SecureHeadersMiddleware::new().preserve_existing(true);
    /// ```
    pub fn preserve_existing(mut self, preserve: bool) -> Self {
        self.preserve_existing = Some(preserve);
        self
    }
}

impl Middleware for SecureHeadersMiddleware {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let generator = Arc::clone(&self.generator);
        let store = Arc::new(NonceStore::new(FnNonceGenerator::new(move || {
            generator.generate()
        })));
        request.extensions_mut().insert(CspNonces(Arc::clone(&store)));
        let mut response = scope_nonces(Arc::clone(&store), next.run(request)).await;

        let config = Context::current().map(|_| laravel::config());
        let section = config
            .as_ref()
            .and_then(|config| config.get::<SecureHeadersSection>());
        let preserve = self
            .preserve_existing
            .unwrap_or_else(|| section.is_some_and(|section| section.preserve_existing));

        let serializer = match &self.serializer {
            Some(serializer) => Arc::clone(serializer),
            None if config
                .as_ref()
                .is_some_and(|config| config.get::<ProviderRegistered>().is_some()) =>
            {
                laravel::resolve::<SecureHeaders>().await?.into()
            }
            None => Arc::new(match section {
                Some(section) => SecureHeaders::new(section.resolve_config()?),
                None => SecureHeaders::default(),
            }),
        };

        for header in http_headers(serializer.headers_with_nonces(&store)?) {
            let (name, value) = header?;
            if !preserve || !response.headers().contains_key(&name) {
                response.headers_mut().insert(name, value);
            }
        }
        Ok(response)
    }
}

pub(crate) fn http_headers(
    headers: Headers,
) -> impl Iterator<Item = Result<(HeaderName, HeaderValue), AdapterError>> {
    headers.into_iter().map(|(name, value)| {
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| AdapterError::InvalidHeaderName(name.clone()))?;
        let header_value =
            HeaderValue::from_str(&value).map_err(|_| AdapterError::InvalidHeaderValue(name))?;
        Ok((header_name, header_value))
    })
}
