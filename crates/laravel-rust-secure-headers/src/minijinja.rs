//! MiniJinja's equivalent of the PHP `csp_nonce()` view helper.

use laravel::view::minijinja::{Environment, Error, ErrorKind, Value};

use crate::nonces::template_nonce;

/// Register PHP's `csp_nonce()` helper on a MiniJinja environment.
///
/// ```
/// use laravel::view::minijinja::Environment;
/// use laravel_rust_secure_headers::minijinja;
/// let mut env = Environment::new();
/// minijinja::register(&mut env);
/// assert!(env.render_str("{{ csp_nonce() }}", ()).is_err());
/// ```
pub fn register(env: &mut Environment<'_>) {
    env.add_function("csp_nonce", |target: Option<&str>| {
        // The store checks the base64 alphabet. Preserve '/' verbatim in HTML attributes.
        template_nonce(target)
            .map(Value::from_safe_string)
            .map_err(|error| Error::new(ErrorKind::InvalidOperation, error.to_string()))
    });
}
