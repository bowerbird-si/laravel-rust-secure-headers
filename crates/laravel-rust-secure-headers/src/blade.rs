//! Oxblade's equivalent of the PHP `csp_nonce()` view helper.

use std::{fmt::Display, sync::Arc};

use oxblade::{
    engine::EnvironmentBuilder,
    error::{Error, ErrorKind},
    loader::Loader,
    value::Value,
};

use crate::nonces::template_nonce;

/// Register PHP's `csp_nonce()` helper on a standalone Blade environment.
///
/// ```
/// use laravel_rust_secure_headers::blade;
/// use oxblade::{engine::Environment, loader::MemoryLoader};
/// let env = blade::register(Environment::builder(MemoryLoader::new())).build();
/// assert!(env.render_str("{{ csp_nonce() }}", Default::default()).is_err());
/// ```
pub fn register<L: Loader>(builder: EnvironmentBuilder<L>) -> EnvironmentBuilder<L> {
    builder.helper(
        "csp_nonce",
        Arc::new(|args| {
            let target = match args {
                [] => None,
                [target] => Some(
                    target
                        .as_str()
                        .ok_or_else(|| render_error("csp_nonce expects a string target"))?,
                ),
                _ => return Err(render_error("csp_nonce expects zero or one argument")),
            };
            template_nonce(target).map(Value::string).map_err(render_error)
        }),
    )
}

fn render_error(error: impl Display) -> Error {
    Error::new(ErrorKind::Render, error.to_string(), None)
}
