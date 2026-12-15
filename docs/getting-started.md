# Getting started

Install `laravel-rust-secure-headers`, register its service provider, and attach the middleware to emit HTTP security headers on Laravel for Rust routes.

## Prerequisites

- Rust 1.99 or newer (edition 2024)
- A `laravel-rust` 0.3 application (or use `laravel-rust-secure-headers-core` directly without the framework)

## Installation

Add the adapter crate to `Cargo.toml`:

```toml
[dependencies]
laravel-rust = { version = "0.3", default-features = false }
laravel-rust-secure-headers = { git = "https://github.com/bowerbird-si/laravel-rust-secure-headers" }
```

Enable an optional template feature when you want the `csp_nonce()` view helper:

```toml
[dependencies]
laravel-rust-secure-headers = { git = "https://github.com/bowerbird-si/laravel-rust-secure-headers", features = ["oxblade"] }
```

Or enable `features = ["minijinja"]` for MiniJinja views.

If you only need header serialization without Laravel for Rust, add `laravel-rust-secure-headers-core` instead.

## Minimal example

Configure `SecureHeadersServiceProvider`, customize `SecureHeadersSection`, and attach `SecureHeadersMiddleware` to routes. The same program lives in [`examples/quickstart.rs`](../crates/laravel-rust-secure-headers/examples/quickstart.rs):

```rust
use laravel::Application;
use laravel_rust_secure_headers::{
    SecureHeaders, SecureHeadersConfig, SecureHeadersError, SecureHeadersMiddleware,
    SecureHeadersSection, SecureHeadersServiceProvider,
};

fn main() -> Result<(), SecureHeadersError> {
    let mut headers = SecureHeadersConfig::default();
    headers.hsts.enable = true;

    println!(
        "{}",
        SecureHeaders::new(headers.clone()).headers()?["Strict-Transport-Security"]
    );

    let _app = Application::configure()
        .with_providers(|providers| {
            providers.add(SecureHeadersServiceProvider);
        })
        .with_config(move |config, _| {
            if let Some(section) = config.get_mut::<SecureHeadersSection>() {
                section.headers = headers;
            }
        })
        .with_routing(|routes, _| {
            routes.routes(|route| {
                route
                    .get("/", || async { "Hello!" })
                    .middleware(SecureHeadersMiddleware::new());
            });
        });

    Ok(())
}
```

At startup, `SecureHeadersServiceProvider::boot()` loads any configured JSON file and validates every header value before the application serves traffic.

## Default headers

With `SecureHeadersConfig::default()`, the middleware adds:

- `Permissions-Policy` (all 36 default feature directives)
- `X-Content-Type-Options: nosniff`
- `X-Download-Options: noopen`
- `X-Frame-Options: sameorigin`
- `X-Permitted-Cross-Domain-Policies: none`
- `Referrer-Policy: no-referrer`
- `Cross-Origin-Embedder-Policy: unsafe-none`
- `Cross-Origin-Opener-Policy: unsafe-none`
- `Cross-Origin-Resource-Policy: cross-origin`

`Server`, `X-Powered-By`, `X-DNS-Prefetch-Control`, `X-XSS-Protection`, `Strict-Transport-Security`, `Expect-CT`, `Clear-Site-Data`, `NEL`, `Reporting-Endpoints`, and empty `Content-Security-Policy` policies are omitted by default.

## Next

- [Configuration](configuration.md) for JSON files, environment variables, and header options
- [CSP and nonces](csp-and-nonces.md) for Content Security Policy directives and view helpers
- [Cookbook](cookbook.md) for end-to-end production setups
