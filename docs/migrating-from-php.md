# Migrating from PHP

Map `bepsvpt/secure-headers` 9.1.1 PHP classes, configuration files, and helpers to `laravel-rust-secure-headers`, including every deliberate difference.

## Concept mapping

| PHP (`bepsvpt/secure-headers` 9.1.1) | Rust (`laravel-rust-secure-headers`) |
| --- | --- |
| `new SecureHeaders($config)` | `SecureHeaders::new(config)` |
| `SecureHeaders::fromFile($path)` | `SecureHeaders::from_file(path)` (JSON format) |
| `$headers->headers()` | `serializer.headers()?` or `serializer.headers_with_nonces(&store)?` |
| `SecureHeaders::nonce('script')` / `csp_nonce()` | `csp_nonce_script()?` or `CspNonces::script()?` |
| `SecureHeaders::nonce('style')` / `csp_nonce('style')` | `csp_nonce_style()?` or `CspNonces::style()?` |
| `SecureHeaders::removeNonce($target, $nonce)` | `remove_csp_nonce(target, nonce)?` or `NonceStore::remove(target, nonce)` |
| `SecureHeadersMiddleware` | `SecureHeadersMiddleware` |
| `SecureHeadersServiceProvider` | `SecureHeadersServiceProvider` |
| `config/secure-headers.php` | `SecureHeadersSection` / JSON file via `SECURE_HEADERS_CONFIG_FILE` |
| `ContentSecurityPolicyBuilder` | `ContentSecurityPolicyBuilder` |
| `StrictTransportSecurityBuilder` | `StrictTransportSecurityBuilder` |
| `PermissionsPolicyBuilder` | `PermissionsPolicyBuilder` |
| `ClearSiteDataBuilder` | `ClearSiteDataBuilder` |
| `ExpectCertificateTransparencyBuilder` | `ExpectCertificateTransparencyBuilder` |

## Before and after

PHP (`bootstrap/app.php` and Blade view):

```php
// bootstrap/app.php
->withMiddleware(function (Middleware $middleware): void {
    $middleware->append(\Bepsvpt\SecureHeaders\SecureHeadersMiddleware::class);
})

// resources/views/app.blade.php
<script nonce="{{ csp_nonce('script') }}"></script>
```

Rust (`Application::configure()` and Oxblade view with `features = ["oxblade"]`):

```rust
use laravel::Application;
use laravel_rust_secure_headers::{
    SecureHeadersMiddleware, SecureHeadersServiceProvider,
};

let _app = Application::configure()
    .with_providers(|providers| {
        providers.add(SecureHeadersServiceProvider);
    })
    .with_routing(|routes, _| {
        routes.routes(|route| {
            route
                .get("/", || async { "ok" })
                .middleware(SecureHeadersMiddleware::new());
        });
    });
```

```blade
<script nonce="{{ csp_nonce('script') }}"></script>
```

## Deliberate differences from PHP

Every diverged row in [`parity.toml`](../parity.toml) is listed below:

1. **`headers.send` (`SecureHeaders::send()`):** Rust servers do not use PHP's process-global `header()` SAPI. Use `SecureHeadersMiddleware` on Laravel routes, or call `SecureHeaders::headers()` / `headers_with_nonces()` and copy the returned entries onto your HTTP response.
2. **`header.x_xss_protection` (`x-xss-protection: "0"`):** Setting `x-xss-protection` to `"0"` emits `X-XSS-Protection: 0`. Only an empty string (`""`) or `None` omits the header.
3. **`provider.publish_config` (`vendor:publish`):** Laravel for Rust configures packages through typed `Section` structs, JSON config files (`SECURE_HEADERS_CONFIG_FILE`), and environment variables rather than publishing a PHP config file.
4. **`provider.lumen_support` (`bootLumen()`):** Laravel for Rust has no separate Lumen framework. Register `SecureHeadersServiceProvider` on `Application::configure()`.

## Migration pitfalls

- **Request-scoped nonces:** PHP stores nonces in a process-global static array cleared on destruction. In async Rust, `SecureHeadersMiddleware` scopes a fresh `NonceStore` per request. Calling `csp_nonce()` outside the middleware fails with `AdapterError::MissingRequestNonceScope` instead of leaking nonces across requests.
- **Spawned tasks:** If a handler spawns a background task with `tokio::spawn` to render a template, pass `CspNonces` or wrap the spawned future in `scope_nonces(nonces.store().clone(), ...)` so `csp_nonce()` resolves inside that task.
- **JSON config keys:** Convert `config/secure-headers.php` to JSON (`php -r 'echo json_encode(require "config/secure-headers.php", JSON_PRETTY_PRINT);'`) and point `SECURE_HEADERS_CONFIG_FILE` at it. Both `x-powered-by` and the legacy `x-power-by` key are accepted.
- **Strict input validation:** Header values containing ASCII control bytes (`\r`, `\n`, `\0`) or CSP directive separators (`;`, `,`, whitespace inside single tokens) return `SecureHeadersError::InvalidHeaderValue` at boot or serialization time instead of being emitted.
