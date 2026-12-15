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

| Ability | Rust behavior |
| --- | --- |
| `headers.ordering_and_filtering` | All string headers preserve explicit `"0"` values. Use an empty string or `None` to omit a header. |
| `headers.from_file` | Loads JSON configuration files, requires a regular file opened non-blockingly on Unix, and caps reads at 1 MiB (`MAX_CONFIG_FILE_BYTES`). |
| `headers.send` | Apply the ordered map from `SecureHeaders::headers()` or `headers_with_nonces()` to your response, or use `SecureHeadersMiddleware`. |
| `header.x_xss_protection` | Setting `x-xss-protection` to `"0"` emits `X-XSS-Protection: 0`. |
| `csp.none_short_circuit` | Validates all directive fields (rejecting control bytes, non-ASCII, separators, and malformed nonces or hashes) even when `none` is true. |
| `csp.schemes` | Rejects non-ASCII, control bytes, and separators in schemes, and deduplicates identical colon-normalized schemes in first-seen order. |
| `csp.hashes` | Unknown algorithms and malformed or non-canonical base64 fail with `InvalidHeaderValue`. Use `sha256`, `sha384`, or `sha512` with canonical base64. Identical hashes are deduplicated. |
| `csp.nonces` | Malformed or non-canonical base64 fails with `InvalidHeaderValue`. In `SecureHeaders`, an empty request store fails closed rather than dropping configured static nonces. Identical nonces are deduplicated. |
| `csp.allow` | Raw sources reject single quotes, non-ASCII bytes, and directive separators. Use typed fields for keywords, hashes, and nonces. Identical normalized sources are deduplicated. |
| `csp.trusted_types` | Use `*` or a policy name made of ASCII letters, digits, and `#=_/@.%-`. Set `none` and `allow-duplicates` through their flags. |
| `csp.reporting` | Rejects non-ASCII bytes, control bytes, whitespace, and directive separators in `report-to` and `report-uri` entries. |
| `reporting.endpoints` | Endpoint names must be lowercase RFC 8941 keys, and URLs must be printable ASCII without quotes, backslashes, or whitespace. |
| `nel.policy` | Rejects control bytes, out-of-range or non-finite sampling fractions, and normalized (`-` to `_`) key collisions with built-in or earlier fields. |
| `provider.publish_config` | Set a typed section, supply a JSON file via `SECURE_HEADERS_CONFIG_FILE`, or set environment overrides. |
| `provider.lumen_support` | Register `SecureHeadersServiceProvider` on `Application::configure()`. |

See the fixture and test references in [the parity matrix](../parity.toml).

## Migration pitfalls

`SecureHeadersMiddleware` scopes a fresh `NonceStore` per request. `SecureHeaders::headers_with_nonces()` uses that store for `script-src` and `style-src`. Calling `csp_nonce()` without an active nonce scope returns `AdapterError::MissingRequestNonceScope`.

When spawning a Tokio task, clone the `CspNonces` request extension and scope the future explicitly. Await the task before returning the response so its nonce is included in the CSP header.

```rust
use laravel::http::Request;
use laravel_rust_secure_headers::{CspNonces, csp_nonce_script};

async fn render(request: Request) -> laravel::Result<String> {
    let Some(nonces) = request.extension::<CspNonces>().cloned() else {
        return Err(laravel_rust_secure_headers::AdapterError::MissingRequestNonceScope.into());
    };
    let nonce = tokio::spawn(async move {
        nonces.scope(async { csp_nonce_script() }).await
    })
    .await??;

    Ok(format!(r#"<script nonce="{nonce}"></script>"#))
}
```

- **JSON config keys:** Convert `config/secure-headers.php` to JSON (`php -r 'echo json_encode(require "config/secure-headers.php", JSON_PRETTY_PRINT);'`) and point `SECURE_HEADERS_CONFIG_FILE` at it. Both `x-powered-by` and the legacy `x-power-by` key are accepted.
- **Strict input validation:** Header values containing ASCII control bytes (`\r`, `\n`, `\0`) or CSP directive separators (`;`, `,`, whitespace inside single tokens) return `SecureHeadersError::InvalidHeaderValue` at boot or serialization time instead of being emitted.
